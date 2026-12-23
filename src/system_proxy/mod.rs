pub mod linux;
pub mod macos;
pub mod windows;

use std::io::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::{AppError, AppResult};
use crate::store::atomic_write_json;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    Windows,
    Macos,
    Linux,
    Other,
}

impl Platform {
    pub fn current() -> Self {
        match std::env::consts::OS {
            "windows" => Self::Windows,
            "macos" => Self::Macos,
            "linux" => Self::Linux,
            _ => Self::Other,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "win32",
            Self::Macos => "darwin",
            Self::Linux => "linux",
            Self::Other => "other",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Windows => "Windows 注册表",
            Self::Macos => "macOS 网络服务",
            Self::Linux => "Linux GNOME gsettings",
            Self::Other => "不支持的平台",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemProxyStatus {
    pub enabled: bool,
    pub supported: bool,
    pub platform: String,
    pub automatic: bool,
    #[serde(default)]
    pub stale: bool,
}

const BACKUP_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Backup {
    version: u32,
    platform: String,
    owner_pid: u32,
    #[serde(default)]
    owner_process_start: Option<String>,
    settings: serde_json::Value,
}

impl Backup {
    fn is_valid(&self) -> bool {
        self.version == BACKUP_VERSION
            && match self.platform.as_str() {
                "win32" => windows::validate_settings(&self.settings),
                "darwin" => macos::validate_settings(&self.settings),
                "linux" => linux::validate_settings(&self.settings),
                _ => true,
            }
    }

    fn owned_by_current(&self, current_start: Option<&str>) -> bool {
        self.owner_pid == std::process::id()
            && owner_identity_matches(self.owner_process_start.as_deref(), current_start)
    }
}

fn owner_identity_matches(stored: Option<&str>, actual: Option<&str>) -> bool {
    stored.is_some_and(|stored| !stored.is_empty() && actual == Some(stored))
}

// 旧备份缺少启动标识时按受管进程判断属主。
fn backup_owner_is_live(backup: &Backup) -> bool {
    if backup.owner_pid == 0 || !process_is_running(backup.owner_pid) {
        return false;
    }
    if let Some(expected) = backup
        .owner_process_start
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return process_start_id(backup.owner_pid).as_deref() == Some(expected);
    }
    is_managed_owner(backup.owner_pid)
}

#[derive(Debug)]
enum BackupState {
    Missing,
    Corrupt(PathBuf),
    Valid(Backup),
}

#[derive(Debug)]
enum RawBackupState {
    Missing,
    Damaged(String),
    Corrupt(PathBuf),
    Valid(Backup),
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Quarantine {
    version: u32,
    kind: String,
    quarantined_path: String,
}

struct OperationLock {
    path: PathBuf,
    owner: String,
}

impl Drop for OperationLock {
    fn drop(&mut self) {
        crate::store::remove_file_if_matches(&self.path, &self.owner);
    }
}

pub struct SystemProxyManager {
    platform: Platform,
    backup_path: PathBuf,
    enabled: AtomicBool,
    operation_lock: tokio::sync::Mutex<()>,
    state_lock: std::sync::Mutex<()>,
}

impl SystemProxyManager {
    pub fn new(platform: Platform, backup_path: PathBuf) -> Self {
        Self {
            platform,
            backup_path,
            enabled: AtomicBool::new(false),
            operation_lock: tokio::sync::Mutex::new(()),
            state_lock: std::sync::Mutex::new(()),
        }
    }

    pub fn platform(&self) -> Platform {
        self.platform
    }

    pub fn status(&self) -> SystemProxyStatus {
        let state = {
            let _state = self
                .state_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.read_backup_state_raw()
        };
        let state = match state {
            Ok(RawBackupState::Damaged(content)) => self.isolate_damaged_backup(content),
            state => state,
        };
        let (backup, corrupt) = match state {
            Ok(RawBackupState::Valid(backup)) if backup.platform == self.platform.as_str() => {
                (Some(backup), false)
            }
            Ok(RawBackupState::Damaged(_) | RawBackupState::Corrupt(_)) => (None, true),
            Ok(RawBackupState::Missing) => (None, false),
            Ok(RawBackupState::Valid(_)) => (None, false),
            Err(_) => (None, true),
        };
        let has_backup = backup.is_some() || corrupt;
        let owner_live = backup.as_ref().is_some_and(backup_owner_is_live);
        SystemProxyStatus {
            enabled: self.enabled.load(Ordering::SeqCst) || has_backup,
            supported: platform_supported(self.platform),
            platform: self.platform.as_str().to_string(),
            automatic: true,
            stale: corrupt || (backup.is_some() && !owner_live),
        }
    }

    fn quarantine_backup(&self, content: &str) -> AppResult<PathBuf> {
        let stamp = chrono::Local::now().format("%Y%m%d%H%M%S%.3f");
        let mut name = self.backup_path.as_os_str().to_os_string();
        name.push(format!(".corrupt-{stamp}-{}", std::process::id()));
        let quarantined = PathBuf::from(name);
        crate::store::atomic_write_text(&quarantined, content, true)?;
        let record = Quarantine {
            version: 1,
            kind: "corrupt".to_string(),
            quarantined_path: quarantined.to_string_lossy().into_owned(),
        };
        crate::store::atomic_write_json(&self.backup_path, &record)?;
        Ok(quarantined)
    }

    fn quarantine_damaged_backup(&self, content: &str) -> AppResult<BackupState> {
        let quarantined = self.quarantine_backup(content)?;
        eprintln!(
            "[vpn-cc] 系统代理备份文件损坏，已隔离为 {}，请检查系统代理设置",
            quarantined.display()
        );
        Ok(BackupState::Corrupt(quarantined))
    }

    fn read_backup_state_raw(&self) -> AppResult<RawBackupState> {
        match std::fs::read_to_string(&self.backup_path) {
            Ok(content) => match serde_json::from_str::<Backup>(&content) {
                Ok(backup) if backup.is_valid() => Ok(RawBackupState::Valid(backup)),
                Ok(_) => Ok(RawBackupState::Damaged(content)),
                Err(_) => {
                    if let Ok(record) = serde_json::from_str::<Quarantine>(&content) {
                        if record.version == 1 && record.kind == "corrupt" {
                            return Ok(RawBackupState::Corrupt(PathBuf::from(
                                record.quarantined_path,
                            )));
                        }
                    }
                    Ok(RawBackupState::Damaged(content))
                }
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(RawBackupState::Missing)
            }
            Err(error) => Err(error.into()),
        }
    }

    fn read_backup_state(&self) -> AppResult<BackupState> {
        match self.read_backup_state_raw()? {
            RawBackupState::Damaged(content) => self.quarantine_damaged_backup(&content),
            RawBackupState::Missing => Ok(BackupState::Missing),
            RawBackupState::Corrupt(path) => Ok(BackupState::Corrupt(path)),
            RawBackupState::Valid(backup) => Ok(BackupState::Valid(backup)),
        }
    }

    fn isolate_damaged_backup(&self, observed: String) -> AppResult<RawBackupState> {
        let Some(_lock) = self.try_acquire_operation_lock_sync()? else {
            return Ok(RawBackupState::Damaged(observed));
        };
        let state = {
            let _state = self
                .state_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.read_backup_state_raw()?
        };
        match state {
            RawBackupState::Damaged(content) => {
                let quarantined = self.quarantine_backup(&content)?;
                eprintln!(
                    "[vpn-cc] 系统代理备份文件损坏，已隔离为 {}，请检查系统代理设置",
                    quarantined.display()
                );
                Ok(RawBackupState::Corrupt(quarantined))
            }
            RawBackupState::Missing => Ok(RawBackupState::Missing),
            RawBackupState::Corrupt(path) => Ok(RawBackupState::Corrupt(path)),
            RawBackupState::Valid(backup) => Ok(RawBackupState::Valid(backup)),
        }
    }

    fn operation_lock_path(&self) -> PathBuf {
        let mut name = self.backup_path.as_os_str().to_os_string();
        name.push(".lock");
        PathBuf::from(name)
    }

    fn operation_lock_json_owner_is_live(
        path: &std::path::Path,
        pid: u32,
        expected: Option<&str>,
    ) -> bool {
        if !process_is_running(pid) {
            return false;
        }
        if let Some(expected) = expected.map(str::trim).filter(|value| !value.is_empty()) {
            return process_start_id(pid).as_deref() == Some(expected);
        }
        is_managed_owner(pid)
            && crate::daemon::legacy_lock_identity_matches(path, pid)
            && !file_age_exceeds(path, Duration::from_secs(30))
    }

    fn operation_lock_is_stale(path: &std::path::Path, raw: &str) -> bool {
        if let Ok(owner) = serde_json::from_str::<serde_json::Value>(raw) {
            let Some(pid) = owner
                .get("pid")
                .and_then(|value| value.as_u64())
                .and_then(|value| u32::try_from(value).ok())
            else {
                return file_age_exceeds(path, Duration::from_secs(30));
            };
            let expected = owner.get("processStart").and_then(|value| value.as_str());
            return !Self::operation_lock_json_owner_is_live(path, pid, expected);
        }
        match raw.trim().parse::<u32>().ok() {
            Some(pid) => {
                !(process_is_running(pid)
                    && is_managed_owner(pid)
                    && crate::daemon::legacy_lock_identity_matches(path, pid)
                    && !file_age_exceeds(path, Duration::from_secs(30)))
            }
            None => file_age_exceeds(path, Duration::from_secs(30)),
        }
    }

    fn operation_lock_owner() -> String {
        serde_json::json!({
            "pid": std::process::id(),
            "processStart": process_start_id(std::process::id()),
        })
        .to_string()
    }

    fn try_acquire_operation_lock_sync(&self) -> AppResult<Option<OperationLock>> {
        let path = self.operation_lock_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        for _ in 0..2 {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(mut file) => {
                    let owner = Self::operation_lock_owner();
                    if let Err(error) = file
                        .write_all(owner.as_bytes())
                        .and_then(|_| file.sync_all())
                    {
                        drop(file);
                        let _ = std::fs::remove_file(&path);
                        return Err(error.into());
                    }
                    return Ok(Some(OperationLock { path, owner }));
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let raw = std::fs::read_to_string(&path).unwrap_or_default();
                    if Self::operation_lock_is_stale(&path, &raw) {
                        crate::store::retire_stale_lock(&path, &raw);
                        continue;
                    }
                    return Ok(None);
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok(None)
    }

    async fn acquire_operation_lock(&self) -> AppResult<OperationLock> {
        let path = self.operation_lock_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(mut file) => {
                    let owner = Self::operation_lock_owner();
                    if let Err(error) = file
                        .write_all(owner.as_bytes())
                        .and_then(|_| file.sync_all())
                    {
                        drop(file);
                        let _ = std::fs::remove_file(&path);
                        return Err(error.into());
                    }
                    return Ok(OperationLock { path, owner });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let raw = std::fs::read_to_string(&path).unwrap_or_default();
                    if Self::operation_lock_is_stale(&path, &raw)
                        && crate::store::retire_stale_lock(&path, &raw)
                    {
                        continue;
                    }
                    if std::time::Instant::now() >= deadline {
                        return Err(AppError::conflict(
                            "系统代理正被其他 vpn-cc 进程操作，请稍后重试".to_string(),
                        ));
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    async fn capture(&self) -> AppResult<serde_json::Value> {
        match self.platform {
            Platform::Windows => windows::capture().await,
            Platform::Macos => macos::capture().await,
            Platform::Linux => linux::capture().await,
            Platform::Other => Err(AppError::internal("当前平台不支持自动设置系统代理")),
        }
    }

    async fn apply_enable(
        &self,
        port: u16,
        socks_port: Option<u16>,
        snapshot: &serde_json::Value,
    ) -> AppResult<()> {
        match self.platform {
            Platform::Windows => windows::enable(port, socks_port, snapshot).await,
            Platform::Macos => macos::enable(port, socks_port, snapshot).await,
            Platform::Linux => linux::enable(port, socks_port, snapshot).await,
            Platform::Other => Err(AppError::internal("当前平台不支持自动设置系统代理")),
        }
    }

    async fn apply_restore(&self, snapshot: &serde_json::Value) -> AppResult<()> {
        match self.platform {
            Platform::Windows => windows::restore(snapshot).await,
            Platform::Macos => macos::restore(snapshot).await,
            Platform::Linux => linux::restore(snapshot).await,
            Platform::Other => Ok(()),
        }
    }

    pub async fn enable(&self, port: u16, socks_port: Option<u16>) -> AppResult<()> {
        let _operation = self.operation_lock.lock().await;
        let _file_lock = self.acquire_operation_lock().await?;
        if self.enabled.load(Ordering::SeqCst) {
            return Ok(());
        }
        if self.platform == Platform::Macos {
            macos::preflight().await?;
        }
        let mut backup = {
            let _state = self
                .state_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match self.read_backup_state()? {
                BackupState::Missing => None,
                BackupState::Corrupt(path) => {
                    return Err(AppError::internal(format!(
                        "系统代理备份文件已损坏，已隔离为 {}；请先手动检查并恢复系统代理设置，再删除 {} 后启用",
                        path.display(),
                        self.backup_path.display()
                    )));
                }
                BackupState::Valid(backup) => Some(backup),
            }
        };
        let current_start = process_start_id(std::process::id());
        let fresh = match &backup {
            None => true,
            Some(existing) if existing.platform != self.platform.as_str() => {
                match std::fs::remove_file(&self.backup_path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
                backup = None;
                true
            }
            Some(existing)
                if existing.owner_pid != std::process::id() && backup_owner_is_live(existing) =>
            {
                return Err(AppError::conflict(
                    "另一个 vpn-cc 进程正在接管系统代理，请先停止该进程".to_string(),
                ));
            }
            Some(existing) if !existing.owned_by_current(current_start.as_deref()) => {
                let adopted = Backup {
                    version: existing.version,
                    platform: existing.platform.clone(),
                    owner_pid: std::process::id(),
                    owner_process_start: current_start.clone(),
                    settings: existing.settings.clone(),
                };
                atomic_write_json(&self.backup_path, &adopted)?;
                backup = Some(adopted);
                false
            }
            Some(_) => false,
        };
        if fresh {
            let settings = self.capture().await?;
            let snapshot = Backup {
                version: BACKUP_VERSION,
                platform: self.platform.as_str().to_string(),
                owner_pid: std::process::id(),
                owner_process_start: current_start,
                settings,
            };
            atomic_write_json(&self.backup_path, &snapshot)?;
            backup = Some(snapshot);
        }
        let backup = backup.expect("备份已创建或读取");
        match self.apply_enable(port, socks_port, &backup.settings).await {
            Ok(()) => {
                self.enabled.store(true, Ordering::SeqCst);
                Ok(())
            }
            Err(error) => match self.apply_restore(&backup.settings).await {
                Ok(()) => {
                    match std::fs::remove_file(&self.backup_path) {
                        Ok(()) => {}
                        Err(remove_error)
                            if remove_error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(remove_error) => {
                            return Err(AppError::internal(format!(
                                "无法设置系统代理：{}；原设置已还原，但备份删除失败：{}（备份保留在 {}）",
                                error.message,
                                remove_error,
                                self.backup_path.display()
                            )));
                        }
                    }
                    Err(AppError::internal(format!(
                        "无法设置系统代理，已还原原设置：{}",
                        error.message
                    )))
                }
                Err(restore_error) => Err(AppError::internal(format!(
                    "无法设置系统代理：{}；回滚原设置也失败：{}（备份保留在 {}，可重启 vpn-cc 自动还原）",
                    error.message,
                    restore_error.message,
                    self.backup_path.display()
                ))),
            },
        }
    }

    async fn disable_inner(&self) -> AppResult<()> {
        let state = {
            let _state = self
                .state_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.read_backup_state()?
        };
        match state {
            BackupState::Valid(backup) if backup.platform != self.platform.as_str() => {
                self.enabled.store(false, Ordering::SeqCst);
                return Ok(());
            }
            BackupState::Valid(backup) => {
                if backup.owner_pid != std::process::id() && backup_owner_is_live(&backup) {
                    return Err(AppError::conflict(format!(
                        "系统代理由另一个 vpn-cc 进程（PID {}）接管，需由该进程退出或重新启动 vpn-cc 还原",
                        backup.owner_pid
                    )));
                }
                self.apply_restore(&backup.settings).await?;
            }
            BackupState::Corrupt(path) => {
                self.enabled.store(false, Ordering::SeqCst);
                return Err(AppError::internal(format!(
                    "系统代理备份文件已损坏并被隔离为 {}，无法自动还原系统代理；请手动检查系统代理设置",
                    path.display()
                )));
            }
            BackupState::Missing => {}
        }
        match std::fs::remove_file(&self.backup_path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        self.enabled.store(false, Ordering::SeqCst);
        Ok(())
    }

    pub async fn disable(&self) -> AppResult<()> {
        let _operation = self.operation_lock.lock().await;
        let _file_lock = self.acquire_operation_lock().await?;
        self.disable_inner().await
    }

    pub async fn recover(&self) -> AppResult<()> {
        let _operation = self.operation_lock.lock().await;
        let _file_lock = self.acquire_operation_lock().await?;
        let state = {
            let _state = self
                .state_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.read_backup_state()?
        };
        let backup = match state {
            BackupState::Missing => return Ok(()),
            BackupState::Corrupt(path) => {
                return Err(AppError::internal(format!(
                    "系统代理备份文件已损坏并被隔离为 {}，无法自动还原系统代理；请手动检查系统代理设置",
                    path.display()
                )));
            }
            BackupState::Valid(backup) => backup,
        };
        if backup.platform != self.platform.as_str() {
            return Ok(());
        }
        if backup.owner_pid != std::process::id() && backup_owner_is_live(&backup) {
            return Ok(());
        }
        self.disable_inner().await
    }
}

#[cfg(unix)]
fn ps_pid_exists(pid_text: &str) -> bool {
    for program in ["/bin/ps", "ps"] {
        if let Ok(output) = std::process::Command::new(program)
            .args(["-o", "pid=", "-p", pid_text])
            .output()
        {
            return output.status.success()
                && String::from_utf8_lossy(&output.stdout).trim() == pid_text;
        }
    }
    false
}

#[cfg(all(unix, not(target_os = "linux")))]
fn ps_process_state(pid_text: &str) -> Result<Option<String>, ()> {
    for program in ["/bin/ps", "ps"] {
        match std::process::Command::new(program)
            .args(["-o", "stat=", "-p", pid_text])
            .output()
        {
            Ok(output) => {
                if !output.status.success() {
                    return Ok(None);
                }
                let state = String::from_utf8_lossy(&output.stdout).trim().to_string();
                return Ok((!state.is_empty()).then_some(state));
            }
            Err(_) => continue,
        }
    }
    Err(())
}

#[cfg(unix)]
fn kill_zero(pid_text: &str) -> Option<bool> {
    for program in ["/bin/kill", "kill"] {
        if let Ok(status) = std::process::Command::new(program)
            .args(["-0", pid_text])
            .status()
        {
            return Some(status.success());
        }
    }
    None
}

#[cfg(unix)]
fn process_is_running_fallback(pid: u32) -> bool {
    let pid_text = pid.to_string();
    match kill_zero(&pid_text) {
        Some(true) => !process_is_zombie(pid),
        Some(false) => ps_pid_exists(&pid_text) && !process_is_zombie(pid),
        None => !ps_pid_exists(&pid_text) || !process_is_zombie(pid),
    }
}

#[cfg(target_os = "linux")]
fn process_is_running_unix(pid: u32) -> bool {
    if std::path::Path::new(&format!("/proc/{pid}")).exists() {
        return !process_is_zombie(pid);
    }
    process_is_running_fallback(pid)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn process_is_running_unix(pid: u32) -> bool {
    let pid_text = pid.to_string();
    match ps_process_state(&pid_text) {
        Ok(Some(state)) => !ps_stat_is_zombie(&state),
        Ok(None) => kill_zero(&pid_text) == Some(true) && !process_is_zombie(pid),
        Err(()) => process_is_running_fallback(pid),
    }
}

#[cfg(not(unix))]
fn process_is_running_unix(_pid: u32) -> bool {
    false
}

fn file_age_exceeds(path: &std::path::Path, age: Duration) -> bool {
    std::fs::metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|time| time.elapsed().ok())
        .is_some_and(|elapsed| elapsed > age)
}

fn is_managed_owner(pid: u32) -> bool {
    crate::daemon::is_managed_process(pid)
}

pub fn process_is_running(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if cfg!(windows) {
        return process_name(pid).is_some();
    }
    process_is_running_unix(pid)
}

#[cfg(target_os = "linux")]
fn process_is_zombie(pid: u32) -> bool {
    let Ok(content) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some((_, rest)) = content.rsplit_once(')') else {
        return false;
    };
    matches!(rest.trim_start().chars().next(), Some('Z') | Some('X'))
}

#[cfg(any(test, all(unix, not(target_os = "linux"))))]
fn ps_stat_is_zombie(text: &str) -> bool {
    matches!(text.trim_start().chars().next(), Some('Z') | Some('X'))
}

#[cfg(all(unix, not(target_os = "linux")))]
fn process_is_zombie(pid: u32) -> bool {
    let pid_text = pid.to_string();
    for program in ["/bin/ps", "ps"] {
        if let Ok(output) = std::process::Command::new(program)
            .args(["-o", "stat=", "-p", &pid_text])
            .output()
        {
            return output.status.success()
                && ps_stat_is_zombie(&String::from_utf8_lossy(&output.stdout));
        }
    }
    false
}

static LINUX_SUPPORTED: OnceLock<bool> = OnceLock::new();

fn platform_supported(platform: Platform) -> bool {
    match platform {
        Platform::Other => false,
        Platform::Linux => *LINUX_SUPPORTED.get_or_init(|| {
            std::process::Command::new("gsettings")
                .arg("list-schemas")
                .output()
                .map(|output| {
                    output.status.success()
                        && String::from_utf8_lossy(&output.stdout)
                            .contains("org.gnome.system.proxy")
                })
                .unwrap_or(false)
        }),
        _ => true,
    }
}

#[cfg(windows)]
fn windows_process_image_path(pid: u32) -> Option<std::path::PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut std::ffi::c_void;
        fn QueryFullProcessImageNameW(
            process: *mut std::ffi::c_void,
            flags: u32,
            buffer: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut buffer = [0u16; 1024];
    let mut len = buffer.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut len) };
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 || len == 0 {
        return None;
    }
    let text = OsString::from_wide(&buffer[..len as usize])
        .into_string()
        .ok()?;
    Some(crate::paths::simplify_path(std::path::PathBuf::from(text)))
}

pub fn process_path(pid: u32) -> Option<std::path::PathBuf> {
    if pid == 0 {
        return None;
    }
    #[cfg(windows)]
    {
        return windows_process_image_path(pid);
    }
    #[cfg(not(windows))]
    {
        if let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) {
            let text = exe.to_string_lossy();
            let cleaned = text.trim_end_matches(" (deleted)").trim();
            if !cleaned.is_empty() {
                return Some(crate::paths::simplify_path(std::path::PathBuf::from(
                    cleaned,
                )));
            }
        }
        let pid_text = pid.to_string();
        let args = ["-o", "comm=", "-p", pid_text.as_str()];
        let output = ["/bin/ps", "ps"].into_iter().find_map(|program| {
            std::process::Command::new(program)
                .args(args)
                .output()
                .ok()
                .filter(|output| output.status.success())
        })?;
        let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
        text.starts_with('/')
            .then(|| crate::paths::simplify_path(std::path::PathBuf::from(text)))
    }
}

pub fn process_name(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    if cfg!(windows) {
        let output = windows_process_output(pid)?;
        return windows_process_name(&crate::console::decode_output(&output), pid);
    }
    if let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) {
        if let Some(name) = exe.file_name().and_then(|value| value.to_str()) {
            let name = name.trim_end_matches(" (deleted)").trim();
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    let comm = format!("/proc/{pid}/comm");
    if let Ok(content) = std::fs::read_to_string(&comm) {
        let name = content.trim();
        if !name.is_empty() {
            return Some(name.to_string());
        }
    }
    let pid_text = pid.to_string();
    let args = ["-o", "comm=", "-p", pid_text.as_str()];
    let output = ["/bin/ps", "ps"].into_iter().find_map(|program| {
        std::process::Command::new(program)
            .args(args)
            .output()
            .ok()
            .filter(|output| output.status.success())
    })?;
    let text = String::from_utf8_lossy(&output.stdout);
    let name = text.trim().rsplit(['/', '\\']).next().unwrap_or("").trim();
    (!name.is_empty()).then(|| name.to_string())
}

pub fn process_matches(pid: u32, names: &[String]) -> bool {
    let Some(name) = process_name(pid) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    names.iter().any(|candidate| {
        let candidate = candidate.trim().to_ascii_lowercase();
        !candidate.is_empty() && (lower == candidate || lower == format!("{candidate}.exe"))
    })
}

fn process_start_id(pid: u32) -> Option<String> {
    crate::daemon::process_start_key(pid)
}

fn should_force_kill(original: Option<&str>, current: Option<&str>) -> bool {
    matches!((original, current), (Some(original), Some(current)) if original == current)
}

pub fn terminate_process(pid: u32) {
    terminate_process_if_matches(pid, None);
}

pub fn terminate_process_if_matches(pid: u32, expected_start: Option<&str>) -> bool {
    if pid == 0 {
        return false;
    }
    if expected_start.is_some_and(|expected| process_start_id(pid).as_deref() != Some(expected)) {
        return false;
    }
    if cfg!(windows) {
        windows_terminate(pid);
        return true;
    }
    let start_id = process_start_id(pid);
    kill_signal(pid, "-TERM");
    for _ in 0..10 {
        if !process_is_running(pid) {
            return true;
        }
        if start_id.is_some() && process_start_id(pid).as_deref() != start_id.as_deref() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let current_start_id = process_start_id(pid);
    if should_force_kill(start_id.as_deref(), current_start_id.as_deref())
        && process_is_running(pid)
    {
        kill_signal(pid, "-KILL");
    }
    true
}

#[cfg(unix)]
extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
}

#[cfg(unix)]
fn signal_group(pgid: u32, signal: i32) -> bool {
    if pgid == 0 || pgid > i32::MAX as u32 {
        return false;
    }
    unsafe { kill(-(pgid as i32), signal) == 0 }
}

pub fn terminate_process_tree(pid: u32) {
    terminate_process_tree_if_matches(pid, None);
}

pub fn terminate_process_tree_if_matches(pid: u32, expected_start: Option<&str>) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(windows)]
    {
        if expected_start.is_some_and(|expected| process_start_id(pid).as_deref() != Some(expected))
        {
            return false;
        }
        windows_terminate(pid);
        true
    }
    #[cfg(unix)]
    {
        let leader_reused = || {
            expected_start.is_some_and(|expected| {
                process_is_running(pid) && process_start_id(pid).as_deref() != Some(expected)
            })
        };
        if leader_reused() {
            return false;
        }
        let _ = signal_group(pid, 15);
        for _ in 0..10 {
            if !signal_group(pid, 0) {
                return true;
            }
            if leader_reused() {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        if leader_reused() {
            return false;
        }
        let _ = signal_group(pid, 9);
        true
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (pid, expected_start);
        false
    }
}

#[cfg(windows)]
fn windows_terminate(pid: u32) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = std::process::Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/T", "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

#[cfg(not(windows))]
fn windows_terminate(_pid: u32) {}

fn kill_signal(pid: u32, signal: &str) {
    let _ = ["/bin/kill", "kill"].into_iter().find_map(|program| {
        std::process::Command::new(program)
            .args([signal, &pid.to_string()])
            .status()
            .ok()
    });
}

#[cfg(windows)]
fn windows_process_output(pid: u32) -> Option<Vec<u8>> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = std::process::Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    output.status.success().then_some(output.stdout)
}

#[cfg(not(windows))]
fn windows_process_output(_pid: u32) -> Option<Vec<u8>> {
    None
}

fn windows_process_name(text: &str, pid: u32) -> Option<String> {
    for line in text.lines() {
        let fields: Vec<&str> = line.split("\",\"").collect();
        if fields.len() < 2 {
            continue;
        }
        let name = fields[0].trim().trim_matches('"');
        let Ok(found) = fields[1].trim().trim_matches('"').parse::<u32>() else {
            continue;
        };
        if found == pid && !name.is_empty() {
            return Some(name.to_string());
        }
    }
    None
}

pub(super) async fn run_command_status(
    program: &str,
    args: &[&str],
) -> AppResult<std::process::Output> {
    let mut command = tokio::process::Command::new(program);
    command.args(args).kill_on_drop(true);
    #[cfg(unix)]
    command.env("LC_ALL", "C");
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    tokio::time::timeout(Duration::from_secs(15), command.output())
        .await
        .map_err(|_| AppError::internal(format!("执行 {program} 超时（15 秒）")))?
        .map_err(|error| AppError::internal(format!("无法执行 {program}：{error}")))
}

fn command_error(program: &str, output: &std::process::Output) -> AppError {
    let stdout = crate::console::decode_output(&output.stdout);
    let stderr = crate::console::decode_output(&output.stderr);
    let detail = [stdout.trim(), stderr.trim()]
        .into_iter()
        .filter(|text| !text.is_empty())
        .collect::<Vec<_>>()
        .join("；");
    let status = output
        .status
        .code()
        .map(|code| format!("退出码 {code}"))
        .unwrap_or_else(|| "进程被信号终止".to_string());
    AppError::internal(if detail.is_empty() {
        format!("{program} 执行失败（{status}）")
    } else {
        format!("{program} 执行失败（{status}）：{detail}")
    })
}

pub(super) async fn run_command(program: &str, args: &[&str]) -> AppResult<String> {
    let output = run_command_status(program, args).await?;
    if !output.status.success() {
        return Err(command_error(program, &output));
    }
    Ok(crate::console::decode_output(&output.stdout)
        .trim()
        .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_backup_version_or_settings_are_quarantined() {
        let stamp = chrono::Local::now().format("%Y%m%d%H%M%S%6f");
        let dir = std::env::temp_dir().join(format!("vpn-cc-proxy-invalid-{stamp}"));
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let cases = [
            (
                "version.json",
                serde_json::json!({
                    "version": 2,
                    "platform": "other",
                    "ownerPid": std::process::id(),
                    "settings": {}
                }),
            ),
            (
                "linux.json",
                serde_json::json!({
                    "version": 1,
                    "platform": "linux",
                    "ownerPid": std::process::id(),
                    "settings": {"mode": "manual"}
                }),
            ),
            (
                "windows.json",
                serde_json::json!({
                    "version": 1,
                    "platform": "win32",
                    "ownerPid": std::process::id(),
                    "settings": {"ProxyEnable": {"type": 1, "data": "0x1"}}
                }),
            ),
            (
                "macos.json",
                serde_json::json!({
                    "version": 1,
                    "platform": "darwin",
                    "ownerPid": std::process::id(),
                    "settings": {"Wi-Fi": {"http": {"enabled": true, "server": "", "port": "0"}}}
                }),
            ),
        ];
        for (name, value) in cases {
            let path = dir.join(name);
            std::fs::write(&path, serde_json::to_vec(&value).expect("序列化无效备份"))
                .expect("写入无效备份");
            let manager = SystemProxyManager::new(Platform::Other, path.clone());
            let status = manager.status();
            assert!(status.enabled, "{name}");
            assert!(status.stale, "{name}");
            assert!(
                matches!(
                    manager.read_backup_state().expect("读取隔离状态"),
                    BackupState::Corrupt(_)
                ),
                "{name}"
            );
            let record: Quarantine =
                serde_json::from_str(&std::fs::read_to_string(&path).expect("读取隔离记录"))
                    .expect("解析隔离记录");
            assert_eq!(record.kind, "corrupt");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ignores_backup_from_another_platform() {
        let dir =
            std::env::temp_dir().join(format!("vpn-cc-proxy-platform-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let path = dir.join("system-proxy-backup.json");
        let backup = Backup {
            version: 1,
            platform: "other-platform".to_string(),
            owner_pid: std::process::id(),
            owner_process_start: process_start_id(std::process::id()),
            settings: serde_json::json!({}),
        };
        std::fs::write(&path, serde_json::to_string(&backup).expect("序列化备份"))
            .expect("写入备份");
        let manager = SystemProxyManager::new(Platform::Macos, path.clone());
        manager.disable().await.expect("跨平台备份应被忽略");
        assert!(!manager.status().enabled);
        assert!(path.is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn keeps_corrupt_backup_quarantined_across_restarts() {
        let stamp = chrono::Local::now().format("%Y%m%d%H%M%S%.6f");
        let dir = std::env::temp_dir().join(format!("vpn-cc-proxy-corrupt-{stamp}"));
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let path = dir.join("system-proxy-backup.json");
        std::fs::write(&path, "{broken backup").expect("写入损坏备份");

        let first = SystemProxyManager::new(Platform::Other, path.clone());
        let status = first.status();
        assert!(status.enabled);
        assert!(status.stale);

        let record: Quarantine =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("读取隔离记录"))
                .expect("解析隔离记录");
        assert_eq!(record.kind, "corrupt");
        assert_eq!(
            std::fs::read_to_string(&record.quarantined_path).expect("读取隔离备份"),
            "{broken backup"
        );

        let restarted = SystemProxyManager::new(Platform::Other, path.clone());
        let status = restarted.status();
        assert!(status.enabled);
        assert!(status.stale);
        let error = restarted
            .enable(7890, None)
            .await
            .expect_err("损坏备份应拒绝启用");
        assert!(error.message.contains("隔离"), "{}", error.message);
        let error = restarted.recover().await.expect_err("损坏备份应拒绝还原");
        assert!(error.message.contains("隔离"), "{}", error.message);
        assert_eq!(
            std::fs::read_dir(&dir)
                .expect("读取临时目录")
                .filter(|entry| {
                    entry
                        .as_ref()
                        .ok()
                        .and_then(|entry| {
                            entry
                                .file_name()
                                .to_string_lossy()
                                .contains(".corrupt-")
                                .then_some(())
                        })
                        .is_some()
                })
                .count(),
            1
        );
        assert!(!first.operation_lock_path().exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn isolation_rereads_backup_after_acquiring_lock() {
        let stamp = chrono::Local::now().format("%Y%m%d%H%M%S%.6f");
        let dir = std::env::temp_dir().join(format!("vpn-cc-proxy-reread-{stamp}"));
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let path = dir.join("system-proxy-backup.json");
        std::fs::write(&path, "{broken backup").expect("写入损坏备份");
        let manager = SystemProxyManager::new(Platform::Other, path.clone());

        let valid = Backup {
            version: 1,
            platform: Platform::Other.as_str().to_string(),
            owner_pid: std::process::id(),
            owner_process_start: process_start_id(std::process::id()),
            settings: serde_json::json!({"mode": "manual"}),
        };
        let valid_text = serde_json::to_string(&valid).expect("序列化有效备份");
        std::fs::write(&path, &valid_text).expect("模拟另一进程写入有效备份");

        let state = manager
            .isolate_damaged_backup("{broken backup".to_string())
            .expect("执行隔离重读");
        assert!(matches!(state, RawBackupState::Valid(_)));
        assert_eq!(
            std::fs::read_to_string(&path).expect("读取有效备份"),
            valid_text
        );
        assert_eq!(
            std::fs::read_dir(&dir)
                .expect("读取临时目录")
                .filter(|entry| {
                    entry
                        .as_ref()
                        .ok()
                        .and_then(|entry| {
                            entry
                                .file_name()
                                .to_string_lossy()
                                .contains(".corrupt-")
                                .then_some(())
                        })
                        .is_some()
                })
                .count(),
            0
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_defers_quarantine_while_operation_lock_is_busy() {
        let stamp = chrono::Local::now().format("%Y%m%d%H%M%S%.6f");
        let dir = std::env::temp_dir().join(format!("vpn-cc-proxy-busy-{stamp}"));
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let path = dir.join("system-proxy-backup.json");
        std::fs::write(&path, "{broken backup").expect("写入损坏备份");
        let manager = SystemProxyManager::new(Platform::Other, path.clone());
        let lock = manager
            .try_acquire_operation_lock_sync()
            .expect("获取测试锁")
            .expect("测试锁应可用");

        let status = manager.status();
        assert!(status.enabled);
        assert!(status.stale);
        assert_eq!(
            std::fs::read_to_string(&path).expect("读取未隔离备份"),
            "{broken backup"
        );

        drop(lock);
        let status = manager.status();
        assert!(status.enabled);
        assert!(status.stale);
        let record: Quarantine =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("读取隔离记录"))
                .expect("解析隔离记录");
        assert_eq!(record.kind, "corrupt");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn process_start_id_uses_daemon_identity() {
        assert_eq!(process_start_id(0), None);
        assert!(process_start_id(std::process::id()).is_some());
    }

    #[test]
    fn operation_lock_uses_process_identity_and_reclaims_reused_pid() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-proxy-lock-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let manager = SystemProxyManager::new(Platform::Other, dir.join("backup.json"));
        let lock = manager
            .try_acquire_operation_lock_sync()
            .expect("获取操作锁")
            .expect("操作锁可用");
        let raw = std::fs::read_to_string(manager.operation_lock_path()).unwrap();
        let owner: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(owner["pid"], std::process::id());
        assert!(owner.get("processStart").is_some());
        drop(lock);
        let mut reused = owner.clone();
        reused["processStart"] = serde_json::json!("previous-instance");
        std::fs::write(manager.operation_lock_path(), reused.to_string()).unwrap();
        let lock = manager
            .try_acquire_operation_lock_sync()
            .expect("回收复用 PID 锁")
            .expect("新操作锁可用");
        drop(lock);
        assert!(!manager.operation_lock_path().exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn json_identity_accepts_live_unmanaged_owner() {
        let Some(process) = crate::daemon::test_support::spawn_unmanaged_process() else {
            return;
        };
        assert!(!is_managed_owner(process.pid));
        let dir =
            std::env::temp_dir().join(format!("vpn-cc-proxy-json-owner-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let manager = SystemProxyManager::new(Platform::Other, dir.join("backup.json"));
        let lock_path = manager.operation_lock_path();
        std::fs::write(&lock_path, "{}").expect("创建操作锁文件");
        assert!(SystemProxyManager::operation_lock_json_owner_is_live(
            &lock_path,
            process.pid,
            Some(&process.process_start)
        ));
        assert!(!SystemProxyManager::operation_lock_json_owner_is_live(
            &lock_path,
            process.pid,
            Some("previous-instance")
        ));
        assert!(!SystemProxyManager::operation_lock_json_owner_is_live(
            &lock_path,
            process.pid,
            None
        ));
        assert!(SystemProxyManager::operation_lock_json_owner_is_live(
            &lock_path,
            std::process::id(),
            None
        ));
        std::fs::write(
            &lock_path,
            serde_json::json!({
                "pid": process.pid,
                "processStart": process.process_start.clone(),
            })
            .to_string(),
        )
        .expect("写入非受管进程操作锁");
        assert!(!SystemProxyManager::operation_lock_is_stale(
            &lock_path,
            &std::fs::read_to_string(&lock_path).unwrap()
        ));
        assert!(manager
            .try_acquire_operation_lock_sync()
            .expect("检查操作锁")
            .is_none());

        let backup = Backup {
            version: BACKUP_VERSION,
            platform: Platform::Other.as_str().to_string(),
            owner_pid: process.pid,
            owner_process_start: Some(process.process_start.clone()),
            settings: serde_json::json!({}),
        };
        assert!(backup_owner_is_live(&backup));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn owner_identity_requires_matching_start_id() {
        assert!(owner_identity_matches(Some("linux:100"), Some("linux:100")));
        assert!(!owner_identity_matches(
            Some("linux:100"),
            Some("linux:200")
        ));
        assert!(!owner_identity_matches(None, Some("linux:100")));
        assert!(!owner_identity_matches(Some(""), Some("")));
        assert!(!owner_identity_matches(Some("linux:100"), None));
    }

    #[test]
    fn legacy_backup_without_owner_start_uses_managed_process_fallback() {
        let backup: Backup = serde_json::from_value(serde_json::json!({
            "version": 1,
            "platform": "other",
            "ownerPid": std::process::id(),
            "settings": {"mode": "manual"}
        }))
        .expect("旧备份应可反序列化");
        assert_eq!(backup.owner_pid, std::process::id());
        assert_eq!(backup.owner_process_start, None);
        assert!(!backup.owned_by_current(process_start_id(std::process::id()).as_deref()));
        assert!(backup_owner_is_live(&backup));

        let encoded = serde_json::to_value(Backup {
            version: 1,
            platform: backup.platform.clone(),
            owner_pid: std::process::id(),
            owner_process_start: Some("linux:100".to_string()),
            settings: serde_json::json!({}),
        })
        .expect("序列化备份");
        assert_eq!(
            encoded
                .get("ownerProcessStart")
                .and_then(|value| value.as_str()),
            Some("linux:100")
        );
    }

    #[test]
    fn owner_liveness_rejects_reused_pid_and_falls_back_for_missing_start() {
        let pid = std::process::id();
        let mut backup = Backup {
            version: 1,
            platform: Platform::current().as_str().to_string(),
            owner_pid: pid,
            owner_process_start: process_start_id(pid),
            settings: serde_json::json!({}),
        };
        assert!(backup_owner_is_live(&backup));
        assert!(backup.owned_by_current(backup.owner_process_start.as_deref()));

        backup.owner_process_start = Some("reused-pid:start".to_string());
        assert!(!backup_owner_is_live(&backup));
        assert!(!backup.owned_by_current(process_start_id(pid).as_deref()));

        backup.owner_process_start = None;
        assert!(backup_owner_is_live(&backup));
    }

    #[tokio::test]
    async fn recover_restores_stale_and_legacy_backups() {
        for (label, owner_start) in [("legacy", None), ("reused", Some("reused-pid:start"))] {
            let dir = std::env::temp_dir().join(format!(
                "vpn-cc-proxy-recover-{label}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("创建临时目录");
            let path = dir.join("system-proxy-backup.json");
            let owner_pid = if owner_start.is_none() {
                999_999
            } else {
                std::process::id()
            };
            let mut value = serde_json::json!({
                "version": 1,
                "platform": Platform::Other.as_str(),
                "ownerPid": owner_pid,
                "settings": {}
            });
            if let Some(start) = owner_start {
                value["ownerProcessStart"] = serde_json::json!(start);
            }
            std::fs::write(&path, serde_json::to_string(&value).expect("序列化备份"))
                .expect("写入备份");
            let manager = SystemProxyManager::new(Platform::Other, path.clone());
            let status = manager.status();
            assert!(status.enabled);
            assert!(status.stale);
            manager
                .recover()
                .await
                .expect("旧备份或 PID 复用备份应可恢复");
            assert!(!path.exists());
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn force_kill_requires_matching_start_identity() {
        assert!(should_force_kill(Some("100"), Some("100")));
        assert!(!should_force_kill(Some("100"), Some("200")));
        assert!(!should_force_kill(Some("100"), None));
        assert!(!should_force_kill(None, Some("100")));
        assert!(!should_force_kill(None, None));
    }

    #[test]
    fn detects_zombie_ps_stat() {
        assert!(ps_stat_is_zombie("Z"));
        assert!(ps_stat_is_zombie("Z+"));
        assert!(ps_stat_is_zombie(" ZN"));
        assert!(ps_stat_is_zombie("X"));
        assert!(!ps_stat_is_zombie("S+"));
        assert!(!ps_stat_is_zombie("R"));
        assert!(!ps_stat_is_zombie(""));
    }
}
