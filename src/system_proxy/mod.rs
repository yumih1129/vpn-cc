pub mod linux;
pub mod macos;
pub mod windows;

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

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Backup {
    version: u32,
    platform: String,
    owner_pid: u32,
    settings: serde_json::Value,
}

pub struct SystemProxyManager {
    platform: Platform,
    backup_path: PathBuf,
    enabled: AtomicBool,
}

impl SystemProxyManager {
    pub fn new(platform: Platform, backup_path: PathBuf) -> Self {
        Self {
            platform,
            backup_path,
            enabled: AtomicBool::new(false),
        }
    }

    pub fn platform(&self) -> Platform {
        self.platform
    }

    pub fn status(&self) -> SystemProxyStatus {
        let backup = match self.read_backup() {
            Ok(Some(backup)) if backup.platform == self.platform.as_str() => Some(backup),
            _ => None,
        };
        let has_backup = backup.is_some();
        let owner_pid = backup.as_ref().map(|item| item.owner_pid).unwrap_or(0);
        let owner_live = backup
            .as_ref()
            .map(|item| process_is_running(item.owner_pid))
            .unwrap_or(false);
        SystemProxyStatus {
            enabled: self.enabled.load(Ordering::SeqCst) || has_backup,
            supported: platform_supported(self.platform),
            platform: self.platform.as_str().to_string(),
            automatic: true,
            stale: has_backup && !owner_live && owner_pid != std::process::id(),
        }
    }

    fn read_backup(&self) -> AppResult<Option<Backup>> {
        match std::fs::read_to_string(&self.backup_path) {
            Ok(content) => match serde_json::from_str(&content) {
                Ok(backup) => Ok(Some(backup)),
                Err(_) => {
                    let stamp = chrono::Local::now().format("%Y%m%d%H%M%S");
                    let mut name = self.backup_path.as_os_str().to_os_string();
                    name.push(format!(".corrupt-{stamp}"));
                    let corrupt = PathBuf::from(name);
                    let _ = std::fs::rename(&self.backup_path, &corrupt);
                    eprintln!(
                        "[vpn-cc] 系统代理备份文件损坏，已隔离为 {}，按无备份继续",
                        corrupt.display()
                    );
                    Ok(None)
                }
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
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
        if self.enabled.load(Ordering::SeqCst) {
            return Ok(());
        }
        let mut backup = self.read_backup()?;
        let fresh = match &backup {
            None => true,
            Some(existing) if existing.platform != self.platform.as_str() => {
                let _ = std::fs::remove_file(&self.backup_path);
                backup = None;
                true
            }
            Some(existing)
                if existing.owner_pid != std::process::id()
                    && process_is_running(existing.owner_pid) =>
            {
                return Err(AppError::conflict(
                    "另一个 vpn-cc 进程正在接管系统代理，请先停止该进程".to_string(),
                ));
            }
            Some(existing) if existing.owner_pid != std::process::id() => {
                let adopted = Backup {
                    version: existing.version,
                    platform: existing.platform.clone(),
                    owner_pid: std::process::id(),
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
                version: 1,
                platform: self.platform.as_str().to_string(),
                owner_pid: std::process::id(),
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
            Err(error) => {
                match self.apply_restore(&backup.settings).await {
                    Ok(()) => {
                        if fresh {
                            let _ = std::fs::remove_file(&self.backup_path);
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
                }
            }
        }
    }

    pub async fn disable(&self) -> AppResult<()> {
        if let Some(backup) = self.read_backup()? {
            if backup.owner_pid != std::process::id() && process_is_running(backup.owner_pid) {
                return Err(AppError::conflict(format!(
                    "系统代理由另一个 vpn-cc 进程（PID {}）接管，需由该进程退出或重新启动 vpn-cc 还原",
                    backup.owner_pid
                )));
            }
            self.apply_restore(&backup.settings).await?;
        }
        match std::fs::remove_file(&self.backup_path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        self.enabled.store(false, Ordering::SeqCst);
        Ok(())
    }

    pub async fn recover(&self) -> AppResult<()> {
        let Some(backup) = self.read_backup()? else {
            return Ok(());
        };
        if backup.platform != self.platform.as_str() {
            return Ok(());
        }
        if process_is_running(backup.owner_pid) && backup.owner_pid != std::process::id() {
            return Ok(());
        }
        self.disable().await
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
    Some(crate::paths::simplify_path(std::path::PathBuf::from(
        text,
    )))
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

pub fn terminate_process(pid: u32) {
    if cfg!(windows) {
        windows_terminate(pid);
        return;
    }
    kill_signal(pid, "-TERM");
    for _ in 0..10 {
        if !process_is_running(pid) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    kill_signal(pid, "-KILL");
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

pub(super) async fn run_command(program: &str, args: &[&str]) -> AppResult<String> {
    let mut command = tokio::process::Command::new(program);
    command.args(args);
    #[cfg(unix)]
    command.env("LC_ALL", "C");
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let output = tokio::time::timeout(Duration::from_secs(15), command.output())
        .await
        .map_err(|_| AppError::internal(format!("执行 {program} 超时（15 秒）")))?
        .map_err(|error| AppError::internal(format!("无法执行 {program}：{error}")))?;
    if !output.status.success() {
        let stderr = crate::console::decode_output(&output.stderr)
            .trim()
            .to_string();
        return Err(AppError::internal(format!("{program} 执行失败：{stderr}")));
    }
    Ok(crate::console::decode_output(&output.stdout)
        .trim()
        .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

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
