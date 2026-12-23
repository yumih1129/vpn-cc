use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use serde::{Deserialize, Serialize};

use crate::config::mihomo::{restrict_dir, restrict_file};
use crate::config::{
    default_rules, normalize_dns_servers, normalize_rules, public_proxy, validate_port, DnsOptions,
    Proxy, ProxyMode, PublicNode, SkippedNode,
};
use crate::core::CoreKind;
use crate::error::{AppError, AppResult};
use crate::subscription::SubResult;

pub fn now_iso() -> String {
    chrono::Local::now()
        .format("%Y-%m-%dT%H:%M:%S%.3f%:z")
        .to_string()
}

pub const REFRESH_MINUTE_OPTIONS: [u32; 3] = [15, 30, 60];
pub const DEFAULT_REFRESH_MINUTES: u32 = 30;
pub const DEFAULT_XRAY_CONN_MINUTES: u32 = 5;
pub const MAX_XRAY_CONN_MINUTES: u32 = 60;
pub const SETTINGS_VERSION: u32 = 2;

pub fn refresh_period_label(minutes: u32) -> String {
    if minutes >= 60 && minutes % 60 == 0 {
        format!("{} 小时", minutes / 60)
    } else {
        format!("{minutes} 分钟")
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    pub version: u32,
    pub subscription_url: String,
    pub updated_at: Option<String>,
    pub proxies: Vec<Proxy>,
    pub selected_node: String,
    pub mixed_port: u16,
    pub proxy_mode: ProxyMode,
    pub rules: Vec<String>,
    pub block_ads: bool,
    pub ipv6: bool,
    pub dns: DnsOptions,
    pub lan_share: bool,
    pub skipped: Vec<SkippedNode>,
    pub core_type: CoreKind,
    pub refresh_minutes: u32,
    pub xray_conn_minutes: u32,
    pub mirrors: Vec<String>,
    pub mirror_mode: crate::install::MirrorMode,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            version: SETTINGS_VERSION,
            subscription_url: String::new(),
            updated_at: None,
            proxies: Vec::new(),
            selected_node: String::new(),
            mixed_port: crate::paths::default_mixed_port(),
            proxy_mode: ProxyMode::Global,
            rules: default_rules(),
            block_ads: false,
            ipv6: false,
            dns: DnsOptions::default(),
            lan_share: false,
            skipped: Vec::new(),
            core_type: CoreKind::default(),
            refresh_minutes: DEFAULT_REFRESH_MINUTES,
            xray_conn_minutes: DEFAULT_XRAY_CONN_MINUTES,
            mirrors: crate::install::default_mirrors(),
            mirror_mode: crate::install::MirrorMode::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionSummary {
    pub configured: bool,
    pub origin: Option<String>,
    pub updated_at: Option<String>,
    pub skipped: Vec<SkippedNode>,
}

pub struct Store {
    settings: Settings,
    file_path: PathBuf,
    warning: Option<String>,
    saved_digest: std::sync::Mutex<Option<[u8; 32]>>,
    existed_on_disk: std::sync::atomic::AtomicBool,
}

fn digest_bytes(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&Sha256::digest(bytes));
    digest
}

pub fn backup_path_for(file_path: &Path) -> PathBuf {
    let mut name = file_path.as_os_str().to_os_string();
    name.push(".bak");
    PathBuf::from(name)
}

impl Store {
    pub fn load(root_dir: Option<&Path>, external_dir: Option<&Path>) -> AppResult<Self> {
        let legacy_path = root_dir
            .map(|root| root.join("data").join("settings.json"))
            .unwrap_or_default();
        let file_path = match external_dir {
            Some(dir) => dir.join("settings.json"),
            None => legacy_path.clone(),
        };
        let mut store = Self {
            settings: Settings::default(),
            file_path: file_path.clone(),
            warning: None,
            saved_digest: std::sync::Mutex::new(None),
            existed_on_disk: std::sync::atomic::AtomicBool::new(false),
        };
        if file_path != legacy_path
            && !legacy_path.as_os_str().is_empty()
            && legacy_path.is_file()
            && !file_path.is_file()
        {
            if let Some(parent) = file_path.parent() {
                fs::create_dir_all(parent).map_err(|_| {
                    AppError::internal("无法创建数据目录，请检查路径权限".to_string())
                })?;
                restrict_dir(parent);
            }
            let content = fs::read_to_string(&legacy_path)
                .map_err(|error| AppError::internal(format!("迁移旧设置文件失败：{error}")))?;
            atomic_write_text(&file_path, &content, true)
                .map_err(|error| AppError::internal(format!("迁移旧设置文件失败：{}", error.message)))?;
        }
        store.read()?;
        Ok(store)
    }

    pub fn take_warning(&mut self) -> Option<String> {
        self.warning.take()
    }

    pub fn in_directory(dir: &Path) -> AppResult<Self> {
        Self::load(None, Some(dir))
    }

    fn read(&mut self) -> AppResult<()> {
        let content = match fs::read_to_string(&self.file_path) {
            Ok(content) => content,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.settings = Settings::default();
                if let Ok(mut digest) = self.saved_digest.lock() {
                    *digest = None;
                }
                self.existed_on_disk
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        let parsed: Settings = match serde_json::from_str(&content) {
            Ok(parsed) => parsed,
            Err(_) => {
                let corrupt = self.corrupt_path();
                let _ = fs::rename(&self.file_path, &corrupt);
                let backup_path = backup_path_for(&self.file_path);
                let recovered = fs::read_to_string(&backup_path)
                    .ok()
                    .and_then(|body| serde_json::from_str::<Settings>(&body).ok());
                self.warning = Some(match recovered {
                    Some(settings) => {
                        self.settings = settings;
                        format!(
                            "本地设置文件已损坏，已隔离为 {} 并从备份恢复：{}",
                            corrupt.display(),
                            backup_path.display()
                        )
                    }
                    None => {
                        self.settings = Settings::default();
                        format!(
                            "本地设置文件已损坏，已隔离为 {} 并重置为默认设置",
                            corrupt.display()
                        )
                    }
                });
                self.settings.version = SETTINGS_VERSION;
                if let Ok(mut digest) = self.saved_digest.lock() {
                    *digest = None;
                }
                self.existed_on_disk.store(
                    self.file_path.is_file(),
                    std::sync::atomic::Ordering::SeqCst,
                );
                let _ = self.save();
                return Ok(());
            }
        };
        let mut settings = parsed;
        if settings.rules.is_empty() {
            settings.rules = default_rules();
        }
        if settings.mixed_port == 0 {
            settings.mixed_port = crate::paths::default_mixed_port();
        }
        if !REFRESH_MINUTE_OPTIONS.contains(&settings.refresh_minutes) {
            settings.refresh_minutes = DEFAULT_REFRESH_MINUTES;
        }
        if settings.xray_conn_minutes == 0 || settings.xray_conn_minutes > MAX_XRAY_CONN_MINUTES {
            settings.xray_conn_minutes = DEFAULT_XRAY_CONN_MINUTES;
        }
        let mut migrated = false;
        if crate::install::is_prior_default_mirrors(&settings.mirrors) {
            settings.mirrors = crate::install::default_mirrors();
            migrated = true;
        }
        const LEGACY_DEFAULT_RULES: [&str; 13] = [
            "GEOSITE,private,DIRECT",
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
            "IP-CIDR6,::1/128,DIRECT,no-resolve",
            "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
            "GEOSITE,apple-cn,DIRECT",
            "GEOSITE,google-cn,DIRECT",
            "GEOSITE,cn,DIRECT",
            "GEOIP,CN,DIRECT",
            "MATCH,PROXY",
        ];
        if settings
            .rules
            .iter()
            .map(String::as_str)
            .eq(LEGACY_DEFAULT_RULES.iter().copied())
        {
            settings.rules = default_rules();
            migrated = true;
        }
        if settings.version < SETTINGS_VERSION {
            if settings.version < 2 && settings.refresh_minutes == 60 {
                settings.refresh_minutes = DEFAULT_REFRESH_MINUTES;
            }
            settings.version = SETTINGS_VERSION;
            migrated = true;
        } else if settings.version > SETTINGS_VERSION {
            self.warning = Some(format!(
                "设置文件版本（{}）高于当前程序支持的版本（{}），已按兼容模式读取",
                settings.version, SETTINGS_VERSION
            ));
        }
        self.settings = settings;
        self.existed_on_disk
            .store(true, std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut digest) = self.saved_digest.lock() {
            *digest = Some(digest_bytes(content.as_bytes()));
        }
        if migrated {
            self.save()?;
        }
        Ok(())
    }

    pub fn reload(&mut self) -> AppResult<()> {
        self.read()
    }

    pub fn settings_digest(&self) -> Option<[u8; 32]> {
        use sha2::{Digest, Sha256};

        let body = json_body(&self.settings).ok()?;
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&Sha256::digest(body.as_bytes()));
        Some(digest)
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    pub fn file_path(&self) -> &Path {
        &self.file_path
    }

    pub fn save(&self) -> AppResult<()> {
        let _lock = SaveLock::acquire(&self.file_path)?;
        let existed = self
            .existed_on_disk
            .load(std::sync::atomic::Ordering::SeqCst);
        if !existed && self.file_path.is_file() {
            return Err(AppError::conflict(
                "设置文件已被其他进程创建或修改，请先刷新后重试",
            ));
        }
        if existed && self.file_path.is_file() {
            let disk = fs::read(&self.file_path).unwrap_or_default();
            let disk_digest = digest_bytes(&disk);
            let base = self
                .saved_digest
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(base) = *base {
                if base != disk_digest {
                    return Err(AppError::conflict(
                        "设置文件已被其他进程修改，请先刷新后重试",
                    ));
                }
            }
            drop(base);
            let _ = fs::copy(&self.file_path, backup_path_for(&self.file_path));
        }
        let body = json_body(&self.settings)?;
        atomic_write_text(&self.file_path, &body, true)?;
        self.existed_on_disk
            .store(true, std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut digest) = self.saved_digest.lock() {
            *digest = Some(digest_bytes(body.as_bytes()));
        }
        Ok(())
    }

    fn corrupt_path(&self) -> PathBuf {
        let stamp = chrono::Local::now().format("%Y%m%d%H%M%S%.3f");
        let mut name = self.file_path.as_os_str().to_os_string();
        name.push(format!(".corrupt-{stamp}"));
        PathBuf::from(name)
    }

    pub fn set_subscription(&mut self, url: &str, result: &SubResult) -> AppResult<()> {
        self.settings.subscription_url = url.to_string();
        self.settings.updated_at = Some(now_iso());
        self.settings.proxies = result.proxies.clone();
        self.settings.skipped = result.skipped.clone();
        if !result
            .proxies
            .iter()
            .any(|proxy| proxy.name == self.settings.selected_node)
        {
            self.settings.selected_node = result
                .proxies
                .first()
                .map(|proxy| proxy.name.clone())
                .unwrap_or_default();
        }
        self.save()
    }

    pub fn set_selected_node(&mut self, name: &str) -> AppResult<()> {
        self.settings.selected_node = name.to_string();
        self.save()
    }

    pub fn set_proxy_mode(&mut self, mode: ProxyMode) -> AppResult<()> {
        self.settings.proxy_mode = mode;
        self.save()
    }

    pub fn set_mixed_port(&mut self, port: u16) -> AppResult<()> {
        validate_port(port as u32, "监听端口")?;
        self.settings.mixed_port = port;
        self.save()
    }

    pub fn set_rules(&mut self, raw: &[String]) -> AppResult<Vec<String>> {
        let rules = normalize_rules(raw)?;
        self.settings.rules = rules.clone();
        self.save()?;
        Ok(rules)
    }

    pub fn reset_rules(&mut self) -> AppResult<Vec<String>> {
        self.settings.rules = default_rules();
        self.save()?;
        Ok(self.settings.rules.clone())
    }

    pub fn set_block_ads(&mut self, enabled: bool) -> AppResult<()> {
        self.settings.block_ads = enabled;
        self.save()
    }

    pub fn set_ipv6(&mut self, enabled: bool) -> AppResult<()> {
        self.settings.ipv6 = enabled;
        self.save()
    }

    pub fn set_dns(&mut self, dns: DnsOptions) -> AppResult<DnsOptions> {
        let normalized = DnsOptions {
            enabled: dns.enabled,
            domestic: normalize_dns_servers(&dns.domestic)?,
            foreign: normalize_dns_servers(&dns.foreign)?,
        };
        self.settings.dns = normalized.clone();
        self.save()?;
        Ok(normalized)
    }

    pub fn set_lan_share(&mut self, enabled: bool) -> AppResult<()> {
        self.settings.lan_share = enabled;
        self.save()
    }

    pub fn set_core_kind(&mut self, kind: CoreKind) -> AppResult<()> {
        self.settings.core_type = kind;
        self.save()
    }

    pub fn set_refresh_minutes(&mut self, minutes: u32) -> AppResult<()> {
        if !REFRESH_MINUTE_OPTIONS.contains(&minutes) {
            return Err(AppError::conflict(
                "刷新周期仅支持 15 / 30 / 60 分钟".to_string(),
            ));
        }
        self.settings.refresh_minutes = minutes;
        self.save()
    }

    pub fn set_xray_conn_minutes(&mut self, minutes: u32) -> AppResult<()> {
        if minutes == 0 || minutes > MAX_XRAY_CONN_MINUTES {
            return Err(AppError::conflict(format!(
                "Xray 连接保留时间仅支持 1–{} 分钟",
                MAX_XRAY_CONN_MINUTES
            )));
        }
        self.settings.xray_conn_minutes = minutes;
        self.save()
    }

    pub fn set_mirrors(&mut self, mirrors: &[String]) -> AppResult<Vec<String>> {
        let mut normalized: Vec<String> = Vec::new();
        for raw in mirrors {
            let prefix =
                crate::install::normalize_mirror_prefix(raw).map_err(AppError::conflict)?;
            if !normalized.iter().any(|item| item == &prefix) {
                normalized.push(prefix);
            }
        }
        if normalized.len() > crate::install::MAX_MIRRORS {
            return Err(AppError::conflict(format!(
                "自定义 CDN 镜像最多 {} 条",
                crate::install::MAX_MIRRORS
            )));
        }
        self.settings.mirrors = normalized.clone();
        self.save()?;
        Ok(normalized)
    }

    pub fn set_mirror_mode(&mut self, mode: crate::install::MirrorMode) -> AppResult<()> {
        self.settings.mirror_mode = mode;
        self.save()
    }

    pub fn summary(&self) -> SubscriptionSummary {
        let mut origin = None;
        if !self.settings.subscription_url.is_empty() {
            origin = Some(
                url::Url::parse(&self.settings.subscription_url)
                    .map(|parsed| parsed.origin().ascii_serialization())
                    .unwrap_or_else(|_| "已保存订阅".to_string()),
            );
        }
        SubscriptionSummary {
            configured: !self.settings.subscription_url.is_empty(),
            origin,
            updated_at: self.settings.updated_at.clone(),
            skipped: self.settings.skipped.clone(),
        }
    }

    pub fn public_nodes(&self) -> Vec<PublicNode> {
        self.settings
            .proxies
            .iter()
            .map(|proxy| public_proxy(proxy, &self.settings.selected_node))
            .collect()
    }
}

pub fn lock_store(store: &Mutex<Store>) -> MutexGuard<'_, Store> {
    store
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

static TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn temp_path_for(target: &Path) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut name = target.as_os_str().to_os_string();
    name.push(format!(".{}.{seq}.tmp", std::process::id()));
    PathBuf::from(name)
}

pub fn replace_file(temporary: &Path, target: &Path) -> AppResult<()> {
    if let Err(error) = fs::rename(temporary, target) {
        if !cfg!(windows) {
            let _ = fs::remove_file(temporary);
            return Err(error.into());
        }
    } else {
        return Ok(());
    }
    let backup = temp_path_for(target);
    let had_target = fs::rename(target, &backup).is_ok();
    match fs::rename(temporary, target) {
        Ok(()) => {
            if had_target {
                let _ = fs::remove_file(&backup);
            }
            Ok(())
        }
        Err(error) => {
            if had_target {
                let _ = fs::rename(&backup, target);
            }
            let _ = fs::remove_file(temporary);
            Err(error.into())
        }
    }
}

pub fn atomic_write_text(file_path: &Path, body: &str, private: bool) -> AppResult<()> {
    use std::io::Write;
    if let Some(parent) = file_path.parent() {
        fs::create_dir_all(parent)?;
        restrict_dir(parent);
    }
    let temporary = temp_path_for(file_path);
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temporary)?;
        file.write_all(body.as_bytes())?;
        file.sync_all()?;
    }
    if private {
        #[cfg(not(windows))]
        restrict_file(&temporary);
    }
    replace_file(&temporary, file_path)?;
    if private {
        #[cfg(windows)]
        restrict_file(file_path);
    }
    #[cfg(unix)]
    if let Some(parent) = file_path.parent() {
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

struct SaveLock {
    path: PathBuf,
}

impl SaveLock {
    fn acquire(target: &Path) -> AppResult<Self> {
        let mut name = target.as_os_str().to_os_string();
        name.push(".lock");
        let path = PathBuf::from(name);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut attempt = 0u32;
        loop {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(mut file) => {
                    use std::io::Write;
                    let _ = file.write_all(std::process::id().to_string().as_bytes());
                    let _ = file.sync_all();
                    drop(file);
                    return Ok(Self { path });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    attempt = attempt.saturating_add(1);
                    let check_holder = attempt == 1 || attempt % 25 == 0;
                    let holder = fs::read_to_string(&path)
                        .ok()
                        .and_then(|text| text.trim().parse::<u32>().ok());
                    let stale = match holder {
                        Some(pid) if pid != std::process::id() && check_holder => {
                            !crate::system_proxy::process_is_running(pid)
                        }
                        Some(pid) if pid != std::process::id() => false,
                        _ => fs::metadata(&path)
                            .ok()
                            .and_then(|meta| meta.modified().ok())
                            .and_then(|time| time.elapsed().ok())
                            .is_some_and(|elapsed| {
                                elapsed > std::time::Duration::from_secs(30)
                            }),
                    };
                    if stale {
                        let _ = fs::remove_file(&path);
                        continue;
                    }
                    if std::time::Instant::now() >= deadline {
                        return Err(AppError::conflict(
                            "设置文件正被其他 vpn-cc 进程写入，请稍后重试",
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}

impl Drop for SaveLock {
    fn drop(&mut self) {
        let mine = std::process::id().to_string();
        let current = fs::read_to_string(&self.path).unwrap_or_default();
        if current.trim() == mine {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn json_body<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    let mut body = serde_json::to_string_pretty(value)?;
    body.push('\n');
    Ok(body)
}

pub fn atomic_write_json<T: Serialize>(file_path: &Path, value: &T) -> AppResult<()> {
    let body = json_body(value)?;
    atomic_write_text(file_path, &body, true)
}
