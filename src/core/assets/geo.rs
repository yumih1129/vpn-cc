use std::collections::HashMap;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use futures_util::stream::{FuturesUnordered, StreamExt};
use tokio::sync::{Mutex, Notify};

use crate::config::mmdb::{Mmdb, MmdbKind};
use crate::core::asset;
use crate::core::kind::CoreKind;
use crate::error::{AppError, AppResult};
use crate::install::{
    mirror_direct, mirror_label, mirror_mode, mirror_prefixes, usable_line, DownloadProgress,
    MirrorMode, UploadFile,
};

use crate::core::MihomoCore;

pub const GEOSITE_FILE: &str = "GeoSite.dat";
pub const MMDB_FILE: &str = "Country.mmdb";
pub const GEOIP_FILE: &str = "geoip.dat";
pub const GEOIP_META_FILE: &str = "geoip.metadb";
pub const ASN_FILE: &str = "ASN.mmdb";
pub const XRAY_ASSET_DIR: &str = "xray-assets";
const READY_SUFFIX: &str = ".ready";
const LOG_INTERVAL: Duration = Duration::from_secs(10);
const PROGRESS_INTERVAL: Duration = Duration::from_millis(200);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(1800);
const STALL_TIMEOUT: Duration = Duration::from_secs(30);
const GEO_CDN_PATH: &str = "gh/MetaCubeX/meta-rules-dat@release";
const GEO_CDN_HOSTS: [&str; 5] = [
    "fastly.jsdelivr.net",
    "jsd.onmicrosoft.cn",
    "jsdelivr.b-cdn.net",
    "gcore.jsdelivr.net",
    "testingcf.jsdelivr.net",
];
const GEO_RELEASE_BASE: &str =
    "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest";
const MIN_GEO_BYTES: u64 = 1024 * 1024;
const MAX_GEO_BYTES: u64 = 100 * 1024 * 1024;
const GEO_LOCK_STALE_AGE: Duration = Duration::from_secs(30);
const PROCESS_CHECK_INTERVAL: Duration = Duration::from_secs(5);
const OFFICIAL_DIGEST_TIMEOUT: Duration = Duration::from_secs(12);
const MAX_DIGEST_RESPONSE_BYTES: u64 = 1024 * 1024;

static PREPARE_LOCK: Mutex<()> = Mutex::const_new(());
static PREPARE_GENERATION: AtomicU64 = AtomicU64::new(0);
static PREPARE_WAKE: Notify = Notify::const_new();
static PREPARE_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
static PREPARE_PROGRESS: std::sync::OnceLock<std::sync::Mutex<Option<PrepareProgress>>> =
    std::sync::OnceLock::new();

#[derive(Clone, Debug)]
pub struct PrepareProgress {
    pub percent: Option<u8>,
    pub speed: Option<String>,
    pub message: String,
}

fn prepare_progress_slot() -> &'static std::sync::Mutex<Option<PrepareProgress>> {
    PREPARE_PROGRESS.get_or_init(|| std::sync::Mutex::new(None))
}

fn set_prepare_progress(progress: Option<PrepareProgress>) {
    if let Ok(mut guard) = prepare_progress_slot().lock() {
        *guard = progress;
    }
}

pub fn clear_prepare_progress() {
    set_prepare_progress(None);
}

pub fn current_prepare_progress() -> Option<PrepareProgress> {
    prepare_progress_slot()
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
}

fn geo_progress_percent(
    file_index: usize,
    file_count: usize,
    written: u64,
    total: Option<u64>,
) -> u8 {
    let file_count = file_count.max(1) as f64;
    let current = total
        .filter(|total| *total > 0)
        .map(|total| (written as f64 / total as f64).clamp(0.0, 1.0))
        .unwrap_or(0.0);
    (((file_index as f64 + current) / file_count).clamp(0.0, 1.0) * 100.0).round() as u8
}

fn geo_speed_text(bytes_per_second: f64) -> String {
    if bytes_per_second >= 1048576.0 {
        format!("{:.1} MB/s", bytes_per_second / 1048576.0)
    } else {
        format!("{:.0} KB/s", bytes_per_second / 1024.0)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ReadyKey {
    path: PathBuf,
    bytes: u64,
    modified: SystemTime,
    digest: String,
    inode: u64,
    changed: i64,
    changed_nanos: i64,
}

static READY_VERIFIED: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<ReadyKey, ()>>,
> = std::sync::OnceLock::new();

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct GeoLockOwner {
    pid: u32,
    #[serde(rename = "processStart")]
    process_start: Option<String>,
}

enum GeoLockHolder {
    Json(GeoLockOwner),
    LegacyPid(u32),
    Invalid,
}

fn parse_geo_lock_holder(raw: &str) -> GeoLockHolder {
    let text = raw.trim();
    if text.starts_with('{') {
        match serde_json::from_str::<GeoLockOwner>(text) {
            Ok(owner) if owner.pid > 0 => GeoLockHolder::Json(owner),
            _ => GeoLockHolder::Invalid,
        }
    } else {
        match text.parse::<u32>() {
            Ok(pid) if pid > 0 => GeoLockHolder::LegacyPid(pid),
            _ => GeoLockHolder::Invalid,
        }
    }
}

struct GeoFileLock {
    path: PathBuf,
    owner: GeoLockOwner,
}

impl Drop for GeoFileLock {
    fn drop(&mut self) {
        let Ok(raw) = fs::read_to_string(&self.path) else {
            return;
        };
        if matches!(parse_geo_lock_holder(&raw), GeoLockHolder::Json(owner) if owner == self.owner)
        {
            crate::store::remove_file_if_matches(&self.path, &raw);
        }
    }
}

async fn acquire_geo_lock_timeout(
    runtime_dir: &Path,
    timeout: Duration,
) -> AppResult<Option<GeoFileLock>> {
    fs::create_dir_all(runtime_dir)?;
    let path = runtime_dir.join("geo.lock");
    let deadline = Instant::now() + timeout;
    let mut delay = Duration::from_millis(100);
    let mut last_process_check: Option<(u32, Instant, Option<String>, bool)> = None;
    loop {
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut file) => {
                let owner = GeoLockOwner {
                    pid: std::process::id(),
                    process_start: crate::daemon::process_start_key(std::process::id()),
                };
                let content = serde_json::to_vec(&owner)
                    .map_err(|error| AppError::internal(format!("Geo 锁序列化失败：{error}")))?;
                if let Err(error) = file.write_all(&content).and_then(|_| file.sync_all()) {
                    drop(file);
                    let _ = fs::remove_file(&path);
                    return Err(error.into());
                }
                return Ok(Some(GeoFileLock { path, owner }));
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let raw = fs::read_to_string(&path).unwrap_or_default();
                let age = fs::metadata(&path)
                    .ok()
                    .and_then(|meta| meta.modified().ok())
                    .and_then(|time| time.elapsed().ok())
                    .unwrap_or(Duration::ZERO);
                let stale = match parse_geo_lock_holder(&raw) {
                    GeoLockHolder::Json(owner) => {
                        match owner
                            .process_start
                            .as_deref()
                            .filter(|value| !value.is_empty())
                        {
                            None => {
                                let alive = if owner.pid == std::process::id() {
                                    age <= GEO_LOCK_STALE_AGE
                                } else {
                                    crate::daemon::is_managed_process(owner.pid)
                                        && crate::daemon::legacy_lock_identity_matches(
                                            &path, owner.pid,
                                        )
                                };
                                !alive
                            }
                            Some(expected) => {
                                let (actual, alive) = if owner.pid == std::process::id() {
                                    (crate::daemon::process_start_key(owner.pid), true)
                                } else if last_process_check.as_ref().is_some_and(
                                    |(cached, at, _, alive)| {
                                        *cached == owner.pid
                                            && at.elapsed() < PROCESS_CHECK_INTERVAL
                                            && *alive
                                    },
                                ) {
                                    let (_, _, actual, alive) =
                                        last_process_check.as_ref().expect("缓存的进程检查");
                                    (actual.clone(), *alive)
                                } else {
                                    let actual = crate::daemon::process_start_key(owner.pid);
                                    let alive = crate::daemon::is_managed_process(owner.pid);
                                    last_process_check =
                                        Some((owner.pid, Instant::now(), actual.clone(), alive));
                                    (actual, alive)
                                };
                                match actual {
                                    Some(actual) if actual == expected => !alive,
                                    Some(_) => true,
                                    None => {
                                        let legacy_alive = owner.pid == std::process::id()
                                            || (alive
                                                && crate::daemon::legacy_lock_identity_matches(
                                                    &path, owner.pid,
                                                ));
                                        !legacy_alive
                                    }
                                }
                            }
                        }
                    }
                    GeoLockHolder::LegacyPid(pid) => {
                        let alive = if pid == std::process::id() {
                            age <= GEO_LOCK_STALE_AGE
                        } else if last_process_check.as_ref().is_some_and(
                            |(cached, at, _, alive)| {
                                *cached == pid && at.elapsed() < PROCESS_CHECK_INTERVAL && *alive
                            },
                        ) {
                            true
                        } else {
                            let alive = crate::daemon::is_managed_process(pid)
                                && crate::daemon::legacy_lock_identity_matches(&path, pid);
                            last_process_check = Some((pid, Instant::now(), None, alive));
                            alive
                        };
                        !alive
                    }
                    GeoLockHolder::Invalid => age > GEO_LOCK_STALE_AGE,
                };
                if stale && crate::store::retire_stale_lock(&path, &raw) {
                    continue;
                }
                if Instant::now() >= deadline {
                    return Ok(None);
                }
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(2));
            }
            Err(error) => return Err(error.into()),
        }
    }
}

async fn acquire_geo_lock(runtime_dir: &Path) -> AppResult<GeoFileLock> {
    acquire_geo_lock_timeout(runtime_dir, Duration::from_secs(1900))
        .await?
        .ok_or_else(|| AppError::conflict("其他进程正在下载 Geo 数据，请稍后重试"))
}

pub struct GeoStatus {
    pub geosite: bool,
    pub mmdb: bool,
    pub geoip: bool,
    pub geoip_metadb: bool,
    pub asn: bool,
    pub mmdb_active: bool,
    pub geoip_metadb_active: bool,
    pub asn_active: bool,
}

impl GeoStatus {
    pub fn file_ready(&self, file: &str) -> bool {
        match file {
            GEOSITE_FILE => self.geosite,
            MMDB_FILE => self.mmdb,
            GEOIP_FILE => self.geoip,
            GEOIP_META_FILE => self.geoip_metadb,
            ASN_FILE => self.asn,
            _ => false,
        }
    }

    pub fn mihomo_geoip_ready(&self) -> bool {
        self.geoip_metadb_active || self.mmdb_active
    }

    pub fn mihomo_asn_ready(&self) -> bool {
        self.asn_active
    }
}

pub const FILES: [&str; 5] = [
    GEOSITE_FILE,
    GEOIP_META_FILE,
    ASN_FILE,
    MMDB_FILE,
    GEOIP_FILE,
];
pub const BASE_FILES: [&str; 3] = [MMDB_FILE, GEOIP_FILE, GEOSITE_FILE];
const MIHOMO_ENHANCE_FILES: [(&str, &str); 2] = [
    (GEOIP_META_FILE, "geoip.metadb"),
    (ASN_FILE, "GeoLite2-ASN.mmdb"),
];
pub const MIHOMO_FILES: [&str; 3] = [GEOSITE_FILE, GEOIP_META_FILE, ASN_FILE];
pub const SINGBOX_FILES: [&str; 2] = [GEOSITE_FILE, GEOIP_FILE];
pub const XRAY_FILES: [&str; 2] = [GEOSITE_FILE, GEOIP_FILE];

pub fn prepare_files_for(_kind: CoreKind) -> &'static [&'static str] {
    &FILES
}

fn file_path(runtime_dir: &Path, file: &str) -> PathBuf {
    runtime_dir.join(file)
}

fn ready_path(runtime_dir: &Path, file: &str) -> PathBuf {
    runtime_dir.join(format!("{file}{READY_SUFFIX}"))
}

fn temp_path(runtime_dir: &Path, file: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    runtime_dir.join(format!("{file}.{}.{seq}.download", std::process::id()))
}

pub(crate) fn read_verified_geo(runtime_dir: &Path, file: &str) -> Option<Vec<u8>> {
    read_verified_geo_impl(runtime_dir, file, true)
}

fn read_verified_geo_impl(runtime_dir: &Path, file: &str, collect: bool) -> Option<Vec<u8>> {
    let path = file_path(runtime_dir, file);
    let mut handle = fs::File::open(&path).ok()?;
    let meta = handle.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_GEO_BYTES {
        return None;
    }
    let marker = fs::read_to_string(ready_path(runtime_dir, file)).ok()?;
    let bytes = marker
        .lines()
        .find_map(|line| line.strip_prefix("bytes="))
        .and_then(|value| value.trim().parse::<u64>().ok())?;
    let digest = marker
        .lines()
        .find_map(|line| line.strip_prefix("sha256="))
        .map(str::trim)
        .filter(|value| value.len() == 64 && value.chars().all(|ch| ch.is_ascii_hexdigit()))?;
    if bytes != meta.len() {
        return None;
    }
    let modified = meta.modified().ok()?;
    #[cfg(unix)]
    let (inode, changed, changed_nanos) = {
        use std::os::unix::fs::MetadataExt;
        (meta.ino(), meta.ctime(), meta.ctime_nsec())
    };
    #[cfg(not(unix))]
    let (inode, changed, changed_nanos) = {
        let created = meta
            .created()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok());
        (
            0,
            created.map_or(-1, |time| time.as_secs() as i64),
            created.map_or(-1, |time| time.subsec_nanos() as i64),
        )
    };
    let key = ReadyKey {
        path: path.clone(),
        bytes,
        modified,
        digest: digest.to_string(),
        inode,
        changed,
        changed_nanos,
    };
    let cache =
        READY_VERIFIED.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let cached = cache.lock().is_ok_and(|guard| guard.contains_key(&key));
    if cached && !collect {
        return Some(Vec::new());
    }
    if !collect {
        use sha2::{Digest, Sha256};
        use std::io::Read;
        let mut hasher = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let read = handle.read(&mut buffer).ok()?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        let actual = hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        if !actual.eq_ignore_ascii_case(digest) {
            return None;
        }
        if let Ok(mut guard) = cache.lock() {
            if guard.len() >= 64 {
                guard.clear();
            }
            guard.insert(key, ());
        }
        return Some(Vec::new());
    }
    let mut data = Vec::with_capacity(usize::try_from(bytes).unwrap_or(0));
    handle.read_to_end(&mut data).ok()?;
    if !cached {
        use sha2::{Digest, Sha256};
        let actual = Sha256::digest(&data)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        if !actual.eq_ignore_ascii_case(digest) {
            return None;
        }
        if let Ok(mut guard) = cache.lock() {
            if guard.len() >= 64 {
                guard.clear();
            }
            guard.insert(key, ());
        }
    }
    Some(data)
}

fn file_ready(runtime_dir: &Path, file: &str) -> bool {
    read_verified_geo_impl(runtime_dir, file, false).is_some()
}

const GEO_MODE_FILE: &str = "geo-mode";
const COUNTRY_MMDB_FILES: [&str; 2] = ["Country.mmdb", "country.mmdb"];
const OTHER_MMDB_FILES: [&str; 2] = ["geoip.db", "GeoIP.db"];
const GEOIP_META_FILES: [&str; 2] = ["geoip.metadb", "GeoIP.metadb"];
const ASN_VARIANT_FILES: [&str; 3] = ["asn.mmdb", "GeoLite2-ASN.mmdb", "geolite2-asn.mmdb"];
const ASN_FILES: [&str; 4] = [ASN_FILE, "asn.mmdb", "GeoLite2-ASN.mmdb", "geolite2-asn.mmdb"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MihomoGeoMode {
    Country,
    Metadb,
}

impl MihomoGeoMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Country => "country",
            Self::Metadb => "metadb",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "country" => Some(Self::Country),
            "metadb" => Some(Self::Metadb),
            _ => None,
        }
    }
}

fn legacy_backup_name(file: &str) -> String {
    format!(".{file}.legacy")
}

fn geo_mode_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join(GEO_MODE_FILE)
}

fn read_mihomo_geo_mode(runtime_dir: &Path) -> Option<MihomoGeoMode> {
    fs::read_to_string(geo_mode_path(runtime_dir))
        .ok()
        .and_then(|raw| MihomoGeoMode::parse(&raw))
}

fn write_mihomo_geo_mode(runtime_dir: &Path, mode: MihomoGeoMode) -> AppResult<()> {
    crate::store::atomic_write_text(
        &geo_mode_path(runtime_dir),
        &format!("{}\n", mode.as_str()),
        true,
    )
}

fn country_mmdb_active(runtime_dir: &Path) -> bool {
    COUNTRY_MMDB_FILES
        .iter()
        .chain(OTHER_MMDB_FILES.iter())
        .any(|file| file_ready(runtime_dir, file))
}

fn country_mmdb_ready(runtime_dir: &Path) -> bool {
    COUNTRY_MMDB_FILES.iter().any(|file| {
        let backup = legacy_backup_name(file);
        file_ready(runtime_dir, file) || file_ready(runtime_dir, &backup)
    })
}

fn geoip_metadb_active(runtime_dir: &Path) -> bool {
    GEOIP_META_FILES
        .iter()
        .any(|file| file_ready(runtime_dir, file))
}

fn geoip_metadb_ready(runtime_dir: &Path) -> bool {
    GEOIP_META_FILES.iter().any(|file| {
        let backup = legacy_backup_name(file);
        file_ready(runtime_dir, file) || file_ready(runtime_dir, &backup)
    })
}

fn asn_active(runtime_dir: &Path) -> bool {
    ASN_FILES.iter().any(|file| file_ready(runtime_dir, file))
}

fn asn_ready(runtime_dir: &Path) -> bool {
    ASN_FILES.iter().any(|file| {
        let backup = legacy_backup_name(file);
        file_ready(runtime_dir, file) || file_ready(runtime_dir, &backup)
    })
}

fn move_geo_file(runtime_dir: &Path, from: &str, to: &str) -> std::io::Result<()> {
    let source = file_path(runtime_dir, from);
    let target = file_path(runtime_dir, to);
    if target.exists() {
        fs::remove_file(&target)?;
    }
    fs::rename(&source, &target)?;
    let source_marker = ready_path(runtime_dir, from);
    if source_marker.is_file() {
        let target_marker = ready_path(runtime_dir, to);
        if target_marker.exists() {
            let _ = fs::remove_file(&target_marker);
        }
        fs::rename(&source_marker, &target_marker)?;
    }
    Ok(())
}

fn normalize_asn_filename(runtime_dir: &Path, warnings: &mut Vec<String>) {
    if file_ready(runtime_dir, ASN_FILE) {
        return;
    }
    let Some(source) = ASN_VARIANT_FILES
        .iter()
        .copied()
        .find(|file| file_ready(runtime_dir, *file))
    else {
        return;
    };
    if let Err(error) = move_geo_file(runtime_dir, source, ASN_FILE) {
        warnings.push(format!(
            "Geo 数据规范化失败：无法将 {source} 重命名为 {ASN_FILE}（{error}）"
        ));
    }
}

fn hide_geo_file(runtime_dir: &Path, file: &str, warnings: &mut Vec<String>) {
    if !file_path(runtime_dir, file).is_file() {
        return;
    }
    if let Err(error) = move_geo_file(runtime_dir, file, &legacy_backup_name(file)) {
        warnings.push(format!("Geo 数据优先级同步失败：无法移出 {file}（{error}）"));
    }
}

fn restore_geo_file(runtime_dir: &Path, file: &str, warnings: &mut Vec<String>) -> bool {
    let backup_name = legacy_backup_name(file);
    if file_ready(runtime_dir, file) || !file_ready(runtime_dir, &backup_name) {
        return false;
    }
    match move_geo_file(runtime_dir, &backup_name, file) {
        Ok(()) => true,
        Err(error) => {
            warnings.push(format!("Geo 数据回退失败：无法还原 {file}（{error}）"));
            false
        }
    }
}

fn remove_legacy_backup(runtime_dir: &Path, file: &str) {
    let backup_name = legacy_backup_name(file);
    let _ = fs::remove_file(file_path(runtime_dir, &backup_name));
    let _ = fs::remove_file(ready_path(runtime_dir, &backup_name));
}

pub fn sync_mihomo_geo_precedence(runtime_dir: &Path) -> Vec<String> {
    let mut warnings = Vec::new();
    let mode = read_mihomo_geo_mode(runtime_dir).unwrap_or_else(|| {
        if geoip_metadb_active(runtime_dir) {
            MihomoGeoMode::Metadb
        } else {
            MihomoGeoMode::Country
        }
    });
    match mode {
        MihomoGeoMode::Metadb => {
            if !geoip_metadb_active(runtime_dir) {
                for &file in &GEOIP_META_FILES {
                    if restore_geo_file(runtime_dir, file, &mut warnings) {
                        break;
                    }
                }
            }
            if !asn_active(runtime_dir) {
                for &file in &ASN_FILES {
                    if restore_geo_file(runtime_dir, file, &mut warnings) {
                        break;
                    }
                }
            }
            normalize_asn_filename(runtime_dir, &mut warnings);
            if geoip_metadb_active(runtime_dir) {
                for &file in &GEOIP_META_FILES {
                    remove_legacy_backup(runtime_dir, file);
                }
            }
            if asn_active(runtime_dir) {
                for &file in &ASN_FILES {
                    remove_legacy_backup(runtime_dir, file);
                }
            }
            for &file in COUNTRY_MMDB_FILES.iter().chain(OTHER_MMDB_FILES.iter()) {
                hide_geo_file(runtime_dir, file, &mut warnings);
            }
        }
        MihomoGeoMode::Country => {
            for &file in COUNTRY_MMDB_FILES.iter().chain(OTHER_MMDB_FILES.iter()) {
                restore_geo_file(runtime_dir, file, &mut warnings);
            }
            if country_mmdb_active(runtime_dir) {
                for &file in COUNTRY_MMDB_FILES.iter().chain(OTHER_MMDB_FILES.iter()) {
                    remove_legacy_backup(runtime_dir, file);
                }
            }
            for &file in &GEOIP_META_FILES {
                hide_geo_file(runtime_dir, file, &mut warnings);
            }
            for &file in &ASN_FILES {
                hide_geo_file(runtime_dir, file, &mut warnings);
            }
        }
    }
    warnings
}

pub fn status(runtime_dir: &Path) -> GeoStatus {
    GeoStatus {
        geosite: file_ready(runtime_dir, GEOSITE_FILE),
        mmdb: country_mmdb_ready(runtime_dir),
        geoip: file_ready(runtime_dir, GEOIP_FILE),
        geoip_metadb: geoip_metadb_ready(runtime_dir),
        asn: asn_ready(runtime_dir),
        mmdb_active: country_mmdb_active(runtime_dir),
        geoip_metadb_active: geoip_metadb_active(runtime_dir),
        asn_active: asn_active(runtime_dir),
    }
}

pub fn is_ready(runtime_dir: &Path) -> bool {
    is_ready_for(runtime_dir, CoreKind::Mihomo)
}

fn core_ready(status: &GeoStatus, kind: CoreKind) -> bool {
    match kind {
        CoreKind::Mihomo => status.geosite && status.mihomo_geoip_ready(),
        CoreKind::Xray | CoreKind::SingBox => status.geosite && status.geoip,
    }
}

pub fn is_ready_for(runtime_dir: &Path, kind: CoreKind) -> bool {
    core_ready(&status(runtime_dir), kind)
}

pub fn needs_prepare_for(runtime_dir: &Path, kind: CoreKind) -> bool {
    let status = status(runtime_dir);
    BASE_FILES.iter().any(|file| !status.file_ready(*file)) || !core_ready(&status, kind)
}

pub fn readiness_files_for(_runtime_dir: &Path, _kind: CoreKind) -> Vec<&'static str> {
    BASE_FILES.to_vec()
}

fn upload_display_name(file: &str) -> &'static str {
    match file {
        MMDB_FILE => "country.mmdb",
        GEOIP_FILE => "geoip.dat",
        GEOSITE_FILE => "geosite.dat",
        GEOIP_META_FILE => "geoip.metadb",
        ASN_FILE => "GeoLite2-ASN.mmdb",
        _ => "未知文件",
    }
}

fn missing_upload_names(status: &GeoStatus, files: &[&str]) -> Vec<&'static str> {
    files
        .iter()
        .copied()
        .filter(|file| !status.file_ready(*file))
        .map(upload_display_name)
        .collect()
}

fn missing_enhance_names(status: &GeoStatus) -> Vec<&'static str> {
    MIHOMO_ENHANCE_FILES
        .iter()
        .filter(|(file, _)| !status.file_ready(*file))
        .map(|(_, name)| *name)
        .collect()
}

fn enhance_inactive(status: &GeoStatus) -> bool {
    status.geoip_metadb
        && status.asn
        && !(status.geoip_metadb_active && status.asn_active)
}

pub fn install_hint_for(runtime_dir: &Path, _kind: CoreKind) -> Option<String> {
    let status = status(runtime_dir);
    let missing_base = missing_upload_names(&status, &BASE_FILES);
    if !missing_base.is_empty() {
        return Some(format!(
            "Geo 数据不可用（缺少：{}）；请在 Geo 数据行点击下载或上传按钮补齐后重启核心可恢复",
            missing_base.join("、")
        ));
    }
    let missing_enhance = missing_enhance_names(&status);
    if !missing_enhance.is_empty() {
        return Some(format!(
            "mihomo 可选增强未补齐（缺少：{}）；当前使用基础 country.mmdb 方式，可在 Geo 数据行上传补齐",
            missing_enhance.join("、")
        ));
    }
    if enhance_inactive(&status) {
        return Some(
            "mihomo 可选增强文件已存在但未启用；重新上传 geoip.metadb 或 GeoLite2-ASN.mmdb 后切换为增强方式"
                .to_string(),
        );
    }
    None
}

pub fn install_hint_for_cli(runtime_dir: &Path, _kind: CoreKind) -> Option<String> {
    let status = status(runtime_dir);
    let missing_base = missing_upload_names(&status, &BASE_FILES);
    if !missing_base.is_empty() {
        return Some(format!(
            "Geo 数据不可用（缺少：{}）；执行 vpn-cc geo install 后重启核心可恢复",
            missing_base.join("、")
        ));
    }
    let missing_enhance = missing_enhance_names(&status);
    if !missing_enhance.is_empty() {
        return Some(format!(
            "mihomo 可选增强未补齐（缺少：{}）；执行 vpn-cc geo install 可补齐",
            missing_enhance.join("、")
        ));
    }
    if enhance_inactive(&status) {
        return Some(
            "mihomo 可选增强文件已存在但未启用；重新上传 geoip.metadb 或 GeoLite2-ASN.mmdb 后切换为增强方式"
                .to_string(),
        );
    }
    None
}

fn remote_file_name(file: &str) -> String {
    if file == ASN_FILE {
        "GeoLite2-ASN.mmdb".to_string()
    } else {
        file.to_ascii_lowercase()
    }
}

fn geo_route_groups_for(
    mode: MirrorMode,
    direct_only: bool,
    mirrors: Vec<String>,
    remote: &str,
    release_base: &str,
) -> Vec<Vec<(String, String)>> {
    let direct = (
        "GitHub 直连".to_string(),
        format!("{release_base}/{remote}"),
    );
    if direct_only {
        return vec![vec![direct]];
    }
    let mirror_lines: Vec<(String, String)> = mirrors
        .into_iter()
        .map(|prefix| {
            (
                mirror_label(&prefix),
                format!("{prefix}{release_base}/{remote}"),
            )
        })
        .collect();
    let cdn: Vec<(String, String)> = GEO_CDN_HOSTS
        .iter()
        .map(|host| {
            (
                host.to_string(),
                format!("https://{host}/{GEO_CDN_PATH}/{remote}"),
            )
        })
        .collect();
    match mode {
        MirrorMode::Mixed => vec![[cdn, vec![direct], mirror_lines].concat()],
        MirrorMode::Direct => {
            let rest = [mirror_lines, cdn].concat();
            if rest.is_empty() {
                vec![vec![direct]]
            } else {
                vec![vec![direct], rest]
            }
        }
        MirrorMode::Mirror => {
            let mut groups = Vec::new();
            if !mirror_lines.is_empty() {
                groups.push(mirror_lines);
            }
            if !cdn.is_empty() {
                groups.push(cdn);
            }
            groups.push(vec![direct]);
            groups
        }
    }
}

fn geo_route_groups(remote: &str, release_base: &str) -> Vec<Vec<(String, String)>> {
    geo_route_groups_for(
        mirror_mode(),
        mirror_direct(),
        mirror_prefixes(),
        remote,
        release_base,
    )
}

fn download_line_groups(file: &str, release_base: &str) -> Vec<Vec<(String, String)>> {
    geo_route_groups(&remote_file_name(file), release_base)
}

fn digest_candidates(file: &str) -> Vec<Vec<(String, String)>> {
    let remote = format!("{}.sha256sum", remote_file_name(file));
    geo_route_groups(&remote, GEO_RELEASE_BASE)
}

fn build_client() -> AppResult<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(download_redirect_policy())
        .connect_timeout(Duration::from_secs(15))
        .timeout(DOWNLOAD_TIMEOUT)
        .build()
        .map_err(|error| AppError::internal(format!("无法创建下载客户端：{error}")))
}

fn download_redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            attempt.error("重定向次数过多")
        } else if attempt.url().scheme() != "https" {
            attempt.error("仅允许 HTTPS 重定向")
        } else {
            attempt.follow()
        }
    })
}

async fn fetch_to_temp<F: FnMut(u64, Option<u64>)>(
    client: &reqwest::Client,
    url: &str,
    temp: &Path,
    fallback_total: Option<u64>,
    mut on_tick: F,
) -> AppResult<u64> {
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|error| AppError::bad_gateway(format!("Geo 数据下载失败：{error}")))?;
    if !response.status().is_success() {
        return Err(AppError::bad_gateway(format!(
            "Geo 数据下载失败：HTTP {}",
            response.status().as_u16()
        )));
    }
    let total = response.content_length().or(fallback_total);
    if total.is_some_and(|total| total > MAX_GEO_BYTES) {
        return Err(AppError::bad_gateway(format!(
            "Geo 数据超过 {} MB 上限，已中止下载",
            MAX_GEO_BYTES / 1048576
        )));
    }
    if let Some(parent) = temp.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut output = fs::File::create(temp)?;
    let mut written: u64 = 0;
    loop {
        let chunk = tokio::time::timeout(STALL_TIMEOUT, response.chunk())
            .await
            .map_err(|_| {
                AppError::bad_gateway(format!(
                    "Geo 数据下载停滞：{} 秒无新数据",
                    STALL_TIMEOUT.as_secs()
                ))
            })?
            .map_err(|error| AppError::bad_gateway(format!("Geo 数据读取失败：{error}")))?;
        let Some(chunk) = chunk else {
            break;
        };
        if written.saturating_add(chunk.len() as u64) > MAX_GEO_BYTES {
            drop(output);
            let _ = fs::remove_file(temp);
            return Err(AppError::bad_gateway(format!(
                "Geo 数据超过 {} MB 上限，已中止下载",
                MAX_GEO_BYTES / 1048576
            )));
        }
        output.write_all(&chunk)?;
        written += chunk.len() as u64;
        on_tick(written, total);
    }
    output.flush()?;
    drop(output);
    if let Some(total) = total {
        if total > 0 && written != total {
            let _ = fs::remove_file(temp);
            return Err(AppError::bad_gateway(format!(
                "Geo 数据不完整：{written}/{total} 字节"
            )));
        }
    }
    Ok(written)
}

fn validate_geo(file: &str, path: &Path) -> AppResult<()> {
    let size = fs::metadata(path)?.len();
    if size < MIN_GEO_BYTES {
        return Err(AppError::bad_gateway(format!(
            "Geo 数据校验失败：{file} 文件过小（{size} 字节）"
        )));
    }
    if file.ends_with(".dat") {
        let mut head = [0u8; 1];
        fs::File::open(path)?.read_exact(&mut head)?;
        if head[0] != 0x0A {
            return Err(AppError::bad_gateway(format!(
                "Geo 数据校验失败：{file} 文件头不是规则数据"
            )));
        }
    } else if file.ends_with(".mmdb") || file.ends_with(".metadb") {
        let bytes = fs::read(path)?;
        let mmdb = Mmdb::parse(bytes).ok_or_else(|| {
            AppError::bad_gateway(format!("Geo 数据校验失败：{file} 不是有效的 MMDB 数据"))
        })?;
        let expected = if file == GEOIP_META_FILE {
            MmdbKind::MetaGeoip
        } else if file == ASN_FILE {
            MmdbKind::Asn
        } else if file == MMDB_FILE {
            MmdbKind::Country
        } else if file.ends_with(".metadb") {
            MmdbKind::MetaGeoip
        } else {
            MmdbKind::Country
        };
        if mmdb.kind() != expected {
            return Err(AppError::bad_gateway(format!(
                "Geo 数据校验失败：{file} 数据库类型不匹配（{}）",
                mmdb.database_type()
            )));
        }
    }
    Ok(())
}

fn write_ready_marker(runtime_dir: &Path, file: &str, bytes: u64, digest: &str) -> AppResult<()> {
    crate::store::atomic_write_text(
        &ready_path(runtime_dir, file),
        &format!("bytes={bytes}\nsha256={digest}\n"),
        true,
    )?;
    Ok(())
}

struct StagedGeo {
    file: &'static str,
    temp: Option<PathBuf>,
    bytes: u64,
    digest: String,
    _download_marker: Option<asset::DownloadMarker>,
}

struct CommitBackup {
    file: &'static str,
    target: PathBuf,
    backup: Option<PathBuf>,
    old_marker: Option<Vec<u8>>,
    installed_new: bool,
}

fn backup_path(runtime_dir: &Path, file: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    runtime_dir.join(format!("{file}.{}.{seq}.bak", std::process::id()))
}

fn clear_ready_cache(path: &Path) {
    if let Ok(mut guard) = READY_VERIFIED
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
        .lock()
    {
        guard.retain(|key, _| key.path != path);
    }
}

fn cleanup_staged(staged: &[StagedGeo]) {
    for item in staged {
        if let Some(temp) = &item.temp {
            let _ = fs::remove_file(temp);
        }
    }
}

fn commit_staged(runtime_dir: &Path, staged: &[StagedGeo], write_marker: bool) -> AppResult<()> {
    let mut backups: Vec<CommitBackup> = Vec::with_capacity(staged.len());
    let result = (|| -> AppResult<()> {
        for item in staged {
            let target = file_path(runtime_dir, item.file);
            let old_marker = fs::read(ready_path(runtime_dir, item.file)).ok();
            let Some(temp) = &item.temp else {
                backups.push(CommitBackup {
                    file: item.file,
                    target,
                    backup: None,
                    old_marker,
                    installed_new: false,
                });
                continue;
            };
            let backup = if target.exists() {
                let path = backup_path(runtime_dir, item.file);
                fs::rename(&target, &path)?;
                Some(path)
            } else {
                None
            };
            backups.push(CommitBackup {
                file: item.file,
                target: target.clone(),
                backup,
                old_marker,
                installed_new: false,
            });
            crate::store::replace_file(temp, &target)?;
            if let Some(last) = backups.last_mut() {
                last.installed_new = true;
            }
            clear_ready_cache(&target);
        }
        if write_marker {
            for item in staged {
                write_ready_marker(runtime_dir, item.file, item.bytes, &item.digest)?;
            }
        }
        Ok(())
    })();
    if let Err(error) = result {
        cleanup_staged(staged);
        for backup in backups.iter().rev() {
            if backup.installed_new {
                let _ = fs::remove_file(&backup.target);
            }
            if let Some(path) = &backup.backup {
                let _ = fs::rename(path, &backup.target);
            }
            let marker = ready_path(runtime_dir, backup.file);
            match &backup.old_marker {
                Some(body) => {
                    let _ = crate::store::atomic_write_bytes(&marker, body, true);
                }
                None => {
                    let _ = fs::remove_file(&marker);
                }
            }
            clear_ready_cache(&backup.target);
        }
        return Err(error);
    }
    for backup in backups {
        if let Some(path) = backup.backup {
            let _ = fs::remove_file(path);
        }
    }
    Ok(())
}

fn valid_digest(raw: &str) -> Option<String> {
    let digest = raw.trim().strip_prefix("sha256:").unwrap_or(raw.trim());
    (digest.len() == 64 && digest.chars().all(|ch| ch.is_ascii_hexdigit()))
        .then(|| digest.to_ascii_lowercase())
}

fn parse_sha256sum(body: &str) -> Option<String> {
    let text = body.trim_start_matches('\u{feff}').trim();
    valid_digest(text.split_whitespace().next()?)
}

async fn fetch_geo_digest_at(
    client: &reqwest::Client,
    file: &str,
    label: &str,
    url: &str,
) -> AppResult<String> {
    tokio::time::timeout(OFFICIAL_DIGEST_TIMEOUT, async {
        let mut response = client
            .get(url)
            .header("User-Agent", "vpn-cc")
            .send()
            .await
            .map_err(|error| {
                AppError::bad_gateway(format!(
                    "获取 Geo 数据摘要失败（{file}，{label}）：{error}"
                ))
            })?;
        if !response.status().is_success() {
            return Err(AppError::bad_gateway(format!(
                "获取 Geo 数据摘要失败（{file}，{label}）：HTTP {}",
                response.status().as_u16()
            )));
        }
        if response
            .content_length()
            .is_some_and(|size| size > MAX_DIGEST_RESPONSE_BYTES)
        {
            return Err(AppError::bad_gateway(format!(
                "Geo 数据摘要超过大小上限（{file}，{label}）"
            )));
        }
        let mut body = Vec::new();
        loop {
            let chunk = tokio::time::timeout(STALL_TIMEOUT, response.chunk())
                .await
                .map_err(|_| {
                    AppError::bad_gateway(format!(
                        "读取 Geo 数据摘要超时（{file}，{label}）"
                    ))
                })?
                .map_err(|error| {
                    AppError::bad_gateway(format!(
                        "读取 Geo 数据摘要失败（{file}，{label}）：{error}"
                    ))
                })?;
            let Some(chunk) = chunk else {
                break;
            };
            if body.len() as u64 + chunk.len() as u64 > MAX_DIGEST_RESPONSE_BYTES {
                return Err(AppError::bad_gateway(format!(
                    "Geo 数据摘要超过大小上限（{file}，{label}）"
                )));
            }
            body.extend_from_slice(&chunk);
        }
        let text = String::from_utf8_lossy(&body);
        parse_sha256sum(&text).ok_or_else(|| {
            AppError::bad_gateway(format!(
                "解析 Geo 数据摘要失败（{file}，{label}）：格式无效"
            ))
        })
    })
    .await
    .map_err(|_| {
        AppError::bad_gateway(format!(
            "获取 Geo 数据摘要超时（{file}，{label}）"
        ))
    })?
}

async fn fetch_geo_digest(client: &reqwest::Client, file: &str) -> AppResult<String> {
    let groups = digest_candidates(file);
    let mut last_error: Option<AppError> = None;
    for group in groups {
        let mut pending = FuturesUnordered::new();
        for (label, url) in group {
            let client = client.clone();
            let file = file.to_string();
            pending.push(async move {
                let result = fetch_geo_digest_at(&client, &file, &label, &url).await;
                (label, result)
            });
        }
        while let Some((_label, result)) = pending.next().await {
            match result {
                Ok(digest) => return Ok(digest),
                Err(error) => last_error = Some(error),
            }
        }
    }
    Err(last_error.unwrap_or_else(|| {
        AppError::bad_gateway(format!("获取 Geo 数据摘要失败（{file}）：没有可用线路"))
    }))
}

fn geo_digest_env_key(file: &str) -> String {
    format!(
        "VPN_CC_GEO_SHA256_{}",
        file.to_ascii_uppercase().replace(['.', '-'], "_")
    )
}

struct GeoRelease {
    base: String,
    digests: HashMap<String, String>,
    sizes: HashMap<String, u64>,
}

async fn load_geo_release(client: &reqwest::Client, files: &[&str]) -> AppResult<GeoRelease> {
    let mut digests = HashMap::new();
    let mut missing = Vec::new();
    for file in files {
        let env_key = geo_digest_env_key(file);
        match std::env::var(&env_key) {
            Ok(raw) => {
                let Some(digest) = valid_digest(&raw) else {
                    return Err(AppError::bad_request(format!(
                        "环境变量 {env_key} 必须是 64 位十六进制 SHA-256 摘要"
                    )));
                };
                digests.insert((*file).to_string(), digest);
            }
            Err(_) => missing.push(*file),
        }
    }
    for file in missing {
        let env_key = geo_digest_env_key(file);
        let digest = fetch_geo_digest(client, file).await.map_err(|error| {
            AppError::bad_gateway(format!(
                "{}；可配置 {env_key} 固定可信摘要",
                error.message
            ))
        })?;
        digests.insert(file.to_string(), digest);
    }
    Ok(GeoRelease {
        base: GEO_RELEASE_BASE.to_string(),
        digests,
        sizes: HashMap::new(),
    })
}

fn verify_geo_digest(path: &Path, expected: &str) -> AppResult<()> {
    verify_geo_digest_handle(&mut fs::File::open(path)?, expected)
}

fn verify_geo_digest_handle(file: &mut fs::File, expected: &str) -> AppResult<()> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let actual = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    if actual.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(AppError::bad_gateway(format!(
            "Geo 数据 SHA-256 校验失败：期望 {expected}，实际 {actual}"
        )))
    }
}

fn verify_geo_digest_stable(path: &Path, expected: &str) -> AppResult<u64> {
    let mut file = fs::File::open(path)?;
    let before = file.metadata()?;
    verify_geo_digest_handle(&mut file, expected)?;
    let after = fs::metadata(path)?;
    let unchanged = before.len() == after.len() && before.modified().ok() == after.modified().ok();
    #[cfg(unix)]
    let unchanged = {
        use std::os::unix::fs::MetadataExt;
        unchanged && before.dev() == after.dev() && before.ino() == after.ino()
    };
    if !unchanged {
        return Err(AppError::bad_gateway(
            "Geo 文件在校验期间发生变化，请重试".to_string(),
        ));
    }
    Ok(before.len())
}

async fn stage_geo_file(
    client: &reqwest::Client,
    file: &'static str,
    runtime_dir: &Path,
    release: &GeoRelease,
    allow_reuse: bool,
    quiet: bool,
    mut on_tick: impl FnMut(u64, Option<u64>),
) -> AppResult<StagedGeo> {
    let temp = temp_path(runtime_dir, file);
    let target = file_path(runtime_dir, file);
    let manual = format!(
        "也可手动下载 {} 放入 {} 并重命名为 {file} 后重试；可通过 VPN_CC_GEO_SHA256_<FILE> 固定官方摘要",
        remote_file_name(file),
        runtime_dir.display()
    );
    let expected_digest = release
        .digests
        .get(file)
        .cloned()
        .ok_or_else(|| AppError::internal(format!("Geo 发布会话缺少 {file} 的摘要")))?;
    if allow_reuse && target.is_file() {
        match verify_geo_digest_stable(&target, &expected_digest) {
            Ok(bytes) => {
                return Ok(StagedGeo {
                    file,
                    temp: None,
                    bytes,
                    digest: expected_digest,
                    _download_marker: None,
                });
            }
            Err(error) => {
                if !quiet {
                    println!("[geo] 现有文件摘要校验失败，将重新下载：{}", error.message);
                }
            }
        }
    }
    let download_marker =
        asset::mark_downloading(&asset::geo_download_marker(runtime_dir, file)).ok();
    let fallback_total = release.sizes.get(file).copied();
    let mut last_error: Option<AppError> = None;
    let mut bytes: Option<u64> = None;
    'groups: for group in download_line_groups(file, &release.base) {
        let mut failed_urls: Vec<String> = Vec::new();
        loop {
            let remaining: Vec<(String, String)> = group
                .iter()
                .filter(|(_, url)| !failed_urls.contains(url))
                .cloned()
                .collect();
            if remaining.is_empty() {
                break;
            }
            let (name, url) = match usable_line(client, "geo", remaining, &manual, quiet).await {
                Ok(line) => line,
                Err(error) => {
                    last_error = Some(error);
                    break;
                }
            };
            match fetch_to_temp(client, &url, &temp, fallback_total, &mut on_tick).await {
                Ok(size) => match validate_geo(file, &temp)
                    .and_then(|()| verify_geo_digest(&temp, &expected_digest))
                {
                    Ok(()) => {
                        bytes = Some(size);
                        break 'groups;
                    }
                    Err(error) => {
                        if !quiet {
                            println!("[geo] 线路 {name} 校验失败：{}", error.message);
                        }
                        let _ = fs::remove_file(&temp);
                        last_error = Some(error);
                        failed_urls.push(url);
                    }
                },
                Err(error) => {
                    if !quiet {
                        println!("[geo] 线路 {name} 下载失败：{}", error.message);
                    }
                    let _ = fs::remove_file(&temp);
                    last_error = Some(error);
                    failed_urls.push(url);
                }
            }
        }
    }
    let bytes = match bytes {
        Some(bytes) => bytes,
        None => {
            let _ = fs::remove_file(&temp);
            return Err(last_error.unwrap_or_else(|| {
                AppError::bad_gateway(format!("Geo 数据下载失败：{file} 没有可用的下载地址"))
            }));
        }
    };
    Ok(StagedGeo {
        file,
        temp: Some(temp),
        bytes,
        digest: expected_digest,
        _download_marker: download_marker,
    })
}

#[cfg(test)]
async fn download_to_runtime(
    client: &reqwest::Client,
    file: &'static str,
    runtime_dir: &Path,
    release: &GeoRelease,
    allow_reuse: bool,
    quiet: bool,
    write_marker: bool,
    on_tick: impl FnMut(u64, Option<u64>),
) -> AppResult<u64> {
    let staged = stage_geo_file(
        client,
        file,
        runtime_dir,
        release,
        allow_reuse,
        quiet,
        on_tick,
    )
    .await?;
    let bytes = staged.bytes;
    commit_staged(runtime_dir, &[staged], write_marker)?;
    Ok(bytes)
}

fn prepare_cancelled(generation: u64) -> bool {
    PREPARE_GENERATION.load(Ordering::SeqCst) != generation
}

pub fn cancel_prepare() -> bool {
    let active = PREPARE_ACTIVE.load(Ordering::SeqCst);
    PREPARE_GENERATION.fetch_add(1, Ordering::SeqCst);
    PREPARE_WAKE.notify_waiters();
    active
}

pub async fn wait_prepare_idle(timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while PREPARE_ACTIVE.load(Ordering::SeqCst) {
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    true
}

struct PrepareActiveGuard;

impl PrepareActiveGuard {
    fn enter() -> Self {
        PREPARE_ACTIVE.store(true, Ordering::SeqCst);
        Self
    }
}

impl Drop for PrepareActiveGuard {
    fn drop(&mut self) {
        PREPARE_ACTIVE.store(false, Ordering::SeqCst);
    }
}

async fn wait_prepare_cancel(generation: u64) {
    loop {
        let notified = PREPARE_WAKE.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if prepare_cancelled(generation) {
            return;
        }
        notified.await;
    }
}

pub fn cleanup_stale_temp_files(runtime_dir: &Path) {
    cleanup_stale_geo_upload_dirs(runtime_dir);
    let Ok(entries) = fs::read_dir(runtime_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        let is_download_temp = [
            "geosite.dat.",
            "country.mmdb.",
            "geoip.dat.",
            "geoip.metadb.",
            "asn.mmdb.",
            "geolite2-asn.mmdb.",
        ]
        .iter()
        .any(|prefix| lower.starts_with(prefix))
            && lower.ends_with(".download");
        if !is_download_temp || !entry.file_type().is_ok_and(|kind| kind.is_file()) {
            continue;
        }
        let old = entry
            .metadata()
            .ok()
            .and_then(|meta| meta.modified().ok())
            .and_then(|time| time.elapsed().ok())
            .is_some_and(|elapsed| elapsed > Duration::from_secs(60 * 60));
        if old {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn cleanup_geo_download_temps(runtime_dir: &Path) {
    let Ok(entries) = fs::read_dir(runtime_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        let is_geo_temp = [
            "geosite.dat.",
            "country.mmdb.",
            "geoip.dat.",
            "geoip.metadb.",
            "asn.mmdb.",
            "geolite2-asn.mmdb.",
        ]
        .iter()
        .any(|prefix| lower.starts_with(prefix))
            && lower.ends_with(".download");
        if is_geo_temp && entry.file_type().is_ok_and(|kind| kind.is_file()) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

pub async fn ensure_downloaded(runtime_dir: &Path, core: Arc<MihomoCore>) -> AppResult<bool> {
    let kind = core.core_kind();
    if !needs_prepare_for(runtime_dir, kind) {
        return Ok(false);
    }
    let generation = PREPARE_GENERATION.load(Ordering::SeqCst);
    let _guard = PREPARE_LOCK.lock().await;
    if prepare_cancelled(generation) {
        return Ok(false);
    }
    let _active = PrepareActiveGuard::enter();
    let file_lock_result = tokio::select! {
        result = acquire_geo_lock(runtime_dir) => result,
        _ = wait_prepare_cancel(generation) => {
            Err(AppError::conflict("Geo 数据下载已取消：优先处理用户上传"))
        }
    };
    let _file_lock = match file_lock_result {
        Ok(lock) => lock,
        Err(_) if prepare_cancelled(generation) => return Ok(false),
        Err(error) => return Err(error),
    };
    if !needs_prepare_for(runtime_dir, kind) {
        return Ok(false);
    }
    if prepare_cancelled(generation) {
        cleanup_geo_download_temps(runtime_dir);
        return Ok(false);
    }
    let mut prepare_future = Box::pin(prepare(runtime_dir, kind, &core));
    let result = tokio::select! {
        result = &mut prepare_future => result,
        _ = wait_prepare_cancel(generation) => {
            Err(AppError::conflict("Geo 数据下载已取消：优先处理用户上传"))
        }
    };
    if prepare_cancelled(generation) {
        drop(prepare_future);
        cleanup_geo_download_temps(runtime_dir);
        return Ok(false);
    }
    result?;
    Ok(true)
}

pub fn spawn_prepare(runtime_dir: &Path, core: Arc<MihomoCore>) {
    let kind = core.core_kind();
    if !needs_prepare_for(runtime_dir, kind) {
        return;
    }
    let dir = runtime_dir.to_path_buf();
    tokio::spawn(async move {
        match ensure_downloaded(&dir, core.clone()).await {
            Ok(true) => {
                let files = prepare_files_for(kind).join(" / ");
                core.add_log(
                    &format!("Geo 数据已就绪（{files}）；重启核心后 GEOSITE / GEOIP 规则生效"),
                    "info",
                );
            }
            Ok(false) => {}
            Err(error) => core.add_log(&format!("Geo 数据下载失败：{}", error.message), "warn"),
        }
    });
}

fn ready_matches_release(runtime_dir: &Path, file: &str, release: &GeoRelease) -> bool {
    let Some(expected) = release.digests.get(file) else {
        return false;
    };
    let Some(bytes) = read_verified_geo(runtime_dir, file) else {
        return false;
    };
    use sha2::{Digest, Sha256};
    let actual = Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    actual.eq_ignore_ascii_case(expected)
}

async fn stage_geo_with_log(
    client: &reqwest::Client,
    file: &'static str,
    runtime_dir: &Path,
    release: &GeoRelease,
    core: &MihomoCore,
    file_index: usize,
    file_count: usize,
) -> AppResult<StagedGeo> {
    core.add_log(&format!("开始下载 Geo 数据：{file}"), "info");
    let initial_percent = if file_count == 0 {
        0
    } else {
        ((file_index * 100) / file_count).min(100) as u8
    };
    set_prepare_progress(Some(PrepareProgress {
        percent: Some(initial_percent),
        speed: None,
        message: format!("正在准备下载 Geo 数据：{file}"),
    }));
    let started = Instant::now();
    let mut last_log = Instant::now();
    let mut last_progress = Instant::now();
    stage_geo_file(
        client,
        file,
        runtime_dir,
        release,
        true,
        true,
        |written, total| {
            let speed_bytes = written as f64 / started.elapsed().as_secs_f64().max(0.001);
            if last_progress.elapsed() >= PROGRESS_INTERVAL {
                last_progress = Instant::now();
                let percent = geo_progress_percent(file_index, file_count, written, total);
                set_prepare_progress(Some(PrepareProgress {
                    percent: Some(percent),
                    speed: Some(geo_speed_text(speed_bytes)),
                    message: format!("Geo 数据下载中：{file} {percent}%"),
                }));
            }
            if last_log.elapsed() < LOG_INTERVAL {
                return;
            }
            last_log = Instant::now();
            let speed = speed_bytes / 1024.0;
            let progress = match total {
                Some(total) if total > 0 => {
                    format!("{:.0}%", written as f64 / total as f64 * 100.0)
                }
                _ => "进度未知".to_string(),
            };
            let size = match total {
                Some(total) if total > 0 => format!(
                    "{:.1} MB / {:.1} MB",
                    written as f64 / 1048576.0,
                    total as f64 / 1048576.0
                ),
                _ => format!("{:.1} MB", written as f64 / 1048576.0),
            };
            core.add_log(
                &format!("Geo 数据下载中：{file} {progress}（{size}，{speed:.0} KB/s）"),
                "info",
            );
        },
    )
    .await
}

fn mark_file_downloaded(file_index: usize, file_count: usize, file: &str) {
    let percent = if file_count == 0 {
        100
    } else {
        (((file_index + 1) * 100) / file_count).min(100) as u8
    };
    set_prepare_progress(Some(PrepareProgress {
        percent: Some(percent),
        speed: None,
        message: format!("Geo 数据已下载：{file}"),
    }));
}

async fn prepare(runtime_dir: &Path, kind: CoreKind, core: &MihomoCore) -> AppResult<()> {
    let files = prepare_files_for(kind);
    let geo_status = status(runtime_dir);
    let pending: Vec<&'static str> = files
        .iter()
        .copied()
        .filter(|file| !geo_status.file_ready(*file))
        .collect();
    if pending.is_empty() {
        return Ok(());
    }
    let file_count = pending.len();
    set_prepare_progress(Some(PrepareProgress {
        percent: Some(0),
        speed: None,
        message: "正在获取 Geo 发布信息".to_string(),
    }));
    let client = build_client()?;
    let release = load_geo_release(&client, &pending).await?;
    let mut staged: Vec<StagedGeo> = Vec::with_capacity(file_count);
    for (file_index, file) in pending.into_iter().enumerate() {
        match stage_geo_with_log(
            &client,
            file,
            runtime_dir,
            &release,
            core,
            file_index,
            file_count,
        )
        .await
        {
            Ok(item) => {
                mark_file_downloaded(file_index, file_count, file);
                staged.push(item);
            }
            Err(error) => {
                set_prepare_progress(None);
                cleanup_staged(&staged);
                core.add_log("Geo 数据更新失败，已保留原有就绪文件", "warn");
                return Err(error);
            }
        }
    }
    set_prepare_progress(Some(PrepareProgress {
        percent: Some(99),
        speed: None,
        message: "Geo 数据校验完成，正在安装".to_string(),
    }));
    if let Err(error) = commit_staged(runtime_dir, &staged, true) {
        set_prepare_progress(None);
        core.add_log("Geo 数据更新失败，已保留原有就绪文件", "warn");
        return Err(error);
    }
    for warning in sync_mihomo_geo_precedence(runtime_dir) {
        core.add_log(&warning, "warn");
    }
    set_prepare_progress(Some(PrepareProgress {
        percent: Some(100),
        speed: None,
        message: "Geo 数据已就绪".to_string(),
    }));
    for item in &staged {
        core.add_log(
            &format!(
                "Geo 数据已就绪：{}（{:.1} MB，校验通过）",
                item.file,
                item.bytes as f64 / 1048576.0
            ),
            "info",
        );
    }
    Ok(())
}

pub async fn install(
    runtime_dir: &Path,
    files: &[&'static str],
    force: bool,
) -> AppResult<Vec<(&'static str, u64)>> {
    let _guard = match PREPARE_LOCK.try_lock() {
        Ok(guard) => guard,
        Err(_) => {
            println!("[geo] 其他 Geo 下载任务正在进行，等待其完成…");
            PREPARE_LOCK.lock().await
        }
    };
    let _file_lock = acquire_geo_lock(runtime_dir).await?;
    let client = build_client()?;
    let release = load_geo_release(&client, files).await?;
    let mut pending: Vec<&'static str> = Vec::new();
    for file in files {
        if !force
            && file_ready(runtime_dir, file)
            && ready_matches_release(runtime_dir, file, &release)
        {
            println!(
                "[geo] Geo 数据已就绪：{}；如需重装请使用 --force",
                file_path(runtime_dir, file).display()
            );
            continue;
        }
        if !force && file_ready(runtime_dir, file) {
            println!("[geo] {file} 与本次发布摘要不一致，将重新下载以保持数据同源");
        }
        pending.push(*file);
    }
    if pending.is_empty() {
        return Ok(Vec::new());
    }
    let mut staged: Vec<StagedGeo> = Vec::with_capacity(pending.len());
    for file in pending.iter().copied() {
        println!("[geo] 正在安装 Geo 数据：{file}");
        let mut progress = DownloadProgress::new("geo", file, None);
        let result = stage_geo_file(
            &client,
            file,
            runtime_dir,
            &release,
            !force,
            false,
            |written, total| {
                progress.set_total(total);
                progress.update(written);
            },
        )
        .await;
        match result {
            Ok(item) => {
                progress.finish(item.bytes);
                staged.push(item);
            }
            Err(error) => {
                progress.abort();
                cleanup_staged(&staged);
                return Err(error);
            }
        }
    }
    commit_staged(runtime_dir, &staged, true)?;
    let mut installed: Vec<(&'static str, u64)> = Vec::new();
    for item in &staged {
        println!(
            "[geo] 安装完成：{}，{:.2} MB，校验通过",
            item.file,
            item.bytes as f64 / 1048576.0,
        );
        println!(
            "[geo] 已就绪：{}（{:.1} MB）",
            file_path(runtime_dir, item.file).display(),
            item.bytes as f64 / 1048576.0
        );
        installed.push((item.file, item.bytes));
    }
    Ok(installed)
}

pub fn xray_assets_dir(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join(XRAY_ASSET_DIR)
}

pub fn xray_source_ready(runtime_dir: &Path) -> (bool, bool) {
    (
        file_ready(runtime_dir, GEOSITE_FILE),
        file_ready(runtime_dir, GEOIP_FILE),
    )
}

pub fn prepare_xray_assets_from_ready(
    runtime_dir: &Path,
) -> AppResult<Option<(PathBuf, bool, bool)>> {
    let (geosite_ready, geoip_ready) = xray_source_ready(runtime_dir);
    if !geosite_ready && !geoip_ready {
        return Ok(None);
    }
    let dir = xray_assets_dir(runtime_dir);
    fs::create_dir_all(&dir)?;
    let geosite_target = dir.join("geosite.dat");
    let geoip_target = dir.join("geoip.dat");
    let _ = fs::remove_file(&geosite_target);
    let _ = fs::remove_file(&geoip_target);
    let result = (|| -> AppResult<()> {
        if geosite_ready {
            copy_asset(&file_path(runtime_dir, GEOSITE_FILE), &geosite_target)?;
        }
        if geoip_ready {
            copy_asset(&file_path(runtime_dir, GEOIP_FILE), &geoip_target)?;
        }
        Ok(())
    })();
    if let Err(error) = result {
        let _ = fs::remove_file(&geosite_target);
        let _ = fs::remove_file(&geoip_target);
        return Err(error);
    }
    Ok(Some((dir, geosite_ready, geoip_ready)))
}

pub async fn prepare_xray_assets(runtime_dir: &Path, core: &MihomoCore) -> AppResult<PathBuf> {
    let generation = PREPARE_GENERATION.load(Ordering::SeqCst);
    let _guard = PREPARE_LOCK.lock().await;
    if prepare_cancelled(generation) {
        return Err(AppError::conflict("Geo 数据下载已取消：优先处理用户上传"));
    }
    let _active = PrepareActiveGuard::enter();
    let mut prepare_future = Box::pin(prepare_xray_assets_inner(runtime_dir, core));
    let result = tokio::select! {
        result = &mut prepare_future => result,
        _ = wait_prepare_cancel(generation) => {
            Err(AppError::conflict("Geo 数据下载已取消：优先处理用户上传"))
        }
    };
    if prepare_cancelled(generation) {
        drop(prepare_future);
        cleanup_geo_download_temps(runtime_dir);
        return Err(AppError::conflict("Geo 数据下载已取消：优先处理用户上传"));
    }
    result
}

async fn prepare_xray_assets_inner(
    runtime_dir: &Path,
    core: &MihomoCore,
) -> AppResult<PathBuf> {
    let dir = xray_assets_dir(runtime_dir);
    fs::create_dir_all(&dir)?;
    let mut file_lock = acquire_geo_lock_timeout(runtime_dir, Duration::from_secs(2)).await?;
    let geosite_target = dir.join("geosite.dat");
    let geoip_target = dir.join("geoip.dat");
    if file_lock.is_none()
        && xray_assets_up_to_date(runtime_dir, &dir)
        && !needs_prepare_for(runtime_dir, CoreKind::Xray)
    {
        return Ok(dir);
    }
    if file_lock.is_none() {
        file_lock = Some(acquire_geo_lock(runtime_dir).await?);
    }
    let _file_lock = file_lock;
    let client = build_client()?;
    let geo_status = status(runtime_dir);
    let pending: Vec<&'static str> = FILES
        .iter()
        .copied()
        .filter(|file| !geo_status.file_ready(*file))
        .collect();
    if !pending.is_empty() {
        let file_count = pending.len();
        set_prepare_progress(Some(PrepareProgress {
            percent: Some(0),
            speed: None,
            message: "正在获取 Geo 发布信息".to_string(),
        }));
        let release = load_geo_release(&client, &pending).await?;
        let mut staged: Vec<StagedGeo> = Vec::with_capacity(file_count);
        for (file_index, file) in pending.into_iter().enumerate() {
            match stage_geo_with_log(
                &client,
                file,
                runtime_dir,
                &release,
                core,
                file_index,
                file_count,
            )
            .await
            {
                Ok(item) => {
                    mark_file_downloaded(file_index, file_count, file);
                    staged.push(item);
                }
                Err(error) => {
                    set_prepare_progress(None);
                    cleanup_staged(&staged);
                    return Err(error);
                }
            }
        }
        set_prepare_progress(Some(PrepareProgress {
            percent: Some(99),
            speed: None,
            message: "Geo 数据校验完成，正在安装".to_string(),
        }));
        commit_staged(runtime_dir, &staged, true)?;
        for warning in sync_mihomo_geo_precedence(runtime_dir) {
            core.add_log(&warning, "warn");
        }
        set_prepare_progress(Some(PrepareProgress {
            percent: Some(100),
            speed: None,
            message: "Geo 数据已就绪".to_string(),
        }));
    }
    let geosite_ready = file_ready(runtime_dir, GEOSITE_FILE);
    let geoip_ready = file_ready(runtime_dir, GEOIP_FILE);
    if geosite_ready && geoip_ready {
        if xray_assets_up_to_date(runtime_dir, &dir) {
            return Ok(dir);
        }
        let _ = fs::remove_file(&geosite_target);
        let _ = fs::remove_file(&geoip_target);
        let result = (|| -> AppResult<()> {
            copy_asset(&file_path(runtime_dir, GEOSITE_FILE), &geosite_target)?;
            copy_asset(&file_path(runtime_dir, GEOIP_FILE), &geoip_target)?;
            Ok(())
        })();
        if let Err(error) = result {
            let _ = fs::remove_file(&geosite_target);
            let _ = fs::remove_file(&geoip_target);
            return Err(error);
        }
    }
    Ok(dir)
}

fn file_digest(path: &Path) -> AppResult<String> {
    use sha2::{Digest, Sha256};
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 128 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn xray_assets_up_to_date(runtime_dir: &Path, dir: &Path) -> bool {
    file_ready(runtime_dir, GEOSITE_FILE)
        && file_ready(runtime_dir, GEOIP_FILE)
        && asset_up_to_date(
            &file_path(runtime_dir, GEOSITE_FILE),
            &dir.join("geosite.dat"),
        )
        && asset_up_to_date(&file_path(runtime_dir, GEOIP_FILE), &dir.join("geoip.dat"))
}

fn asset_up_to_date(source: &Path, target: &Path) -> bool {
    if !source.is_file() || !target.is_file() {
        return false;
    }
    match (file_digest(source), file_digest(target)) {
        (Ok(source_digest), Ok(target_digest)) => source_digest == target_digest,
        _ => false,
    }
}

fn copy_asset(source: &Path, target: &Path) -> AppResult<()> {
    if asset_up_to_date(source, target) {
        return Ok(());
    }
    if let (Some(parent), Some(name)) = (
        source.parent(),
        source.file_name().and_then(|name| name.to_str()),
    ) {
        if let Some(bytes) = read_verified_geo(parent, name) {
            if fs::read(target).is_ok_and(|current| current == bytes) {
                return Ok(());
            }
            return crate::store::atomic_write_bytes(target, &bytes, true);
        }
    }
    crate::store::atomic_copy_file(source, target, true)?;
    Ok(())
}

#[derive(Debug)]
pub struct GeoImportResult {
    pub installed: Vec<String>,
    pub unchanged: Vec<String>,
    pub warnings: Vec<String>,
    pub message: String,
}

struct GeoStagingGuard {
    path: PathBuf,
}

impl Drop for GeoStagingGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn canonical_geo_upload_name(name: &str) -> Option<&'static str> {
    let base = crate::install::upload_basename(name).to_ascii_lowercase();
    match base.as_str() {
        "geosite.dat" => Some(GEOSITE_FILE),
        "country.mmdb" => Some(MMDB_FILE),
        "geoip.dat" => Some(GEOIP_FILE),
        "geoip.metadb" => Some(GEOIP_META_FILE),
        "asn.mmdb" | "geolite2-asn.mmdb" => Some(ASN_FILE),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GeoArchiveKind {
    Zip,
    Gzip,
    TarGz,
}

fn geo_archive_kind_by_name(name: &str) -> Option<GeoArchiveKind> {
    let lower = crate::install::upload_basename(name).to_ascii_lowercase();
    if lower.ends_with(".zip") {
        Some(GeoArchiveKind::Zip)
    } else if lower.ends_with(".tgz") || lower.ends_with(".tar.gz") {
        Some(GeoArchiveKind::TarGz)
    } else if lower.ends_with(".gz") {
        Some(GeoArchiveKind::Gzip)
    } else {
        None
    }
}

fn upload_name_is_archive(name: &str) -> bool {
    geo_archive_kind_by_name(name).is_some()
}

fn read_upload_magic(path: &Path) -> AppResult<[u8; 4]> {
    let mut magic = [0u8; 4];
    let mut file = fs::File::open(path)?;
    let mut filled = 0usize;
    while filled < magic.len() {
        let read = file.read(&mut magic[filled..])?;
        if read == 0 {
            break;
        }
        filled += read;
    }
    Ok(magic)
}

fn is_zip_magic(magic: &[u8; 4]) -> bool {
    let magic = magic.as_slice();
    magic.starts_with(&[0x50, 0x4b, 0x03, 0x04]) || magic.starts_with(&[0x50, 0x4b, 0x05, 0x06])
}

fn is_gzip_magic(magic: &[u8; 4]) -> bool {
    magic[0] == 0x1f && magic[1] == 0x8b && magic[2] == 0x08
}

fn decompress_gzip(bytes: &[u8]) -> AppResult<Option<Vec<u8>>> {
    let mut decoder =
        flate2::read::GzDecoder::new(Cursor::new(bytes)).take(MAX_GEO_BYTES.saturating_add(1));
    let mut output = Vec::new();
    if decoder.read_to_end(&mut output).is_err() {
        return Ok(None);
    }
    if output.len() as u64 > MAX_GEO_BYTES {
        return Err(AppError::unprocessable(
            "Geo 数据校验失败：解压后内容超过 100 MB 上限",
        ));
    }
    Ok(Some(output))
}

fn gzip_header_filename(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 10 || bytes[0] != 0x1f || bytes[1] != 0x8b || bytes[2] != 0x08 {
        return None;
    }
    let flags = bytes[3];
    let mut offset = 10usize;
    if flags & 0x04 != 0 {
        let lo = usize::from(*bytes.get(offset)?);
        let hi = usize::from(*bytes.get(offset + 1)?);
        offset = offset.checked_add(2 + lo + (hi << 8))?;
    }
    if flags & 0x08 == 0 {
        return None;
    }
    let rest = bytes.get(offset..)?;
    let end = rest.iter().position(|byte| *byte == 0)?;
    std::str::from_utf8(&rest[..end]).ok().map(str::to_string)
}

fn gzip_canonical_name(upload_name: &str, bytes: &[u8]) -> Option<&'static str> {
    let lower = crate::install::upload_basename(upload_name).to_ascii_lowercase();
    if let Some(stripped) = lower.strip_suffix(".gz") {
        if let Some(canonical) = canonical_geo_upload_name(stripped) {
            return Some(canonical);
        }
    }
    let header_name = gzip_header_filename(bytes)?;
    canonical_geo_upload_name(&header_name)
}

fn geo_tar_text(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}

fn geo_tar_size(bytes: &[u8]) -> Option<usize> {
    let text = geo_tar_text(bytes);
    if text.is_empty() {
        return Some(0);
    }
    usize::from_str_radix(&text, 8).ok()
}

fn extract_tar_gz_entries(bytes: &[u8]) -> AppResult<Option<Vec<(&'static str, Vec<u8>)>>> {
    let Some(archive) = decompress_gzip(bytes)? else {
        return Ok(None);
    };
    let mut entries = Vec::new();
    let mut offset = 0usize;
    while offset + 512 <= archive.len() {
        let header = &archive[offset..offset + 512];
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        let name = geo_tar_text(&header[0..100]);
        let prefix = geo_tar_text(&header[345..500]);
        let Some(size) = geo_tar_size(&header[124..136]) else {
            return Ok(None);
        };
        let typeflag = header[156];
        let data_start = offset + 512;
        let Some(data_end) = data_start
            .checked_add(size)
            .filter(|end| *end <= archive.len())
        else {
            return Ok(None);
        };
        let full_name = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        if typeflag == b'0' || typeflag == 0 {
            if let Some(canonical) = canonical_geo_upload_name(&full_name) {
                entries.push((canonical, archive[data_start..data_end].to_vec()));
            }
        }
        let padded = size.div_ceil(512) * 512;
        let Some(next) = data_start
            .checked_add(padded)
            .filter(|next| *next <= archive.len())
        else {
            return Ok(None);
        };
        offset = next;
    }
    Ok(Some(entries))
}

fn write_staged_geo(path: &Path, bytes: &[u8]) -> AppResult<()> {
    let mut output = fs::File::create(path)?;
    output.write_all(bytes)?;
    output.flush()?;
    Ok(())
}

fn next_staging_path(staging_dir: &Path, seq: &mut u64, canonical: &str) -> PathBuf {
    *seq += 1;
    staging_dir.join(format!("{}.{}", *seq, canonical))
}

fn cleanup_stale_geo_upload_dirs(runtime_dir: &Path) {
    let Ok(entries) = fs::read_dir(runtime_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with(".geo-upload-") || !name.ends_with(".tmp") {
            continue;
        }
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let old = entry
            .metadata()
            .ok()
            .and_then(|meta| meta.modified().ok())
            .and_then(|time| time.elapsed().ok())
            .is_some_and(|elapsed| elapsed > Duration::from_secs(60 * 60));
        if old {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

async fn probe_latest_geo_digests(files: &[&'static str]) -> Option<HashMap<String, String>> {
    let client = build_client().ok()?;
    let future = async {
        let mut pending = FuturesUnordered::new();
        for &file in files {
            let client = client.clone();
            pending.push(async move {
                let result = fetch_geo_digest(&client, file).await;
                (file, result)
            });
        }
        let mut digests = HashMap::new();
        while let Some((file, result)) = pending.next().await {
            if let Ok(digest) = result {
                digests.insert(file.to_string(), digest);
            }
        }
        digests
    };
    let digests = tokio::time::timeout(Duration::from_secs(10), future).await.ok()?;
    if digests.is_empty() {
        None
    } else {
        Some(digests)
    }
}

async fn probe_upload_reference_digests(
    files: &[&'static str],
) -> HashMap<String, (String, Option<String>)> {
    let mut references = HashMap::new();
    let mut remote: Vec<&'static str> = Vec::new();
    for &file in files {
        let env_key = geo_digest_env_key(file);
        match std::env::var(&env_key).ok().and_then(|raw| valid_digest(&raw)) {
            Some(digest) => {
                references.insert(file.to_string(), (digest, Some(env_key)));
            }
            None => remote.push(file),
        }
    }
    if !remote.is_empty() {
        if let Some(latest) = probe_latest_geo_digests(&remote).await {
            for (file, digest) in latest {
                references.insert(file, (digest, None));
            }
        }
    }
    references
}

pub async fn import_local(
    runtime_dir: &Path,
    files: &[UploadFile],
) -> AppResult<GeoImportResult> {
    if files.is_empty() {
        return Err(AppError::bad_request("请选择要上传的 Geo 数据文件"));
    }
    PREPARE_GENERATION.fetch_add(1, Ordering::SeqCst);
    let _prepare_guard = tokio::time::timeout(Duration::from_secs(3), PREPARE_LOCK.lock())
        .await
        .map_err(|_| AppError::conflict("其他 Geo 数据任务正在进行，请稍后重试"))?;
    let _file_lock = acquire_geo_lock_timeout(runtime_dir, Duration::from_secs(2))
        .await?
        .ok_or_else(|| AppError::conflict("其他进程正在下载或更新 Geo 数据，请稍后重试"))?;
    cleanup_geo_download_temps(runtime_dir);
    import_local_inner(runtime_dir, files).await
}

async fn import_local_inner(
    runtime_dir: &Path,
    files: &[UploadFile],
) -> AppResult<GeoImportResult> {
    fs::create_dir_all(runtime_dir)?;
    cleanup_stale_geo_upload_dirs(runtime_dir);
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let staging_dir = runtime_dir.join(format!(
        ".geo-upload-{}-{seq}.tmp",
        std::process::id()
    ));
    fs::create_dir(&staging_dir)?;
    let _staging_guard = GeoStagingGuard {
        path: staging_dir.clone(),
    };

    let mut order: Vec<&'static str> = Vec::new();
    let mut pending: HashMap<&'static str, PathBuf> = HashMap::new();
    let mut ignored_archive = false;
    let mut staged_seq = 0u64;

    for upload in files {
        let magic = read_upload_magic(&upload.path)?;
        if is_zip_magic(&magic) || is_gzip_magic(&magic) || upload_name_is_archive(&upload.name) {
            continue;
        }
        let Some(canonical) = canonical_geo_upload_name(&upload.name) else {
            continue;
        };
        let size = fs::metadata(&upload.path)?.len();
        if size > MAX_GEO_BYTES {
            return Err(AppError::unprocessable(format!(
                "Geo 数据校验失败：{canonical} 超过 100 MB 上限"
            )));
        }
        let dest = next_staging_path(&staging_dir, &mut staged_seq, canonical);
        fs::copy(&upload.path, &dest)?;
        if !pending.contains_key(canonical) {
            order.push(canonical);
        }
        pending.insert(canonical, dest);
    }

    for upload in files {
        let magic = read_upload_magic(&upload.path)?;
        let kind = if is_zip_magic(&magic) {
            GeoArchiveKind::Zip
        } else if is_gzip_magic(&magic) {
            match geo_archive_kind_by_name(&upload.name) {
                Some(GeoArchiveKind::TarGz) => GeoArchiveKind::TarGz,
                _ => GeoArchiveKind::Gzip,
            }
        } else {
            if upload_name_is_archive(&upload.name) {
                ignored_archive = true;
            }
            continue;
        };
        let archive_size = fs::metadata(&upload.path)?.len();
        if archive_size == 0 || archive_size > MAX_GEO_BYTES {
            ignored_archive = true;
            continue;
        }
        let bytes = fs::read(&upload.path)?;
        let mut extracted: Vec<(&'static str, PathBuf)> = Vec::new();
        let mut archive_failed = false;
        match kind {
            GeoArchiveKind::Zip => {
                let mut archive = match zip::ZipArchive::new(Cursor::new(bytes)) {
                    Ok(archive) => archive,
                    Err(_) => {
                        ignored_archive = true;
                        continue;
                    }
                };
                for index in 0..archive.len() {
                    let entry = match archive.by_index(index) {
                        Ok(entry) => entry,
                        Err(_) => {
                            archive_failed = true;
                            break;
                        }
                    };
                    if !entry.is_file() {
                        continue;
                    }
                    let Some(canonical) = canonical_geo_upload_name(entry.name()) else {
                        continue;
                    };
                    let dest = next_staging_path(&staging_dir, &mut staged_seq, canonical);
                    let mut output = fs::File::create(&dest)?;
                    let mut limited = entry.take(MAX_GEO_BYTES + 1);
                    let copied_result = std::io::copy(&mut limited, &mut output);
                    if copied_result.is_err() {
                        drop(output);
                        let _ = fs::remove_file(&dest);
                        archive_failed = true;
                        break;
                    }
                    let copied = copied_result.unwrap_or(0);
                    output.flush()?;
                    drop(output);
                    if copied > MAX_GEO_BYTES {
                        return Err(AppError::unprocessable(format!(
                            "Geo 数据校验失败：{canonical} 超过 100 MB 上限"
                        )));
                    }
                    if copied == 0 {
                        let _ = fs::remove_file(&dest);
                        continue;
                    }
                    extracted.push((canonical, dest));
                }
            }
            GeoArchiveKind::Gzip => match decompress_gzip(&bytes)? {
                Some(data) if !data.is_empty() => {
                    let Some(canonical) = gzip_canonical_name(&upload.name, &bytes) else {
                        ignored_archive = true;
                        continue;
                    };
                    let dest = next_staging_path(&staging_dir, &mut staged_seq, canonical);
                    write_staged_geo(&dest, &data)?;
                    extracted.push((canonical, dest));
                }
                Some(_) => archive_failed = true,
                None => archive_failed = true,
            },
            GeoArchiveKind::TarGz => match extract_tar_gz_entries(&bytes)? {
                Some(entries) => {
                    for (canonical, data) in entries {
                        if data.is_empty() {
                            continue;
                        }
                        let dest = next_staging_path(&staging_dir, &mut staged_seq, canonical);
                        write_staged_geo(&dest, &data)?;
                        extracted.push((canonical, dest));
                    }
                }
                None => archive_failed = true,
            },
        }
        if archive_failed || extracted.is_empty() {
            ignored_archive = true;
            for (_, path) in extracted {
                let _ = fs::remove_file(path);
            }
            continue;
        }
        for (canonical, dest) in extracted {
            if !pending.contains_key(canonical) {
                order.push(canonical);
            }
            pending.insert(canonical, dest);
        }
    }
    if order.is_empty() {
        if ignored_archive {
            return Err(AppError::unprocessable(
                "Geo 数据校验失败：未找到有效 Geo 文件（已忽略无效或无关压缩包）",
            ));
        }
        return Err(AppError::unprocessable(
            "Geo 数据校验失败：未识别到有效 Geo 文件",
        ));
    }

    let mut validated: Vec<(&'static str, PathBuf, u64, String)> = Vec::new();
    for &file in &order {
        let Some(temp) = pending.get(file) else {
            continue;
        };
        validate_geo(file, temp).map_err(|error| AppError::unprocessable(error.message))?;
        let bytes = fs::metadata(temp)?.len();
        let digest = file_digest(temp)?;
        validated.push((file, temp.clone(), bytes, digest));
    }
    let references = probe_upload_reference_digests(&order).await;
    let mut staged: Vec<StagedGeo> = Vec::new();
    let mut unchanged: Vec<String> = Vec::new();
    let mut unchanged_markers: Vec<(&'static str, u64, String)> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    for (file, temp, bytes, digest) in validated {
        let target = file_path(runtime_dir, file);
        if let Some((expected, env_key)) = references.get(file) {
            if !digest.eq_ignore_ascii_case(expected) {
                let warning = match env_key {
                    Some(env_key) => format!(
                        "{file} 与固定摘要 {env_key} 不一致（SHA-256 不同），已按上传文件安装"
                    ),
                    None => format!(
                        "{file} 不是 GitHub 最新版本（SHA-256 不一致），已按上传文件安装"
                    ),
                };
                warnings.push(warning);
            }
        }
        if target.is_file() {
            if let Ok(existing_digest) = file_digest(&target) {
                if existing_digest.eq_ignore_ascii_case(&digest) {
                    let existing_bytes = fs::metadata(&target)
                        .map(|meta| meta.len())
                        .unwrap_or(bytes);
                    unchanged_markers.push((file, existing_bytes, existing_digest));
                    unchanged.push(file.to_string());
                    continue;
                }
            }
        }
        staged.push(StagedGeo {
            file,
            temp: Some(temp),
            bytes,
            digest,
            _download_marker: None,
        });
    }

    let installed: Vec<String> = staged.iter().map(|item| item.file.to_string()).collect();
    if !staged.is_empty() {
        commit_staged(runtime_dir, &staged, true)?;
    }
    for (file, bytes, digest) in &unchanged_markers {
        write_ready_marker(runtime_dir, *file, *bytes, digest.as_str())?;
    }
    let geo_status = status(runtime_dir);
    write_mihomo_geo_mode(
        runtime_dir,
        if geo_status.geoip_metadb && geo_status.asn {
            MihomoGeoMode::Metadb
        } else {
            MihomoGeoMode::Country
        },
    )?;
    warnings.extend(sync_mihomo_geo_precedence(runtime_dir));
    let base_message = if installed.is_empty() {
        format!(
            "上传的 Geo 文件与当前文件完全一致，无需替换：{}",
            unchanged.join("、")
        )
    } else if unchanged.is_empty() {
        format!("Geo 数据上传完成：{}", installed.join("、"))
    } else {
        format!(
            "Geo 数据上传完成：已替换 {}；{} 与当前文件完全一致，未替换",
            installed.join("、"),
            unchanged.join("、")
        )
    };
    let message = if warnings.is_empty() {
        base_message
    } else {
        format!("{base_message}；警告：{}", warnings.join("；"))
    };
    Ok(GeoImportResult {
        installed,
        unchanged,
        warnings,
        message,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_geo_files_are_ready_and_mihomo_pair_only_hints() {
        use sha2::{Digest, Sha256};
        let dir =
            std::env::temp_dir().join(format!("vpn-cc-geo-base-ready-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let write_ready = |file: &str, bytes: &[u8]| {
            let digest = Sha256::digest(bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            fs::write(dir.join(file), bytes).unwrap();
            write_ready_marker(&dir, file, bytes.len() as u64, &digest).unwrap();
        };
        for kind in [CoreKind::Mihomo, CoreKind::Xray, CoreKind::SingBox] {
            assert_eq!(readiness_files_for(&dir, kind), BASE_FILES.to_vec());
            assert!(!is_ready_for(&dir, kind));
            assert!(needs_prepare_for(&dir, kind));
        }
        let hint = install_hint_for(&dir, CoreKind::Mihomo).expect("缺少基础文件应提示");
        for name in ["country.mmdb", "geoip.dat", "geosite.dat"] {
            assert!(hint.contains(name));
        }
        assert!(!hint.contains("geoip.metadb"));

        write_ready(GEOSITE_FILE, b"geosite");
        write_ready(GEOIP_FILE, b"geoip");
        write_ready(MMDB_FILE, b"country");
        for kind in [CoreKind::Mihomo, CoreKind::Xray, CoreKind::SingBox] {
            assert!(is_ready_for(&dir, kind));
            assert!(!needs_prepare_for(&dir, kind));
        }
        let hint = install_hint_for(&dir, CoreKind::Mihomo).expect("增强未补齐应提示");
        assert!(hint.contains("geoip.metadb"));
        assert!(hint.contains("GeoLite2-ASN.mmdb"));
        assert!(!hint.contains("不可用"));

        write_ready(GEOIP_META_FILE, b"metadb");
        let hint = install_hint_for(&dir, CoreKind::Mihomo).expect("仅缺少 ASN 应提示");
        assert!(hint.contains("GeoLite2-ASN.mmdb"));
        assert!(!hint.contains("geoip.metadb"));

        write_ready(ASN_FILE, b"asn");
        assert!(install_hint_for(&dir, CoreKind::Mihomo).is_none());
        assert!(install_hint_for_cli(&dir, CoreKind::Mihomo).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn runtime_readiness_follows_core_kind_while_list_requires_base_files() {
        use sha2::{Digest, Sha256};
        let dir = std::env::temp_dir().join(format!(
            "vpn-cc-geo-core-kind-ready-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let write_ready = |file: &str, bytes: &[u8]| {
            let digest = Sha256::digest(bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            fs::write(dir.join(file), bytes).unwrap();
            write_ready_marker(&dir, file, bytes.len() as u64, &digest).unwrap();
        };

        write_ready(GEOSITE_FILE, b"geosite");
        write_ready(GEOIP_FILE, b"geoip");
        assert!(is_ready_for(&dir, CoreKind::Xray));
        assert!(is_ready_for(&dir, CoreKind::SingBox));
        assert!(!is_ready_for(&dir, CoreKind::Mihomo));
        assert!(needs_prepare_for(&dir, CoreKind::Xray));
        let hint = install_hint_for(&dir, CoreKind::Xray).expect("基础三件套未齐应提示");
        assert!(hint.contains("country.mmdb"));

        write_ready(MMDB_FILE, b"country");
        write_ready(GEOIP_META_FILE, b"metadb");
        write_ready(ASN_FILE, b"asn");
        write_mihomo_geo_mode(&dir, MihomoGeoMode::Country).unwrap();
        let warnings = sync_mihomo_geo_precedence(&dir);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(!needs_prepare_for(&dir, CoreKind::Mihomo));
        let hint = install_hint_for(&dir, CoreKind::Mihomo).expect("增强被隐藏应提示未启用");
        assert!(hint.contains("未启用"));
        assert!(!hint.contains("缺少"));
        assert!(install_hint_for_cli(&dir, CoreKind::Mihomo)
            .is_some_and(|text| text.contains("未启用")));

        write_mihomo_geo_mode(&dir, MihomoGeoMode::Metadb).unwrap();
        let warnings = sync_mihomo_geo_precedence(&dir);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(install_hint_for(&dir, CoreKind::Mihomo).is_none());
        assert!(install_hint_for_cli(&dir, CoreKind::Mihomo).is_none());

        fs::remove_file(dir.join(GEOIP_META_FILE)).unwrap();
        fs::remove_file(ready_path(&dir, GEOIP_META_FILE)).unwrap();
        let broken = status(&dir);
        assert!(broken.mmdb);
        assert!(!broken.mihomo_geoip_ready());
        assert!(!is_ready_for(&dir, CoreKind::Mihomo));
        assert!(is_ready_for(&dir, CoreKind::Xray));
        assert!(needs_prepare_for(&dir, CoreKind::Mihomo));
        assert!(!needs_prepare_for(&dir, CoreKind::Xray));
        let hint = install_hint_for(&dir, CoreKind::Mihomo).expect("缺少增强文件应提示");
        assert!(hint.contains("geoip.metadb"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mihomo_geo_mode_switches_active_files_and_keeps_backups() {
        use sha2::{Digest, Sha256};
        let dir = std::env::temp_dir().join(format!("vpn-cc-geo-mode-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for (file, bytes) in [
            (MMDB_FILE, b"country-data".as_slice()),
            (GEOIP_META_FILE, b"meta-data".as_slice()),
            (ASN_FILE, b"asn-data".as_slice()),
        ] {
            fs::write(dir.join(file), bytes).unwrap();
            let digest = Sha256::digest(bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            write_ready_marker(&dir, file, bytes.len() as u64, &digest).unwrap();
        }
        write_mihomo_geo_mode(&dir, MihomoGeoMode::Country).unwrap();
        let warnings = sync_mihomo_geo_precedence(&dir);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(dir.join(MMDB_FILE).is_file());
        assert!(!dir.join(GEOIP_META_FILE).is_file());
        assert!(dir.join(legacy_backup_name(GEOIP_META_FILE)).is_file());
        assert!(!dir.join(ASN_FILE).is_file());
        assert!(dir.join(legacy_backup_name(ASN_FILE)).is_file());
        let country_status = status(&dir);
        assert!(country_status.mmdb_active);
        assert!(!country_status.geoip_metadb_active);
        assert!(!country_status.asn_active);
        assert!(country_status.mihomo_geoip_ready());
        assert!(!country_status.mihomo_asn_ready());
        assert!(country_status.file_ready(GEOIP_META_FILE));
        assert!(country_status.file_ready(ASN_FILE));
        write_mihomo_geo_mode(&dir, MihomoGeoMode::Metadb).unwrap();
        let warnings = sync_mihomo_geo_precedence(&dir);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(!dir.join(MMDB_FILE).is_file());
        assert!(dir.join(legacy_backup_name(MMDB_FILE)).is_file());
        assert!(dir.join(GEOIP_META_FILE).is_file());
        assert!(dir.join(ASN_FILE).is_file());
        let status = status(&dir);
        assert!(!status.mmdb_active);
        assert!(status.geoip_metadb_active);
        assert!(status.asn_active);
        assert!(status.mihomo_geoip_ready());
        assert!(status.mihomo_asn_ready());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn geo_uploads_support_gzip_and_tar_gz_archives() {
        use std::io::Write;
        let bytes = b"geosite-content";
        let mut encoder =
            flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(bytes).unwrap();
        let gz = encoder.finish().unwrap();
        assert_eq!(gzip_canonical_name("geosite.dat.gz", &gz), Some(GEOSITE_FILE));
        assert_eq!(decompress_gzip(&gz).unwrap().unwrap(), bytes.to_vec());

        let name = "bundle/geoip.dat";
        let mut tar = vec![0u8; 512];
        tar[..name.len()].copy_from_slice(name.as_bytes());
        let size_text = format!("{:011o}\0", bytes.len());
        tar[124..136].copy_from_slice(size_text.as_bytes());
        tar[156] = b'0';
        let mut archive = tar;
        archive.extend_from_slice(bytes);
        let pad = (512 - bytes.len() % 512) % 512;
        archive.extend(std::iter::repeat_n(0u8, pad));
        archive.extend(std::iter::repeat_n(0u8, 1024));
        let mut encoder =
            flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&archive).unwrap();
        let tgz = encoder.finish().unwrap();
        let entries = extract_tar_gz_entries(&tgz).unwrap().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, GEOIP_FILE);
        assert_eq!(entries[0].1, bytes.to_vec());
        assert_eq!(
            geo_archive_kind_by_name("geo.zip"),
            Some(GeoArchiveKind::Zip)
        );
        assert_eq!(
            geo_archive_kind_by_name("geo.tgz"),
            Some(GeoArchiveKind::TarGz)
        );
        assert_eq!(
            geo_archive_kind_by_name("geo.tar.gz"),
            Some(GeoArchiveKind::TarGz)
        );
        assert_eq!(
            geo_archive_kind_by_name("geo.dat.gz"),
            Some(GeoArchiveKind::Gzip)
        );
    }

    #[test]
    fn auto_prepare_requires_all_geo_files() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-geo-auto-all-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for kind in [CoreKind::Mihomo, CoreKind::Xray, CoreKind::SingBox] {
            assert_eq!(prepare_files_for(kind), &FILES[..]);
            assert_eq!(readiness_files_for(&dir, kind), BASE_FILES.to_vec());
            assert!(needs_prepare_for(&dir, kind));
            let hint = install_hint_for(&dir, kind).expect("缺少全部 Geo 文件时应提示");
            for name in ["country.mmdb", "geoip.dat", "geosite.dat"] {
                assert!(hint.contains(name));
            }
            assert!(!hint.contains("geoip.metadb"));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn first_entry_prepares_all_files_and_manual_base_upload_skips_reopen() {
        use sha2::{Digest, Sha256};
        let dir = std::env::temp_dir().join(format!(
            "vpn-cc-geo-first-entry-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for kind in [CoreKind::Mihomo, CoreKind::Xray, CoreKind::SingBox] {
            assert_eq!(prepare_files_for(kind), &FILES[..]);
            assert!(needs_prepare_for(&dir, kind));
        }

        for (file, bytes) in [
            (GEOSITE_FILE, b"geosite".as_slice()),
            (GEOIP_FILE, b"geoip".as_slice()),
            (MMDB_FILE, b"country".as_slice()),
        ] {
            let digest = Sha256::digest(bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            fs::write(dir.join(file), bytes).unwrap();
            write_ready_marker(&dir, file, bytes.len() as u64, &digest).unwrap();
        }
        for kind in [CoreKind::Mihomo, CoreKind::Xray, CoreKind::SingBox] {
            assert!(!needs_prepare_for(&dir, kind));
        }
        let hint = install_hint_for(&dir, CoreKind::Mihomo).expect("增强缺省仍应提示");
        assert!(hint.contains("geoip.metadb"));
        assert!(hint.contains("GeoLite2-ASN.mmdb"));
        assert!(!hint.contains("不可用"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn commit_failure_restores_previous_ready_files() {
        use sha2::{Digest, Sha256};
        let dir = std::env::temp_dir().join(format!("vpn-cc-geo-rollback-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let old = b"old-geosite";
        let old_digest = Sha256::digest(old)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let target = dir.join(GEOSITE_FILE);
        fs::write(&target, old).unwrap();
        write_ready_marker(&dir, GEOSITE_FILE, old.len() as u64, &old_digest).unwrap();
        assert!(file_ready(&dir, GEOSITE_FILE));

        let new_temp = temp_path(&dir, GEOSITE_FILE);
        fs::write(&new_temp, b"new-geosite").unwrap();
        let missing_temp = temp_path(&dir, GEOIP_FILE);
        let staged = vec![
            StagedGeo {
                file: GEOSITE_FILE,
                temp: Some(new_temp),
                bytes: 11,
                digest: "1".repeat(64),
                _download_marker: None,
            },
            StagedGeo {
                file: GEOIP_FILE,
                temp: Some(missing_temp),
                bytes: 1,
                digest: "2".repeat(64),
                _download_marker: None,
            },
        ];
        assert!(commit_staged(&dir, &staged, true).is_err());
        assert_eq!(fs::read(&target).unwrap(), old);
        assert!(file_ready(&dir, GEOSITE_FILE));
        assert!(!dir.join(GEOIP_FILE).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn manual_file_with_matching_digest_is_reused() {
        use sha2::{Digest, Sha256};
        let dir = std::env::temp_dir().join(format!("vpn-cc-geo-manual-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = "manual-test.dat";
        let bytes = b"manually-placed-geo-data";
        let digest = Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        fs::write(dir.join(file), bytes).unwrap();
        let client = build_client().unwrap();
        let mut digests = HashMap::new();
        digests.insert(file.to_string(), digest.clone());
        let release = GeoRelease {
            base: "https://invalid.example/release".to_string(),
            digests,
            sizes: HashMap::new(),
        };
        let size = download_to_runtime(&client, file, &dir, &release, true, true, true, |_, _| {
            panic!("复用有效手动文件时不应下载");
        })
        .await
        .expect("复用有效手动文件");
        assert_eq!(size, bytes.len() as u64);
        assert!(file_ready(&dir, file));
        assert_eq!(fs::read(dir.join(file)).unwrap(), bytes);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ready_file_must_match_the_requested_release() {
        use sha2::{Digest, Sha256};
        let dir = std::env::temp_dir().join(format!("vpn-cc-geo-release-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = "release-test.dat";
        let bytes = b"release-test-data";
        let digest = Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        fs::write(dir.join(file), bytes).unwrap();
        write_ready_marker(&dir, file, bytes.len() as u64, &digest).unwrap();
        let mut digests = HashMap::new();
        digests.insert(file.to_string(), digest);
        let mut release = GeoRelease {
            base: "https://invalid.example/release".to_string(),
            digests,
            sizes: HashMap::new(),
        };
        assert!(ready_matches_release(&dir, file, &release));
        release.digests.insert(file.to_string(), "0".repeat(64));
        assert!(!ready_matches_release(&dir, file, &release));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn digest_parsing_requires_complete_sha256() {
        let digest = "a".repeat(64);
        assert_eq!(
            parse_sha256sum(&format!("{digest}  geoip.dat\n")),
            Some(digest.clone())
        );
        assert_eq!(
            parse_sha256sum(&format!("\u{feff}sha256:{}\r\n", "B".repeat(64))),
            Some("b".repeat(64))
        );
        assert_eq!(parse_sha256sum("xyz"), None);
        assert_eq!(parse_sha256sum(""), None);
        assert_eq!(valid_digest("sha256:xyz"), None);
        assert_eq!(valid_digest(&"AB".repeat(32)), Some("ab".repeat(32)));
        assert_eq!(geo_progress_percent(0, 2, 50, Some(100)), 25);
        assert_eq!(geo_progress_percent(1, 2, 100, Some(100)), 100);
        assert_eq!(geo_progress_percent(0, 2, 50, None), 0);
    }

    #[test]
    fn geo_digest_routes_follow_cdn_mode_and_configured_mirrors() {
        let remote = "geosite.dat.sha256sum";
        let base = GEO_RELEASE_BASE;
        let mirror = "https://gh-proxy.com/".to_string();
        let mixed = geo_route_groups_for(
            MirrorMode::Mixed,
            false,
            vec![mirror.clone()],
            remote,
            base,
        );
        assert_eq!(mixed.len(), 1);
        let urls: Vec<&str> = mixed[0].iter().map(|(_, url)| url.as_str()).collect();
        assert!(urls
            .iter()
            .any(|url| url.contains("fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat.sha256sum")));
        assert!(urls.iter().any(|url| *url == format!("{base}/{remote}")));
        assert!(urls
            .iter()
            .any(|url| url.starts_with("https://gh-proxy.com/https://github.com/")));

        let direct = geo_route_groups_for(
            MirrorMode::Direct,
            false,
            vec![mirror.clone()],
            remote,
            base,
        );
        assert_eq!(direct[0][0].1, format!("{base}/{remote}"));
        assert!(direct[1]
            .iter()
            .all(|(_, url)| !url.contains("api.github.com")));

        let mirror_first = geo_route_groups_for(
            MirrorMode::Mirror,
            false,
            vec![mirror],
            remote,
            base,
        );
        assert!(mirror_first[0][0].1.starts_with("https://gh-proxy.com/"));

        let direct_data = geo_route_groups_for(
            MirrorMode::Direct,
            false,
            vec!["https://gh-proxy.com/".to_string()],
            "geosite.dat",
            base,
        );
        assert_eq!(direct_data.len(), 2);
        assert_eq!(direct_data[0][0].1, format!("{base}/geosite.dat"));
        assert!(direct_data[1]
            .iter()
            .any(|(_, url)| url.contains("fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat")));
        assert!(direct_data[1]
            .iter()
            .any(|(_, url)| url.starts_with("https://gh-proxy.com/")));

        let direct_only = geo_route_groups_for(
            MirrorMode::Mixed,
            true,
            vec!["https://gh-proxy.com/".to_string()],
            remote,
            base,
        );
        assert_eq!(
            direct_only,
            vec![vec![("GitHub 直连".to_string(), format!("{base}/{remote}"))]]
        );
    }

    #[test]
    fn xray_fast_path_requires_source_ready_markers() {
        use sha2::{Digest, Sha256};
        let dir = std::env::temp_dir().join(format!("vpn-cc-ready-fast-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let assets = xray_assets_dir(&dir);
        fs::create_dir_all(&assets).unwrap();
        for (source, target) in [(GEOSITE_FILE, "geosite.dat"), (GEOIP_FILE, "geoip.dat")] {
            let bytes = source.as_bytes();
            let digest = Sha256::digest(bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            fs::write(dir.join(source), bytes).unwrap();
            fs::write(assets.join(target), bytes).unwrap();
            fs::write(
                ready_path(&dir, source),
                format!("bytes={}\nsha256={digest}\n", bytes.len()),
            )
            .unwrap();
        }
        assert!(xray_assets_up_to_date(&dir, &assets));
        fs::remove_file(ready_path(&dir, GEOIP_FILE)).unwrap();
        assert!(!xray_assets_up_to_date(&dir, &assets));
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn active_json_old_lock_is_not_taken_over() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-json-active-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("geo.lock");
        let owner = GeoLockOwner {
            pid: std::process::id(),
            process_start: crate::daemon::process_start_key(std::process::id()),
        };
        assert!(owner.process_start.is_some());
        let raw = serde_json::to_string(&owner).unwrap();
        fs::write(&path, &raw).unwrap();
        let old = std::time::SystemTime::now() - GEO_LOCK_STALE_AGE * 2;
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(old))
            .unwrap();
        let lock = acquire_geo_lock_timeout(&dir, Duration::from_millis(100))
            .await
            .expect("检查活跃 JSON 锁");
        assert!(lock.is_none());
        assert_eq!(fs::read_to_string(&path).unwrap(), raw);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fresh_current_pid_numeric_lock_remains_active() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-legacy-active-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("geo.lock");
        let raw = std::process::id().to_string();
        fs::write(&path, &raw).unwrap();
        let lock = acquire_geo_lock_timeout(&dir, Duration::from_millis(100))
            .await
            .expect("检查新数字锁");
        assert!(lock.is_none());
        assert_eq!(fs::read_to_string(&path).unwrap(), raw);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn json_lock_release_matches_owner() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-json-release-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("geo.lock");
        let lock = acquire_geo_lock_timeout(&dir, Duration::from_millis(100))
            .await
            .expect("获取 JSON 锁")
            .expect("锁可用");
        let raw = fs::read_to_string(&path).unwrap();
        let GeoLockHolder::Json(owner) = parse_geo_lock_holder(&raw) else {
            panic!("新锁应为 JSON owner");
        };
        assert_eq!(owner.pid, std::process::id());
        assert!(owner.process_start.is_some());
        drop(lock);
        assert!(!path.exists());

        let lock = acquire_geo_lock_timeout(&dir, Duration::from_millis(100))
            .await
            .expect("再次获取 JSON 锁")
            .expect("锁可用");
        let foreign = GeoLockOwner {
            pid: owner.pid,
            process_start: Some("other-process-instance".to_string()),
        };
        fs::write(&path, serde_json::to_string(&foreign).unwrap()).unwrap();
        drop(lock);
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            serde_json::to_string(&foreign).unwrap()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn dead_json_owner_without_start_is_retired_immediately() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-json-dead-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("geo.lock");
        let owner = GeoLockOwner {
            pid: u32::MAX,
            process_start: Some("dead-process".to_string()),
        };
        fs::write(&path, serde_json::to_string(&owner).unwrap()).unwrap();
        let lock = acquire_geo_lock_timeout(&dir, Duration::from_millis(100))
            .await
            .expect("检查已死亡 Owner")
            .expect("新锁应可获取");
        drop(lock);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn reused_pid_json_lock_is_retired() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-json-reused-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("geo.lock");
        let old_owner = GeoLockOwner {
            pid: std::process::id(),
            process_start: Some("previous-process-instance".to_string()),
        };
        fs::write(&path, serde_json::to_string(&old_owner).unwrap()).unwrap();
        let lock = acquire_geo_lock_timeout(&dir, Duration::from_millis(100))
            .await
            .expect("回收 PID 复用锁");
        assert!(lock.is_some());
        drop(lock);
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn stale_numeric_pid_lock_is_retired() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-lock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("geo.lock");
        fs::write(&path, "4294967295").unwrap();
        let old = std::time::SystemTime::now() - GEO_LOCK_STALE_AGE * 2;
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(old))
            .unwrap();
        let lock = acquire_geo_lock_timeout(&dir, Duration::from_millis(100))
            .await
            .expect("获取过期锁");
        assert!(lock.is_some());
        let raw = fs::read_to_string(&path).unwrap();
        let GeoLockHolder::Json(owner) = parse_geo_lock_holder(&raw) else {
            panic!("回收后应写入 JSON 锁");
        };
        assert_eq!(owner.pid, std::process::id());
        assert!(owner.process_start.is_some());
        drop(lock);
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cancel_prepare_invalidates_active_generation() {
        let generation = PREPARE_GENERATION.load(Ordering::SeqCst);
        cancel_prepare();
        assert!(prepare_cancelled(generation));
    }
}
