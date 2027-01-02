use crate::core::model::types::*;

fn summarize_probe_samples(samples: &[Option<u32>]) -> (Option<u32>, bool, Option<f64>, Option<u32>) {
    if samples.is_empty() {
        return (None, false, None, None);
    }
    let successes: Vec<u32> = samples
        .iter()
        .filter_map(|item| *item)
        .filter(|delay| *delay > 0)
        .collect();
    let alive = !successes.is_empty();
    let loss_rate = {
        let failed = samples.len().saturating_sub(successes.len());
        let value = (failed as f64 / samples.len() as f64 * 1000.0).round() / 10.0;
        Some(value)
    };
    if !alive {
        return (None, false, loss_rate, None);
    }
    let sum: u64 = successes.iter().map(|delay| *delay as u64).sum();
    let delay = Some((sum as f64 / successes.len() as f64).round().max(1.0) as u32);
    let jitter = if successes.len() >= 2 {
        let total: u64 = successes
            .windows(2)
            .map(|pair| pair[0].abs_diff(pair[1]) as u64)
            .sum();
        Some((total as f64 / (successes.len() - 1) as f64).round() as u32)
    } else {
        None
    };
    (delay, true, loss_rate, jitter)
}

#[derive(Clone, Copy, Debug)]
struct ProbeOutcome {
    delay: Option<u32>,
    loss_rate: Option<f64>,
    jitter: Option<u32>,
}

fn external_proxy_supported(kind: CoreKind, proxy: &crate::config::Proxy) -> bool {
    match kind {
        CoreKind::Xray => crate::config::xray::supports_proxy(proxy),
        CoreKind::SingBox => crate::config::singbox::supports_proxy(proxy),
        CoreKind::Mihomo => false,
    }
}

fn probe_settings_from_store(
    store: &Arc<std::sync::Mutex<crate::store::Store>>,
) -> (u8, u8, u32) {
    let store = lock_store(store);
    let settings = store.settings();
    (
        settings
            .probe_samples
            .clamp(crate::store::PROBE_SAMPLES_MIN, crate::store::PROBE_SAMPLES_MAX),
        settings.probe_concurrency.clamp(
            crate::store::PROBE_CONCURRENCY_MIN,
            crate::store::PROBE_CONCURRENCY_MAX,
        ),
        settings
            .probe_timeout_ms
            .clamp(crate::store::PROBE_TIMEOUT_MIN, crate::store::PROBE_TIMEOUT_MAX),
    )
}

use crate::core::assets::geo;
use crate::core::control::traffic;
use crate::core::kind::CoreKind;
use crate::core::logs::logparse;
use crate::core::process;
use crate::platform::process::ports as proc;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, oneshot, watch};

use crate::config::mihomo::{write_mihomo_config, ConfigOptions};
use crate::config::singbox::{write_singbox_config, SingBoxOptions};
use crate::config::xray::{write_xray_config, XrayOptions, XraySchema};
use crate::config::{
    is_asn_rule, is_geoip_rule, is_geosite_rule, public_proxy, CaptureMode, NodeTags, Proxy,
    ProxyMode, PublicNode,
};
use crate::error::{AppError, AppResult};
use crate::paths;
use crate::redact::{redact, truncate_chars};
use crate::runtime_lock::{
    acquire_runtime_file_lock, try_acquire_runtime_file_lock, RuntimeFileLockGuard,
};
use crate::store::{lock_store, now_iso, Store};
use crate::core::process::tun::*;
use crate::core::connections::*;
use crate::core::probe::*;
use crate::system_proxy::{
    process_is_running, process_matches, process_name, Platform, SystemProxyManager,
};

use crate::core::control::api::Controller;

const MAX_LOGS: usize = 200;
const MAX_LOG_FILE_BYTES: u64 = 512 * 1024;
const MAX_PENDING_LOGS: usize = 1000;
const EXTERNAL_PROBE_BATCH: usize = 64;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
static PROBE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
const LOG_MESSAGE_LIMIT: usize = 600;
const READY_TIMEOUT_SECONDS: u64 = 30;
const MAX_CONNECTIONS: usize = 150;
const XRAY_RESOLVE_MAX_ATTEMPTS: u8 = 8;
const XRAY_SNIFF_SESSION_TTL: Duration = Duration::from_secs(30);
const XRAY_SNIFF_SESSION_LIMIT: usize = 1024;
pub const UNKNOWN_PROCESS: &str = "未知进程";
const LEGACY_START_CLOCK_SLACK: Duration = Duration::from_secs(5);
const LEGACY_START_SESSION_MAX_AGE: Duration = Duration::from_secs(120);
const LOCK_INVALID_GRACE: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Session {
    pid: u32,
    #[serde(default)]
    owner_pid: u32,
    #[serde(default)]
    owner_process_start: Option<String>,
    #[serde(default)]
    mode: String,
    controller_port: u16,
    secret: String,
    mixed_port: u16,
    #[serde(default)]
    version: String,
    #[serde(default)]
    exe: String,
    #[serde(default)]
    core_kind: Option<CoreKind>,
    #[serde(default)]
    proxy_mode: Option<ProxyMode>,
    #[serde(default)]
    capture_mode: Option<CaptureMode>,
    #[serde(default)]
    process_start: Option<String>,
    #[serde(default)]
    starting: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SharedRuntimeState {
    #[serde(default)]
    owner_pid: u32,
    #[serde(default)]
    owner_process_start: Option<String>,
    #[serde(default)]
    starting: bool,
    #[serde(default)]
    busy: bool,
    #[serde(default)]
    last_error: String,
    #[serde(default)]
    restart_pending: bool,
    #[serde(default)]
    crash_restarts: u32,
}

pub const HOST_MODE_START: &str = "cli";
pub const HOST_MODE_DAEMON: &str = "daemon";
pub const HOST_MODE_WEB: &str = "web";
pub const HOST_MODE_TUI: &str = "tui";

enum AutomaticStart {
    Started,
    Cancelled,
    Failed(AppError),
}

struct CoreInner {
    state: CoreState,
    busy: bool,
    stopping: bool,
    pid: Option<u32>,
    process_start: Option<String>,
    secret: String,
    version: String,
    last_error: String,
    delays: HashMap<String, (Option<u32>, bool)>,
    quality: HashMap<String, NodeQuality>,
    delay_tested_at: HashMap<String, DelayRecord>,
    kill_tx: Option<oneshot::Sender<()>>,
    traffic_cancel: Option<watch::Sender<bool>>,
    traffic_task: Option<tokio::task::JoinHandle<()>>,
    failover_cancel: Option<watch::Sender<bool>>,
    failover_task: Option<tokio::task::JoinHandle<()>>,
    failover_generation: u64,
    failover_pending_active: Option<String>,
    live_monitor_key: Option<String>,
    proxy_seen: HashMap<String, (u64, u64)>,
    proxy_process_cache: HashMap<String, String>,
    proxy_upload_total: u64,
    proxy_download_total: u64,
    xray_conns: VecDeque<XrayConn>,
    xray_sniff_sessions: HashMap<String, XraySniffSession>,
    xray_seq: u64,
    xray_snapshot_at: Instant,
    xray_upload_total: u64,
    xray_download_total: u64,
    host_mode: String,
    running_kind: Option<CoreKind>,
    running_port: Option<u16>,
    running_mode: Option<ProxyMode>,
    running_settings: Option<crate::store::Settings>,
    owner_active: bool,
    crash_restarts: u32,
    crash_window_start: Option<Instant>,
    crash_restart_gen: u64,
    crash_restart_pending: bool,
    exit_requested: bool,
    active_probes: HashMap<u32, Option<String>>,
    #[cfg_attr(not(windows), allow(dead_code))]
    core_job: Option<ProcessJobHandle>,
}

#[cfg(windows)]
type ProcessJobHandle = crate::service::ProcessJobHandle;
#[cfg(not(windows))]
type ProcessJobHandle = ();

#[cfg(windows)]
fn assign_process_job(child: &tokio::process::Child) -> Option<ProcessJobHandle> {
    crate::service::assign_process_job(child)
}

#[cfg(not(windows))]
fn assign_process_job(_child: &tokio::process::Child) -> Option<ProcessJobHandle> {
    None
}

#[derive(Clone)]
struct TrackedCoreProcess {
    pid: u32,
    process_start: Option<String>,
    legacy_verified: bool,
}

impl TrackedCoreProcess {
    fn new(pid: u32, process_start: Option<String>) -> Self {
        Self {
            pid,
            process_start,
            legacy_verified: false,
        }
    }

    fn legacy(pid: u32, process_start: Option<String>) -> Self {
        Self {
            pid,
            process_start,
            legacy_verified: true,
        }
    }

    fn can_terminate(&self) -> bool {
        self.process_start.is_some() || self.legacy_verified
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StartupLockOwner {
    pid: u32,
    #[serde(default)]
    process_start: Option<String>,
}

fn normalized_start(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|value| !value.is_empty())
}

fn parse_startup_lock_owner(raw: &str) -> Option<StartupLockOwner> {
    let text = raw.trim();
    if text.is_empty() {
        return None;
    }
    if text.starts_with('{') {
        let mut owner: StartupLockOwner = serde_json::from_str(text).ok()?;
        if owner.pid == 0 {
            return None;
        }
        owner.process_start = normalized_start(owner.process_start.as_deref()).map(str::to_string);
        return Some(owner);
    }
    let pid = text.parse::<u32>().ok().filter(|pid| *pid > 0)?;
    Some(StartupLockOwner {
        pid,
        process_start: None,
    })
}

fn startup_lock_owner_live(path: &Path, owner: &StartupLockOwner) -> bool {
    if owner.pid == 0 || !process_is_running(owner.pid) {
        return false;
    }
    match normalized_start(owner.process_start.as_deref()) {
        Some(expected) => crate::daemon::process_start_key(owner.pid).as_deref() == Some(expected),
        None => {
            crate::daemon::is_managed_process(owner.pid)
                && crate::daemon::legacy_lock_identity_matches(path, owner.pid)
                && !std::fs::metadata(path)
                    .ok()
                    .and_then(|meta| meta.modified().ok())
                    .and_then(|time| time.elapsed().ok())
                    .is_some_and(|elapsed| elapsed > LOCK_INVALID_GRACE)
        }
    }
}

#[derive(Debug)]
struct StartupLock {
    path: PathBuf,
    owner: StartupLockOwner,
}

impl StartupLock {
    fn acquire(path: &Path) -> AppResult<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mine = StartupLockOwner {
            pid: std::process::id(),
            process_start: normalized_start(
                crate::daemon::process_start_key(std::process::id()).as_deref(),
            )
            .map(str::to_string),
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
            {
                Ok(mut file) => {
                    use std::io::Write;
                    let body = serde_json::to_vec(&mine).map_err(|error| {
                        AppError::internal(format!("核心启动锁序列化失败：{error}"))
                    })?;
                    if let Err(error) = file.write_all(&body).and_then(|_| file.sync_all()) {
                        drop(file);
                        let _ = std::fs::remove_file(path);
                        return Err(error.into());
                    }
                    return Ok(Self {
                        path: path.to_path_buf(),
                        owner: mine,
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let mut raw = std::fs::read_to_string(path).unwrap_or_default();
                    let mut holder = parse_startup_lock_owner(&raw);
                    if holder.is_none() {
                        std::thread::sleep(Duration::from_millis(50));
                        raw = std::fs::read_to_string(path).unwrap_or_default();
                        holder = parse_startup_lock_owner(&raw);
                    }
                    match holder {
                        Some(owner) => {
                            if startup_lock_owner_live(path, &owner) {
                                return Err(AppError::conflict(format!(
                                    "另一个 vpn-cc 进程（PID {}）正在启动核心，请稍后重试",
                                    owner.pid
                                )));
                            }
                            if !crate::store::retire_stale_lock(path, &raw) {
                                if Instant::now() >= deadline {
                                    return Err(AppError::conflict(
                                        "无法获取核心启动锁，请稍后重试",
                                    ));
                                }
                                std::thread::sleep(Duration::from_millis(20));
                            }
                        }
                        None => {
                            let stale = std::fs::metadata(path)
                                .ok()
                                .and_then(|meta| meta.modified().ok())
                                .and_then(|time| time.elapsed().ok())
                                .is_some_and(|elapsed| elapsed > LOCK_INVALID_GRACE);
                            if !stale {
                                if Instant::now() >= deadline {
                                    return Err(AppError::conflict(
                                        "核心启动锁文件异常或尚未写入完成，请稍后重试",
                                    ));
                                }
                                std::thread::sleep(Duration::from_millis(20));
                                continue;
                            }
                            if !crate::store::retire_stale_lock(path, &raw) {
                                if Instant::now() >= deadline {
                                    return Err(AppError::conflict(
                                        "无法获取核心启动锁，请稍后重试",
                                    ));
                                }
                                std::thread::sleep(Duration::from_millis(20));
                            }
                        }
                    }
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
    async fn acquire_wait(path: &Path, timeout: Duration) -> AppResult<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mine = StartupLockOwner {
            pid: std::process::id(),
            process_start: normalized_start(
                crate::daemon::process_start_key(std::process::id()).as_deref(),
            )
            .map(str::to_string),
        };
        let deadline = Instant::now() + timeout;
        loop {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
            {
                Ok(mut file) => {
                    use std::io::Write;
                    let body = serde_json::to_vec(&mine).map_err(|error| {
                        AppError::internal(format!("核心生命周期锁序列化失败：{error}"))
                    })?;
                    if let Err(error) = file.write_all(&body).and_then(|_| file.sync_all()) {
                        drop(file);
                        let _ = std::fs::remove_file(path);
                        return Err(error.into());
                    }
                    return Ok(Self {
                        path: path.to_path_buf(),
                        owner: mine.clone(),
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let mut raw = std::fs::read_to_string(path).unwrap_or_default();
                    let mut holder = parse_startup_lock_owner(&raw);
                    if holder.is_none() {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        raw = std::fs::read_to_string(path).unwrap_or_default();
                        holder = parse_startup_lock_owner(&raw);
                    }
                    let stale = match holder {
                        Some(owner) => !startup_lock_owner_live(path, &owner),
                        None => std::fs::metadata(path)
                            .ok()
                            .and_then(|meta| meta.modified().ok())
                            .and_then(|time| time.elapsed().ok())
                            .is_some_and(|elapsed| elapsed > LOCK_INVALID_GRACE),
                    };
                    if stale {
                        crate::store::retire_stale_lock(path, &raw);
                    }
                    if Instant::now() >= deadline {
                        return Err(AppError::conflict(
                            "等待其他 vpn-cc 进程完成核心生命周期操作超时，请稍后重试",
                        ));
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}

impl Drop for StartupLock {
    fn drop(&mut self) {
        let raw = std::fs::read_to_string(&self.path).unwrap_or_default();
        let Some(owner) = parse_startup_lock_owner(&raw) else {
            return;
        };
        if owner.pid == self.owner.pid && owner.process_start == self.owner.process_start {
            crate::store::remove_file_if_matches(&self.path, &raw);
        }
    }
}

struct XrayConn {
    at: Instant,
    row: ConnectionRow,
    source_port: Option<u16>,
    resolve_attempts: u8,
}

struct XraySniffSession {
    at: Instant,
    network: String,
    source_port: Option<u16>,
    host: String,
    port: String,
    domain: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct XrayConnectionSnapshot {
    at: String,
    connections: Connections,
}

struct StopTransitionGuard {
    core: Arc<MihomoCore>,
}

impl Drop for StopTransitionGuard {
    fn drop(&mut self) {
        let mut inner = self.core.lock();
        self.core.controller_epoch.fetch_add(1, Ordering::SeqCst);
        inner.stopping = false;
    }
}

impl Default for CoreInner {
    fn default() -> Self {
        Self {
            state: CoreState::Stopped,
            busy: false,
            stopping: false,
            pid: None,
            process_start: None,
            secret: String::new(),
            version: String::new(),
            last_error: String::new(),
            delays: HashMap::new(),
            quality: HashMap::new(),
            delay_tested_at: HashMap::new(),
            kill_tx: None,
            traffic_cancel: None,
            traffic_task: None,
            failover_cancel: None,
            failover_task: None,
            failover_generation: 0,
            failover_pending_active: None,
            live_monitor_key: None,
            proxy_seen: HashMap::new(),
            proxy_process_cache: HashMap::new(),
            proxy_upload_total: 0,
            proxy_download_total: 0,
            xray_conns: VecDeque::new(),
            xray_sniff_sessions: HashMap::new(),
            xray_seq: 0,
            xray_snapshot_at: Instant::now(),
            xray_upload_total: 0,
            xray_download_total: 0,
            host_mode: HOST_MODE_TUI.to_string(),
            running_kind: None,
            running_port: None,
            running_mode: None,
            running_settings: None,
            owner_active: false,
            crash_restarts: 0,
            crash_window_start: None,
            crash_restart_gen: 0,
            crash_restart_pending: false,
            exit_requested: false,
            active_probes: HashMap::new(),
            core_job: None,
        }
    }
}

pub struct CoreOptions {
    pub core_path: Option<PathBuf>,
    pub controller_port: u16,
}

fn acquire_log_lock(runtime_dir: &Path) -> AppResult<RuntimeFileLockGuard> {
    acquire_runtime_file_lock(
        &runtime_dir.join("logs.lock"),
        "等待运行日志锁超时，请稍后重试",
    )
}

fn log_epoch_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("core.log.epoch")
}

fn read_shared_log_epoch(runtime_dir: &Path) -> u64 {
    std::fs::read_to_string(log_epoch_path(runtime_dir))
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

fn write_shared_log_epoch(runtime_dir: &Path, epoch: u64) -> AppResult<()> {
    crate::store::atomic_write_text(&log_epoch_path(runtime_dir), &format!("{epoch}\n"), true)
}

fn truncate_shared_log_files(runtime_dir: &Path) -> AppResult<()> {
    let path = runtime_dir.join("core.log");
    if path.is_file() {
        let file = std::fs::OpenOptions::new().write(true).open(&path)?;
        file.set_len(0)?;
        drop(file);
        crate::config::mihomo::restrict_file(&path);
    }
    let rotated = path.with_extension("log.1");
    if rotated.is_file() {
        let _ = std::fs::remove_file(&rotated);
    }
    Ok(())
}

fn parse_log_entries(path: &Path, limit: usize, epoch: u64) -> Vec<LogEntry> {
    let Ok(content) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut entries: Vec<LogEntry> = content
        .lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, '\t');
            let timestamp = parts.next()?.to_string();
            let level = parts.next()?.to_string();
            let message = parts.next()?.to_string();
            let chain =
                logparse::detect_chain_from_message(&message).map(|chain| chain.to_string());
            Some(LogEntry {
                timestamp,
                level,
                message,
                chain,
                epoch,
            })
        })
        .collect();
    entries.reverse();
    entries.truncate(limit);
    entries
}

pub struct RuleTestGuard {
    _lock: RuntimeFileLockGuard,
}

pub struct MihomoCore {
    store: Arc<Mutex<Store>>,
    inner: Mutex<CoreInner>,
    exit_cleanup_lock: tokio::sync::Mutex<()>,
    stop_lock: tokio::sync::Mutex<()>,
    transition_lock: tokio::sync::Mutex<()>,
    failover_commit: tokio::sync::Mutex<()>,
    logs: Mutex<VecDeque<LogEntry>>,
    pending_logs: Mutex<VecDeque<LogEntry>>,
    last_tail_logs: Mutex<Vec<LogEntry>>,
    log_epoch: Mutex<u64>,
    log_gate: Mutex<()>,
    system_proxy: SystemProxyManager,
    events: broadcast::Sender<CoreEvent>,
    node_emit_gate: Mutex<Option<Instant>>,
    controller_port: u16,
    runtime_dir: PathBuf,
    session_path: PathBuf,
    core_path: Option<PathBuf>,
    http: reqwest::Client,
    controller_gate: Arc<tokio::sync::RwLock<()>>,
    controller_epoch: Arc<AtomicU64>,
}

impl MihomoCore {
    pub fn new(store: Arc<Mutex<Store>>, options: CoreOptions) -> Arc<Self> {
        let (events, _) = broadcast::channel(256);
        let runtime_dir = paths::runtime_dir();
        let session_path = runtime_dir.join("session.json");
        let http = reqwest::Client::builder()
            .no_proxy()
            .pool_max_idle_per_host(0)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Arc::new(Self {
            store,
            inner: Mutex::new(CoreInner::default()),
            exit_cleanup_lock: tokio::sync::Mutex::new(()),
            stop_lock: tokio::sync::Mutex::new(()),
            transition_lock: tokio::sync::Mutex::new(()),
            failover_commit: tokio::sync::Mutex::new(()),
            logs: Mutex::new(VecDeque::new()),
            pending_logs: Mutex::new(VecDeque::new()),
            last_tail_logs: Mutex::new(Vec::new()),
            log_epoch: Mutex::new(0),
            log_gate: Mutex::new(()),
            system_proxy: SystemProxyManager::new(Platform::current(), paths::backup_path()),
            events,
            node_emit_gate: Mutex::new(None),
            controller_port: options.controller_port,
            runtime_dir,
            session_path,
            core_path: options.core_path,
            http,
            controller_gate: Arc::new(tokio::sync::RwLock::new(())),
            controller_epoch: Arc::new(AtomicU64::new(0)),
        })
    }

    fn lock(&self) -> MutexGuard<'_, CoreInner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn subscribe(&self) -> broadcast::Receiver<CoreEvent> {
        self.events.subscribe()
    }

    pub async fn initialize(self: &Arc<Self>) {
        if let Err(error) = self.system_proxy.recover().await {
            self.add_log(&format!("系统代理还原失败：{}", error.message), "error");
        }
    }

    pub fn begin_exit(&self) {
        let (probes, failover_cancel, failover_task) = {
            let mut inner = self.lock();
            inner.exit_requested = true;
            inner.crash_restart_pending = false;
            inner.crash_restart_gen = inner.crash_restart_gen.wrapping_add(1);
            inner.failover_generation = inner.failover_generation.wrapping_add(1);
            (
                inner
                    .active_probes
                    .iter()
                    .map(|(pid, process_start)| (*pid, process_start.clone()))
                    .collect::<Vec<_>>(),
                inner.failover_cancel.take(),
                inner.failover_task.take(),
            )
        };
        if let Some(cancel) = failover_cancel {
            let _ = cancel.send(true);
        }
        if let Some(task) = failover_task {
            task.abort();
        }
        for (pid, process_start) in probes {
            crate::platform::process::kill_process_tree_if_matches(
                pid,
                process_start.as_deref(),
            );
        }
    }

    pub async fn ensure_exit_processes_stopped(&self) -> AppResult<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let entries: Vec<(u32, Option<String>)> = {
                let inner = self.lock();
                inner
                    .active_probes
                    .iter()
                    .map(|(pid, process_start)| (*pid, process_start.clone()))
                    .collect()
            };
            if entries.is_empty() {
                return Ok(());
            }
            let mut alive = Vec::new();
            let mut stopped = Vec::new();
            for (pid, process_start) in entries {
                if probe_process_alive(pid, process_start.as_deref()) {
                    crate::platform::process::kill_process_tree_if_matches(
                        pid,
                        process_start.as_deref(),
                    );
                    alive.push((pid, process_start));
                } else {
                    stopped.push((pid, process_start));
                }
            }
            if !stopped.is_empty() {
                let mut inner = self.lock();
                for (pid, process_start) in stopped {
                    if inner.active_probes.get(&pid) == Some(&process_start) {
                        inner.active_probes.remove(&pid);
                    }
                }
            }
            if alive.is_empty() {
                let remaining = {
                    let inner = self.lock();
                    !inner.active_probes.is_empty()
                };
                if !remaining {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            if Instant::now() >= deadline {
                let list = alive
                    .iter()
                    .map(|(pid, _)| pid.to_string())
                    .collect::<Vec<_>>()
                    .join("、");
                return Err(AppError::internal(format!(
                    "测速子进程未能停止（PID {list}），无法退出 Web 服务"
                )));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    pub fn cancel_exit(self: &Arc<Self>) {
        {
            let mut inner = self.lock();
            inner.exit_requested = false;
        }
        if self.is_running() {
            self.start_failover_monitor();
        }
    }

    pub fn is_exiting(&self) -> bool {
        self.lock().exit_requested
    }

    fn ensure_system_proxy_restored(&self) -> AppResult<()> {
        if self.system_proxy.status().enabled {
            return Err(AppError::internal(
                "系统代理尚未确认还原，无法退出 Web 服务，请手动检查系统代理设置",
            ));
        }
        Ok(())
    }

    pub async fn restore_network_for_exit(self: &Arc<Self>) -> AppResult<()> {
        if self.system_proxy.status().enabled {
            self.system_proxy.recover().await.map_err(|error| {
                AppError::internal(format!("系统代理还原失败：{}", error.message))
            })?;
        }
        self.ensure_system_proxy_restored()?;
        self.restore_tun_for_exit().await?;
        self.ensure_system_proxy_restored()
    }

    fn rule_test_lock_path(&self) -> PathBuf {
        self.runtime_dir.join("rule-test.lock")
    }

    pub fn begin_rule_test(&self) -> AppResult<RuleTestGuard> {
        let lock = try_acquire_runtime_file_lock(&self.rule_test_lock_path())?.ok_or_else(|| {
            AppError::conflict("核心正在切换或另一项分流测试正在进行中，请稍后重试")
        })?;
        Ok(RuleTestGuard { _lock: lock })
    }

    pub fn core_kind(&self) -> CoreKind {
        if let Some(kind) = self.lock().running_kind {
            return kind;
        }
        if let Some(kind) = self.live_session().and_then(|session| session.core_kind) {
            return kind;
        }
        let store = lock_store(&self.store);
        store.settings().core_type
    }

    pub fn store(&self) -> Arc<Mutex<Store>> {
        self.store.clone()
    }

    pub(crate) fn failover_commit_lock(&self) -> &tokio::sync::Mutex<()> {
        &self.failover_commit
    }

    pub(crate) fn failover_generation(&self) -> u64 {
        self.lock().failover_generation
    }

    pub async fn detect_version(self: &Arc<Self>) -> Option<String> {
        let kind = self.core_kind();
        let executable = self.resolve_core_path().ok()?;
        probe_version(kind, &executable).await
    }
    pub fn resolve_core_path(&self) -> AppResult<PathBuf> {
        self.resolve_core_path_for(self.core_kind())
    }

    fn core_path_candidates(&self, kind: CoreKind) -> Vec<PathBuf> {
        let mut candidates = Vec::new();
        if kind == CoreKind::Mihomo {
            if let Some(path) = &self.core_path {
                candidates.push(path.clone());
            }
        }
        candidates.extend(paths::core_candidates(kind));
        if let Some(session) = self.live_session() {
            if session.core_kind == Some(kind) && !session.exe.is_empty() {
                candidates.push(PathBuf::from(session.exe));
            }
        }
        candidates
    }

    fn resolve_core_path_for(&self, kind: CoreKind) -> AppResult<PathBuf> {
        for candidate in self.core_path_candidates(kind) {
            if candidate.is_file() {
                return Ok(paths::canonical_path(&candidate));
            }
        }
        Err(paths::core_missing_message(kind))
    }

    pub fn core_file_target(&self, kind: CoreKind) -> PathBuf {
        if let Ok(path) = self.resolve_core_path_for(kind) {
            return path;
        }
        let candidates = self.core_path_candidates(kind);
        if let Some(existing) = candidates.iter().find(|path| path.exists()) {
            return existing.clone();
        }
        candidates
            .into_iter()
            .next()
            .unwrap_or_else(|| paths::core_dir().join(kind.file_name()))
    }

    pub fn has_live_core_process(&self) -> bool {
        if self.status().state != CoreState::Stopped {
            return true;
        }
        if self.live_session().is_some() {
            return true;
        }
        let inner = self.lock();
        inner.pid.is_some_and(|pid| {
            Self::process_instance_matches(pid, inner.process_start.as_deref())
                && process_is_running(pid)
        })
    }

    pub fn status(&self) -> CoreStatus {
        let quick_state = self.lock().state;
        let live = if quick_state == CoreState::Stopped && self.session_path.is_file() {
            self.live_session()
        } else {
            None
        };
        let shared = if quick_state == CoreState::Stopped {
            self.read_shared_runtime().filter(|state| {
                live.as_ref().is_none_or(|session| {
                    session.owner_pid == state.owner_pid
                        && session.owner_process_start == state.owner_process_start
                })
            })
        } else {
            None
        };
        let (
            state,
            busy,
            pid,
            version,
            last_error,
            mixed_port,
            proxy_mode,
            capture_mode,
            restart_pending,
            crash_restarts,
        ) = {
            let inner = self.lock();
            let store = lock_store(&self.store);
            let settings = store.settings();
            let state = if let Some(session) = &live {
                let starting = shared
                    .as_ref()
                    .map_or(session.starting, |state| state.starting);
                if starting {
                    CoreState::Starting
                } else {
                    CoreState::Running
                }
            } else if shared.as_ref().is_some_and(|state| state.starting) {
                CoreState::Starting
            } else {
                inner.state
            };
            let pid = live.as_ref().map(|session| session.pid).or(inner.pid);
            let version = if inner.version.is_empty() {
                live.as_ref()
                    .map(|session| session.version.clone())
                    .unwrap_or_default()
            } else {
                inner.version.clone()
            };
            let mixed_port = inner.running_port.unwrap_or_else(|| {
                live.as_ref()
                    .map(|session| session.mixed_port)
                    .unwrap_or(settings.mixed_port)
            });
            let proxy_mode = inner
                .running_mode
                .or_else(|| live.as_ref().and_then(|session| session.proxy_mode))
                .unwrap_or(settings.proxy_mode);
            let capture_mode = if state == CoreState::Stopped {
                CaptureMode::SystemProxy
            } else {
                inner
                    .running_settings
                    .as_ref()
                    .map(|value| value.capture_mode)
                    .or_else(|| live.as_ref().and_then(|session| session.capture_mode))
                    .unwrap_or(settings.capture_mode)
            };
            let busy = shared.as_ref().map_or_else(
                || inner.busy || live.as_ref().is_some_and(|session| session.starting),
                |state| state.busy || state.starting,
            );
            let last_error = shared
                .as_ref()
                .map_or_else(|| inner.last_error.clone(), |state| state.last_error.clone());
            let restart_pending = shared
                .as_ref()
                .map_or(inner.crash_restart_pending, |state| state.restart_pending);
            let crash_restarts = shared
                .as_ref()
                .map_or(inner.crash_restarts, |state| state.crash_restarts);
            (
                state,
                busy,
                pid,
                version,
                last_error,
                mixed_port,
                proxy_mode,
                capture_mode,
                restart_pending,
                crash_restarts,
            )
        };
        CoreStatus {
            state,
            running: state == CoreState::Running,
            busy,
            pid,
            version,
            last_error,
            mixed_port,
            proxy_address: format!("127.0.0.1:{mixed_port}"),
            proxy_mode,
            capture_mode,
            system_proxy: self.system_proxy.status(),
            restart_pending,
            crash_restarts,
        }
    }

    fn emit_status(&self) {
        let status = self.status();
        if self.lock().host_mode == HOST_MODE_DAEMON {
            crate::daemon::sync_core_pid(&paths::daemon_path(), status.pid);
        }
        self.publish_shared_runtime();
        let _ = self.events.send(CoreEvent::Status(status));
    }

    pub fn add_log(&self, message: &str, level: &str) {
        self.push_log(LogEntry {
            timestamp: now_iso(),
            level: level.to_string(),
            message: truncate_chars(&redact(message), LOG_MESSAGE_LIMIT),
            chain: None,
            epoch: 0,
        });
    }

    fn process_log_entry(&self, line: &str, stream_level: &str) -> Option<LogEntry> {
        record_tun_interface_from_log(line);
        let parsed = logparse::parse_line(line, stream_level);
        if parsed.message.starts_with("from ") {
            if let Some(access) = logparse::parse_xray_access(&parsed.message) {
                if self.is_xray_internal_access(&access) {
                    return None;
                }
            }
            self.record_xray_access(&parsed.message, &parsed.timestamp);
        } else if let Some(session) = parsed.session.as_deref() {
            if self.core_kind() == CoreKind::Xray {
                self.record_xray_session_event(session, &parsed.message);
                if parsed.level == "info" {
                    return None;
                }
            }
        }
        Some(LogEntry {
            timestamp: parsed.timestamp,
            level: parsed.level,
            message: truncate_chars(&redact(&parsed.message), LOG_MESSAGE_LIMIT),
            chain: parsed.chain.map(|chain| chain.to_string()),
            epoch: 0,
        })
    }

    pub fn add_process_log(&self, line: &str, stream_level: &str) {
        if let Some(entry) = self.process_log_entry(line, stream_level) {
            self.push_log(entry);
        }
    }

    pub fn add_process_logs(&self, lines: &[String], stream_level: &str) {
        let entries: Vec<LogEntry> = lines
            .iter()
            .filter_map(|line| self.process_log_entry(line, stream_level))
            .collect();
        if !entries.is_empty() {
            self.push_logs(entries);
        }
    }

    fn xray_conn_ttl(&self) -> Duration {
        let minutes = {
            let store = lock_store(&self.store);
            store.settings().xray_conn_minutes
        };
        Duration::from_secs(u64::from(minutes.max(1)) * 60)
    }

    fn is_xray_internal_access(&self, access: &logparse::XrayAccess) -> bool {
        if self.core_kind() != CoreKind::Xray {
            return false;
        }
        let outbound = access.outbound.trim();
        if outbound.eq_ignore_ascii_case("api")
            || outbound.to_ascii_lowercase().starts_with("vpn-cc-api")
        {
            return true;
        }
        let local_host = matches!(
            access.host.trim_matches(|ch| ch == '[' || ch == ']'),
            "127.0.0.1" | "localhost" | "::1"
        );
        local_host && access.port.trim() == self.controller_port.to_string()
    }

    fn record_xray_session_event(&self, session: &str, message: &str) {
        if let Some(processing) = logparse::parse_xray_tun_processing(message) {
            let now = Instant::now();
            let mut inner = self.lock();
            inner
                .xray_sniff_sessions
                .retain(|_, item| now.duration_since(item.at) <= XRAY_SNIFF_SESSION_TTL);
            if inner.xray_sniff_sessions.len() >= XRAY_SNIFF_SESSION_LIMIT {
                let oldest = inner
                    .xray_sniff_sessions
                    .iter()
                    .min_by_key(|(_, item)| item.at)
                    .map(|(id, _)| id.clone());
                if let Some(id) = oldest {
                    inner.xray_sniff_sessions.remove(&id);
                }
            }
            inner.xray_sniff_sessions.insert(
                session.to_string(),
                XraySniffSession {
                    at: now,
                    network: processing.network,
                    source_port: processing.source_port,
                    host: processing.host,
                    port: processing.port,
                    domain: None,
                },
            );
            return;
        }
        let Some(domain) = logparse::parse_xray_sniffed_domain(message) else {
            return;
        };
        let changed = {
            let now = Instant::now();
            let mut inner = self.lock();
            inner
                .xray_sniff_sessions
                .retain(|_, item| now.duration_since(item.at) <= XRAY_SNIFF_SESSION_TTL);
            if let Some(item) = inner.xray_sniff_sessions.get_mut(session) {
                item.domain = Some(domain.clone());
            }
            let target = inner.xray_sniff_sessions.get(session).map(|item| {
                (
                    item.source_port,
                    item.network.clone(),
                    item.host.clone(),
                    item.port.clone(),
                )
            });
            let mut changed = false;
            if let Some((Some(source_port), network, host, port)) = target {
                if let Some(conn) = inner.xray_conns.iter_mut().find(|conn| {
                    conn.source_port == Some(source_port)
                        && conn.row.network.eq_ignore_ascii_case(&network)
                        && conn.row.host == host
                        && conn.row.port == port
                }) {
                    if conn.row.host != domain {
                        conn.row.host = domain;
                        changed = true;
                    }
                }
            }
            changed
        };
        if changed {
            self.write_xray_snapshot_from_state();
        }
    }

    fn record_xray_access(&self, message: &str, timestamp: &str) {
        if self.core_kind() != CoreKind::Xray {
            return;
        }
        let Some(access) = logparse::parse_xray_access(message) else {
            return;
        };
        if self.is_xray_internal_access(&access) {
            return;
        }
        let source_port = access.source_port;
        let ttl = self.xray_conn_ttl();
        let tags = self.runtime_node_tags().ok();
        let mut inner = self.lock();
        let identity_ok = match inner.pid {
            Some(pid) => {
                process_is_running(pid)
                    && inner.process_start.as_deref().is_none_or(|expected| {
                        crate::daemon::process_start_key(pid).as_deref() == Some(expected)
                    })
            }
            None => false,
        };
        if !identity_ok {
            return;
        }
        inner.xray_seq += 1;
        let Some(mut row) = xray_access_row(inner.xray_seq, access, timestamp) else {
            return;
        };
        normalize_connection_row(&mut row, tags.as_ref());
        let now = Instant::now();
        inner
            .xray_sniff_sessions
            .retain(|_, item| now.duration_since(item.at) <= XRAY_SNIFF_SESSION_TTL);
        if let Some(port) = source_port {
            let host = row.host.clone();
            let network = row.network.clone();
            let destination_port = row.port.clone();
            let session_id = inner.xray_sniff_sessions.iter().find_map(|(id, item)| {
                (item.source_port == Some(port)
                    && item.host == host
                    && item.port == destination_port
                    && item.network.eq_ignore_ascii_case(&network))
                .then(|| id.clone())
            });
            if let Some(id) = session_id {
                if let Some(item) = inner.xray_sniff_sessions.remove(&id) {
                    if let Some(domain) = item.domain {
                        row.host = domain;
                    }
                }
            }
        }
        inner.xray_conns.push_front(XrayConn {
            at: now,
            row,
            source_port,
            resolve_attempts: 0,
        });
        while inner.xray_conns.len() > MAX_CONNECTIONS
            || inner
                .xray_conns
                .back()
                .is_some_and(|conn| now.duration_since(conn.at) > ttl)
        {
            inner.xray_conns.pop_back();
        }
        let snapshot = if inner.xray_snapshot_at.elapsed() >= Duration::from_millis(500) {
            inner.xray_snapshot_at = now;
            Some(Connections {
                connections: inner
                    .xray_conns
                    .iter()
                    .filter(|conn| now.duration_since(conn.at) <= ttl)
                    .map(|conn| conn.row.clone())
                    .collect(),
                upload_total: inner.xray_upload_total,
                download_total: inner.xray_download_total,
                bytes_known: false,
                connection_history: true,
            })
        } else {
            None
        };
        drop(inner);
        if let Some(snapshot) = snapshot {
            self.write_xray_snapshot(&snapshot);
        }
    }

    fn sync_epoch_locked(&self, shared_epoch: u64) -> bool {
        let changed = {
            let mut epoch = self
                .log_epoch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if *epoch == shared_epoch {
                false
            } else {
                *epoch = shared_epoch;
                true
            }
        };
        if changed {
            let entries = parse_log_entries(&self.logs_file_path(), MAX_LOGS, shared_epoch);
            let mut logs = self
                .logs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            logs.clear();
            for entry in entries {
                logs.push_back(entry);
            }
            drop(logs);
            self.last_tail_logs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clear();
        }
        changed
    }

    fn lock_log_gate(&self) -> MutexGuard<'_, ()> {
        self.log_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn sync_log_epoch(&self) -> u64 {
        let _gate = self.lock_log_gate();
        let mut committed = Vec::new();
        if let Ok(lock) = acquire_log_lock(&self.runtime_dir) {
            let shared_epoch = read_shared_log_epoch(&self.runtime_dir);
            self.sync_epoch_locked(shared_epoch);
            let epoch = self.log_epoch();
            self.flush_pending_locked(epoch, &mut committed);
            drop(lock);
        }
        for entry in committed {
            let _ = self.events.send(CoreEvent::Log(entry));
        }
        self.log_epoch()
    }

    pub fn log_epoch(&self) -> u64 {
        *self
            .log_epoch
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn push_memory_log(&self, entry: LogEntry) {
        let mut logs = self
            .logs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        logs.push_front(entry);
        while logs.len() > MAX_LOGS {
            logs.pop_back();
        }
    }

    fn enqueue_pending_log(&self, entry: LogEntry, reason: &str) {
        let mut pending = self
            .pending_logs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let first = pending.is_empty();
        if pending.len() >= MAX_PENDING_LOGS {
            pending.pop_front();
        }
        pending.push_back(entry);
        if first {
            eprintln!("[vpn-cc] 运行日志暂存待重试：{reason}");
        }
    }

    fn flush_pending_locked(&self, epoch: u64, committed: &mut Vec<LogEntry>) {
        loop {
            let mut entry = {
                let mut pending = self
                    .pending_logs
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let Some(entry) = pending.pop_front() else {
                    break;
                };
                entry
            };
            if entry.epoch < epoch {
                continue;
            }
            entry.epoch = epoch;
            if self.append_log_file(&entry).is_err() {
                let mut pending = self
                    .pending_logs
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                pending.push_front(entry);
                break;
            }
            self.push_memory_log(entry.clone());
            committed.push(entry);
        }
    }

    fn push_log(&self, entry: LogEntry) {
        self.push_logs(vec![entry]);
    }

    fn push_logs(&self, mut entries: Vec<LogEntry>) {
        if entries.is_empty() {
            return;
        }
        let _gate = self.lock_log_gate();
        let mut committed = Vec::new();
        match acquire_log_lock(&self.runtime_dir) {
            Ok(lock) => {
                let shared_epoch = read_shared_log_epoch(&self.runtime_dir);
                self.sync_epoch_locked(shared_epoch);
                let epoch = self.log_epoch();
                self.flush_pending_locked(epoch, &mut committed);
                for entry in &mut entries {
                    entry.epoch = epoch;
                }
                let has_pending = !self
                    .pending_logs
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .is_empty();
                if has_pending {
                    for entry in entries {
                        self.enqueue_pending_log(entry, "前置日志写入失败");
                    }
                } else {
                    match self.append_log_entries(&entries) {
                        Ok(()) => {
                            for entry in entries {
                                self.push_memory_log(entry.clone());
                                committed.push(entry);
                            }
                        }
                        Err(error) => {
                            for entry in entries {
                                self.enqueue_pending_log(entry, &error.message);
                            }
                        }
                    }
                }
                drop(lock);
            }
            Err(error) => {
                let epoch = read_shared_log_epoch(&self.runtime_dir);
                for mut entry in entries {
                    entry.epoch = epoch;
                    self.enqueue_pending_log(entry, &error.message);
                }
            }
        }
        for entry in committed {
            let _ = self.events.send(CoreEvent::Log(entry));
        }
    }

    pub fn logs(&self) -> Vec<LogEntry> {
        let _ = self.sync_log_epoch();
        self.logs_cached()
    }

    pub fn logs_cached(&self) -> Vec<LogEntry> {
        self.logs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    pub fn logs_file_path(&self) -> PathBuf {
        self.runtime_dir.join("core.log")
    }

    pub fn clear_logs(&self) -> AppResult<()> {
        let _gate = self.lock_log_gate();
        let _guard = acquire_log_lock(&self.runtime_dir)?;
        let previous_epoch = read_shared_log_epoch(&self.runtime_dir);
        let next_epoch = previous_epoch.saturating_add(1).max(1);
        write_shared_log_epoch(&self.runtime_dir, next_epoch)?;
        if let Err(error) = truncate_shared_log_files(&self.runtime_dir) {
            let _ = write_shared_log_epoch(&self.runtime_dir, previous_epoch);
            return Err(error);
        }
        self.logs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        self.pending_logs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        self.last_tail_logs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        *self
            .log_epoch
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = next_epoch;
        Ok(())
    }

    fn append_log_file(&self, entry: &LogEntry) -> AppResult<()> {
        self.append_log_entries(std::slice::from_ref(entry))
    }

    fn append_log_entries(&self, entries: &[LogEntry]) -> AppResult<()> {
        use std::io::{BufWriter, Write};
        if entries.is_empty() {
            return Ok(());
        }
        let path = self.logs_file_path();
        if let Ok(meta) = std::fs::metadata(&path) {
            if meta.len() > MAX_LOG_FILE_BYTES {
                let rotated = path.with_extension("log.1");
                let _ = std::fs::remove_file(&rotated);
                let _ = std::fs::rename(&path, &rotated);
            }
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;
        let fresh = file.metadata().map(|meta| meta.len() == 0).unwrap_or(true);
        if fresh {
            crate::config::mihomo::restrict_file(&path);
        }
        let mut writer = BufWriter::new(file);
        for entry in entries {
            let line = format!("{}\t{}\t{}\n", entry.timestamp, entry.level, entry.message);
            writer.write_all(line.as_bytes())?;
        }
        writer.flush()?;
        Ok(())
    }

    pub fn tail_log_file(&self, limit: usize) -> Vec<LogEntry> {
        let _gate = self.lock_log_gate();
        let _lock = match acquire_log_lock(&self.runtime_dir) {
            Ok(lock) => lock,
            Err(_) => {
                let cached = self
                    .last_tail_logs
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                return cached.iter().take(limit).cloned().collect();
            }
        };
        let epoch = read_shared_log_epoch(&self.runtime_dir);
        let entries = parse_log_entries(&self.logs_file_path(), MAX_LOGS, epoch);
        if let Ok(mut cached) = self.last_tail_logs.lock() {
            *cached = entries.clone();
        }
        entries.into_iter().take(limit).collect()
    }

    fn write_session(&self, session: &Session) -> AppResult<()> {
        crate::store::atomic_write_json(&self.session_path, session).map_err(|error| {
            AppError::internal(format!(
                "写入核心会话文件失败：{}，为避免失去多实例保护，已取消本次启动",
                error.message
            ))
        })
    }

    fn read_session(&self) -> Option<Session> {
        let content = std::fs::read_to_string(&self.session_path).ok()?;
        serde_json::from_str(&content).ok()
    }

    fn shared_runtime_path(&self) -> PathBuf {
        self.runtime_dir.join("core-state.json")
    }

    fn publish_shared_runtime(&self) {
        let state = {
            let inner = self.lock();
            if !inner.owner_active {
                return;
            }
            SharedRuntimeState {
                owner_pid: std::process::id(),
                owner_process_start: crate::daemon::process_start_key(std::process::id()),
                starting: inner.state == CoreState::Starting,
                busy: inner.busy,
                last_error: inner.last_error.clone(),
                restart_pending: inner.crash_restart_pending,
                crash_restarts: inner.crash_restarts,
            }
        };
        let _ = crate::store::atomic_write_json(&self.shared_runtime_path(), &state);
    }

    fn remove_shared_runtime(&self) {
        let _ = std::fs::remove_file(self.shared_runtime_path());
    }

    fn read_shared_runtime(&self) -> Option<SharedRuntimeState> {
        let content = std::fs::read_to_string(self.shared_runtime_path()).ok()?;
        let state: SharedRuntimeState = serde_json::from_str(&content).ok()?;
        if state.owner_pid == 0 || state.owner_pid == std::process::id() {
            return None;
        }
        Self::owner_process_verified(state.owner_pid, state.owner_process_start.as_deref())
            .then_some(state)
    }

    fn remove_session(&self) -> AppResult<()> {
        match std::fs::remove_file(&self.session_path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(AppError::internal(format!(
                "删除核心会话文件失败：{}，文件可能仍包含控制密钥，请手动检查 {}",
                error,
                self.session_path.display()
            ))),
        }
    }

    fn startup_lock_path(&self) -> PathBuf {
        self.runtime_dir.join("session.lock")
    }

    fn lifecycle_lock_path(&self) -> PathBuf {
        self.runtime_dir.join("core.lifecycle.lock")
    }

    fn session_modified_time(&self) -> Option<std::time::SystemTime> {
        std::fs::metadata(&self.session_path).ok()?.modified().ok()
    }

    fn legacy_session_identity_verified(&self, session: &Session) -> bool {
        if session.process_start.is_some()
            || session.pid == 0
            || session.pid == std::process::id()
            || !process_is_running(session.pid)
        {
            return false;
        }
        let Some(session_mtime) = self.session_modified_time() else {
            return false;
        };
        let Some(process_start) = crate::daemon::process_start_time(session.pid) else {
            return false;
        };
        if process_start > session_mtime + LEGACY_START_CLOCK_SLACK {
            return false;
        }
        if session_mtime
            .duration_since(process_start)
            .is_ok_and(|gap| gap > LEGACY_START_SESSION_MAX_AGE)
        {
            return false;
        }
        let Some(actual_path) = crate::system_proxy::process_path(session.pid) else {
            return false;
        };
        let actual_path = paths::canonical_path(&actual_path);
        if session.exe.is_empty() {
            self.known_core_paths().contains(&actual_path)
        } else {
            paths::canonical_path(&PathBuf::from(&session.exe)) == actual_path
        }
    }

    fn tracked_from_session(&self, session: &Session) -> TrackedCoreProcess {
        if let Some(start) = normalized_start(session.process_start.as_deref()) {
            return TrackedCoreProcess::new(session.pid, Some(start.to_string()));
        }
        if self.legacy_session_identity_verified(session) {
            TrackedCoreProcess::legacy(session.pid, crate::daemon::process_start_key(session.pid))
        } else {
            TrackedCoreProcess::new(session.pid, None)
        }
    }

    fn tracked_matches_session(process: &TrackedCoreProcess, session: &Session) -> bool {
        if process.pid != session.pid {
            return false;
        }
        match normalized_start(session.process_start.as_deref()) {
            Some(expected) => process.process_start.as_deref() == Some(expected),
            None => process.legacy_verified,
        }
    }

    fn remove_session_if_process(&self, process: &TrackedCoreProcess) -> AppResult<()> {
        let Some(session) = self.read_session() else {
            return Ok(());
        };
        if !Self::tracked_matches_session(process, &session) {
            return Ok(());
        }
        self.remove_session()
    }

    fn process_instance_matches(pid: u32, expected: Option<&str>) -> bool {
        expected.is_none_or(|expected| {
            crate::daemon::process_start_key(pid).as_deref() == Some(expected)
        })
    }

    fn live_session(&self) -> Option<Session> {
        let session = self.read_session()?;
        if session.pid == std::process::id() {
            return None;
        }
        if session.exe.is_empty() {
            let names: Vec<String> = CoreKind::ALL
                .into_iter()
                .flat_map(|kind| self.core_process_names_for(kind))
                .collect();
            if !process_matches(session.pid, &names) {
                return None;
            }
        } else {
            let actual = crate::system_proxy::process_path(session.pid)?;
            if paths::canonical_path(&actual) != paths::canonical_path(&PathBuf::from(&session.exe))
            {
                return None;
            }
        }
        if !Self::process_instance_matches(session.pid, session.process_start.as_deref()) {
            return None;
        }
        Some(session)
    }

    fn owner_process_verified(pid: u32, process_start: Option<&str>) -> bool {
        normalized_start(process_start).is_some_and(|expected| {
            process_is_running(pid)
                && crate::daemon::process_start_key(pid).as_deref() == Some(expected)
        })
    }

    fn session_owner_start(&self, session: &Session) -> Option<String> {
        let pid = session.owner_pid;
        if pid == 0 || !process_is_running(pid) {
            return None;
        }
        if let Some(expected) = normalized_start(session.owner_process_start.as_deref()) {
            return Self::process_instance_matches(pid, Some(expected))
                .then(|| expected.to_string());
        }
        if pid == std::process::id() || !crate::daemon::is_managed_process(pid) {
            return None;
        }
        let session_mtime = self.session_modified_time()?;
        let owner_start = crate::daemon::process_start_time(pid)?;
        if owner_start > session_mtime + LEGACY_START_CLOCK_SLACK {
            return None;
        }
        crate::daemon::process_start_key(pid)
    }

    fn owner_alive(&self, session: &Session) -> bool {
        self.session_owner_start(session).is_some()
    }

    pub fn historical_pid(&self) -> Option<u32> {
        self.live_session()
            .filter(|session| !self.owner_alive(session))
            .map(|session| session.pid)
    }

    fn core_process_names_for(&self, kind: CoreKind) -> Vec<String> {
        let mut names: Vec<String> = CoreKind::ALL
            .iter()
            .map(|kind| kind.label().to_string())
            .collect();
        let mut paths_to_check: Vec<PathBuf> = paths::core_candidates(kind);
        if let Some(path) = &self.core_path {
            paths_to_check.push(path.clone());
        }
        for path in paths_to_check {
            if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
                names.push(name.to_string());
            }
        }
        names
    }

    fn known_core_paths(&self) -> Vec<PathBuf> {
        let mut known: Vec<PathBuf> = CoreKind::ALL
            .iter()
            .flat_map(|kind| paths::core_candidates(*kind))
            .collect();
        if let Ok(path) = self.resolve_core_path() {
            known.push(path);
        }
        if let Some(session) = self.read_session() {
            if !session.exe.is_empty() {
                known.push(PathBuf::from(session.exe));
            }
        }
        known
            .into_iter()
            .map(|path| paths::canonical_path(&path))
            .collect()
    }

    pub fn is_running(&self) -> bool {
        let state = self.lock().state;
        if state == CoreState::Running {
            return true;
        }
        if self.lock().pid.is_some() {
            return false;
        }
        self.live_session()
            .is_some_and(|session| !session.starting)
    }

    pub fn is_busy(&self) -> bool {
        self.lock().busy
    }

    fn runtime_port(&self) -> u16 {
        if let Some(port) = self.lock().running_port {
            return port;
        }
        if let Some(session) = self.live_session() {
            return session.mixed_port;
        }
        let store = lock_store(&self.store);
        store.settings().mixed_port
    }

    pub fn is_transitioning(&self) -> bool {
        let (local, owns_process) = {
            let inner = self.lock();
            (
                inner.stopping
                    || inner.busy
                    || matches!(inner.state, CoreState::Starting | CoreState::Stopping),
                inner.pid.is_some(),
            )
        };
        if local {
            return true;
        }
        if owns_process {
            return false;
        }
        self.live_session().is_some_and(|session| session.starting)
    }

    pub fn owns_core_process(&self) -> bool {
        self.lock().pid.is_some()
    }

    pub fn external_running(&self) -> bool {
        self.lock().pid.is_none()
            && self.live_session().is_some_and(|session| !session.starting)
    }

    pub fn hosted_by_daemon(&self) -> bool {
        self.live_session()
            .is_some_and(|session| session.mode == HOST_MODE_DAEMON)
    }

    pub fn attach_live_monitor(self: &Arc<Self>) -> bool {
        {
            let inner = self.lock();
            if inner.pid.is_some() || inner.stopping {
                return false;
            }
        }
        let Some(session) = self.live_session().filter(|session| !session.starting) else {
            return false;
        };
        let kind = session
            .core_kind
            .unwrap_or_else(|| lock_store(&self.store).settings().core_type);
        let key = format!(
            "{}:{}:{}:{}",
            session.pid,
            session.process_start.as_deref().unwrap_or_default(),
            kind.label(),
            session.controller_port
        );
        if self.lock().live_monitor_key.as_deref() == Some(key.as_str()) {
            return true;
        }
        self.cancel_traffic();
        let attached = if kind == CoreKind::Xray {
            let executable = if session.exe.is_empty() {
                self.resolve_core_path().unwrap_or_default()
            } else {
                PathBuf::from(&session.exe)
            };
            if executable.is_file() {
                self.start_external_xray_stats(executable, session.controller_port);
                true
            } else {
                false
            }
        } else {
            let (cancel_tx, cancel_rx) = watch::channel(false);
            let task = traffic::spawn_session(
                self.session_path.clone(),
                session.controller_port,
                self.events.clone(),
                cancel_rx,
            );
            let mut inner = self.lock();
            inner.traffic_cancel = Some(cancel_tx);
            inner.traffic_task = Some(task);
            true
        };
        if attached {
            self.lock().live_monitor_key = Some(key);
        }
        self.emit_status();
        true
    }

    pub fn detach_live_monitor(&self) {
        self.cancel_traffic();
    }

    fn foreign_session(&self) -> Option<Session> {
        if self.lock().pid.is_some() {
            return None;
        }
        let session = self.live_session()?;
        if !matches!(
            session.mode.as_str(),
            HOST_MODE_START | HOST_MODE_DAEMON | HOST_MODE_WEB | HOST_MODE_TUI
        ) {
            return None;
        }
        let owner = session.owner_pid;
        if owner == 0 || owner == std::process::id() {
            return None;
        }
        self.session_owner_start(&session).map(|_| session)
    }

    pub fn set_host_mode(&self, mode: &str) {
        self.lock().host_mode = mode.to_string();
    }

    fn uses_macos_tun_helper(&self) -> bool {
        let web_host = {
            let inner = self.lock();
            inner.host_mode == HOST_MODE_WEB
        };
        web_host && crate::helper::can_use_tun_helper()
    }

    pub fn needs_tun_helper_start(&self) -> bool {
        self.uses_macos_tun_helper()
            && lock_store(&self.store).settings().capture_mode == CaptureMode::Tun
    }

    fn health_check_url(&self) -> String {
        let store = lock_store(&self.store);
        crate::config::normalize_health_check_url(&store.settings().health_check_url)
            .unwrap_or_else(|_| crate::config::DEFAULT_HEALTH_CHECK_URL.to_string())
    }

    fn controller(&self) -> AppResult<Controller> {
        let owned = {
            let inner = self.lock();
            if inner.stopping {
                return Err(AppError::conflict("核心正在停止，请稍后重试"));
            }
            (inner.secret.clone(), inner.pid.is_some())
        };
        let (secret, controller_port) = if !owned.1 {
            if let Some(session) = self.live_session() {
                (session.secret, session.controller_port)
            } else {
                (owned.0, self.controller_port)
            }
        } else {
            (owned.0, self.controller_port)
        };
        if secret.is_empty() {
            return Err(AppError::conflict("请先启动本地代理服务"));
        }
        Ok(Controller::with_client_gate(
            controller_port,
            &secret,
            self.http.clone(),
            self.controller_gate.clone(),
            self.controller_epoch.clone(),
        ))
    }

    async fn ensure_running(&self) -> AppResult<()> {
        if self.is_running() {
            return Ok(());
        }
        if self.core_kind() == CoreKind::Xray {
            return Err(AppError::conflict("请先启动本地代理服务"));
        }
        let controller = self.controller()?;
        controller
            .get("/version", Duration::from_millis(800))
            .await
            .map(|_| ())
            .map_err(|_| AppError::conflict("请先启动本地代理服务"))
    }

    fn ensure_node(&self, name: &str) -> AppResult<()> {
        let exists = {
            let store = lock_store(&self.store);
            store
                .settings()
                .proxies
                .iter()
                .any(|proxy| proxy.name == name)
        };
        if exists {
            Ok(())
        } else {
            Err(AppError::not_found("节点不存在或已被订阅更新移除"))
        }
    }

    pub async fn start(self: &Arc<Self>) -> AppResult<()> {
        if self.is_exiting() {
            return Err(AppError::conflict("vpn-cc 正在退出，无法启动核心"));
        }
        if !self.is_running() && lock_store(&self.store).settings().proxies.is_empty() {
            return Err(AppError::conflict("请先导入订阅后再启动代理"));
        }
        if self.needs_tun_helper_start() {
            crate::helper::start_tun_daemon()?;
            self.attach_live_monitor();
            self.emit_status();
            return Ok(());
        }
        let _transition = self.transition_lock.lock().await;
        self.start_internal(true).await
    }

    async fn start_automatic(self: &Arc<Self>, generation: u64) -> AutomaticStart {
        let _transition = self.transition_lock.lock().await;
        if !Self::automatic_start_is_current(&self.lock(), generation) {
            return AutomaticStart::Cancelled;
        }
        match self.start_internal(false).await {
            Ok(()) => AutomaticStart::Started,
            Err(error) => {
                if self.lock().crash_restart_gen == generation.wrapping_add(1) {
                    AutomaticStart::Failed(error)
                } else {
                    AutomaticStart::Cancelled
                }
            }
        }
    }

    fn automatic_start_is_current(inner: &CoreInner, generation: u64) -> bool {
        inner.crash_restart_gen == generation
            && inner.state == CoreState::Stopped
            && !inner.busy
            && inner.pid.is_none()
    }

    async fn start_internal(self: &Arc<Self>, reset_crash_counters: bool) -> AppResult<()> {
        let _lifecycle =
            StartupLock::acquire_wait(&self.lifecycle_lock_path(), Duration::from_secs(180))
                .await?;
        let generation = {
            let mut inner = self.lock();
            if inner.exit_requested {
                return Err(AppError::conflict("vpn-cc 正在退出，无法启动核心"));
            }
            if inner.busy {
                return Err(AppError::conflict("核心正忙，请稍后重试"));
            }
            if inner.state == CoreState::Running {
                return Ok(());
            }
            inner.busy = true;
            inner.crash_restart_gen = inner.crash_restart_gen.wrapping_add(1);
            inner.crash_restart_pending = false;
            inner.state = CoreState::Starting;
            inner.last_error.clear();
            inner.crash_restart_gen
        };
        self.emit_status();
        match self.start_inner(generation).await {
            Ok(()) => {
                let mut inner = self.lock();
                Self::complete_start(&mut inner, generation, reset_crash_counters)?;
                drop(inner);
                self.emit_status();
                Ok(())
            }
            Err(mut error) => {
                let had_child = {
                    let mut inner = self.lock();
                    inner.last_error = error.message.clone();
                    inner.kill_tx.is_some() || inner.pid.is_some()
                };
                self.add_log(&format!("启动失败：{}", error.message), "error");
                let mut cleanup_failed = false;
                if had_child {
                    let _stop_transition = self.begin_stop_transition();
                    let _controller_guard = self.controller_gate.write().await;
                    self.lock().state = CoreState::Stopping;
                    if let Err(cleanup_error) = self.stop_child().await {
                        cleanup_failed = true;
                        error = AppError::internal(format!(
                            "{}，启动失败后的核心清理失败：{}",
                            error.message, cleanup_error.message
                        ));
                    }
                }
                let mut inner = self.lock();
                inner.state = CoreState::Stopped;
                inner.busy = false;
                inner.running_kind = None;
                inner.running_port = None;
                inner.running_mode = None;
                inner.running_settings = None;
                if !cleanup_failed {
                    inner.pid = None;
                    inner.process_start = None;
                    inner.kill_tx = None;
                    inner.core_job = None;
                    inner.secret.clear();
                }
                drop(inner);
                self.emit_status();
                Err(error)
            }
        }
    }

    fn complete_start(
        inner: &mut CoreInner,
        generation: u64,
        reset_crash_counters: bool,
    ) -> AppResult<()> {
        if inner.crash_restart_gen != generation || inner.state != CoreState::Running {
            return Err(AppError::conflict("核心启动已取消"));
        }
        inner.busy = false;
        if reset_crash_counters {
            inner.crash_restarts = 0;
            inner.crash_window_start = None;
        }
        Ok(())
    }

    fn ensure_start_generation(&self, generation: u64) -> AppResult<()> {
        if self.lock().crash_restart_gen != generation {
            return Err(AppError::conflict("核心启动已取消"));
        }
        Ok(())
    }

    async fn start_inner(self: &Arc<Self>, generation: u64) -> AppResult<()> {
        self.ensure_start_generation(generation)?;
        let startup_lock = StartupLock::acquire(&self.startup_lock_path())?;
        self.ensure_start_generation(generation)?;
        if let Some(session) = self.live_session() {
            if self.owner_alive(&session) {
                return Err(AppError::conflict(format!(
                    "另一个 vpn-cc 进程（PID {}）正在运行核心，请先停止该进程或执行 vpn-cc stop",
                    session.owner_pid
                )));
            }
        }
        if let Some(pid) = self.historical_pid() {
            self.add_log(
                &format!("检测到历史启动的核心（PID {pid}），先停止后重启"),
                "info",
            );
            self.stop_child().await?;
            if let Err(error) = self.system_proxy.disable().await {
                self.add_log(&format!("系统代理还原失败：{}", error.message), "error");
            }
        }
        self.ensure_start_generation(generation)?;
        self.clear_xray_snapshot();
        let (settings, settings_path) = {
            let guard = lock_store(&self.store);
            (guard.settings().clone(), guard.file_path().to_path_buf())
        };
        let kind = settings.core_type;
        let proxies = settings.proxies.clone();
        if proxies.is_empty() {
            return Err(AppError::conflict("请先导入订阅后再启动代理"));
        }
        let default_node = settings.selected_node.clone();
        let backup_node = settings.backup_node.clone();
        let failover_state = crate::failover::read_state(&settings_path);
        let pending_active = self.lock().failover_pending_active.clone();
        let active_from_state = pending_active
            .as_deref()
            .filter(|name| *name == default_node || *name == backup_node)
            .map(str::to_string)
            .or_else(|| {
                failover_state
                    .active_node
                    .as_deref()
                    .filter(|name| *name == default_node || *name == backup_node)
                    .map(str::to_string)
            })
            .unwrap_or_else(|| default_node.clone());
        let prefer_backup = !backup_node.is_empty()
            && backup_node != default_node
            && active_from_state == backup_node;
        let selected = if !backup_node.is_empty() && backup_node != default_node {
            active_from_state
        } else {
            default_node.clone()
        };
        let mode = settings.proxy_mode;
        let capture_mode = settings.capture_mode;
        let tun = capture_mode == CaptureMode::Tun;
        if tun && !has_tun_privilege() {
            return Err(AppError::conflict(
                "TUN 模式需要管理员权限（Windows）或以 root 运行（macOS / Linux）",
            ));
        }
        if tun || tun_state_exists() {
            let cleaned = cleanup_tun_interface("启动前清理残留 TUN").await;
            if cleaned {
                clear_tun_state();
            }
        }
        let tun_interface = if tun {
            tun_interface_for_core(kind).await?
        } else {
            TUN_INTERFACE_NAME.to_string()
        };
        let rules = settings.rules.clone();
        let mixed_port = settings.mixed_port;
        let dns = settings.dns.clone();
        let block_ads = settings.block_ads;
        let ipv6 = settings.ipv6;
        let lan_share = settings.lan_share;
        let health_check_url = settings.health_check_url.clone();
        let profile_yaml = settings.profile_yaml.clone();
        let rules_override = settings.rules_override;
        let profile_active = profile_yaml.is_some();
        crate::config::check_dns_for(kind, &dns)?;
        let executable = self.resolve_core_path_for(kind)?;
        if tun
            && kind == CoreKind::Xray
            && cfg!(windows)
            && !crate::install::xray_wintun_path(&executable).is_file()
        {
            return Err(AppError::conflict(format!(
                "Xray TUN 模式缺少 {}，请执行 vpn-cc core install xray --force 重新安装",
                crate::install::XRAY_WINTUN_DLL
            )));
        }
        let session_exe = paths::canonical_path(&executable)
            .to_string_lossy()
            .to_string();
        assert_port_free(self, generation, mixed_port, lan_share).await?;
        assert_port_free(self, generation, self.controller_port, false).await?;
        let xray_socks_port = if kind == CoreKind::Xray {
            next_free_port(mixed_port, lan_share, &[self.controller_port])
        } else {
            Some(mixed_port)
        };
        if kind == CoreKind::Xray && xray_socks_port.is_none() {
            self.add_log(
                "未找到可用的 SOCKS 端口（监听端口 +1…+5 均被占用），本次仅提供 HTTP 代理",
                "warn",
            );
        }
        let secret = random_secret()?;
        let owner_process_start = crate::daemon::process_start_key(std::process::id());
        if kind == CoreKind::Mihomo {
            for warning in geo::sync_mihomo_geo_precedence(&self.runtime_dir) {
                self.add_log(&warning, "warn");
            }
        }
        let geo_status = geo::status(&self.runtime_dir);
        let rules = crate::config::effective_rules(&rules, block_ads);
        let rules = if profile_active && kind != CoreKind::Mihomo {
            let proxy_names: Vec<String> =
                proxies.iter().map(|proxy| proxy.name.clone()).collect();
            crate::config::profile::adapt_rules_for_core_with_nodes(
                kind,
                &rules,
                profile_yaml.as_deref().unwrap_or(""),
                &proxy_names,
            )
        } else {
            rules
        };
        if kind == CoreKind::Xray && crate::config::xray::has_no_resolve_rules(&rules) {
            self.add_log(
                "Xray 不支持逐规则 no-resolve，本次按 IPIfNonMatch 全局解析语义运行，含 no-resolve 的 IP 规则可能额外触发 DNS",
                "warn",
            );
        }
        let xray_rules = if kind == CoreKind::Xray {
            crate::config::xray::without_no_resolve(&rules)
        } else {
            rules.clone()
        };
        if matches!(kind, CoreKind::Mihomo | CoreKind::SingBox) && !geo_status.geosite {
            let skipped = rules.iter().filter(|rule| is_geosite_rule(rule)).count();
            if skipped > 0 {
                self.add_log(
                    &format!(
                        "GeoSite.dat 未就绪，本次启动临时忽略 {skipped} 条 GEOSITE 规则（请在 Geo 数据中下载或上传后重启核心）"
                    ),
                    "warn",
                );
            }
        }
        if kind == CoreKind::Mihomo && !geo_status.mihomo_geoip_ready() {
            let skipped = rules.iter().filter(|rule| is_geoip_rule(rule)).count();
            if skipped > 0 {
                self.add_log(
                    &format!(
                        "geoip.metadb 与 Country.mmdb 未就绪，本次启动临时忽略 {skipped} 条 GEOIP 规则（请在 Geo 数据中下载或上传后重启核心）"
                    ),
                    "warn",
                );
            }
        }
        if kind == CoreKind::Mihomo && !geo_status.mihomo_asn_ready() && !geo_status.asn {
            let skipped = rules.iter().filter(|rule| is_asn_rule(rule)).count();
            if skipped > 0 {
                self.add_log(
                    &format!(
                        "ASN.mmdb 未就绪，本次启动临时忽略 {skipped} 条 IP-ASN 规则（请在 Geo 数据中下载或上传后重启核心）"
                    ),
                    "warn",
                );
            }
        }
        if kind == CoreKind::SingBox && !geo_status.geoip {
            let skipped = rules.iter().filter(|rule| is_geoip_rule(rule)).count();
            if skipped > 0 {
                self.add_log(
                    &format!(
                        "geoip.dat 未就绪，本次启动临时忽略 {skipped} 条 GEOIP 规则（请在 Geo 数据中下载或上传后重启核心）"
                    ),
                    "warn",
                );
            }
        }
        let mut xray_assets: Option<PathBuf> = None;
        let mut xray_geosite_ready = false;
        let mut xray_geoip_ready = false;
        if kind == CoreKind::Xray {
            let (geosite_source, geoip_source) = geo::xray_source_ready(&self.runtime_dir);
            if geosite_source || geoip_source {
                match geo::prepare_xray_assets_from_ready(&self.runtime_dir) {
                    Ok(Some((dir, geosite_copied, geoip_copied))) => {
                        xray_assets = Some(dir);
                        xray_geosite_ready = geosite_copied;
                        xray_geoip_ready = geoip_copied;
                    }
                    Ok(None) => {}
                    Err(error) => {
                        let geosite_skipped =
                            rules.iter().filter(|rule| is_geosite_rule(rule)).count();
                        let geoip_skipped = rules.iter().filter(|rule| is_geoip_rule(rule)).count();
                        self.add_log(
                            &format!(
                                "xray Geo 资源准备失败：{}，本次启动临时忽略 {geosite_skipped} 条 GEOSITE 与 {geoip_skipped} 条 GEOIP 规则",
                                error.message
                            ),
                            "warn",
                        );
                    }
                }
            }
            if !(geosite_source && geoip_source) || xray_assets.is_none() {
                let dir = self.runtime_dir.clone();
                let core = self.clone();
                tokio::spawn(async move {
                    match geo::prepare_xray_assets(&dir, &core).await {
                        Ok(_) => core.add_log(
                            "xray Geo 数据已就绪，重启核心后 GEOSITE / GEOIP 规则生效",
                            "info",
                        ),
                        Err(error) => core.add_log(
                            &format!("xray Geo 数据后台准备失败：{}", error.message),
                            "warn",
                        ),
                    }
                });
                if !geosite_source && !geoip_source {
                    self.add_log(
                        "xray Geo 数据不可用，已在后台下载，本次启动暂时忽略 GEOSITE / GEOIP 规则",
                        "warn",
                    );
                } else if !(geosite_source && geoip_source) {
                    self.add_log(
                        "xray Geo 数据部分就绪，已在后台补齐未就绪文件，本次先启用已就绪规则",
                        "warn",
                    );
                }
            }
        }
        self.ensure_start_generation(generation)?;
        if !(kind == CoreKind::Mihomo && profile_active) {
            let issues = crate::config::check_rules(kind, &rules);
            if !issues.is_empty() {
                let kinds: std::collections::HashSet<&str> =
                    issues.iter().map(|issue| issue.kind.as_str()).collect();
                let unsupported = rules
                    .iter()
                    .filter(|rule| kinds.contains(crate::config::rule_kind(rule).as_str()))
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("、");
                return Err(AppError::bad_request(format!(
                    "当前 {} 核心不支持以下分流规则：{unsupported}",
                    kind.label()
                )));
            }
        }
        let mut xray_version: Option<String> = None;
        let xray_schema = if kind == CoreKind::Xray {
            xray_version = probe_version(CoreKind::Xray, &executable).await;
            self.ensure_start_generation(generation)?;
            XraySchema::from_version(xray_version.as_deref())
        } else {
            XraySchema::Flat
        };
        let singbox_schema = if kind == CoreKind::SingBox {
            let version = probe_version(CoreKind::SingBox, &executable).await;
            self.ensure_start_generation(generation)?;
            crate::config::singbox::SingBoxSchema::from_version(version.as_deref())?
        } else {
            crate::config::singbox::SingBoxSchema::V14
        };
        let mut singbox_dns = dns.clone();
        if kind == CoreKind::SingBox
            && singbox_schema == crate::config::singbox::SingBoxSchema::V12
            && dns.enabled
            && (dns.domestic.len() > 1 || dns.foreign.len() > 1)
        {
            self.add_log(
                "sing-box 1.12 不支持同一 DNS 上游组配置多个服务器，本次启动仅使用每组首个上游，请升级至 1.14+ 以保留全部上游",
                "warn",
            );
            singbox_dns.domestic.truncate(1);
            singbox_dns.foreign.truncate(1);
        }
        let config_path = match kind {
            CoreKind::Mihomo => write_mihomo_config(
                &self.runtime_dir,
                &proxies,
                &ConfigOptions {
                    mixed_port,
                    controller_port: self.controller_port,
                    secret: secret.clone(),
                    proxy_mode: mode,
                    rules,
                    geosite_ready: geo_status.geosite,
                    geoip_ready: geo_status.mihomo_geoip_ready(),
                    asn_ready: geo_status.mihomo_asn_ready(),
                    dns: dns.clone(),
                    ipv6,
                    sniffer: true,
                    lan_share,
                    tun,
                    profile_yaml,
                    rules_override,
                    selected_node: default_node.clone(),
                    backup_node: backup_node.clone(),
                    health_check_url: health_check_url.clone(),
                },
            )?,
            CoreKind::Xray => write_xray_config(
                &self.runtime_dir,
                &proxies,
                &XrayOptions {
                    mixed_port,
                    controller_port: self.controller_port,
                    socks_port: xray_socks_port,
                    proxy_mode: mode,
                    rules: xray_rules,
                    selected_node: selected.clone(),
                    geosite_ready: xray_geosite_ready,
                    geoip_ready: xray_geoip_ready,
                    dns: dns.clone(),
                    lan_share,
                    profile_rules: profile_active,
                    tun,
                    tun_interface: tun_interface.clone(),
                    schema: xray_schema,
                },
            )?,
            CoreKind::SingBox => write_singbox_config(
                &self.runtime_dir,
                &proxies,
                &SingBoxOptions {
                    mixed_port,
                    controller_port: self.controller_port,
                    secret: secret.clone(),
                    proxy_mode: mode,
                    rules,
                    selected_node: selected.clone(),
                    dns: singbox_dns,
                    schema: singbox_schema,
                    lan_share,
                    profile_rules: profile_active,
                    tun,
                    tun_interface: tun_interface.clone(),
                },
            )?,
        };
        {
            let mut inner = self.lock();
            inner.secret = secret.clone();
            inner.version.clear();
        }
        if kind == CoreKind::Xray {
            if let Some(version) = xray_version {
                self.lock().version = version;
            }
            self.ensure_start_generation(generation)?;
        }
        if tun {
            let interface = if kind == CoreKind::Mihomo {
                None
            } else {
                Some(tun_interface.as_str())
            };
            write_tun_state(kind, 0, interface);
        }
        let (pid, child, kill_rx, session_result) = {
            let mut inner = self.lock();
            if inner.crash_restart_gen != generation || inner.state != CoreState::Starting {
                return Err(AppError::conflict("核心启动已取消"));
            }
            let child = match process::spawn_core(
                &executable,
                &self.runtime_dir,
                &config_path,
                kind,
                self.clone(),
                xray_assets.as_deref(),
            ) {
                Ok(child) => child,
                Err(error) => {
                    clear_tun_state();
                    return Err(error);
                }
            };
            let pid = child.id().unwrap_or(0);
            if tun {
                write_tun_state(kind, pid, None);
            }
            let process_start = crate::daemon::process_start_key(pid);
            let (kill_tx, kill_rx) = oneshot::channel();
            inner.pid = Some(pid);
            inner.process_start = process_start.clone();
            inner.kill_tx = Some(kill_tx);
            inner.core_job = assign_process_job(&child);
            inner.xray_conns.clear();
            inner.xray_sniff_sessions.clear();
            inner.xray_upload_total = 0;
            inner.xray_download_total = 0;
            inner.secret = secret.clone();
            inner.version.clear();
            let session_result = self.write_session(&Session {
                pid,
                owner_pid: std::process::id(),
                owner_process_start: owner_process_start.clone(),
                mode: inner.host_mode.clone(),
                controller_port: self.controller_port,
                secret: secret.clone(),
                mixed_port,
                version: inner.version.clone(),
                exe: session_exe.clone(),
                core_kind: Some(kind),
                proxy_mode: Some(mode),
                capture_mode: Some(capture_mode),
                process_start: process_start.clone(),
                starting: true,
            });
            (pid, child, kill_rx, session_result)
        };
        if let Err(error) = session_result {
            let core = self.clone();
            tokio::spawn(async move { core.watch_child(pid, generation, child, kill_rx).await });
            if tun {
                let cleaned = cleanup_tun_interface("启动失败清理 TUN").await;
                if cleaned {
                    clear_tun_state();
                }
            }
            return Err(error);
        }
        self.lock().owner_active = true;
        self.add_log(&format!("正在启动 {} 核心", kind.display_name()), "info");
        let core = self.clone();
        tokio::spawn(async move { core.watch_child(pid, generation, child, kill_rx).await });
        if kind != CoreKind::Xray && geo::needs_prepare_for(&self.runtime_dir, kind) {
            geo::spawn_prepare(&self.runtime_dir, self.clone());
        }
        if let Err(error) = self.wait_until_ready(kind, mixed_port).await {
            if tun {
                let _ = self.stop_child().await;
                let cleaned = cleanup_tun_interface("启动失败清理 TUN 残留").await;
                if cleaned {
                    clear_tun_state();
                }
            }
            return Err(error);
        }
        {
            let mut inner = self.lock();
            if inner.crash_restart_gen != generation || inner.state != CoreState::Starting {
                return Err(AppError::conflict("核心启动已取消"));
            }
            inner.state = CoreState::Running;
            inner.proxy_seen.clear();
            inner.proxy_process_cache.clear();
            inner.proxy_upload_total = 0;
            inner.proxy_download_total = 0;
            inner.running_kind = Some(kind);
            inner.running_port = Some(mixed_port);
            inner.running_mode = Some(mode);
            inner.running_settings = Some(settings.clone());
            if let Err(error) = self.write_session(&Session {
                pid,
                owner_pid: std::process::id(),
                owner_process_start: owner_process_start.clone(),
                mode: inner.host_mode.clone(),
                controller_port: self.controller_port,
                secret: secret.clone(),
                mixed_port,
                version: inner.version.clone(),
                exe: session_exe.clone(),
                core_kind: Some(kind),
                proxy_mode: Some(mode),
                capture_mode: Some(capture_mode),
                process_start: inner.process_start.clone(),
                starting: false,
            }) {
                self.add_log(&error.message, "warn");
            }
        }
        drop(startup_lock);
        self.add_log(
            &format!(
                "{} {} 已启动，本地代理监听 {mixed_port} 端口",
                kind.display_name(),
                self.lock().version
            ),
            "info",
        );
        if kind == CoreKind::Mihomo {
            if backup_node.trim().is_empty() {
                if !selected.is_empty() {
                    let _ = self.select_node(&selected, false).await;
                }
            } else if let Err(error) = self
                .set_mihomo_failover_group_mode(prefer_backup)
                .await
            {
                self.add_log(
                    &format!("设置 Mihomo 故障切换模式失败：{}", error.message),
                    "warn",
                );
            }
        }
        self.ensure_start_generation(generation)?;
        self.start_failover_monitor();
        let _cleanup = self.exit_cleanup_lock.lock().await;
        self.ensure_start_generation(generation)?;
        if tun {
            if self.system_proxy.status().enabled {
                let _ = self.system_proxy.disable().await;
            }
            self.add_log("TUN 模式已启用：由核心通过 TUN 接管设备流量", "info");
        } else {
            match self.system_proxy.enable(mixed_port, xray_socks_port).await {
                Ok(()) => match xray_socks_port {
                    Some(socks) if socks != mixed_port => self.add_log(
                        &format!(
                            "系统代理已自动设置为 HTTP 127.0.0.1:{mixed_port} / SOCKS 127.0.0.1:{socks}"
                        ),
                        "info",
                    ),
                    _ => self.add_log(
                        &format!("系统代理已自动设置为 127.0.0.1:{mixed_port}"),
                        "info",
                    ),
                },
                Err(error) => self.add_log(
                    &format!(
                        "系统代理未接管（不影响代理运行）：{}，可手动将 HTTP/SOCKS 代理指向 127.0.0.1:{mixed_port}",
                        error.message
                    ),
                    "warn",
                ),
            }
        }
        if kind == CoreKind::Xray {
            self.start_xray_stats(executable);
        } else {
            self.start_traffic(&secret);
        }
        if let Err(error) = self.ensure_start_generation(generation) {
            self.cancel_traffic();
            let _ = self.system_proxy.disable().await;
            return Err(error);
        }
        self.emit_status();
        Ok(())
    }

    async fn watch_child(
        self: Arc<Self>,
        pid: u32,
        generation: u64,
        mut child: tokio::process::Child,
        mut kill_rx: oneshot::Receiver<()>,
    ) {
        let status = tokio::select! {
            _ = &mut kill_rx => {
                let _ = child.start_kill();
                child.wait().await
            }
            result = child.wait() => result,
        };
        let code = match status {
            Ok(status) => status.code().unwrap_or(-1),
            Err(_) => -1,
        };
        self.handle_exit(pid, generation, code).await;
    }

    async fn wait_until_ready(&self, kind: CoreKind, mixed_port: u16) -> AppResult<()> {
        let deadline = Instant::now() + Duration::from_secs(READY_TIMEOUT_SECONDS);
        while Instant::now() < deadline {
            {
                let inner = self.lock();
                if inner.state == CoreState::Stopping {
                    return Err(AppError::conflict("核心启动已取消"));
                }
                let child_exited = inner.pid.is_some_and(|pid| !process_is_running(pid));
                if inner.pid.is_none() || child_exited || inner.state == CoreState::Stopped {
                    let message = if inner.last_error.is_empty() {
                        "核心在初始化期间退出，请查看运行日志".to_string()
                    } else {
                        inner.last_error.clone()
                    };
                    return Err(AppError::internal(message));
                }
            }
            if kind == CoreKind::Xray {
                let probe = tokio::time::timeout(
                    Duration::from_millis(800),
                    tokio::net::TcpStream::connect(("127.0.0.1", mixed_port)),
                )
                .await;
                if matches!(probe, Ok(Ok(_))) {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(180)).await;
                continue;
            }
            let controller = self.controller()?;
            match controller.get("/version", Duration::from_millis(800)).await {
                Ok(value) => {
                    let version = value
                        .get("version")
                        .and_then(|value| value.as_str())
                        .or_else(|| value.get("meta").and_then(|value| value.as_str()))
                        .unwrap_or("已就绪")
                        .to_string();
                    self.lock().version = version;
                    return Ok(());
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(180)).await,
            }
        }
        let last = self
            .logs()
            .first()
            .map(|entry| truncate_chars(&entry.message, 200))
            .unwrap_or_default();
        let message = if last.is_empty() {
            "等待核心就绪超时，请检查配置和运行日志".to_string()
        } else {
            format!("等待核心就绪超时（最近日志：{last}）")
        };
        Err(AppError::gateway_timeout(message))
    }

    fn exit_is_current(inner: &CoreInner, pid: u32, generation: u64) -> bool {
        inner.pid == Some(pid)
            && (inner.crash_restart_gen == generation || inner.state == CoreState::Stopping)
    }

    async fn handle_exit(self: &Arc<Self>, pid: u32, generation: u64, code: i32) {
        let _lifecycle =
            match StartupLock::acquire_wait(&self.lifecycle_lock_path(), Duration::from_secs(180))
                .await
            {
                Ok(lock) => lock,
                Err(error) => {
                    let message = format!(
                        "暂时无法获取核心生命周期锁，退出清理将重试：{}",
                        error.message
                    );
                    self.lock().last_error = message.clone();
                    self.add_log(&message, "error");
                    self.emit_status();
                    let this = self.clone();
                    tokio::spawn(async move {
                        this.retry_exit_cleanup(pid, generation, code).await;
                    });
                    return;
                }
            };
        self.handle_exit_inner(pid, generation, code).await;
    }

    async fn retry_exit_cleanup(self: &Arc<Self>, pid: u32, generation: u64, code: i32) {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            {
                let inner = self.lock();
                if inner.pid != Some(pid) {
                    return;
                }
            }
            let _lifecycle = match StartupLock::acquire_wait(
                &self.lifecycle_lock_path(),
                Duration::from_secs(180),
            )
            .await
            {
                Ok(lock) => lock,
                Err(_) => continue,
            };
            self.handle_exit_inner(pid, generation, code).await;
            return;
        }
    }

    async fn handle_exit_inner(self: &Arc<Self>, pid: u32, generation: u64, code: i32) {
        let _cleanup = self.exit_cleanup_lock.lock().await;
        let (was_running, unexpected, exited_kind, crash_generation, exited_process);
        {
            let mut inner = self.lock();
            if !Self::exit_is_current(&inner, pid, generation) {
                return;
            }
            exited_process = Some(TrackedCoreProcess::new(pid, inner.process_start.clone()));
            inner.pid = None;
            inner.process_start = None;
            inner.secret.clear();
            exited_kind = inner.running_kind;
            inner.kill_tx = None;
            inner.core_job = None;
            inner.live_monitor_key = None;
            if let Some(cancel) = inner.traffic_cancel.take() {
                let _ = cancel.send(true);
            }
            if let Some(task) = inner.traffic_task.take() {
                task.abort();
            }
            was_running = inner.state == CoreState::Running;
            unexpected = !matches!(inner.state, CoreState::Stopping | CoreState::Stopped);
            inner.state = CoreState::Stopped;
            inner.running_kind = None;
            inner.running_port = None;
            inner.running_mode = None;
            inner.running_settings = None;
            if unexpected {
                inner.busy = false;
                inner.crash_restart_gen = inner.crash_restart_gen.wrapping_add(1);
            }
            if unexpected && code != 0 {
                inner.last_error = format!("核心意外退出（代码 {code}）");
            }
            crash_generation = inner.crash_restart_gen;
        }
        if let Some(process) = exited_process.as_ref() {
            if let Err(error) = self.remove_session_if_process(process) {
                self.lock().last_error = error.message.clone();
                self.add_log(&error.message, "error");
            }
        }
        self.clear_xray_snapshot();
        if was_running {
            match self.system_proxy.disable().await {
                Ok(()) => self.add_log("核心退出，系统代理已还原为原设置", "info"),
                Err(error) => {
                    let message = format!("系统代理还原失败：{}", error.message);
                    self.lock().last_error = message.clone();
                    self.add_log(&message, "error");
                }
            }
        }
        self.add_log(
            &format!(
                "{} 核心已退出（代码 {code}）",
                exited_kind
                    .unwrap_or_else(|| self.core_kind())
                    .display_name()
            ),
            if unexpected { "warn" } else { "info" },
        );
        self.emit_status();
        if unexpected && was_running {
            self.schedule_crash_restart(crash_generation);
        }
    }

    fn schedule_crash_restart(self: &Arc<Self>, generation: u64) {
        let this = self.clone();
        tokio::spawn(async move {
            let delay_secs = {
                let mut inner = this.lock();
                if inner.crash_restart_gen != generation {
                    return;
                }
                if inner.state != CoreState::Stopped || inner.pid.is_some() {
                    return;
                }
                let now = Instant::now();
                if inner.crash_window_start.map_or(true, |start| {
                    now.duration_since(start) > Duration::from_secs(300)
                }) {
                    inner.crash_window_start = Some(now);
                    inner.crash_restarts = 0;
                }
                if inner.crash_restarts >= 5 {
                    inner.crash_restart_pending = false;
                    inner.last_error = "核心连续异常退出，已停止自动重启".to_string();
                    drop(inner);
                    this.add_log(
                        "核心连续异常退出，已停止自动重启，请检查日志后手动启动",
                        "error",
                    );
                    this.emit_status();
                    return;
                }
                inner.crash_restarts += 1;
                inner.crash_restart_pending = true;
                inner.crash_restarts.min(5)
            };
            this.emit_status();
            let wait = Duration::from_secs(u64::from(delay_secs).saturating_mul(2));
            this.add_log(
                &format!(
                    "核心意外退出，将在 {} 秒后尝试自动重启（第 {} 次）",
                    wait.as_secs(),
                    delay_secs
                ),
                "warn",
            );
            tokio::time::sleep(wait).await;
            let settle_deadline = Instant::now() + Duration::from_secs(30);
            let should_start = loop {
                let decision = {
                    let mut inner = this.lock();
                    if inner.crash_restart_gen != generation {
                        Some(false)
                    } else if inner.state == CoreState::Stopped
                        && !inner.busy
                        && inner.pid.is_none()
                    {
                        inner.crash_restart_pending = false;
                        Some(true)
                    } else if inner.state == CoreState::Running || inner.pid.is_some() {
                        inner.crash_restart_pending = false;
                        Some(false)
                    } else {
                        None
                    }
                };
                if let Some(should) = decision {
                    break should;
                }
                if Instant::now() >= settle_deadline {
                    let mut inner = this.lock();
                    if inner.crash_restart_gen == generation {
                        inner.crash_restart_pending = false;
                    }
                    break false;
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            };
            if should_start {
                match this.start_automatic(generation).await {
                    AutomaticStart::Started => {}
                    AutomaticStart::Cancelled => {
                        this.add_log("自动重启已取消", "info");
                    }
                    AutomaticStart::Failed(error) => {
                        this.add_log(&format!("自动重启核心失败：{}", error.message), "error");
                        let expected_generation = generation.wrapping_add(1);
                        let retry_generation = {
                            let inner = this.lock();
                            (inner.crash_restart_gen == expected_generation
                                && inner.state == CoreState::Stopped
                                && !inner.busy
                                && inner.pid.is_none())
                            .then_some(expected_generation)
                        };
                        if let Some(generation) = retry_generation {
                            this.schedule_crash_restart(generation);
                        }
                    }
                }
            }
        });
    }

    fn is_core_process_name(&self, name: &str) -> bool {
        let lower = name.trim().trim_matches('"').to_ascii_lowercase();
        let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
        CoreKind::ALL.iter().any(|kind| {
            self.core_process_names_for(*kind)
                .into_iter()
                .any(|candidate| {
                    let candidate = candidate.trim().trim_matches('"').to_ascii_lowercase();
                    let candidate_stem = candidate.strip_suffix(".exe").unwrap_or(&candidate);
                    !candidate_stem.is_empty() && stem == candidate_stem
                })
        })
    }

    fn legacy_core_manual_error(&self, pid: u32) -> AppError {
        AppError::conflict(format!(
            "检测到旧版核心会话（PID {pid}）缺少可验证的进程启动标识，且无法通过会话文件时间与核心路径确认身份，已停止自动清理以避免误停，请确认 PID {pid} 为本机 vpn-cc 核心后手动结束该进程，并删除会话文件 {} 后重试",
            self.session_path.display()
        ))
    }

    fn tracked_core_processes(&self) -> Vec<TrackedCoreProcess> {
        let mut processes = Vec::new();
        let (pid, process_start) = {
            let inner = self.lock();
            (inner.pid, inner.process_start.clone())
        };
        if let Some(pid) = pid {
            processes.push(TrackedCoreProcess::new(pid, process_start));
        }
        if let Some(session) = self.live_session() {
            processes.push(self.tracked_from_session(&session));
        }
        processes.retain(|process| process.pid != 0 && process.pid != std::process::id());
        processes.sort_by_key(|process| process.pid);
        processes.dedup_by(|left, right| {
            left.pid == right.pid && left.process_start == right.process_start
        });
        processes
    }

    fn tracked_process_alive(&self, process: &TrackedCoreProcess) -> bool {
        process.can_terminate()
            && Self::process_instance_matches(process.pid, process.process_start.as_deref())
            && self.core_process_alive(process.pid)
    }

    fn session_matches_tracked(&self, session: &Session, tracked: &[TrackedCoreProcess]) -> bool {
        tracked
            .iter()
            .any(|process| Self::tracked_matches_session(process, session))
    }

    fn is_tracked_instance(process: &TrackedCoreProcess, tracked: &[TrackedCoreProcess]) -> bool {
        tracked.iter().any(|tracked| {
            if tracked.pid != process.pid {
                return false;
            }
            if tracked.process_start == process.process_start
                && (tracked.process_start.is_some() || tracked.legacy_verified)
            {
                return true;
            }
            tracked.legacy_verified
                && tracked.process_start.is_none()
                && process.process_start.is_some()
        })
    }

    fn core_process_alive(&self, pid: u32) -> bool {
        if let Some(path) = crate::system_proxy::process_path(pid) {
            if self
                .known_core_paths()
                .contains(&paths::canonical_path(&path))
            {
                return cfg!(windows) || process_is_running(pid);
            }
        }
        if !process_name(pid).is_some_and(|name| self.is_core_process_name(&name)) {
            return false;
        }
        cfg!(windows) || process_is_running(pid)
    }

    async fn port_core_owners(&self, port: u16) -> Vec<TrackedCoreProcess> {
        let pids = tokio::task::spawn_blocking(move || proc::resolve_pids(&[port]))
            .await
            .unwrap_or_default()
            .remove(&port)
            .unwrap_or_default();
        let known = self.known_core_paths();
        let mut owners = Vec::new();
        for pid in pids {
            if pid == std::process::id() {
                continue;
            }
            let Some(exe) = crate::system_proxy::process_path(pid) else {
                continue;
            };
            if !known.contains(&paths::canonical_path(&exe)) {
                continue;
            }
            let process_start = crate::daemon::process_start_key(pid);
            owners.push(TrackedCoreProcess::new(pid, process_start));
        }
        owners.sort_by_key(|process| process.pid);
        owners.dedup_by(|left, right| {
            left.pid == right.pid && left.process_start == right.process_start
        });
        owners
    }

    fn port_owner_conflict(
        &self,
        owners: &[TrackedCoreProcess],
        tracked: &[TrackedCoreProcess],
    ) -> Option<AppError> {
        let owner = owners
            .iter()
            .find(|owner| !Self::is_tracked_instance(owner, tracked))?;
        if tracked
            .iter()
            .any(|process| process.pid == owner.pid && !process.can_terminate())
        {
            return Some(self.legacy_core_manual_error(owner.pid));
        }
        Some(AppError::conflict(
            "检测到未跟踪或已更换实例的核心进程，已停止清理以避免误停",
        ))
    }

    async fn listening_ports(ports: &[u16]) -> Vec<u16> {
        let wanted = ports.to_vec();
        let mut found: Vec<u16> = tokio::task::spawn_blocking(move || proc::listening(&wanted))
            .await
            .unwrap_or_default()
            .into_iter()
            .collect();
        found.sort_unstable();
        found
    }

    async fn release_proxy_port(&self, tracked: &[TrackedCoreProcess], port: u16) -> AppResult<()> {
        let mut ports = vec![port];
        if self.controller_port != port && !ports.contains(&self.controller_port) {
            ports.push(self.controller_port);
        }
        let deadline = Instant::now() + Duration::from_secs(8);
        let listener_deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let mut lingering: Vec<TrackedCoreProcess> = tracked
                .iter()
                .filter(|process| self.tracked_process_alive(process))
                .cloned()
                .collect();
            let mut owners = Vec::new();
            for port in &ports {
                let mut port_owners = self.port_core_owners(*port).await;
                if let Some(error) = self.port_owner_conflict(&port_owners, tracked) {
                    return Err(error);
                }
                owners.append(&mut port_owners);
            }
            lingering.append(&mut owners);
            lingering.sort_by_key(|process| process.pid);
            lingering.dedup_by(|left, right| {
                left.pid == right.pid && left.process_start == right.process_start
            });
            if lingering.is_empty() {
                let listening = Self::listening_ports(&ports).await;
                if listening.is_empty() {
                    return Ok(());
                }
                if Instant::now() >= listener_deadline {
                    let port_list = listening
                        .iter()
                        .map(|port| port.to_string())
                        .collect::<Vec<_>>()
                        .join("/");
                    eprintln!(
                        "[vpn-cc] 本机端口 {port_list} 被其他进程占用，未发现核心进程占用，继续退出"
                    );
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
                continue;
            }
            for process in &lingering {
                if self.tracked_process_alive(process) {
                    terminate_core(process.pid, process.process_start.as_deref()).await;
                }
            }
            if Instant::now() >= deadline {
                let mut remaining: Vec<TrackedCoreProcess> = tracked
                    .iter()
                    .filter(|process| self.tracked_process_alive(process))
                    .cloned()
                    .collect();
                let mut owners = Vec::new();
                for port in &ports {
                    let mut port_owners = self.port_core_owners(*port).await;
                    if let Some(error) = self.port_owner_conflict(&port_owners, tracked) {
                        return Err(error);
                    }
                    owners.append(&mut port_owners);
                }
                remaining.append(&mut owners);
                remaining.sort_by_key(|process| process.pid);
                remaining.dedup_by(|left, right| {
                    left.pid == right.pid && left.process_start == right.process_start
                });
                let listening = Self::listening_ports(&ports).await;
                if remaining.is_empty() {
                    if !listening.is_empty() {
                        let port_list = listening
                            .iter()
                            .map(|port| port.to_string())
                            .collect::<Vec<_>>()
                            .join("/");
                        eprintln!(
                            "[vpn-cc] 本机端口 {port_list} 被其他进程占用，未发现核心进程占用，继续退出"
                        );
                    }
                    return Ok(());
                }
                let list = remaining
                    .iter()
                    .map(|process| process.pid.to_string())
                    .collect::<Vec<_>>()
                    .join("、");
                let port_list = ports
                    .iter()
                    .map(|port| port.to_string())
                    .collect::<Vec<_>>()
                    .join("/");
                return Err(AppError::internal(format!(
                    "监听端口 {port_list} 仍被核心进程占用（PID {list}）"
                )));
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }

    fn request_stop(inner: &mut CoreInner) {
        inner.crash_restart_gen = inner.crash_restart_gen.wrapping_add(1);
        inner.crash_restart_pending = false;
        if inner.state == CoreState::Starting {
            inner.state = CoreState::Stopping;
        }
    }

    pub async fn stop(self: &Arc<Self>) -> AppResult<()> {
        {
            let mut inner = self.lock();
            Self::request_stop(&mut inner);
        }
        let _transition = self.transition_lock.lock().await;
        let _stop = self.stop_lock.lock().await;
        self.stop_locked(true).await
    }

    fn begin_stop_transition(self: &Arc<Self>) -> StopTransitionGuard {
        self.lock().stopping = true;
        self.controller_epoch.fetch_add(1, Ordering::SeqCst);
        StopTransitionGuard { core: self.clone() }
    }

    fn clear_stopped_core_state(inner: &mut CoreInner) {
        inner.state = CoreState::Stopped;
        inner.pid = None;
        inner.process_start = None;
        inner.busy = false;
        inner.kill_tx = None;
        inner.core_job = None;
        inner.running_kind = None;
        inner.running_port = None;
        inner.running_mode = None;
        inner.running_settings = None;
        inner.secret.clear();
    }

    async fn stop_locked(self: &Arc<Self>, reset_capture_mode: bool) -> AppResult<()> {
        let _stop_transition = self.begin_stop_transition();
        let _controller_guard = self.controller_gate.write().await;
        self.cancel_failover();
        self.cancel_traffic_and_wait().await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        if let Some(session) = self.foreign_session() {
            let owner_start = self.session_owner_start(&session);
            if matches!(session.mode.as_str(), HOST_MODE_WEB | HOST_MODE_TUI) {
                return self
                    .stop_hosted(session.owner_pid, owner_start, session.mixed_port)
                    .await;
            }
            return self
                .stop_foreign(session.owner_pid, owner_start, session.mixed_port)
                .await;
        }
        let port = self.runtime_port();
        let foreign = {
            if self.lock().pid.is_some() {
                None
            } else {
                crate::daemon::live_info(&paths::daemon_path())
                    .map(|info| {
                        let start = info
                            .process_start
                            .clone()
                            .or_else(|| crate::daemon::process_start_key(info.pid));
                        (info.pid, start)
                    })
                    .filter(|(pid, _)| *pid != std::process::id())
            }
        };
        if let Some((owner, owner_start)) = foreign {
            return self.stop_foreign(owner, owner_start, port).await;
        }
        let _lifecycle =
            StartupLock::acquire_wait(&self.lifecycle_lock_path(), Duration::from_secs(180))
                .await?;
        if let Some(session) = self.foreign_session() {
            drop(_lifecycle);
            let owner_start = self.session_owner_start(&session);
            if matches!(session.mode.as_str(), HOST_MODE_WEB | HOST_MODE_TUI) {
                return self
                    .stop_hosted(session.owner_pid, owner_start, session.mixed_port)
                    .await;
            }
            return self
                .stop_foreign(session.owner_pid, owner_start, session.mixed_port)
                .await;
        }
        {
            let mut inner = self.lock();
            inner.busy = true;
            inner.crash_restart_gen = inner.crash_restart_gen.wrapping_add(1);
            inner.crash_restart_pending = false;
            if inner.pid.is_some() {
                inner.state = CoreState::Stopping;
            }
        }
        let tracked = self.tracked_core_processes();
        let was_tun = self
            .lock()
            .running_settings
            .as_ref()
            .is_some_and(|value| value.capture_mode == CaptureMode::Tun);
        self.emit_status();
        let child_error = self.stop_child().await.err();
        self.clear_xray_snapshot();
        let tun_restored = self
            .cleanup_tun_after_stop("停止后清理 TUN 残留", was_tun)
            .await;
        let mode_reset_error = if reset_capture_mode && was_tun && tun_restored {
            self.reset_tun_capture_mode().err()
        } else {
            None
        };
        let release = self.release_proxy_port(&tracked, port).await;
        self.lock().last_error.clear();
        let _cleanup = self.exit_cleanup_lock.lock().await;
        let proxy_error = match self.system_proxy.disable().await {
            Ok(()) => None,
            Err(error) => {
                let message = format!("系统代理还原失败：{}", error.message);
                self.add_log(&message, "error");
                Some(message)
            }
        };
        {
            let mut inner = self.lock();
            inner.state = CoreState::Stopped;
            inner.busy = false;
            inner.running_kind = None;
            inner.running_port = None;
            inner.running_mode = None;
            inner.running_settings = None;
            inner.secret.clear();
            if let Some(error) = &proxy_error {
                inner.last_error = error.clone();
            } else if let Err(error) = &release {
                inner.last_error = error.message.clone();
            }
        }
        self.clear_delay_test_schedule();
        if let Err(error) = release {
            self.add_log(&error.message, "error");
            self.emit_status();
            return Err(error);
        }
        if let Some(error) = child_error {
            self.lock().last_error = error.message.clone();
            self.add_log(&error.message, "error");
            self.emit_status();
            return Err(error);
        }
        if let Some(error) = proxy_error {
            self.add_log(
                "本地代理已停止，但系统代理未能确认已还原，请手动检查系统代理设置",
                "warn",
            );
            self.emit_status();
            return Err(AppError::internal(error));
        }
        if let Some(error) = mode_reset_error {
            self.add_log(&error.message, "error");
            self.emit_status();
            return Err(error);
        }
        self.add_log("本地代理已停止，系统代理已还原为原设置", "info");
        let owned_runtime = {
            let mut inner = self.lock();
            let owned = inner.owner_active;
            inner.owner_active = false;
            owned
        };
        if owned_runtime {
            self.remove_shared_runtime();
        }
        self.emit_status();
        Ok(())
    }

    async fn cleanup_tun_after_stop(&self, reason: &str, was_tun: bool) -> bool {
        if !was_tun && !tun_state_exists() {
            return true;
        }
        let cleaned = cleanup_tun_interface(reason).await;
        if cleaned {
            clear_tun_state();
        }
        if was_tun {
            if cleaned {
                self.add_log("TUN 模式已停止，TUN 接管已释放，网络已恢复", "info");
            } else {
                self.add_log(
                    "TUN 模式已停止，但 TUN 残留清理未确认成功，已保留清理标记，请检查系统网络适配器",
                    "warn",
                );
            }
        }
        cleaned
    }

    pub(crate) async fn cleanup_tun_for_exit_strict(&self) -> AppResult<()> {
        let mut last_error = None;
        for attempt in 0..3 {
            let reason = if attempt == 0 {
                "退出前还原隧道网络配置"
            } else {
                "退出前重试还原隧道网络配置"
            };
            match cleanup_tun_interface_detail(reason).await {
                Ok(()) => {
                    clear_tun_state();
                    return Ok(());
                }
                Err(error) => last_error = Some(error),
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        let suffix = last_error
            .filter(|error| !error.is_empty())
            .map(|error| format!("（{error}）"))
            .unwrap_or_default();
        Err(AppError::internal(format!(
            "隧道网络配置还原失败：无法确认 TUN 接口已清理{suffix}"
        )))
    }

    fn reset_tun_capture_mode(&self) -> AppResult<()> {
        let changed = {
            let mut store = lock_store(&self.store);
            if store.settings().capture_mode == CaptureMode::Tun {
                match store.set_capture_mode(CaptureMode::SystemProxy) {
                    Ok(()) => true,
                    Err(error) if error.code == 409 => {
                        store.reload().map_err(|reload_error| {
                            AppError::internal(format!(
                                "TUN 模式配置还原冲突：{}，重新读取设置失败：{}",
                                error.message, reload_error.message
                            ))
                        })?;
                        if store.settings().capture_mode != CaptureMode::SystemProxy {
                            return Err(error);
                        }
                        false
                    }
                    Err(error) => return Err(error),
                }
            } else {
                false
            }
        };
        if changed {
            self.add_log("TUN 模式配置已还原为系统代理", "info");
        }
        Ok(())
    }

    async fn restore_tun_network_config(self: &Arc<Self>) -> AppResult<bool> {
        let settings_tun = lock_store(&self.store).settings().capture_mode == CaptureMode::Tun;
        let live_tun = self
            .live_session()
            .is_some_and(|session| session.capture_mode == Some(CaptureMode::Tun));
        if !settings_tun && !live_tun && !tun_state_exists() {
            return Ok(false);
        }
        if let Some(session) = self.foreign_session() {
            if session.mode == HOST_MODE_DAEMON {
                let owner_start = self.session_owner_start(&session);
                self.request_tun_restore(session.owner_pid, owner_start).await?;
                return Ok(true);
            }
        }
        self.cleanup_tun_for_exit_strict().await?;
        Ok(true)
    }

    pub async fn restore_tun_for_exit(self: &Arc<Self>) -> AppResult<()> {
        if !self.restore_tun_network_config().await? {
            return Ok(());
        }
        self.reset_tun_capture_mode()?;
        self.add_log("退出前已还原隧道网络配置", "info");
        self.emit_status();
        Ok(())
    }

    async fn restore_original_network_config(self: &Arc<Self>) -> AppResult<()> {
        self.restore_tun_network_config().await?;
        if self.system_proxy.status().enabled {
            self.system_proxy.disable().await?;
        }
        Ok(())
    }

    async fn request_tun_restore(
        self: &Arc<Self>,
        owner: u32,
        owner_start: Option<String>,
    ) -> AppResult<()> {
        if !Self::owner_process_verified(owner, owner_start.as_deref()) {
            return self.cleanup_tun_for_exit_strict().await;
        }
        let request_path = paths::tun_restore_request_path();
        let result_path = paths::tun_restore_result_path();
        let _ = std::fs::remove_file(&result_path);
        let request = crate::daemon::write_request_with_token(&request_path, owner)?;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Ok(content) = std::fs::read_to_string(&result_path) {
                if let Ok(value) = serde_json::from_str::<serde_json::Value>(&content) {
                    let owner_matches = value.get("ownerPid").and_then(|item| item.as_u64())
                        == Some(owner as u64);
                    let token_matches = value.get("token").and_then(|item| item.as_str())
                        == Some(request.token.as_str());
                    if owner_matches && token_matches {
                        let _ = std::fs::remove_file(&result_path);
                        if value.get("ok").and_then(|item| item.as_bool()) == Some(true) {
                            return Ok(());
                        }
                        let message = value
                            .get("message")
                            .and_then(|item| item.as_str())
                            .unwrap_or("隧道网络配置还原失败");
                        return Err(AppError::internal(message.to_string()));
                    }
                }
            }
            if !Self::owner_process_verified(owner, owner_start.as_deref()) {
                crate::daemon::clear_request_if_matches(&request_path, &request);
                return self.cleanup_tun_for_exit_strict().await;
            }
            if Instant::now() >= deadline {
                crate::daemon::clear_request_if_matches(&request_path, &request);
                return Err(AppError::conflict("隧道网络配置还原超时，请稍后重试"));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn stop_hosted(
        self: &Arc<Self>,
        owner: u32,
        owner_process_start: Option<String>,
        port: u16,
    ) -> AppResult<()> {
        if !Self::owner_process_verified(owner, owner_process_start.as_deref()) {
            return Err(AppError::conflict(format!(
                "无法确认托管界面进程（PID {owner}）实例身份，已拒绝自动停止，请在该界面中手动停止或直接关闭界面后重试"
            )));
        }
        let tracked = self.tracked_core_processes();
        let request = paths::stop_request_path();
        let written_request = crate::daemon::write_request_with_token(&request, owner)?;
        let deadline = Instant::now() + crate::daemon::STOP_TIMEOUT;
        let mut stopped = false;
        loop {
            tokio::time::sleep(Duration::from_millis(120)).await;
            let session_gone = self
                .read_session()
                .is_none_or(|session| !self.session_matches_tracked(&session, &tracked));
            let alive = tracked
                .iter()
                .any(|process| self.tracked_process_alive(process));
            if session_gone && !alive {
                stopped = true;
                break;
            }
            if !Self::owner_process_verified(owner, owner_process_start.as_deref()) {
                stopped = true;
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
        }
        crate::daemon::clear_request_if_matches(&request, &written_request);
        if !stopped {
            return Err(AppError::conflict(format!(
                "托管界面（PID {owner}）未在 {} 秒内停止核心，请在该界面中手动停止或直接关闭界面",
                crate::daemon::STOP_TIMEOUT.as_secs()
            )));
        }
        let _lifecycle =
            StartupLock::acquire_wait(&self.lifecycle_lock_path(), Duration::from_secs(180))
                .await?;
        let release = self.release_proxy_port(&tracked, port).await;
        {
            let mut inner = self.lock();
            Self::clear_stopped_core_state(&mut inner);
            if let Err(error) = &release {
                inner.last_error = error.message.clone();
            }
        }
        self.clear_delay_test_schedule();
        let release_error = match release {
            Ok(()) => None,
            Err(error) => {
                self.add_log(&error.message, "error");
                Some(error)
            }
        };
        let release_ok = release_error.is_none();
        let mut proxy_failed = false;
        if self.live_session().is_some_and(|session| {
            session.owner_pid != owner || !self.session_matches_tracked(&session, &tracked)
        }) {
            let message = "检测到新的核心会话，未还原系统代理".to_string();
            self.lock().last_error = message.clone();
            self.add_log(&message, "warn");
            proxy_failed = true;
        } else if let Err(error) = self.system_proxy.recover().await {
            let message = format!("系统代理还原失败：{}", error.message);
            self.lock().last_error = message.clone();
            self.add_log(&message, "error");
            proxy_failed = true;
        }
        if !proxy_failed && self.system_proxy.status().enabled {
            let message = "系统代理未能确认已还原，请手动检查系统代理设置".to_string();
            self.lock().last_error = message.clone();
            self.add_log(&message, "warn");
            proxy_failed = true;
        }
        let mut session_error = None;
        if release_ok {
            if let Some(session) = self.read_session() {
                if session.owner_pid == owner {
                    if let Some(process) = tracked.iter().find(|process| {
                        process.pid == session.pid
                            && process.process_start == session.process_start
                            && Self::process_instance_matches(
                                process.pid,
                                process.process_start.as_deref(),
                            )
                            && !self.tracked_process_alive(process)
                    }) {
                        if let Err(error) = self.remove_session_if_process(process) {
                            self.lock().last_error = error.message.clone();
                            self.add_log(&error.message, "error");
                            session_error = Some(error);
                        }
                    }
                }
            }
        }
        self.clear_xray_snapshot();
        let was_tun = tun_state_exists();
        if self
            .cleanup_tun_after_stop("停止托管核心后清理 TUN 残留", was_tun)
            .await
            && was_tun
        {
            if let Err(error) = self.reset_tun_capture_mode() {
                self.add_log(&error.message, "error");
            }
        }
        let (message, level) = if proxy_failed {
            (
                format!(
                    "本地代理已停止（由托管界面 PID {owner} 执行），但系统代理未能确认已还原，请手动检查系统代理设置"
                ),
                "warn",
            )
        } else if let Some(error) = &release_error {
            (error.message.clone(), "error")
        } else {
            (
                format!("本地代理已停止（由托管界面 PID {owner} 执行），系统代理已还原为原设置"),
                "info",
            )
        };
        self.add_log(&message, level);
        self.emit_status();
        if let Some(error) = session_error {
            return Err(if proxy_failed {
                AppError::internal(format!(
                    "本地代理已停止，但系统代理未能确认已还原：{}",
                    error.message
                ))
            } else if let Some(release_error) = release_error.as_ref() {
                AppError::internal(format!("{}，{}", release_error.message, error.message))
            } else {
                error
            });
        }
        if proxy_failed {
            let message = match release_error.as_ref() {
                Some(release_error) => format!(
                    "本地代理已停止，但系统代理未能确认已还原：{}，请手动检查系统代理设置",
                    release_error.message
                ),
                None => {
                    "本地代理已停止，但系统代理未能确认已还原，请手动检查系统代理设置".to_string()
                }
            };
            return Err(AppError::internal(message));
        }
        if let Some(error) = release_error {
            return Err(AppError::internal(error.message));
        }
        Ok(())
    }

    async fn wait_owner_exit(
        owner: u32,
        owner_process_start: Option<&str>,
        timeout: Duration,
    ) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if !Self::owner_process_verified(owner, owner_process_start) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
    }

    async fn stop_foreign(
        self: &Arc<Self>,
        owner: u32,
        owner_process_start: Option<String>,
        port: u16,
    ) -> AppResult<()> {
        if !Self::owner_process_verified(owner, owner_process_start.as_deref()) {
            return Err(AppError::conflict(format!(
                "无法确认托管进程（PID {owner}）实例身份，已拒绝自动停止，请手动结束该进程后重试"
            )));
        }
        let tracked = self.tracked_core_processes();
        let request = paths::stop_request_path();
        let written_request = crate::daemon::write_request_with_token(&request, owner)?;
        let mut graceful = Self::wait_owner_exit(
            owner,
            owner_process_start.as_deref(),
            crate::daemon::STOP_TIMEOUT,
        )
        .await;
        if !graceful {
            for process in &tracked {
                if self.tracked_process_alive(process) {
                    terminate_core(process.pid, process.process_start.as_deref()).await;
                }
            }
            if Self::owner_process_verified(owner, owner_process_start.as_deref()) {
                terminate_core(owner, owner_process_start.as_deref()).await;
            }
            graceful = Self::wait_owner_exit(
                owner,
                owner_process_start.as_deref(),
                crate::daemon::FORCE_WAIT,
            )
            .await;
        }
        if Self::owner_process_verified(owner, owner_process_start.as_deref()) {
            terminate_core(owner, owner_process_start.as_deref()).await;
            graceful = Self::wait_owner_exit(
                owner,
                owner_process_start.as_deref(),
                crate::daemon::FORCE_WAIT,
            )
            .await;
        }
        if Self::owner_process_verified(owner, owner_process_start.as_deref()) {
            crate::daemon::clear_request_if_matches(&request, &written_request);
            return Err(AppError::internal(format!(
                "外部托管进程（PID {owner}）未能停止，无法退出 Web 服务"
            )));
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        let remaining: Vec<u32> = loop {
            let remaining = tracked
                .iter()
                .filter(|process| self.tracked_process_alive(process))
                .map(|process| process.pid)
                .collect::<Vec<_>>();
            if remaining.is_empty() || Instant::now() >= deadline {
                break remaining;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        if !remaining.is_empty() {
            crate::daemon::clear_request_if_matches(&request, &written_request);
            let list = remaining
                .iter()
                .map(|pid| pid.to_string())
                .collect::<Vec<_>>()
                .join("、");
            return Err(AppError::internal(format!(
                "外部托管核心进程未能停止（PID {list}），无法退出 Web 服务"
            )));
        }
        crate::daemon::clear_request_if_matches(&request, &written_request);
        let _lifecycle =
            StartupLock::acquire_wait(&self.lifecycle_lock_path(), Duration::from_secs(180))
                .await?;
        let release = self.release_proxy_port(&tracked, port).await;
        self.clear_xray_snapshot();
        let was_tun = tun_state_exists();
        if self
            .cleanup_tun_after_stop("停止外部托管核心后清理 TUN 残留", was_tun)
            .await
            && was_tun
        {
            if let Err(error) = self.reset_tun_capture_mode() {
                self.add_log(&error.message, "error");
            }
        }
        let mut proxy_failed = false;
        if self.live_session().is_some_and(|session| {
            session.owner_pid != owner || !self.session_matches_tracked(&session, &tracked)
        }) {
            let message = "检测到新的核心会话，未还原系统代理".to_string();
            self.lock().last_error = message.clone();
            self.add_log(&message, "warn");
            proxy_failed = true;
        } else if let Err(error) = self.system_proxy.recover().await {
            let message = format!("系统代理还原失败：{}", error.message);
            self.lock().last_error = message.clone();
            self.add_log(&message, "error");
            proxy_failed = true;
        }
        let mut session_error = None;
        if release.is_ok()
            && !Self::owner_process_verified(owner, owner_process_start.as_deref())
            && self.live_session().is_none()
        {
            if let Some(process) = tracked.first() {
                if let Err(error) = self.remove_session_if_process(process) {
                    self.lock().last_error = error.message.clone();
                    self.add_log(&error.message, "error");
                    session_error = Some(error);
                }
            }
        }
        {
            let mut inner = self.lock();
            Self::clear_stopped_core_state(&mut inner);
            if let Err(error) = &release {
                inner.last_error = error.message.clone();
            }
        }
        self.clear_delay_test_schedule();
        if let Err(error) = release {
            let message = match session_error {
                Some(session_error) => format!("{}，{}", error.message, session_error.message),
                None => error.message,
            };
            self.add_log(&message, "error");
            self.emit_status();
            return Err(AppError::internal(message));
        }
        let (message, level) = if proxy_failed {
            (
                "本地代理已停止，但系统代理未能确认已还原，请手动检查系统代理设置",
                "warn",
            )
        } else if graceful {
            ("本地代理已停止，系统代理已还原为原设置", "info")
        } else {
            ("托管进程未响应，已强制停止并还原系统代理", "info")
        };
        self.add_log(message, level);
        self.emit_status();
        if let Some(error) = session_error {
            return Err(if proxy_failed {
                AppError::internal(format!(
                    "本地代理已停止，但系统代理未能确认已还原：{}",
                    error.message
                ))
            } else {
                error
            });
        }
        if proxy_failed {
            return Err(AppError::internal(
                "本地代理已停止，但系统代理未能确认已还原，请手动检查系统代理设置",
            ));
        }
        Ok(())
    }

    async fn stop_child(&self) -> AppResult<()> {
        self.cancel_failover();
        self.cancel_traffic_and_wait().await;
        let (kill_tx, target) = {
            let mut inner = self.lock();
            let target = inner
                .pid
                .map(|pid| TrackedCoreProcess::new(pid, inner.process_start.clone()));
            (inner.kill_tx.take(), target)
        };
        let mut target = target;
        let child_alive = |core: &MihomoCore, target: &TrackedCoreProcess| {
            let inner = core.lock();
            inner.pid == Some(target.pid)
                && inner.process_start == target.process_start
                && Self::process_instance_matches(target.pid, target.process_start.as_deref())
                && process_is_running(target.pid)
        };
        if let Some(kill_tx) = kill_tx {
            let _ = kill_tx.send(());
            let mut exited = false;
            for _ in 0..45 {
                if let Some(target) = &target {
                    if !child_alive(self, target) {
                        exited = true;
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            if !exited {
                if let Some(target) = &target {
                    if !target.can_terminate() {
                        if process_is_running(target.pid) {
                            return Err(self.legacy_core_manual_error(target.pid));
                        }
                    } else if Self::process_instance_matches(
                        target.pid,
                        target.process_start.as_deref(),
                    ) {
                        terminate_core(target.pid, target.process_start.as_deref()).await;
                        for _ in 0..30 {
                            if !child_alive(self, target) {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }
            }
        } else if let Some(target) = target.as_ref() {
            if target.can_terminate()
                && Self::process_instance_matches(target.pid, target.process_start.as_deref())
                && process_is_running(target.pid)
            {
                terminate_core(target.pid, target.process_start.as_deref()).await;
                for _ in 0..30 {
                    if !Self::process_instance_matches(target.pid, target.process_start.as_deref())
                        || !process_is_running(target.pid)
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        } else if target.is_none() {
            if let Some(session) = self.live_session() {
                let process = self.tracked_from_session(&session);
                if !process.can_terminate() {
                    if process_is_running(process.pid) {
                        return Err(self.legacy_core_manual_error(process.pid));
                    }
                } else if Self::process_instance_matches(
                    process.pid,
                    process.process_start.as_deref(),
                ) {
                    terminate_core(process.pid, process.process_start.as_deref()).await;
                    for _ in 0..30 {
                        if !Self::process_instance_matches(
                            process.pid,
                            process.process_start.as_deref(),
                        ) || !process_is_running(process.pid)
                        {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
                target = Some(process);
            }
        }
        if let Some(target) = &target {
            if !target.can_terminate() && process_is_running(target.pid) {
                return Err(self.legacy_core_manual_error(target.pid));
            }
            if Self::process_instance_matches(target.pid, target.process_start.as_deref())
                && process_is_running(target.pid)
            {
                return Err(AppError::internal(format!(
                    "核心进程 PID {} 在停止后仍存活或无法确认进程实例",
                    target.pid
                )));
            }
            if target.can_terminate() {
                let _ = crate::platform::process::kill_process_tree_if_matches(
                    target.pid,
                    target.process_start.as_deref(),
                );
            }
            {
                let mut inner = self.lock();
                if inner.pid == Some(target.pid) && inner.process_start == target.process_start {
                    inner.pid = None;
                    inner.process_start = None;
                    inner.kill_tx = None;
                    inner.core_job = None;
                    inner.secret.clear();
                }
            }
            if target.can_terminate() {
                for _ in 0..30 {
                    if !crate::platform::process::process_tree_alive(
                        target.pid,
                        target.process_start.as_deref(),
                    ) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                if crate::platform::process::process_tree_alive(
                    target.pid,
                    target.process_start.as_deref(),
                ) {
                    return Err(AppError::internal(format!(
                        "核心进程树（PID {}）在停止后仍存活",
                        target.pid
                    )));
                }
            }
        }
        if let Some(target) = target.as_ref() {
            self.remove_session_if_process(target)?;
        }
        Ok(())
    }

    fn ensure_restart_ready(inner: &CoreInner) -> AppResult<()> {
        if inner.busy || matches!(inner.state, CoreState::Starting | CoreState::Stopping) {
            return Err(AppError::conflict("核心正忙，请稍后重试"));
        }
        Ok(())
    }

    pub async fn restart(self: &Arc<Self>) -> AppResult<()> {
        let _transition = self.transition_lock.lock().await;
        if self.lock().exit_requested {
            return Err(AppError::conflict("vpn-cc 正在退出，无法重启核心"));
        }
        Self::ensure_restart_ready(&self.lock())?;
        if !self.is_running() {
            return Ok(());
        }
        if let Some(session) = self.foreign_session() {
            let owner_start = self.session_owner_start(&session);
            return self.request_reload(session.owner_pid, owner_start).await;
        }
        {
            let _stop = self.stop_lock.lock().await;
            if let Err(error) = self.stop_locked(false).await {
                let state = if self.status().state == CoreState::Stopped {
                    "核心已停止"
                } else {
                    "核心状态可能未完全停止"
                };
                return Err(AppError::conflict(format!(
                    "停止核心失败，{state}，当前设置已保留：{}",
                    error.message
                )));
            }
        }
        if let Err(error) = self.start_internal(true).await {
            return Err(Self::restart_failure(error));
        }
        Ok(())
    }

    pub(crate) fn restart_failure(error: AppError) -> AppError {
        AppError::conflict(format!(
            "核心重启失败，核心已停止，当前设置已保留（未自动回滚）：{}",
            error.message
        ))
    }

    async fn start_with_tun_fallback(self: &Arc<Self>) -> AppResult<bool> {
        match self.start_internal(true).await {
            Ok(()) => Ok(false),
            Err(first_error) => {
                let capture_mode = lock_store(&self.store).settings().capture_mode;
                if capture_mode != CaptureMode::Tun {
                    return Err(first_error);
                }
                if let Err(error) = lock_store(&self.store).set_capture_mode(CaptureMode::SystemProxy)
                {
                    return Err(AppError::conflict(format!(
                        "{}，回退系统代理失败：{}",
                        first_error.message, error.message
                    )));
                }
                match self.start_internal(true).await {
                    Ok(()) => {
                        self.add_log(
                            &format!(
                                "TUN 模式启动失败，已回退为系统代理启动核心：{}",
                                first_error.message
                            ),
                            "warn",
                        );
                        Ok(true)
                    }
                    Err(second_error) => Err(AppError::conflict(format!(
                        "{}，回退系统代理后启动仍失败：{}",
                        first_error.message, second_error.message
                    ))),
                }
            }
        }
    }

    pub async fn switch_kind(
        self: &Arc<Self>,
        kind: CoreKind,
    ) -> AppResult<CoreSwitchResult> {
        let requested_previous = lock_store(&self.store).settings().core_type;
        if requested_previous == kind {
            return Ok(CoreSwitchResult {
                kind,
                previous_kind: requested_previous,
                was_running: self.is_running(),
                switched: false,
                started: false,
                fallback_to_system_proxy: false,
                node_switch_error: None,
            });
        }
        lock_store(&self.store).validate_core_kind(kind)?;
        let transition = self.transition_lock.lock().await;
        if self.lock().exit_requested {
            return Err(AppError::conflict("vpn-cc 正在退出，无法切换核心类型"));
        }
        Self::ensure_restart_ready(&self.lock())?;
        let previous_kind = lock_store(&self.store).settings().core_type;
        if previous_kind == kind {
            return Ok(CoreSwitchResult {
                kind,
                previous_kind,
                was_running: self.is_running(),
                switched: false,
                started: false,
                fallback_to_system_proxy: false,
                node_switch_error: None,
            });
        }
        let was_running = self.is_running();
        if let Some(session) = self.foreign_session() {
            if let Err(error) = self.resolve_core_path_for(kind) {
                return Err(AppError::conflict(format!(
                    "目标核心未就绪，未切换核心类型：{}",
                    error.message
                )));
            }
            let owner_start = self.session_owner_start(&session);
            return match self
                .request_switch_kind(session.owner_pid, owner_start, kind)
                .await
            {
                Ok(result) => {
                    let _ = lock_store(&self.store).reload();
                    if result.ok {
                        self.clear_delays();
                        Ok(CoreSwitchResult {
                            kind: result
                                .kind
                                .as_deref()
                                .and_then(CoreKind::from_label)
                                .unwrap_or(kind),
                            previous_kind: result
                                .previous_kind
                                .as_deref()
                                .and_then(CoreKind::from_label)
                                .unwrap_or(previous_kind),
                            was_running: result.was_running,
                            switched: result.switched,
                            started: result.started,
                            fallback_to_system_proxy: result.fallback_to_system_proxy,
                            node_switch_error: result.node_switch_error,
                        })
                    } else {
                        let _ = lock_store(&self.store).reload();
                        Err(AppError::conflict(if result.message.is_empty() {
                            "托管进程切换核心类型失败".to_string()
                        } else {
                            format!("托管进程切换核心类型失败：{}", result.message)
                        }))
                    }
                }
                Err(error) => {
                    let _ = lock_store(&self.store).reload();
                    Err(AppError::conflict(format!(
                        "切换核心类型失败：{}",
                        error.message
                    )))
                }
            };
        }
        let _install_locks = crate::install::acquire_all_core_install_locks().map_err(|error| {
            AppError::conflict(format!("无法切换核心类型：{}", error.message))
        })?;
        let _rule_test_lock = try_acquire_runtime_file_lock(&self.rule_test_lock_path())?
            .ok_or_else(|| {
                AppError::conflict("核心切换或分流测试正在进行中，暂不能切换核心类型")
            })?;
        let previous_settings = lock_store(&self.store).settings().clone();
        if !was_running {
            lock_store(&self.store).set_core_kind(kind)?;
            self.clear_delays();
            drop(transition);
            return Ok(CoreSwitchResult {
                kind,
                previous_kind,
                was_running: false,
                switched: true,
                started: false,
                fallback_to_system_proxy: false,
                node_switch_error: None,
            });
        }
        if let Err(error) = self.resolve_core_path_for(kind) {
            return Err(AppError::conflict(format!(
                "目标核心未就绪，未切换核心类型：{}",
                error.message
            )));
        }
        let previous_was_tun = previous_settings.capture_mode == CaptureMode::Tun;
        {
            let _stop = self.stop_lock.lock().await;
            if let Err(error) = self.stop_locked(true).await {
                let state = if self.status().state == CoreState::Stopped {
                    "原核心已停止"
                } else {
                    "原核心状态可能未完全停止"
                };
                return Err(AppError::conflict(format!(
                    "停止原核心失败，未切换核心类型，{state}：{}",
                    error.message
                )));
            }
        }
        let set_kind_result = lock_store(&self.store).set_core_kind(kind);
        if let Err(error) = set_kind_result {
            let rollback_store =
                lock_store(&self.store).restore_settings_snapshot(previous_settings);
            let rollback_start: AppResult<()> = match rollback_store {
                Ok(()) => self.start_with_tun_fallback().await.map(|_| ()),
                Err(error) => Err(error),
            };
            return Err(match rollback_start {
                Ok(()) => AppError::conflict(format!(
                    "切换核心类型失败：{}，已恢复启动原核心",
                    error.message
                )),
                Err(rollback_error) => AppError::internal(format!(
                    "切换核心类型失败：{}，原核心恢复启动失败：{}",
                    error.message, rollback_error.message
                )),
            });
        }
        let mut fallback_to_system_proxy = false;
        if previous_was_tun {
            if let Err(error) =
                lock_store(&self.store).set_capture_mode(CaptureMode::Tun)
            {
                self.add_log(
                    &format!("恢复 TUN 模式失败，已回退为系统代理：{}", error.message),
                    "warn",
                );
                fallback_to_system_proxy = true;
            }
        }
        self.clear_delays();
        match self.start_with_tun_fallback().await {
            Ok(fell_back) => {
                drop(transition);
                self.probe_failover_after_core_switch().await;
                let (switch_failed, switch_error) = {
                    let guard = lock_store(&self.store);
                    let state = crate::failover::read_state(guard.file_path());
                    (state.switch_failed, state.switch_error)
                };
                let running = self.is_running();
                let node_switch_error = (switch_failed || !running).then(|| {
                    let running_suffix = if running {
                        ""
                    } else {
                        "，核心当前未运行"
                    };
                    format!(
                        "节点故障切换失败{}：{}",
                        running_suffix,
                        switch_error.unwrap_or_else(|| "核心当前未运行".to_string())
                    )
                });
                Ok(CoreSwitchResult {
                    kind,
                    previous_kind,
                    was_running: true,
                    switched: true,
                    started: running,
                    fallback_to_system_proxy: fallback_to_system_proxy || fell_back,
                    node_switch_error,
                })
            }
            Err(start_error) => {
                let rollback_store =
                    lock_store(&self.store).restore_settings_snapshot(previous_settings);
                let rollback_start: AppResult<bool> = match rollback_store {
                    Ok(()) => self.start_with_tun_fallback().await,
                    Err(error) => Err(error),
                };
                Err(match rollback_start {
                    Ok(fell_back) => {
                        let suffix = if fell_back {
                            "（TUN 回退为系统代理）"
                        } else {
                            ""
                        };
                        AppError::conflict(format!(
                            "新核心 {} 启动失败：{}，已回滚到 {} 并恢复启动原核心{}",
                            kind.label(),
                            start_error.message,
                            previous_kind.label(),
                            suffix
                        ))
                    }
                    Err(rollback_error) => AppError::internal(format!(
                        "新核心 {} 启动失败：{}，回滚到 {} 失败：{}，当前核心已停止",
                        kind.label(),
                        start_error.message,
                        previous_kind.label(),
                        rollback_error.message
                    )),
                })
            }
        }
    }

    async fn request_switch_kind(
        self: &Arc<Self>,
        owner: u32,
        owner_process_start: Option<String>,
        kind: CoreKind,
    ) -> AppResult<crate::daemon::CoreSwitchResultFile> {
        if !Self::owner_process_verified(owner, owner_process_start.as_deref()) {
            return Err(AppError::conflict(format!(
                "无法确认托管进程（PID {owner}）实例身份，已拒绝自动切换核心类型"
            )));
        }
        let request = crate::daemon::write_switch_request(owner, kind.label())?;
        let token = request.token.clone();
        let deadline = Instant::now() + crate::daemon::SWITCH_TIMEOUT;
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if let Some(result) = crate::daemon::read_switch_result(&token) {
                crate::daemon::clear_switch_result(&token);
                crate::daemon::remove_switch_request(&request);
                return Ok(result);
            }
            if !Self::owner_process_verified(owner, owner_process_start.as_deref()) {
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
        }
        crate::daemon::remove_switch_request(&request);
        crate::daemon::clear_switch_result(&token);
        Err(AppError::conflict(format!(
            "托管进程在 {} 秒内未完成核心类型切换，请稍后重试或手动停止后切换",
            crate::daemon::SWITCH_TIMEOUT.as_secs()
        )))
    }

    async fn request_reload(
        self: &Arc<Self>,
        owner: u32,
        owner_process_start: Option<String>,
    ) -> AppResult<()> {
        if !Self::owner_process_verified(owner, owner_process_start.as_deref()) {
            return Err(AppError::conflict(format!(
                "无法确认托管进程（PID {owner}）实例身份，已拒绝自动重载，请手动执行 vpn-cc stop 后重新启动"
            )));
        }
        let before = self.read_session().map(|session| session.pid);
        let request = paths::reload_request_path();
        let written_request = crate::daemon::write_request_with_token(&request, owner)?;
        let deadline = Instant::now() + crate::daemon::RELOAD_TIMEOUT;
        while Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let current = self.read_session().map(|session| session.pid);
            if current.is_some() && current != before {
                let live = self.live_session();
                if live.as_ref().is_some_and(|session| {
                    session.pid == current.unwrap_or(0) && session.owner_pid == owner
                }) {
                    crate::daemon::clear_request_if_matches(&request, &written_request);
                    return Ok(());
                }
            }
            if !Self::owner_process_verified(owner, owner_process_start.as_deref()) {
                break;
            }
        }
        crate::daemon::clear_request_if_matches(&request, &written_request);
        Err(AppError::conflict(format!(
            "后台托管进程在 {} 秒内未完成重载，可执行 vpn-cc stop 后重新启动",
            crate::daemon::RELOAD_TIMEOUT.as_secs()
        )))
    }

    pub async fn shutdown(self: &Arc<Self>) -> AppResult<()> {
        self.begin_exit();
        {
            let mut inner = self.lock();
            Self::request_stop(&mut inner);
        }
        let _transition = self.transition_lock.lock().await;
        let _stop = self.stop_lock.lock().await;
        if self.foreign_session().is_some() {
            self.cancel_traffic_and_wait().await;
            return Ok(());
        }
        let port = self.runtime_port();
        if !self.is_busy() {
            let result = self.stop_locked(true).await;
            if result.is_ok() && self.system_proxy.status().enabled {
                return Err(AppError::internal(
                    "本地代理已停止，但系统代理未能确认已还原，请手动检查系统代理设置",
                ));
            }
            return result;
        }
        let _stop_transition = self.begin_stop_transition();
        let _controller_guard = self.controller_gate.write().await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        let tracked = self.tracked_core_processes();
        let was_tun = self
            .lock()
            .running_settings
            .as_ref()
            .is_some_and(|value| value.capture_mode == CaptureMode::Tun);
        {
            let mut inner = self.lock();
            inner.state = CoreState::Stopping;
            inner.crash_restart_gen = inner.crash_restart_gen.wrapping_add(1);
            inner.crash_restart_pending = false;
        }
        let child_result = self.stop_child().await;
        for process in &tracked {
            if self.tracked_process_alive(process) {
                terminate_core(process.pid, process.process_start.as_deref()).await;
            }
        }
        let release = self.release_proxy_port(&tracked, port).await;
        let _cleanup = self.exit_cleanup_lock.lock().await;
        let proxy = self.system_proxy.disable().await;
        let mut remaining: Vec<TrackedCoreProcess> = tracked
            .iter()
            .filter(|process| self.tracked_process_alive(process))
            .cloned()
            .collect();
        if let Some(process) = {
            let inner = self.lock();
            inner
                .pid
                .map(|pid| TrackedCoreProcess::new(pid, inner.process_start.clone()))
        } {
            remaining.push(process);
        }
        remaining.sort_by_key(|process| process.pid);
        remaining.dedup_by(|left, right| {
            left.pid == right.pid && left.process_start == right.process_start
        });
        {
            let mut inner = self.lock();
            Self::clear_stopped_core_state(&mut inner);
        }
        let tun_restored = self
            .cleanup_tun_after_stop("退出后清理 TUN 残留", was_tun)
            .await;
        let mut errors = Vec::new();
        if was_tun && tun_restored {
            if let Err(error) = self.reset_tun_capture_mode() {
                errors.push(error.message);
            }
        }
        if remaining.is_empty() {
            for process in &tracked {
                if let Err(error) = self.remove_session_if_process(process) {
                    errors.push(error.message);
                }
            }
        }
        self.clear_xray_snapshot();
        let owned_runtime = {
            let mut inner = self.lock();
            let owned = inner.owner_active;
            inner.owner_active = false;
            owned
        };
        if owned_runtime {
            self.remove_shared_runtime();
        }
        self.emit_status();
        if let Err(error) = child_result {
            errors.push(error.message);
        }
        if !remaining.is_empty() {
            errors.push(format!(
                "核心进程仍未退出：{}",
                remaining
                    .iter()
                    .map(|process| process.pid.to_string())
                    .collect::<Vec<_>>()
                    .join("、")
            ));
        }
        if let Err(error) = release {
            errors.push(error.message);
        }
        if let Err(error) = proxy {
            errors.push(format!("系统代理还原失败：{}", error.message));
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(AppError::internal(errors.join("；")))
        }
    }

    pub async fn set_mode(self: &Arc<Self>, mode: ProxyMode) -> AppResult<ProxyMode> {
        {
            let mut store = lock_store(&self.store);
            store.set_proxy_mode(mode)?;
        }
        self.add_log(&format!("代理模式已切换为 {}", mode.label()), "info");
        if let Err(error) = self.restart().await {
            return Err(AppError::conflict(format!(
                "设置已保存，但核心重启失败：{}",
                error.message
            )));
        }
        Ok(mode)
    }

    pub async fn set_capture_mode(self: &Arc<Self>, mode: CaptureMode) -> AppResult<CaptureMode> {
        let previous = lock_store(&self.store).settings().capture_mode;
        if mode == previous {
            return Ok(mode);
        }
        let helper_bundle = self.uses_macos_tun_helper();
        if helper_bundle && mode == CaptureMode::Tun {
            crate::helper::ensure_tun_helper_once()?;
        }
        let was_running = self.is_running();
        let should_stop = was_running || self.owns_core_process() || self.is_busy();
        if should_stop {
            self.stop().await?;
            self.restore_original_network_config().await?;
        }
        {
            let mut store = lock_store(&self.store);
            store.set_capture_mode(mode)?;
        }
        self.add_log(&format!("流量接管已切换为 {}", mode.label()), "info");
        if was_running {
            let result = if helper_bundle && mode == CaptureMode::Tun {
                crate::helper::start_tun_daemon()
            } else {
                self.start().await
            };
            if let Err(error) = result {
                self.emit_status();
                return Err(AppError::conflict(format!(
                    "流量接管已保存，但重启核心失败：{}",
                    error.message
                )));
            }
            if helper_bundle && mode == CaptureMode::Tun {
                self.attach_live_monitor();
            }
        }
        self.emit_status();
        Ok(mode)
    }

    pub async fn set_rules(self: &Arc<Self>, raw: &[String]) -> AppResult<Vec<String>> {
        let rules = {
            let mut store = lock_store(&self.store);
            store.set_rules(raw)?
        };
        self.add_log(&format!("分流规则已保存，共 {} 条", rules.len()), "info");
        if let Err(error) = self.restart().await {
            return Err(AppError::conflict(format!(
                "规则已保存，但核心重启失败：{}",
                error.message
            )));
        }
        Ok(rules)
    }

    pub async fn reset_rules(self: &Arc<Self>) -> AppResult<Vec<String>> {
        let rules = {
            let mut store = lock_store(&self.store);
            store.reset_rules()?
        };
        self.add_log(
            &format!("分流规则已重置，共 {} 条", rules.len()),
            "info",
        );
        if let Err(error) = self.restart().await {
            return Err(AppError::conflict(format!(
                "规则已重置，但核心重启失败：{}",
                error.message
            )));
        }
        Ok(rules)
    }

    fn runtime_node_proxies(
        kind: CoreKind,
        settings: &crate::store::Settings,
    ) -> Vec<crate::config::Proxy> {
        settings
            .proxies
            .iter()
            .filter(|proxy| match kind {
                CoreKind::Mihomo => true,
                CoreKind::SingBox => crate::config::singbox::supports_proxy(proxy),
                CoreKind::Xray => crate::config::xray::supports_proxy(proxy),
            })
            .cloned()
            .collect()
    }

    fn profile_group_selections(&self, runtime_name: &str) -> Vec<(String, String)> {
        let profile_yaml = {
            let store = lock_store(&self.store);
            store.settings().profile_yaml.clone()
        };
        let Some(profile_yaml) = profile_yaml else {
            return Vec::new();
        };
        crate::config::profile::group_selections_for_node(&profile_yaml, runtime_name)
    }

    fn runtime_node_tags(&self) -> AppResult<NodeTags> {
        let kind = self.core_kind();
        let running = self.lock().running_settings.clone();
        let store = lock_store(&self.store);
        let settings = running.as_ref().unwrap_or(&store.settings());
        NodeTags::new(&Self::runtime_node_proxies(kind, settings))
    }

    fn original_node_name(&self, tags: &NodeTags, runtime: &str) -> String {
        node_name_from_runtime(tags, runtime)
    }

    pub async fn list_nodes(&self) -> Vec<PublicNode> {
        self.hydrate_delays_from_persisted();
        let (proxies, default_node, backup_node, active_node) = {
            let store = lock_store(&self.store);
            let settings = store.settings();
            let default_node = settings.selected_node.trim().to_string();
            let backup_node = settings.backup_node.trim().to_string();
            let state = crate::failover::read_state(store.file_path());
            let active_node = state
                .active_node
                .filter(|name| name == &default_node || name == &backup_node)
                .unwrap_or_else(|| default_node.clone());
            (
                settings.proxies.clone(),
                default_node,
                backup_node,
                active_node,
            )
        };
        let mut current_node = active_node;
        let running = self.is_running();
        let tags = (running && self.core_kind() != CoreKind::Xray)
            .then(|| self.runtime_node_tags())
            .transpose()
            .ok()
            .flatten();
        if running && self.core_kind() != CoreKind::Xray {
            if let Ok(controller) = self.controller() {
                if let Ok(data) = controller.get("/proxies", Duration::from_secs(6)).await {
                    let selected_now = data
                        .get("proxies")
                        .and_then(|groups| groups.as_object())
                        .and_then(|groups| resolve_runtime_proxy_node(groups, "PROXY"))
                        .map(|runtime| {
                            tags.as_ref()
                                .map(|tags| self.original_node_name(tags, &runtime))
                                .unwrap_or(runtime)
                        })
                        .unwrap_or_default();
                    if !selected_now.is_empty() {
                        current_node = selected_now;
                    }
                }
            }
        }
        let mut nodes: Vec<PublicNode> = proxies
            .iter()
            .map(|proxy| {
                let mut node = public_proxy(proxy, &current_node);
                node.default = proxy.name == default_node;
                node.backup = proxy.name == backup_node;
                node
            })
            .collect();
        {
            let inner = self.lock();
            for node in nodes.iter_mut() {
                if let Some((delay, alive)) = inner.delays.get(&node.name) {
                    node.delay = *delay;
                    node.alive = Some(*alive);
                }
                if let Some(quality) = inner.quality.get(&node.name) {
                    node.loss_rate = quality.loss_rate;
                    node.jitter = quality.jitter;
                }
            }
        }
        nodes
    }

    pub async fn select_node(self: &Arc<Self>, name: &str, persist: bool) -> AppResult<()> {
        self.ensure_node(name)?;
        let running = self.is_running();
        let kind = self.core_kind();
        let tags = self.runtime_node_tags()?;
        if tags.tag(name).is_none() {
            return Err(AppError::bad_request(format!(
                "当前 {} 核心不支持该节点协议：{name}",
                kind.display_name()
            )));
        }
        let _commit_guard = if persist {
            Some(self.failover_commit_lock().lock().await)
        } else {
            None
        };
        let settings_path = {
            let guard = lock_store(&self.store);
            guard.file_path().to_path_buf()
        };
        let _cross_commit_guard = if persist {
            Some(crate::failover::acquire_commit_lock(&settings_path).await?)
        } else {
            None
        };
        let mut previous: Option<(
            String,
            String,
            String,
            crate::failover::FailoverState,
            PathBuf,
        )> = None;
        let mut native_mihomo_fallback = false;
        if persist {
            let (prev_selected, prev_backup, prev_state, settings_path) = {
                let mut guard = lock_store(&self.store);
                let _ = guard.reload_if_changed();
                let settings = guard.settings();
                (
                    settings.selected_node.clone(),
                    settings.backup_node.clone(),
                    crate::failover::read_state(guard.file_path()),
                    guard.file_path().to_path_buf(),
                )
            };
            let next_backup = if prev_backup == name {
                prev_selected.clone()
            } else {
                prev_backup.clone()
            };
            let has_backup = !next_backup.trim().is_empty();
            native_mihomo_fallback = kind == CoreKind::Mihomo && has_backup;
            {
                let mut guard = lock_store(&self.store);
                guard.set_node_roles(name, &next_backup)?;
            }
            previous = Some((
                prev_selected,
                prev_backup,
                next_backup,
                prev_state,
                settings_path.clone(),
            ));
            if !has_backup {
                let _ = crate::failover::clear_state(&settings_path);
            } else {
                let next_state = crate::failover::FailoverState {
                    active_node: Some(name.to_string()),
                    active_role: Some("default".to_string()),
                    default_healthy: None,
                    backup_healthy: None,
                    both_unavailable: false,
                    switch_failed: false,
                    switch_error: None,
                    migration_failed: false,
                    migration_error: None,
                    recovery_streak: 0,
                    recovery_last_success_at: None,
                    message: None,
                    notice: None,
                    updated_at: Some(now_iso()),
                };
                let _ = crate::failover::write_state(&settings_path, &next_state);
            }
        }
        if kind == CoreKind::Xray {
            if running {
                if !persist {
                    return Err(AppError::bad_request("Xray 核心切换节点需要保存节点选择"));
                }
                self.add_log(&format!("已切换节点：{name}"), "info");
                if let Err(error) = self.restart_with_failover_retries().await {
                    mark_failover_switch_failed(&settings_path, &error);
                    self.add_log(&format!("节点切换失败：{}", error.message), "error");
                    self.start_failover_monitor();
                    return Err(AppError::conflict(format!(
                        "节点已保存，核心重启失败，当前设置已保留：{}",
                        error.message
                    )));
                }
                let nodes = self.list_nodes().await;
                let _ = self.events.send(CoreEvent::Nodes(nodes));
                return Ok(());
            }
        } else if native_mihomo_fallback && running {
            if !persist {
                return Ok(());
            }
            self.add_log(&format!("已切换节点：{name}"), "info");
            if let Err(error) = self.restart_with_failover_retries().await {
                mark_failover_switch_failed(&settings_path, &error);
                self.add_log(&format!("节点切换失败：{}", error.message), "error");
                self.start_failover_monitor();
                return Err(AppError::conflict(format!(
                    "节点已保存，核心重启失败，当前设置已保留：{}",
                    error.message
                )));
            }
            let nodes = self.list_nodes().await;
            let _ = self.events.send(CoreEvent::Nodes(nodes));
            return Ok(());
        } else if running {
            let runtime_result: AppResult<()> = async {
                let tags = self.runtime_node_tags()?;
                let runtime_name = tags
                    .tag(name)
                    .ok_or_else(|| AppError::not_found("节点不存在或已被订阅更新移除"))?;
                let controller = self.controller()?;
                controller
                    .put(
                        "/proxies/PROXY",
                        serde_json::json!({ "name": runtime_name }),
                        Duration::from_secs(6),
                    )
                    .await?;
                if self.core_kind() == CoreKind::Mihomo {
                    for (group, value) in self.profile_group_selections(runtime_name) {
                        let encoded: String =
                            url::form_urlencoded::byte_serialize(group.as_bytes()).collect();
                        let _ = controller
                            .put(
                                &format!("/proxies/{encoded}"),
                                serde_json::json!({ "name": value }),
                                Duration::from_secs(6),
                            )
                            .await;
                    }
                }
                self.verify_runtime_selected_node(runtime_name).await?;
                Ok(())
            }
            .await;
            if let Err(error) = runtime_result {
                let Some((prev_selected, prev_backup, expected_backup, prev_state, settings_path)) =
                    previous
                else {
                    return Err(error);
                };
                let restored = lock_store(&self.store).restore_node_roles_if_current(
                    &prev_selected,
                    &prev_backup,
                    name,
                    &expected_backup,
                );
                if prev_state.active_node.is_none() && !prev_state.both_unavailable {
                    let _ = crate::failover::clear_state(&settings_path);
                } else {
                    let _ = crate::failover::write_state(&settings_path, &prev_state);
                }
                return match restored {
                    Ok(()) => Err(AppError::conflict(format!(
                        "运行时节点切换失败，已恢复原节点选择：{}",
                        error.message
                    ))),
                    Err(restore_error) => Err(AppError::conflict(format!(
                        "运行时节点切换失败：{}，恢复原节点选择也失败：{}",
                        error.message, restore_error.message
                    ))),
                };
            }
            if persist && kind != CoreKind::Xray {
                if let Err(error) = self.migrate_connections_or_restart().await {
                    mark_failover_migration_failed(&settings_path, &error);
                    self.add_log(&format!("节点切换后迁移连接失败：{}", error.message), "warn");
                    if !self.is_running() {
                        self.start_failover_monitor();
                    }
                    return Err(AppError::conflict(format!(
                        "节点已保存，连接迁移失败：{}",
                        error.message
                    )));
                }
            }
        }
        if persist {
            self.add_log(&format!("已切换节点：{name}"), "info");
        }
        let nodes = self.list_nodes().await;
        let _ = self.events.send(CoreEvent::Nodes(nodes));
        Ok(())
    }

    pub async fn set_backup_node(self: &Arc<Self>, name: &str) -> AppResult<()> {
        let name = name.trim();
        if name.is_empty() {
            return Err(AppError::bad_request("备用节点名称不能为空"));
        }
        self.ensure_node(name)?;
        let kind = self.core_kind();
        let tags = self.runtime_node_tags()?;
        if tags.tag(name).is_none() {
            return Err(AppError::bad_request(format!(
                "当前 {} 核心不支持该节点协议：{name}",
                kind.display_name()
            )));
        }
        let _commit_guard = self.failover_commit_lock().lock().await;
        let settings_path = {
            let guard = lock_store(&self.store);
            guard.file_path().to_path_buf()
        };
        let _cross_commit_guard = crate::failover::acquire_commit_lock(&settings_path).await?;
        let (selected, previous_backup, previous_state) = {
            let mut guard = lock_store(&self.store);
            let _ = guard.reload_if_changed();
            let settings = guard.settings();
            (
                settings.selected_node.trim().to_string(),
                settings.backup_node.trim().to_string(),
                crate::failover::read_state(guard.file_path()),
            )
        };
        if name == selected {
            return Err(AppError::bad_request("默认节点不能同时设为备用节点"));
        }
        lock_store(&self.store).set_backup_node(name)?;
        let previous_active = previous_state.active_node.clone();
        let active_invalidated = previous_active
            .as_deref()
            .is_some_and(|old| old != selected.as_str() && old != name);
        let reset_state = active_invalidated || previous_state.active_node.is_none();
        let mut state = if reset_state {
            crate::failover::FailoverState {
                active_node: Some(selected.clone()),
                active_role: Some("default".to_string()),
                default_healthy: None,
                backup_healthy: None,
                both_unavailable: false,
                switch_failed: false,
                switch_error: None,
                migration_failed: false,
                migration_error: None,
                recovery_streak: 0,
                recovery_last_success_at: None,
                message: None,
                notice: None,
                updated_at: Some(now_iso()),
            }
        } else {
            let mut state = previous_state.clone();
            state.switch_failed = false;
            state.switch_error = None;
            state.migration_failed = false;
            state.migration_error = None;
            state.notice = None;
            state.updated_at = Some(now_iso());
            state
        };
        if reset_state {
            let _ = crate::failover::write_state(&settings_path, &state);
        }
        let mihomo_config_changed = kind == CoreKind::Mihomo && previous_backup != name;
        if self.is_running() {
            if kind == CoreKind::Xray {
                if active_invalidated {
                    if let Err(error) = self.restart_with_failover_retries().await {
                        state.switch_failed = true;
                        state.switch_error = Some(format!("节点切换失败：{}", error.message));
                        state.updated_at = Some(now_iso());
                        let _ = crate::failover::write_state(&settings_path, &state);
                        self.add_log(&format!("节点切换失败：{}", error.message), "error");
                        self.start_failover_monitor();
                        return Err(AppError::conflict(format!(
                            "备用节点已保存，核心重启失败：{}",
                            error.message
                        )));
                    }
                }
            } else if mihomo_config_changed {
                let _ = crate::failover::write_state(&settings_path, &state);
                if let Err(error) = self.restart_with_failover_retries().await {
                    state.switch_failed = true;
                    state.switch_error = Some(format!("节点切换失败：{}", error.message));
                    state.updated_at = Some(now_iso());
                    let _ = crate::failover::write_state(&settings_path, &state);
                    self.add_log(&format!("节点切换失败：{}", error.message), "error");
                    self.start_failover_monitor();
                    return Err(AppError::conflict(format!(
                        "备用节点已保存，核心重启失败：{}",
                        error.message
                    )));
                }
            } else if active_invalidated {
                let switch_result = if kind == CoreKind::Mihomo {
                    self.set_mihomo_failover_group_mode(false).await
                } else {
                    self.select_node(&selected, false).await
                };
                match switch_result {
                    Ok(()) => {
                        if let Err(error) = self.migrate_connections_or_restart().await {
                            state.migration_failed = true;
                            state.migration_error =
                                Some(format!("连接迁移失败：{}", error.message));
                            state.updated_at = Some(now_iso());
                            let _ = crate::failover::write_state(&settings_path, &state);
                            self.add_log(
                                &format!("节点切换后迁移连接失败：{}", error.message),
                                "warn",
                            );
                            if !self.is_running() {
                                self.start_failover_monitor();
                            }
                        }
                    }
                    Err(error) => {
                        state.switch_failed = true;
                        state.switch_error = Some(format!("节点切换失败：{}", error.message));
                        state.updated_at = Some(now_iso());
                        let _ = crate::failover::write_state(&settings_path, &state);
                        self.add_log(
                            &format!("节点切换失败：{}", error.message),
                            "warn",
                        );
                    }
                }
            }
        }
        self.emit_nodes_throttled(true);
        Ok(())
    }

    pub(crate) async fn migrate_connections_after_failover(
        &self,
    ) -> AppResult<ConnectionMigrationOutcome> {
        if self.core_kind() == CoreKind::Xray {
            return Ok(ConnectionMigrationOutcome::Completed);
        }
        let controller = self.controller()?;
        match controller
            .delete("/connections", Duration::from_secs(6))
            .await
        {
            Ok(_) => Ok(ConnectionMigrationOutcome::Completed),
            Err(error) => {
                let lower = error.message.to_ascii_lowercase();
                let unsupported = error.message.contains("HTTP 404")
                    || error.message.contains("HTTP 405")
                    || lower.contains("not found")
                    || lower.contains("method not allowed");
                if unsupported {
                    Ok(ConnectionMigrationOutcome::Unsupported)
                } else {
                    Err(error)
                }
            }
        }
    }

    pub(crate) async fn migrate_connections_or_restart(self: &Arc<Self>) -> AppResult<()> {
        match self.migrate_connections_after_failover().await? {
            ConnectionMigrationOutcome::Completed => Ok(()),
            ConnectionMigrationOutcome::Unsupported => {
                if self.core_kind() == CoreKind::SingBox && self.is_running() {
                    self.add_log(
                        "当前 sing-box 版本不支持关闭全部连接，改用重启核心迁移连接",
                        "info",
                    );
                    self.restart_with_failover_retries().await
                } else {
                    self.add_log(
                        "当前核心版本不支持关闭全部连接，旧连接将在断开后自然释放",
                        "info",
                    );
                    Ok(())
                }
            }
        }
    }

    pub(crate) async fn restart_with_failover_retries(self: &Arc<Self>) -> AppResult<()> {
        let mut result = if self.is_running() {
            Box::pin(self.restart()).await
        } else {
            Box::pin(self.start()).await
        };
        if let Err(first_error) = &result {
            self.add_log(
                &format!("节点切换失败：{}", first_error.message),
                "warn",
            );
        }
        if result.is_err() {
            for delay_secs in [2u64, 4, 8] {
                self.add_log(
                    &format!("节点切换失败，{} 秒后重试核心切换", delay_secs),
                    "warn",
                );
                tokio::time::sleep(Duration::from_secs(delay_secs)).await;
                result = if self.is_running() {
                    Box::pin(self.restart()).await
                } else {
                    Box::pin(self.start()).await
                };
                if result.is_ok() {
                    if self.is_running() {
                        break;
                    }
                    result = Err(AppError::conflict("核心重启后未处于运行状态"));
                }
            }
        }
        result
    }

    async fn verify_runtime_selected_node(&self, expected: &str) -> AppResult<()> {
        let controller = self.controller()?;
        let mut last_error: Option<AppError> = None;
        for attempt in 0..3 {
            match controller.get("/proxies", Duration::from_secs(6)).await {
                Ok(data) => {
                    let selected = data
                        .get("proxies")
                        .and_then(|groups| groups.as_object())
                        .and_then(|groups| resolve_runtime_proxy_node(groups, "PROXY"));
                    if selected.as_deref() == Some(expected) {
                        return Ok(());
                    }
                    last_error = Some(AppError::conflict(format!(
                        "节点切换后运行态未生效：期望 {expected}，实际 {}",
                        selected.as_deref().unwrap_or("未知")
                    )));
                }
                Err(error) => last_error = Some(error),
            }
            if attempt < 2 {
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        }
        Err(last_error.unwrap_or_else(|| AppError::conflict("节点切换后运行态校验失败")))
    }

    async fn verify_mihomo_failover_group_mode(&self, prefer_backup: bool) -> AppResult<()> {
        let controller = self.controller()?;
        let target = if prefer_backup {
            crate::config::mihomo::FAILOVER_BACKUP_GROUP
        } else {
            crate::config::mihomo::FAILOVER_DEFAULT_GROUP
        };
        let mut last_error: Option<AppError> = None;
        for attempt in 0..3 {
            match controller.get("/proxies", Duration::from_secs(6)).await {
                Ok(data) => {
                    let current = data
                        .get("proxies")
                        .and_then(|groups| groups.get("PROXY"))
                        .and_then(|group| group.get("now"))
                        .and_then(|value| value.as_str());
                    if current == Some(target) {
                        return Ok(());
                    }
                    last_error = Some(AppError::conflict(format!(
                        "Mihomo 故障切换模式未生效：期望 {target}，实际 {}",
                        current.unwrap_or("未知")
                    )));
                }
                Err(error) => last_error = Some(error),
            }
            if attempt < 2 {
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        }
        Err(last_error.unwrap_or_else(|| AppError::conflict("Mihomo 故障切换模式校验失败")))
    }

    pub(crate) async fn reload_mihomo_health_check_url(
        self: &Arc<Self>,
    ) -> AppResult<bool> {
        if self.core_kind() != CoreKind::Mihomo
            || !self.is_running()
            || self.is_transitioning()
            || self.status().busy
        {
            return Ok(false);
        }
        let (settings_path, default_node, backup_node) = {
            let mut guard = lock_store(&self.store);
            let _ = guard.reload_if_changed();
            let settings = guard.settings();
            (
                guard.file_path().to_path_buf(),
                settings.selected_node.trim().to_string(),
                settings.backup_node.trim().to_string(),
            )
        };
        if backup_node.is_empty() || backup_node == default_node {
            return Ok(false);
        }
        let health_check_url = self.health_check_url();
        let config_path = self.runtime_dir.join("config.yaml");
        let _commit_guard = self.failover_commit_lock().lock().await;
        let _cross_commit_guard = crate::failover::acquire_commit_lock(&settings_path).await?;
        if self.core_kind() != CoreKind::Mihomo
            || !self.is_running()
            || self.is_transitioning()
            || self.status().busy
        {
            return Ok(false);
        }
        if !crate::config::mihomo::sync_health_check_url(&config_path, &health_check_url)? {
            return Ok(false);
        }
        let controller = self.controller()?;
        controller
            .put(
                "/configs?force=true",
                serde_json::json!({ "path": config_path.to_string_lossy() }),
                Duration::from_secs(10),
            )
            .await?;
        let prefer_backup = crate::failover::read_state(&settings_path)
            .active_node
            .as_deref()
            == Some(backup_node.as_str());
        if let Err(error) = self.set_mihomo_failover_group_mode(prefer_backup).await {
            self.add_log(
                &format!("探测地址已重载，故障切换模式恢复失败：{}", error.message),
                "warn",
            );
            return Err(error);
        }
        self.add_log("探测地址已保存，核心配置已重载", "info");
        Ok(true)
    }

    pub(crate) async fn set_mihomo_failover_group_mode(
        &self,
        prefer_backup: bool,
    ) -> AppResult<()> {
        self.sync_mihomo_failover_group_mode(prefer_backup)
            .await
            .map(|_| ())
    }

    pub(crate) async fn sync_mihomo_failover_group_mode(
        &self,
        prefer_backup: bool,
    ) -> AppResult<bool> {
        if self.core_kind() != CoreKind::Mihomo {
            return Ok(false);
        }
        let controller = self.controller()?;
        let target = if prefer_backup {
            crate::config::mihomo::FAILOVER_BACKUP_GROUP
        } else {
            crate::config::mihomo::FAILOVER_DEFAULT_GROUP
        };
        let current = controller
            .get("/proxies", Duration::from_secs(6))
            .await
            .ok()
            .and_then(|data| {
                data.get("proxies")
                    .and_then(|groups| groups.get("PROXY"))
                    .and_then(|group| group.get("now"))
                    .and_then(|value| value.as_str())
                    .map(str::to_string)
            });
        if current.as_deref() == Some(target) {
            return Ok(false);
        }
        controller
            .put(
                "/proxies/PROXY",
                serde_json::json!({ "name": target }),
                Duration::from_secs(6),
            )
            .await?;
        self.verify_mihomo_failover_group_mode(prefer_backup).await?;
        Ok(true)
    }

    pub(crate) async fn probe_failover_after_core_switch(self: &Arc<Self>) {
        if !self.is_running() {
            return;
        }
        let (settings_path, default_node, backup_node) = {
            let mut guard = lock_store(&self.store);
            let _ = guard.reload_if_changed();
            let settings = guard.settings();
            (
                guard.file_path().to_path_buf(),
                settings.selected_node.trim().to_string(),
                settings.backup_node.trim().to_string(),
            )
        };
        if default_node.is_empty() {
            return;
        }
        let backup_required = !backup_node.is_empty() && backup_node != default_node;
        let tags = self.runtime_node_tags().ok();
        let supported = |name: &str| {
            tags.as_ref()
                .and_then(|tags| tags.tag(name))
                .is_some()
        };
        let default_supported = supported(&default_node);
        let backup_supported = backup_required && supported(&backup_node);
        let mut names = vec![default_node.clone()];
        if backup_required {
            names.push(backup_node.clone());
        }
        let health = match self.probe_failover_nodes(&names).await {
            Ok(value) => value,
            Err(error) => {
                self.add_log(
                    &format!("核心切换后节点探测失败：{}", error.message),
                    "warn",
                );
                HashMap::new()
            }
        };
        let default_ok = health.get(&default_node).copied().unwrap_or(false);
        let backup_ok = if backup_required {
            health.get(&backup_node).copied().unwrap_or(false)
        } else {
            true
        };
        let both_unavailable = backup_required && !default_ok && !backup_ok;
        let mut warnings = Vec::new();
        if !default_ok {
            warnings.push(format!("默认节点不可用：{default_node}"));
        }
        if backup_required && !default_ok && !backup_ok {
            warnings.push(format!("备用节点不可用：{backup_node}"));
        }
        let notice = if warnings.is_empty() {
            None
        } else {
            Some(format!("核心切换检测：{}", warnings.join("；")))
        };
        let _commit_guard = self.failover_commit_lock().lock().await;
        let Ok(_cross_commit_guard) =
            crate::failover::acquire_commit_lock(&settings_path).await
        else {
            return;
        };
        let mut state = crate::failover::read_state(&settings_path);
        let previous_notice = state.notice.clone();
        let active_valid = |name: &str| {
            if name == default_node {
                default_supported
            } else if backup_required && name == backup_node {
                backup_supported
            } else {
                false
            }
        };
        let previous_active = state
            .active_node
            .clone()
            .filter(|name| active_valid(name));
        let runtime_node = previous_active
            .clone()
            .unwrap_or_else(|| default_node.clone());
        let previous_role_backup = if previous_active.as_deref() == Some(backup_node.as_str()) {
            true
        } else if previous_active.as_deref() == Some(default_node.as_str()) {
            false
        } else {
            state.active_role.as_deref() == Some("backup")
        };
        let next_active = if default_ok {
            default_node.clone()
        } else if backup_required && backup_ok {
            backup_node.clone()
        } else {
            runtime_node.clone()
        };
        let next_role_backup = backup_required && next_active == backup_node;
        state.active_node = Some(next_active.clone());
        state.active_role = Some(
            if next_role_backup {
                "backup"
            } else {
                "default"
            }
            .to_string(),
        );
        state.default_healthy = Some(default_ok);
        state.backup_healthy = Some(backup_ok);
        state.both_unavailable = both_unavailable;
        state.message = both_unavailable
            .then(|| "默认节点与备用节点均不可用，当前核心网络不可用".to_string());
        state.notice = notice.clone();
        state.switch_failed = false;
        state.switch_error = None;
        state.updated_at = Some(now_iso());
        let kind = self.core_kind();
        let needs_switch = self.is_running() && next_active != runtime_node;
        let mut switched = false;
        let mut restart_monitor = false;
        if needs_switch {
            if kind == CoreKind::Xray {
                self.lock().failover_pending_active = Some(next_active.clone());
                match self.restart_with_failover_retries().await {
                    Ok(()) => {
                        self.lock().failover_pending_active = None;
                        switched = true;
                    }
                    Err(error) => {
                        self.lock().failover_pending_active = None;
                        state.active_node = Some(runtime_node.clone());
                        state.active_role = Some(
                            if previous_role_backup {
                                "backup"
                            } else {
                                "default"
                            }
                            .to_string(),
                        );
                        state.switch_failed = true;
                        state.switch_error = Some(format!("节点切换失败：{}", error.message));
                        state.updated_at = Some(now_iso());
                        self.add_log(
                            &format!("核心切换后切换节点失败：{}", error.message),
                            "error",
                        );
                        restart_monitor = true;
                    }
                }
            } else if kind == CoreKind::Mihomo {
                match self.sync_mihomo_failover_group_mode(next_role_backup).await {
                    Ok(changed) => {
                        switched = changed;
                    }
                    Err(error) => {
                        state.active_node = Some(runtime_node.clone());
                        state.active_role = Some(
                            if previous_role_backup {
                                "backup"
                            } else {
                                "default"
                            }
                            .to_string(),
                        );
                        state.switch_failed = true;
                        state.switch_error = Some(format!("节点切换失败：{}", error.message));
                        state.updated_at = Some(now_iso());
                        self.add_log(
                            &format!("核心切换后切换节点失败：{}", error.message),
                            "warn",
                        );
                    }
                }
            } else {
                match self.select_node(&next_active, false).await {
                    Ok(()) => {
                        switched = true;
                    }
                    Err(error) => {
                        state.active_node = Some(runtime_node.clone());
                        state.active_role = Some(
                            if previous_role_backup {
                                "backup"
                            } else {
                                "default"
                            }
                            .to_string(),
                        );
                        state.switch_failed = true;
                        state.switch_error = Some(format!("节点切换失败：{}", error.message));
                        state.updated_at = Some(now_iso());
                        self.add_log(
                            &format!("核心切换后切换节点失败：{}", error.message),
                            "warn",
                        );
                    }
                }
            }
            if switched {
                if kind == CoreKind::Xray {
                    state.migration_failed = false;
                    state.migration_error = None;
                    restart_monitor = true;
                } else {
                    match self.migrate_connections_after_failover().await {
                        Ok(ConnectionMigrationOutcome::Completed) => {
                            state.migration_failed = false;
                            state.migration_error = None;
                        }
                        Ok(ConnectionMigrationOutcome::Unsupported) => {
                            if kind == CoreKind::SingBox && self.is_running() {
                                self.add_log(
                                    "当前 sing-box 版本不支持关闭全部连接，改用重启核心迁移连接",
                                    "info",
                                );
                                self.lock().failover_pending_active = Some(next_active.clone());
                                match self.restart_with_failover_retries().await {
                                    Ok(()) => {
                                        self.lock().failover_pending_active = None;
                                        state.migration_failed = false;
                                        state.migration_error = None;
                                    }
                                    Err(error) => {
                                        self.lock().failover_pending_active = None;
                                        state.active_node = Some(runtime_node.clone());
                                        state.active_role = Some(
                                            if previous_role_backup {
                                                "backup"
                                            } else {
                                                "default"
                                            }
                                            .to_string(),
                                        );
                                        state.switch_failed = true;
                                        state.switch_error =
                                            Some(format!("节点切换失败：{}", error.message));
                                        state.updated_at = Some(now_iso());
                                        self.add_log(
                                            &format!("节点切换失败：{}", error.message),
                                            "error",
                                        );
                                        switched = false;
                                        restart_monitor = true;
                                    }
                                }
                            } else {
                                self.add_log(
                                    "当前核心版本不支持关闭全部连接，旧连接将在断开后自然释放",
                                    "info",
                                );
                                state.migration_failed = false;
                                state.migration_error = None;
                            }
                        }
                        Err(error) => {
                            state.migration_failed = true;
                            state.migration_error = Some(format!("连接迁移失败：{}", error.message));
                            self.add_log(
                                &format!("节点切换后迁移连接失败：{}", error.message),
                                "warn",
                            );
                        }
                    }
                }
            }
        }
        state.updated_at = Some(now_iso());
        if let Err(error) = crate::failover::write_state(&settings_path, &state) {
            self.add_log(&format!("保存核心切换检测结果失败：{}", error.message), "warn");
        }
        if restart_monitor {
            self.start_failover_monitor();
        }
        if switched {
            if state.active_role.as_deref() == Some("backup") {
                self.add_log(
                    &format!("默认节点不可用，已切换到备用节点：{}", state.active_node.as_deref().unwrap_or("")),
                    "info",
                );
            } else {
                self.add_log(
                    &format!("默认节点可用，已切换到默认节点：{}", state.active_node.as_deref().unwrap_or("")),
                    "info",
                );
            }
        }
        if notice != previous_notice {
            if let Some(notice) = notice {
                self.add_log(&notice, "warn");
            } else {
                self.add_log("核心切换检测告警已解除", "info");
            }
        }
        self.notify_nodes_changed();
    }

    pub(crate) async fn probe_failover_nodes(
        self: &Arc<Self>,
        names: &[String],
    ) -> AppResult<HashMap<String, bool>> {
        let mut result: HashMap<String, bool> = names
            .iter()
            .map(|name| (name.clone(), false))
            .collect();
        if self.is_exiting() {
            return Err(AppError::conflict("vpn-cc 正在退出，已取消节点探测"));
        }
        if names.is_empty() || !self.is_running() {
            return Ok(result);
        }
        let health_check_url = self.health_check_url();
        let pending: Vec<String> = names.to_vec();
        let (samples, concurrency, timeout_ms) = probe_settings_from_store(&self.store);
        let samples = samples as usize;
        let timeout = Duration::from_millis(u64::from(timeout_ms));
        let concurrency = concurrency as usize;
        let kind = self.core_kind();
        if matches!(kind, CoreKind::Xray | CoreKind::SingBox) {
            let proxies: Vec<Proxy> = {
                let store = lock_store(&self.store);
                let all = &store.settings().proxies;
                pending
                    .iter()
                    .filter_map(|name| {
                        all.iter()
                            .find(|proxy| &proxy.name == name)
                            .filter(|proxy| external_proxy_supported(kind, *proxy))
                            .cloned()
                    })
                    .collect()
            };
            if proxies.is_empty() {
                return Ok(result);
            }
            let executable = self.resolve_core_path()?;
            let values = self
                .external_probe_batch(
                    kind,
                    &executable,
                    &proxies,
                    &health_check_url,
                    samples,
                    timeout,
                    concurrency,
                    |_, _| {},
                )
                .await?;
            for (index, proxy) in proxies.iter().enumerate() {
                if let Some(value) = values.get(index) {
                    result.insert(
                        proxy.name.clone(),
                        value.as_ref().is_some_and(|outcome| outcome.delay.is_some()),
                    );
                }
            }
            return Ok(result);
        }
        let tags = self.runtime_node_tags()?;
        let controller = self.controller()?;
        let encoded_url: String =
            url::form_urlencoded::byte_serialize(health_check_url.as_bytes()).collect();
        let request_timeout = Duration::from_millis(u64::from(timeout_ms).saturating_add(2000));
        let targets: Vec<(String, String)> = pending
            .iter()
            .filter_map(|name| {
                let runtime = tags.tag(name)?;
                let encoded_runtime: String =
                    url::form_urlencoded::byte_serialize(runtime.as_bytes()).collect();
                let path = format!(
                    "/proxies/{encoded_runtime}/delay?timeout={timeout_ms}&url={encoded_url}"
                );
                Some((name.clone(), path))
            })
            .collect();
        let controller = &controller;
        let probes = futures_util::stream::iter(targets.into_iter().map(|(name, path)| async move {
            let mut outcomes: Vec<Option<u32>> = Vec::with_capacity(samples);
            let mut any_success = false;
            for _ in 0..samples {
                let delay = controller
                    .get(&path, request_timeout)
                    .await
                    .ok()
                    .and_then(|value| {
                        value
                            .get("delay")
                            .and_then(|item| item.as_u64())
                            .map(|delay| delay as u32)
                            .filter(|delay| *delay > 0)
                    });
                if delay.is_some() {
                    any_success = true;
                }
                outcomes.push(delay);
                if !any_success {
                    break;
                }
            }
            let (_, alive, _, _) = summarize_probe_samples(&outcomes);
            (name, alive)
        }))
        .buffer_unordered(concurrency.max(1));
        tokio::pin!(probes);
        while let Some((name, alive)) = probes.next().await {
            result.insert(name, alive);
        }
        Ok(result)
    }

    async fn acquire_delay_test_lock(&self) -> AppResult<RuntimeFileLockGuard> {
        let path = self.runtime_dir.join("delay-test.lock");
        let deadline = Instant::now() + Duration::from_secs(1800);
        loop {
            if let Some(guard) = crate::runtime_lock::try_acquire_runtime_file_lock(&path)? {
                return Ok(guard);
            }
            if !self.is_running() {
                return Err(AppError::conflict("核心当前未运行，已取消延迟检测"));
            }
            if Instant::now() >= deadline {
                return Err(AppError::conflict("等待延迟检测锁超时，请稍后重试"));
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }

    pub async fn test_node(self: &Arc<Self>, name: &str) -> AppResult<TestResult> {
        self.test_node_triggered(name, "manual").await
    }

    pub async fn test_node_triggered(
        self: &Arc<Self>,
        name: &str,
        trigger: &str,
    ) -> AppResult<TestResult> {
        if self.is_exiting() {
            return Err(AppError::conflict("vpn-cc 正在退出，已取消节点测速"));
        }
        self.ensure_running().await?;
        let (outcome, evaluate_failover) = {
            let _guard = self.acquire_delay_test_lock().await?;
            let kind = self.core_kind();
            match self.test_node_ready(name, trigger).await {
                Ok(result) => {
                    self.persist_delay_results(std::slice::from_ref(&result), trigger);
                    let outcome = if result.alive {
                        Ok(result)
                    } else {
                        Err(AppError::bad_gateway("节点连接超时"))
                    };
                    (outcome, true)
                }
                Err(error) => {
                    if !matches!(kind, CoreKind::Xray | CoreKind::SingBox) {
                        let failure = TestResult {
                            name: name.to_string(),
                            delay: None,
                            alive: false,
                            loss_rate: Some(100.0),
                            jitter: None,
                        };
                        self.persist_delay_results(std::slice::from_ref(&failure), trigger);
                        (Err(error), true)
                    } else {
                        (Err(error), false)
                    }
                }
            }
        };
        if evaluate_failover {
            self.maybe_update_failover_after_node_test(name).await;
        }
        outcome
    }

    async fn maybe_update_failover_after_node_test(self: &Arc<Self>, tested_node: &str) {
        let (default_node, backup_node, period_secs) = {
            let store = lock_store(&self.store);
            let settings = store.settings();
            (
                settings.selected_node.trim().to_string(),
                settings.backup_node.trim().to_string(),
                i64::from(settings.refresh_minutes.max(1)) * 60,
            )
        };
        if default_node.is_empty() || backup_node.is_empty() || default_node == backup_node {
            return;
        }
        if tested_node != default_node && tested_node != backup_node {
            return;
        }
        let now = chrono::Local::now().timestamp();
        let current = self.current_proxy_fingerprints();
        let persisted = read_delay_state(&self.runtime_dir);
        let probe_url_fingerprint = probe_url_fingerprint(&self.health_check_url());
        if cached_delay_health(
            &persisted,
            &current,
            &default_node,
            now,
            period_secs,
            &probe_url_fingerprint,
        )
        .is_none()
            || cached_delay_health(
                &persisted,
                &current,
                &backup_node,
                now,
                period_secs,
                &probe_url_fingerprint,
            )
            .is_none()
        {
            return;
        }
        let generation = self.failover_generation();
        if let Err(error) = crate::failover::run_cycle_reuse(self, generation).await {
            self.add_log(
                &format!("测速后更新节点故障切换状态失败：{}", error.message),
                "warn",
            );
        }
    }

    async fn test_node_ready(
        self: &Arc<Self>,
        name: &str,
        trigger: &str,
    ) -> AppResult<TestResult> {
        self.ensure_node(name)?;
        if matches!(self.core_kind(), CoreKind::Xray | CoreKind::SingBox) {
            let results = self
                .probe_external_nodes(&[name.to_string()], trigger)
                .await?;
            return Ok(results.into_iter().next().unwrap_or(TestResult {
                name: name.to_string(),
                delay: None,
                alive: false,
                loss_rate: Some(100.0),
                jitter: None,
            }));
        }
        let tags = self.runtime_node_tags()?;
        let runtime_name = tags
            .tag(name)
            .ok_or_else(|| AppError::not_found("节点不存在或已被订阅更新移除"))?;
        let controller = self.controller()?;
        let encoded: String =
            url::form_urlencoded::byte_serialize(runtime_name.as_bytes()).collect();
        let health_check_url = self.health_check_url();
        let encoded_url: String =
            url::form_urlencoded::byte_serialize(health_check_url.as_bytes()).collect();
        let (samples, _concurrency, timeout_ms) = probe_settings_from_store(&self.store);
        let samples = samples as usize;
        let path = format!("/proxies/{encoded}/delay?timeout={timeout_ms}&url={encoded_url}");
        let request_timeout = Duration::from_millis(u64::from(timeout_ms).saturating_add(2000));
        let mut outcomes: Vec<Option<u32>> = Vec::with_capacity(samples);
        let mut any_success = false;
        for _ in 0..samples {
            let delay = controller
                .get(&path, request_timeout)
                .await
                .ok()
                .and_then(|value| {
                    value
                        .get("delay")
                        .and_then(|item| item.as_u64())
                        .map(|delay| delay as u32)
                        .filter(|delay| *delay > 0)
                });
            if delay.is_some() {
                any_success = true;
            }
            outcomes.push(delay);
            if !any_success {
                break;
            }
        }
        let (delay, alive, loss_rate, jitter) = summarize_probe_samples(&outcomes);
        {
            let mut inner = self.lock();
            inner.delays.insert(name.to_string(), (delay, alive));
            inner.quality.insert(
                name.to_string(),
                NodeQuality {
                    loss_rate,
                    jitter,
                },
            );
        }
        if alive {
            Ok(TestResult {
                name: name.to_string(),
                delay,
                alive,
                loss_rate,
                jitter,
            })
        } else {
            Err(AppError::bad_gateway("节点连接超时"))
        }
    }

    pub async fn test_all(self: &Arc<Self>) -> AppResult<Vec<TestResult>> {
        if self.is_exiting() {
            return Err(AppError::conflict("vpn-cc 正在退出，已取消节点测速"));
        }
        self.ensure_running().await?;
        let _guard = self.acquire_delay_test_lock().await?;
        let names: Vec<String> = {
            let store = lock_store(&self.store);
            store
                .settings()
                .proxies
                .iter()
                .map(|proxy| proxy.name.clone())
                .collect()
        };
        self.test_names(names, "manual").await
    }

    pub async fn test_due_all_triggered(
        self: &Arc<Self>,
        interval_secs: i64,
        trigger: &str,
    ) -> AppResult<Vec<TestResult>> {
        if self.is_exiting() {
            return Err(AppError::conflict("vpn-cc 正在退出，已取消节点测速"));
        }
        self.ensure_running().await?;
        let _guard = self.acquire_delay_test_lock().await?;
        let all_names: Vec<String> = {
            let store = lock_store(&self.store);
            store
                .settings()
                .proxies
                .iter()
                .map(|proxy| proxy.name.clone())
                .collect()
        };
        let tested_at = self.load_delay_tested_at();
        let now = chrono::Local::now().timestamp();
        let interval_secs = interval_secs.max(1);
        let threshold = interval_secs.saturating_sub(2).max(1);
        let names: Vec<String> = all_names
            .into_iter()
            .filter(|name| {
                tested_at
                    .get(name)
                    .is_none_or(|at| now.saturating_sub(*at) >= threshold)
            })
            .collect();
        if names.is_empty() {
            return Ok(Vec::new());
        }
        self.test_names(names, trigger).await
    }

    async fn test_names(
        self: &Arc<Self>,
        names: Vec<String>,
        trigger: &str,
    ) -> AppResult<Vec<TestResult>> {
        if matches!(self.core_kind(), CoreKind::Xray | CoreKind::SingBox) {
            let results = self.probe_external_nodes(&names, trigger).await?;
            self.persist_delay_results(&results, trigger);
            return Ok(results);
        }
        if names.is_empty() {
            return Ok(Vec::new());
        }
        let mut round = DelayTestRound::start(self, trigger, names.len());
        let mut results: Vec<TestResult> = Vec::with_capacity(names.len());
        let core = self.clone();
        let trigger = trigger.to_string();
        let concurrency = probe_settings_from_store(&self.store).1 as usize;
        let stream = futures_util::stream::iter(names.into_iter().map(move |name| {
            let core = core.clone();
            let trigger = trigger.clone();
            async move {
                match core.test_node_ready(&name, &trigger).await {
                    Ok(result) => result,
                    Err(_) => TestResult {
                        name,
                        delay: None,
                        alive: false,
                        loss_rate: Some(100.0),
                        jitter: None,
                    },
                }
            }
        }))
        .buffer_unordered(concurrency);
        tokio::pin!(stream);
        while let Some(result) = stream.next().await {
            results.push(result.clone());
            round.record(self, result);
        }
        round.finish(self);
        Ok(results)
    }

    pub(crate) fn start_delay_progress(&self, progress: &crate::delay_progress::DelayTestProgress) {
        match crate::delay_progress::start_run(&self.runtime_dir, progress) {
            Ok(true) | Ok(false) => {}
            Err(error) => eprintln!("[vpn-cc] 保存延迟检测进度失败：{}", error.message),
        }
    }

    pub(crate) fn write_delay_progress(&self, progress: &crate::delay_progress::DelayTestProgress) {
        if let Err(error) = crate::delay_progress::update_run(&self.runtime_dir, progress) {
            eprintln!("[vpn-cc] 保存延迟检测进度失败：{}", error.message);
        }
    }

    pub fn delay_test_progress(&self) -> crate::delay_progress::DelayTestProgress {
        crate::delay_progress::read(&self.runtime_dir)
    }

    pub fn delay_test_progress_signature(&self) -> String {
        let progress = self.delay_test_progress();
        serde_json::to_string(&progress).unwrap_or_default()
    }

    fn public_nodes_snapshot(&self) -> Vec<PublicNode> {
        self.hydrate_delays_from_persisted();
        let (proxies, default_node, backup_node, active_node) = {
            let store = lock_store(&self.store);
            let settings = store.settings();
            let default_node = settings.selected_node.trim().to_string();
            let backup_node = settings.backup_node.trim().to_string();
            let state = crate::failover::read_state(store.file_path());
            let active_node = state
                .active_node
                .filter(|name| name == &default_node || name == &backup_node)
                .unwrap_or_else(|| default_node.clone());
            (
                settings.proxies.clone(),
                default_node,
                backup_node,
                active_node,
            )
        };
        let mut nodes: Vec<PublicNode> = proxies
            .iter()
            .map(|proxy| {
                let mut node = public_proxy(proxy, &active_node);
                node.default = proxy.name == default_node;
                node.backup = proxy.name == backup_node;
                node
            })
            .collect();
        let inner = self.lock();
        for node in nodes.iter_mut() {
            if let Some((delay, alive)) = inner.delays.get(&node.name) {
                node.delay = *delay;
                node.alive = Some(*alive);
            }
            if let Some(quality) = inner.quality.get(&node.name) {
                node.loss_rate = quality.loss_rate;
                node.jitter = quality.jitter;
            }
        }
        nodes
    }

    pub(crate) fn emit_nodes_throttled(&self, force: bool) {
        {
            let mut gate = self
                .node_emit_gate
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let now = Instant::now();
            if !force
                && gate.is_some_and(|last| now.duration_since(last) < Duration::from_millis(250))
            {
                return;
            }
            *gate = Some(now);
        }
        let nodes = self.public_nodes_snapshot();
        let _ = self.events.send(CoreEvent::Nodes(nodes));
    }

    fn current_proxy_fingerprints(&self) -> HashMap<String, String> {
        let store = lock_store(&self.store);
        store
            .settings()
            .proxies
            .iter()
            .map(|proxy| (proxy.name.clone(), proxy_fingerprint(proxy)))
            .collect()
    }

    fn load_delay_tested_at(&self) -> HashMap<String, i64> {
        let current = self.current_proxy_fingerprints();
        let probe_url_fingerprint = probe_url_fingerprint(&self.health_check_url());
        let _guard = match acquire_delay_state_lock(&self.runtime_dir) {
            Ok(guard) => guard,
            Err(_) => {
                let mut inner = self.lock();
                prune_delay_entries(&mut inner.delay_tested_at, &current);
                prune_mismatched_probe_url_entries(
                    &mut inner.delay_tested_at,
                    &probe_url_fingerprint,
                );
                return inner
                    .delay_tested_at
                    .iter()
                    .filter_map(|(name, record)| {
                        record_success_at(record).map(|at| (name.clone(), at))
                    })
                    .collect();
            }
        };
        let mut persisted = read_delay_state(&self.runtime_dir);
        let mut changed = prune_delay_entries(&mut persisted, &current);
        changed |= prune_mismatched_probe_url_entries(&mut persisted, &probe_url_fingerprint);
        if changed {
            let path = delay_state_path(&self.runtime_dir);
            if persisted.is_empty() {
                let _ = std::fs::remove_file(path);
            } else {
                let _ = crate::store::atomic_write_json_compact(&path, &persisted);
            }
        }
        let mut inner = self.lock();
        let inner = &mut *inner;
        prune_delay_entries(&mut inner.delay_tested_at, &current);
        prune_mismatched_probe_url_entries(&mut inner.delay_tested_at, &probe_url_fingerprint);
        for (name, record) in persisted {
            let apply = inner
                .delay_tested_at
                .get(&name)
                .is_none_or(|existing| record.tested_at >= existing.tested_at);
            if apply && record_has_result(&record) {
                apply_delay_record(&mut inner.delays, &mut inner.quality, &name, &record);
            }
            merge_delay_record(&mut inner.delay_tested_at, name, record);
        }
        inner
            .delay_tested_at
            .iter()
            .filter_map(|(name, record)| record_success_at(record).map(|at| (name.clone(), at)))
            .collect()
    }

    fn hydrate_delays_from_persisted(&self) {
        let current = self.current_proxy_fingerprints();
        let probe_url_fingerprint = probe_url_fingerprint(&self.health_check_url());
        let persisted = read_delay_state(&self.runtime_dir);
        let mut inner = self.lock();
        let inner = &mut *inner;
        prune_delay_entries(&mut inner.delay_tested_at, &current);
        prune_mismatched_probe_url_entries(&mut inner.delay_tested_at, &probe_url_fingerprint);
        if persisted.is_empty() {
            return;
        }
        for (name, mut record) in persisted {
            if record
                .probe_url_fingerprint
                .as_deref()
                .is_some_and(|existing| existing != probe_url_fingerprint)
            {
                continue;
            }
            let Some(fingerprint) = current.get(&name) else {
                continue;
            };
            match record.fingerprint.as_deref() {
                Some(existing) if existing != fingerprint => continue,
                None => record.fingerprint = Some(fingerprint.clone()),
                Some(_) => {}
            }
            if !record_has_result(&record) {
                continue;
            }
            let apply = inner
                .delay_tested_at
                .get(&name)
                .is_none_or(|existing| record.tested_at >= existing.tested_at);
            if apply {
                apply_delay_record(&mut inner.delays, &mut inner.quality, &name, &record);
            }
            merge_delay_record(&mut inner.delay_tested_at, name, record);
        }
    }

    pub fn delay_history(
        &self,
        name: &str,
        range: DelayRange,
    ) -> AppResult<DelayHistorySnapshot> {
        let name = name.trim();
        if name.is_empty() {
            return Err(AppError::bad_request("节点名称不能为空"));
        }
        let current = self.current_proxy_fingerprints();
        let Some(fingerprint) = current.get(name) else {
            return Err(AppError::not_found("节点不存在或已被订阅更新移除"));
        };
        let mut points = read_delay_history_points(&self.runtime_dir, name, fingerprint, range);
        if self.is_running() {
            let live = self.lock().delays.get(name).copied();
            if let Some((delay, alive)) = live {
                let live_delay = if alive {
                    delay.filter(|delay| *delay > 0)
                } else {
                    None
                };
                let same_as_last = points.last().is_some_and(|point| {
                    point.alive == alive && point.delay == live_delay
                });
                if !same_as_last {
                    let quality = self.lock().quality.get(name).copied().unwrap_or_default();
                    points.push(DelayHistoryPoint {
                        at: chrono::Local::now().timestamp(),
                        delay: live_delay,
                        alive,
                        loss_rate: quality.loss_rate,
                        jitter: quality.jitter,
                    });
                    if points.len() > MAX_DELAY_HISTORY_POINTS_PER_NODE {
                        let keep_from = points.len() - MAX_DELAY_HISTORY_POINTS_PER_NODE;
                        points = points.split_off(keep_from);
                    }
                }
            }
        }
        let (current, average, p95, success_rate) = summarize_delay_history(&points);
        let current_loss_rate = points.last().and_then(|point| point.loss_rate);
        let current_jitter = points.last().and_then(|point| point.jitter);
        Ok(DelayHistorySnapshot {
            name: name.to_string(),
            range: range.code().to_string(),
            current,
            average,
            p95,
            success_rate,
            current_loss_rate,
            current_jitter,
            points,
        })
    }

    fn persist_delay_results(&self, results: &[TestResult], trigger: &str) {
        self.persist_delay_results_at(
            results,
            chrono::Local::now().timestamp(),
            trigger,
        );
    }

    pub(crate) fn persist_delay_results_at(
        &self,
        results: &[TestResult],
        tested_at: i64,
        trigger: &str,
    ) {
        let current = self.current_proxy_fingerprints();
        let updates: HashMap<String, (Option<u32>, bool)> = results
            .iter()
            .filter(|result| current.contains_key(&result.name))
            .map(|result| (result.name.clone(), (result.delay, result.alive)))
            .collect();
        if updates.is_empty() {
            return;
        }
        let probe_url_fingerprint = probe_url_fingerprint(&self.health_check_url());
        let result = (|| -> AppResult<()> {
            let _guard = acquire_delay_state_lock(&self.runtime_dir)?;
            let mut persisted = read_delay_state(&self.runtime_dir);
            prune_delay_entries(&mut persisted, &current);
            prune_mismatched_probe_url_entries(&mut persisted, &probe_url_fingerprint);
            {
                let inner = self.lock();
                for (name, record) in &inner.delay_tested_at {
                    let Some(fingerprint) = current.get(name) else {
                        continue;
                    };
                    if record
                        .fingerprint
                        .as_deref()
                        .is_some_and(|existing| existing != fingerprint)
                    {
                        continue;
                    }
                    if record
                        .probe_url_fingerprint
                        .as_deref()
                        .is_some_and(|existing| existing != probe_url_fingerprint)
                    {
                        continue;
                    }
                    let mut record = record.clone();
                    record.fingerprint = Some(fingerprint.clone());
                    merge_delay_record(&mut persisted, name.clone(), record);
                }
            }
            for (name, (delay, alive)) in &updates {
                let Some(fingerprint) = current.get(name) else {
                    continue;
                };
                if persisted
                    .get(name)
                    .is_some_and(|entry| entry.tested_at > tested_at)
                {
                    continue;
                }
                let success = *alive && delay.is_some();
                let previous_success = persisted
                    .get(name)
                    .and_then(record_success_at)
                    .or_else(|| {
                        let inner = self.lock();
                        inner
                            .delay_tested_at
                            .get(name)
                            .and_then(record_success_at)
                    });
                let success_at = if success {
                    Some(tested_at)
                } else {
                    previous_success
                };
                let result = results.iter().find(|result| &result.name == name);
                persisted.insert(
                    name.clone(),
                    DelayRecord {
                        tested_at,
                        success_at,
                        fingerprint: Some(fingerprint.clone()),
                        probe_url_fingerprint: Some(probe_url_fingerprint.clone()),
                        delay: *delay,
                        alive: Some(*alive),
                        loss_rate: result.and_then(|result| result.loss_rate),
                        jitter: result.and_then(|result| result.jitter),
                    },
                );
            }
            crate::store::atomic_write_json_compact(&delay_state_path(&self.runtime_dir), &persisted)?;
            let history_results: Vec<TestResult> = results
                .iter()
                .filter(|result| current.contains_key(&result.name))
                .cloned()
                .collect();
            if !history_results.is_empty() {
                if let Err(error) = append_delay_history(
                    &self.runtime_dir,
                    &current,
                    &history_results,
                    tested_at,
                    trigger,
                ) {
                    self.add_log(
                        &format!("保存节点延迟历史失败：{}", error.message),
                        "warn",
                    );
                }
            }
            let mut inner = self.lock();
            let inner = &mut *inner;
            prune_delay_entries(&mut inner.delay_tested_at, &current);
            prune_mismatched_probe_url_entries(
                &mut inner.delay_tested_at,
                &probe_url_fingerprint,
            );
            for (name, record) in &persisted {
                let apply = inner
                    .delay_tested_at
                    .get(name)
                    .is_none_or(|existing| record.tested_at >= existing.tested_at);
                if apply && record_has_result(record) {
                    apply_delay_record(&mut inner.delays, &mut inner.quality, name, record);
                }
                merge_delay_record(&mut inner.delay_tested_at, name.clone(), record.clone());
            }
            Ok(())
        })();
        if let Err(error) = result {
            self.add_log(
                &format!("保存节点延迟时间失败：{}", error.message),
                "warn",
            );
        }
    }

    fn clear_delay_test_schedule(&self) {
        let result = {
            let store = lock_store(&self.store);
            if store.delay_next_test_at().is_some() {
                store.set_delay_next_test_at(None)
            } else {
                Ok(())
            }
        };
        if let Err(error) = result {
            self.add_log(
                &format!("清理下次延迟检测时间失败：{}", error.message),
                "warn",
            );
        }
        if let Err(error) = crate::delay_progress::remove(&self.runtime_dir) {
            self.add_log(
                &format!("清理延迟检测进度失败：{}", error.message),
                "warn",
            );
        }
    }

    pub fn clear_delays(&self) {
        {
            let mut inner = self.lock();
            inner.delays.clear();
            inner.quality.clear();
            inner.delay_tested_at.clear();
        }
        if let Ok(_guard) = acquire_delay_state_lock(&self.runtime_dir) {
            let _ = std::fs::remove_file(delay_state_path(&self.runtime_dir));
        }
        if let Ok(_guard) = acquire_delay_history_lock(&self.runtime_dir) {
            let _ = std::fs::remove_file(delay_history_path(&self.runtime_dir));
            let _ = std::fs::remove_file(delay_history_state_path(&self.runtime_dir));
        }
        let _ = crate::delay_progress::remove(&self.runtime_dir);
    }

    fn probe_tun_active(&self) -> bool {
        if tun_state_exists() {
            return true;
        }
        if self
            .lock()
            .running_settings
            .as_ref()
            .is_some_and(|settings| settings.capture_mode == CaptureMode::Tun)
        {
            return true;
        }
        self.live_session()
            .is_some_and(|session| session.capture_mode == Some(CaptureMode::Tun))
    }

    async fn probe_bind_interface(&self) -> Option<String> {
        if !self.probe_tun_active() {
            return None;
        }
        tokio::task::spawn_blocking(crate::platform::lan::default_physical_interface)
            .await
            .ok()
            .flatten()
    }

    async fn probe_external_nodes(
        self: &Arc<Self>,
        names: &[String],
        trigger: &str,
    ) -> AppResult<Vec<TestResult>> {
        if self.is_exiting() {
            return Err(AppError::conflict("vpn-cc 正在退出，已取消节点测速"));
        }
        let kind = self.core_kind();
        let proxies: Vec<crate::config::Proxy> = {
            let store = lock_store(&self.store);
            let all = &store.settings().proxies;
            names
                .iter()
                .filter_map(|name| all.iter().find(|proxy| &proxy.name == name).cloned())
                .collect()
        };
        if proxies.is_empty() {
            return Ok(Vec::new());
        }
        let executable = self.resolve_core_path()?;
        let health_check_url = self.health_check_url();
        let (samples, concurrency, timeout_ms) = probe_settings_from_store(&self.store);
        let samples = samples as usize;
        let timeout = Duration::from_millis(u64::from(timeout_ms));
        let concurrency = concurrency as usize;
        let total = proxies.len();
        let mut round = DelayTestRound::start(self, trigger, total);
        let mut results: Vec<TestResult> = Vec::with_capacity(total);
        let mut pending: Vec<crate::config::Proxy> = Vec::new();
        for proxy in proxies {
            if external_proxy_supported(kind, &proxy) {
                pending.push(proxy);
            } else {
                {
                    let mut inner = self.lock();
                    inner.delays.insert(proxy.name.clone(), (None, false));
                    inner.quality.insert(
                        proxy.name.clone(),
                        NodeQuality {
                            loss_rate: Some(100.0),
                            jitter: None,
                        },
                    );
                }
                let result = TestResult {
                    name: proxy.name,
                    delay: None,
                    alive: false,
                    loss_rate: Some(100.0),
                    jitter: None,
                };
                results.push(result.clone());
                round.record(self, result);
            }
        }
        let mut index = 0usize;
        while index < pending.len() {
            if self.is_exiting() {
                round.finish(self);
                return Err(AppError::conflict("vpn-cc 正在退出，已取消节点测速"));
            }
            let end = (index + EXTERNAL_PROBE_BATCH).min(pending.len());
            let batch: Vec<crate::config::Proxy> = pending[index..end].to_vec();
            index = end;
            let probe_result = self
                .external_probe_batch(
                    kind,
                    &executable,
                    &batch,
                    &health_check_url,
                    samples,
                    timeout,
                    concurrency,
                    |offset, outcome| {
                        let proxy = &batch[offset];
                        let delay = outcome.and_then(|item| item.delay);
                        let loss_rate = outcome.and_then(|item| item.loss_rate);
                        let jitter = outcome.and_then(|item| item.jitter);
                        {
                            let mut inner = self.lock();
                            inner
                                .delays
                                .insert(proxy.name.clone(), (delay, delay.is_some()));
                            inner.quality.insert(
                                proxy.name.clone(),
                                NodeQuality {
                                    loss_rate,
                                    jitter,
                                },
                            );
                        }
                        let result = TestResult {
                            name: proxy.name.clone(),
                            delay,
                            alive: delay.is_some(),
                            loss_rate,
                            jitter,
                        };
                        results.push(result.clone());
                        round.record(self, result);
                    },
                )
                .await;
            if let Err(error) = probe_result {
                self.add_log(
                    &format!("{} 端到端测速不可用：{}", kind.label(), error.message),
                    "warn",
                );
                round.finish(self);
                return Err(error);
            }
        }
        round.finish(self);
        Ok(results)
    }

    async fn external_probe_batch(
        self: &Arc<Self>,
        kind: CoreKind,
        executable: &Path,
        proxies: &[crate::config::Proxy],
        health_check_url: &str,
        samples: usize,
        timeout: Duration,
        concurrency: usize,
        mut on_result: impl FnMut(usize, Option<ProbeOutcome>) + Send,
    ) -> AppResult<Vec<Option<ProbeOutcome>>> {
        if self.is_exiting() {
            return Err(AppError::conflict("vpn-cc 正在退出，已取消节点测速"));
        }
        let ports = allocate_ports(proxies.len())?;
        let bind_interface = self.probe_bind_interface().await;
        let config = match kind {
            CoreKind::Xray => {
                let cached_version = {
                    let inner = self.lock();
                    let value = inner.version.trim().to_string();
                    (!value.is_empty()).then_some(value)
                };
                let version = match cached_version {
                    Some(version) => Some(version),
                    None => probe_version(CoreKind::Xray, executable).await,
                };
                let schema = XraySchema::from_version(version.as_deref());
                crate::config::xray::build_probe_config(
                    proxies,
                    &ports,
                    schema,
                    bind_interface.as_deref(),
                )?
            }
            CoreKind::SingBox => crate::config::singbox::build_probe_config(
                proxies,
                &ports,
                bind_interface.as_deref(),
            )?,
            CoreKind::Mihomo => {
                return Err(AppError::internal("mihomo 不使用独立测速实例"));
            }
        };
        let content = serde_json::to_string_pretty(&config)
            .map_err(|error| AppError::internal(format!("测速配置序列化失败：{error}")))?;
        let config_path = self.runtime_dir.join(format!(
            "config-{}-probe-{}-{}.json",
            kind.label(),
            std::process::id(),
            PROBE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        crate::store::atomic_write_text(&config_path, &content, true)?;
        let mut command = tokio::process::Command::new(executable);
        command
            .arg("run")
            .arg("-c")
            .arg(&config_path)
            .current_dir(&self.runtime_dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        #[cfg(unix)]
        {
            command.process_group(0);
        }
        #[cfg(windows)]
        {
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                let _ = std::fs::remove_file(&config_path);
                return Err(AppError::internal(format!(
                    "{} 测速实例启动失败：{error}",
                    kind.label()
                )));
            }
        };
        let pid = child.id().unwrap_or(0);
        let process_start = crate::daemon::process_start_key(pid);
        let job = assign_process_job(&child);
        let exiting = {
            let mut inner = self.lock();
            if pid != 0 {
                inner.active_probes.insert(pid, process_start.clone());
            }
            inner.exit_requested
        };
        let instance = ProbeInstance {
            child,
            config_path,
            pid,
            process_start,
            core: self.clone(),
            armed: true,
            job,
        };
        if exiting {
            instance.terminate().await;
            return Err(AppError::conflict("vpn-cc 正在退出，已取消节点测速"));
        }
        if !wait_all_ready(&ports, Duration::from_secs(6)).await {
            instance.terminate().await;
            return Err(AppError::internal(format!(
                "{} 测速实例未能在超时前就绪",
                kind.label()
            )));
        }
        let mut values: Vec<Option<ProbeOutcome>> = vec![None; proxies.len()];
        let targets: Vec<(usize, u16)> = ports.iter().enumerate().map(|(i, p)| (i, *p)).collect();
        let health_check_url = health_check_url.to_string();
        let samples = samples.max(1);
        let mut probes = futures_util::stream::iter(targets.into_iter().map(|(index, port)| {
            let health_check_url = health_check_url.clone();
            async move {
                let mut outcomes: Vec<Option<u32>> = Vec::with_capacity(samples);
                let mut any_success = false;
                for _ in 0..samples {
                    let delay = probe_through_proxy(port, &health_check_url, timeout)
                        .await
                        .ok();
                    if delay.is_some() {
                        any_success = true;
                    }
                    outcomes.push(delay);
                    if !any_success {
                        break;
                    }
                }
                let (delay, _alive, loss_rate, jitter) = summarize_probe_samples(&outcomes);
                (
                    index,
                    ProbeOutcome {
                        delay,
                        loss_rate,
                        jitter,
                    },
                )
            }
        }))
        .buffer_unordered(concurrency.max(1));
        let mut cancelled = false;
        while let Some((index, outcome)) = probes.next().await {
            if self.is_exiting() {
                cancelled = true;
                break;
            }
            let stored = Some(outcome);
            if let Some(slot) = values.get_mut(index) {
                *slot = stored;
            }
            on_result(index, stored);
        }
        if cancelled {
            instance.terminate().await;
            return Err(AppError::conflict("vpn-cc 正在退出，已取消节点测速"));
        }
        instance.terminate().await;
        Ok(values)
    }

    fn xray_snapshot_path(&self) -> PathBuf {
        self.runtime_dir.join("xray-connections.json")
    }

    fn clear_xray_snapshot(&self) {
        let _ = std::fs::remove_file(self.xray_snapshot_path());
    }

    fn write_xray_snapshot(&self, connections: &Connections) {
        let snapshot = XrayConnectionSnapshot {
            at: crate::store::now_iso(),
            connections: connections.clone(),
        };
        let _ = crate::store::atomic_write_json(&self.xray_snapshot_path(), &snapshot);
    }

    fn read_xray_snapshot(&self) -> Connections {
        let Ok(text) = std::fs::read_to_string(self.xray_snapshot_path()) else {
            return Connections::default();
        };
        let Ok(snapshot) = serde_json::from_str::<XrayConnectionSnapshot>(&text) else {
            return Connections::default();
        };
        let Ok(saved_at) = chrono::DateTime::parse_from_rfc3339(&snapshot.at) else {
            return Connections::default();
        };
        let ttl = self.xray_conn_ttl();
        let now = chrono::Local::now();
        if now.signed_duration_since(saved_at).num_seconds() > ttl.as_secs() as i64 {
            return Connections::default();
        }
        let mut connections = snapshot.connections;
        connections.connection_history = true;
        for row in &mut connections.connections {
            row.active = false;
        }
        connections.connections.retain(|row| {
            chrono::DateTime::parse_from_rfc3339(&row.start)
                .map(|start| now.signed_duration_since(start).num_seconds() <= ttl.as_secs() as i64)
                .unwrap_or(true)
        });
        connections
    }

    async fn resolve_xray_processes(&self) -> bool {
        let ttl = self.xray_conn_ttl();
        let now = Instant::now();
        let pending: Vec<(String, u16)> = {
            let mut inner = self.lock();
            let mut pending = Vec::new();
            for conn in inner.xray_conns.iter_mut() {
                if now.duration_since(conn.at) > ttl {
                    continue;
                }
                if conn.row.process == UNKNOWN_PROCESS
                    && conn.resolve_attempts < XRAY_RESOLVE_MAX_ATTEMPTS
                {
                    if let Some(port) = conn.source_port {
                        conn.resolve_attempts = conn.resolve_attempts.saturating_add(1);
                        pending.push((conn.row.id.clone(), port));
                    }
                }
            }
            pending
        };
        if pending.is_empty() {
            return false;
        }
        let ports: Vec<u16> = pending.iter().map(|(_, port)| *port).collect();
        let resolved = tokio::task::spawn_blocking(move || proc::resolve(&ports))
            .await
            .unwrap_or_default();
        if resolved.is_empty() {
            return false;
        }
        let mut inner = self.lock();
        let mut changed = false;
        for (id, port) in pending {
            let Some(name) = resolved.get(&port) else {
                continue;
            };
            if let Some(conn) = inner
                .xray_conns
                .iter_mut()
                .find(|conn| conn.row.id == id)
            {
                if conn.row.process == UNKNOWN_PROCESS {
                    conn.row.process = name.clone();
                    changed = true;
                }
            }
        }
        changed
    }

    fn write_xray_snapshot_from_state(&self) {
        let ttl = self.xray_conn_ttl();
        let now = Instant::now();
        let snapshot = {
            let mut inner = self.lock();
            inner.xray_snapshot_at = now;
            Connections {
                connections: inner
                    .xray_conns
                    .iter()
                    .filter(|conn| now.duration_since(conn.at) <= ttl)
                    .map(|conn| conn.row.clone())
                    .collect(),
                upload_total: inner.xray_upload_total,
                download_total: inner.xray_download_total,
                bytes_known: false,
                connection_history: true,
            }
        };
        self.write_xray_snapshot(&snapshot);
    }

    async fn xray_connections(&self) -> Connections {
        let tags = self.runtime_node_tags().ok();
        if self.lock().pid.is_none() {
            let mut snapshot = self.read_xray_snapshot();
            for row in &mut snapshot.connections {
                normalize_connection_row(row, tags.as_ref());
            }
            return snapshot;
        }
        self.resolve_xray_processes().await;
        let ttl = self.xray_conn_ttl();
        let now = Instant::now();
        let (mut rows, upload_total, download_total) = {
            let inner = self.lock();
            let rows: Vec<ConnectionRow> = inner
                .xray_conns
                .iter()
                .filter(|conn| now.duration_since(conn.at) <= ttl)
                .map(|conn| conn.row.clone())
                .collect();
            (rows, inner.xray_upload_total, inner.xray_download_total)
        };
        for row in &mut rows {
            normalize_connection_row(row, tags.as_ref());
        }
        sort_connections(&mut rows);
        let result = Connections {
            connections: rows,
            upload_total,
            download_total,
            bytes_known: false,
            connection_history: true,
        };
        self.write_xray_snapshot(&result);
        result
    }

    fn accumulate_proxy_totals(&self, rows: &[ConnectionRow]) -> (u64, u64) {
        let mut inner = self.lock();
        let proxied: HashSet<&str> = rows
            .iter()
            .filter(|row| via_proxy(&row.chains))
            .map(|row| row.id.as_str())
            .collect();
        for row in rows.iter().filter(|row| proxied.contains(row.id.as_str())) {
            let seen = inner.proxy_seen.entry(row.id.clone()).or_insert((0, 0));
            let upload_delta = row.upload.saturating_sub(seen.0);
            let download_delta = row.download.saturating_sub(seen.1);
            seen.0 = seen.0.max(row.upload);
            seen.1 = seen.1.max(row.download);
            inner.proxy_upload_total = inner.proxy_upload_total.saturating_add(upload_delta);
            inner.proxy_download_total =
                inner.proxy_download_total.saturating_add(download_delta);
        }
        inner
            .proxy_seen
            .retain(|id, _| proxied.contains(id.as_str()));
        (inner.proxy_upload_total, inner.proxy_download_total)
    }

    fn xray_connections_summary(&self) -> ConnectionSummary {
        let ttl = self.xray_conn_ttl();
        let now = Instant::now();
        if self.lock().pid.is_none() {
            let snapshot = self.read_xray_snapshot();
            return ConnectionSummary {
                upload_total: snapshot.upload_total,
                download_total: snapshot.download_total,
                count: snapshot.connections.len(),
            };
        }
        let inner = self.lock();
        let count = inner
            .xray_conns
            .iter()
            .filter(|conn| now.duration_since(conn.at) <= ttl)
            .count();
        ConnectionSummary {
            upload_total: inner.xray_upload_total,
            download_total: inner.xray_download_total,
            count,
        }
    }

    fn accumulate_proxy_items(&self, items: &[serde_json::Value]) -> (u64, u64) {
        let mut inner = self.lock();
        let proxied: HashSet<&str> = items
            .iter()
            .filter(|item| item_chains_via_proxy(item))
            .filter_map(|item| item.get("id").and_then(|value| value.as_str()))
            .collect();
        for item in items.iter().filter(|item| {
            item_chains_via_proxy(item)
                && item
                    .get("id")
                    .and_then(|value| value.as_str())
                    .is_some_and(|id| proxied.contains(id))
        }) {
            let Some(id) = item.get("id").and_then(|value| value.as_str()) else {
                continue;
            };
            let upload = item.get("upload").and_then(|value| value.as_u64()).unwrap_or(0);
            let download = item
                .get("download")
                .and_then(|value| value.as_u64())
                .unwrap_or(0);
            let seen = inner.proxy_seen.entry(id.to_string()).or_insert((0, 0));
            let upload_delta = upload.saturating_sub(seen.0);
            let download_delta = download.saturating_sub(seen.1);
            seen.0 = seen.0.max(upload);
            seen.1 = seen.1.max(download);
            inner.proxy_upload_total = inner.proxy_upload_total.saturating_add(upload_delta);
            inner.proxy_download_total =
                inner.proxy_download_total.saturating_add(download_delta);
        }
        inner
            .proxy_seen
            .retain(|id, _| proxied.contains(id.as_str()));
        (inner.proxy_upload_total, inner.proxy_download_total)
    }

    pub async fn get_connections_summary(&self) -> ConnectionSummary {
        if !self.is_running() {
            return ConnectionSummary::default();
        }
        if self.core_kind() == CoreKind::Xray {
            return self.xray_connections_summary();
        }
        let Ok(controller) = self.controller() else {
            return ConnectionSummary::default();
        };
        let Ok(data) = controller.get("/connections", Duration::from_secs(6)).await else {
            return ConnectionSummary::default();
        };
        let items = data
            .get("connections")
            .and_then(|value| value.as_array())
            .map(Vec::as_slice)
            .unwrap_or_default();
        let (upload_total, download_total) = self.accumulate_proxy_items(items);
        ConnectionSummary {
            upload_total,
            download_total,
            count: items.len(),
        }
    }

    fn connection_process_key(row: &ConnectionRow, source_port: Option<u16>) -> String {
        if !row.id.is_empty() {
            return row.id.clone();
        }
        format!(
            "{}:{}:{}:{}",
            row.host,
            row.port,
            row.start,
            source_port.unwrap_or(0)
        )
    }

    pub async fn get_connections(&self) -> Connections {
        if !self.is_running() {
            return Connections::default();
        }
        if self.core_kind() == CoreKind::Xray {
            return self.xray_connections().await;
        }
        let Ok(controller) = self.controller() else {
            return Connections::default();
        };
        let Ok(data) = controller.get("/connections", Duration::from_secs(6)).await else {
            return Connections::default();
        };
        let mut parsed_rows: Vec<(ConnectionRow, Option<u16>)> = Vec::new();
        if let Some(items) = data.get("connections").and_then(|value| value.as_array()) {
            for item in items {
                parsed_rows.push(connection_row(item));
            }
        }
        let mut rows: Vec<ConnectionRow> = Vec::with_capacity(parsed_rows.len());
        let mut pending: Vec<(usize, String, u16)> = Vec::new();
        {
            let mut inner = self.lock();
            let mut seen_keys: HashSet<String> = HashSet::with_capacity(parsed_rows.len());
            for (mut row, source_port) in parsed_rows {
                let key = Self::connection_process_key(&row, source_port);
                seen_keys.insert(key.clone());
                if row.process == UNKNOWN_PROCESS {
                    if let Some(name) = inner.proxy_process_cache.get(&key) {
                        row.process = name.clone();
                    } else if let Some(port) = source_port {
                        pending.push((rows.len(), key, port));
                    }
                } else {
                    inner.proxy_process_cache.insert(key, row.process.clone());
                }
                rows.push(row);
            }
            inner
                .proxy_process_cache
                .retain(|key, _| seen_keys.contains(key));
        }
        if !pending.is_empty() {
            let ports: Vec<u16> = pending.iter().map(|(_, _, port)| *port).collect();
            let resolved = tokio::task::spawn_blocking(move || proc::resolve(&ports))
                .await
                .unwrap_or_default();
            if !resolved.is_empty() {
                let mut inner = self.lock();
                for (index, key, port) in pending {
                    if let Some(name) = resolved.get(&port) {
                        if let Some(row) = rows.get_mut(index) {
                            row.process = name.clone();
                        }
                        inner.proxy_process_cache.insert(key, name.clone());
                    }
                }
            }
        }
        let tags = self.runtime_node_tags().ok();
        for row in &mut rows {
            normalize_connection_row(row, tags.as_ref());
        }
        let (upload_total, download_total) = self.accumulate_proxy_totals(&rows);
        sort_connections(&mut rows);
        let connections = rows.into_iter().take(MAX_CONNECTIONS).collect();
        Connections {
            connections,
            upload_total,
            download_total,
            bytes_known: true,
            connection_history: false,
        }
    }

    fn start_xray_stats(self: &Arc<Self>, executable: PathBuf) {
        self.start_xray_stats_with(executable, self.controller_port, true);
    }

    fn start_external_xray_stats(self: &Arc<Self>, executable: PathBuf, port: u16) {
        self.start_xray_stats_with(executable, port, false);
    }

    fn start_xray_stats_with(self: &Arc<Self>, executable: PathBuf, port: u16, own_runtime: bool) {
        self.cancel_traffic();
        let proxy_tags: HashSet<String> = self
            .runtime_node_tags()
            .map(|tags| tags.tags().into_iter().collect())
            .unwrap_or_default();
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let core = self.clone();
        if own_runtime {
            let resolver_core = core.clone();
            let mut resolver_cancel = cancel_rx.clone();
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_millis(500));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    if *resolver_cancel.borrow() {
                        break;
                    }
                    tokio::select! {
                        _ = ticker.tick() => {
                            if resolver_core.resolve_xray_processes().await {
                                resolver_core.write_xray_snapshot_from_state();
                            }
                        }
                        changed = resolver_cancel.changed() => {
                            if changed.is_err() || *resolver_cancel.borrow() {
                                break;
                            }
                        }
                    }
                }
            });
        }
        let task = tokio::spawn(async move {
            let mut previous: Option<(u64, u64, Instant)> = None;
            loop {
                if *cancel_rx.borrow() {
                    break;
                }
                let stats: Option<(u64, u64)> = tokio::select! {
                    result = query_xray_stats(&executable, port, &proxy_tags) => result,
                    changed = cancel_rx.changed() => {
                        if changed.is_err() || *cancel_rx.borrow() {
                            break;
                        }
                        None
                    }
                };
                if *cancel_rx.borrow() {
                    break;
                }
                if let Some((up, down)) = stats {
                    let now = Instant::now();
                    let (rate_up, rate_down) = match previous {
                        Some((prev_up, prev_down, at)) => {
                            let elapsed = now.duration_since(at).as_secs_f64().max(0.001);
                            (
                                (up.saturating_sub(prev_up) as f64 / elapsed).round() as u64,
                                (down.saturating_sub(prev_down) as f64 / elapsed).round() as u64,
                            )
                        }
                        None => (0, 0),
                    };
                    previous = Some((up, down, now));
                    if own_runtime {
                        let snapshot = {
                            let ttl = core.xray_conn_ttl();
                            let mut inner = core.lock();
                            inner.xray_upload_total = up;
                            inner.xray_download_total = down;
                            if inner.xray_snapshot_at.elapsed() >= Duration::from_millis(500) {
                                inner.xray_snapshot_at = now;
                                Some(Connections {
                                    connections: inner
                                        .xray_conns
                                        .iter()
                                        .filter(|conn| now.duration_since(conn.at) <= ttl)
                                        .map(|conn| conn.row.clone())
                                        .collect(),
                                    upload_total: up,
                                    download_total: down,
                                    bytes_known: false,
                                    connection_history: true,
                                })
                            } else {
                                None
                            }
                        };
                        if let Some(snapshot) = snapshot {
                            core.write_xray_snapshot(&snapshot);
                        }
                    }
                    let _ = core.events.send(CoreEvent::Traffic {
                        up: rate_up,
                        down: rate_down,
                    });
                } else {
                    previous = None;
                }
                tokio::select! {
                    changed = cancel_rx.changed() => {
                        if changed.is_err() || *cancel_rx.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(3)) => {}
                }
            }
        });
        let mut inner = self.lock();
        inner.traffic_cancel = Some(cancel_tx);
        inner.traffic_task = Some(task);
    }

    fn start_traffic(&self, secret: &str) {
        self.cancel_traffic();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let task = traffic::spawn(
            self.controller_port,
            secret.to_string(),
            self.events.clone(),
            cancel_rx,
        );
        let mut inner = self.lock();
        inner.traffic_cancel = Some(cancel_tx);
        inner.traffic_task = Some(task);
    }

    fn cancel_traffic(&self) {
        let mut inner = self.lock();
        inner.live_monitor_key = None;
        if let Some(cancel) = inner.traffic_cancel.take() {
            let _ = cancel.send(true);
        }
        if let Some(task) = inner.traffic_task.take() {
            task.abort();
        }
    }

    async fn cancel_traffic_and_wait(&self) {
        let (cancel, task) = {
            let mut inner = self.lock();
            inner.live_monitor_key = None;
            (inner.traffic_cancel.take(), inner.traffic_task.take())
        };
        if let Some(cancel) = cancel {
            let _ = cancel.send(true);
        }
        if let Some(mut task) = task {
            if tokio::time::timeout(Duration::from_millis(600), &mut task)
                .await
                .is_err()
            {
                task.abort();
                let _ = task.await;
            }
        }
    }

    pub(crate) fn start_failover_monitor(self: &Arc<Self>) {
        self.cancel_failover();
        let generation = {
            let mut inner = self.lock();
            inner.failover_generation = inner.failover_generation.wrapping_add(1);
            inner.failover_generation
        };
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let core = self.clone();
        let task = tokio::spawn(async move {
            let mut consecutive_errors = 0u32;
            loop {
                if *cancel_rx.borrow() {
                    break;
                }
                let refresh_minutes = {
                    let store = core.store();
                    let guard = lock_store(&store);
                    guard.settings().refresh_minutes.max(1)
                };
                let base_interval = crate::failover::check_interval_secs(refresh_minutes);
                let sleep_secs = if core.is_running()
                    && !core.is_transitioning()
                    && !core.status().busy
                {
                    match crate::failover::run_cycle(&core, generation).await {
                        Ok(()) => {
                            consecutive_errors = 0;
                            base_interval
                        }
                        Err(error) => {
                            if core.failover_generation() == generation {
                                core.add_log(
                                    &format!("节点故障切换探测失败：{}", error.message),
                                    "warn",
                                );
                                consecutive_errors = consecutive_errors.saturating_add(1);
                                base_interval.saturating_mul(
                                    1u64 << consecutive_errors.min(2),
                                )
                            } else {
                                base_interval
                            }
                        }
                    }
                } else if !core.is_running()
                    && !core.is_transitioning()
                    && !core.status().busy
                    && crate::failover::should_recover_core(&core)
                {
                    consecutive_errors = 0;
                    let _ = core.start().await;
                    30
                } else {
                    consecutive_errors = 0;
                    base_interval
                };
                let track_config = sleep_secs >= 60;
                let mut remaining = sleep_secs;
                let mut tracked_minutes = refresh_minutes;
                let mut cancelled = false;
                while remaining > 0 {
                    let step = remaining.min(1);
                    tokio::select! {
                        changed = cancel_rx.changed() => {
                            if changed.is_err() || *cancel_rx.borrow() {
                                cancelled = true;
                                break;
                            }
                        }
                        _ = tokio::time::sleep(Duration::from_secs(step)) => {
                            remaining = remaining.saturating_sub(step);
                            if track_config {
                                let latest_minutes = {
                                    let store = core.store();
                                    let guard = lock_store(&store);
                                    guard.settings().refresh_minutes.max(1)
                                };
                                if latest_minutes != tracked_minutes {
                                    tracked_minutes = latest_minutes;
                                    remaining = crate::failover::check_interval_secs(latest_minutes);
                                }
                            }
                        }
                    }
                }
                if cancelled {
                    break;
                }
            }
        });
        let mut inner = self.lock();
        inner.failover_cancel = Some(cancel_tx);
        inner.failover_task = Some(task);
    }

    fn cancel_failover(&self) {
        let (cancel, task) = {
            let mut inner = self.lock();
            inner.failover_generation = inner.failover_generation.wrapping_add(1);
            (inner.failover_cancel.take(), inner.failover_task.take())
        };
        if let Some(cancel) = cancel {
            let _ = cancel.send(true);
        }
        drop(task);
    }

    pub(crate) fn notify_nodes_changed(&self) {
        self.emit_nodes_throttled(true);
    }
}

fn mark_failover_switch_failed(settings_path: &std::path::Path, error: &AppError) {
    let mut state = crate::failover::read_state(settings_path);
    state.switch_failed = true;
    state.switch_error = Some(format!("节点切换失败：{}", error.message));
    state.updated_at = Some(now_iso());
    let _ = crate::failover::write_state(settings_path, &state);
}

fn mark_failover_migration_failed(settings_path: &std::path::Path, error: &AppError) {
    let mut state = crate::failover::read_state(settings_path);
    state.migration_failed = true;
    state.migration_error = Some(format!("连接迁移失败：{}", error.message));
    state.updated_at = Some(now_iso());
    let _ = crate::failover::write_state(settings_path, &state);
}

fn resolve_runtime_proxy_node(
    groups: &serde_json::Map<String, serde_json::Value>,
    start: &str,
) -> Option<String> {
    let mut current = start.to_string();
    for _ in 0..8 {
        let now = groups
            .get(&current)?
            .get("now")?
            .as_str()?
            .trim();
        if now.is_empty() {
            return None;
        }
        let next_is_group = groups
            .get(now)
            .is_some_and(|entry| entry.get("all").is_some() || entry.get("now").is_some());
        if next_is_group {
            current = now.to_string();
        } else {
            return Some(now.to_string());
        }
    }
    None
}

pub fn parse_core_version(output: &str) -> Option<String> {
    let line = output.lines().next()?;
    for token in line.split_whitespace() {
        let candidate = token.trim_start_matches('v');
        let mut parts = candidate.split('.');
        let major = parts.next().unwrap_or("");
        let minor = parts.next().unwrap_or("");
        let numeric = |part: &str| !part.is_empty() && part.chars().all(|ch| ch.is_ascii_digit());
        if numeric(major) && numeric(minor) {
            return Some(
                candidate
                    .trim_end_matches(|ch: char| {
                        !ch.is_ascii_alphanumeric() && ch != '.' && ch != '-'
                    })
                    .to_string(),
            );
        }
    }
    None
}

const VERSION_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

async fn terminate_core(pid: u32, process_start: Option<&str>) {
    let process_start = process_start.map(str::to_string);
    let _ = tokio::task::spawn_blocking(move || {
        crate::platform::process::terminate_process_tree_if_matches(
            pid,
            process_start.as_deref(),
        )
    })
    .await;
}

pub async fn probe_version(kind: CoreKind, executable: &std::path::Path) -> Option<String> {
    let arg = match kind {
        CoreKind::Mihomo => "-v",
        CoreKind::Xray | CoreKind::SingBox => "version",
    };
    let mut command = tokio::process::Command::new(executable);
    command.arg(arg);
    command.kill_on_drop(true);
    #[cfg(windows)]
    {
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let output = tokio::time::timeout(VERSION_PROBE_TIMEOUT, command.output())
        .await
        .ok()?
        .ok()?;
    let text = crate::console::decode_output(&output.stdout);
    parse_core_version(&text)
}

async fn assert_port_free(
    core: &MihomoCore,
    generation: u64,
    port: u16,
    lan_share: bool,
) -> AppResult<()> {
    let host = if lan_share {
        std::net::Ipv4Addr::UNSPECIFIED
    } else {
        std::net::Ipv4Addr::LOCALHOST
    };
    let deadline = Instant::now() + Duration::from_secs(65);
    loop {
        core.ensure_start_generation(generation)?;
        match TcpListener::bind((host, port)) {
            Ok(listener) => {
                drop(listener);
                return Ok(());
            }
            Err(error) => {
                if error.kind() == std::io::ErrorKind::PermissionDenied {
                    return Err(AppError::conflict(format!(
                        "本机端口 {port} 已被占用或无权限监听，请关闭占用程序或更换端口后重试"
                    )));
                }
                let listening =
                    tokio::task::spawn_blocking(move || proc::listening(&[port]))
                        .await
                        .unwrap_or_default();
                if listening.contains(&port) {
                    return Err(AppError::conflict(format!(
                        "本机端口 {port} 已被占用，请关闭占用程序后重试"
                    )));
                }
                if !lan_share
                    && matches!(
                        tokio::time::timeout(
                            Duration::from_millis(150),
                            tokio::net::TcpStream::connect(("127.0.0.1", port)),
                        )
                        .await,
                        Ok(Ok(_))
                    )
                {
                    return Err(AppError::conflict(format!(
                        "本机端口 {port} 已被占用，请关闭占用程序后重试"
                    )));
                }
                if Instant::now() >= deadline {
                    return Err(AppError::conflict(format!(
                        "本机端口 {port} 仍处于释放等待中，请稍后重试"
                    )));
                }
                tokio::time::sleep(Duration::from_millis(120)).await;
            }
        }
    }
}

fn next_free_port(base: u16, lan_share: bool, exclude: &[u16]) -> Option<u16> {
    let host = if lan_share {
        std::net::Ipv4Addr::UNSPECIFIED
    } else {
        std::net::Ipv4Addr::LOCALHOST
    };
    (1..=5)
        .filter_map(|offset| base.checked_add(offset))
        .filter(|port| !exclude.contains(port))
        .find(|port| TcpListener::bind((host, *port)).is_ok())
}

fn allocate_ports(count: usize) -> AppResult<Vec<u16>> {
    let mut listeners = Vec::with_capacity(count);
    for _ in 0..count {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .map_err(|error| AppError::internal(format!("无法分配测速端口：{error}")))?;
        listeners.push(listener);
    }
    let ports: Vec<u16> = listeners
        .iter()
        .filter_map(|listener| listener.local_addr().ok().map(|address| address.port()))
        .collect();
    drop(listeners);
    if ports.len() != count {
        return Err(AppError::internal("无法分配足够的测速端口".to_string()));
    }
    Ok(ports)
}

struct ProbeInstance {
    child: tokio::process::Child,
    config_path: PathBuf,
    pid: u32,
    process_start: Option<String>,
    core: Arc<MihomoCore>,
    armed: bool,
    #[cfg_attr(not(windows), allow(dead_code))]
    job: Option<ProcessJobHandle>,
}

impl ProbeInstance {
    fn unregister_if_stopped(&self) {
        if self.pid != 0 && !probe_process_alive(self.pid, self.process_start.as_deref()) {
            self.core.lock().active_probes.remove(&self.pid);
        }
    }

    fn close_job(&mut self) {
        #[cfg(windows)]
        let _job = self.job.take();
        #[cfg(not(windows))]
        let _ = &self.job;
    }

    async fn terminate(mut self) {
        self.armed = false;
        if self.pid != 0 {
            crate::platform::process::signal_process_tree_if_matches(
                self.pid,
                self.process_start.as_deref(),
            );
        }
        let _ = self.child.start_kill();
        let _ = self.child.wait().await;
        self.close_job();
        if self.pid != 0 {
            crate::system_proxy::terminate_process_tree_if_matches(
                self.pid,
                self.process_start.as_deref(),
            );
        }
        self.unregister_if_stopped();
        let _ = std::fs::remove_file(&self.config_path);
    }
}

impl Drop for ProbeInstance {
    fn drop(&mut self) {
        if self.armed && self.pid != 0 {
            crate::platform::process::kill_process_tree_if_matches(
                self.pid,
                self.process_start.as_deref(),
            );
        }
        let _ = self.child.start_kill();
        self.close_job();
        if self.pid != 0 {
            for _ in 0..30 {
                let _ = self.child.try_wait();
                if !probe_process_alive(self.pid, self.process_start.as_deref()) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        self.unregister_if_stopped();
        let _ = std::fs::remove_file(&self.config_path);
    }
}

fn probe_process_alive(pid: u32, expected_start: Option<&str>) -> bool {
    crate::platform::process::process_tree_alive(pid, expected_start)
}

async fn wait_all_ready(ports: &[u16], timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let mut all = true;
        for port in ports {
            let limit = deadline.min(tokio::time::Instant::now() + Duration::from_millis(250));
            let probe = tokio::time::timeout_at(
                limit,
                tokio::net::TcpStream::connect(("127.0.0.1", *port)),
            )
            .await;
            if !matches!(probe, Ok(Ok(_))) {
                all = false;
                break;
            }
        }
        if all {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

fn map_probe_reqwest_error(error: reqwest::Error) -> AppError {
    if error.is_timeout() {
        AppError::gateway_timeout("节点探测超时")
    } else {
        AppError::bad_gateway(format!("节点探测失败：{error}"))
    }
}

fn elapsed_probe_millis(started: Instant) -> u32 {
    (started.elapsed().as_millis().min(u32::MAX as u128) as u32).max(1)
}

fn probe_http_client(port: u16) -> AppResult<reqwest::Client> {
    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))
        .map_err(|error| AppError::internal(format!("节点探测代理初始化失败：{error}")))?;
    reqwest::Client::builder()
        .no_proxy()
        .proxy(proxy)
        .pool_max_idle_per_host(4)
        .build()
        .map_err(|error| AppError::internal(format!("节点探测客户端初始化失败：{error}")))
}

fn probe_authority(url: &url::Url) -> AppResult<(String, String)> {
    let host = url
        .host_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::bad_request("探测地址缺少有效主机"))?;
    let host_authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let port = url
        .port_or_known_default()
        .ok_or_else(|| AppError::bad_request("探测地址端口无效"))?;
    let authority = format!("{host_authority}:{port}");
    let host_header = if url.port().is_some() {
        authority.clone()
    } else {
        host_authority
    };
    Ok((authority, host_header))
}

fn parse_http_status_code(head: &[u8]) -> Option<u16> {
    let text = std::str::from_utf8(head).ok()?;
    let line = text.lines().next()?.trim();
    let mut parts = line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    let code = parts.next()?.parse::<u16>().ok()?;
    (100..=599).contains(&code).then_some(code)
}

async fn read_http_response_head(
    stream: &mut tokio::net::TcpStream,
    pending: &mut Vec<u8>,
) -> AppResult<u16> {
    use tokio::io::AsyncReadExt;
    loop {
        if let Some(index) = pending
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        {
            let head = pending[..index].to_vec();
            pending.drain(..(index + 4));
            return parse_http_status_code(&head)
                .ok_or_else(|| AppError::bad_gateway("节点探测返回无效响应"));
        }
        if pending.len() > 64 * 1024 {
            return Err(AppError::bad_gateway("节点探测响应头过大"));
        }
        let mut buffer = [0u8; 1024];
        let read = stream
            .read(&mut buffer)
            .await
            .map_err(|error| AppError::bad_gateway(format!("节点探测读取失败：{error}")))?;
        if read == 0 {
            return Err(AppError::bad_gateway("节点探测连接已关闭"));
        }
        pending.extend_from_slice(&buffer[..read]);
    }
}

fn probe_request_path(url: &url::Url) -> String {
    let mut path = url.path().to_string();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    path
}

async fn probe_http_tunnel_head(port: u16, url: &url::Url) -> AppResult<Option<u32>> {
    use tokio::io::AsyncWriteExt;
    let (authority, host_header) = probe_authority(url)?;
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|error| AppError::bad_gateway(format!("节点探测代理连接失败：{error}")))?;
    let connect = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n\r\n"
    );
    stream
        .write_all(connect.as_bytes())
        .await
        .map_err(|error| AppError::bad_gateway(format!("节点探测隧道请求失败：{error}")))?;
    let mut pending = Vec::new();
    let status = read_http_response_head(&mut stream, &mut pending).await?;
    if !(200..300).contains(&status) {
        return Err(AppError::bad_gateway("节点探测代理隧道建立失败"));
    }
    let request = format!(
        "HEAD {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: vpn-cc-probe\r\nConnection: keep-alive\r\n\r\n",
        probe_request_path(url)
    );
    let first_started = Instant::now();
    if stream.write_all(request.as_bytes()).await.is_err() {
        return Ok(None);
    }
    if read_http_response_head(&mut stream, &mut pending).await.is_err() {
        return Ok(None);
    }
    let first_delay = elapsed_probe_millis(first_started);
    let second_started = Instant::now();
    if stream.write_all(request.as_bytes()).await.is_err() {
        return Ok(Some(first_delay));
    }
    match read_http_response_head(&mut stream, &mut pending).await {
        Ok(_) => Ok(Some(elapsed_probe_millis(second_started))),
        Err(_) => Ok(Some(first_delay)),
    }
}

async fn probe_https_head_twice(port: u16, raw_url: &str) -> AppResult<Option<u32>> {
    let client = probe_http_client(port)?;
    let first_started = Instant::now();
    let first = match client
        .head(raw_url)
        .header("User-Agent", "vpn-cc-probe")
        .send()
        .await
    {
        Ok(response) => response,
        Err(error) if error.is_timeout() => return Err(AppError::gateway_timeout("节点探测超时")),
        Err(_) => return Ok(None),
    };
    let keep_alive = !first
        .headers()
        .get(reqwest::header::CONNECTION)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("close"));
    let first_delay = elapsed_probe_millis(first_started);
    drop(first);
    if !keep_alive {
        return Ok(Some(first_delay));
    }
    let second_started = Instant::now();
    match client
        .head(raw_url)
        .header("User-Agent", "vpn-cc-probe")
        .send()
        .await
    {
        Ok(_) => Ok(Some(elapsed_probe_millis(second_started))),
        Err(error) if error.is_timeout() => Err(AppError::gateway_timeout("节点探测超时")),
        Err(_) => Ok(Some(first_delay)),
    }
}

async fn probe_get_via_proxy(port: u16, raw_url: &str) -> AppResult<u32> {
    let client = probe_http_client(port)?;
    let started = Instant::now();
    let _response = client
        .get(raw_url)
        .header("User-Agent", "vpn-cc-probe")
        .send()
        .await
        .map_err(map_probe_reqwest_error)?;
    Ok(elapsed_probe_millis(started))
}

async fn probe_through_proxy_inner(
    port: u16,
    raw_url: &str,
    parsed: &url::Url,
) -> AppResult<u32> {
    match parsed.scheme() {
        "http" => match probe_http_tunnel_head(port, parsed).await? {
            Some(delay) => Ok(delay),
            None => probe_get_via_proxy(port, raw_url).await,
        },
        "https" => match probe_https_head_twice(port, raw_url).await? {
            Some(delay) => Ok(delay),
            None => probe_get_via_proxy(port, raw_url).await,
        },
        _ => Err(AppError::bad_request("探测地址仅支持 http / https")),
    }
}

async fn probe_through_proxy(
    port: u16,
    health_check_url: &str,
    timeout: Duration,
) -> AppResult<u32> {
    let url = crate::config::normalize_health_check_url(health_check_url)?;
    let parsed = url::Url::parse(&url).map_err(|_| AppError::bad_request("探测地址无效"))?;
    match tokio::time::timeout(
        timeout,
        probe_through_proxy_inner(port, &url, &parsed),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(AppError::gateway_timeout("节点探测超时")),
    }
}

fn random_secret() -> AppResult<String> {
    use base64::Engine;
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|error| AppError::internal(format!("无法生成核心控制密钥：{error}")))?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn access(line: &str) -> logparse::XrayAccess {
        logparse::parse_xray_access(line).expect("解析 xray 访问日志")
    }

    fn test_core(tag: &str) -> (Arc<MihomoCore>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("vpn-cc-core-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let store = Arc::new(Mutex::new(Store::load(None, Some(dir.as_path())).expect("加载设置")));
        let core = MihomoCore::new(
            store,
            CoreOptions {
                core_path: None,
                controller_port: 19090,
            },
        );
        (core, dir)
    }

    #[test]
    fn rule_test_lock_rejects_concurrent_rule_test() {
        let (core, dir) = test_core("rule-test-lock");
        let guard = core.begin_rule_test().expect("获取分流测试锁");
        assert!(core.begin_rule_test().is_err(), "并发分流测试应被拒绝");
        drop(guard);
        let guard = core.begin_rule_test().expect("锁释放后应可再次测试");
        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reset_tun_capture_mode_accepts_external_reset() {
        let dir = std::env::temp_dir().join(format!(
            "vpn-cc-core-tun-reset-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let store = Arc::new(Mutex::new(
            Store::load(None, Some(dir.as_path())).expect("加载设置"),
        ));
        lock_store(&store)
            .set_capture_mode(CaptureMode::Tun)
            .expect("写入 TUN 模式");
        let mut external = Store::load(None, Some(dir.as_path())).expect("外部加载设置");
        external
            .set_capture_mode(CaptureMode::SystemProxy)
            .expect("外部还原为系统代理");
        let core = MihomoCore::new(
            store,
            CoreOptions {
                core_path: None,
                controller_port: 19090,
            },
        );
        core.reset_tun_capture_mode().expect("外部已还原时不应冲突");
        assert_eq!(
            Store::load(None, Some(dir.as_path()))
                .expect("重新加载设置")
                .settings()
                .capture_mode,
            CaptureMode::SystemProxy
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn delay_state_prunes_removed_and_changed_nodes() {
        let mut entries = HashMap::from([
            (
                "A".to_string(),
                DelayRecord {
                    tested_at: 1,
                    success_at: None,
                    fingerprint: Some("old".to_string()),
                    probe_url_fingerprint: None,
                    delay: None,
                    alive: None,
                    loss_rate: None,
                    jitter: None,
                },
            ),
            (
                "B".to_string(),
                DelayRecord {
                    tested_at: 2,
                    success_at: None,
                    fingerprint: Some("fp-b".to_string()),
                    probe_url_fingerprint: None,
                    delay: None,
                    alive: None,
                    loss_rate: None,
                    jitter: None,
                },
            ),
            (
                "C".to_string(),
                DelayRecord {
                    tested_at: 3,
                    success_at: None,
                    fingerprint: None,
                    probe_url_fingerprint: None,
                    delay: None,
                    alive: None,
                    loss_rate: None,
                    jitter: None,
                },
            ),
        ]);
        let current = HashMap::from([
            ("A".to_string(), "new".to_string()),
            ("C".to_string(), "fp-c".to_string()),
        ]);
        assert!(prune_delay_entries(&mut entries, &current));
        assert!(!entries.contains_key("A"));
        assert!(!entries.contains_key("B"));
        assert_eq!(
            entries.get("C").and_then(|record| record.fingerprint.as_deref()),
            Some("fp-c")
        );
        assert!(!prune_delay_entries(&mut entries, &current));
    }

    #[test]
    fn delay_state_cache_requires_matching_probe_url() {
        let current = HashMap::from([("A".to_string(), "fp-a".to_string())]);
        let persisted = HashMap::from([(
            "A".to_string(),
            DelayRecord {
                tested_at: 100,
                success_at: Some(100),
                fingerprint: Some("fp-a".to_string()),
                probe_url_fingerprint: Some(probe_url_fingerprint(
                    "http://www.gstatic.com/generate_204",
                )),
                delay: Some(120),
                alive: Some(true),
                loss_rate: None,
                jitter: None,
            },
        )]);
        assert_eq!(
            cached_delay_health(
                &persisted,
                &current,
                "A",
                130,
                600,
                &probe_url_fingerprint("http://www.gstatic.com/generate_204"),
            ),
            Some(true)
        );
        assert_eq!(
            cached_delay_health(
                &persisted,
                &current,
                "A",
                130,
                600,
                &probe_url_fingerprint("https://example.com/health"),
            ),
            None
        );
    }

    #[test]
    fn delay_state_accepts_legacy_and_fingerprinted_records() {
        let parsed =
            parse_delay_state(r#"{"A":123,"B":{"testedAt":456,"fingerprint":"fp"}}"#);
        assert_eq!(parsed.get("A").map(|record| record.tested_at), Some(123));
        assert!(parsed
            .get("A")
            .is_some_and(|record| record.fingerprint.is_none()));
        assert_eq!(parsed.get("B").map(|record| record.tested_at), Some(456));
        assert_eq!(
            parsed
                .get("B")
                .and_then(|record| record.fingerprint.as_deref()),
            Some("fp")
        );
    }

    #[test]
    fn delay_history_stats_and_ranges_are_consistent() {
        let points = vec![
            DelayHistoryPoint {
                at: 1,
                delay: Some(100),
                alive: true,
                loss_rate: None,
                jitter: None,
            },
            DelayHistoryPoint {
                at: 2,
                delay: None,
                alive: false,
                loss_rate: None,
                jitter: None,
            },
            DelayHistoryPoint {
                at: 3,
                delay: Some(200),
                alive: true,
                loss_rate: None,
                jitter: None,
            },
        ];
        let (current, average, p95, success_rate) = summarize_delay_history(&points);
        assert_eq!(current, Some(200));
        assert_eq!(average, Some(150));
        assert_eq!(p95, Some(200));
        assert_eq!(success_rate, Some(66.7));
        assert_eq!(
            DelayRange::parse("10min").expect("10min"),
            DelayRange::Minutes10
        );
        assert_eq!(
            DelayRange::parse("30min").expect("30min"),
            DelayRange::Minutes30
        );
        assert_eq!(DelayRange::parse("1h").expect("1h"), DelayRange::Hours1);
        assert_eq!(DelayRange::parse("3h").expect("3h"), DelayRange::Hours3);
        assert_eq!(DelayRange::parse("6h").expect("6h"), DelayRange::Hours6);
        assert!(DelayRange::parse("24h").is_err());
        assert!(DelayRange::parse("12h").is_err());
        assert!(DelayRange::parse("2h").is_err());
        assert_eq!(DelayRange::Hours6.next(), DelayRange::Minutes10);
        assert_eq!(DelayRange::Minutes10.previous(), DelayRange::Hours6);
    }

    #[test]
    fn delay_history_appends_and_reads_by_fingerprint() {
        let dir = std::env::temp_dir().join(format!(
            "vpn-cc-delay-history-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let now = chrono::Local::now().timestamp();
        let current = HashMap::from([("A".to_string(), "fp-a".to_string())]);
        let results = vec![TestResult {
            name: "A".to_string(),
            delay: Some(120),
            alive: true,
            loss_rate: Some(0.0),
            jitter: Some(0),
        }];
        append_delay_history(&dir, &current, &results, now - 60, "schedule")
            .expect("追加历史");
        append_delay_history(&dir, &current, &results, now - 30, "manual")
            .expect("追加历史");
        let points = read_delay_history_points(&dir, "A", "fp-a", DelayRange::Hours3);
        assert_eq!(points.len(), 2);
        assert_eq!(points.last().and_then(|point| point.delay), Some(120));
        assert!(read_delay_history_points(&dir, "A", "fp-other", DelayRange::Hours3)
            .is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn process_instances_reject_reused_pids_and_legacy_sessions() {
        let Some(current) = crate::daemon::process_start_key(std::process::id()) else {
            return;
        };
        assert!(MihomoCore::process_instance_matches(
            std::process::id(),
            Some(&current)
        ));
        assert!(!MihomoCore::process_instance_matches(
            std::process::id(),
            Some("stale")
        ));
        assert!(MihomoCore::process_instance_matches(
            std::process::id(),
            None
        ));
        assert!(!TrackedCoreProcess::new(std::process::id(), None).can_terminate());
        assert!(TrackedCoreProcess::legacy(std::process::id(), None).can_terminate());
        let old = TrackedCoreProcess::new(123, Some("old".to_string()));
        let reused = TrackedCoreProcess::new(123, Some("new".to_string()));
        assert!(MihomoCore::is_tracked_instance(
            &old,
            std::slice::from_ref(&old)
        ));
        assert!(!MihomoCore::is_tracked_instance(
            &reused,
            std::slice::from_ref(&old)
        ));
    }

    #[test]
    fn startup_lock_reclaims_stale_instances_and_rejects_live_owner() {
        let dir =
            std::env::temp_dir().join(format!("vpn-cc-core-startup-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let path = dir.join("session.lock");
        std::fs::write(&path, r#"{"pid":4294967295,"processStart":"dead"}"#)
            .expect("写入失效启动锁");
        let lock = StartupLock::acquire(&path).expect("失效启动锁应可接管");
        drop(lock);
        assert!(!path.exists());
        let pid = std::process::id();
        if let Some(current) = crate::daemon::process_start_key(pid) {
            std::fs::write(&path, format!(r#"{{"pid":{pid},"processStart":"stale"}}"#))
                .expect("写入被复用 PID 的旧启动锁");
            let lock = StartupLock::acquire(&path).expect("旧实例启动锁应可接管");
            drop(lock);
            assert!(!path.exists());
            std::fs::write(
                &path,
                format!(r#"{{"pid":{pid},"processStart":"{current}"}}"#),
            )
            .expect("写入当前实例启动锁");
            let conflict = StartupLock::acquire(&path).expect_err("当前实例应冲突");
            assert!(conflict.message.contains("正在启动核心"));
            let _ = std::fs::remove_file(&path);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn json_identity_accepts_live_unmanaged_owner() {
        let Some(process) = crate::daemon::test_support::spawn_unmanaged_process() else {
            return;
        };
        assert!(!crate::daemon::is_managed_process(process.pid));
        let dir =
            std::env::temp_dir().join(format!("vpn-cc-core-json-owner-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let lock_path = dir.join("session.lock");
        std::fs::write(
            &lock_path,
            serde_json::json!({
                "pid": process.pid,
                "processStart": process.process_start.clone(),
            })
            .to_string(),
        )
        .expect("写入非受管进程启动锁");
        let owner = parse_startup_lock_owner(&std::fs::read_to_string(&lock_path).unwrap())
            .expect("解析启动锁");
        assert!(startup_lock_owner_live(&lock_path, &owner));
        let conflict = StartupLock::acquire(&lock_path).expect_err("精确启动标识应拒绝第二实例");
        assert!(conflict.message.contains("正在启动核心"));
        std::fs::write(&lock_path, std::process::id().to_string()).expect("写入旧版启动锁");
        let legacy = parse_startup_lock_owner(&std::fs::read_to_string(&lock_path).unwrap())
            .expect("解析旧版启动锁");
        assert!(startup_lock_owner_live(&lock_path, &legacy));

        assert!(MihomoCore::owner_process_verified(
            process.pid,
            Some(&process.process_start)
        ));
        assert!(!MihomoCore::owner_process_verified(
            process.pid,
            Some("previous-instance")
        ));
        assert!(!MihomoCore::owner_process_verified(process.pid, None));

        let (core, core_dir) = test_core("json-session-owner");
        let session = Session {
            pid: 123,
            owner_pid: process.pid,
            owner_process_start: Some(process.process_start.clone()),
            mode: HOST_MODE_WEB.to_string(),
            controller_port: 9090,
            secret: "secret".to_string(),
            mixed_port: 7890,
            version: String::new(),
            exe: String::new(),
            core_kind: None,
            proxy_mode: None,
            capture_mode: None,
            process_start: None,
            starting: false,
        };
        assert_eq!(
            core.session_owner_start(&session).as_deref(),
            Some(process.process_start.as_str())
        );
        let mut stale = session.clone();
        stale.owner_process_start = Some("previous-instance".to_string());
        assert!(core.session_owner_start(&stale).is_none());
        let mut current_owner = session.clone();
        current_owner.owner_pid = std::process::id();
        current_owner.owner_process_start = crate::daemon::process_start_key(std::process::id());
        if current_owner.owner_process_start.is_some() {
            assert!(core.owner_alive(&current_owner));
        }
        let mut legacy = session;
        legacy.owner_process_start = None;
        assert!(core.session_owner_start(&legacy).is_none());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(core_dir);
    }

    #[test]
    fn startup_lock_has_a_single_concurrent_cross_thread_winner() {
        let dir =
            std::env::temp_dir().join(format!("vpn-cc-core-startup-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let path = dir.join("session.lock");
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let path = path.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    let lock = StartupLock::acquire(&path);
                    std::thread::sleep(Duration::from_millis(120));
                    lock
                })
            })
            .collect();
        let mut winners = Vec::new();
        for handle in handles {
            if let Ok(lock) = handle.join().expect("等待启动锁线程") {
                winners.push(lock);
            }
        }
        assert_eq!(winners.len(), 1, "并发启动只应有一个持有者");
        let raw = std::fs::read_to_string(&path).expect("读取启动锁");
        let owner = parse_startup_lock_owner(&raw).expect("启动锁应为 JSON");
        assert_eq!(owner.pid, std::process::id());
        drop(winners);
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn lifecycle_lock_waits_for_previous_owner() {
        let dir =
            std::env::temp_dir().join(format!("vpn-cc-core-lifecycle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let path = dir.join("core.lifecycle.lock");
        let first = StartupLock::acquire_wait(&path, Duration::from_millis(100))
            .await
            .expect("获取首个生命周期锁");
        let wait_path = path.clone();
        let waiter = tokio::spawn(async move {
            StartupLock::acquire_wait(&wait_path, Duration::from_secs(1)).await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiter.is_finished());
        drop(first);
        let second = waiter.await.expect("等待线程").expect("等待后获取锁");
        drop(second);
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_session_tracking_requires_verified_identity() {
        let (core, dir) = test_core("legacy-track");
        let session = Session {
            pid: 123,
            owner_pid: 456,
            owner_process_start: None,
            mode: HOST_MODE_WEB.to_string(),
            controller_port: 9090,
            secret: "secret".to_string(),
            mixed_port: 7890,
            version: String::new(),
            exe: String::new(),
            core_kind: None,
            proxy_mode: None,
            capture_mode: None,
            process_start: None,
            starting: false,
        };
        let unverified = core.tracked_from_session(&session);
        assert!(!unverified.can_terminate());
        assert!(!MihomoCore::tracked_matches_session(&unverified, &session));
        assert!(!MihomoCore::is_tracked_instance(
            &TrackedCoreProcess::new(123, Some("linux:123".to_string())),
            std::slice::from_ref(&unverified)
        ));
        if let Some(current) = crate::daemon::process_start_key(std::process::id()) {
            let mut live_session = session;
            live_session.pid = std::process::id();
            let verified = TrackedCoreProcess::legacy(std::process::id(), Some(current.clone()));
            assert!(verified.can_terminate());
            assert!(MihomoCore::tracked_matches_session(
                &verified,
                &live_session
            ));
            assert!(MihomoCore::is_tracked_instance(
                &TrackedCoreProcess::new(std::process::id(), Some(current)),
                std::slice::from_ref(&verified)
            ));
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn owner_identity_rejects_reused_vpn_cc_pids() {
        let Some(current) = crate::daemon::process_start_key(std::process::id()) else {
            #[cfg(target_os = "macos")]
            panic!("macOS 必须能够读取当前进程启动标识");
            #[cfg(not(target_os = "macos"))]
            return;
        };
        assert!(MihomoCore::owner_process_verified(
            std::process::id(),
            Some(&current)
        ));
        assert!(!MihomoCore::owner_process_verified(
            std::process::id(),
            Some("stale")
        ));
        assert!(!MihomoCore::owner_process_verified(
            std::process::id(),
            None
        ));
    }

    #[test]
    fn manual_start_resets_crash_counters_but_automatic_start_preserves_them() {
        let mut inner = CoreInner::default();
        inner.state = CoreState::Running;
        inner.busy = true;
        inner.crash_restarts = 4;
        inner.crash_window_start = Some(Instant::now());
        inner.crash_restart_gen = 3;
        MihomoCore::complete_start(&mut inner, 3, false).expect("自动启动完成");
        assert_eq!(inner.crash_restarts, 4);
        assert!(inner.crash_window_start.is_some());
        inner.busy = true;
        MihomoCore::complete_start(&mut inner, 3, true).expect("手动启动完成");
        assert_eq!(inner.crash_restarts, 0);
        assert!(inner.crash_window_start.is_none());
    }

    #[test]
    fn automatic_start_rejects_a_generation_cancelled_by_explicit_stop() {
        let mut inner = CoreInner::default();
        inner.crash_restart_gen = 4;
        assert!(MihomoCore::automatic_start_is_current(&inner, 4));
        inner.crash_restart_gen = 5;
        assert!(!MihomoCore::automatic_start_is_current(&inner, 4));
        inner.busy = true;
        assert!(!MihomoCore::automatic_start_is_current(&inner, 5));
    }

    #[test]
    fn explicit_stop_cancels_start_and_restart() {
        let mut inner = CoreInner::default();
        inner.state = CoreState::Starting;
        inner.busy = true;
        inner.crash_restart_gen = 4;
        inner.crash_restart_pending = true;
        MihomoCore::request_stop(&mut inner);
        assert_eq!(inner.state, CoreState::Stopping);
        assert_eq!(inner.crash_restart_gen, 5);
        assert!(!inner.crash_restart_pending);
    }

    #[test]
    fn singbox_tags_exclude_unsupported_nodes() {
        let mut settings = crate::store::Settings::default();
        for (name, kind) in [("DIRECT", "unsupported"), ("REJECT", "http")] {
            settings.proxies.push(crate::config::Proxy {
                name: name.to_string(),
                kind: kind.to_string(),
                server: "example.com".to_string(),
                port: 443,
                options: std::collections::BTreeMap::new(),
            });
        }
        let mihomo = MihomoCore::runtime_node_proxies(CoreKind::Mihomo, &settings);
        let singbox = MihomoCore::runtime_node_proxies(CoreKind::SingBox, &settings);
        assert_eq!(mihomo.len(), 2);
        assert_eq!(singbox.len(), 1);
        let tags = NodeTags::new(&singbox).expect("创建 sing-box tag");
        assert_eq!(tags.tag("DIRECT"), None);
        assert_eq!(tags.tag("REJECT"), Some("REJECT (2)"));
    }

    #[tokio::test]
    async fn stop_and_shutdown_wait_for_the_same_transition_lock() {
        let (core, dir) = test_core("transition");
        let transition = core.transition_lock.lock().await;
        let mut stop = Box::pin(core.stop());
        let mut shutdown = Box::pin(core.shutdown());
        assert!(tokio::time::timeout(Duration::from_millis(20), &mut stop)
            .await
            .is_err());
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut shutdown)
                .await
                .is_err()
        );
        drop(stop);
        drop(shutdown);
        drop(transition);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn restart_cannot_pass_a_concurrent_explicit_stop() {
        let (core, dir) = test_core("restart-transition");
        let transition = core.transition_lock.lock().await;
        let mut restart = Box::pin(core.restart());
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut restart)
                .await
                .is_err()
        );
        drop(restart);
        drop(transition);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn sums_xray_proxy_outbound_traffic_only() {
        let output = r#"{
            "stat": [
                {"name":"outbound>>>日本02>>>traffic>>>uplink","value":"100"},
                {"name":"outbound>>>日本02>>>traffic>>>downlink","value":200},
                {"name":"outbound>>>美国01>>>traffic>>>uplink","value":"50"},
                {"name":"outbound>>>美国01>>>traffic>>>downlink"},
                {"name":"outbound>>>DIRECT>>>traffic>>>uplink","value":"999"},
                {"name":"outbound>>>REJECT>>>traffic>>>uplink","value":"999"},
                {"name":"outbound>>>api>>>traffic>>>uplink","value":"999"},
                {"name":"outbound>>>DIRECT (2)>>>traffic>>>uplink","value":"25"},
                {"name":"inbound>>>http-in>>>traffic>>>uplink","value":"999"}
            ]
        }"#;
        let tags = HashSet::from([
            "日本02".to_string(),
            "美国01".to_string(),
            "DIRECT (2)".to_string(),
        ]);
        let (up, down) = parse_xray_stats_output_for(output, &tags).expect("解析 xray 统计");
        assert_eq!(up, 175);
        assert_eq!(down, 200);
    }

    #[test]
    fn xray_connections_are_explicitly_marked_as_history() {
        let mut connections = Connections::default();
        assert!(!connections.connection_history);
        let row = xray_access_row(
            1,
            access("from 127.0.0.1:63916 accepted http://example.com/ [http-in -> 日本02]"),
            "2026-12-19T03:24:03.000Z",
        )
        .expect("代理行");
        assert!(!row.active);
        connections.connections.push(row);
        connections.connection_history = true;
        let decoded: Connections =
            serde_json::from_value(serde_json::to_value(&connections).expect("序列化连接"))
                .expect("反序列化连接");
        assert!(decoded.connection_history);
        assert!(!decoded.connections[0].active);
    }

    #[test]
    fn runtime_node_tags_round_trip_reserved_names() {
        let proxies = vec![
            crate::config::Proxy {
                name: "DIRECT".to_string(),
                kind: "http".to_string(),
                server: "example.com".to_string(),
                port: 443,
                options: std::collections::BTreeMap::new(),
            },
            crate::config::Proxy {
                name: "REJECT".to_string(),
                kind: "http".to_string(),
                server: "example.com".to_string(),
                port: 443,
                options: std::collections::BTreeMap::new(),
            },
        ];
        let tags = NodeTags::new(&proxies).expect("创建运行时 tag");
        assert_eq!(tags.tag("DIRECT"), Some("DIRECT (2)"));
        assert_eq!(tags.tag("REJECT"), Some("REJECT (2)"));
        assert_eq!(tags.resolve("DIRECT (2)"), Some("DIRECT (2)".to_string()));
        assert_eq!(node_name_from_runtime(&tags, "DIRECT (2)"), "DIRECT");
        assert_eq!(node_name_from_runtime(&tags, "unknown"), "unknown");
    }

    #[test]
    fn restart_rejects_busy_transitions_but_allows_stopped() {
        for state in [CoreState::Starting, CoreState::Stopping] {
            let mut inner = CoreInner::default();
            inner.state = state;
            assert!(MihomoCore::ensure_restart_ready(&inner).is_err());
        }
        let mut inner = CoreInner::default();
        inner.busy = true;
        assert!(MihomoCore::ensure_restart_ready(&inner).is_err());
        inner.busy = false;
        inner.state = CoreState::Stopped;
        assert!(MihomoCore::ensure_restart_ready(&inner).is_ok());
        inner.state = CoreState::Running;
        assert!(MihomoCore::ensure_restart_ready(&inner).is_ok());
    }

    #[test]
    fn stale_exit_cannot_claim_a_new_core_generation() {
        let mut inner = CoreInner::default();
        inner.pid = Some(123);
        inner.crash_restart_gen = 2;
        assert!(MihomoCore::exit_is_current(&inner, 123, 2));
        assert!(!MihomoCore::exit_is_current(&inner, 123, 1));
        assert!(!MihomoCore::exit_is_current(&inner, 124, 2));
        inner.state = CoreState::Stopping;
        assert!(MihomoCore::exit_is_current(&inner, 123, 1));
        inner.state = CoreState::Running;
        assert!(!MihomoCore::exit_is_current(&inner, 123, 1));
    }

    #[test]
    fn parses_core_versions_by_kind() {
        assert_eq!(
            parse_core_version("Mihomo Meta v1.19.34 darwin arm64 with go1.26.11").as_deref(),
            Some("1.19.34")
        );
        assert_eq!(
            parse_core_version("Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6").as_deref(),
            Some("26.11.9")
        );
        assert_eq!(
            parse_core_version("sing-box version 1.14.10").as_deref(),
            Some("1.14.10")
        );
        assert_eq!(parse_core_version(""), None);
        assert_eq!(parse_core_version("no digits here"), None);
    }

    #[tokio::test]
    async fn probes_version_from_executable() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-probe-{}-version", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let script = dir.join("fake-core");
        std::fs::write(
            &script,
            "#!/bin/sh
echo 'sing-box version 9.9.9'\n",
        )
        .expect("写入脚本");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755));
        }
        #[cfg(unix)]
        {
            let probed = probe_version(CoreKind::SingBox, &script).await;
            assert_eq!(probed.as_deref(), Some("9.9.9"));
        }
        assert!(probe_version(CoreKind::Mihomo, &dir.join("missing"))
            .await
            .is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalizes_proxy_chains_to_final_exit_node() {
        let proxies = vec![crate::config::Proxy {
            name: "宝贝云".to_string(),
            kind: "http".to_string(),
            server: "example.com".to_string(),
            port: 443,
            options: std::collections::BTreeMap::new(),
        }];
        let tags = NodeTags::new(&proxies).expect("创建节点 tag");
        let mut mihomo = row("mihomo", "2026-12-29T00:00:00Z");
        mihomo.chains = vec![
            "剩余流量：553.14 GB".to_string(),
            "自动选择".to_string(),
            "宝贝云".to_string(),
        ];
        normalize_connection_row(&mut mihomo, Some(&tags));
        assert_eq!(mihomo.chains, vec!["宝贝云".to_string()]);
        assert_eq!(
            mihomo.raw_chains,
            vec![
                "剩余流量：553.14 GB".to_string(),
                "自动选择".to_string(),
                "宝贝云".to_string()
            ]
        );

        let mut mihomo_leaf_first = row("mihomo-leaf", "2026-12-29T00:00:00Z");
        mihomo_leaf_first.chains = vec![
            "宝贝云".to_string(),
            "自动选择".to_string(),
            "剩余流量：553.14 GB".to_string(),
        ];
        normalize_connection_row(&mut mihomo_leaf_first, Some(&tags));
        assert_eq!(mihomo_leaf_first.chains, vec!["宝贝云".to_string()]);

        let mut singbox = row("singbox", "2026-12-29T00:00:00Z");
        singbox.chains = vec!["宝贝云".to_string(), "PROXY".to_string()];
        normalize_connection_row(&mut singbox, Some(&tags));
        assert_eq!(singbox.chains, vec!["宝贝云".to_string()]);

        let mut xray = row("xray", "2026-12-29T00:00:00Z");
        xray.chains = vec!["宝贝云".to_string()];
        normalize_connection_row(&mut xray, Some(&tags));
        assert_eq!(xray.chains, vec!["宝贝云".to_string()]);

        let mut direct = row("direct", "2026-12-29T00:00:00Z");
        direct.chains = vec!["DIRECT".to_string()];
        normalize_connection_row(&mut direct, Some(&tags));
        assert_eq!(direct.chains, vec!["DIRECT".to_string()]);
    }

    #[test]
    fn extracts_connection_match_rules() {
        let (mihomo, _) = connection_row(&serde_json::json!({
            "id": "mihomo-1",
            "metadata": { "host": "www.google.com", "destinationPort": 443 },
            "chains": ["日本02", "PROXY"],
            "rule": "DomainSuffix",
            "rulePayload": "google.com"
        }));
        assert_eq!(
            mihomo.rule.as_deref(),
            Some("DOMAIN-SUFFIX,google.com,PROXY")
        );

        let (fallback, _) = connection_row(&serde_json::json!({
            "id": "mihomo-2",
            "chains": ["DIRECT"],
            "rule": "Match",
            "rulePayload": ""
        }));
        assert_eq!(fallback.rule.as_deref(), Some("MATCH,DIRECT"));

        let (singbox, _) = connection_row(&serde_json::json!({
            "id": "singbox-1",
            "chains": ["日本02", "PROXY"],
            "rule": "domain_suffix: example.com => PROXY",
            "rulePayload": ""
        }));
        assert_eq!(
            singbox.rule.as_deref(),
            Some("DOMAIN-SUFFIX,example.com,PROXY")
        );

        let (singbox_final, _) = connection_row(&serde_json::json!({
            "id": "singbox-2",
            "chains": ["DIRECT"],
            "rule": "final",
            "rulePayload": ""
        }));
        assert_eq!(singbox_final.rule.as_deref(), Some("MATCH,DIRECT"));

        let (missing, _) = connection_row(&serde_json::json!({
            "id": "xray-1",
            "chains": ["DIRECT"]
        }));
        assert_eq!(missing.rule, None);
    }

    #[test]
    fn extracts_connection_process_names() {
        let (mihomo, _) = connection_row(&serde_json::json!({
            "id": "mihomo-process",
            "metadata": { "process": "  chrome  " }
        }));
        assert_eq!(mihomo.process, "chrome");

        let (with_owner_suffix, _) = connection_row(&serde_json::json!({
            "id": "singbox-process-1",
            "metadata": {
                "processPath": "/Applications/Google Chrome Helper (Renderer) (1000)",
                "sourcePort": "52051"
            }
        }));
        assert_eq!(
            with_owner_suffix.process,
            "Google Chrome Helper (Renderer)"
        );

        let (uid_only, source_port) = connection_row(&serde_json::json!({
            "id": "singbox-process-2",
            "metadata": { "processPath": "1000", "sourcePort": 52052 }
        }));
        assert_eq!(uid_only.process, UNKNOWN_PROCESS);
        assert_eq!(source_port, Some(52052));

        let (empty, source_port) = connection_row(&serde_json::json!({
            "id": "singbox-process-3",
            "metadata": { "processPath": "  ", "sourcePort": "52053" }
        }));
        assert_eq!(empty.process, UNKNOWN_PROCESS);
        assert_eq!(source_port, Some(52053));
    }

    #[test]
    fn builds_xray_connection_rows() {
        let direct = xray_access_row(
            1,
            access("from 127.0.0.1:63916 accepted http://www.baidu.com/ [http-in -> DIRECT]"),
            "2026-12-19T03:24:03.000Z",
        )
        .expect("直连行");
        assert_eq!(direct.id, "xray-1");
        assert_eq!(direct.host, "www.baidu.com");
        assert_eq!(direct.port, "80");
        assert_eq!(direct.network, "tcp");
        assert_eq!(direct.chains, vec!["DIRECT".to_string()]);
        assert_eq!(direct.process, UNKNOWN_PROCESS);
        assert_eq!(direct.rule, None);

        let proxied = xray_access_row(
            2,
            access("from 127.0.0.1:63929 accepted //www.google.com:443 [http-in -> 日本02]"),
            "2026-12-19T03:24:05.000Z",
        )
        .expect("代理行");
        assert_eq!(proxied.host, "www.google.com");
        assert_eq!(proxied.port, "443");
        assert_eq!(proxied.chains, vec!["日本02".to_string()]);

        assert!(
            xray_access_row(
                3,
                access("from 127.0.0.1:1 accepted //ads.example.com:443 [http-in -> REJECT]"),
                "2026-12-19T03:24:06.000Z",
            )
            .is_none(),
            "被拦截的连接不进入连接列表"
        );
    }

    fn row(id: &str, start: &str) -> ConnectionRow {
        ConnectionRow {
            id: id.to_string(),
            network: "tcp".to_string(),
            host: "example.com".to_string(),
            port: "443".to_string(),
            process: UNKNOWN_PROCESS.to_string(),
            chains: Vec::new(),
            raw_chains: Vec::new(),
            rule: None,
            upload: 0,
            download: 0,
            start: start.to_string(),
            active: true,
        }
    }

    #[test]
    fn session_round_trip_preserves_runtime_identity() {
        let session = Session {
            pid: 123,
            owner_pid: 456,
            owner_process_start: Some("linux:456".to_string()),
            mode: HOST_MODE_WEB.to_string(),
            controller_port: 9090,
            secret: "secret".to_string(),
            mixed_port: 7890,
            version: "1.0".to_string(),
            exe: "/tmp/mihomo".to_string(),
            core_kind: Some(CoreKind::Xray),
            proxy_mode: Some(ProxyMode::Rule),
            capture_mode: None,
            process_start: Some("linux:123".to_string()),
            starting: false,
        };
        let encoded = serde_json::to_string(&session).expect("序列化会话");
        let decoded: Session = serde_json::from_str(&encoded).expect("反序列化会话");
        assert_eq!(decoded.core_kind, Some(CoreKind::Xray));
        assert_eq!(decoded.proxy_mode, Some(ProxyMode::Rule));
        assert_eq!(decoded.process_start.as_deref(), Some("linux:123"));
        assert_eq!(decoded.owner_process_start.as_deref(), Some("linux:456"));
        assert_eq!(decoded.mixed_port, 7890);
    }

    #[test]
    fn sorts_connections_by_start_desc() {
        let mut rows = vec![
            row("a", "2026-12-19T03:08:56.000Z"),
            row("b", "2026-12-19T03:34:27.000Z"),
            row("c", ""),
            row("d", "2026-12-19T03:26:48.000Z"),
        ];
        sort_connections(&mut rows);
        assert_eq!(
            rows.iter().map(|item| item.id.as_str()).collect::<Vec<_>>(),
            vec!["b", "d", "a", "c"],
            "连接列表应按开始时间倒序，缺少开始时间的排最后"
        );
    }

    #[test]
    fn parses_macos_utun_indices() {
        let used = parse_utun_indices("lo0 en0 utun0 utun9 utun10 utun11 utunx");
        assert_eq!(used.len(), 4);
        assert!(used.contains(&0));
        assert!(used.contains(&9));
        assert!(used.contains(&10));
        assert!(used.contains(&11));
    }

    #[test]
    fn restores_log_chain_from_persisted_file() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-log-parse-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let path = dir.join("core.log");
        let content = concat!(
            "2026-12-30T13:07:26.000+08:00\tinfo\t[TCP] 127.0.0.1:1 --> example.com:443 match Match using DIRECT\n",
            "2026-12-30T13:07:27.000+08:00\tinfo\t[UDP] mihomo --> 8.8.8.8:53 match IPCIDR(8.8.8.8/32) using PROXY[节点]\n",
            "2026-12-30T13:07:28.000+08:00\tinfo\t[TCP] 127.0.0.1:2 --> ads.example.com:443 match Match using REJECT\n"
        );
        std::fs::write(&path, content).expect("写入日志");
        let entries = parse_log_entries(&path, 10, 1);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].chain, None);
        assert_eq!(entries[1].chain.as_deref(), Some("PROXY"));
        assert_eq!(entries[2].chain.as_deref(), Some("DIRECT"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_probe_response_status_and_request_path() {
        assert_eq!(
            parse_http_status_code(b"HTTP/1.1 204 No Content\r\nServer: test"),
            Some(204)
        );
        assert_eq!(parse_http_status_code(b"HTTP/1.1 200 OK"), Some(200));
        assert_eq!(parse_http_status_code(b"NOT HTTP 200"), None);
        let url = url::Url::parse("http://www.gstatic.com/generate_204?x=1").expect("URL");
        assert_eq!(probe_request_path(&url), "/generate_204?x=1");
        let url = url::Url::parse("http://example.com").expect("URL");
        assert_eq!(probe_request_path(&url), "/");
        let (authority, host_header) =
            probe_authority(&url::Url::parse("https://example.com/probe").expect("URL"))
                .expect("authority");
        assert_eq!(authority, "example.com:443");
        assert_eq!(host_header, "example.com");
    }
}
