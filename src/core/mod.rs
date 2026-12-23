pub mod api;
pub mod geo;
pub mod kind;
pub use kind::CoreKind;
pub mod logparse;
pub mod proc;
pub mod process;
pub mod traffic;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, oneshot, watch};

use crate::config::mihomo::{write_mihomo_config, ConfigOptions};
use crate::config::singbox::{write_singbox_config, SingBoxOptions};
use crate::config::xray::{write_xray_config, XrayOptions};
use crate::config::{is_geoip_rule, is_geosite_rule, public_proxy, ProxyMode, PublicNode};
use crate::error::{AppError, AppResult};
use crate::paths;
use crate::redact::{redact, truncate_chars};
use crate::store::{lock_store, now_iso, Store};
use crate::system_proxy::{
    process_is_running, process_matches, process_name, terminate_process, Platform,
    SystemProxyManager, SystemProxyStatus,
};

use api::Controller;

const MAX_LOGS: usize = 200;
const MAX_LOG_FILE_BYTES: u64 = 512 * 1024;
const PROBE_URL: &str = "http://www.gstatic.com/generate_204";
const XRAY_PROBE_BATCH: usize = 64;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
static PROBE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
const LOG_MESSAGE_LIMIT: usize = 600;
const READY_TIMEOUT_SECONDS: u64 = 30;
const MAX_CONNECTIONS: usize = 150;
const UNKNOWN_PROCESS: &str = "未知进程";
const TEST_CONCURRENCY: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CoreState {
    Stopped,
    Starting,
    Running,
    Stopping,
}

impl CoreState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Stopped => "未运行",
            Self::Starting => "启动中",
            Self::Running => "运行中",
            Self::Stopping => "停止中",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CoreStatus {
    pub state: CoreState,
    pub running: bool,
    pub busy: bool,
    pub pid: Option<u32>,
    pub version: String,
    pub last_error: String,
    pub mixed_port: u16,
    pub proxy_address: String,
    pub proxy_mode: ProxyMode,
    pub system_proxy: SystemProxyStatus,
    pub restart_pending: bool,
    pub crash_restarts: u32,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub timestamp: String,
    pub level: String,
    pub message: String,
    pub chain: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionRow {
    pub id: String,
    pub network: String,
    pub host: String,
    pub port: String,
    pub process: String,
    pub chains: Vec<String>,
    pub upload: u64,
    pub download: u64,
    pub start: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Connections {
    pub connections: Vec<ConnectionRow>,
    pub upload_total: u64,
    pub download_total: u64,
    pub bytes_known: bool,
}

impl Default for Connections {
    fn default() -> Self {
        Self {
            connections: Vec::new(),
            upload_total: 0,
            download_total: 0,
            bytes_known: true,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestResult {
    pub name: String,
    pub delay: Option<u32>,
    pub alive: bool,
}

#[derive(Clone, Debug)]
pub enum CoreEvent {
    Status(CoreStatus),
    Traffic { up: u64, down: u64 },
    Nodes(Vec<PublicNode>),
    Log(LogEntry),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Session {
    pid: u32,
    #[serde(default)]
    owner_pid: u32,
    #[serde(default)]
    mode: String,
    controller_port: u16,
    secret: String,
    mixed_port: u16,
    #[serde(default)]
    version: String,
}

pub const HOST_MODE_START: &str = "cli";
pub const HOST_MODE_DAEMON: &str = "daemon";
pub const HOST_MODE_WEB: &str = "web";

struct CoreInner {
    state: CoreState,
    busy: bool,
    pid: Option<u32>,
    secret: String,
    version: String,
    last_error: String,
    delays: HashMap<String, (Option<u32>, bool)>,
    kill_tx: Option<oneshot::Sender<()>>,
    traffic_cancel: Option<watch::Sender<bool>>,
    proxy_seen: HashMap<String, (u64, u64)>,
    proxy_upload_total: u64,
    proxy_download_total: u64,
    xray_conns: VecDeque<XrayConn>,
    xray_seq: u64,
    xray_upload_total: u64,
    xray_download_total: u64,
    host_mode: String,
    crash_restarts: u32,
    crash_window_start: Option<Instant>,
    crash_restart_gen: u64,
    crash_restart_pending: bool,
}

struct XrayConn {
    at: Instant,
    row: ConnectionRow,
    source_port: Option<u16>,
}

impl Default for CoreInner {
    fn default() -> Self {
        Self {
            state: CoreState::Stopped,
            busy: false,
            pid: None,
            secret: String::new(),
            version: String::new(),
            last_error: String::new(),
            delays: HashMap::new(),
            kill_tx: None,
            traffic_cancel: None,
            proxy_seen: HashMap::new(),
            proxy_upload_total: 0,
            proxy_download_total: 0,
            xray_conns: VecDeque::new(),
            xray_seq: 0,
            xray_upload_total: 0,
            xray_download_total: 0,
            host_mode: "tui".to_string(),
            crash_restarts: 0,
            crash_window_start: None,
            crash_restart_gen: 0,
            crash_restart_pending: false,
        }
    }
}

pub struct CoreOptions {
    pub core_path: Option<PathBuf>,
    pub controller_port: u16,
}

pub struct MihomoCore {
    store: Arc<Mutex<Store>>,
    inner: Mutex<CoreInner>,
    logs: Mutex<VecDeque<LogEntry>>,
    system_proxy: SystemProxyManager,
    events: broadcast::Sender<CoreEvent>,
    controller_port: u16,
    runtime_dir: PathBuf,
    session_path: PathBuf,
    core_path: Option<PathBuf>,
    http: reqwest::Client,
}

impl MihomoCore {
    pub fn new(store: Arc<Mutex<Store>>, options: CoreOptions) -> Arc<Self> {
        let (events, _) = broadcast::channel(256);
        let runtime_dir = paths::runtime_dir();
        let session_path = runtime_dir.join("session.json");
        let http = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Arc::new(Self {
            store,
            inner: Mutex::new(CoreInner::default()),
            logs: Mutex::new(VecDeque::new()),
            system_proxy: SystemProxyManager::new(Platform::current(), paths::backup_path()),
            events,
            controller_port: options.controller_port,
            runtime_dir,
            session_path,
            core_path: options.core_path,
            http,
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

    pub fn core_kind(&self) -> CoreKind {
        let store = lock_store(&self.store);
        store.settings().core_type
    }

    pub fn store(&self) -> Arc<Mutex<Store>> {
        self.store.clone()
    }

    pub async fn detect_version(self: &Arc<Self>) -> Option<String> {
        let kind = self.core_kind();
        let executable = self.resolve_core_path().ok()?;
        probe_version(kind, &executable).await
    }
    pub fn resolve_core_path(&self) -> AppResult<PathBuf> {
        let kind = self.core_kind();
        let mut candidates = Vec::new();
        if let Some(path) = &self.core_path {
            candidates.push(path.clone());
        }
        candidates.extend(paths::core_candidates(kind));
        for candidate in candidates {
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
        Err(paths::core_missing_message(kind))
    }

    pub fn status(&self) -> CoreStatus {
        let quick_state = self.lock().state;
        let live = if quick_state == CoreState::Stopped && self.session_path.is_file() {
            self.live_session()
        } else {
            None
        };
        let (state, busy, pid, version, last_error, mixed_port, proxy_mode, restart_pending, crash_restarts) = {
            let inner = self.lock();
            let store = lock_store(&self.store);
            let settings = store.settings();
            let state = if live.is_some() {
                CoreState::Running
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
            (
                state,
                inner.busy,
                pid,
                version,
                inner.last_error.clone(),
                settings.mixed_port,
                settings.proxy_mode,
                inner.crash_restart_pending,
                inner.crash_restarts,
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
            system_proxy: self.system_proxy.status(),
            restart_pending,
            crash_restarts,
        }
    }

    fn emit_status(&self) {
        let _ = self.events.send(CoreEvent::Status(self.status()));
    }

    pub fn add_log(&self, message: &str, level: &str) {
        self.push_log(LogEntry {
            timestamp: now_iso(),
            level: level.to_string(),
            message: truncate_chars(&redact(message), LOG_MESSAGE_LIMIT),
            chain: None,
        });
    }

    pub fn add_process_log(&self, line: &str, stream_level: &str) {
        let parsed = logparse::parse_line(line, stream_level);
        if parsed.message.starts_with("from ") {
            if let Some(access) = logparse::parse_xray_access(&parsed.message) {
                if self.is_xray_internal_access(&access) {
                    return;
                }
            }
            self.record_xray_access(&parsed.message, &parsed.timestamp);
        }
        self.push_log(LogEntry {
            timestamp: parsed.timestamp,
            level: parsed.level,
            message: truncate_chars(&redact(&parsed.message), LOG_MESSAGE_LIMIT),
            chain: parsed.chain.map(|chain| chain.to_string()),
        });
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
        if access.outbound.trim().eq_ignore_ascii_case("api") {
            return true;
        }
        let local_host = matches!(
            access.host.trim_matches(|ch| ch == '[' || ch == ']'),
            "127.0.0.1" | "localhost" | "::1"
        );
        local_host && access.port.trim() == self.controller_port.to_string()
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
        let mut inner = self.lock();
        inner.xray_seq += 1;
        let Some(row) = xray_access_row(inner.xray_seq, access, timestamp) else {
            return;
        };
        inner.xray_conns.push_front(XrayConn {
            at: Instant::now(),
            row,
            source_port,
        });
        let now = Instant::now();
        while inner.xray_conns.len() > MAX_CONNECTIONS
            || inner
                .xray_conns
                .back()
                .is_some_and(|conn| now.duration_since(conn.at) > ttl)
        {
            inner.xray_conns.pop_back();
        }
    }

    fn push_log(&self, entry: LogEntry) {
        {
            let mut logs = self
                .logs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            logs.push_front(entry.clone());
            while logs.len() > MAX_LOGS {
                logs.pop_back();
            }
        }
        self.append_log_file(&entry);
        let _ = self.events.send(CoreEvent::Log(entry));
    }

    pub fn logs(&self) -> Vec<LogEntry> {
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

    fn append_log_file(&self, entry: &LogEntry) {
        use std::io::Write;
        let path = self.logs_file_path();
        if let Ok(meta) = std::fs::metadata(&path) {
            if meta.len() > MAX_LOG_FILE_BYTES {
                let rotated = path.with_extension("log.1");
                let _ = std::fs::remove_file(&rotated);
                let _ = std::fs::rename(&path, &rotated);
            }
        }
        let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        else {
            return;
        };
        let fresh = file
            .metadata()
            .map(|meta| meta.len() == 0)
            .unwrap_or(true);
        if fresh {
            crate::config::mihomo::restrict_file(&path);
        }
        let line = format!("{}\t{}\t{}\n", entry.timestamp, entry.level, entry.message);
        let _ = file.write_all(line.as_bytes());
    }

    pub fn tail_log_file(&self, limit: usize) -> Vec<LogEntry> {
        let Ok(content) = std::fs::read_to_string(self.logs_file_path()) else {
            return Vec::new();
        };
        let mut entries: Vec<LogEntry> = content
            .lines()
            .filter_map(|line| {
                let mut parts = line.splitn(3, '\t');
                let timestamp = parts.next()?.to_string();
                let level = parts.next()?.to_string();
                let message = parts.next()?.to_string();
                Some(LogEntry {
                    timestamp,
                    level,
                    message,
                    chain: None,
                })
            })
            .collect();
        entries.reverse();
        entries.truncate(limit);
        entries
    }

    fn write_session(&self, session: &Session) {
        if let Err(error) = crate::store::atomic_write_json(&self.session_path, session) {
            self.add_log(&format!("会话文件写入失败：{}", error.message), "warn");
        }
    }

    fn read_session(&self) -> Option<Session> {
        let content = std::fs::read_to_string(&self.session_path).ok()?;
        serde_json::from_str(&content).ok()
    }

    fn remove_session(&self) {
        let _ = std::fs::remove_file(&self.session_path);
    }

    fn remove_session_if_pid(&self, pid: Option<u32>) {
        if let Some(pid) = pid {
            if let Some(session) = self.read_session() {
                if session.pid != pid {
                    return;
                }
            }
        }
        self.remove_session();
    }

    fn live_session(&self) -> Option<Session> {
        self.live_session_for(self.core_kind())
    }

    fn live_session_for(&self, kind: CoreKind) -> Option<Session> {
        let session = self.read_session()?;
        if session.pid == std::process::id() {
            return None;
        }
        if !process_matches(session.pid, &self.core_process_names_for(kind)) {
            return None;
        }
        Some(session)
    }

    fn owner_alive(session: &Session) -> bool {
        session.owner_pid != 0
            && session.owner_pid != std::process::id()
            && process_is_running(session.owner_pid)
    }

    pub fn historical_pid(&self) -> Option<u32> {
        self.live_session()
            .filter(|session| !Self::owner_alive(session))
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
        known
            .into_iter()
            .map(|path| paths::canonical_path(&path))
            .collect()
    }

    pub fn is_running(&self) -> bool {
        self.lock().state == CoreState::Running || self.live_session().is_some()
    }

    pub fn owns_core_process(&self) -> bool {
        self.lock().pid.is_some()
    }

    pub fn external_running(&self) -> bool {
        self.lock().pid.is_none() && self.live_session().is_some()
    }

    pub fn hosted_by_daemon(&self) -> bool {
        self.live_session()
            .is_some_and(|session| session.mode == HOST_MODE_DAEMON)
    }

    pub fn attach_live_monitor(&self) -> bool {
        if self.core_kind() == CoreKind::Xray {
            return false;
        }
        if !self.external_running() {
            return false;
        }
        self.cancel_traffic();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        self.lock().traffic_cancel = Some(cancel_tx);
        traffic::spawn_session(
            self.session_path.clone(),
            self.controller_port,
            self.events.clone(),
            cancel_rx,
        );
        true
    }

    fn foreign_owner(&self) -> Option<u32> {
        if self.lock().pid.is_some() {
            return None;
        }
        let session = self.live_session()?;
        if !matches!(session.mode.as_str(), HOST_MODE_START | HOST_MODE_DAEMON) {
            return None;
        }
        let owner = session.owner_pid;
        if owner == 0 || owner == std::process::id() {
            return None;
        }
        crate::daemon::is_managed_process(owner).then_some(owner)
    }

    pub fn set_host_mode(&self, mode: &str) {
        self.lock().host_mode = mode.to_string();
    }

    fn controller(&self) -> AppResult<Controller> {
        let secret = {
            let inner = self.lock();
            inner.secret.clone()
        };
        let secret = if secret.is_empty() {
            self.read_session()
                .map(|session| session.secret)
                .unwrap_or_default()
        } else {
            secret
        };
        if secret.is_empty() {
            return Err(AppError::conflict("请先启动本地代理"));
        }
        Ok(Controller::with_client(
            self.controller_port,
            &secret,
            self.http.clone(),
        ))
    }

    async fn ensure_running(&self) -> AppResult<()> {
        if self.is_running() {
            return Ok(());
        }
        if self.core_kind() == CoreKind::Xray {
            return Err(AppError::conflict("请先启动本地代理"));
        }
        let controller = self.controller()?;
        controller
            .get("/version", Duration::from_millis(800))
            .await
            .map(|_| ())
            .map_err(|_| AppError::conflict("请先启动本地代理"))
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
        {
            let mut inner = self.lock();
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
        }
        self.emit_status();
        match self.start_inner().await {
            Ok(()) => {
                self.lock().busy = false;
                self.emit_status();
                Ok(())
            }
            Err(error) => {
                let had_child = {
                    let mut inner = self.lock();
                    inner.last_error = error.message.clone();
                    inner.kill_tx.is_some() || inner.pid.is_some()
                };
                self.add_log(&format!("启动失败：{}", error.message), "error");
                if had_child {
                    self.stop_child().await;
                }
                {
                    let mut inner = self.lock();
                    inner.state = CoreState::Stopped;
                    inner.busy = false;
                }
                self.emit_status();
                Err(error)
            }
        }
    }

    async fn start_inner(self: &Arc<Self>) -> AppResult<()> {
        let kind = self.core_kind();
        if let Some(session) = self.live_session() {
            if Self::owner_alive(&session) {
                return Err(AppError::conflict(format!(
                    "另一个 vpn-cc 进程（PID {}）正在运行核心；请先停止该进程或执行 vpn-cc stop",
                    session.owner_pid
                )));
            }
        }
        if let Some(pid) = self.historical_pid() {
            self.add_log(
                &format!("检测到历史启动的核心（PID {pid}），先停止后重启"),
                "info",
            );
            self.stop_child().await;
            if let Err(error) = self.system_proxy.disable().await {
                self.add_log(&format!("系统代理还原失败：{}", error.message), "error");
            }
        }
        let (proxies, selected, mode, rules, mixed_port) = {
            let store = lock_store(&self.store);
            let settings = store.settings();
            (
                settings.proxies.clone(),
                settings.selected_node.clone(),
                settings.proxy_mode,
                settings.rules.clone(),
                settings.mixed_port,
            )
        };
        let (dns, block_ads, ipv6, lan_share) = {
            let store = lock_store(&self.store);
            let settings = store.settings();
            (
                settings.dns.clone(),
                settings.block_ads,
                settings.ipv6,
                settings.lan_share,
            )
        };
        if proxies.is_empty() {
            return Err(AppError::conflict("请先导入订阅，再启动代理"));
        }
        crate::config::check_dns_for(kind, &dns)?;
        let executable = self.resolve_core_path()?;
        assert_port_free(mixed_port)?;
        assert_port_free(self.controller_port)?;
        let xray_socks_port = if kind == CoreKind::Xray {
            next_free_port(mixed_port)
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
        let geo_status = geo::status(&self.runtime_dir);
        let rules = crate::config::effective_rules(&rules, block_ads);
        if kind == CoreKind::Mihomo && !geo_status.ready() {
            if !geo_status.geosite {
                let skipped = rules.iter().filter(|rule| is_geosite_rule(rule)).count();
                if skipped > 0 {
                    self.add_log(
                        &format!(
                            "GeoSite.dat 未就绪，本次启动临时忽略 {skipped} 条 GEOSITE 规则（执行 vpn-cc geo install 安装）"
                        ),
                        "warn",
                    );
                }
            }
            if !geo_status.mmdb {
                let skipped = rules.iter().filter(|rule| is_geoip_rule(rule)).count();
                if skipped > 0 {
                    self.add_log(
                        &format!(
                            "Country.mmdb 未就绪，本次启动临时忽略 {skipped} 条 GEOIP 规则（执行 vpn-cc geo install 安装）"
                        ),
                        "warn",
                    );
                }
            }
        }
        let mut xray_assets: Option<PathBuf> = None;
        if kind == CoreKind::Xray && mode == ProxyMode::Rule {
            if geo::xray_assets_ready(&self.runtime_dir) {
                match geo::prepare_xray_assets(&self.runtime_dir, self).await {
                    Ok(dir) => xray_assets = Some(dir),
                    Err(error) => {
                        let geosite_skipped =
                            rules.iter().filter(|rule| is_geosite_rule(rule)).count();
                        let geoip_skipped = rules.iter().filter(|rule| is_geoip_rule(rule)).count();
                        self.add_log(
                            &format!(
                                "xray Geo 数据准备失败：{}；本次启动临时忽略 {geosite_skipped} 条 GEOSITE 与 {geoip_skipped} 条 GEOIP 规则",
                                error.message
                            ),
                            "warn",
                        );
                    }
                }
            } else {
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
                self.add_log(
                    "xray Geo 数据缺失，已在后台下载；本次启动暂时忽略 GEOSITE / GEOIP 规则",
                    "warn",
                );
            }
        }
        let xray_ready = xray_assets.is_some();
        if mode == ProxyMode::Rule {
            let issues = crate::config::check_rules(kind, &rules);
            if !issues.is_empty() {
                let list = issues
                    .iter()
                    .map(|issue| format!("{}×{}（{}）", issue.kind, issue.count, issue.reason))
                    .collect::<Vec<_>>()
                    .join("、");
                self.add_log(&format!("{} 规则提示：{list}", kind.label()), "warn");
            }
        }
        let singbox_schema = if kind == CoreKind::SingBox {
            let version = probe_version(CoreKind::SingBox, &executable).await;
            crate::config::singbox::SingBoxSchema::from_version(version.as_deref())?
        } else {
            crate::config::singbox::SingBoxSchema::V14
        };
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
                    geoip_ready: geo_status.mmdb,
                    dns: dns.clone(),
                    ipv6,
                    sniffer: true,
                    lan_share,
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
                    rules,
                    selected_node: selected.clone(),
                    geosite_ready: xray_ready,
                    geoip_ready: xray_ready,
                    dns: dns.clone(),
                    lan_share,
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
                    dns: dns.clone(),
                    schema: singbox_schema,
                    lan_share,
                },
            )?,
        };
        {
            let mut inner = self.lock();
            inner.secret = secret.clone();
            inner.version.clear();
        }
        if kind == CoreKind::Xray {
            if let Some(version) = probe_version(CoreKind::Xray, &executable).await {
                self.lock().version = version;
            }
        }
        let child = process::spawn_core(
            &executable,
            &self.runtime_dir,
            &config_path,
            kind,
            self.clone(),
            xray_assets.as_deref(),
        )?;
        let pid = child.id().unwrap_or(0);
        let (kill_tx, kill_rx) = oneshot::channel::<()>();
        {
            let mut inner = self.lock();
            inner.pid = Some(pid);
            inner.kill_tx = Some(kill_tx);
            inner.xray_conns.clear();
            inner.xray_upload_total = 0;
            inner.xray_download_total = 0;
        }
        let (host_mode, version) = {
            let inner = self.lock();
            (inner.host_mode.clone(), inner.version.clone())
        };
        self.write_session(&Session {
            pid,
            owner_pid: std::process::id(),
            mode: host_mode,
            controller_port: self.controller_port,
            secret: secret.clone(),
            mixed_port,
            version,
        });
        self.add_log(&format!("正在启动 {} 核心", kind.display_name()), "info");
        let core = self.clone();
        tokio::spawn(async move { core.watch_child(child, kill_rx).await });
        if kind == CoreKind::Mihomo && !geo_status.ready() {
            geo::spawn_prepare(&self.runtime_dir, self.clone());
        }
        self.wait_until_ready(kind, mixed_port).await?;
        let (version, host_mode) = {
            let mut inner = self.lock();
            inner.state = CoreState::Running;
            inner.proxy_seen.clear();
            inner.proxy_upload_total = 0;
            inner.proxy_download_total = 0;
            (inner.version.clone(), inner.host_mode.clone())
        };
        self.write_session(&Session {
            pid,
            owner_pid: std::process::id(),
            mode: host_mode,
            controller_port: self.controller_port,
            secret: secret.clone(),
            mixed_port,
            version: version.clone(),
        });
        self.add_log(
            &format!(
                "{} {version} 已启动，本地代理监听 {mixed_port} 端口",
                kind.display_name()
            ),
            "info",
        );
        if kind == CoreKind::Mihomo && !selected.is_empty() {
            let _ = self.select_node(&selected, false).await;
        }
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
                    "系统代理未接管（不影响代理运行）：{}；可手动把 HTTP/SOCKS 代理指向 127.0.0.1:{mixed_port}",
                    error.message
                ),
                "warn",
            ),
        }
        if kind == CoreKind::Xray {
            self.start_xray_stats(executable);
        } else {
            self.start_traffic(&secret);
        }
        self.emit_status();
        Ok(())
    }

    async fn watch_child(
        self: Arc<Self>,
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
        self.handle_exit(code).await;
    }

    async fn wait_until_ready(&self, kind: CoreKind, mixed_port: u16) -> AppResult<()> {
        let deadline = Instant::now() + Duration::from_secs(READY_TIMEOUT_SECONDS);
        while Instant::now() < deadline {
            {
                let inner = self.lock();
                if inner.pid.is_none() || inner.state == CoreState::Stopped {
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

    async fn handle_exit(self: &Arc<Self>, code: i32) {
        let (was_running, unexpected, exited_pid, crash_generation);
        {
            let mut inner = self.lock();
            exited_pid = inner.pid.take();
            inner.kill_tx = None;
            if let Some(cancel) = inner.traffic_cancel.take() {
                let _ = cancel.send(true);
            }
            was_running = inner.state == CoreState::Running;
            unexpected = !matches!(inner.state, CoreState::Stopping | CoreState::Stopped);
            inner.state = CoreState::Stopped;
            if unexpected {
                inner.crash_restart_gen = inner.crash_restart_gen.wrapping_add(1);
            }
            crash_generation = inner.crash_restart_gen;
            if unexpected && code != 0 {
                inner.last_error = format!("核心意外退出（代码 {code}）");
            }
        }
        self.remove_session_if_pid(exited_pid);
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
                self.core_kind().display_name()
            ),
            if unexpected { "warn" } else { "info" },
        );
        self.emit_status();
        if unexpected {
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
                if inner.state != CoreState::Stopped || inner.busy || inner.pid.is_some() {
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
                        "核心连续异常退出，已停止自动重启；请检查日志后手动启动",
                        "error",
                    );
                    this.emit_status();
                    return;
                }
                inner.crash_restarts += 1;
                inner.crash_restart_pending = true;
                inner.crash_restarts.min(5)
            };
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
            let should_start = {
                let mut inner = this.lock();
                let allowed = inner.crash_restart_gen == generation
                    && inner.state == CoreState::Stopped
                    && !inner.busy
                    && inner.pid.is_none();
                if inner.crash_restart_gen == generation {
                    inner.crash_restart_pending = false;
                }
                allowed
            };
            if should_start {
                if let Err(error) = this.start().await {
                    this.add_log(&format!("自动重启核心失败：{}", error.message), "error");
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

    fn tracked_core_pids(&self) -> Vec<u32> {
        let mut pids = Vec::new();
        if let Some(pid) = self.lock().pid {
            pids.push(pid);
        }
        if let Some(session) = self.read_session() {
            if session.pid != std::process::id() {
                pids.push(session.pid);
            }
        }
        if let Some(info) = crate::daemon::live_info(&paths::daemon_path()) {
            if let Some(pid) = info.core_pid {
                pids.push(pid);
            }
        }
        pids.retain(|pid| *pid != 0 && *pid != std::process::id());
        pids.sort_unstable();
        pids.dedup();
        pids
    }

    fn core_process_alive(&self, pid: u32) -> bool {
        if !process_name(pid).is_some_and(|name| self.is_core_process_name(&name)) {
            return false;
        }
        cfg!(windows) || process_is_running(pid)
    }

    async fn port_core_owners(&self, port: u16) -> Vec<u32> {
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
            if !process_name(pid).is_some_and(|name| self.is_core_process_name(&name)) {
                continue;
            }
            match crate::system_proxy::process_path(pid) {
                Some(exe) => {
                    let exe = paths::canonical_path(&exe);
                    if !known.contains(&exe) {
                        continue;
                    }
                }
                None => continue,
            }
            owners.push(pid);
        }
        owners.sort_unstable();
        owners.dedup();
        owners
    }

    async fn release_proxy_port(&self, tracked: &[u32]) -> AppResult<()> {
        let port = {
            let store = lock_store(&self.store);
            store.settings().mixed_port
        };
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            let mut lingering: Vec<u32> = tracked
                .iter()
                .copied()
                .filter(|pid| self.core_process_alive(*pid))
                .collect();
            let mut owners = self.port_core_owners(port).await;
            lingering.append(&mut owners);
            lingering.sort_unstable();
            lingering.dedup();
            if lingering.is_empty() {
                if TcpListener::bind(("127.0.0.1", port)).is_ok() {
                    return Ok(());
                }
                if Instant::now() >= deadline {
                    return Err(AppError::internal(format!(
                        "监听端口 {port} 仍被占用，未能确认核心进程已释放端口"
                    )));
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
                continue;
            }
            for pid in &lingering {
                terminate_core(*pid).await;
            }
            if Instant::now() >= deadline {
                let list = lingering
                    .iter()
                    .map(|pid| pid.to_string())
                    .collect::<Vec<_>>()
                    .join("、");
                return Err(AppError::internal(format!(
                    "监听端口 {port} 仍被核心进程占用（PID {list}）"
                )));
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }

    pub async fn stop(self: &Arc<Self>) -> AppResult<()> {
        let foreign = self.foreign_owner().or_else(|| {
            if self.lock().pid.is_some() {
                return None;
            }
            let info = crate::daemon::live_info(&paths::daemon_path())?;
            (info.pid != std::process::id()).then_some(info.pid)
        });
        if let Some(owner) = foreign {
            return self.stop_foreign(owner).await;
        }
        {
            let mut inner = self.lock();
            if inner.busy {
                return Err(AppError::conflict("核心正忙，请稍后重试"));
            }
            inner.busy = true;
            inner.crash_restart_gen = inner.crash_restart_gen.wrapping_add(1);
            inner.crash_restart_pending = false;
            if inner.pid.is_some() {
                inner.state = CoreState::Stopping;
            }
        }
        let tracked = self.tracked_core_pids();
        self.emit_status();
        self.stop_child().await;
        let release = self.release_proxy_port(&tracked).await;
        self.lock().last_error.clear();
        if let Err(error) = self.system_proxy.disable().await {
            let message = format!("系统代理还原失败：{}", error.message);
            self.lock().last_error = message.clone();
            self.add_log(&message, "error");
        }
        {
            let mut inner = self.lock();
            inner.state = CoreState::Stopped;
            inner.busy = false;
            if let Err(error) = &release {
                inner.last_error = error.message.clone();
            }
        }
        if let Err(error) = release {
            self.add_log(&error.message, "error");
            self.emit_status();
            return Err(error);
        }
        self.add_log("本地代理已停止，系统代理已还原为原设置", "info");
        self.emit_status();
        Ok(())
    }

    async fn stop_foreign(self: &Arc<Self>, owner: u32) -> AppResult<()> {
        let tracked = self.tracked_core_pids();
        let request = paths::stop_request_path();
        crate::daemon::write_request(&request, owner)?;
        let mut graceful = crate::daemon::wait_exit(owner, crate::daemon::STOP_TIMEOUT).await;
        if !graceful {
            for pid in &tracked {
                if self.core_process_alive(*pid) {
                    terminate_core(*pid).await;
                }
            }
            terminate_core(owner).await;
            graceful = crate::daemon::wait_exit(owner, crate::daemon::FORCE_WAIT).await;
        }
        crate::daemon::clear_request(&request);
        let release = self.release_proxy_port(&tracked).await;
        if let Err(error) = self.system_proxy.recover().await {
            let message = format!("系统代理还原失败：{}", error.message);
            self.lock().last_error = message.clone();
            self.add_log(&message, "error");
        }
        if release.is_ok() && !crate::daemon::is_managed_process(owner) {
            self.remove_session();
        }
        {
            let mut inner = self.lock();
            inner.state = CoreState::Stopped;
            inner.pid = None;
            inner.busy = false;
            if let Err(error) = &release {
                inner.last_error = error.message.clone();
            }
        }
        if let Err(error) = release {
            self.add_log(&error.message, "error");
            self.emit_status();
            return Err(error);
        }
        let message = if graceful {
            "本地代理已停止，系统代理已还原为原设置"
        } else {
            "托管进程未响应，已强制停止并还原系统代理"
        };
        self.add_log(message, "info");
        self.emit_status();
        Ok(())
    }

    async fn stop_child(&self) {
        let (kill_tx, pid) = {
            let mut inner = self.lock();
            if let Some(cancel) = inner.traffic_cancel.take() {
                let _ = cancel.send(true);
            }
            (inner.kill_tx.take(), inner.pid)
        };
        if let Some(kill_tx) = kill_tx {
            let _ = kill_tx.send(());
            let mut exited = false;
            for _ in 0..45 {
                if self.lock().pid.is_none() {
                    exited = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            if !exited {
                if let Some(pid) = pid {
                    terminate_core(pid).await;
                    for _ in 0..30 {
                        if self.lock().pid.is_none() {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        } else if pid.is_none() {
            if let Some(session) = self.live_session() {
                terminate_core(session.pid).await;
                for _ in 0..30 {
                    if !process_is_running(session.pid) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
        self.remove_session_if_pid(pid);
    }

    pub async fn restart(self: &Arc<Self>) -> AppResult<()> {
        if !self.is_running() {
            return Ok(());
        }
        if let Some(owner) = self.foreign_owner() {
            return self.request_reload(owner).await;
        }
        self.stop().await?;
        self.start().await?;
        Ok(())
    }

    async fn request_reload(self: &Arc<Self>, owner: u32) -> AppResult<()> {
        let before = self.read_session().map(|session| session.pid);
        let request = paths::reload_request_path();
        crate::daemon::write_request(&request, owner)?;
        let deadline = Instant::now() + crate::daemon::RELOAD_TIMEOUT;
        while Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let current = self.read_session().map(|session| session.pid);
            if current.is_some() && current != before {
                crate::daemon::clear_request(&request);
                return Ok(());
            }
            if !crate::daemon::is_managed_process(owner) {
                break;
            }
        }
        crate::daemon::clear_request(&request);
        Err(AppError::conflict(format!(
            "后台托管进程在 {} 秒内未完成重载；可执行 vpn-cc stop 后重新启动",
            crate::daemon::RELOAD_TIMEOUT.as_secs()
        )))
    }

    pub async fn shutdown(self: &Arc<Self>) -> AppResult<()> {
        if self.foreign_owner().is_some() {
            self.cancel_traffic();
            return Ok(());
        }
        self.stop().await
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

    pub async fn set_rules(self: &Arc<Self>, raw: &[String]) -> AppResult<Vec<String>> {
        let rules = {
            let mut store = lock_store(&self.store);
            store.set_rules(raw)?
        };
        self.add_log(&format!("分流规则已更新，共 {} 条", rules.len()), "info");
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
            &format!("分流规则已重置为默认，共 {} 条", rules.len()),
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

    pub async fn list_nodes(&self) -> Vec<PublicNode> {
        let (proxies, selected_node) = {
            let store = lock_store(&self.store);
            (
                store.settings().proxies.clone(),
                store.settings().selected_node.clone(),
            )
        };
        let mut nodes: Vec<PublicNode> = proxies
            .iter()
            .map(|proxy| public_proxy(proxy, &selected_node))
            .collect();
        let running = self.is_running();
        if running && self.core_kind() != CoreKind::Xray {
            if let Ok(controller) = self.controller() {
                if let Ok(data) = controller.get("/proxies", Duration::from_secs(6)).await {
                    let selected_now = data
                        .get("proxies")
                        .and_then(|groups| groups.get("PROXY"))
                        .and_then(|group| group.get("now"))
                        .and_then(|value| value.as_str())
                        .unwrap_or("")
                        .to_string();
                    let mut delays: Vec<(String, (Option<u32>, bool))> = Vec::new();
                    for node in nodes.iter_mut() {
                        if let Some(current) = data
                            .get("proxies")
                            .and_then(|groups| groups.get(node.name.as_str()))
                        {
                            if let Some(latest) = current
                                .get("history")
                                .and_then(|history| history.as_array())
                                .and_then(|history| history.last())
                            {
                                let delay = latest
                                    .get("delay")
                                    .and_then(|value| value.as_u64())
                                    .unwrap_or(0)
                                    as u32;
                                delays.push((
                                    node.name.clone(),
                                    ((delay > 0).then_some(delay), delay > 0),
                                ));
                            }
                        }
                        node.selected = node.name == selected_now;
                    }
                    let mut inner = self.lock();
                    for (name, record) in delays {
                        inner.delays.insert(name, record);
                    }
                }
            }
        }
        {
            let inner = self.lock();
            for node in nodes.iter_mut() {
                if let Some((delay, alive)) = inner.delays.get(&node.name) {
                    node.delay = *delay;
                    node.alive = Some(*alive);
                }
            }
        }
        nodes
    }

    pub async fn select_node(self: &Arc<Self>, name: &str, persist: bool) -> AppResult<()> {
        self.ensure_node(name)?;
        let mut restart_needed = false;
        if self.is_running() {
            if self.core_kind() == CoreKind::Xray {
                restart_needed = true;
            } else {
                let controller = self.controller()?;
                controller
                    .put(
                        "/proxies/PROXY",
                        serde_json::json!({ "name": name }),
                        Duration::from_secs(6),
                    )
                    .await?;
            }
        }
        if persist {
            {
                let mut store = lock_store(&self.store);
                store.set_selected_node(name)?;
            }
            self.add_log(&format!("已切换节点：{name}"), "info");
        }
        if restart_needed {
            if let Err(error) = Box::pin(self.restart()).await {
                return Err(AppError::conflict(format!(
                    "节点已保存，但核心重启失败：{}",
                    error.message
                )));
            }
        }
        let nodes = self.list_nodes().await;
        let _ = self.events.send(CoreEvent::Nodes(nodes));
        Ok(())
    }

    pub async fn test_node(&self, name: &str) -> AppResult<TestResult> {
        self.ensure_running().await?;
        self.test_node_ready(name).await
    }

    async fn test_node_ready(&self, name: &str) -> AppResult<TestResult> {
        self.ensure_node(name)?;
        if self.core_kind() == CoreKind::Xray {
            let results = self.probe_xray_nodes(&[name.to_string()]).await?;
            return match results.into_iter().next() {
                Some(result) if result.alive => Ok(result),
                _ => Err(AppError::bad_gateway("节点连接超时")),
            };
        }
        let controller = self.controller()?;
        let encoded: String = url::form_urlencoded::byte_serialize(name.as_bytes()).collect();
        let path = format!(
            "/proxies/{encoded}/delay?timeout=5000&url=http://www.gstatic.com/generate_204"
        );
        match controller.get(&path, Duration::from_secs(7)).await {
            Ok(value) => {
                let delay = value
                    .get("delay")
                    .and_then(|item| item.as_u64())
                    .unwrap_or(0) as u32;
                self.lock()
                    .delays
                    .insert(name.to_string(), (Some(delay), true));
                Ok(TestResult {
                    name: name.to_string(),
                    delay: Some(delay),
                    alive: true,
                })
            }
            Err(_) => {
                self.lock().delays.insert(name.to_string(), (None, false));
                Err(AppError::bad_gateway("节点连接超时"))
            }
        }
    }

    pub async fn test_all(self: &Arc<Self>) -> AppResult<Vec<TestResult>> {
        self.ensure_running().await?;
        let names: Vec<String> = {
            let store = lock_store(&self.store);
            store
                .settings()
                .proxies
                .iter()
                .map(|proxy| proxy.name.clone())
                .collect()
        };
        let results: Vec<TestResult> = if self.core_kind() == CoreKind::Xray {
            self.probe_xray_nodes(&names).await?
        } else {
            let stream = futures_util::stream::iter(names.into_iter().map(|name| {
                let core = self.clone();
                async move {
                    match core.test_node_ready(&name).await {
                        Ok(result) => result,
                        Err(_) => TestResult {
                            name,
                            delay: None,
                            alive: false,
                        },
                    }
                }
            }))
            .buffer_unordered(TEST_CONCURRENCY);
            stream.collect().await
        };
        let nodes = self.list_nodes().await;
        let _ = self.events.send(CoreEvent::Nodes(nodes));
        Ok(results)
    }

    pub fn clear_delays(&self) {
        self.lock().delays.clear();
    }

    async fn probe_xray_nodes(&self, names: &[String]) -> AppResult<Vec<TestResult>> {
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
        let mut results: Vec<TestResult> = Vec::with_capacity(proxies.len());
        let mut pending: Vec<crate::config::Proxy> = Vec::new();
        for proxy in proxies {
            if crate::config::xray::supports_proxy(&proxy) {
                pending.push(proxy);
            } else {
                self.lock().delays.insert(proxy.name.clone(), (None, false));
                results.push(TestResult {
                    name: proxy.name,
                    delay: None,
                    alive: false,
                });
            }
        }
        let mut index = 0usize;
        while index < pending.len() {
            let end = (index + XRAY_PROBE_BATCH).min(pending.len());
            let batch: Vec<crate::config::Proxy> = pending[index..end].to_vec();
            index = end;
            let values = match self.xray_probe_batch(&executable, &batch).await {
                Ok(values) => values,
                Err(error) => {
                    self.add_log(&format!("xray 端到端测速不可用：{}", error.message), "warn");
                    for proxy in pending[index - batch.len()..].iter() {
                        self.lock().delays.insert(proxy.name.clone(), (None, false));
                        results.push(TestResult {
                            name: proxy.name.clone(),
                            delay: None,
                            alive: false,
                        });
                    }
                    break;
                }
            };
            for (proxy, delay) in batch.iter().zip(values) {
                self.lock()
                    .delays
                    .insert(proxy.name.clone(), (delay, delay.is_some()));
                results.push(TestResult {
                    name: proxy.name.clone(),
                    delay,
                    alive: delay.is_some(),
                });
            }
        }
        Ok(results)
    }

    async fn xray_probe_batch(
        &self,
        executable: &Path,
        proxies: &[crate::config::Proxy],
    ) -> AppResult<Vec<Option<u32>>> {
        let ports = allocate_ports(proxies.len())?;
        let config = crate::config::xray::build_probe_config(proxies, &ports)?;
        let content = serde_json::to_string_pretty(&config)
            .map_err(|error| AppError::internal(format!("测速配置序列化失败：{error}")))?;
        let config_path = self.runtime_dir.join(format!(
            "config-xray-probe-{}-{}.json",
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
        #[cfg(windows)]
        {
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                let _ = std::fs::remove_file(&config_path);
                return Err(AppError::internal(format!(
                    "xray 测速实例启动失败：{error}"
                )));
            }
        };
        let mut instance = ProbeInstance { child, config_path };
        if !wait_all_ready(&ports, Duration::from_secs(6)).await {
            let _ = instance.child.start_kill();
            let _ = instance.child.wait().await;
            return Err(AppError::internal(
                "xray 测速实例未能在超时前就绪".to_string(),
            ));
        }
        let mut values: Vec<Option<u32>> = vec![None; proxies.len()];
        let targets: Vec<(usize, u16)> = ports.iter().enumerate().map(|(i, p)| (i, *p)).collect();
        let probes =
            futures_util::stream::iter(targets.into_iter().map(|(index, port)| async move {
                let delay = probe_through_proxy(port, Duration::from_secs(5)).await.ok();
                (index, delay)
            }))
            .buffer_unordered(TEST_CONCURRENCY);
        let collected: Vec<(usize, Option<u32>)> = probes.collect().await;
        for (index, delay) in collected {
            if let Some(slot) = values.get_mut(index) {
                *slot = delay;
            }
        }
        let _ = instance.child.start_kill();
        let _ = instance.child.wait().await;
        Ok(values)
    }

    async fn xray_connections(&self) -> Connections {
        let ttl = self.xray_conn_ttl();
        let now = Instant::now();
        let (mut rows, pending, upload_total, download_total) = {
            let inner = self.lock();
            let rows: Vec<ConnectionRow> = inner
                .xray_conns
                .iter()
                .filter(|conn| now.duration_since(conn.at) <= ttl)
                .map(|conn| conn.row.clone())
                .collect();
            let pending: Vec<(usize, u16)> = inner
                .xray_conns
                .iter()
                .filter(|conn| now.duration_since(conn.at) <= ttl)
                .enumerate()
                .filter_map(|(index, conn)| {
                    if conn.row.process == UNKNOWN_PROCESS {
                        conn.source_port.map(|port| (index, port))
                    } else {
                        None
                    }
                })
                .collect();
            (
                rows,
                pending,
                inner.xray_upload_total,
                inner.xray_download_total,
            )
        };
        if !pending.is_empty() {
            let ports: Vec<u16> = pending.iter().map(|(_, port)| *port).collect();
            let resolved = tokio::task::spawn_blocking(move || proc::resolve(&ports))
                .await
                .unwrap_or_default();
            for (index, port) in pending {
                if let Some(name) = resolved.get(&port) {
                    if let Some(row) = rows.get_mut(index) {
                        row.process = name.clone();
                    }
                }
            }
        }
        sort_connections(&mut rows);
        Connections {
            connections: rows,
            upload_total,
            download_total,
            bytes_known: false,
        }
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
        let mut rows: Vec<ConnectionRow> = Vec::new();
        let mut pending: Vec<(usize, u16)> = Vec::new();
        if let Some(items) = data.get("connections").and_then(|value| value.as_array()) {
            for item in items {
                let (row, source_port) = connection_row(item);
                if let Some(port) = source_port {
                    pending.push((rows.len(), port));
                }
                rows.push(row);
            }
        }
        if !pending.is_empty() {
            let ports: Vec<u16> = pending.iter().map(|(_, port)| *port).collect();
            let resolved = tokio::task::spawn_blocking(move || proc::resolve(&ports))
                .await
                .unwrap_or_default();
            for (index, port) in pending {
                if let Some(name) = resolved.get(&port) {
                    rows[index].process = name.clone();
                }
            }
        }
        let (upload_total, download_total) = {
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
        };
        sort_connections(&mut rows);
        let connections = rows.into_iter().take(MAX_CONNECTIONS).collect();
        Connections {
            connections,
            upload_total,
            download_total,
            bytes_known: true,
        }
    }

    fn start_xray_stats(self: &Arc<Self>, executable: PathBuf) {
        self.cancel_traffic();
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        self.lock().traffic_cancel = Some(cancel_tx);
        let core = self.clone();
        let port = self.controller_port;
        tokio::spawn(async move {
            let mut previous: Option<(u64, u64, Instant)> = None;
            loop {
                if *cancel_rx.borrow() {
                    break;
                }
                if let Some((up, down)) = query_xray_stats(&executable, port).await {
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
                    {
                        let mut inner = core.lock();
                        inner.xray_upload_total = up;
                        inner.xray_download_total = down;
                    }
                    let _ = core.events.send(CoreEvent::Traffic {
                        up: rate_up,
                        down: rate_down,
                    });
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
    }

    fn start_traffic(&self, secret: &str) {
        self.cancel_traffic();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        self.lock().traffic_cancel = Some(cancel_tx);
        traffic::spawn(
            self.controller_port,
            secret.to_string(),
            self.events.clone(),
            cancel_rx,
        );
    }

    fn cancel_traffic(&self) {
        if let Some(cancel) = self.lock().traffic_cancel.take() {
            let _ = cancel.send(true);
        }
    }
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

async fn terminate_core(pid: u32) {
    let _ = tokio::task::spawn_blocking(move || terminate_process(pid)).await;
}

pub async fn probe_version(kind: CoreKind, executable: &std::path::Path) -> Option<String> {
    let arg = match kind {
        CoreKind::Mihomo => "-v",
        CoreKind::Xray | CoreKind::SingBox => "version",
    };
    let mut command = tokio::process::Command::new(executable);
    command.arg(arg);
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

fn via_proxy(chains: &[String]) -> bool {
    !chains.is_empty()
        && !chains.iter().any(|name| {
            matches!(
                name.as_str(),
                "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE"
            )
        })
}

fn sort_connections(rows: &mut [ConnectionRow]) {
    rows.sort_by(|left, right| right.start.cmp(&left.start));
}

fn xray_access_row(
    seq: u64,
    access: logparse::XrayAccess,
    timestamp: &str,
) -> Option<ConnectionRow> {
    let outbound = access.outbound.trim();
    let chains = match logparse::classify_outbound(outbound) {
        None => return None,
        Some("DIRECT") => vec!["DIRECT".to_string()],
        Some(_) => vec![outbound.to_string()],
    };
    Some(ConnectionRow {
        id: format!("xray-{seq}"),
        network: access.network,
        host: access.host,
        port: access.port,
        process: UNKNOWN_PROCESS.to_string(),
        chains,
        upload: 0,
        download: 0,
        start: timestamp.to_string(),
    })
}

fn connection_row(item: &serde_json::Value) -> (ConnectionRow, Option<u16>) {
    let metadata = item.get("metadata");
    let text = |key: &str| {
        metadata
            .and_then(|value| value.get(key))
            .and_then(|value| value.as_str())
            .map(|value| value.to_string())
    };
    let network = text("network")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "TCP".to_string());
    let host = text("host")
        .filter(|value| !value.is_empty())
        .or_else(|| text("destinationIP").filter(|value| !value.is_empty()))
        .unwrap_or_else(|| "未知目标".to_string());
    let port = metadata
        .and_then(|value| value.get("destinationPort"))
        .map(|value| match value {
            serde_json::Value::String(text) => text.clone(),
            serde_json::Value::Number(number) => number.to_string(),
            _ => String::new(),
        })
        .unwrap_or_default();
    let (process, unresolved) = {
        let process = text("process").unwrap_or_default();
        if !process.is_empty() {
            (process, false)
        } else {
            let process_path = text("processPath").unwrap_or_default();
            if process_path.is_empty() {
                (UNKNOWN_PROCESS.to_string(), true)
            } else {
                (
                    process_path
                        .rsplit(['/', '\\'])
                        .next()
                        .unwrap_or(&process_path)
                        .to_string(),
                    false,
                )
            }
        }
    };
    let source_port = if unresolved {
        metadata
            .and_then(|value| value.get("sourcePort"))
            .and_then(|value| match value {
                serde_json::Value::Number(number) => number.as_u64(),
                serde_json::Value::String(text) => text.parse::<u64>().ok(),
                _ => None,
            })
            .and_then(|port| u16::try_from(port).ok())
    } else {
        None
    };
    let chains = item
        .get("chains")
        .and_then(|value| value.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|value| value.as_str().map(|text| text.to_string()))
                .collect()
        })
        .unwrap_or_default();
    (
        ConnectionRow {
            id: item
                .get("id")
                .and_then(|value| value.as_str())
                .unwrap_or("")
                .to_string(),
            network,
            host,
            port,
            process,
            chains,
            upload: item
                .get("upload")
                .and_then(|value| value.as_u64())
                .unwrap_or(0),
            download: item
                .get("download")
                .and_then(|value| value.as_u64())
                .unwrap_or(0),
            start: item
                .get("start")
                .and_then(|value| value.as_str())
                .unwrap_or("")
                .to_string(),
        },
        source_port,
    )
}

async fn query_xray_stats(executable: &Path, port: u16) -> Option<(u64, u64)> {
    let mut command = tokio::process::Command::new(executable);
    command
        .args([
            "api",
            "statsquery",
            &format!("--server=127.0.0.1:{port}"),
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let output = tokio::time::timeout(Duration::from_secs(4), command.output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_xray_stats_output(&String::from_utf8_lossy(&output.stdout))
}

fn parse_xray_stats_output(output: &str) -> Option<(u64, u64)> {
    let value: serde_json::Value = serde_json::from_str(output.trim()).ok()?;
    let items = value.get("stat")?.as_array()?;
    let mut up = 0u64;
    let mut down = 0u64;
    let mut found = false;
    for item in items {
        let Some(name) = item.get("name").and_then(|name| name.as_str()) else {
            continue;
        };
        if !name.starts_with("inbound>>>") || name.starts_with("inbound>>>api>>>") {
            continue;
        }
        let amount = match item.get("value") {
            Some(serde_json::Value::String(text)) => text.trim().parse::<u64>().unwrap_or(0),
            Some(serde_json::Value::Number(number)) => number.as_u64().unwrap_or(0),
            _ => 0,
        };
        if name.ends_with(">>>uplink") {
            up = up.saturating_add(amount);
            found = true;
        } else if name.ends_with(">>>downlink") {
            down = down.saturating_add(amount);
            found = true;
        }
    }
    found.then_some((up, down))
}

fn assert_port_free(port: u16) -> AppResult<()> {
    match TcpListener::bind(("127.0.0.1", port)) {
        Ok(listener) => {
            drop(listener);
            Ok(())
        }
        Err(_) => Err(AppError::conflict(format!(
            "本机端口 {port} 已被占用；请关闭占用程序后重试"
        ))),
    }
}

fn next_free_port(base: u16) -> Option<u16> {
    (1..=5)
        .filter_map(|offset| base.checked_add(offset))
        .find(|port| TcpListener::bind(("127.0.0.1", *port)).is_ok())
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
}

impl Drop for ProbeInstance {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        let _ = std::fs::remove_file(&self.config_path);
    }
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

async fn probe_through_proxy(port: u16, timeout: Duration) -> AppResult<u32> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let started = Instant::now();
    let deadline = tokio::time::Instant::now() + timeout;
    let mut stream = tokio::time::timeout_at(
        deadline,
        tokio::net::TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .map_err(|_| AppError::gateway_timeout("节点探测超时"))?
    .map_err(|error| AppError::bad_gateway(format!("节点探测失败：{error}")))?;
    let request = format!(
        "GET {PROBE_URL} HTTP/1.1\r\nHost: www.gstatic.com\r\nUser-Agent: vpn-cc-probe\r\nAccept: */*\r\nProxy-Connection: close\r\nConnection: close\r\n\r\n"
    );
    tokio::time::timeout_at(deadline, stream.write_all(request.as_bytes()))
        .await
        .map_err(|_| AppError::gateway_timeout("节点探测超时"))?
        .map_err(|error| AppError::bad_gateway(format!("节点探测失败：{error}")))?;
    let mut buffer = vec![0u8; 512];
    let mut filled = 0usize;
    loop {
        let read = tokio::time::timeout_at(deadline, stream.read(&mut buffer[filled..]))
            .await
            .map_err(|_| AppError::gateway_timeout("节点探测超时"))?
            .map_err(|error| AppError::bad_gateway(format!("节点探测失败：{error}")))?;
        if read == 0 {
            break;
        }
        filled += read;
        if buffer[..filled]
            .windows(4)
            .any(|window| window == b"\r\n\r\n")
        {
            break;
        }
        if filled >= buffer.len() {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buffer[..filled]);
    let succeeded = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .is_some_and(|code| (200..300).contains(&code));
    if !succeeded {
        return Err(AppError::bad_gateway("节点未返回有效响应"));
    }
    Ok((started.elapsed().as_millis().min(u32::MAX as u128) as u32).max(1))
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

    #[test]
    fn sums_xray_stats_inbound_traffic_only() {
        let output = r#"{
            "stat": [
                {"name":"inbound>>>http-in>>>traffic>>>uplink","value":"100"},
                {"name":"inbound>>>http-in>>>traffic>>>downlink","value":200},
                {"name":"inbound>>>socks-in>>>traffic>>>uplink","value":"50"},
                {"name":"inbound>>>socks-in>>>traffic>>>downlink"},
                {"name":"inbound>>>api>>>traffic>>>uplink","value":"999"},
                {"name":"outbound>>>direct>>>traffic>>>uplink","value":"888"}
            ]
        }"#;
        let (up, down) = parse_xray_stats_output(output).expect("解析 xray 统计");
        assert_eq!(up, 150);
        assert_eq!(down, 200);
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
            upload: 0,
            download: 0,
            start: start.to_string(),
        }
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
}
