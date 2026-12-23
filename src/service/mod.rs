use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::AsyncReadExt;
use tokio::sync::{broadcast, mpsc, OwnedMutexGuard};

use crate::config::{DnsOptions, ProxyMode, PublicNode, SkippedNode};
use crate::core::geo;
use crate::core::{
    Connections, CoreEvent, CoreKind, CoreStatus, LogEntry, MihomoCore,
};
use crate::daemon;
use crate::error::{AppError, AppResult};
use crate::install::{self, MirrorMode};
use crate::paths;
use crate::store::{lock_store, Store};

const TRAFFIC_HISTORY: usize = 120;
const MAX_LOGS: usize = 200;

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficPoint {
    pub at: String,
    pub down: u64,
    pub up: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficSnapshot {
    pub down: u64,
    pub up: u64,
    pub history: Vec<TrafficPoint>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoFileDto {
    pub name: String,
    pub ready: bool,
    pub bytes: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoDto {
    pub dir: String,
    pub ready: bool,
    pub geosite: bool,
    pub mmdb: bool,
    pub files: Vec<GeoFileDto>,
    pub hint: Option<String>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformDto {
    pub platform: String,
    pub cpu: String,
    pub memory: String,
    pub detected_at: String,
}

impl Default for PlatformDto {
    fn default() -> Self {
        Self {
            platform: "—".to_string(),
            cpu: "—".to_string(),
            memory: "—".to_string(),
            detected_at: "—".to_string(),
        }
    }
}

impl From<crate::platform_info::PlatformInfo> for PlatformDto {
    fn from(info: crate::platform_info::PlatformInfo) -> Self {
        Self {
            platform: info.platform,
            cpu: info.cpu,
            memory: info.memory,
            detected_at: info.detected_at,
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LanDto {
    pub addresses: Vec<String>,
    pub firewall: String,
    pub firewall_label: String,
}

impl Default for LanDto {
    fn default() -> Self {
        Self {
            addresses: Vec::new(),
            firewall: "unknown".to_string(),
            firewall_label: "未知".to_string(),
        }
    }
}

impl From<crate::lan::LanSnapshot> for LanDto {
    fn from(snapshot: crate::lan::LanSnapshot) -> Self {
        let firewall = match snapshot.firewall {
            crate::lan::FirewallState::Allowed => "allowed",
            crate::lan::FirewallState::Blocked => "blocked",
            crate::lan::FirewallState::Unknown => "unknown",
        };
        Self {
            addresses: snapshot.addresses,
            firewall: firewall.to_string(),
            firewall_label: snapshot.firewall.label().to_string(),
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionDto {
    pub configured: bool,
    pub origin: Option<String>,
    pub updated_at: Option<String>,
    pub nodes: usize,
    pub selected: Option<String>,
    pub skipped: Vec<SkippedNode>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigSnapshot {
    pub subscription_url: String,
    pub updated_at: Option<String>,
    pub mixed_port: u16,
    pub proxy_mode: String,
    pub proxy_mode_label: String,
    pub refresh_minutes: u32,
    pub refresh_minute_options: Vec<u32>,
    pub xray_conn_minutes: u32,
    pub core_type: String,
    pub core_type_label: String,
    pub core_dir: String,
    pub core_dir_raw: String,
    pub block_ads: bool,
    pub ipv6: bool,
    pub lan_share: bool,
    pub dns: DnsOptions,
    pub mirrors: Vec<String>,
    pub mirror_mode: String,
    pub mirror_mode_label: String,
    pub rules: Vec<String>,
    pub skipped: Vec<SkippedNode>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CoreInfo {
    pub kind: String,
    pub label: String,
    pub display_name: String,
    pub installed: bool,
    pub path: String,
    pub version: Option<String>,
    pub latest_version: String,
    pub update_available: bool,
    pub active: bool,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonDto {
    pub pid: u32,
    pub log_path: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WebDto {
    pub pid: u32,
    pub port: u16,
    pub url: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusSnapshot {
    pub core: CoreStatus,
    pub kind: String,
    pub kind_label: String,
    pub core_dir: String,
    pub core_path: String,
    pub core_found: bool,
    pub geo: GeoDto,
    pub subscription: SubscriptionDto,
    pub run_mode: String,
    pub daemon: Option<DaemonDto>,
    pub web: Option<WebDto>,
    pub lan: LanDto,
    pub platform: PlatformDto,
    pub data_dir: String,
    pub time: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Job {
    pub id: String,
    pub kind: String,
    pub target: String,
    pub label: String,
    pub status: String,
    pub percent: Option<u8>,
    pub speed: Option<String>,
    pub message: String,
    pub error: Option<String>,
    pub started_at: String,
    pub finished_at: Option<String>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DashboardSnapshot {
    pub status: StatusSnapshot,
    pub config: ConfigSnapshot,
    pub nodes: Vec<PublicNode>,
    pub connections: Connections,
    pub logs: Vec<LogEntry>,
    pub cores: Vec<CoreInfo>,
    pub jobs: Vec<Job>,
    pub traffic: TrafficSnapshot,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Toast {
    pub level: String,
    pub message: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MirrorProbeDto {
    pub prefix: String,
    pub label: String,
    pub ok: bool,
    pub millis: Option<u64>,
    pub error: String,
}

#[derive(Clone, Serialize)]
#[serde(tag = "type", content = "data", rename_all = "camelCase")]
pub enum ServiceEvent {
    Status(Box<StatusSnapshot>),
    Config(Box<ConfigSnapshot>),
    Cores(Vec<CoreInfo>),
    Nodes(Vec<PublicNode>),
    Connections(Connections),
    Logs(Vec<LogEntry>),
    Traffic(TrafficSnapshot),
    Job(Job),
    Toast(Toast),
}

#[derive(Default)]
struct TrafficState {
    down: u64,
    up: u64,
    history: VecDeque<TrafficPoint>,
}

struct JobState {
    job: Job,
    cancel: Arc<AtomicBool>,
    pid: Arc<AtomicU32>,
}

#[derive(Clone, Copy, Debug)]
enum DownloadTarget {
    Core(CoreKind),
    Geo,
}

impl DownloadTarget {
    fn label(self) -> String {
        match self {
            Self::Core(kind) => kind.label().to_string(),
            Self::Geo => "Geo 数据".to_string(),
        }
    }

    fn target_code(self) -> String {
        match self {
            Self::Core(kind) => kind.label().to_string(),
            Self::Geo => "geo".to_string(),
        }
    }

    fn parse(raw: &str) -> AppResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mihomo" => Ok(Self::Core(CoreKind::Mihomo)),
            "xray" => Ok(Self::Core(CoreKind::Xray)),
            "sing-box" | "singbox" => Ok(Self::Core(CoreKind::SingBox)),
            "geo" | "geodata" | "geo-data" => Ok(Self::Geo),
            _ => Err(AppError::bad_request(
                "安装目标仅支持：mihomo / xray / sing-box / geo",
            )),
        }
    }

    fn args(self, force: bool) -> Vec<String> {
        let mut args = match self {
            Self::Core(kind) => vec![
                "core".to_string(),
                "install".to_string(),
                kind.label().to_string(),
            ],
            Self::Geo => vec!["geo".to_string(), "install".to_string()],
        };
        if force {
            args.push("--force".to_string());
        }
        args
    }
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ConfigPatch {
    pub proxy_mode: Option<String>,
    pub mixed_port: Option<u16>,
    pub refresh_minutes: Option<u32>,
    pub xray_conn_minutes: Option<u32>,
    pub core_dir: Option<String>,
    pub lan_share: Option<bool>,
    pub block_ads: Option<bool>,
    pub ipv6: Option<bool>,
    pub dns: Option<DnsOptions>,
    pub mirror_mode: Option<String>,
}

pub struct ControlService {
    pub core: Arc<MihomoCore>,
    pub store: Arc<Mutex<Store>>,
    events: broadcast::Sender<ServiceEvent>,
    jobs: Mutex<Vec<JobState>>,
    traffic: Mutex<TrafficState>,
    platform: Mutex<PlatformDto>,
    lan: Mutex<LanDto>,
    core_versions: Mutex<HashMap<CoreKind, Option<String>>>,
    last_logs_sig: Mutex<String>,
    last_config_sig: Mutex<String>,
    node_test_lock: Arc<tokio::sync::Mutex<()>>,
    action_lock: Arc<tokio::sync::Mutex<()>>,
    web_port: Option<u16>,
    job_seq: AtomicU64,
}

impl ControlService {
    pub fn new(
        core: Arc<MihomoCore>,
        store: Arc<Mutex<Store>>,
        web_port: Option<u16>,
    ) -> Arc<Self> {
        let (events, _) = broadcast::channel(256);
        Arc::new(Self {
            core,
            store,
            events,
            jobs: Mutex::new(Vec::new()),
            traffic: Mutex::new(TrafficState::default()),
            platform: Mutex::new(PlatformDto::default()),
            lan: Mutex::new(LanDto::default()),
            core_versions: Mutex::new(HashMap::new()),
            last_logs_sig: Mutex::new(String::new()),
            last_config_sig: Mutex::new(String::new()),
            node_test_lock: Arc::new(tokio::sync::Mutex::new(())),
            action_lock: Arc::new(tokio::sync::Mutex::new(())),
            web_port,
            job_seq: AtomicU64::new(0),
        })
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ServiceEvent> {
        self.events.subscribe()
    }

    pub fn receiver_count(&self) -> usize {
        self.events.receiver_count()
    }

    fn send(&self, event: ServiceEvent) {
        let _ = self.events.send(event);
    }

    fn announce(&self, level: &str, message: &str) {
        self.send(ServiceEvent::Toast(Toast {
            level: level.to_string(),
            message: message.to_string(),
        }));
    }

    fn try_action_guard(&self) -> AppResult<OwnedMutexGuard<()>> {
        self.action_lock.clone().try_lock_owned().map_err(|_| {
            AppError::conflict("已有配置或订阅操作正在进行中，请稍后重试")
        })
    }

    fn emit_runtime_stopped(&self) {
        self.reset_traffic();
        self.send(ServiceEvent::Traffic(self.traffic_snapshot()));
        self.send(ServiceEvent::Connections(Connections::default()));
    }

    pub async fn refresh_lan(&self) {
        let (port, program) = {
            let store = lock_store(&self.store);
            let settings = store.settings();
            (
                settings.mixed_port,
                Some(paths::core_dir().join(settings.core_type.file_name())),
            )
        };
        let snapshot = tokio::task::spawn_blocking(move || {
            crate::lan::detect(port, program.as_deref())
        })
        .await
        .unwrap_or_default();
        {
            let mut guard = self
                .lan
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = LanDto::from(snapshot);
        }
        self.send(ServiceEvent::Status(Box::new(self.status_snapshot())));
    }

    fn emit_state(&self) {
        self.send(ServiceEvent::Status(Box::new(self.status_snapshot())));
        let config = self.config_snapshot();
        if let Ok(mut sig) = self.last_config_sig.lock() {
            if let Ok(text) = serde_json::to_string(&config) {
                *sig = text;
            }
        }
        self.send(ServiceEvent::Config(Box::new(config)));
        self.send(ServiceEvent::Cores(self.core_infos()));
    }

    async fn emit_nodes(&self) -> Vec<PublicNode> {
        let nodes = self.core.list_nodes().await;
        self.send(ServiceEvent::Nodes(nodes.clone()));
        nodes
    }

    fn current_logs(&self) -> Vec<LogEntry> {
        let mut logs = self.core.logs();
        if logs.is_empty() {
            logs = self.core.tail_log_file(MAX_LOGS);
        }
        logs
    }

    fn jobs_list(&self) -> Vec<Job> {
        let jobs = self
            .jobs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        jobs.iter().map(|state| state.job.clone()).collect()
    }

    fn traffic_snapshot(&self) -> TrafficSnapshot {
        let traffic = self
            .traffic
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        TrafficSnapshot {
            down: traffic.down,
            up: traffic.up,
            history: traffic.history.iter().cloned().collect(),
        }
    }

    fn reset_traffic(&self) {
        let mut traffic = self
            .traffic
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        traffic.down = 0;
        traffic.up = 0;
        traffic.history.clear();
    }

    fn push_traffic(&self, up: u64, down: u64) {
        let mut traffic = self
            .traffic
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        traffic.up = up;
        traffic.down = down;
        traffic.history.push_back(TrafficPoint {
            at: chrono::Local::now().format("%H:%M:%S").to_string(),
            down,
            up,
        });
        while traffic.history.len() > TRAFFIC_HISTORY {
            traffic.history.pop_front();
        }
    }

    fn installed_core_path(kind: CoreKind) -> Option<std::path::PathBuf> {
        paths::core_candidates(kind)
            .into_iter()
            .find(|path| path.is_file())
            .or_else(|| {
                let fallback = paths::core_dir().join(kind.file_name());
                fallback.is_file().then_some(fallback)
            })
    }

    pub fn config_snapshot(&self) -> ConfigSnapshot {
        let store = lock_store(&self.store);
        let settings = store.settings();
        ConfigSnapshot {
            subscription_url: settings.subscription_url.clone(),
            updated_at: settings.updated_at.clone(),
            mixed_port: settings.mixed_port,
            proxy_mode: settings.proxy_mode.as_str().to_string(),
            proxy_mode_label: settings.proxy_mode.label().to_string(),
            refresh_minutes: settings.refresh_minutes,
            refresh_minute_options: crate::store::REFRESH_MINUTE_OPTIONS.to_vec(),
            xray_conn_minutes: settings.xray_conn_minutes,
            core_type: settings.core_type.label().to_string(),
            core_type_label: settings.core_type.display_name().to_string(),
            core_dir: paths::core_dir().display().to_string(),
            core_dir_raw: paths::core_dir_raw(),
            block_ads: settings.block_ads,
            ipv6: settings.ipv6,
            lan_share: settings.lan_share,
            dns: settings.dns.clone(),
            mirrors: settings.mirrors.clone(),
            mirror_mode: settings.mirror_mode.code().to_string(),
            mirror_mode_label: settings.mirror_mode.label().to_string(),
            rules: settings.rules.clone(),
            skipped: settings.skipped.clone(),
        }
    }

    pub fn core_infos(&self) -> Vec<CoreInfo> {
        let active_kind = self.core.core_kind();
        let status = self.core.status();
        let versions = self
            .core_versions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        CoreKind::ALL
            .iter()
            .map(|kind| {
                let kind = *kind;
                let path = Self::installed_core_path(kind);
                let latest = install::latest_version(kind).to_string();
                let version = versions
                    .get(&kind)
                    .cloned()
                    .flatten()
                    .or_else(|| {
                        (kind == active_kind && !status.version.is_empty())
                            .then(|| status.version.clone())
                    });
                let update_available = version
                    .as_deref()
                    .is_some_and(|current| install::is_newer_version(&latest, current));
                CoreInfo {
                    kind: kind.label().to_string(),
                    label: kind.label().to_string(),
                    display_name: kind.display_name().to_string(),
                    installed: path.is_some(),
                    path: path
                        .map(|path| path.display().to_string())
                        .unwrap_or_else(|| {
                            paths::core_dir()
                                .join(kind.file_name())
                                .display()
                                .to_string()
                        }),
                    version,
                    latest_version: latest,
                    update_available,
                    active: kind == active_kind,
                }
            })
            .collect()
    }

    pub fn status_snapshot(&self) -> StatusSnapshot {
        let core_status = self.core.status();
        let kind = self.core.core_kind();
        let core_dir = paths::core_dir();
        let expected = core_dir.join(kind.file_name());
        let core_path = self.core.resolve_core_path().unwrap_or(expected);
        let subscription = {
            let store = lock_store(&self.store);
            let settings = store.settings();
            SubscriptionDto {
                configured: !settings.subscription_url.is_empty(),
                origin: store.summary().origin,
                updated_at: settings.updated_at.clone(),
                nodes: settings.proxies.len(),
                selected: (!settings.selected_node.is_empty())
                    .then(|| settings.selected_node.clone()),
                skipped: settings.skipped.clone(),
            }
        };
        let runtime_dir = paths::runtime_dir();
        let geo_status = geo::status(&runtime_dir);
        let geo_files = geo::FILES
            .iter()
            .map(|file| {
                let path = runtime_dir.join(file);
                let ready = match *file {
                    geo::GEOSITE_FILE => geo_status.geosite,
                    geo::MMDB_FILE => geo_status.mmdb,
                    _ => path.is_file(),
                };
                GeoFileDto {
                    name: (*file).to_string(),
                    ready,
                    bytes: std::fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0),
                }
            })
            .collect();
        let daemon = daemon::live_info(&paths::daemon_path()).map(|info| DaemonDto {
            pid: info.pid,
            log_path: info.log_path,
        });
        let run_mode = if daemon.is_some() && self.core.hosted_by_daemon() {
            "daemon"
        } else if core_status.running {
            "foreground"
        } else {
            "stopped"
        };
        let platform = self
            .platform
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let lan = self
            .lan
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        StatusSnapshot {
            core: core_status,
            kind: kind.label().to_string(),
            kind_label: kind.display_name().to_string(),
            core_dir: core_dir.display().to_string(),
            core_found: core_path.is_file(),
            core_path: core_path.display().to_string(),
            geo: GeoDto {
                dir: runtime_dir.display().to_string(),
                ready: geo_status.ready(),
                geosite: geo_status.geosite,
                mmdb: geo_status.mmdb,
                files: geo_files,
                hint: geo::install_hint(&runtime_dir),
            },
            subscription,
            run_mode: run_mode.to_string(),
            daemon,
            web: self.web_port.map(|port| WebDto {
                pid: std::process::id(),
                port,
                url: format!("http://127.0.0.1:{port}/"),
            }),
            lan,
            platform,
            data_dir: paths::data_directory().display().to_string(),
            time: crate::store::now_iso(),
        }
    }

    pub async fn snapshot(&self) -> DashboardSnapshot {
        let status = self.status_snapshot();
        let config = self.config_snapshot();
        let nodes = self.core.list_nodes().await;
        let connections = if self.core.is_running() {
            self.core.get_connections().await
        } else {
            Connections::default()
        };
        let logs = self.current_logs();
        let cores = self.core_infos();
        let jobs = self.jobs_list();
        let traffic = self.traffic_snapshot();
        DashboardSnapshot {
            status,
            config,
            nodes,
            connections,
            logs,
            cores,
            jobs,
            traffic,
        }
    }

    pub async fn refresh_core_versions(&self) -> Vec<CoreInfo> {
        let mut versions: HashMap<CoreKind, Option<String>> = HashMap::new();
        for kind in CoreKind::ALL {
            let version = match Self::installed_core_path(kind) {
                Some(path) => crate::core::probe_version(kind, &path).await,
                None => None,
            };
            versions.insert(kind, version);
        }
        {
            let mut guard = self
                .core_versions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = versions;
        }
        let infos = self.core_infos();
        self.send(ServiceEvent::Cores(infos.clone()));
        infos
    }

    pub fn start_collector(self: &Arc<Self>) {
        let service = self.clone();
        tokio::spawn(async move {
            let mut receiver = service.core.subscribe();
            loop {
                match receiver.recv().await {
                    Ok(CoreEvent::Status(_)) => {
                        service.send(ServiceEvent::Status(Box::new(service.status_snapshot())));
                    }
                    Ok(CoreEvent::Traffic { up, down }) => {
                        service.push_traffic(up, down);
                        service.send(ServiceEvent::Traffic(service.traffic_snapshot()));
                    }
                    Ok(CoreEvent::Nodes(nodes)) => {
                        service.send(ServiceEvent::Nodes(nodes));
                    }
                    Ok(CoreEvent::Log(_)) => {}
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });

        let service = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut nodes_tick = 0u32;
            let mut was_running = service.core.is_running();
            loop {
                ticker.tick().await;
                let running = service.core.is_running();
                if was_running && !running {
                    service.emit_runtime_stopped();
                    if service.receiver_count() > 0 {
                        let nodes = service.core.list_nodes().await;
                        service.send(ServiceEvent::Nodes(nodes));
                    }
                }
                was_running = running;
                if service.receiver_count() == 0 {
                    continue;
                }
                service.send(ServiceEvent::Status(Box::new(service.status_snapshot())));

                let config = service.config_snapshot();
                let config_sig = serde_json::to_string(&config).unwrap_or_default();
                let config_changed = {
                    let mut last = service
                        .last_config_sig
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if *last != config_sig {
                        *last = config_sig;
                        true
                    } else {
                        false
                    }
                };
                if config_changed {
                    service.send(ServiceEvent::Config(Box::new(config)));
                }

                let logs = service.current_logs();
                let logs_sig = format!(
                    "{}:{}",
                    logs.len(),
                    logs.first()
                        .map(|entry| format!("{}{}", entry.timestamp, entry.message))
                        .unwrap_or_default()
                );
                let logs_changed = {
                    let mut last = service
                        .last_logs_sig
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if *last != logs_sig {
                        *last = logs_sig;
                        true
                    } else {
                        false
                    }
                };
                if logs_changed {
                    service.send(ServiceEvent::Logs(logs));
                }

                if running {
                    let connections = service.core.get_connections().await;
                    service.send(ServiceEvent::Connections(connections));
                }

                nodes_tick = nodes_tick.wrapping_add(1);
                if nodes_tick % 2 == 0 {
                    let nodes = service.core.list_nodes().await;
                    service.send(ServiceEvent::Nodes(nodes));
                }
            }
        });

        let service = self.clone();
        tokio::spawn(async move {
            loop {
                service.refresh_lan().await;
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });

        let service = self.clone();
        tokio::spawn(async move {
            let info = crate::platform_info::detect().await;
            {
                let mut guard = service
                    .platform
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                *guard = PlatformDto::from(info);
            }
            service.send(ServiceEvent::Status(Box::new(service.status_snapshot())));
        });

        let service = self.clone();
        tokio::spawn(async move {
            service.refresh_core_versions().await;
        });

        let service = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut was_running = false;
            let mut due: Option<tokio::time::Instant> = None;
            loop {
                ticker.tick().await;
                let running = service.core.is_running();
                if running && !was_running {
                    due = Some(tokio::time::Instant::now());
                } else if !running {
                    due = None;
                }
                was_running = running;
                if !running {
                    continue;
                }
                if service.receiver_count() > 0
                    && due.is_some_and(|at| tokio::time::Instant::now() >= at)
                {
                    if let Ok(guard) = service.node_test_lock.clone().try_lock_owned() {
                        let core = service.core.clone();
                        let runner = service.clone();
                        tokio::spawn(async move {
                            let _guard = guard;
                            let _ = core.test_all().await;
                            let nodes = core.list_nodes().await;
                            runner.send(ServiceEvent::Nodes(nodes));
                        });
                    }
                    let minutes = {
                        let store = lock_store(&service.store);
                        store.settings().refresh_minutes.max(1) as u64
                    };
                    due = Some(tokio::time::Instant::now() + Duration::from_secs(minutes * 60));
                }
            }
        });
    }

    pub async fn start_core(&self) -> AppResult<Value> {
        let _guard = self.try_action_guard()?;
        let runtime = paths::runtime_dir();
        let geo_missing = !geo::is_ready(&runtime);
        self.core.start().await?;
        if geo_missing {
            geo::spawn_prepare(&runtime, self.core.clone());
        }
        let mut message = format!("本地代理已启动：{}", self.status_snapshot().core.proxy_address);
        if geo_missing {
            message.push_str("；Geo 数据缺失，已在后台开始下载");
        }
        self.emit_state();
        self.emit_nodes().await;
        self.announce("success", &message);
        Ok(json!({ "ok": true, "message": message, "status": self.status_snapshot() }))
    }

    pub async fn stop_core(&self) -> AppResult<Value> {
        let _guard = self.try_action_guard()?;
        let daemon_hosted = self.core.hosted_by_daemon();
        self.core.stop().await?;
        self.emit_runtime_stopped();
        self.emit_state();
        self.emit_nodes().await;
        let message = if daemon_hosted {
            "后台服务已停止，系统代理已还原为原设置"
        } else {
            "核心已停止，系统代理已还原为原设置"
        };
        self.announce("success", message);
        Ok(json!({ "ok": true, "message": message, "status": self.status_snapshot() }))
    }

    pub async fn select_node(&self, name: &str) -> AppResult<Value> {
        let name = name.trim();
        if name.is_empty() {
            return Err(AppError::bad_request("节点名称不能为空"));
        }
        self.core.select_node(name, true).await?;
        let nodes = self.emit_nodes().await;
        self.emit_state();
        let message = format!("已切换节点：{name}");
        self.announce("success", &message);
        Ok(json!({ "ok": true, "selected": name, "message": message, "nodes": nodes }))
    }

    pub async fn test_node(&self, name: &str) -> AppResult<Value> {
        let _guard = self.node_test_lock.lock().await;
        let result = self.core.test_node(name).await?;
        let nodes = self.emit_nodes().await;
        let message = match (result.delay, result.alive) {
            (Some(delay), true) => format!("{}：{} ms", result.name, delay),
            _ => format!("{}：超时", result.name),
        };
        self.announce("success", &message);
        Ok(json!({ "ok": true, "result": result, "message": message, "nodes": nodes }))
    }

    pub async fn test_all(&self) -> AppResult<Value> {
        let _guard = self.node_test_lock.lock().await;
        let results = self.core.test_all().await?;
        let alive = results.iter().filter(|result| result.alive).count();
        let total = results.len();
        let nodes = self.emit_nodes().await;
        let message = format!("测速完成：{alive}/{total} 可用");
        self.announce("success", &message);
        Ok(json!({
            "ok": true,
            "results": results,
            "alive": alive,
            "total": total,
            "message": message,
            "nodes": nodes,
        }))
    }

    async fn apply_subscription(&self, url: String, refresh: bool) -> AppResult<Value> {
        let _guard = self.try_action_guard()?;
        let proxy_port = if self.core.is_running() {
            Some(lock_store(&self.store).settings().mixed_port)
        } else {
            None
        };
        let result = crate::subscription::fetch_subscription(&url, proxy_port).await?;
        {
            let mut store = lock_store(&self.store);
            store.set_subscription(&url, &result)?;
        }
        let restart_error = self.core.restart().await.err();
        let geo_missing = !geo::is_ready(&paths::runtime_dir());
        if geo_missing {
            geo::spawn_prepare(&paths::runtime_dir(), self.core.clone());
        }
        let title = if refresh { "订阅已刷新" } else { "订阅已导入" };
        let mut message = format!(
            "{title}：更新 {} 个节点，跳过 {} 个",
            result.proxies.len(),
            result.skipped.len()
        );
        if geo_missing {
            message.push_str("；Geo 数据缺失，已在后台开始下载");
        }
        let warning = restart_error.map(|error| {
            let detail = format!("订阅已保存，但重启核心失败：{}", error.message);
            message.push_str(&format!("；{detail}"));
            detail
        });
        self.emit_state();
        self.emit_nodes().await;
        self.announce(if warning.is_some() { "warning" } else { "success" }, &message);
        Ok(json!({
            "ok": true,
            "message": message,
            "warning": warning,
            "imported": result.proxies.len(),
            "skipped": result.skipped.len(),
            "sourceType": result.source_type,
        }))
    }

    pub async fn import_subscription(&self, url: &str) -> AppResult<Value> {
        let url = url.trim();
        if url.is_empty() {
            return Err(AppError::bad_request("订阅地址不能为空"));
        }
        self.apply_subscription(url.to_string(), false).await
    }

    pub async fn refresh_subscription(&self) -> AppResult<Value> {
        let saved = {
            let store = lock_store(&self.store);
            store.settings().subscription_url.clone()
        };
        if saved.is_empty() {
            return Err(AppError::conflict("尚未保存订阅地址；请先导入订阅"));
        }
        self.apply_subscription(saved, true).await
    }

    pub async fn set_mode(&self, raw: &str) -> AppResult<Value> {
        let mode = ProxyMode::parse(raw)?;
        let _guard = self.try_action_guard()?;
        self.core.set_mode(mode).await?;
        let mut message = format!("代理模式已切换为 {}", mode.label());
        if mode == ProxyMode::Rule {
            if let Some(hint) = geo::install_hint(&paths::runtime_dir()) {
                message.push_str(&format!("；{hint}"));
            }
        }
        self.emit_state();
        self.announce("success", &message);
        Ok(json!({
            "ok": true,
            "mode": mode.as_str(),
            "label": mode.label(),
            "message": message,
        }))
    }

    pub async fn set_rules(&self, rules: Vec<String>) -> AppResult<Value> {
        let _guard = self.try_action_guard()?;
        let saved = self.core.set_rules(&rules).await?;
        let message = format!("分流规则已保存，共 {} 条", saved.len());
        self.emit_state();
        self.announce("success", &message);
        Ok(json!({ "ok": true, "count": saved.len(), "rules": saved, "message": message }))
    }

    pub async fn reset_rules(&self) -> AppResult<Value> {
        let _guard = self.try_action_guard()?;
        let saved = self.core.reset_rules().await?;
        let message = format!("分流规则已重置为默认，共 {} 条", saved.len());
        self.emit_state();
        self.announce("success", &message);
        Ok(json!({ "ok": true, "count": saved.len(), "rules": saved, "message": message }))
    }

    pub async fn set_core_kind(&self, raw: &str) -> AppResult<Value> {
        let kind = CoreKind::from_label(raw)
            .ok_or_else(|| AppError::conflict("核心类型仅支持：mihomo / xray / sing-box"))?;
        let _guard = self.try_action_guard()?;
        if self.core.status().state != crate::core::CoreState::Stopped {
            return Err(AppError::conflict("请先停止核心，再切换核心类型"));
        }
        {
            let mut store = lock_store(&self.store);
            store.set_core_kind(kind)?;
        }
        self.core.clear_delays();
        let expected = paths::core_dir().join(kind.file_name());
        let found = expected.is_file();
        let message = if found {
            format!("已切换核心类型：{}", kind.label())
        } else {
            format!(
                "已切换核心类型：{}；未找到核心文件 {}，请安装核心",
                kind.label(),
                expected.display()
            )
        };
        self.emit_state();
        self.emit_nodes().await;
        self.announce("success", &message);
        Ok(json!({
            "ok": true,
            "kind": kind.label(),
            "path": expected.display().to_string(),
            "fileFound": found,
            "message": message,
        }))
    }

    pub fn set_core_dir(&self, raw: &str) -> AppResult<Value> {
        let _guard = self.try_action_guard()?;
        if self.core.status().state != crate::core::CoreState::Stopped {
            return Err(AppError::conflict("请先停止核心，再修改核心目录"));
        }
        paths::save_core_dir(raw)?;
        if let Ok(mut versions) = self.core_versions.lock() {
            versions.clear();
        }
        let dir = paths::core_dir();
        let kind = self.core.core_kind();
        let expected = dir.join(kind.file_name());
        let found = expected.is_file();
        let message = if found {
            format!("核心目录已设置：{}", dir.display())
        } else {
            format!(
                "核心目录已设置：{}；未找到核心文件 {}",
                dir.display(),
                expected.display()
            )
        };
        self.emit_state();
        self.announce("success", &message);
        Ok(json!({
            "ok": true,
            "dir": dir.display().to_string(),
            "path": expected.display().to_string(),
            "fileFound": found,
            "message": message,
        }))
    }

    pub async fn patch_config(&self, patch: ConfigPatch) -> AppResult<Value> {
        let refresh_lan = patch.lan_share.is_some();
        let mut messages = Vec::new();
        if let Some(mode) = patch.proxy_mode.as_deref() {
            let value = self.set_mode(mode).await?;
            if let Some(message) = value.get("message").and_then(Value::as_str) {
                messages.push(message.to_string());
            }
        }
        if let Some(port) = patch.mixed_port {
            let value = self.set_mixed_port(port)?;
            if let Some(message) = value.get("message").and_then(Value::as_str) {
                messages.push(message.to_string());
            }
        }
        if let Some(minutes) = patch.refresh_minutes {
            let value = self.set_refresh_minutes(minutes)?;
            if let Some(message) = value.get("message").and_then(Value::as_str) {
                messages.push(message.to_string());
            }
        }
        if let Some(minutes) = patch.xray_conn_minutes {
            let value = self.set_xray_conn_minutes(minutes)?;
            if let Some(message) = value.get("message").and_then(Value::as_str) {
                messages.push(message.to_string());
            }
        }
        if let Some(raw) = patch.core_dir.as_deref() {
            let value = self.set_core_dir(raw)?;
            if let Some(message) = value.get("message").and_then(Value::as_str) {
                messages.push(message.to_string());
            }
        }
        if let Some(enabled) = patch.lan_share {
            let value = self.set_lan_share(enabled)?;
            if let Some(message) = value.get("message").and_then(Value::as_str) {
                messages.push(message.to_string());
            }
        }
        if let Some(enabled) = patch.block_ads {
            let value = self.set_block_ads(enabled)?;
            if let Some(message) = value.get("message").and_then(Value::as_str) {
                messages.push(message.to_string());
            }
        }
        if let Some(enabled) = patch.ipv6 {
            let value = self.set_ipv6(enabled)?;
            if let Some(message) = value.get("message").and_then(Value::as_str) {
                messages.push(message.to_string());
            }
        }
        if let Some(dns) = patch.dns {
            let value = self.set_dns(dns)?;
            if let Some(message) = value.get("message").and_then(Value::as_str) {
                messages.push(message.to_string());
            }
        }
        if let Some(mode) = patch.mirror_mode.as_deref() {
            let value = self.set_mirror_mode(mode)?;
            if let Some(message) = value.get("message").and_then(Value::as_str) {
                messages.push(message.to_string());
            }
        }
        if refresh_lan {
            self.refresh_lan().await;
        }
        self.emit_state();
        Ok(json!({ "ok": true, "messages": messages, "config": self.config_snapshot() }))
    }

    pub fn set_mixed_port(&self, port: u16) -> AppResult<Value> {
        {
            let mut store = lock_store(&self.store);
            store.set_mixed_port(port)?;
        }
        let message = format!("监听端口已设置为 {port}（重启核心后生效）");
        self.emit_state();
        self.announce("success", &message);
        Ok(json!({ "ok": true, "port": port, "message": message }))
    }

    pub fn set_refresh_minutes(&self, minutes: u32) -> AppResult<Value> {
        {
            let mut store = lock_store(&self.store);
            store.set_refresh_minutes(minutes)?;
        }
        let message = format!(
            "测速刷新周期已设置为 {}",
            crate::store::refresh_period_label(minutes)
        );
        self.emit_state();
        self.announce("success", &message);
        Ok(json!({ "ok": true, "refreshMinutes": minutes, "message": message }))
    }

    pub fn set_xray_conn_minutes(&self, minutes: u32) -> AppResult<Value> {
        {
            let mut store = lock_store(&self.store);
            store.set_xray_conn_minutes(minutes)?;
        }
        let message = format!("Xray 连接保留已设置为 {minutes} 分钟");
        self.emit_state();
        self.announce("success", &message);
        Ok(json!({ "ok": true, "xrayConnMinutes": minutes, "message": message }))
    }

    pub fn set_lan_share(&self, enabled: bool) -> AppResult<Value> {
        {
            let mut store = lock_store(&self.store);
            store.set_lan_share(enabled)?;
        }
        let message = if enabled {
            "局域共享已开启，重启核心后生效"
        } else {
            "局域共享已关闭，重启核心后生效"
        };
        self.emit_state();
        self.announce("success", message);
        Ok(json!({ "ok": true, "lanShare": enabled, "message": message }))
    }

    pub fn set_block_ads(&self, enabled: bool) -> AppResult<Value> {
        {
            let mut store = lock_store(&self.store);
            store.set_block_ads(enabled)?;
        }
        let message = if enabled {
            "广告拦截已开启，重启核心后生效"
        } else {
            "广告拦截已关闭，重启核心后生效"
        };
        self.emit_state();
        self.announce("success", message);
        Ok(json!({ "ok": true, "blockAds": enabled, "message": message }))
    }

    pub fn set_ipv6(&self, enabled: bool) -> AppResult<Value> {
        {
            let mut store = lock_store(&self.store);
            store.set_ipv6(enabled)?;
        }
        let message = if enabled {
            "IPv6 已开启，重启核心后生效"
        } else {
            "IPv6 已关闭，重启核心后生效"
        };
        self.emit_state();
        self.announce("success", message);
        Ok(json!({ "ok": true, "ipv6": enabled, "message": message }))
    }

    pub fn set_dns(&self, dns: DnsOptions) -> AppResult<Value> {
        crate::config::check_dns_for(self.core.core_kind(), &dns)?;
        let normalized = {
            let mut store = lock_store(&self.store);
            store.set_dns(dns)?
        };
        let message = "DNS 设置已保存，重启核心后生效";
        self.emit_state();
        self.announce("success", message);
        Ok(json!({ "ok": true, "dns": normalized, "message": message }))
    }

    fn resolve_mirror_index(mirrors: &[String], target: &str) -> Option<usize> {
        let trimmed = target.trim();
        if let Ok(index) = trimmed.parse::<usize>() {
            if index >= 1 && index <= mirrors.len() {
                return Some(index - 1);
            }
        }
        let needle = trimmed.trim_end_matches('/').to_ascii_lowercase();
        mirrors.iter().position(|prefix| {
            let host = install::mirror_label(prefix).to_ascii_lowercase();
            prefix.trim_end_matches('/').to_ascii_lowercase() == needle || host == needle
        })
    }

    pub fn add_mirror(&self, url: &str) -> AppResult<Value> {
        let mut mirrors = {
            let store = lock_store(&self.store);
            store.settings().mirrors.clone()
        };
        mirrors.push(url.trim().to_string());
        let saved = {
            let mut store = lock_store(&self.store);
            store.set_mirrors(&mirrors)?
        };
        let message = format!("已追加 CDN 镜像，当前共 {} 条", saved.len());
        self.emit_state();
        self.announce("success", &message);
        Ok(json!({ "ok": true, "mirrors": saved, "message": message }))
    }

    pub fn remove_mirror(&self, target: &str) -> AppResult<Value> {
        let mut mirrors = {
            let store = lock_store(&self.store);
            store.settings().mirrors.clone()
        };
        let Some(index) = Self::resolve_mirror_index(&mirrors, target) else {
            return Err(AppError::conflict(format!(
                "未找到 CDN 镜像：{target}"
            )));
        };
        let removed = mirrors.remove(index);
        let saved = {
            let mut store = lock_store(&self.store);
            store.set_mirrors(&mirrors)?
        };
        let message = format!("已删除 CDN 镜像：{removed}");
        self.emit_state();
        self.announce("success", &message);
        Ok(json!({ "ok": true, "removed": removed, "mirrors": saved, "message": message }))
    }

    pub fn set_mirror_mode(&self, raw: &str) -> AppResult<Value> {
        let mode = MirrorMode::from_code(raw).ok_or_else(|| {
            AppError::conflict("CDN 模式仅支持：mixed / direct / mirror")
        })?;
        {
            let mut store = lock_store(&self.store);
            store.set_mirror_mode(mode)?;
        }
        let message = format!("CDN 模式已切换为 {}（{}）", mode.label(), mode.code());
        self.emit_state();
        self.announce("success", &message);
        Ok(json!({
            "ok": true,
            "mode": mode.code(),
            "label": mode.label(),
            "message": message,
        }))
    }

    pub async fn probe_mirrors(&self) -> AppResult<Value> {
        let mirrors = {
            let store = lock_store(&self.store);
            store.settings().mirrors.clone()
        };
        let results = install::probe_mirrors(mirrors, true).await;
        let probes: Vec<MirrorProbeDto> = results
            .into_iter()
            .map(|probe| MirrorProbeDto {
                label: if probe.prefix.is_empty() {
                    "官方直连".to_string()
                } else {
                    install::mirror_label(&probe.prefix)
                },
                prefix: probe.prefix,
                ok: probe.ok,
                millis: probe.millis,
                error: probe.error,
            })
            .collect();
        let message = format!("镜像探测完成，共 {} 条线路", probes.len());
        self.announce("success", &message);
        Ok(json!({ "ok": true, "probes": probes, "message": message }))
    }

    pub async fn check_updates(&self) -> AppResult<Value> {
        let cores = self.refresh_core_versions().await;
        self.announce("success", "版本检查完成");
        Ok(json!({ "ok": true, "cores": cores, "message": "版本检查完成" }))
    }

    async fn run_download_job(
        self: Arc<Self>,
        id: String,
        target: DownloadTarget,
        exe: std::path::PathBuf,
        args: Vec<String>,
        mirror_env: String,
        mirror_mode: String,
        cancel: Arc<AtomicBool>,
        pid_handle: Arc<AtomicU32>,
    ) {
        let mut command = tokio::process::Command::new(exe);
        command
            .args(&args)
            .env("CORE_MIRROR", &mirror_env)
            .env("CORE_MIRROR_MODE", &mirror_mode)
            .env("VPN_CC_PROGRESS", "1")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                let reason = format!("无法启动下载进程：{error}");
                self.finish_job(
                    &id,
                    "error",
                    format!("{} 下载失败", target.label()),
                    Some(reason.clone()),
                );
                self.announce("error", &format!("{} 下载失败：{reason}", target.label()));
                return;
            }
        };
        let pid = child.id().unwrap_or(0);
        pid_handle.store(pid, Ordering::SeqCst);
        if cancel.load(Ordering::SeqCst) && pid != 0 {
            crate::system_proxy::terminate_process(pid);
        }
        let (sender, mut receiver) = mpsc::unbounded_channel::<String>();
        let mut pumps = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            pumps.push(tokio::spawn(pump_reader(stdout, sender.clone())));
        }
        if let Some(stderr) = child.stderr.take() {
            pumps.push(tokio::spawn(pump_reader(stderr, sender.clone())));
        }
        drop(sender);
        let mut last_line = String::new();
        let mut last_progress: (Option<u8>, Option<String>, String) = (None, None, String::new());
        while let Some(text) = receiver.recv().await {
            let (percent, speed, segment) = parse_progress_chunk(&text);
            if !segment.is_empty() {
                last_line = segment.clone();
            }
            let changed = percent != last_progress.0
                || speed != last_progress.1
                || (!segment.is_empty() && segment != last_progress.2);
            if changed {
                last_progress = (percent, speed.clone(), segment.clone());
                self.update_job_progress(
                    &id,
                    percent,
                    speed,
                    if segment.is_empty() {
                        None
                    } else {
                        Some(segment)
                    },
                );
            }
        }
        let status = child.wait().await;
        for pump in pumps {
            let _ = pump.await;
        }
        pid_handle.store(0, Ordering::SeqCst);
        let cancelled = cancel.load(Ordering::SeqCst);
        let label = target.label();
        if cancelled {
            self.finish_job(&id, "cancelled", format!("已取消：{label}"), None);
            self.announce("info", &format!("已取消下载：{label}"));
        } else {
            match status {
                Ok(status) if status.success() => {
                    let message = match target {
                        DownloadTarget::Core(_) => format!("{label} 安装完成"),
                        DownloadTarget::Geo => "Geo 数据下载完成".to_string(),
                    };
                    self.finish_job(&id, "done", message.clone(), None);
                    self.announce("success", &message);
                }
                Ok(status) => {
                    let detail = if last_line.is_empty() {
                        format!("子命令退出码 {}", status.code().unwrap_or(-1))
                    } else {
                        truncate_text(&last_line, 200)
                    };
                    self.finish_job(
                        &id,
                        "error",
                        format!("{label} 下载失败"),
                        Some(detail.clone()),
                    );
                    self.announce("error", &format!("{label} 下载失败：{detail}"));
                }
                Err(error) => {
                    let detail = format!("等待下载进程失败：{error}");
                    self.finish_job(
                        &id,
                        "error",
                        format!("{label} 下载失败"),
                        Some(detail.clone()),
                    );
                    self.announce("error", &format!("{label} 下载失败：{detail}"));
                }
            }
        }
        self.emit_state();
        if matches!(target, DownloadTarget::Core(_)) {
            self.refresh_core_versions().await;
        }
        self.emit_nodes().await;
    }

    fn update_job_progress(
        &self,
        id: &str,
        percent: Option<u8>,
        speed: Option<String>,
        message: Option<String>,
    ) {
        let updated = {
            let mut jobs = self
                .jobs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            jobs.iter_mut().find(|state| state.job.id == id).and_then(|state| {
                if state.job.status != "running" {
                    return None;
                }
                if percent.is_some() {
                    state.job.percent = percent;
                }
                if speed.is_some() {
                    state.job.speed = speed;
                }
                if let Some(message) = message {
                    state.job.message = truncate_text(&message, 200);
                }
                Some(state.job.clone())
            })
        };
        if let Some(job) = updated {
            self.send(ServiceEvent::Job(job));
        }
    }

    fn finish_job(
        &self,
        id: &str,
        status: &str,
        message: String,
        error: Option<String>,
    ) {
        let updated = {
            let mut jobs = self
                .jobs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            jobs.iter_mut().find(|state| state.job.id == id).map(|state| {
                state.job.status = status.to_string();
                state.job.message = message;
                state.job.error = error;
                state.job.finished_at = Some(crate::store::now_iso());
                if status == "error" {
                    state.job.speed = None;
                }
                state.job.clone()
            })
        };
        if let Some(job) = updated {
            self.send(ServiceEvent::Job(job));
        }
    }

    pub fn cancel_job(&self, id: &str) -> AppResult<Job> {
        let (job, cancel, pid) = {
            let mut jobs = self
                .jobs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let state = jobs
                .iter_mut()
                .find(|state| state.job.id == id)
                .ok_or_else(|| AppError::not_found(format!("未找到任务：{id}")))?;
            if state.job.status != "running" {
                return Err(AppError::conflict("任务已结束，无法取消"));
            }
            state.cancel.store(true, Ordering::SeqCst);
            (
                state.job.clone(),
                state.cancel.clone(),
                state.pid.load(Ordering::SeqCst),
            )
        };
        if pid != 0 {
            crate::system_proxy::terminate_process(pid);
        }
        let _ = cancel;
        self.announce("info", &format!("正在取消下载：{}", job.label));
        Ok(job)
    }
}

fn truncate_text(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        text.to_string()
    } else {
        let mut value: String = text.chars().take(limit).collect();
        value.push('…');
        value
    }
}

async fn pump_reader<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    sender: mpsc::UnboundedSender<String>,
) {
    let mut buffer = [0u8; 4096];
    loop {
        match reader.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                let text = String::from_utf8_lossy(&buffer[..read]).to_string();
                if sender.send(text).is_err() {
                    break;
                }
            }
        }
    }
}

fn parse_progress_chunk(text: &str) -> (Option<u8>, Option<String>, String) {
    let segment = text
        .split(['\r', '\n'])
        .rev()
        .find(|part| !part.trim().is_empty())
        .unwrap_or(text)
        .trim()
        .to_string();
    let percent = segment.find('%').and_then(|index| {
        let digits: String = segment[..index]
            .chars()
            .rev()
            .take_while(|ch| ch.is_ascii_digit())
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        digits.parse::<u8>().ok()
    });
    let speed = {
        let tokens: Vec<&str> = segment.split_whitespace().collect();
        tokens
            .iter()
            .position(|token| token.ends_with("/s"))
            .and_then(|index| {
                let previous = index.checked_sub(1).and_then(|prev| tokens.get(prev))?;
                if previous.chars().any(|ch| ch.is_ascii_digit()) {
                    Some(format!("{previous} {}", tokens[index]))
                } else {
                    None
                }
            })
    };
    (percent, speed, segment)
}

impl ControlService {
    pub fn start_download_job(
        self: &Arc<Self>,
        target: &str,
        force: bool,
    ) -> AppResult<Job> {
        let download_target = DownloadTarget::parse(target)?;
        if let DownloadTarget::Core(kind) = download_target {
            if self.core.core_kind() == kind {
                let status = self.core.status();
                if status.running || status.busy || status.state != crate::core::CoreState::Stopped {
                    return Err(AppError::conflict(
                        "请先停止当前核心，再安装、更新或重装该核心",
                    ));
                }
            }
        }
        {
            let jobs = self
                .jobs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if jobs.iter().any(|state| state.job.status == "running") {
                return Err(AppError::conflict("已有下载任务进行中"));
            }
        }
        let exe = std::env::current_exe()
            .map_err(|error| AppError::internal(format!("无法解析当前可执行文件：{error}")))?;
        let args = download_target.args(force);
        let (mirror_env, mirror_mode) = {
            let store = lock_store(&self.store);
            let settings = store.settings();
            (
                install::mirror_env_value(&settings.mirrors),
                settings.mirror_mode.code().to_string(),
            )
        };
        let seq = self.job_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let id = format!("job-{}-{seq}", std::process::id());
        let label = download_target.label();
        let job = Job {
            id: id.clone(),
            kind: match download_target {
                DownloadTarget::Core(_) => "install".to_string(),
                DownloadTarget::Geo => "geo".to_string(),
            },
            target: download_target.target_code(),
            label: label.clone(),
            status: "running".to_string(),
            percent: None,
            speed: None,
            message: format!("正在下载：{label}"),
            error: None,
            started_at: crate::store::now_iso(),
            finished_at: None,
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let pid = Arc::new(AtomicU32::new(0));
        {
            let mut jobs = self
                .jobs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if jobs.len() >= 20 {
                if let Some(index) = jobs.iter().position(|state| state.job.status != "running") {
                    jobs.remove(index);
                }
            }
            jobs.push(JobState {
                job: job.clone(),
                cancel: cancel.clone(),
                pid: pid.clone(),
            });
        }
        self.send(ServiceEvent::Job(job.clone()));
        let service = self.clone();
        tokio::spawn(async move {
            service
                .run_download_job(
                    id,
                    download_target,
                    exe,
                    args,
                    mirror_env,
                    mirror_mode,
                    cancel,
                    pid,
                )
                .await;
        });
        Ok(job)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_download_progress_chunks() {
        let (percent, speed, segment) = parse_progress_chunk("mihomo 42% 1.2 MB/s\r");
        assert_eq!(percent, Some(42));
        assert_eq!(speed.as_deref(), Some("1.2 MB/s"));
        assert_eq!(segment, "mihomo 42% 1.2 MB/s");
    }

    #[test]
    fn parses_text_without_progress() {
        let (percent, speed, segment) = parse_progress_chunk("[xray] 安装完成\n");
        assert_eq!(percent, None);
        assert_eq!(speed, None);
        assert_eq!(segment, "[xray] 安装完成");
    }
}
