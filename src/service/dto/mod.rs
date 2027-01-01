use serde::Serialize;

use crate::config::{DnsOptions, PublicNode, SkippedNode};
use crate::core::asset::AssetStatus;
use crate::core::{Connections, CoreStatus, LogEntry};
use crate::paths;
use crate::store::SubscriptionEntry;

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
    pub status: AssetStatus,
    pub status_label: String,
    pub bytes: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoDto {
    pub dir: String,
    pub status: AssetStatus,
    pub status_label: String,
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
pub struct SubscriptionEntryDto {
    pub id: String,
    pub url: String,
    pub updated_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub traffic: Option<crate::subscription::userinfo::SubscriptionTraffic>,
    pub node_count: usize,
}

impl From<&SubscriptionEntry> for SubscriptionEntryDto {
    fn from(entry: &SubscriptionEntry) -> Self {
        Self {
            id: entry.id.clone(),
            url: entry.url.clone(),
            updated_at: entry.updated_at.clone(),
            traffic: entry.traffic.clone(),
            node_count: entry.proxies.len(),
        }
    }
}

pub fn subscription_entries_dto(entries: &[SubscriptionEntry]) -> Vec<SubscriptionEntryDto> {
    entries.iter().map(SubscriptionEntryDto::from).collect()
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
    pub subscriptions: Vec<SubscriptionEntryDto>,
}

#[derive(Clone, Copy)]
pub enum SubscriptionApply {
    Import,
    Switch,
    Refresh,
    Edit,
}

impl SubscriptionApply {
    pub fn title(self) -> &'static str {
        match self {
            SubscriptionApply::Import => "订阅已导入",
            SubscriptionApply::Switch => "订阅已切换",
            SubscriptionApply::Refresh => "订阅已刷新",
            SubscriptionApply::Edit => "订阅已更新",
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DelayTestProgressDto {
    pub testing: bool,
    pub trigger: Option<String>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub total: u32,
    pub completed: u32,
    pub alive: u32,
    pub failed: u32,
    pub updated_at: Option<String>,
}

impl From<crate::delay_progress::DelayTestProgress> for DelayTestProgressDto {
    fn from(value: crate::delay_progress::DelayTestProgress) -> Self {
        Self {
            testing: value.testing,
            trigger: value.trigger,
            started_at: value.started_at,
            finished_at: value.finished_at,
            total: value.total,
            completed: value.completed,
            alive: value.alive,
            failed: value.failed,
            updated_at: value.updated_at,
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionRefreshProgressDto {
    pub refreshing: bool,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub total: u32,
    pub completed: u32,
    pub succeeded: u32,
    pub failed: u32,
    pub updated_at: Option<String>,
}

impl From<crate::subscription_progress::SubscriptionRefreshProgress>
    for SubscriptionRefreshProgressDto
{
    fn from(value: crate::subscription_progress::SubscriptionRefreshProgress) -> Self {
        Self {
            refreshing: value.refreshing,
            started_at: value.started_at,
            finished_at: value.finished_at,
            total: value.total,
            completed: value.completed,
            succeeded: value.succeeded,
            failed: value.failed,
            updated_at: value.updated_at,
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigSnapshot {
    pub subscription_url: String,
    pub updated_at: Option<String>,
    pub subscriptions: Vec<SubscriptionEntryDto>,
    pub mixed_port: u16,
    pub proxy_mode: String,
    pub proxy_mode_label: String,
    pub capture_mode: String,
    pub capture_mode_label: String,
    pub refresh_minutes: u32,
    pub refresh_minute_options: Vec<u32>,
    pub subscription_refresh_hours: u32,
    pub subscription_refresh_hour_options: Vec<u32>,
    pub subscription_next_refresh_at: Option<String>,
    pub subscription_last_completed_at: Option<String>,
    pub subscription_refresh_progress: SubscriptionRefreshProgressDto,
    pub next_delay_test_at: Option<String>,
    pub delay_test_progress: DelayTestProgressDto,
    pub xray_conn_minutes: u32,
    pub core_type: String,
    pub core_type_label: String,
    pub core_dir: String,
    pub core_dir_raw: String,
    pub block_ads: bool,
    pub ipv6: bool,
    pub lan_share: bool,
    pub dns: DnsOptions,
    pub health_check_url: String,
    pub probe_samples: u8,
    pub probe_concurrency: u8,
    pub probe_timeout_ms: u32,
    pub mirrors: Vec<String>,
    pub mirror_mode: String,
    pub mirror_mode_label: String,
    pub rules: Vec<String>,
    pub skipped: Vec<SkippedNode>,
    pub geo: GeoDto,
    pub failover: crate::failover::FailoverState,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CoreInfo {
    pub kind: String,
    pub label: String,
    pub display_name: String,
    pub status: AssetStatus,
    pub status_label: String,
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
    pub log_path: String,
    pub launch_source: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusSnapshot {
    pub core: CoreStatus,
    pub kind: String,
    pub kind_label: String,
    pub core_dir: String,
    pub core_path: String,
    pub core_file_status: AssetStatus,
    pub core_file_status_label: String,
    pub geo: GeoDto,
    pub subscription: SubscriptionDto,
    pub run_mode: String,
    pub daemon: Option<DaemonDto>,
    pub web: Option<WebDto>,
    pub lan: LanDto,
    pub platform: PlatformDto,
    pub data_dir: String,
    pub storage: paths::StorageInfo,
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
    NodeTested(String),
    DelayProgress(DelayTestProgressDto),
    Connections(Connections),
    Logs(Vec<LogEntry>),
    Traffic(TrafficSnapshot),
    Job(Job),
    Toast(Toast),
}

