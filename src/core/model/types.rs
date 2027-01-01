use serde::{Deserialize, Serialize};

use crate::config::{CaptureMode, ProxyMode, PublicNode};
use crate::core::model::kind::CoreKind;
use crate::error::{AppError, AppResult};
use crate::system_proxy::SystemProxyStatus;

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
    pub capture_mode: CaptureMode,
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
    #[serde(skip_serializing)]
    pub epoch: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionRow {
    pub id: String,
    pub network: String,
    pub host: String,
    pub port: String,
    pub process: String,
    pub chains: Vec<String>,
    #[serde(default)]
    pub raw_chains: Vec<String>,
    #[serde(default)]
    pub rule: Option<String>,
    pub upload: u64,
    pub download: u64,
    pub start: String,
    #[serde(default)]
    pub active: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Connections {
    pub connections: Vec<ConnectionRow>,
    pub upload_total: u64,
    pub download_total: u64,
    pub bytes_known: bool,
    #[serde(default)]
    pub connection_history: bool,
}

impl Default for Connections {
    fn default() -> Self {
        Self {
            connections: Vec::new(),
            upload_total: 0,
            download_total: 0,
            bytes_known: true,
            connection_history: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ConnectionSummary {
    pub upload_total: u64,
    pub download_total: u64,
    pub count: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionMigrationOutcome {
    Completed,
    Unsupported,
}

#[derive(Clone, Debug)]
pub struct CoreSwitchResult {
    pub kind: CoreKind,
    pub previous_kind: CoreKind,
    pub was_running: bool,
    pub switched: bool,
    pub started: bool,
    pub fallback_to_system_proxy: bool,
    pub node_switch_error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestResult {
    pub name: String,
    pub delay: Option<u32>,
    pub alive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss_rate: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DelayRange {
    Minutes10,
    Minutes30,
    Hours1,
    Hours3,
    Hours6,
}

impl DelayRange {
    pub const ALL: [Self; 5] = [
        Self::Minutes10,
        Self::Minutes30,
        Self::Hours1,
        Self::Hours3,
        Self::Hours6,
    ];

    pub fn code(self) -> &'static str {
        match self {
            Self::Minutes10 => "10min",
            Self::Minutes30 => "30min",
            Self::Hours1 => "1h",
            Self::Hours3 => "3h",
            Self::Hours6 => "6h",
        }
    }

    pub fn seconds(self) -> i64 {
        match self {
            Self::Minutes10 => 10 * 60,
            Self::Minutes30 => 30 * 60,
            Self::Hours1 => 60 * 60,
            Self::Hours3 => 3 * 60 * 60,
            Self::Hours6 => 6 * 60 * 60,
        }
    }

    pub fn parse(raw: &str) -> AppResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "10min" => Ok(Self::Minutes10),
            "30min" => Ok(Self::Minutes30),
            "1h" => Ok(Self::Hours1),
            "3h" => Ok(Self::Hours3),
            "6h" => Ok(Self::Hours6),
            _ => Err(AppError::bad_request(
                "时间范围仅支持 10min / 30min / 1h / 3h / 6h",
            )),
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Minutes10 => Self::Minutes30,
            Self::Minutes30 => Self::Hours1,
            Self::Hours1 => Self::Hours3,
            Self::Hours3 => Self::Hours6,
            Self::Hours6 => Self::Minutes10,
        }
    }

    pub fn previous(self) -> Self {
        match self {
            Self::Minutes10 => Self::Hours6,
            Self::Minutes30 => Self::Minutes10,
            Self::Hours1 => Self::Minutes30,
            Self::Hours3 => Self::Hours1,
            Self::Hours6 => Self::Hours3,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DelayHistoryPoint {
    pub at: i64,
    pub delay: Option<u32>,
    pub alive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss_rate: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter: Option<u32>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DelayHistorySnapshot {
    pub name: String,
    pub range: String,
    pub current: Option<u32>,
    pub average: Option<u32>,
    pub p95: Option<u32>,
    pub success_rate: Option<f64>,
    pub current_loss_rate: Option<f64>,
    pub current_jitter: Option<u32>,
    pub points: Vec<DelayHistoryPoint>,
}

#[derive(Clone, Debug)]
pub enum CoreEvent {
    Status(CoreStatus),
    Traffic { up: u64, down: u64 },
    Nodes(Vec<PublicNode>),
    Log(LogEntry),
}

