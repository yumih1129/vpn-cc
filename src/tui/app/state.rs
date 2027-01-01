use std::future::Future;
use std::pin::Pin;

use crate::config::{CaptureMode, ProxyMode};
use crate::core::CoreKind;
use crate::platform_info::PlatformInfo;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    Overview,
    Nodes,
    Connections,
    Subscription,
    Core,
}

impl View {
    pub const ALL: [View; 5] = [
        View::Overview,
        View::Nodes,
        View::Connections,
        View::Subscription,
        View::Core,
    ];

    pub fn index(self) -> usize {
        match self {
            View::Overview => 0,
            View::Nodes => 1,
            View::Connections => 2,
            View::Subscription => 3,
            View::Core => 4,
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            View::Overview => "运行总览",
            View::Nodes => "代理节点",
            View::Connections => "连接监控",
            View::Subscription => "订阅管理",
            View::Core => "核心管理",
        }
    }

    pub fn from_index(index: usize) -> View {
        View::ALL[index.min(View::ALL.len() - 1)]
    }

    pub fn next(self) -> View {
        View::from_index((self.index() + 1) % View::ALL.len())
    }

    pub fn previous(self) -> View {
        View::from_index((self.index() + View::ALL.len() - 1) % View::ALL.len())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubscriptionField {
    Subscription,
    Mode,
    Rules,
    RuleTest,
    Probe,
    SubscriptionRefresh,
}

impl SubscriptionField {
    pub const ALL: [SubscriptionField; 6] = [
        SubscriptionField::Subscription,
        SubscriptionField::Mode,
        SubscriptionField::Rules,
        SubscriptionField::RuleTest,
        SubscriptionField::Probe,
        SubscriptionField::SubscriptionRefresh,
    ];

    pub fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|field| *field == self)
            .unwrap_or(0)
    }

    pub fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    pub fn previous(self) -> Self {
        Self::ALL[(self.index() + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreField {
    Kind,
    Dir,
    Port,
    Capture,
    Storage,
    Cdn,
    Download,
    Lan,
}

impl CoreField {
    pub const ALL: [CoreField; 8] = [
        CoreField::Kind,
        CoreField::Dir,
        CoreField::Port,
        CoreField::Capture,
        CoreField::Storage,
        CoreField::Cdn,
        CoreField::Download,
        CoreField::Lan,
    ];

    pub fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|field| *field == self)
            .unwrap_or(0)
    }

    pub fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    pub fn previous(self) -> Self {
        Self::ALL[(self.index() + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortMode {
    Default,
    Latency,
    Loss,
    Name,
}

impl SortMode {
    pub fn next(self) -> Self {
        match self {
            SortMode::Default => SortMode::Latency,
            SortMode::Latency => SortMode::Loss,
            SortMode::Loss => SortMode::Name,
            SortMode::Name => SortMode::Default,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SortMode::Default => "默认排序",
            SortMode::Latency => "延迟升序",
            SortMode::Loss => "丢包升序",
            SortMode::Name => "名称升序",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusFilter {
    All,
    Alive,
    Dead,
    Untested,
}

impl StatusFilter {
    pub fn next(self) -> Self {
        match self {
            StatusFilter::All => StatusFilter::Alive,
            StatusFilter::Alive => StatusFilter::Dead,
            StatusFilter::Dead => StatusFilter::Untested,
            StatusFilter::Untested => StatusFilter::All,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            StatusFilter::All => "全部",
            StatusFilter::Alive => "可用",
            StatusFilter::Dead => "不可用",
            StatusFilter::Untested => "未测速",
        }
    }

    pub fn matches(self, alive: Option<bool>) -> bool {
        match self {
            StatusFilter::All => true,
            StatusFilter::Alive => alive == Some(true),
            StatusFilter::Dead => alive == Some(false),
            StatusFilter::Untested => alive.is_none(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToastLevel {
    Info,
    Success,
    Warning,
    Error,
}

#[derive(Clone, Debug)]
pub struct Toast {
    pub message: String,
    pub level: ToastLevel,
    pub remaining: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfirmAction {
    StopCore,
    ResetRules,
    DeleteSubscription(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CdnRow {
    Mode,
    Mirror(usize),
    Direct,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateState {
    Checking,
    UpToDate(String),
    Newer { current: String, latest: String },
    Unavailable(String),
    NoVersion,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InstallTarget {
    Core(CoreKind),
    Geo,
}

impl InstallTarget {
    pub const ALL: [InstallTarget; 4] = [
        InstallTarget::Core(CoreKind::Mihomo),
        InstallTarget::Core(CoreKind::Xray),
        InstallTarget::Core(CoreKind::SingBox),
        InstallTarget::Geo,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Core(kind) => kind.label(),
            Self::Geo => "Geo 数据",
        }
    }

    pub fn command_args(self) -> Vec<&'static str> {
        match self {
            Self::Core(kind) => vec!["core", "install", kind.label(), "--force"],
            Self::Geo => vec!["geo", "install", "--force"],
        }
    }
}

#[derive(Clone, Debug)]
pub struct InstallTask {
    pub target: InstallTarget,
    pub percent: Option<u8>,
    pub speed: Option<String>,
}

#[derive(Clone, Debug)]
pub struct InstallProgress {
    pub target: InstallTarget,
    pub percent: Option<u8>,
    pub speed: Option<String>,
}

#[derive(Clone, Debug)]
pub enum MirrorProbeState {
    Probing,
    Ok(u64),
    Failed(String),
}

#[derive(Clone, Debug)]
pub struct MirrorEdit {
    pub index: usize,
    pub input: String,
    pub is_new: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppCommand {
    Quit,
    StartCore,
    StopCore,
    RefreshAll,
    ClearLogs,
    SelectNode(String),
    SetBackupNode(String),
    TestNode(String),
    TestAll,
    ImportSubscription(String),
    UseSubscription(String),
    RefreshSubscription(String),
    RefreshAllSubscriptions,
    ReplaceSubscription {
        old: String,
        new: String,
    },
    DeleteSubscription(String),
    SetMode(ProxyMode),
    SetCaptureMode(CaptureMode),
    SaveRules(Vec<String>),
    ResetRules,
    TestRules {
        target: String,
        rules: Vec<String>,
    },
    SetCoreKind(CoreKind),
    SetCoreDir(String),
    SetStorageField {
        field: crate::paths::StorageField,
        value: String,
    },
    SetRefreshMinutes(u32),
    SetSubscriptionRefreshHours(u32),
    SetHealthCheckUrl(String),
    SetProbe {
        samples: u8,
        concurrency: u8,
        timeout_ms: u32,
    },
    SetProxyPort(u16),
    InstallCore(InstallTarget),
    CheckUpdates,
    ProbeMirrors,
    SetLanShare(bool),
}

#[derive(Clone, Debug)]
pub struct UpdateCheckOutcome {
    pub versions: Vec<(InstallTarget, Option<String>)>,
    pub failed_local: Vec<String>,
    pub failed_latest: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct RuleTestOutcome {
    pub target: String,
    pub rule: Option<String>,
    pub outbound_mode: Option<String>,
    pub proxy_chain: Vec<String>,
    pub error: Option<String>,
}

pub struct BackgroundResult {
    pub level: ToastLevel,
    pub message: String,
    pub refresh: bool,
    pub settings_saved: bool,
    pub subscription_refresh_failed: bool,
    pub core_version: Option<String>,
    pub platform_info: Option<PlatformInfo>,
    pub mirror_probe: Option<Vec<crate::install::MirrorProbe>>,
    pub install_done: Option<InstallTarget>,
    pub install_failed: Option<(InstallTarget, String)>,
    pub update_versions: Option<UpdateCheckOutcome>,
    pub rules_saved: bool,
    pub core_kind_changed: bool,
    pub rule_test: Option<RuleTestOutcome>,
}

pub type BackgroundFuture = Pin<Box<dyn Future<Output = BackgroundResult> + Send>>;

pub enum CommandOutcome {
    Done,
    Quit,
    Background(BackgroundFuture),
}

