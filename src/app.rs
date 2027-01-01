use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::widgets::TableState;

use crate::config::{CaptureMode, ProxyMode, PublicNode};
use crate::core::asset::{self, AssetStatus};
use crate::core::{
    ConnectionSummary, Connections, CoreEvent, CoreKind, CoreState, CoreStatus, DelayHistorySnapshot,
    DelayRange, LogEntry, MihomoCore,
};
use crate::editor;
use crate::error::AppResult;
use crate::paths;
use crate::platform_info::PlatformInfo;
use crate::store::{lock_store, Store, SubscriptionEntry, MAX_SUBSCRIPTIONS};
use crate::subscription::{fetch_subscription_with_policy, SubscriptionFetchPolicy};
use crate::ui::theme::Theme;

pub const TRAFFIC_SAMPLES: usize = 60;
pub(crate) const MAX_LOG_LINES: usize = 200;
const TOAST_TICKS: u16 = 20;
const CORE_PROBE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

#[derive(PartialEq, Eq)]
struct CoreFileStamp {
    path: std::path::PathBuf,
    modified: Option<std::time::SystemTime>,
    created: Option<std::time::SystemTime>,
    len: u64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}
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

fn has_refresh_modifier(key: &KeyEvent) -> bool {
    let command_modifiers = KeyModifiers::CONTROL
        | KeyModifiers::ALT
        | KeyModifiers::SUPER
        | KeyModifiers::HYPER
        | KeyModifiers::META;
    key.modifiers.intersects(command_modifiers)
}

pub struct App {
    pub core: Arc<MihomoCore>,
    pub store: Arc<Mutex<Store>>,
    pub action_lock: Arc<tokio::sync::Mutex<()>>,
    pub theme: Theme,
    pub view: View,
    pub status: CoreStatus,
    pub core_available: bool,
    pub nodes: Vec<PublicNode>,
    pub failover: crate::failover::FailoverState,
    pub node_selected: usize,
    pub node_delay_range: DelayRange,
    pub node_delay_history: Option<DelayHistorySnapshot>,
    pub node_table: TableState,
    pub node_search: String,
    pub search_active: bool,
    pub protocol_filter: String,
    pub status_filter: StatusFilter,
    pub sort: SortMode,
    pub conns: Connections,
    pub conn_summary: ConnectionSummary,
    pub conn_selected: usize,
    pub conn_table: TableState,
    pub logs: VecDeque<LogEntry>,
    pub log_epoch: u64,
    pub traffic_down: VecDeque<u64>,
    pub traffic_up: VecDeque<u64>,
    pub current_down: u64,
    pub current_up: u64,
    pub subscription_focus: SubscriptionField,
    pub core_focus: CoreField,
    pub core_dir_input: String,
    pub core_dir_editing: bool,
    pub storage_selected: usize,
    pub storage_editing: bool,
    pub storage_input: String,
    pub port_input: String,
    pub port_editing: bool,
    pub subscription_input: String,
    pub subscription_editing: bool,
    pub health_check_input: String,
    pub health_check_editing: bool,
    pub probe_input: String,
    pub probe_editing: bool,
    pub probe_field: usize,
    pub subscription_edit_index: Option<usize>,
    pub subscription_selected: usize,
    pub rules_text: String,
    pub rules_editing: bool,
    pub rule_test_target: String,
    pub rule_test_result: Option<String>,
    pub rule_test_mode: Option<String>,
    pub rule_test_chain: Vec<String>,
    pub rule_test_error: Option<String>,
    pub rule_test_editing: bool,
    pub rule_test_pending: bool,
    rules_pending_save: Option<String>,
    pub rules_cursor: usize,
    pub rules_goal_column: Option<usize>,
    pub rules_scroll: usize,
    pub cursor_glyph_fallback: bool,
    pub confirm: Option<ConfirmAction>,
    pub toast: Option<Toast>,
    pub core_version: String,
    pub core_version_pending: bool,
    pub platform_info: PlatformInfo,
    pub platform_info_pending: bool,
    pub cdn_selected: usize,
    pub list_selected: usize,
    pub install_tasks: Vec<InstallTask>,
    pub install_failed: Vec<(InstallTarget, String)>,
    pub install_requests: Vec<InstallTarget>,
    pub mirror_edit: Option<MirrorEdit>,
    pub mirror_probe: HashMap<String, MirrorProbeState>,
    pub update_state: HashMap<InstallTarget, UpdateState>,
    pub update_check_pending: bool,
    pub lan_snapshot: crate::lan::LanSnapshot,
    lan_checked_at: Option<std::time::Instant>,
    lan_stale: bool,
    core_stamp: Option<CoreFileStamp>,
    core_probe_at: Option<std::time::Instant>,
    background_generation: u64,
    install_generation: u64,
    config_env_stamp: Option<[u8; 32]>,
    config_env_files: Vec<std::path::PathBuf>,
    config_core_dir: Option<String>,
    config_mihomo_path: Option<String>,
    config_core_dir_explicit: bool,
    config_mihomo_path_explicit: bool,
    pub stop_daemon_hosted: bool,
}

impl App {
    pub fn new(core: Arc<MihomoCore>, store: Arc<Mutex<Store>>) -> Self {
        let status = core.status();
        let mut app = Self {
            core,
            store,
            action_lock: Arc::new(tokio::sync::Mutex::new(())),
            theme: Theme::dark(),
            view: View::Overview,
            status,
            core_available: false,
            nodes: Vec::new(),
            failover: crate::failover::FailoverState::default(),
            node_selected: 0,
            node_delay_range: DelayRange::Minutes10,
            node_delay_history: None,
            node_table: TableState::default(),
            node_search: String::new(),
            search_active: false,
            protocol_filter: "all".to_string(),
            status_filter: StatusFilter::All,
            sort: SortMode::Default,
            conns: Connections::default(),
            conn_summary: ConnectionSummary::default(),
            conn_selected: 0,
            conn_table: TableState::default(),
            logs: VecDeque::new(),
            log_epoch: 0,
            traffic_down: VecDeque::new(),
            traffic_up: VecDeque::new(),
            current_down: 0,
            current_up: 0,
            subscription_focus: SubscriptionField::Subscription,
            core_focus: CoreField::Kind,
            core_dir_input: String::new(),
            core_dir_editing: false,
            storage_selected: 0,
            storage_editing: false,
            storage_input: String::new(),
            port_input: String::new(),
            port_editing: false,
            subscription_input: String::new(),
            subscription_editing: false,
            health_check_input: String::new(),
            health_check_editing: false,
            probe_input: String::new(),
            probe_editing: false,
            probe_field: 0,
            subscription_edit_index: None,
            subscription_selected: 0,
            rules_text: String::new(),
            rules_editing: false,
            rule_test_target: String::new(),
            rule_test_result: None,
            rule_test_mode: None,
            rule_test_chain: Vec::new(),
            rule_test_error: None,
            rule_test_editing: false,
            rule_test_pending: false,
            rules_pending_save: None,
            rules_cursor: 0,
            rules_goal_column: None,
            rules_scroll: 0,
            cursor_glyph_fallback: false,
            confirm: None,
            toast: None,
            core_version: String::new(),
            core_version_pending: true,
            platform_info: PlatformInfo::unknown(),
            platform_info_pending: true,
            cdn_selected: 0,
            list_selected: 0,
            install_tasks: Vec::new(),
            install_failed: Vec::new(),
            install_requests: Vec::new(),
            mirror_edit: None,
            mirror_probe: HashMap::new(),
            update_state: HashMap::new(),
            update_check_pending: false,
            lan_snapshot: crate::lan::LanSnapshot::default(),
            lan_checked_at: None,
            lan_stale: true,
            core_stamp: None,
            core_probe_at: None,
            background_generation: 0,
            install_generation: 0,
            config_env_stamp: None,
            config_env_files: paths::env_file_paths(),
            config_core_dir: None,
            config_mihomo_path: None,
            config_core_dir_explicit: false,
            config_mihomo_path_explicit: false,
            stop_daemon_hosted: false,
        };
        app.reload_core_stamp();
        app.init_config_env_state();
        app.refresh_failover_state();
        app
    }

    pub fn bootstrap_local(&mut self) {
        self.refresh_local();
        self.invalidate_lan();
        self.sync_texts();
        self.log_epoch = self.core.sync_log_epoch();
        self.logs = if self.core.external_running() {
            self.core.tail_log_file(MAX_LOG_LINES).into_iter().collect()
        } else {
            self.core.logs_cached().into_iter().collect()
        };
        self.log_epoch = self.core.log_epoch();
    }

    pub fn refresh_local(&mut self) {
        self.status = self.core.status();
        self.core_available = self.core.resolve_core_path().is_ok();
        self.clamp_selection();
    }

    pub fn refresh_failover_state(&mut self) -> bool {
        let state = {
            let store = lock_store(&self.store);
            crate::failover::read_state(store.file_path())
        };
        if state == self.failover {
            return false;
        }
        let previous_alert = self.failover.alert_signature();
        self.failover = state;
        let next_alert = self.failover.alert_signature();
        if next_alert.is_some() && next_alert != previous_alert {
            self.push_toast(ToastLevel::Error, self.failover.alert_message());
        }
        true
    }

    pub fn handle_core_kind_changed(&mut self) {
        let failover = {
            let store = lock_store(&self.store);
            crate::failover::read_state(store.file_path())
        };
        self.failover = failover;
        self.reset_core_runtime_state();
        self.reload_core_stamp();
        self.invalidate_lan();
        self.rule_test_result = None;
        self.rule_test_mode = None;
        self.rule_test_chain.clear();
        self.rule_test_error = None;
        self.rule_test_pending = false;
    }

    pub fn sync_external_status(&mut self, status: CoreStatus) -> bool {
        let changed =
            runtime_state_changed(self.status.state, self.status.pid, status.state, status.pid)
                || self.status.running != status.running
                || self.status.busy != status.busy
                || self.status.version != status.version
                || self.status.last_error != status.last_error
                || self.status.mixed_port != status.mixed_port
                || self.status.proxy_mode != status.proxy_mode
                || self.status.system_proxy.enabled != status.system_proxy.enabled
                || self.status.restart_pending != status.restart_pending
                || self.status.crash_restarts != status.crash_restarts;
        if changed {
            self.status = status;
            self.core_available = self.core.resolve_core_path().is_ok();
            if !self.status.running {
                self.clear_runtime_activity();
            }
        }
        changed
    }

    fn clear_runtime_activity(&mut self) {
        self.conns = Connections::default();
        self.conn_summary = ConnectionSummary::default();
        self.conn_selected = 0;
        self.current_up = 0;
        self.current_down = 0;
        self.traffic_up.clear();
        self.traffic_down.clear();
    }

    pub fn invalidate_lan(&mut self) {
        self.lan_stale = true;
    }

    pub fn bump_background_generation(&mut self) -> u64 {
        self.background_generation = self.background_generation.wrapping_add(1);
        self.background_generation
    }

    pub fn background_generation(&self) -> u64 {
        self.background_generation
    }

    pub fn install_generation(&self) -> u64 {
        self.install_generation
    }

    pub fn lan_due(&self) -> bool {
        const TTL: std::time::Duration = std::time::Duration::from_secs(30);
        self.lan_stale || self.lan_checked_at.map_or(true, |at| at.elapsed() >= TTL)
    }

    pub fn begin_lan(&mut self) {
        self.lan_stale = false;
    }

    pub fn lan_query(&self) -> (u16, Option<std::path::PathBuf>) {
        let fallback = paths::core_dir().join(self.core.core_kind().file_name());
        (
            self.status.mixed_port,
            Some(self.core.resolve_core_path().unwrap_or(fallback)),
        )
    }

    pub fn apply_lan(&mut self, snapshot: crate::lan::LanSnapshot) {
        self.lan_snapshot = snapshot;
        self.lan_checked_at = Some(std::time::Instant::now());
    }

    pub fn apply_probe_fields(&mut self, result: &mut BackgroundResult) -> bool {
        let mut applied = false;
        if let Some(version) = result.core_version.take() {
            self.core_version = version;
            applied = true;
        }
        if let Some(info) = result.platform_info.take() {
            self.platform_info = info;
            applied = true;
        }
        if let Some(probes) = result.mirror_probe.take() {
            self.mirror_probe = probes
                .into_iter()
                .map(|probe| {
                    let state = if probe.ok {
                        MirrorProbeState::Ok(probe.millis.unwrap_or_default())
                    } else {
                        MirrorProbeState::Failed(probe.error)
                    };
                    (probe.prefix, state)
                })
                .collect();
            applied = true;
        }
        if let Some(versions) = result.update_versions.take() {
            self.apply_update_versions(versions);
            applied = true;
        }
        applied
    }

    pub fn apply_background(&mut self, mut result: BackgroundResult) {
        if !result.message.is_empty() {
            let message = std::mem::take(&mut result.message);
            self.push_toast(result.level, message);
        }
        self.apply_probe_fields(&mut result);
        if let Some(target) = result.install_done {
            self.install_tasks.retain(|task| task.target != target);
            self.install_failed
                .retain(|(failed_target, _)| *failed_target != target);
            self.reset_core_runtime_state();
            self.core_stamp = None;
            self.core_probe_at = None;
            self.reload_core_stamp();
        }
        if let Some(failed) = result.install_failed {
            self.install_failed.push(failed);
        }
        if let Some(outcome) = result.rule_test.take() {
            if outcome.target == self.rule_test_target.trim() {
                self.rule_test_pending = false;
                if let Some(error) = outcome.error {
                    self.rule_test_error = Some(error);
                    self.rule_test_result = None;
                    self.rule_test_mode = None;
                    self.rule_test_chain.clear();
                } else {
                    self.rule_test_error = None;
                    self.rule_test_result =
                        Some(outcome.rule.unwrap_or_else(|| "--".to_string()));
                    self.rule_test_mode = outcome.outbound_mode;
                    self.rule_test_chain = outcome.proxy_chain;
                }
            }
        }
        if result.rules_saved {
            self.rule_test_result = None;
            self.rule_test_mode = None;
            self.rule_test_chain.clear();
            self.rule_test_error = None;
            self.rule_test_pending = false;
            let current = self.rules_text.clone();
            match self.rules_pending_save.take() {
                Some(snapshot) if snapshot == current => {
                    self.rules_editing = false;
                }
                Some(_) => {
                    self.push_toast(
                        ToastLevel::Info,
                        "规则已保存，但编辑内容在保存期间已修改，未退出编辑".to_string(),
                    );
                }
                None => {
                    self.rules_editing = false;
                }
            }
        }
        self.refresh_local();
        self.sync_texts();
    }

    fn apply_update_versions(&mut self, outcome: UpdateCheckOutcome) {
        let UpdateCheckOutcome {
            versions,
            failed_local,
            failed_latest,
        } = outcome;
        self.update_state.clear();
        let mut newer: Vec<String> = Vec::new();
        for (target, version) in versions {
            let kind = match target {
                InstallTarget::Core(kind) => kind,
                InstallTarget::Geo => {
                    if self.target_installed(InstallTarget::Geo) {
                        self.update_state.insert(target, UpdateState::NoVersion);
                    }
                    continue;
                }
            };
            if failed_latest.iter().any(|label| label == kind.label()) {
                if self.target_installed(target) {
                    self.update_state.insert(
                        target,
                        UpdateState::Unavailable("最新版本探测失败".to_string()),
                    );
                }
                continue;
            }
            let Some(current) = version else {
                if failed_local.iter().any(|label| label == kind.label()) {
                    self.update_state.insert(
                        target,
                        UpdateState::Unavailable("本地版本探测失败".to_string()),
                    );
                }
                continue;
            };
            let Some(latest) = crate::install::cached_latest_version(kind) else {
                self.update_state.insert(
                    target,
                    UpdateState::Unavailable("最新版本探测失败".to_string()),
                );
                continue;
            };
            if crate::install::is_newer_version(&latest, &current) {
                let latest_number = latest.trim_start_matches('v').to_string();
                newer.push(format!("{} v{latest_number}", kind.label()));
                self.update_state.insert(
                    target,
                    UpdateState::Newer {
                        current,
                        latest: format!("v{latest_number}"),
                    },
                );
            } else {
                self.update_state
                    .insert(target, UpdateState::UpToDate(current));
            }
        }
        let message = crate::install::check_updates_message(&newer, &failed_local, &failed_latest);
        let level = if !failed_local.is_empty() || !failed_latest.is_empty() {
            ToastLevel::Warning
        } else if newer.is_empty() {
            ToastLevel::Info
        } else {
            ToastLevel::Success
        };
        self.push_toast(level, message);
    }

    fn target_core_path(&self, kind: CoreKind) -> std::path::PathBuf {
        self.core.core_file_target(kind)
    }

    pub fn target_status(&self, target: InstallTarget) -> AssetStatus {
        if self.install_tasks.iter().any(|task| task.target == target)
            || self.install_requests.contains(&target)
        {
            return AssetStatus::Downloading;
        }
        match target {
            InstallTarget::Core(kind) => asset::core_file(&self.target_core_path(kind)),
            InstallTarget::Geo => asset::geo_overall(&paths::runtime_dir(), self.core.core_kind()),
        }
    }

    pub fn target_installed(&self, target: InstallTarget) -> bool {
        self.target_status(target).is_ready()
    }

    pub(crate) fn install_blocked_reason(&self, target: InstallTarget) -> Option<String> {
        let status = self.core.status();
        active_install_blocked(self.core.core_kind(), target, status.state, status.busy)
    }

    fn core_change_blocked(&mut self, action: &str) -> bool {
        let local_installing = self
            .install_tasks
            .iter()
            .any(|task| matches!(task.target, InstallTarget::Core(_)))
            || self
                .install_requests
                .iter()
                .any(|target| matches!(target, InstallTarget::Core(_)));
        if let Some(message) = core_change_blocked_message(
            local_installing,
            crate::install::core_install_in_progress(),
            action,
        ) {
            self.push_toast(ToastLevel::Error, message);
            return true;
        }
        false
    }

    pub fn apply_nodes(&mut self, nodes: Vec<PublicNode>) {
        self.nodes = nodes;
        self.clamp_selection();
    }

    pub fn current_node(&self) -> Option<PublicNode> {
        self.nodes.iter().find(|node| node.selected).cloned()
    }

    pub fn apply_conns(&mut self, conns: Connections) {
        if !self.status.running {
            return;
        }
        self.conn_summary = ConnectionSummary {
            upload_total: conns.upload_total,
            download_total: conns.download_total,
            count: conns.connections.len(),
        };
        self.conns = conns;
        if self.conns.connections.is_empty() {
            self.conn_selected = 0;
        } else {
            self.conn_selected = self.conn_selected.min(self.conns.connections.len() - 1);
        }
    }

    pub fn apply_conn_summary(&mut self, summary: ConnectionSummary) {
        if !self.status.running {
            return;
        }
        self.conn_summary = summary;
    }

    pub async fn sync_core(&mut self) {
        self.status = self.core.status();
        self.core_available = self.core.resolve_core_path().is_ok();
        self.nodes = self.core.list_nodes().await;
        self.conns = self.core.get_connections().await;
        self.conn_summary = ConnectionSummary {
            upload_total: self.conns.upload_total,
            download_total: self.conns.download_total,
            count: self.conns.connections.len(),
        };
        self.clamp_selection();
    }

    fn core_file_stamp(path: &std::path::Path) -> Option<CoreFileStamp> {
        let metadata = std::fs::metadata(path).ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Some(CoreFileStamp {
                path: path.to_path_buf(),
                modified: metadata.modified().ok(),
                created: metadata.created().ok(),
                len: metadata.len(),
                dev: metadata.dev(),
                ino: metadata.ino(),
            })
        }
        #[cfg(not(unix))]
        {
            Some(CoreFileStamp {
                path: path.to_path_buf(),
                modified: metadata.modified().ok(),
                created: metadata.created().ok(),
                len: metadata.len(),
            })
        }
    }

    fn resolve_core_executable_stamp(&self) -> Option<CoreFileStamp> {
        let path = self.core.resolve_core_path().ok()?;
        Self::core_file_stamp(&path)
    }

    fn cached_core_executable_stamp(&self) -> Option<CoreFileStamp> {
        let stamp = self.core_stamp.as_ref()?;
        Self::core_file_stamp(&stamp.path)
    }

    fn reload_core_stamp(&mut self) {
        self.core_stamp = self.resolve_core_executable_stamp();
        self.core_probe_at = Some(std::time::Instant::now());
    }

    fn snapshot_env_files(
        files: &[std::path::PathBuf],
    ) -> Option<([u8; 32], Option<String>, Option<String>)> {
        paths::snapshot_env_files(files)
    }

    fn reload_config_env_stamp(&mut self) {
        match Self::snapshot_env_files(&self.config_env_files) {
            Some((stamp, core_dir, mihomo_path)) => {
                self.config_env_stamp = Some(stamp);
                self.config_core_dir = core_dir;
                self.config_mihomo_path = mihomo_path;
            }
            None => {
                self.config_env_stamp = None;
            }
        }
    }

    fn init_config_env_state(&mut self) {
        self.reload_config_env_stamp();
        let env_core_dir = std::env::var("CORE_DIR")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        self.config_core_dir_explicit =
            env_core_dir.is_some() && !paths::env_file_key_loaded("CORE_DIR");
        let env_mihomo_path = std::env::var("MIHOMO_PATH")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        self.config_mihomo_path_explicit =
            env_mihomo_path.is_some() && !paths::env_file_key_loaded("MIHOMO_PATH");
    }

    fn apply_config_env_values(
        &mut self,
        core_dir: Option<String>,
        mihomo_path: Option<String>,
    ) -> bool {
        let mut changed = false;
        if core_dir != self.config_core_dir {
            if !self.config_core_dir_explicit {
                paths::set_runtime_core_dir(core_dir.as_deref().unwrap_or(""));
                changed = true;
            }
            self.config_core_dir = core_dir;
        }
        if mihomo_path != self.config_mihomo_path {
            if !self.config_mihomo_path_explicit {
                paths::set_runtime_mihomo_path(mihomo_path.as_deref());
                changed = true;
            }
            self.config_mihomo_path = mihomo_path;
        }
        if changed {
            self.core_stamp = None;
            self.core_probe_at = None;
            self.reload_core_stamp();
            self.reset_core_runtime_state();
            self.refresh_local();
            self.invalidate_lan();
        }
        changed
    }

    fn apply_config_env_changes(&mut self) -> bool {
        if self.core.is_transitioning() || self.core.status().state != CoreState::Stopped {
            return false;
        }
        let Some((stamp, core_dir, mihomo_path)) = Self::snapshot_env_files(&self.config_env_files)
        else {
            return false;
        };
        if Some(stamp) == self.config_env_stamp {
            return false;
        }
        self.config_env_stamp = Some(stamp);
        self.apply_config_env_values(core_dir, mihomo_path)
    }

    fn reset_core_runtime_state(&mut self) {
        self.core_version.clear();
        self.core_version_pending = true;
        self.update_state.clear();
        self.update_check_pending = false;
    }

    fn refresh_core_stamp(&mut self) -> bool {
        let mut probed = false;
        let stamp = if let Some(stamp) = self.cached_core_executable_stamp() {
            Some(stamp)
        } else {
            if self.core_stamp.is_none()
                && self
                    .core_probe_at
                    .is_some_and(|at| at.elapsed() < CORE_PROBE_INTERVAL)
            {
                return false;
            }
            probed = true;
            self.resolve_core_executable_stamp()
        };
        if probed {
            self.core_probe_at = Some(std::time::Instant::now());
        }
        if stamp == self.core_stamp {
            return false;
        }
        self.core_stamp = stamp;
        self.reset_core_runtime_state();
        self.refresh_local();
        self.invalidate_lan();
        true
    }

    /// 检测并载入其他进程对设置文件或核心文件的修改；返回是否发生刷新。
    pub fn poll_store_changes(&mut self) -> bool {
        if self.core.is_transitioning() {
            return false;
        }
        let mut changed = false;
        let before_kind = self.core.core_kind();
        let result = {
            let mut store = lock_store(&self.store);
            store.reload_if_changed()
        };
        match result {
            Ok((true, warning)) => {
                let corrupted = warning
                    .as_deref()
                    .is_some_and(|text| text.contains("已损坏"));
                self.sync_texts();
                self.refresh_local();
                self.invalidate_lan();
                if corrupted {
                    self.reset_core_runtime_state();
                    self.core_stamp = None;
                    self.core_probe_at = None;
                    self.push_toast(
                        ToastLevel::Error,
                        format!("设置自动重载失败：{}", warning.unwrap_or_default()),
                    );
                } else {
                    if self.core.core_kind() != before_kind {
                        self.reset_core_runtime_state();
                        self.core_stamp = None;
                        self.core_probe_at = None;
                    }
                    changed = true;
                }
            }
            Ok((false, _)) => {}
            Err(error) => {
                self.push_toast(
                    ToastLevel::Error,
                    format!("设置自动重载失败：{}", error.message),
                );
            }
        }
        if self.apply_config_env_changes() {
            changed = true;
        }
        if self.refresh_core_stamp() {
            changed = true;
        }
        if changed {
            self.bump_background_generation();
        }
        changed
    }

    pub fn sync_texts(&mut self) {
        let (rules, url, health_url) = {
            let store = lock_store(&self.store);
            (
                store.settings().rules.join("\n"),
                store.settings().subscription_url.clone(),
                store.settings().health_check_url.clone(),
            )
        };
        if !self.rules_editing {
            self.rules_text = rules;
            self.rules_cursor = editor::char_len(&self.rules_text);
            self.rules_goal_column = None;
            self.rules_scroll = 0;
        }
        if !self.subscription_editing {
            self.subscription_input = url;
        }
        if !self.health_check_editing {
            self.health_check_input = health_url;
        }
    }

    pub fn push_toast(&mut self, level: ToastLevel, message: String) {
        if level == ToastLevel::Error {
            let duplicate = self
                .logs
                .front()
                .is_some_and(|entry| entry.level == "error" && entry.message == message);
            if !duplicate {
                self.logs.push_front(LogEntry {
                    timestamp: crate::store::now_iso(),
                    level: "error".to_string(),
                    message: message.clone(),
                    chain: None,
                    epoch: self.log_epoch,
                });
                while self.logs.len() > MAX_LOG_LINES {
                    self.logs.pop_back();
                }
            }
        }
        self.toast = Some(Toast {
            message,
            level,
            remaining: TOAST_TICKS,
        });
    }

    pub fn tick(&mut self) {
        if let Some(toast) = &mut self.toast {
            if toast.remaining <= 1 {
                self.toast = None;
            } else {
                toast.remaining -= 1;
            }
        }
    }

    pub fn apply_event(&mut self, event: CoreEvent) {
        match event {
            CoreEvent::Status(status) => {
                self.status = status;
                if !self.status.running {
                    self.clear_runtime_activity();
                }
            }
            CoreEvent::Traffic { up, down } => {
                if !self.status.running {
                    return;
                }
                self.current_up = up;
                self.current_down = down;
                push_sample(&mut self.traffic_up, up);
                push_sample(&mut self.traffic_down, down);
            }
            CoreEvent::Nodes(nodes) => {
                self.nodes = nodes;
                self.clamp_selection();
            }
            CoreEvent::Log(entry) => self.apply_log_entry(entry),
        }
    }

    fn apply_log_entry(&mut self, entry: LogEntry) {
        if entry.epoch > self.log_epoch {
            self.log_epoch = entry.epoch;
            self.logs.clear();
        }
        if entry.epoch < self.log_epoch {
            return;
        }
        self.logs.push_front(entry);
        while self.logs.len() > MAX_LOG_LINES {
            self.logs.pop_back();
        }
    }

    pub fn apply_logs(&mut self, entries: Vec<LogEntry>) {
        for entry in entries {
            self.apply_log_entry(entry);
        }
    }

    pub fn filtered_nodes(&self) -> Vec<usize> {
        let needle = self.node_search.trim().to_lowercase();
        let mut indices: Vec<usize> = self
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, node)| {
                let matches_search = needle.is_empty()
                    || node.name.to_lowercase().contains(&needle)
                    || node.server.to_lowercase().contains(&needle)
                    || node.kind.to_lowercase().contains(&needle);
                let matches_protocol =
                    self.protocol_filter == "all" || node.kind == self.protocol_filter;
                matches_search && matches_protocol && self.status_filter.matches(node.alive)
            })
            .map(|(index, _)| index)
            .collect();
        match self.sort {
            SortMode::Default => {}
            SortMode::Name => indices.sort_by(|a, b| self.nodes[*a].name.cmp(&self.nodes[*b].name)),
            SortMode::Loss => indices.sort_by(|a, b| {
                let left = self.nodes[*a].loss_rate;
                let right = self.nodes[*b].loss_rate;
                match (left, right) {
                    (Some(left), Some(right)) => left.total_cmp(&right),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                }
            }),
            SortMode::Latency => indices.sort_by_key(|index| {
                let node = &self.nodes[*index];
                let delay = match node.alive {
                    Some(false) => None,
                    _ => node.delay.filter(|delay| *delay > 0),
                };
                (delay.is_none(), delay.unwrap_or(0))
            }),
        }
        indices
    }

    fn clamp_selection(&mut self) {
        let filtered = self.filtered_nodes();
        if filtered.is_empty() {
            self.node_selected = 0;
        } else {
            self.node_selected = self.node_selected.min(filtered.len() - 1);
        }
    }

    pub fn selected_node(&self) -> Option<PublicNode> {
        let filtered = self.filtered_nodes();
        let index = *filtered.get(self.node_selected)?;
        self.nodes.get(index).cloned()
    }

    fn protocol_options(&self) -> Vec<String> {
        let mut options = vec!["all".to_string()];
        for node in &self.nodes {
            if !options.contains(&node.kind) {
                options.push(node.kind.clone());
            }
        }
        options
    }

    fn cycle_protocol(&mut self) {
        let options = self.protocol_options();
        let current = options
            .iter()
            .position(|option| *option == self.protocol_filter)
            .unwrap_or(0);
        self.protocol_filter = options[(current + 1) % options.len()].clone();
    }

    fn saved_subscription_url(&self) -> String {
        let store = lock_store(&self.store);
        store.settings().subscription_url.clone()
    }

    fn saved_health_check_url(&self) -> String {
        let store = lock_store(&self.store);
        store.settings().health_check_url.clone()
    }

    fn saved_probe_settings(&self) -> (u8, u8, u32) {
        let store = lock_store(&self.store);
        let settings = store.settings();
        (
            settings.probe_samples,
            settings.probe_concurrency,
            settings.probe_timeout_ms,
        )
    }

    fn subscription_entries(&self) -> Vec<SubscriptionEntry> {
        let store = lock_store(&self.store);
        store.settings().subscriptions.clone()
    }

    fn clamp_subscription_selection(&mut self, len: usize) {
        if len == 0 {
            self.subscription_selected = 0;
        } else if self.subscription_selected >= len {
            self.subscription_selected = len - 1;
        }
    }

    fn saved_rules_text(&self) -> String {
        let store = lock_store(&self.store);
        store.settings().rules.join("\n")
    }

    fn current_mode(&self) -> ProxyMode {
        if self.status.state == CoreState::Stopped {
            return lock_store(&self.store).settings().proxy_mode;
        }
        self.status.proxy_mode
    }

    fn other_mode(&self) -> ProxyMode {
        match self.current_mode() {
            ProxyMode::Global => ProxyMode::Rule,
            ProxyMode::Rule => ProxyMode::Global,
        }
    }

    fn previous_mode(&self) -> Option<ProxyMode> {
        match self.current_mode() {
            ProxyMode::Global => None,
            ProxyMode::Rule => Some(ProxyMode::Global),
        }
    }

    fn next_mode(&self) -> Option<ProxyMode> {
        match self.current_mode() {
            ProxyMode::Global => Some(ProxyMode::Rule),
            ProxyMode::Rule => None,
        }
    }

    pub fn refresh_minutes(&self) -> u32 {
        let store = lock_store(&self.store);
        store.settings().refresh_minutes
    }

    fn next_refresh_minutes(&self) -> u32 {
        let current = self.refresh_minutes();
        let options = crate::store::REFRESH_MINUTE_OPTIONS;
        let index = options
            .iter()
            .position(|value| *value == current)
            .unwrap_or(0);
        options[(index + 1) % options.len()]
    }

    pub fn subscription_refresh_hours(&self) -> u32 {
        let store = lock_store(&self.store);
        store.settings().subscription_refresh_hours
    }

    fn next_subscription_refresh_hours(&self) -> u32 {
        let current = self.subscription_refresh_hours();
        let options = crate::store::SUBSCRIPTION_REFRESH_HOUR_OPTIONS;
        let index = options
            .iter()
            .position(|value| *value == current)
            .unwrap_or(0);
        options[(index + 1) % options.len()]
    }

    fn prev_subscription_refresh_hours(&self) -> u32 {
        let current = self.subscription_refresh_hours();
        let options = crate::store::SUBSCRIPTION_REFRESH_HOUR_OPTIONS;
        let index = options
            .iter()
            .position(|value| *value == current)
            .unwrap_or(0);
        options[(index + options.len() - 1) % options.len()]
    }

    fn toggle_core_commands(&mut self) -> Vec<AppCommand> {
        self.status = self.core.status();
        match self.status.state {
            CoreState::Running | CoreState::Starting => {
                self.stop_daemon_hosted = self.core.hosted_by_daemon();
                self.confirm = Some(ConfirmAction::StopCore);
                Vec::new()
            }
            CoreState::Stopping => Vec::new(),
            CoreState::Stopped => vec![AppCommand::StartCore],
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> Vec<AppCommand> {
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
        {
            return vec![AppCommand::Quit];
        }
        if let Some(action) = self.confirm.clone() {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    self.confirm = None;
                    return match action {
                        ConfirmAction::StopCore => vec![AppCommand::StopCore],
                        ConfirmAction::ResetRules => vec![AppCommand::ResetRules],
                        ConfirmAction::DeleteSubscription(url) => {
                            vec![AppCommand::DeleteSubscription(url)]
                        }
                    };
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => self.confirm = None,
                _ => {}
            }
            return Vec::new();
        }
        if self.subscription_editing {
            return self.handle_subscription_edit(key);
        }
        if self.health_check_editing {
            return self.handle_health_check_edit(key);
        }
        if self.probe_editing {
            return self.handle_probe_edit(key);
        }
        if self.rule_test_editing {
            return self.handle_rule_test_edit(key);
        }
        if self.rules_editing {
            return self.handle_rules_edit(key);
        }
        if self.core_dir_editing {
            return self.handle_core_dir_edit(key);
        }
        if self.storage_editing {
            return self.handle_storage_edit(key);
        }
        if self.port_editing {
            return self.handle_port_edit(key);
        }
        if self.mirror_edit.is_some() {
            return self.handle_mirror_edit(key);
        }
        if self.search_active {
            return self.handle_search_edit(key);
        }
        match key.code {
            KeyCode::Char('q') | KeyCode::Char('Q') => return vec![AppCommand::Quit],
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                return vec![AppCommand::Quit];
            }
            KeyCode::Char('1') => self.view = View::Overview,
            KeyCode::Char('2') => self.view = View::Nodes,
            KeyCode::Char('3') => self.view = View::Connections,
            KeyCode::Char('4') => self.view = View::Subscription,
            KeyCode::Char('5') => self.view = View::Core,
            KeyCode::Tab => self.view = self.view.next(),
            KeyCode::BackTab => self.view = self.view.previous(),
            KeyCode::Char('T') => self.theme = self.theme.toggle(),
            KeyCode::Char('r') | KeyCode::Char('R')
                if self.view != View::Subscription || has_refresh_modifier(&key) =>
            {
                return vec![AppCommand::RefreshAll]
            }
            KeyCode::Char('s') => return self.toggle_core_commands(),
            _ => {}
        }
        match self.view {
            View::Overview => {
                if matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C')) {
                    vec![AppCommand::ClearLogs]
                } else {
                    Vec::new()
                }
            }
            View::Connections => self.handle_connections_key(key),
            View::Nodes => self.handle_nodes_key(key),
            View::Subscription => self.handle_subscription_key(key),
            View::Core => self.handle_core_key(key),
        }
    }

    fn handle_connections_key(&mut self, key: KeyEvent) -> Vec<AppCommand> {
        let len = self.conns.connections.len();
        if len == 0 {
            self.conn_selected = 0;
            return Vec::new();
        }
        match key.code {
            KeyCode::Down | KeyCode::Char('j') => {
                self.conn_selected = (self.conn_selected + 1).min(len - 1);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.conn_selected = self.conn_selected.saturating_sub(1);
            }
            KeyCode::Home => self.conn_selected = 0,
            KeyCode::End => self.conn_selected = len - 1,
            KeyCode::PageDown => self.conn_selected = (self.conn_selected + 10).min(len - 1),
            KeyCode::PageUp => self.conn_selected = self.conn_selected.saturating_sub(10),
            _ => {}
        }
        Vec::new()
    }

    fn handle_subscription_edit(&mut self, key: KeyEvent) -> Vec<AppCommand> {
        match key.code {
            KeyCode::Esc => {
                self.subscription_editing = false;
                self.subscription_edit_index = None;
                self.subscription_input = self.saved_subscription_url();
            }
            KeyCode::Enter => {
                let url = self.subscription_input.trim().to_string();
                if url.is_empty() {
                    self.push_toast(ToastLevel::Error, "订阅地址不能为空".to_string());
                    return Vec::new();
                }
                if let Some(index) = self.subscription_edit_index {
                    let old_url = {
                        let store = lock_store(&self.store);
                        store
                            .settings()
                            .subscriptions
                            .get(index)
                            .map(|entry| entry.url.clone())
                    };
                    let Some(old_url) = old_url else {
                        self.subscription_editing = false;
                        self.subscription_edit_index = None;
                        self.push_toast(
                            ToastLevel::Error,
                            "订阅已不存在，请重新选择".to_string(),
                        );
                        return Vec::new();
                    };
                    let is_current = {
                        let store = lock_store(&self.store);
                        store.settings().subscription_url == old_url
                    };
                    if is_current {
                        self.subscription_editing = false;
                        self.subscription_edit_index = None;
                        self.subscription_input = url.clone();
                        return vec![AppCommand::ReplaceSubscription { old: old_url, new: url }];
                    }
                    let result = {
                        let mut store = lock_store(&self.store);
                        store
                            .edit_subscription_entry(&old_url, &url)
                            .map(|_| ())
                            .map_err(|error| error.message)
                    };
                    match result {
                        Ok(()) => {
                            self.subscription_editing = false;
                            self.subscription_edit_index = None;
                            self.push_toast(
                                ToastLevel::Success,
                                format!("已修改订阅地址：{url}"),
                            );
                        }
                        Err(message) => self.push_toast(ToastLevel::Error, message),
                    }
                    return Vec::new();
                }
                let outcome = {
                    let mut store = lock_store(&self.store);
                    let was_empty = store.settings().subscriptions.is_empty();
                    match store.add_subscription(&url) {
                        Ok(_) => {
                            let index = store.settings().subscriptions.len() - 1;
                            Ok((index, was_empty))
                        }
                        Err(error) => Err(error.message),
                    }
                };
                match outcome {
                    Ok((index, was_empty)) => {
                        self.subscription_editing = false;
                        self.subscription_edit_index = None;
                        self.subscription_selected = index;
                        if was_empty {
                            self.subscription_input = url.clone();
                            return vec![AppCommand::ImportSubscription(url)];
                        }
                        self.push_toast(
                            ToastLevel::Success,
                            format!("已添加订阅：{url}"),
                        );
                    }
                    Err(message) => self.push_toast(ToastLevel::Error, message),
                }
            }
            KeyCode::Backspace => {
                self.subscription_input.pop();
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.subscription_input.clear();
            }
            KeyCode::Char(character)
                if !key.modifiers.contains(KeyModifiers::CONTROL)
                    && self.subscription_input.chars().count() < 4096 =>
            {
                self.subscription_input.push(character);
            }
            _ => {}
        }
        Vec::new()
    }

    fn handle_health_check_edit(&mut self, key: KeyEvent) -> Vec<AppCommand> {
        match key.code {
            KeyCode::Esc => {
                self.health_check_editing = false;
                self.health_check_input = self.saved_health_check_url();
            }
            KeyCode::Enter => {
                let url = self.health_check_input.trim().to_string();
                match crate::config::normalize_health_check_url(&url) {
                    Ok(normalized) => {
                        self.health_check_editing = false;
                        self.health_check_input = normalized.clone();
                        return vec![AppCommand::SetHealthCheckUrl(normalized)];
                    }
                    Err(error) => self.push_toast(ToastLevel::Error, error.message),
                }
            }
            KeyCode::Backspace => {
                self.health_check_input.pop();
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.health_check_input.clear();
            }
            KeyCode::Char(character)
                if !key.modifiers.contains(KeyModifiers::CONTROL)
                    && self.health_check_input.chars().count() < 2048 =>
            {
                self.health_check_input.push(character);
            }
            _ => {}
        }
        Vec::new()
    }

    fn handle_probe_edit(&mut self, key: KeyEvent) -> Vec<AppCommand> {
        match key.code {
            KeyCode::Esc => {
                self.probe_editing = false;
                self.probe_input.clear();
            }
            KeyCode::Enter => {
                let raw = self.probe_input.trim().to_string();
                let (mut samples, mut concurrency, mut timeout_ms) = self.saved_probe_settings();
                let parsed: Result<(), String> = match self.probe_field {
                    2 => raw
                        .parse::<u8>()
                        .map_err(|_| "采样次数仅支持 1–10".to_string())
                        .map(|value| samples = value),
                    3 => raw
                        .parse::<u8>()
                        .map_err(|_| "并发数仅支持 1–32".to_string())
                        .map(|value| concurrency = value),
                    4 => raw
                        .parse::<u32>()
                        .map_err(|_| "单次超时仅支持 1000–15000 毫秒".to_string())
                        .map(|value| timeout_ms = value),
                    _ => Ok(()),
                };
                match parsed {
                    Ok(()) => {
                        match crate::store::validate_probe_settings(samples, concurrency, timeout_ms)
                        {
                            Ok(()) => {
                                self.probe_editing = false;
                                self.probe_input.clear();
                                return vec![AppCommand::SetProbe {
                                    samples,
                                    concurrency,
                                    timeout_ms,
                                }];
                            }
                            Err(error) => self.push_toast(ToastLevel::Error, error.message),
                        }
                    }
                    Err(message) => self.push_toast(ToastLevel::Error, message),
                }
            }
            KeyCode::Backspace => {
                self.probe_input.pop();
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.probe_input.clear();
            }
            KeyCode::Char(character)
                if !key.modifiers.contains(KeyModifiers::CONTROL)
                    && self.probe_input.chars().count() < 8 =>
            {
                self.probe_input.push(character);
            }
            _ => {}
        }
        Vec::new()
    }

    fn clear_rule_test_output(&mut self) {
        self.rule_test_result = None;
        self.rule_test_mode = None;
        self.rule_test_chain.clear();
        self.rule_test_error = None;
    }

    fn handle_rule_test_edit(&mut self, key: KeyEvent) -> Vec<AppCommand> {
        match key.code {
            KeyCode::Esc => {
                self.rule_test_editing = false;
            }
            KeyCode::Enter => {
                let target = self.rule_test_target.trim().to_string();
                if target.is_empty() {
                    self.push_toast(ToastLevel::Error, "请输入测试地址".to_string());
                    return Vec::new();
                }
                if self.rule_test_pending {
                    return Vec::new();
                }
                self.rule_test_editing = false;
                self.rule_test_target = target.clone();
                self.clear_rule_test_output();
                self.rule_test_pending = true;
                let rules: Vec<String> = editor::split_lines(&self.rules_text)
                    .iter()
                    .map(|line| line.trim().to_string())
                    .filter(|line| !line.is_empty())
                    .collect();
                return vec![AppCommand::TestRules { target, rules }];
            }
            KeyCode::Backspace => {
                self.rule_test_target.pop();
                self.rule_test_pending = false;
                self.clear_rule_test_output();
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.rule_test_target.clear();
                self.rule_test_pending = false;
                self.clear_rule_test_output();
            }
            KeyCode::Char(character)
                if !key.modifiers.contains(KeyModifiers::CONTROL)
                    && !character.is_control()
                    && self.rule_test_target.chars().count() < 2048 =>
            {
                self.rule_test_target.push(character);
                self.rule_test_pending = false;
                self.clear_rule_test_output();
            }
            _ => {}
        }
        Vec::new()
    }

    fn start_rule_test(&mut self) -> Vec<AppCommand> {
        let target = self.rule_test_target.trim().to_string();
        if target.is_empty() {
            self.push_toast(ToastLevel::Error, "请输入测试地址".to_string());
            return Vec::new();
        }
        if self.rule_test_pending {
            return Vec::new();
        }
        self.rule_test_editing = false;
        self.rule_test_target = target.clone();
        self.clear_rule_test_output();
        self.rule_test_pending = true;
        let rules: Vec<String> = editor::split_lines(&self.rules_text)
            .iter()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty())
            .collect();
        vec![AppCommand::TestRules { target, rules }]
    }

    fn handle_rules_edit(&mut self, key: KeyEvent) -> Vec<AppCommand> {
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            match key.code {
                KeyCode::Char('s') | KeyCode::Char('S') => {
                    let rules: Vec<String> = editor::split_lines(&self.rules_text)
                        .iter()
                        .map(|line| line.trim().to_string())
                        .filter(|line| !line.is_empty())
                        .collect();
                    match crate::config::normalize_rules(&rules) {
                        Ok(_) => {
                            self.rules_pending_save = Some(self.rules_text.clone());
                            return vec![AppCommand::SaveRules(rules)];
                        }
                        Err(error) => {
                            self.push_toast(ToastLevel::Error, error.message);
                            return Vec::new();
                        }
                    }
                }
                KeyCode::Home => {
                    self.rules_cursor = 0;
                    self.rules_goal_column = None;
                }
                KeyCode::End => {
                    self.rules_cursor = editor::char_len(&self.rules_text);
                    self.rules_goal_column = None;
                }
                KeyCode::Char('d') | KeyCode::Char('D') => {
                    editor::delete_line(&mut self.rules_text, &mut self.rules_cursor);
                    self.rules_goal_column = None;
                }
                KeyCode::Char('u') | KeyCode::Char('U') => {
                    editor::clear_line(&mut self.rules_text, &mut self.rules_cursor);
                    self.rules_goal_column = None;
                }
                _ => {}
            }
            return Vec::new();
        }
        match key.code {
            KeyCode::Esc => {
                self.rules_editing = false;
                self.rules_pending_save = None;
                self.rules_text = self.saved_rules_text();
                self.rules_cursor = editor::char_len(&self.rules_text);
                self.rules_goal_column = None;
                self.rules_scroll = 0;
            }
            KeyCode::Enter => {
                editor::insert_char(&mut self.rules_text, &mut self.rules_cursor, '\n');
                self.rules_goal_column = None;
            }
            KeyCode::Backspace => {
                editor::delete_backward(&mut self.rules_text, &mut self.rules_cursor);
                self.rules_goal_column = None;
            }
            KeyCode::Delete => {
                editor::delete_forward(&mut self.rules_text, &mut self.rules_cursor);
                self.rules_goal_column = None;
            }
            KeyCode::Left => {
                self.rules_cursor = editor::move_left(&self.rules_text, self.rules_cursor);
                self.rules_goal_column = None;
            }
            KeyCode::Right => {
                self.rules_cursor = editor::move_right(&self.rules_text, self.rules_cursor);
                self.rules_goal_column = None;
            }
            KeyCode::Up => {
                let (cursor, goal) =
                    editor::move_up(&self.rules_text, self.rules_cursor, self.rules_goal_column);
                self.rules_cursor = cursor;
                self.rules_goal_column = goal;
            }
            KeyCode::Down => {
                let (cursor, goal) =
                    editor::move_down(&self.rules_text, self.rules_cursor, self.rules_goal_column);
                self.rules_cursor = cursor;
                self.rules_goal_column = goal;
            }
            KeyCode::Home => {
                self.rules_cursor = editor::move_home(&self.rules_text, self.rules_cursor);
                self.rules_goal_column = None;
            }
            KeyCode::End => {
                self.rules_cursor = editor::move_end(&self.rules_text, self.rules_cursor);
                self.rules_goal_column = None;
            }
            KeyCode::Char(character) => {
                editor::insert_char(&mut self.rules_text, &mut self.rules_cursor, character);
                self.rules_goal_column = None;
            }
            _ => {}
        }
        Vec::new()
    }

    fn handle_search_edit(&mut self, key: KeyEvent) -> Vec<AppCommand> {
        match key.code {
            KeyCode::Esc | KeyCode::Enter => self.search_active = false,
            KeyCode::Backspace => {
                self.node_search.pop();
                self.node_selected = 0;
            }
            KeyCode::Char(character) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.node_search.push(character);
                self.node_selected = 0;
            }
            _ => {}
        }
        Vec::new()
    }

    fn handle_nodes_key(&mut self, key: KeyEvent) -> Vec<AppCommand> {
        let filtered_len = self.filtered_nodes().len();
        match key.code {
            KeyCode::Down | KeyCode::Char('j') => {
                if filtered_len > 0 {
                    self.node_selected = (self.node_selected + 1).min(filtered_len - 1);
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.node_selected = self.node_selected.saturating_sub(1);
            }
            KeyCode::Home => self.node_selected = 0,
            KeyCode::End => self.node_selected = filtered_len.saturating_sub(1),
            KeyCode::Left => {
                self.node_delay_range = self.node_delay_range.previous();
            }
            KeyCode::Right => {
                self.node_delay_range = self.node_delay_range.next();
            }
            KeyCode::Enter => {
                if let Some(node) = self.selected_node() {
                    return vec![AppCommand::SelectNode(node.name)];
                }
            }
            KeyCode::Char('/') => self.search_active = true,
            KeyCode::Char('t') => {
                if let Some(node) = self.selected_node() {
                    return vec![AppCommand::TestNode(node.name)];
                }
            }
            KeyCode::Char('b') => {
                if let Some(node) = self.selected_node() {
                    return vec![AppCommand::SetBackupNode(node.name)];
                }
            }
            KeyCode::Char('a') => return vec![AppCommand::TestAll],
            KeyCode::Char('p') => {
                self.cycle_protocol();
                self.node_selected = 0;
            }
            KeyCode::Char('o') => {
                self.sort = self.sort.next();
                self.node_selected = 0;
            }
            KeyCode::Char('c') => {
                self.node_search.clear();
                self.protocol_filter = "all".to_string();
                self.status_filter = StatusFilter::All;
                self.node_selected = 0;
            }
            KeyCode::Char('f') => {
                self.status_filter = self.status_filter.next();
                self.node_selected = 0;
            }
            _ => {}
        }
        Vec::new()
    }

    fn handle_subscription_key(&mut self, key: KeyEvent) -> Vec<AppCommand> {
        let entries = self.subscription_entries();
        self.clamp_subscription_selection(entries.len());
        let selected_entry = entries.get(self.subscription_selected).cloned();
        let current_url = self.saved_subscription_url();
        match key.code {
            KeyCode::Down | KeyCode::Char('j') => {
                if self.subscription_focus == SubscriptionField::Subscription && !entries.is_empty()
                {
                    if self.subscription_selected + 1 < entries.len() {
                        self.subscription_selected += 1;
                    } else {
                        self.subscription_focus = self.subscription_focus.next();
                    }
                } else {
                    self.subscription_focus = self.subscription_focus.next();
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if self.subscription_focus == SubscriptionField::Subscription
                    && !entries.is_empty()
                    && self.subscription_selected > 0
                {
                    self.subscription_selected -= 1;
                } else {
                    self.subscription_focus = self.subscription_focus.previous();
                }
            }
            KeyCode::Char('r') if !has_refresh_modifier(&key) => {
                let target = selected_entry
                    .as_ref()
                    .map(|entry| entry.url.clone())
                    .or_else(|| {
                        (!current_url.trim().is_empty()).then_some(current_url.clone())
                    });
                if let Some(url) = target {
                    return vec![AppCommand::RefreshSubscription(url)];
                }
                self.push_toast(
                    ToastLevel::Error,
                    "尚未配置订阅地址；请先按 a 添加订阅".to_string(),
                );
            }
            KeyCode::Char('R') if !has_refresh_modifier(&key) => {
                if entries.is_empty() {
                    self.push_toast(
                        ToastLevel::Error,
                        "订阅列表为空；请先按 a 添加订阅".to_string(),
                    );
                } else {
                    return vec![AppCommand::RefreshAllSubscriptions];
                }
            }
            KeyCode::Char('t')
                if self.subscription_focus == SubscriptionField::RuleTest
                    && !has_refresh_modifier(&key) =>
            {
                return self.start_rule_test();
            }
            KeyCode::Left => match self.subscription_focus {
                SubscriptionField::Probe => {
                    self.probe_field = (self.probe_field + 4) % 5;
                }
                SubscriptionField::Mode => {
                    if let Some(mode) = self.previous_mode() {
                        return vec![AppCommand::SetMode(mode)];
                    }
                }
                SubscriptionField::SubscriptionRefresh => {
                    return vec![AppCommand::SetSubscriptionRefreshHours(
                        self.prev_subscription_refresh_hours(),
                    )];
                }
                _ => {}
            },
            KeyCode::Right => match self.subscription_focus {
                SubscriptionField::Probe => {
                    self.probe_field = (self.probe_field + 1) % 5;
                }
                SubscriptionField::Mode => {
                    if let Some(mode) = self.next_mode() {
                        return vec![AppCommand::SetMode(mode)];
                    }
                }
                SubscriptionField::SubscriptionRefresh => {
                    return vec![AppCommand::SetSubscriptionRefreshHours(
                        self.next_subscription_refresh_hours(),
                    )];
                }
                _ => {}
            },
            KeyCode::Enter => match self.subscription_focus {
                SubscriptionField::Subscription => {
                    if let Some(entry) = selected_entry {
                        if entry.url == current_url {
                            return vec![AppCommand::RefreshSubscription(entry.url)];
                        }
                        return vec![AppCommand::UseSubscription(entry.url)];
                    }
                    self.push_toast(
                        ToastLevel::Error,
                        "尚未配置订阅地址；请先按 a 添加订阅".to_string(),
                    );
                }
                SubscriptionField::Mode => return vec![AppCommand::SetMode(self.other_mode())],
                SubscriptionField::SubscriptionRefresh => {
                    return vec![AppCommand::SetSubscriptionRefreshHours(
                        self.next_subscription_refresh_hours(),
                    )];
                }
                SubscriptionField::Probe => match self.probe_field {
                    0 => return vec![AppCommand::SetRefreshMinutes(self.next_refresh_minutes())],
                    1 => {
                        self.health_check_editing = true;
                        self.health_check_input = self.saved_health_check_url();
                    }
                    2 | 3 | 4 => {
                        let (samples, concurrency, timeout_ms) = self.saved_probe_settings();
                        let current = match self.probe_field {
                            2 => samples.to_string(),
                            3 => concurrency.to_string(),
                            _ => timeout_ms.to_string(),
                        };
                        self.probe_input = current;
                        self.probe_editing = true;
                    }
                    _ => {}
                },
                SubscriptionField::Rules => {
                    if self.rule_test_pending {
                        self.push_toast(
                            ToastLevel::Info,
                            "分流测试进行中，请稍候".to_string(),
                        );
                    } else {
                        self.rules_text = self.saved_rules_text();
                        self.rules_cursor = editor::char_len(&self.rules_text);
                        self.rules_goal_column = None;
                        self.rules_scroll = 0;
                        self.rules_editing = true;
                    }
                }
                SubscriptionField::RuleTest => {
                    if !self.rule_test_pending {
                        self.rule_test_editing = true;
                    }
                }
            },
            KeyCode::Char('a') if self.subscription_focus == SubscriptionField::Subscription => {
                if entries.len() >= MAX_SUBSCRIPTIONS {
                    self.push_toast(
                        ToastLevel::Error,
                        format!("订阅最多维护 {MAX_SUBSCRIPTIONS} 条"),
                    );
                } else {
                    self.subscription_editing = true;
                    self.subscription_edit_index = None;
                    self.subscription_input.clear();
                }
            }
            KeyCode::Char('e') if self.subscription_focus == SubscriptionField::Subscription => {
                if let Some(entry) = selected_entry {
                    self.subscription_editing = true;
                    self.subscription_edit_index = Some(self.subscription_selected);
                    self.subscription_input = entry.url;
                } else {
                    self.push_toast(ToastLevel::Error, "请先选择一条订阅".to_string());
                }
            }
            KeyCode::Char('e') if self.subscription_focus == SubscriptionField::Probe => {
                self.probe_field = 1;
                self.health_check_editing = true;
                self.health_check_input = self.saved_health_check_url();
            }
            KeyCode::Char('d') if self.subscription_focus == SubscriptionField::Subscription => {
                let Some(entry) = selected_entry else {
                    self.push_toast(ToastLevel::Error, "请先选择一条订阅".to_string());
                    return Vec::new();
                };
                if entry.url == current_url {
                    self.confirm = Some(ConfirmAction::DeleteSubscription(entry.url));
                } else {
                    let result = {
                        let mut store = lock_store(&self.store);
                        store
                            .remove_subscription_entry(&entry.url)
                            .map(|_| ())
                            .map_err(|error| error.message)
                    };
                    match result {
                        Ok(()) => {
                            self.clamp_subscription_selection(entries.len().saturating_sub(1));
                            self.push_toast(
                                ToastLevel::Success,
                                format!("已删除订阅：{}", entry.url),
                            );
                        }
                        Err(message) => self.push_toast(ToastLevel::Error, message),
                    }
                }
            }
            KeyCode::Char('x') => {
                if self.rule_test_pending {
                    self.push_toast(
                        ToastLevel::Info,
                        "分流测试进行中，请稍候".to_string(),
                    );
                } else {
                    self.confirm = Some(ConfirmAction::ResetRules);
                }
            }
            _ => {}
        }
        Vec::new()
    }

    fn handle_core_key(&mut self, key: KeyEvent) -> Vec<AppCommand> {
        if self.core_focus == CoreField::Capture {
            return self.handle_capture_key(key);
        }
        if self.core_focus == CoreField::Storage {
            return self.handle_storage_key(key);
        }
        if self.core_focus == CoreField::Cdn {
            return self.handle_cdn_key(key);
        }
        if self.core_focus == CoreField::Download {
            return self.handle_list_key(key);
        }
        if self.core_focus == CoreField::Lan {
            return self.handle_lan_key(key);
        }
        match key.code {
            KeyCode::Down | KeyCode::Char('j') => {
                let next = self.core_focus.next();
                self.core_focus = next;
                if next == CoreField::Storage {
                    self.storage_selected = 0;
                }
            }
            KeyCode::Up | KeyCode::Char('k') => self.core_focus = self.core_focus.previous(),
            KeyCode::Left | KeyCode::Right if self.core_focus == CoreField::Kind => {
                if self.rule_test_pending {
                    self.push_toast(
                        ToastLevel::Info,
                        "分流测试进行中，暂不能切换核心类型".to_string(),
                    );
                    return Vec::new();
                }
                let current = self.current_core_kind();
                let next = if key.code == KeyCode::Left {
                    current.previous()
                } else {
                    current.next()
                };
                return vec![AppCommand::SetCoreKind(next)];
            }
            KeyCode::Enter => match self.core_focus {
                CoreField::Kind => {
                    if self.rule_test_pending {
                        self.push_toast(
                            ToastLevel::Info,
                            "分流测试进行中，暂不能切换核心类型".to_string(),
                        );
                    } else {
                        return vec![AppCommand::SetCoreKind(self.current_core_kind().next())];
                    }
                }
                CoreField::Dir => {
                    if self.core_locked("修改核心目录") {
                        return Vec::new();
                    }
                    self.core_dir_input = paths::core_dir_raw();
                    self.core_dir_editing = true;
                }
                CoreField::Port => {
                    if self.core_locked("修改监听端口") {
                        return Vec::new();
                    }
                    self.port_input = self.status.mixed_port.to_string();
                    self.port_editing = true;
                }
                CoreField::Capture
                | CoreField::Storage
                | CoreField::Cdn
                | CoreField::Download
                | CoreField::Lan => {}
            },
            _ => {}
        }
        Vec::new()
    }

    fn handle_capture_key(&mut self, key: KeyEvent) -> Vec<AppCommand> {
        let current = {
            let store = lock_store(&self.store);
            store.settings().capture_mode
        };
        match key.code {
            KeyCode::Down | KeyCode::Char('j') => {
                self.core_focus = CoreField::Storage;
                self.storage_selected = 0;
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.core_focus = CoreField::Port;
            }
            KeyCode::Left => {
                if current != CaptureMode::SystemProxy {
                    return vec![AppCommand::SetCaptureMode(CaptureMode::SystemProxy)];
                }
            }
            KeyCode::Right => {
                if current != CaptureMode::Tun {
                    return vec![AppCommand::SetCaptureMode(CaptureMode::Tun)];
                }
            }
            KeyCode::Enter => {
                let next = if current == CaptureMode::SystemProxy {
                    CaptureMode::Tun
                } else {
                    CaptureMode::SystemProxy
                };
                return vec![AppCommand::SetCaptureMode(next)];
            }
            _ => {}
        }
        Vec::new()
    }

    fn handle_storage_key(&mut self, key: KeyEvent) -> Vec<AppCommand> {
        let fields = crate::paths::StorageField::ALL;
        match key.code {
            KeyCode::Down | KeyCode::Char('j') => {
                if self.storage_selected + 1 >= fields.len() {
                    self.core_focus = CoreField::Cdn;
                    self.cdn_selected = 0;
                } else {
                    self.storage_selected += 1;
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if self.storage_selected == 0 {
                    self.core_focus = CoreField::Capture;
                } else {
                    self.storage_selected -= 1;
                }
            }
            KeyCode::Enter => {
                let field = fields[self.storage_selected.min(fields.len() - 1)];
                self.storage_input = crate::paths::storage_display_value(field);
                self.storage_editing = true;
            }
            _ => {}
        }
        Vec::new()
    }

    fn handle_storage_edit(&mut self, key: KeyEvent) -> Vec<AppCommand> {
        match key.code {
            KeyCode::Esc => self.storage_editing = false,
            KeyCode::Enter => {
                let value = self.storage_input.trim().to_string();
                self.storage_editing = false;
                let field = crate::paths::StorageField::ALL
                    [self.storage_selected.min(crate::paths::StorageField::ALL.len() - 1)];
                return vec![AppCommand::SetStorageField { field, value }];
            }
            KeyCode::Backspace => {
                self.storage_input.pop();
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.storage_input.clear();
            }
            KeyCode::Char(character)
                if !key.modifiers.contains(KeyModifiers::CONTROL)
                    && self.storage_input.chars().count() < 1024 =>
            {
                self.storage_input.push(character);
            }
            _ => {}
        }
        Vec::new()
    }

    fn handle_lan_key(&mut self, key: KeyEvent) -> Vec<AppCommand> {
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.core_focus = CoreField::Download;
                self.list_selected = 0;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.core_focus = CoreField::Kind;
            }
            KeyCode::Left => {
                let current = {
                    let store = lock_store(&self.store);
                    store.settings().lan_share
                };
                if current {
                    return vec![AppCommand::SetLanShare(false)];
                }
            }
            KeyCode::Right => {
                let current = {
                    let store = lock_store(&self.store);
                    store.settings().lan_share
                };
                if !current {
                    return vec![AppCommand::SetLanShare(true)];
                }
            }
            KeyCode::Enter => {
                let current = {
                    let store = lock_store(&self.store);
                    store.settings().lan_share
                };
                return vec![AppCommand::SetLanShare(!current)];
            }
            _ => {}
        }
        Vec::new()
    }

    fn handle_cdn_key(&mut self, key: KeyEvent) -> Vec<AppCommand> {
        let rows = self.cdn_row_count();
        let selected = self.cdn_rows().get(self.cdn_selected).copied();
        match key.code {
            KeyCode::Down | KeyCode::Char('j') if rows > 0 => {
                if self.cdn_selected + 1 >= rows {
                    self.core_focus = CoreField::Download;
                    self.list_selected = 0;
                } else {
                    self.cdn_selected += 1;
                }
            }
            KeyCode::Up | KeyCode::Char('k') if rows > 0 => {
                if self.cdn_selected == 0 {
                    self.core_focus = CoreField::Storage;
                    self.storage_selected = crate::paths::StorageField::ALL.len() - 1;
                } else {
                    self.cdn_selected -= 1;
                }
            }
            KeyCode::Left if selected == Some(CdnRow::Mode) => {
                return self.shift_mirror_mode(false);
            }
            KeyCode::Right if selected == Some(CdnRow::Mode) => {
                return self.shift_mirror_mode(true);
            }
            KeyCode::Enter => match selected {
                Some(CdnRow::Mode) | Some(CdnRow::Direct) => return self.cycle_mirror_mode(),
                Some(CdnRow::Mirror(index)) => {
                    let mirrors = self.mirrors();
                    if index < mirrors.len() {
                        self.mirror_edit = Some(MirrorEdit {
                            index,
                            input: mirrors[index].clone(),
                            is_new: false,
                        });
                    }
                }
                None => {}
            },
            KeyCode::Char('a') => {
                let mirrors = self.mirrors();
                if mirrors.len() >= crate::install::MAX_MIRRORS {
                    self.push_toast(
                        ToastLevel::Error,
                        format!("自定义 CDN 镜像最多 {} 条", crate::install::MAX_MIRRORS),
                    );
                    return Vec::new();
                }
                self.mirror_edit = Some(MirrorEdit {
                    index: mirrors.len(),
                    input: String::new(),
                    is_new: true,
                });
            }
            KeyCode::Char('d') => {
                let mut mirrors = self.mirrors();
                if let Some(CdnRow::Mirror(index)) = selected {
                    let removed = mirrors.remove(index);
                    let result = {
                        let mut store = lock_store(&self.store);
                        store
                            .set_mirrors(&mirrors)
                            .map(|_| ())
                            .map_err(|error| error.message)
                    };
                    match result {
                        Ok(()) => {
                            self.mirror_probe.remove(&removed);
                            let rows = self.cdn_row_count();
                            self.cdn_selected = index.min(rows.saturating_sub(1));
                            self.push_toast(
                                ToastLevel::Success,
                                format!(
                                    "已删除 CDN 镜像：{}",
                                    crate::install::mirror_label(&removed)
                                ),
                            );
                        }
                        Err(message) => self.push_toast(ToastLevel::Error, message),
                    }
                } else {
                    self.push_toast(
                        ToastLevel::Info,
                        "请先选中一条 CDN 镜像（直连为固定项，不可删除）".to_string(),
                    );
                }
            }
            KeyCode::Char('t') => {
                return vec![AppCommand::ProbeMirrors];
            }
            KeyCode::Char('m') => {
                return self.cycle_mirror_mode();
            }
            _ => {}
        }
        Vec::new()
    }

    fn handle_list_key(&mut self, key: KeyEvent) -> Vec<AppCommand> {
        let rows = InstallTarget::ALL.len();
        match key.code {
            KeyCode::Down | KeyCode::Char('j') if rows > 0 => {
                if self.list_selected + 1 >= rows {
                    self.core_focus = CoreField::Lan;
                    self.list_selected = 0;
                } else {
                    self.list_selected += 1;
                }
            }
            KeyCode::Up | KeyCode::Char('k') if rows > 0 => {
                if self.list_selected == 0 {
                    self.core_focus = CoreField::Cdn;
                } else {
                    self.list_selected -= 1;
                }
            }
            KeyCode::Enter => {
                let Some(target) = InstallTarget::ALL.get(self.list_selected).copied() else {
                    return Vec::new();
                };
                let target_status = self.target_status(target);
                if target_status == AssetStatus::Downloading {
                    self.push_toast(
                        ToastLevel::Info,
                        format!("{} 下载中，请稍候", target.label()),
                    );
                    return Vec::new();
                }
                if target_status.is_ready() {
                    let hint = match self.update_state.get(&target) {
                        Some(UpdateState::Newer { latest, .. }) => {
                            format!("{} 已就绪，发现新版本 {latest}；按 u 更新", target.label())
                        }
                        Some(UpdateState::UpToDate(_)) => {
                            format!("{} 已就绪且为最新版本，无需重新下载", target.label())
                        }
                        Some(UpdateState::NoVersion) => {
                            format!("{} 已就绪（无版本号）；按 u 可重新下载", target.label())
                        }
                        _ if target == InstallTarget::Geo => {
                            format!("{} 已就绪（无版本号）；按 u 可重新下载", target.label())
                        }
                        _ => format!("{} 已就绪，无需重新下载；按 u 检查新版本", target.label()),
                    };
                    self.push_toast(ToastLevel::Info, hint);
                    return Vec::new();
                }
                return vec![AppCommand::InstallCore(target)];
            }
            KeyCode::Char('u') => {
                let Some(target) = InstallTarget::ALL.get(self.list_selected).copied() else {
                    return Vec::new();
                };
                let target_status = self.target_status(target);
                if target_status == AssetStatus::Downloading {
                    self.push_toast(
                        ToastLevel::Info,
                        format!("{} 下载中，请稍候", target.label()),
                    );
                    return Vec::new();
                }
                if target == InstallTarget::Geo {
                    if target_status.is_ready() {
                        self.push_toast(
                            ToastLevel::Info,
                            "正在更新 Geo 数据（无版本号，直接重新下载）…".to_string(),
                        );
                        return vec![AppCommand::InstallCore(target)];
                    }
                    self.push_toast(
                        ToastLevel::Info,
                        format!("Geo 数据 {}，按 Enter 下载", target_status.label()),
                    );
                    return Vec::new();
                }
                if self.update_state.is_empty()
                    || self
                        .update_state
                        .values()
                        .any(|state| *state == UpdateState::Checking)
                {
                    return vec![AppCommand::CheckUpdates];
                }
                match self.update_state.get(&target).cloned() {
                    Some(UpdateState::Newer { current, latest }) => {
                        self.push_toast(
                            ToastLevel::Info,
                            format!("正在更新 {}：{current} → {latest}", target.label()),
                        );
                        return vec![AppCommand::InstallCore(target)];
                    }
                    Some(UpdateState::NoVersion) => {
                        self.push_toast(
                            ToastLevel::Info,
                            format!("正在更新 {}（无版本号，直接重新下载）…", target.label()),
                        );
                        return vec![AppCommand::InstallCore(target)];
                    }
                    Some(UpdateState::UpToDate(version)) => self.push_toast(
                        ToastLevel::Info,
                        format!("{} 已是最新版本：{version}", target.label()),
                    ),
                    Some(UpdateState::Unavailable(_)) => {
                        return vec![AppCommand::CheckUpdates];
                    }
                    Some(UpdateState::Checking) => {
                        self.push_toast(ToastLevel::Info, "正在检查最新版本，请稍候…".to_string())
                    }
                    None => self.push_toast(
                        ToastLevel::Info,
                        format!(
                            "{} {}，按 Enter 下载",
                            target.label(),
                            target_status.label()
                        ),
                    ),
                }
            }
            KeyCode::Esc => {
                let Some(target) = InstallTarget::ALL.get(self.list_selected).copied() else {
                    return Vec::new();
                };
                if !self.install_tasks.iter().any(|task| task.target == target)
                    && !self.install_requests.contains(&target)
                {
                    self.push_toast(
                        ToastLevel::Info,
                        "选中正在下载的项后按 Esc 可取消下载".to_string(),
                    );
                    return Vec::new();
                }
                if self.install_requests.contains(&target) {
                    self.install_requests.retain(|item| *item != target);
                    self.install_tasks.retain(|task| task.target != target);
                    self.push_toast(
                        ToastLevel::Info,
                        format!("已取消下载：{}", target.label()),
                    );
                    return Vec::new();
                }
                if crate::ui::cancel_install(target) {
                    self.push_toast(
                        ToastLevel::Info,
                        format!("正在取消下载：{}", target.label()),
                    );
                } else {
                    self.push_toast(
                        ToastLevel::Info,
                        "下载进程尚未就绪，请稍候后再按 Esc 取消".to_string(),
                    );
                }
            }
            _ => {}
        }
        Vec::new()
    }

    fn cycle_mirror_mode(&mut self) -> Vec<AppCommand> {
        self.shift_mirror_mode(true)
    }

    fn shift_mirror_mode(&mut self, forward: bool) -> Vec<AppCommand> {
        let current = self.mirror_mode();
        let next = if forward {
            current.next()
        } else {
            current.previous()
        };
        let result = {
            let mut store = lock_store(&self.store);
            store.set_mirror_mode(next).map_err(|error| error.message)
        };
        match result {
            Ok(()) => {
                self.push_toast(
                    ToastLevel::Success,
                    format!("CDN 模式已切换为 {}", next.label()),
                );
            }
            Err(message) => self.push_toast(ToastLevel::Error, message),
        }
        Vec::new()
    }

    fn handle_mirror_edit(&mut self, key: KeyEvent) -> Vec<AppCommand> {
        match key.code {
            KeyCode::Esc => self.mirror_edit = None,
            KeyCode::Enter => {
                let Some(edit) = self.mirror_edit.take() else {
                    return Vec::new();
                };
                let mut mirrors = self.mirrors();
                if edit.is_new {
                    mirrors.push(edit.input.clone());
                } else if edit.index < mirrors.len() {
                    mirrors[edit.index] = edit.input.clone();
                }
                let result = {
                    let mut store = lock_store(&self.store);
                    store.set_mirrors(&mirrors).map_err(|error| error.message)
                };
                match result {
                    Ok(saved) => {
                        let normalized = crate::install::normalize_mirror_prefix(&edit.input)
                            .unwrap_or_default();
                        let saved_index = saved
                            .iter()
                            .position(|prefix| prefix == &normalized)
                            .unwrap_or_else(|| edit.index.min(saved.len().saturating_sub(1)));
                        let label = saved
                            .get(saved_index)
                            .map(|prefix| crate::install::mirror_label(prefix))
                            .unwrap_or_default();
                        self.cdn_selected =
                            (saved_index + 1).min(self.cdn_row_count().saturating_sub(1));
                        self.push_toast(ToastLevel::Success, format!("已保存 CDN 镜像：{label}"));
                    }
                    Err(message) => {
                        self.mirror_edit = Some(edit);
                        self.push_toast(ToastLevel::Error, message);
                    }
                }
            }
            KeyCode::Backspace => {
                if let Some(edit) = self.mirror_edit.as_mut() {
                    edit.input.pop();
                }
            }
            KeyCode::Char(ch) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                if let Some(edit) = self.mirror_edit.as_mut() {
                    edit.input.push(ch);
                }
            }
            _ => {}
        }
        Vec::new()
    }

    pub fn mirrors(&self) -> Vec<String> {
        let store = lock_store(&self.store);
        store.settings().mirrors.clone()
    }

    pub fn begin_update_check(&mut self) {
        let mut states: HashMap<InstallTarget, UpdateState> = HashMap::new();
        for target in InstallTarget::ALL {
            if let InstallTarget::Core(_) = target {
                if self.target_installed(target) {
                    states.insert(target, UpdateState::Checking);
                }
            }
        }
        self.update_state = states;
    }

    pub fn begin_mirror_probe(&mut self) -> Vec<String> {
        let mirrors = self.mirrors();
        self.mirror_probe.clear();
        for prefix in &mirrors {
            self.mirror_probe
                .insert(prefix.clone(), MirrorProbeState::Probing);
        }
        self.mirror_probe
            .insert(String::new(), MirrorProbeState::Probing);
        mirrors
    }

    pub fn mirror_mode(&self) -> crate::install::MirrorMode {
        let store = lock_store(&self.store);
        store.settings().mirror_mode
    }

    pub fn cdn_rows(&self) -> Vec<CdnRow> {
        let mirrors = self.mirrors();
        let mut rows: Vec<CdnRow> = vec![CdnRow::Mode];
        rows.extend((0..mirrors.len()).map(CdnRow::Mirror));
        rows.push(CdnRow::Direct);
        rows
    }

    pub fn cdn_row_count(&self) -> usize {
        self.mirrors().len() + 2
    }

    pub fn apply_install_progress(&mut self, progress: InstallProgress) {
        if let Some(task) = self
            .install_tasks
            .iter_mut()
            .find(|task| task.target == progress.target)
        {
            if progress.percent.is_some() {
                task.percent = progress.percent;
                task.speed = progress.speed;
            }
        }
    }

    fn core_locked(&mut self, action: &str) -> bool {
        self.status = self.core.status();
        if self.status.state == CoreState::Stopped {
            return false;
        }
        self.push_toast(ToastLevel::Error, format!("请先停止核心，再{action}"));
        true
    }

    fn current_core_kind(&self) -> CoreKind {
        self.core.core_kind()
    }

    fn handle_core_dir_edit(&mut self, key: KeyEvent) -> Vec<AppCommand> {
        match key.code {
            KeyCode::Esc => self.core_dir_editing = false,
            KeyCode::Enter => {
                let value = self.core_dir_input.trim().to_string();
                self.core_dir_editing = false;
                return vec![AppCommand::SetCoreDir(value)];
            }
            KeyCode::Backspace => {
                self.core_dir_input.pop();
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.core_dir_input.clear();
            }
            KeyCode::Char(character)
                if !key.modifiers.contains(KeyModifiers::CONTROL)
                    && self.core_dir_input.chars().count() < 512 =>
            {
                self.core_dir_input.push(character);
            }
            _ => {}
        }
        Vec::new()
    }

    fn handle_port_edit(&mut self, key: KeyEvent) -> Vec<AppCommand> {
        match key.code {
            KeyCode::Esc => self.port_editing = false,
            KeyCode::Enter => {
                self.port_editing = false;
                let raw = self.port_input.trim().to_string();
                match raw.parse::<u16>() {
                    Ok(port) => match crate::service::ControlService::validate_proxy_port(
                        port,
                        Some(
                            crate::web::launch::live_info()
                                .map(|info| info.port)
                                .unwrap_or_else(crate::paths::default_web_port),
                        ),
                        self.core.status().state,
                    ) {
                        Ok(()) => return vec![AppCommand::SetProxyPort(port)],
                        Err(error) => self.push_toast(ToastLevel::Error, error.message),
                    },
                    Err(_) => self.push_toast(
                        ToastLevel::Error,
                        "监听端口必须是 1–65535 之间的整数".to_string(),
                    ),
                }
            }
            KeyCode::Backspace => {
                self.port_input.pop();
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.port_input.clear();
            }
            KeyCode::Char(character)
                if character.is_ascii_digit() && self.port_input.chars().count() < 5 =>
            {
                self.port_input.push(character);
            }
            _ => {}
        }
        Vec::new()
    }

    pub fn execute(&mut self, command: AppCommand) -> AppResult<CommandOutcome> {
        if crate::storage::restart_required()
            && !matches!(
                &command,
                AppCommand::Quit | AppCommand::RefreshAll | AppCommand::ClearLogs
            )
        {
            self.push_toast(
                ToastLevel::Error,
                "存储路径已修改，请重启 vpn-cc 后继续操作".to_string(),
            );
            return Ok(CommandOutcome::Done);
        }
        if matches!(&command, AppCommand::ClearLogs) {
            return match self.core.clear_logs() {
                Ok(()) => {
                    self.log_epoch = self.core.log_epoch();
                    self.logs.clear();
                    self.push_toast(ToastLevel::Success, "运行日志已清理".to_string());
                    Ok(CommandOutcome::Done)
                }
                Err(error) => {
                    self.push_toast(
                        ToastLevel::Error,
                        format!("清理运行日志失败：{}", error.message),
                    );
                    Ok(CommandOutcome::Done)
                }
            };
        }
        let _settings_guard = match &command {
            AppCommand::SetProxyPort(_)
            | AppCommand::SetCoreDir(_)
            | AppCommand::SetStorageField { .. }
            | AppCommand::SetRefreshMinutes(_)
            | AppCommand::SetSubscriptionRefreshHours(_)
            | AppCommand::SetLanShare(_)
            | AppCommand::SetCaptureMode(_) => match self.action_lock.clone().try_lock_owned() {
                Ok(guard) => Some(guard),
                Err(_) => {
                    self.push_toast(
                        ToastLevel::Info,
                        "核心或配置操作正在进行中，请稍后重试".to_string(),
                    );
                    return Ok(CommandOutcome::Done);
                }
            },
            _ => None,
        };
        self.bump_background_generation();
        let core = self.core.clone();
        match command {
            AppCommand::Quit => return Ok(CommandOutcome::Quit),
            AppCommand::ClearLogs => return Ok(CommandOutcome::Done),
            AppCommand::StartCore => {
                if self.core_change_blocked("启动核心") {
                    return Ok(CommandOutcome::Done);
                }
                if let Some(reason) =
                    self.install_blocked_reason(InstallTarget::Core(self.core.core_kind()))
                {
                    self.push_toast(ToastLevel::Error, reason);
                    return Ok(CommandOutcome::Done);
                }
                let message = if crate::core::geo::is_ready_for(
                    &crate::paths::runtime_dir(),
                    self.core.core_kind(),
                ) {
                    "正在启动核心…"
                } else {
                    "正在启动核心，并准备 Geo 数据…"
                };
                self.push_toast(ToastLevel::Info, message.to_string());
                let store = self.store.clone();
                let action_lock = self.action_lock.clone();
                return Ok(CommandOutcome::Background(background_start(
                    core,
                    store,
                    action_lock,
                )));
            }
            AppCommand::StopCore => {
                let daemon = self.stop_daemon_hosted;
                self.push_toast(
                    ToastLevel::Info,
                    if daemon {
                        "正在停止后台服务…"
                    } else {
                        "正在停止核心…"
                    }
                    .to_string(),
                );
                return Ok(CommandOutcome::Background(background_stop(core, daemon)));
            }
            AppCommand::RefreshAll => {
                self.invalidate_lan();
                self.core_version_pending = true;
                self.platform_info_pending = true;
                self.core_stamp = None;
                self.core_probe_at = None;
                return Ok(CommandOutcome::Background(background_refresh()));
            }
            AppCommand::SelectNode(name) => {
                self.push_toast(ToastLevel::Info, format!("正在切换节点：{name}"));
                return Ok(CommandOutcome::Background(background_select_node(
                    core,
                    name,
                    self.action_lock.clone(),
                )));
            }
            AppCommand::SetBackupNode(name) => {
                self.push_toast(ToastLevel::Info, format!("正在设置备用节点：{name}"));
                return Ok(CommandOutcome::Background(background_set_backup_node(
                    core,
                    name,
                    self.action_lock.clone(),
                )));
            }
            AppCommand::TestNode(name) => {
                self.push_toast(ToastLevel::Info, format!("正在测速：{name}"));
                return Ok(CommandOutcome::Background(background_test_node(core, name)));
            }
            AppCommand::SetProbe {
                samples,
                concurrency,
                timeout_ms,
            } => {
                let result = {
                    let mut store = lock_store(&self.store);
                    store
                        .set_probe_settings(samples, concurrency, timeout_ms)
                        .map_err(|error| error.message)
                };
                match result {
                    Ok(()) => {
                        self.push_toast(ToastLevel::Success, "延迟探测配置已保存".to_string())
                    }
                    Err(message) => self.push_toast(ToastLevel::Error, message),
                }
            }
            AppCommand::TestAll => {
                self.push_toast(ToastLevel::Info, "正在后台并发测速…".to_string());
                return Ok(CommandOutcome::Background(background_test_all(core)));
            }
            AppCommand::ImportSubscription(url) => {
                self.push_toast(ToastLevel::Info, "正在抓取订阅…".to_string());
                let store = self.store.clone();
                let action_lock = self.action_lock.clone();
                return Ok(CommandOutcome::Background(background_import(
                    core,
                    store,
                    url,
                    action_lock,
                )));
            }
            AppCommand::UseSubscription(url) => {
                self.push_toast(ToastLevel::Info, "正在切换订阅…".to_string());
                let store = self.store.clone();
                let action_lock = self.action_lock.clone();
                return Ok(CommandOutcome::Background(background_use_subscription(
                    core,
                    store,
                    url,
                    action_lock,
                )));
            }
            AppCommand::RefreshSubscription(url) => {
                self.push_toast(ToastLevel::Info, "正在刷新订阅…".to_string());
                let store = self.store.clone();
                let action_lock = self.action_lock.clone();
                return Ok(CommandOutcome::Background(background_refresh_subscription(
                    core,
                    store,
                    url,
                    action_lock,
                )));
            }
            AppCommand::RefreshAllSubscriptions => {
                self.push_toast(ToastLevel::Info, "正在刷新全部订阅…".to_string());
                let store = self.store.clone();
                let action_lock = self.action_lock.clone();
                return Ok(CommandOutcome::Background(
                    background_refresh_all_subscriptions(core, store, action_lock),
                ));
            }
            AppCommand::ReplaceSubscription { old, new } => {
                self.push_toast(ToastLevel::Info, "正在更新订阅…".to_string());
                let store = self.store.clone();
                let action_lock = self.action_lock.clone();
                return Ok(CommandOutcome::Background(background_replace_subscription(
                    core,
                    store,
                    old,
                    new,
                    action_lock,
                )));
            }
            AppCommand::DeleteSubscription(url) => {
                self.push_toast(ToastLevel::Info, "正在删除订阅…".to_string());
                let store = self.store.clone();
                let action_lock = self.action_lock.clone();
                return Ok(CommandOutcome::Background(background_delete_subscription(
                    core,
                    store,
                    url,
                    action_lock,
                )));
            }
            AppCommand::SetMode(mode) => {
                let store = self.store.clone();
                let action_lock = self.action_lock.clone();
                return Ok(CommandOutcome::Background(background_set_mode(
                    core,
                    mode,
                    store,
                    action_lock,
                )));
            }
            AppCommand::SetCaptureMode(mode) => {
                let store = self.store.clone();
                let action_lock = self.action_lock.clone();
                return Ok(CommandOutcome::Background(background_set_capture_mode(
                    core,
                    mode,
                    store,
                    action_lock,
                )));
            }
            AppCommand::SetRefreshMinutes(minutes) => {
                let result = {
                    let mut store = lock_store(&self.store);
                    store
                        .set_refresh_minutes(minutes)
                        .map_err(|error| error.message)
                };
                match result {
                    Ok(()) => self.push_toast(
                        ToastLevel::Success,
                        format!(
                            "延迟检测周期已设置为 {}",
                            crate::store::refresh_period_label(minutes)
                        ),
                    ),
                    Err(message) => self.push_toast(ToastLevel::Error, message),
                }
            }
            AppCommand::SetSubscriptionRefreshHours(hours) => {
                let result = {
                    let mut store = lock_store(&self.store);
                    store
                        .set_subscription_refresh_hours(hours)
                        .map_err(|error| error.message)
                };
                match result {
                    Ok(()) => self.push_toast(
                        ToastLevel::Success,
                        if hours == 0 {
                            "定时刷新已关闭".to_string()
                        } else {
                            format!(
                                "定时刷新已设置为 {}",
                                crate::store::subscription_refresh_hours_label(hours)
                            )
                        },
                    ),
                    Err(message) => self.push_toast(ToastLevel::Error, message),
                }
            }
            AppCommand::SetHealthCheckUrl(url) => {
                self.push_toast(ToastLevel::Info, "正在保存探测地址…".to_string());
                let store = self.store.clone();
                let action_lock = self.action_lock.clone();
                return Ok(CommandOutcome::Background(background_set_health_check_url(
                    core,
                    store,
                    url,
                    action_lock,
                )));
            }
            AppCommand::SaveRules(rules) => {
                return Ok(CommandOutcome::Background(background_save_rules(
                    core,
                    rules,
                    self.action_lock.clone(),
                )));
            }
            AppCommand::ResetRules => {
                return Ok(CommandOutcome::Background(background_reset_rules(
                    core,
                    self.action_lock.clone(),
                )));
            }
            AppCommand::TestRules { target, rules } => {
                return Ok(CommandOutcome::Background(background_test_rules(
                    core,
                    self.store.clone(),
                    target,
                    rules,
                )));
            }
            AppCommand::SetCoreKind(kind) => {
                let guard = match self.action_lock.clone().try_lock_owned() {
                    Ok(guard) => guard,
                    Err(_) => {
                        self.push_toast(
                            ToastLevel::Info,
                            "核心或配置操作正在进行中，请稍后重试".to_string(),
                        );
                        return Ok(CommandOutcome::Done);
                    }
                };
                if self.core_change_blocked("切换核心类型") {
                    return Ok(CommandOutcome::Done);
                }
                self.push_toast(
                    ToastLevel::Info,
                    format!(
                        "正在切换核心类型：{}（先停止原核心，再启动新核心）",
                        kind.label()
                    ),
                );
                return Ok(CommandOutcome::Background(background_switch_core_kind(
                    core,
                    kind,
                    guard,
                )));
            }
            AppCommand::SetProxyPort(port) => {
                if let Err(error) = crate::service::ControlService::validate_proxy_port(
                    port,
                    Some(
                        crate::web::launch::live_info()
                            .map(|info| info.port)
                            .unwrap_or_else(crate::paths::default_web_port),
                    ),
                    self.core.status().state,
                ) {
                    self.push_toast(ToastLevel::Error, error.message);
                    return Ok(CommandOutcome::Done);
                }
                if self.core_locked("修改监听端口") {
                    return Ok(CommandOutcome::Done);
                }
                let result = {
                    let mut store = lock_store(&self.store);
                    store.set_mixed_port(port).map_err(|error| error.message)
                };
                match result {
                    Ok(()) => {
                        self.refresh_local();
                        self.invalidate_lan();
                        self.push_toast(
                            ToastLevel::Success,
                            format!("监听端口已设置为 {port}（重启核心后生效）"),
                        );
                    }
                    Err(message) => self.push_toast(ToastLevel::Error, message),
                }
            }
            AppCommand::SetLanShare(enabled) => {
                let result = {
                    let mut store = lock_store(&self.store);
                    store.set_lan_share(enabled).map_err(|error| error.message)
                };
                match result {
                    Ok(()) => {
                        self.invalidate_lan();
                        let message = if enabled {
                            let firewall_note = match self.lan_snapshot.firewall {
                                crate::lan::FirewallState::Allowed => "；防火墙已放行",
                                crate::lan::FirewallState::Blocked => {
                                    "；防火墙未放行该端口，请检查防火墙设置"
                                }
                                crate::lan::FirewallState::Unknown => {
                                    "；防火墙状态未知，请确认已放行"
                                }
                            };
                            format!("局域共享已开启，重启核心后生效{firewall_note}")
                        } else {
                            "局域共享已关闭，重启核心后生效".to_string()
                        };
                        self.push_toast(ToastLevel::Success, message);
                    }
                    Err(message) => self.push_toast(ToastLevel::Error, message),
                }
            }
            AppCommand::CheckUpdates => {
                self.begin_update_check();
                self.push_toast(ToastLevel::Info, "正在检查最新版本…".to_string());
                return Ok(CommandOutcome::Background(background_check_updates(core)));
            }
            AppCommand::InstallCore(target) => {
                if let Some(reason) = self.install_blocked_reason(target) {
                    self.push_toast(ToastLevel::Error, reason);
                    return Ok(CommandOutcome::Done);
                }
                if self.install_tasks.iter().any(|task| task.target == target)
                    || self.install_requests.contains(&target)
                {
                    self.push_toast(
                        ToastLevel::Error,
                        format!("{} 已有下载任务进行中", target.label()),
                    );
                    return Ok(CommandOutcome::Done);
                }
                self.install_tasks.push(InstallTask {
                    target,
                    percent: None,
                    speed: None,
                });
                self.install_failed
                    .retain(|(failed_target, _)| *failed_target != target);
                self.install_requests.push(target);
                self.push_toast(ToastLevel::Info, format!("开始下载：{}", target.label()));
            }
            AppCommand::ProbeMirrors => {
                let mirrors = self.begin_mirror_probe();
                self.push_toast(ToastLevel::Info, "正在探测 CDN 镜像延迟…".to_string());
                return Ok(CommandOutcome::Background(background_probe_mirrors(
                    mirrors,
                )));
            }
            AppCommand::SetCoreDir(value) => {
                if self.core_change_blocked("修改核心目录") || self.core_locked("修改核心目录")
                {
                    return Ok(CommandOutcome::Done);
                }
                let _install_lock = match acquire_all_core_install_guard("修改核心目录") {
                    Ok(lock) => lock,
                    Err(message) => {
                        self.push_toast(ToastLevel::Error, message);
                        return Ok(CommandOutcome::Done);
                    }
                };
                let save_result =
                    crate::storage::set_storage_field_unchecked(paths::StorageField::Core, &value);
                drop(_install_lock);
                match save_result {
                    Ok(_) => {
                        self.reset_core_runtime_state();
                        self.reload_config_env_stamp();
                        self.reload_core_stamp();
                        self.invalidate_lan();
                        let dir = paths::core_dir();
                        let kind = self.current_core_kind();
                        let expected = self.core.core_file_target(kind);
                        let file_status = asset::core_file(&expected);
                        if file_status.is_ready() {
                            self.push_toast(
                                ToastLevel::Success,
                                format!("核心目录已设置：{}", dir.display()),
                            );
                        } else {
                            self.push_toast(
                            ToastLevel::Info,
                            format!(
                                "核心目录已设置：{}；核心文件{} {}，请自行下载后放入核心目录，或执行 vpn-cc core install {}",
                                dir.display(),
                                file_status.label(),
                                kind.file_name(),
                                kind.label()
                            ),
                        );
                        }
                    }
                    Err(error) => self.push_toast(ToastLevel::Error, error.message),
                }
            }
            AppCommand::SetStorageField { field, value } => {
                if self.core_change_blocked("修改存储目录")
                    || self.core_locked("修改存储目录")
                {
                    return Ok(CommandOutcome::Done);
                }
                match crate::storage::set_storage_field(field, &value, true) {
                    Ok(outcome) => {
                        self.config_env_files = paths::env_file_paths();
                        self.reset_core_runtime_state();
                        self.reload_config_env_stamp();
                        self.reload_core_stamp();
                        let message = if outcome.restart_required {
                            format!(
                                "已保存{}：{}（重启 vpn-cc 后完全生效）",
                                outcome.field_label, outcome.config
                            )
                        } else {
                            format!("已保存{}：{}", outcome.field_label, outcome.config)
                        };
                        self.push_toast(ToastLevel::Success, message);
                    }
                    Err(error) => self.push_toast(ToastLevel::Error, error.message),
                }
            }
        }
        self.refresh_local();
        self.sync_texts();
        Ok(CommandOutcome::Done)
    }
}

fn acquire_core_install_guard(
    kind: CoreKind,
    action: &str,
) -> Result<crate::install::InstallLock, String> {
    crate::install::acquire_core_install_lock(kind)
        .map_err(|error| core_install_lock_message(action, &error))
}

fn acquire_all_core_install_guard(action: &str) -> Result<crate::install::CoreInstallLocks, String> {
    crate::install::acquire_all_core_install_locks()
        .map_err(|error| core_install_lock_message(action, &error))
}

fn core_install_lock_message(action: &str, error: &crate::error::AppError) -> String {
    if error.code == 409 {
        format!("核心正在安装或更新，请等待下载任务完成后再{action}")
    } else {
        error.message.clone()
    }
}

fn core_change_blocked_message(
    local_installing: bool,
    external_installing: bool,
    action: &str,
) -> Option<String> {
    (local_installing || external_installing)
        .then(|| format!("核心正在安装或更新，请等待下载任务完成后再{action}"))
}

fn runtime_state_changed(
    old_state: CoreState,
    old_pid: Option<u32>,
    new_state: CoreState,
    new_pid: Option<u32>,
) -> bool {
    old_state != new_state || old_pid != new_pid
}

fn active_install_blocked(
    active_kind: CoreKind,
    target: InstallTarget,
    state: CoreState,
    busy: bool,
) -> Option<String> {
    let InstallTarget::Core(kind) = target else {
        return None;
    };
    (active_kind == kind && (state != CoreState::Stopped || busy))
        .then(|| "请先停止当前核心，再安装、更新或重装该核心".to_string())
}

fn background_result(
    level: ToastLevel,
    message: impl Into<String>,
    refresh: bool,
) -> BackgroundResult {
    BackgroundResult {
        level,
        message: message.into(),
        refresh,
        settings_saved: false,
        subscription_refresh_failed: false,
        core_version: None,
        platform_info: None,
        mirror_probe: None,
        install_done: None,
        install_failed: None,
        update_versions: None,
        rules_saved: false,
        core_kind_changed: false,
        rule_test: None,
    }
}

fn background_result_saved(
    level: ToastLevel,
    message: impl Into<String>,
    refresh: bool,
) -> BackgroundResult {
    let mut result = background_result(level, message, refresh);
    result.settings_saved = true;
    result
}

fn rule_mode_geo_hint(core: &MihomoCore) -> Option<String> {
    if core.status().proxy_mode != ProxyMode::Rule {
        return None;
    }
    crate::core::geo::install_hint_for(&crate::paths::runtime_dir(), core.core_kind())
}

pub fn background_bootstrap(core: Arc<MihomoCore>, store: Arc<Mutex<Store>>) -> BackgroundFuture {
    Box::pin(async move {
        let mut messages: Vec<String> = Vec::new();
        let level = ToastLevel::Info;
        if let Some(pid) = core.historical_pid() {
            messages.push(format!(
                "检测到已在运行的核心（PID {pid}）；按 s 可停止，或执行 vpn-cc stop"
            ));
        } else {
            let ready = {
                let guard = lock_store(&store);
                !guard.settings().subscription_url.is_empty()
                    && !guard.settings().proxies.is_empty()
            };
            let can_start =
                core.status().state == CoreState::Stopped && core.resolve_core_path().is_ok();
            if ready && can_start {
                messages.push("核心未自动启动：按 s 启动核心".to_string());
            }
        }
        background_result(level, messages.join("；"), true)
    })
}

pub fn background_probe_version(core: Arc<MihomoCore>) -> BackgroundFuture {
    Box::pin(async move {
        BackgroundResult {
            level: ToastLevel::Info,
            message: String::new(),
            refresh: false,
            settings_saved: false,
            subscription_refresh_failed: false,
            core_version: Some(core.detect_version().await.unwrap_or_default()),
            platform_info: None,
            mirror_probe: None,
            install_done: None,
            install_failed: None,
            update_versions: None,
            rules_saved: false,
            core_kind_changed: false,
            rule_test: None,
        }
    })
}

pub fn background_detect_platform() -> BackgroundFuture {
    Box::pin(async move {
        BackgroundResult {
            level: ToastLevel::Info,
            message: String::new(),
            refresh: false,
            settings_saved: false,
            subscription_refresh_failed: false,
            core_version: None,
            platform_info: Some(crate::platform_info::detect().await),
            mirror_probe: None,
            install_done: None,
            install_failed: None,
            update_versions: None,
            rules_saved: false,
            core_kind_changed: false,
            rule_test: None,
        }
    })
}

pub fn background_probe_mirrors(mirrors: Vec<String>) -> BackgroundFuture {
    Box::pin(async move {
        BackgroundResult {
            level: ToastLevel::Info,
            message: String::new(),
            refresh: false,
            settings_saved: false,
            subscription_refresh_failed: false,
            core_version: None,
            platform_info: None,
            mirror_probe: Some(crate::install::probe_mirrors(mirrors, true).await),
            install_done: None,
            install_failed: None,
            update_versions: None,
            rules_saved: false,
            core_kind_changed: false,
            rule_test: None,
        }
    })
}

pub fn background_check_updates(core: Arc<MihomoCore>) -> BackgroundFuture {
    Box::pin(async move {
        let latest_results = crate::install::refresh_latest_versions_detailed().await;
        let failed_latest: Vec<String> = latest_results
            .iter()
            .filter_map(|(kind, result)| {
                result.is_err().then(|| kind.label().to_string())
            })
            .collect();
        let mut versions: Vec<(InstallTarget, Option<String>)> = Vec::new();
        let mut failed_local: Vec<String> = Vec::new();
        for target in InstallTarget::ALL {
            match target {
                InstallTarget::Core(kind) => {
                    let executable = if kind == core.core_kind() {
                        core.resolve_core_path().ok()
                    } else {
                        paths::core_candidates(kind)
                            .into_iter()
                            .find(|path| path.is_file())
                    };
                    let version = match executable {
                        Some(executable) => {
                            match crate::core::probe_version(kind, &executable).await {
                                Some(version) => Some(version),
                                None => {
                                    failed_local.push(kind.label().to_string());
                                    None
                                }
                            }
                        }
                        None => None,
                    };
                    versions.push((target, version));
                }
                InstallTarget::Geo => versions.push((target, None)),
            }
        }
        BackgroundResult {
            level: ToastLevel::Info,
            message: String::new(),
            refresh: false,
            settings_saved: false,
            subscription_refresh_failed: false,
            core_version: None,
            platform_info: None,
            mirror_probe: None,
            install_done: None,
            install_failed: None,
            update_versions: Some(UpdateCheckOutcome {
                versions,
                failed_local,
                failed_latest,
            }),
            rules_saved: false,
            core_kind_changed: false,
            rule_test: None,
        }
    })
}

fn geo_restart_needed(mode: ProxyMode, state: CoreState) -> bool {
    mode == ProxyMode::Rule && state == CoreState::Running
}

async fn restart_after_geo_download(
    core: &Arc<MihomoCore>,
    action_lock: &tokio::sync::Mutex<()>,
) -> Option<String> {
    let _guard = action_lock.lock().await;
    let status = core.status();
    if !geo_restart_needed(status.proxy_mode, status.state) {
        return None;
    }
    Some(match core.restart().await {
        Ok(()) => "，核心已重启，GEOSITE / GEOIP 规则生效".to_string(),
        Err(error) => format!("，重启核心失败：{}", error.message),
    })
}

pub fn background_geo(
    core: Arc<MihomoCore>,
    _store: Arc<Mutex<Store>>,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let runtime_dir = crate::paths::runtime_dir();
        match crate::core::geo::ensure_downloaded(&runtime_dir, core.clone()).await {
            Ok(_) => {
                let mut message = "Geo 数据已就绪".to_string();
                if let Some(note) = restart_after_geo_download(&core, &action_lock).await {
                    message.push_str(&note);
                }
                let level = if message.contains("失败") {
                    ToastLevel::Error
                } else {
                    ToastLevel::Success
                };
                background_result(level, message, true)
            }
            Err(error) => background_result(
                ToastLevel::Error,
                format!(
                    "Geo 数据下载失败：{}；可执行 vpn-cc geo install 重试",
                    error.message
                ),
                false,
            ),
        }
    })
}

fn background_switch_core_kind(
    core: Arc<MihomoCore>,
    kind: CoreKind,
    guard: tokio::sync::OwnedMutexGuard<()>,
) -> BackgroundFuture {
    Box::pin(async move {
        let _guard = guard;
        let outcome = match core.switch_kind(kind).await {
            Ok(outcome) => outcome,
            Err(error) => {
                let mut result = background_result(ToastLevel::Error, error.message, true);
                result.core_kind_changed = true;
                return result;
            }
        };
        let expected = core.core_file_target(kind);
        let file_status = asset::core_file(&expected);
        let mut message = if !outcome.switched {
            format!("当前已是核心类型：{}", kind.label())
        } else if outcome.started {
            if outcome.fallback_to_system_proxy {
                format!(
                    "已切换核心类型并启动：{}（TUN 启动失败，已回退为系统代理）",
                    kind.label()
                )
            } else {
                format!("已切换核心类型并启动：{}", kind.label())
            }
        } else if file_status.is_ready() {
            format!("已切换核心类型：{}", kind.label())
        } else {
            format!(
                "已切换核心类型：{}；核心文件{} {}，请安装核心",
                kind.label(),
                file_status.label(),
                expected.display()
            )
        };
        if let Some(error) = &outcome.node_switch_error {
            message.push_str(&format!("；{error}"));
        }
        let failover_alert = if outcome.started {
            let store = core.store();
            let guard = lock_store(&store);
            let state = crate::failover::read_state(guard.file_path());
            state.both_unavailable.then(|| state.alert_message())
        } else {
            None
        };
        if let Some(alert) = &failover_alert {
            message.push_str(&format!("；{alert}"));
        }
        let mut result = if outcome.node_switch_error.is_some() || failover_alert.is_some() {
            background_result(ToastLevel::Error, message, true)
        } else {
            background_result(ToastLevel::Success, message, true)
        };
        result.core_kind_changed = true;
        result
    })
}

fn background_start(
    core: Arc<MihomoCore>,
    _store: Arc<Mutex<Store>>,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let runtime_dir = crate::paths::runtime_dir();
        let geo_missing = !crate::core::geo::is_ready_for(&runtime_dir, core.core_kind());
        let _install_guard = match acquire_core_install_guard(core.core_kind(), "启动核心") {
            Ok(guard) => guard,
            Err(message) => return background_result(ToastLevel::Error, message, false),
        };
        let start_result = {
            let _guard = action_lock.lock().await;
            core.start().await
        };
        drop(_install_guard);
        match start_result {
            Ok(()) => {
                let address = core.status().proxy_address;
                let mut message = format!("本地代理已启动：{address}");
                if geo_missing {
                    match crate::core::geo::ensure_downloaded(&runtime_dir, core.clone()).await {
                        Ok(_) => {
                            message.push_str("；Geo 数据已就绪");
                            if let Some(note) =
                                restart_after_geo_download(&core, &action_lock).await
                            {
                                message.push_str(&note);
                            }
                        }
                        Err(error) => message.push_str(&format!(
                            "；Geo 数据下载失败：{}；可执行 vpn-cc geo install 重试",
                            error.message
                        )),
                    }
                }
                if let Some(hint) = rule_mode_geo_hint(&core) {
                    message.push('；');
                    message.push_str(&hint);
                }
                let level = if message.contains("下载失败") || message.contains("重启核心失败")
                {
                    ToastLevel::Error
                } else {
                    ToastLevel::Success
                };
                background_result(level, message, true)
            }
            Err(error) => background_result(ToastLevel::Error, error.message, false),
        }
    })
}

fn background_stop(core: Arc<MihomoCore>, daemon: bool) -> BackgroundFuture {
    Box::pin(async move {
        let stop_result = core.stop().await;
        match stop_result {
            Ok(()) => {
                let status = core.status();
                let proxy_failed = status.system_proxy.enabled
                    || status.last_error.contains("系统代理还原失败")
                    || status.last_error.contains("系统代理未能确认已还原");
                if proxy_failed {
                    let detail = if status.last_error.is_empty() {
                        "系统代理未能确认已还原，请手动检查系统代理设置".to_string()
                    } else {
                        status.last_error
                    };
                    background_result(
                        ToastLevel::Error,
                        format!("核心已停止，但系统代理还原失败：{detail}"),
                        true,
                    )
                } else {
                    let message = if daemon {
                        "后台服务已停止，系统代理已还原为原设置"
                    } else {
                        "核心已停止，系统代理已还原为原设置"
                    };
                    background_result(ToastLevel::Success, message, true)
                }
            }
            Err(error) => {
                let status = core.status();
                if status.state == CoreState::Stopped {
                    let proxy_failed = status.system_proxy.enabled
                        || status.last_error.contains("系统代理还原失败")
                        || status.last_error.contains("系统代理未能确认已还原");
                    let message = if proxy_failed {
                        let detail = if status.last_error.is_empty() {
                            "系统代理未能确认已还原，请手动检查系统代理设置".to_string()
                        } else {
                            status.last_error
                        };
                        format!("核心已停止，但系统代理还原失败：{detail}")
                    } else {
                        format!("核心已停止，但停止过程失败：{}", error.message)
                    };
                    background_result(ToastLevel::Error, message, true)
                } else {
                    background_result(ToastLevel::Error, error.message, true)
                }
            }
        }
    })
}

fn background_refresh() -> BackgroundFuture {
    Box::pin(async move { background_result(ToastLevel::Info, "状态已刷新", true) })
}

fn background_select_node(
    core: Arc<MihomoCore>,
    name: String,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let _guard = action_lock.lock().await;
        match core.select_node(&name, true).await {
            Ok(()) => {
                background_result_saved(ToastLevel::Success, format!("已设为默认节点：{name}"), true)
            }
            Err(error) => background_result(ToastLevel::Error, error.message, false),
        }
    })
}

fn background_set_backup_node(
    core: Arc<MihomoCore>,
    name: String,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let _guard = action_lock.lock().await;
        match core.set_backup_node(&name).await {
            Ok(()) => background_result_saved(
                ToastLevel::Success,
                format!("已设为备用节点：{name}"),
                true,
            ),
            Err(error) => background_result(ToastLevel::Error, error.message, false),
        }
    })
}

fn background_set_health_check_url(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    url: String,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let _guard = action_lock.lock().await;
        let normalized = {
            let mut guard = lock_store(&store);
            guard
                .set_health_check_url(&url)
                .map_err(|error| error.message)
        };
        if let Err(message) = normalized {
            return background_result(ToastLevel::Error, message, false);
        }
        match core.reload_mihomo_health_check_url().await {
            Ok(true) => background_result_saved(
                ToastLevel::Success,
                "探测地址已保存，核心配置已重载",
                true,
            ),
            Ok(false) => background_result_saved(
                ToastLevel::Success,
                "探测地址已保存",
                true,
            ),
            Err(error) => background_result_saved(
                ToastLevel::Warning,
                format!(
                    "探测地址已保存；核心配置重载失败，请重启核心后生效：{}",
                    error.message
                ),
                true,
            ),
        }
    })
}

fn background_test_node(core: Arc<MihomoCore>, name: String) -> BackgroundFuture {
    Box::pin(async move {
        match core.test_node(&name).await {
            Ok(result) => background_result(
                ToastLevel::Success,
                match (result.delay, result.alive) {
                    (Some(delay), true) => format!("{}：{} ms", result.name, delay),
                    _ => format!("{}：超时", result.name),
                },
                true,
            ),
            Err(error) => background_result(
                ToastLevel::Error,
                format!("{name}：{}", error.message),
                true,
            ),
        }
    })
}

fn background_test_all(core: Arc<MihomoCore>) -> BackgroundFuture {
    Box::pin(async move {
        match core.test_all().await {
            Ok(results) => {
                let alive = results.iter().filter(|result| result.alive).count();
                background_result(
                    ToastLevel::Success,
                    format!("测速完成：{}/{} 可用", alive, results.len()),
                    true,
                )
            }
            Err(error) => background_result(ToastLevel::Error, error.message, true),
        }
    })
}

fn background_set_mode(
    core: Arc<MihomoCore>,
    mode: ProxyMode,
    _store: Arc<Mutex<Store>>,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let _guard = action_lock.lock().await;
        match core.set_mode(mode).await {
            Ok(mode) => {
                let message = match rule_mode_geo_hint(&core) {
                    Some(hint) if mode == ProxyMode::Rule => {
                        format!("代理模式已切换为 {}；{hint}", mode.label())
                    }
                    _ => format!("代理模式已切换为 {}", mode.label()),
                };
                background_result_saved(ToastLevel::Success, message, true)
            }
            Err(error) => background_result(ToastLevel::Error, error.message, false),
        }
    })
}

fn background_set_capture_mode(
    core: Arc<MihomoCore>,
    mode: CaptureMode,
    _store: Arc<Mutex<Store>>,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let _guard = action_lock.lock().await;
        match core.set_capture_mode(mode).await {
            Ok(mode) => background_result_saved(
                ToastLevel::Success,
                format!("流量接管已切换为 {}", mode.label()),
                true,
            ),
            Err(error) => background_result(ToastLevel::Error, error.message, false),
        }
    })
}

fn background_save_rules(
    core: Arc<MihomoCore>,
    rules: Vec<String>,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let _guard = action_lock.lock().await;
        match core.set_rules(&rules).await {
            Ok(saved) => {
                let mut result = background_result_saved(
                    ToastLevel::Success,
                    format!("分流规则已保存，共 {} 条", saved.len()),
                    true,
                );
                result.rules_saved = true;
                result
            }
            Err(error) => background_result(ToastLevel::Error, error.message, false),
        }
    })
}

fn background_reset_rules(
    core: Arc<MihomoCore>,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let _guard = action_lock.lock().await;
        match core.reset_rules().await {
            Ok(saved) => {
                let mut result = background_result_saved(
                    ToastLevel::Success,
                    format!("分流规则已重置，共 {} 条", saved.len()),
                    true,
                );
                result.rules_saved = true;
                result
            }
            Err(error) => background_result(ToastLevel::Error, error.message, false),
        }
    })
}

fn background_test_rules(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    target: String,
    rules: Vec<String>,
) -> BackgroundFuture {
    Box::pin(async move {
        let rule_test_guard = match core.begin_rule_test() {
            Ok(guard) => guard,
            Err(error) => {
                let mut result = background_result(ToastLevel::Info, "", false);
                result.rule_test = Some(RuleTestOutcome {
                    target,
                    rule: None,
                    outbound_mode: None,
                    proxy_chain: Vec::new(),
                    error: Some(error.message),
                });
                return result;
            }
        };
        let runtime_dir = paths::runtime_dir();
        let target_for_task = target.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            let mut store = lock_store(&store);
            if store.needs_reload() {
                store.reload()?;
            }
            store.test_rules(&rules, &target_for_task, &runtime_dir)
        })
        .await;
        drop(rule_test_guard);
        let (rule, outbound_mode, proxy_chain, error) = match outcome {
            Ok(Ok(result)) => (
                result.rule,
                result.outbound_mode,
                result.proxy_chain,
                None,
            ),
            Ok(Err(error)) => (None, None, Vec::new(), Some(error.message)),
            Err(error) => (
                None,
                None,
                Vec::new(),
                Some(format!("分流测试任务失败：{error}")),
            ),
        };
        let mut result = background_result(ToastLevel::Info, "", false);
        result.rule_test = Some(RuleTestOutcome {
            target,
            rule,
            outbound_mode,
            proxy_chain,
            error,
        });
        result
    })
}

fn background_import(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    url: String,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        apply_subscription(
            core,
            store,
            url,
            SubscriptionAction::Import,
            None,
            action_lock,
        )
        .await
    })
}

fn background_use_subscription(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    url: String,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        apply_subscription(
            core,
            store,
            url,
            SubscriptionAction::Switch,
            None,
            action_lock,
        )
        .await
    })
}

fn background_refresh_subscription(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    url: String,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let result = apply_subscription(
            core,
            store.clone(),
            url,
            SubscriptionAction::Refresh,
            None,
            action_lock,
        )
        .await;
        if result.settings_saved
            && result.level != ToastLevel::Error
            && !result.subscription_refresh_failed
        {
            crate::service::scheduler::record_subscription_refresh_completed(&store);
        }
        result
    })
}

pub(crate) fn background_refresh_all_subscriptions(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let urls = {
            let guard = lock_store(&store);
            guard
                .settings()
                .subscriptions
                .iter()
                .map(|entry| entry.url.clone())
                .collect::<Vec<_>>()
        };
        if urls.is_empty() {
            return background_result(
                ToastLevel::Error,
                "订阅列表为空；请先添加订阅".to_string(),
                false,
            );
        }
        let mut succeeded = 0usize;
        let mut failed = 0usize;
        let mut any_settings_saved = false;
        let mut progress = crate::subscription_progress::RefreshProgressTracker::start(
            &crate::paths::runtime_dir(),
            urls.len(),
        );
        let fetched = crate::subscription::fetch_subscriptions_concurrently(
            core.clone(),
            store.clone(),
            urls,
        )
        .await;
        for (url, fetch_result) in fetched {
            let result = apply_subscription_result(
                core.clone(),
                store.clone(),
                url,
                SubscriptionAction::Refresh,
                None,
                action_lock.clone(),
                fetch_result,
            )
            .await;
            if result.settings_saved {
                any_settings_saved = true;
            }
            if result.settings_saved
                && result.level != ToastLevel::Error
                && !result.subscription_refresh_failed
            {
                succeeded += 1;
                progress.record(true);
            } else {
                failed += 1;
                progress.record(false);
            }
        }
        progress.finish();
        if failed == 0 {
            crate::service::scheduler::record_subscription_refresh_completed(&store);
        }
        let message = if failed == 0 {
            format!("全部刷新完成：成功 {succeeded} 条")
        } else if succeeded == 0 {
            format!("全部刷新失败：{failed} 条均刷新失败")
        } else {
            format!("全部刷新完成：成功 {succeeded} 条，失败 {failed} 条")
        };
        let level = if failed == 0 {
            ToastLevel::Success
        } else if succeeded == 0 {
            ToastLevel::Error
        } else {
            ToastLevel::Warning
        };
        let mut out = background_result_saved(level, message, any_settings_saved);
        out.refresh = any_settings_saved;
        out.subscription_refresh_failed = failed > 0;
        out
    })
}

fn background_replace_subscription(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    old: String,
    new: String,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        apply_subscription(
            core,
            store,
            new,
            SubscriptionAction::Edit,
            Some(old),
            action_lock,
        )
        .await
    })
}

fn background_delete_subscription(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    url: String,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let (is_current, remaining) = {
            let guard = lock_store(&store);
            let settings = guard.settings();
            let is_current = settings.subscription_url == url;
            let remaining = settings
                .subscriptions
                .iter()
                .filter(|entry| entry.url != url)
                .map(|entry| entry.url.clone())
                .collect::<Vec<_>>();
            (is_current, remaining)
        };
        if !is_current {
            let removed = {
                let mut guard = lock_store(&store);
                guard
                    .remove_subscription_entry(&url)
                    .map(|entry| entry.url)
                    .map_err(|error| error.message)
            };
            return match removed {
                Ok(removed) => background_result_saved(
                    ToastLevel::Success,
                    format!("已删除订阅：{removed}"),
                    true,
                ),
                Err(message) => background_result(ToastLevel::Error, message, false),
            };
        }
        if let Some(next) = remaining.first().cloned() {
            let mut result = apply_subscription(
                core.clone(),
                store.clone(),
                next.clone(),
                SubscriptionAction::Switch,
                None,
                action_lock,
            )
            .await;
            if !result.settings_saved {
                return result;
            }
            let removed = {
                let mut guard = lock_store(&store);
                guard
                    .remove_subscription_entry(&url)
                    .map(|entry| entry.url)
                    .map_err(|error| error.message)
            };
            match removed {
                Ok(_) => {
                    let previous = result.message.clone();
                    result.message = format!("已删除订阅并切换到：{next}；{previous}");
                    result.refresh = true;
                    result
                }
                Err(message) => background_result(ToastLevel::Error, message, true),
            }
        } else {
            let restart_error = {
                let _guard = action_lock.lock().await;
                let cleared = {
                    let mut guard = lock_store(&store);
                    guard
                        .clear_current_subscription(&url)
                        .map_err(|error| error.message)
                };
                if let Err(message) = cleared {
                    return background_result(ToastLevel::Error, message, false);
                }
                core.restart().await.err()
            };
            let mut message = format!("已删除订阅：{url}；当前无订阅");
            if let Some(error) = restart_error {
                message.push_str(&format!(
                    "；已清空订阅配置，但重启核心失败：{}",
                    error.message
                ));
            }
            let mut result =
                background_result_saved(ToastLevel::Success, message, true);
            if result.message.contains("重启核心失败") {
                result.level = ToastLevel::Error;
            }
            result
        }
    })
}

#[derive(Clone, Copy)]
enum SubscriptionAction {
    Import,
    Switch,
    Refresh,
    Edit,
}

impl SubscriptionAction {
    fn title(self) -> &'static str {
        match self {
            SubscriptionAction::Import => "订阅已导入",
            SubscriptionAction::Switch => "订阅已切换",
            SubscriptionAction::Refresh => "订阅已刷新",
            SubscriptionAction::Edit => "订阅已更新",
        }
    }

    fn is_refresh(self) -> bool {
        matches!(self, SubscriptionAction::Refresh)
    }

    fn verb(self) -> &'static str {
        match self {
            SubscriptionAction::Import => "新增",
            SubscriptionAction::Refresh => "更新",
            SubscriptionAction::Switch | SubscriptionAction::Edit => "更新",
        }
    }
}

async fn fetch_subscription_result(
    core: &Arc<MihomoCore>,
    store: &Arc<Mutex<Store>>,
    url: &str,
) -> Result<crate::subscription::SubResult, crate::error::AppError> {
    let policy = SubscriptionFetchPolicy::for_core(core, store);
    fetch_subscription_with_policy(url, &policy).await
}

async fn apply_subscription(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    url: String,
    action: SubscriptionAction,
    replacing: Option<String>,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundResult {
    let fetched = fetch_subscription_result(&core, &store, &url).await;
    apply_subscription_result(
        core,
        store,
        url,
        action,
        replacing,
        action_lock,
        fetched,
    )
    .await
}

async fn apply_subscription_result(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    url: String,
    action: SubscriptionAction,
    replacing: Option<String>,
    action_lock: Arc<tokio::sync::Mutex<()>>,
    fetched: Result<crate::subscription::SubResult, crate::error::AppError>,
) -> BackgroundResult {
    let result = match fetched {
        Ok(result) => result,
        Err(error) => {
            let mut failed = background_result(ToastLevel::Error, error.message, false);
            failed.subscription_refresh_failed = action.is_refresh();
            return failed;
        }
    };
    let (config_unchanged, restart_error, is_current, existing_traffic) = {
        let _guard = action_lock.lock().await;
        let previous_config = {
            let guard = lock_store(&store);
            crate::store::subscription_config_fingerprint(guard.settings())
        };
        let saved = {
            let mut guard = lock_store(&store);
            let existing_traffic = guard
                .settings()
                .subscriptions
                .iter()
                .find(|entry| entry.url == url)
                .and_then(|entry| entry.traffic.clone());
            let outcome = match replacing.as_deref() {
                Some(old) => guard
                    .replace_subscription(old, &url, &result)
                    .map(|_| (true, true)),
                None if action.is_refresh() => {
                    let is_current = guard.settings().subscription_url.trim() == url.trim();
                    if is_current {
                        guard
                            .refresh_subscription_if_current(&url, &result)
                            .map(|applied| (applied, true))
                    } else if guard
                        .settings()
                        .subscriptions
                        .iter()
                        .any(|entry| entry.url == url)
                    {
                        let stamp = crate::store::now_iso();
                        guard
                            .set_subscription_updated_at(&url, &stamp, &result)
                            .map(|_| (true, false))
                    } else {
                        Err(crate::error::AppError::conflict(format!(
                            "未找到订阅：{url}"
                        )))
                    }
                }
                None => guard
                    .set_subscription(&url, &result)
                    .map(|_| (true, true)),
            };
            outcome
                .map(|(applied, is_current)| (applied, is_current, existing_traffic))
                .map_err(|error| error.message)
        };
        let (is_current, existing_traffic) = match saved {
            Ok((true, is_current, existing_traffic)) => (is_current, existing_traffic),
            Ok((false, _, _)) => {
                return background_result(
                    ToastLevel::Info,
                    "当前订阅已变更，已取消本次刷新".to_string(),
                    false,
                );
            }
            Err(message) => {
                let mut failed = background_result(ToastLevel::Error, message, false);
                failed.subscription_refresh_failed = action.is_refresh();
                return failed;
            }
        };
        let config_unchanged = {
            let guard = lock_store(&store);
            previous_config == crate::store::subscription_config_fingerprint(guard.settings())
        };
        let restart_error = if config_unchanged {
            None
        } else {
            core.restart().await.err()
        };
        (
            config_unchanged,
            restart_error,
            is_current,
            existing_traffic,
        )
    };
    let geo_missing =
        !crate::core::geo::is_ready_for(&crate::paths::runtime_dir(), core.core_kind());
    let geo_result = if geo_missing {
        Some(background_geo(core.clone(), store, action_lock).await)
    } else {
        None
    };
    let mut message = if action.is_refresh() && !is_current {
        format!(
            "订阅已刷新：更新 {} 个节点，跳过 {} 个（未切换当前订阅）",
            result.proxies.len(),
            result.skipped.len()
        )
    } else {
        format!(
            "{}：{} {} 个节点，跳过 {} 个",
            action.title(),
            action.verb(),
            result.proxies.len(),
            result.skipped.len()
        )
    };
    if action.is_refresh() {
        message.push_str(&crate::subscription::userinfo::refresh_traffic_note(
            result.traffic.as_ref(),
            existing_traffic.as_ref(),
        ));
    }
    if config_unchanged && (is_current || !action.is_refresh()) {
        message.push_str("；配置未变化，无需重启核心");
    }
    if geo_missing {
        message.push_str(
            "；Geo 数据不可用，已在后台开始下载（规则模式下载完成后按当前状态尝试重启核心）",
        );
    }
    let (_, mut result) = match restart_error {
        Some(error) => {
            let mut failed = background_result_saved(
                ToastLevel::Error,
                format!("{message}；订阅已保存，但重启核心失败：{}", error.message),
                true,
            );
            failed.subscription_refresh_failed = action.is_refresh();
            (ToastLevel::Error, failed)
        }
        None => (
            ToastLevel::Success,
            background_result_saved(ToastLevel::Success, message, true),
        ),
    };
    if let Some(geo_result) = geo_result {
        if !geo_result.message.is_empty() {
            result.message.push('；');
            result.message.push_str(&geo_result.message);
        }
        if geo_result.level == ToastLevel::Error {
            result.level = ToastLevel::Error;
        }
        result.refresh |= geo_result.refresh;
    }
    result
}

fn push_sample(samples: &mut VecDeque<u64>, value: u64) {
    samples.push_back(value);
    while samples.len() > TRAFFIC_SAMPLES {
        samples.pop_front();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_install_lock_conflicts_are_reported_clearly() {
        assert_eq!(
            core_install_lock_message(
                "修改核心目录",
                &crate::error::AppError::conflict("锁已被占用")
            ),
            "核心正在安装或更新，请等待下载任务完成后再修改核心目录"
        );
        assert_eq!(
            core_install_lock_message(
                "修改核心目录",
                &crate::error::AppError::internal("锁文件写入失败")
            ),
            "锁文件写入失败"
        );
    }

    #[test]
    fn core_changes_are_blocked_by_local_or_external_installs() {
        assert!(core_change_blocked_message(true, false, "切换核心类型").is_some());
        assert!(core_change_blocked_message(false, true, "修改核心目录").is_some());
        assert!(core_change_blocked_message(false, false, "修改核心目录").is_none());
    }

    #[test]
    fn external_runtime_state_changes_are_detected() {
        assert!(runtime_state_changed(
            CoreState::Stopped,
            None,
            CoreState::Running,
            Some(42)
        ));
        assert!(runtime_state_changed(
            CoreState::Running,
            Some(42),
            CoreState::Running,
            Some(43)
        ));
        assert!(!runtime_state_changed(
            CoreState::Running,
            Some(42),
            CoreState::Running,
            Some(42)
        ));
    }

    #[test]
    fn geo_restart_rechecks_current_core_state() {
        assert!(geo_restart_needed(ProxyMode::Rule, CoreState::Running));
        assert!(!geo_restart_needed(ProxyMode::Rule, CoreState::Stopped));
        assert!(!geo_restart_needed(ProxyMode::Global, CoreState::Running));
    }

    #[test]
    fn active_core_install_requires_stopped_core() {
        let target = InstallTarget::Core(CoreKind::Mihomo);
        assert!(
            active_install_blocked(CoreKind::Mihomo, target, CoreState::Running, false).is_some()
        );
        assert!(
            active_install_blocked(CoreKind::Mihomo, target, CoreState::Stopped, true).is_some()
        );
        assert!(
            active_install_blocked(CoreKind::Mihomo, target, CoreState::Stopped, false).is_none()
        );
        assert!(
            active_install_blocked(CoreKind::Xray, target, CoreState::Running, false).is_none()
        );
        assert!(active_install_blocked(
            CoreKind::Mihomo,
            InstallTarget::Geo,
            CoreState::Running,
            false
        )
        .is_none());
    }

    #[test]
    fn status_event_clears_runtime_activity_when_not_running() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-app-status-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let store = Arc::new(Mutex::new(Store::load(None, Some(dir.as_path())).expect("加载设置")));
        let core = MihomoCore::new(
            store.clone(),
            crate::core::CoreOptions {
                core_path: None,
                controller_port: 19091,
            },
        );
        let mut app = App::new(core, store);
        let stopped = app.core.status();
        let mut running = stopped.clone();
        running.state = CoreState::Running;
        running.running = true;
        running.pid = Some(4321);
        app.status = running;
        app.apply_conns(Connections {
            connections: vec![crate::core::ConnectionRow {
                id: "1".to_string(),
                network: "tcp".to_string(),
                host: "example.com".to_string(),
                port: "443".to_string(),
                process: "curl".to_string(),
                chains: vec!["proxy".to_string()],
                raw_chains: Vec::new(),
                rule: None,
                upload: 1,
                download: 2,
                start: "now".to_string(),
                active: true,
            }],
            upload_total: 3,
            download_total: 4,
            bytes_known: true,
            connection_history: false,
        });
        app.conn_selected = 1;
        app.current_up = 10;
        app.current_down = 20;
        app.traffic_up.push_back(10);
        app.traffic_down.push_back(20);

        app.apply_event(CoreEvent::Status(stopped.clone()));
        assert!(app.conns.connections.is_empty());
        assert_eq!(app.conn_selected, 0);
        assert_eq!(app.current_up, 0);
        assert_eq!(app.current_down, 0);
        assert!(app.traffic_up.is_empty());
        assert!(app.traffic_down.is_empty());

        app.apply_conns(Connections {
            connections: vec![crate::core::ConnectionRow {
                id: "2".to_string(),
                network: "tcp".to_string(),
                host: "late.example.com".to_string(),
                port: "443".to_string(),
                process: "curl".to_string(),
                chains: vec!["proxy".to_string()],
                raw_chains: Vec::new(),
                rule: None,
                upload: 5,
                download: 6,
                start: "later".to_string(),
                active: true,
            }],
            upload_total: 5,
            download_total: 6,
            bytes_known: true,
            connection_history: false,
        });
        app.apply_event(CoreEvent::Traffic { up: 7, down: 8 });
        assert!(app.conns.connections.is_empty());
        assert_eq!(app.current_up, 0);
        assert_eq!(app.current_down, 0);
        assert!(app.traffic_up.is_empty());
        assert!(app.traffic_down.is_empty());

        assert!(!app.sync_external_status(stopped));
        assert!(app.conns.connections.is_empty());
        assert!(app.traffic_up.is_empty());
        assert!(app.traffic_down.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn env_snapshot_tracks_priority_changes_and_deletion() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-env-snapshot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let high = dir.join("config.env");
        let low = dir.join("root.env");
        std::fs::write(&high, "CORE_DIR=/high\nMIHOMO_PATH=/hm\n").expect("写入高优先级环境文件");
        std::fs::write(&low, "CORE_DIR=/low\n").expect("写入低优先级环境文件");
        let files = vec![high.clone(), low.clone()];
        let (stamp, core_dir, mihomo_path) = App::snapshot_env_files(&files).expect("读取环境文件");
        assert_eq!(core_dir.as_deref(), Some("/high"));
        assert_eq!(mihomo_path.as_deref(), Some("/hm"));

        std::fs::remove_file(&high).expect("删除高优先级环境文件");
        let (stamp_after_delete, core_dir, mihomo_path) =
            App::snapshot_env_files(&files).expect("读取删除后的环境文件");
        assert_ne!(stamp, stamp_after_delete);
        assert_eq!(core_dir.as_deref(), Some("/low"));
        assert_eq!(mihomo_path, None);

        std::fs::write(&low, "CORE_DIR=/low-next\n").expect("更新低优先级环境文件");
        let (stamp_after_update, core_dir, _) =
            App::snapshot_env_files(&files).expect("读取更新后的环境文件");
        assert_ne!(stamp_after_delete, stamp_after_update);
        assert_eq!(core_dir.as_deref(), Some("/low-next"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
