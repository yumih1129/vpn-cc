use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::widgets::TableState;

use crate::config::{ProxyMode, PublicNode};
use crate::core::{Connections, CoreEvent, CoreKind, CoreState, CoreStatus, LogEntry, MihomoCore};
use crate::editor;
use crate::error::AppResult;
use crate::paths;
use crate::platform_info::PlatformInfo;
use crate::store::{lock_store, Store};
use crate::subscription::fetch_subscription;
use crate::ui::theme::Theme;

pub const TRAFFIC_SAMPLES: usize = 60;
const MAX_LOG_LINES: usize = 200;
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

    pub fn from_shortcut(digit: char) -> Option<View> {
        digit
            .to_digit(10)
            .filter(|number| *number >= 1)
            .and_then(|number| View::ALL.get(number as usize - 1).copied())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubscriptionField {
    Subscription,
    Mode,
    Rules,
    Refresh,
}

impl SubscriptionField {
    pub const ALL: [SubscriptionField; 4] = [
        SubscriptionField::Subscription,
        SubscriptionField::Mode,
        SubscriptionField::Rules,
        SubscriptionField::Refresh,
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
    Cdn,
    Download,
    Lan,
}

impl CoreField {
    pub const ALL: [CoreField; 6] = [
        CoreField::Kind,
        CoreField::Dir,
        CoreField::Port,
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
    Name,
}

impl SortMode {
    pub fn next(self) -> Self {
        match self {
            SortMode::Default => SortMode::Latency,
            SortMode::Latency => SortMode::Name,
            SortMode::Name => SortMode::Default,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SortMode::Default => "默认排序",
            SortMode::Latency => "延迟升序",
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
    Error,
}

#[derive(Clone, Debug)]
pub struct Toast {
    pub message: String,
    pub level: ToastLevel,
    pub remaining: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmAction {
    StopCore,
    ResetRules,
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
    SelectNode(String),
    TestNode(String),
    TestAll,
    ImportSubscription(String),
    RefreshSubscription(String),
    SetMode(ProxyMode),
    SaveRules(Vec<String>),
    ResetRules,
    SetCoreKind(CoreKind),
    SetCoreDir(String),
    SetRefreshMinutes(u32),
    SetProxyPort(u16),
    InstallCore(InstallTarget),
    CheckUpdates,
    ProbeMirrors,
    SetLanShare(bool),
}

pub struct BackgroundResult {
    pub level: ToastLevel,
    pub message: String,
    pub refresh: bool,
    pub settings_saved: bool,
    pub core_version: Option<String>,
    pub platform_info: Option<PlatformInfo>,
    pub mirror_probe: Option<Vec<crate::install::MirrorProbe>>,
    pub install_done: bool,
    pub install_failed: Option<(InstallTarget, String)>,
    pub update_versions: Option<Vec<(InstallTarget, Option<String>)>>,
    pub rules_saved: bool,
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
    pub theme: Theme,
    pub view: View,
    pub status: CoreStatus,
    pub core_available: bool,
    pub nodes: Vec<PublicNode>,
    pub node_selected: usize,
    pub node_table: TableState,
    pub node_search: String,
    pub search_active: bool,
    pub protocol_filter: String,
    pub status_filter: StatusFilter,
    pub sort: SortMode,
    pub conns: Connections,
    pub conn_selected: usize,
    pub conn_table: TableState,
    pub logs: VecDeque<LogEntry>,
    pub traffic_down: VecDeque<u64>,
    pub traffic_up: VecDeque<u64>,
    pub current_down: u64,
    pub current_up: u64,
    pub subscription_focus: SubscriptionField,
    pub core_focus: CoreField,
    pub core_dir_input: String,
    pub core_dir_editing: bool,
    pub port_input: String,
    pub port_editing: bool,
    pub subscription_input: String,
    pub subscription_editing: bool,
    pub rules_text: String,
    pub rules_editing: bool,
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
    pub install_task: Option<InstallTask>,
    pub install_failed: Option<(InstallTarget, String)>,
    pub install_request: Option<InstallTarget>,
    pub mirror_edit: Option<MirrorEdit>,
    pub mirror_probe: HashMap<String, MirrorProbeState>,
    pub update_state: HashMap<InstallTarget, UpdateState>,
    pub update_check_pending: bool,
    pub lan_snapshot: crate::lan::LanSnapshot,
    lan_checked_at: Option<std::time::Instant>,
    lan_stale: bool,
    store_stamp: Option<[u8; 32]>,
    core_stamp: Option<CoreFileStamp>,
    core_probe_at: Option<std::time::Instant>,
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
            theme: Theme::dark(),
            view: View::Overview,
            status,
            core_available: false,
            nodes: Vec::new(),
            node_selected: 0,
            node_table: TableState::default(),
            node_search: String::new(),
            search_active: false,
            protocol_filter: "all".to_string(),
            status_filter: StatusFilter::All,
            sort: SortMode::Default,
            conns: Connections::default(),
            conn_selected: 0,
            conn_table: TableState::default(),
            logs: VecDeque::new(),
            traffic_down: VecDeque::new(),
            traffic_up: VecDeque::new(),
            current_down: 0,
            current_up: 0,
            subscription_focus: SubscriptionField::Subscription,
            core_focus: CoreField::Kind,
            core_dir_input: String::new(),
            core_dir_editing: false,
            port_input: String::new(),
            port_editing: false,
            subscription_input: String::new(),
            subscription_editing: false,
            rules_text: String::new(),
            rules_editing: false,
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
            install_task: None,
            install_failed: None,
            install_request: None,
            mirror_edit: None,
            mirror_probe: HashMap::new(),
            update_state: HashMap::new(),
            update_check_pending: false,
            lan_snapshot: crate::lan::LanSnapshot::default(),
            lan_checked_at: None,
            lan_stale: true,
            store_stamp: None,
            core_stamp: None,
            core_probe_at: None,
            config_env_stamp: None,
            config_env_files: paths::env_file_paths(),
            config_core_dir: None,
            config_mihomo_path: None,
            config_core_dir_explicit: false,
            config_mihomo_path_explicit: false,
            stop_daemon_hosted: false,
        };
        app.store_stamp = app.store_file_stamp();
        app.reload_core_stamp();
        app.init_config_env_state();
        app
    }

    pub fn bootstrap_local(&mut self) {
        self.refresh_local();
        self.invalidate_lan();
        self.sync_texts();
        self.logs = if self.core.external_running() {
            self.core.tail_log_file(MAX_LOG_LINES).into_iter().collect()
        } else {
            self.core.logs().into_iter().collect()
        };
    }

    pub fn refresh_local(&mut self) {
        self.status = self.core.status();
        self.core_available = self.core.resolve_core_path().is_ok();
        self.clamp_selection();
    }

    pub fn invalidate_lan(&mut self) {
        self.lan_stale = true;
    }

    pub fn lan_due(&self) -> bool {
        const TTL: std::time::Duration = std::time::Duration::from_secs(30);
        self.lan_stale || self.lan_checked_at.map_or(true, |at| at.elapsed() >= TTL)
    }

    pub fn begin_lan(&mut self) {
        self.lan_stale = false;
    }

    pub fn lan_query(&self) -> (u16, Option<std::path::PathBuf>) {
        let (port, fallback) = {
            let store = lock_store(&self.store);
            let settings = store.settings();
            (
                settings.mixed_port,
                paths::core_dir().join(settings.core_type.file_name()),
            )
        };
        (
            port,
            Some(self.core.resolve_core_path().unwrap_or(fallback)),
        )
    }

    pub fn apply_lan(&mut self, snapshot: crate::lan::LanSnapshot) {
        self.lan_snapshot = snapshot;
        self.lan_checked_at = Some(std::time::Instant::now());
    }

    pub fn apply_background(&mut self, result: BackgroundResult) {
        let settings_saved = result.settings_saved;
        if !result.message.is_empty() {
            self.push_toast(result.level, result.message);
        }
        if let Some(version) = result.core_version {
            self.core_version = version.clone();
            if !version.is_empty() && self.status.running {
                self.status.version = version;
            }
        }
        if let Some(info) = result.platform_info {
            self.platform_info = info;
        }
        if let Some(probes) = result.mirror_probe {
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
        }
        if let Some(versions) = result.update_versions {
            self.apply_update_versions(versions);
        }
        if result.install_done {
            self.install_task = None;
            self.install_failed = None;
            self.reset_core_runtime_state();
            self.core_stamp = None;
            self.core_probe_at = None;
            self.reload_core_stamp();
        }
        if let Some(failed) = result.install_failed {
            self.install_failed = Some(failed);
        }
        if result.rules_saved {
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
        if settings_saved {
            self.sync_store_stamp();
        }
    }

    fn apply_update_versions(&mut self, versions: Vec<(InstallTarget, Option<String>)>) {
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
            let Some(current) = version else {
                continue;
            };
            let latest = crate::install::latest_version(kind).to_string();
            if crate::install::is_newer_version(&latest, &current) {
                let latest_number = latest.trim_start_matches('v').to_string();
                newer.push(format!("{} → v{latest_number}", kind.label()));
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
        if newer.is_empty() {
            self.push_toast(
                ToastLevel::Info,
                "无可更新内容：全部核心均为最新版本".to_string(),
            );
        } else {
            self.push_toast(
                ToastLevel::Info,
                format!("发现可更新：{}；选中后按 u 更新", newer.join("、")),
            );
        }
    }

    pub fn target_installed(&self, target: InstallTarget) -> bool {
        match target {
            InstallTarget::Core(kind) => crate::paths::core_candidates(kind)
                .iter()
                .any(|path| path.is_file()),
            InstallTarget::Geo => crate::core::geo::is_ready(&paths::runtime_dir()),
        }
    }

    pub fn apply_nodes(&mut self, nodes: Vec<PublicNode>) {
        self.nodes = nodes;
        self.clamp_selection();
    }

    pub fn apply_conns(&mut self, conns: Connections) {
        self.conns = conns;
        if self.conns.connections.is_empty() {
            self.conn_selected = 0;
        } else {
            self.conn_selected = self.conn_selected.min(self.conns.connections.len() - 1);
        }
    }

    pub async fn sync_core(&mut self) {
        self.status = self.core.status();
        self.core_available = self.core.resolve_core_path().is_ok();
        self.nodes = self.core.list_nodes().await;
        self.conns = self.core.get_connections().await;
        self.clamp_selection();
    }

    fn store_file_stamp(&self) -> Option<[u8; 32]> {
        use sha2::{Digest, Sha256};

        let path = lock_store(&self.store).file_path().to_path_buf();
        let content = std::fs::read(&path).ok()?;
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&Sha256::digest(&content));
        Some(digest)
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
        use sha2::{Digest, Sha256};

        let mut hasher = Sha256::new();
        let mut contents: Vec<String> = Vec::new();
        for path in files {
            hasher.update(path.to_string_lossy().as_bytes());
            hasher.update([0u8]);
            match std::fs::read(path) {
                Ok(bytes) => {
                    hasher.update([1u8]);
                    hasher.update((bytes.len() as u64).to_le_bytes());
                    hasher.update(&bytes);
                    contents.push(String::from_utf8_lossy(&bytes).into_owned());
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    hasher.update([0u8]);
                }
                Err(_) => return None,
            }
        }
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&hasher.finalize());
        let (core_dir, mihomo_path) = paths::env_values_from_files(&contents);
        Some((digest, core_dir, mihomo_path))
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

    fn sync_store_stamp(&mut self) {
        self.store_stamp = lock_store(&self.store).settings_digest();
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
        let mut changed = false;
        if let Some(stamp) = self.store_file_stamp() {
            if Some(stamp) != self.store_stamp {
                let before_kind = {
                    let store = lock_store(&self.store);
                    store.settings().core_type
                };
                let (result, warning) = {
                    let mut store = lock_store(&self.store);
                    let result = store.reload();
                    let warning = store.take_warning();
                    (result, warning)
                };
                let corrupted = warning
                    .as_deref()
                    .is_some_and(|text| text.contains("已损坏"));
                if corrupted {
                    self.store_stamp = self.store_file_stamp();
                } else {
                    self.store_stamp = Some(stamp);
                }
                match result {
                    Ok(()) if corrupted => {
                        self.sync_texts();
                        self.refresh_local();
                        self.invalidate_lan();
                        self.reset_core_runtime_state();
                        self.core_stamp = None;
                        self.core_probe_at = None;
                        self.push_toast(
                            ToastLevel::Error,
                            format!("设置自动重载失败：{}", warning.unwrap_or_default()),
                        );
                    }
                    Ok(()) => {
                        let core_kind_changed = {
                            let store = lock_store(&self.store);
                            store.settings().core_type != before_kind
                        };
                        self.sync_texts();
                        self.refresh_local();
                        self.invalidate_lan();
                        if core_kind_changed {
                            self.reset_core_runtime_state();
                            self.core_stamp = None;
                            self.core_probe_at = None;
                        }
                        changed = true;
                    }
                    Err(error) => {
                        self.push_toast(
                            ToastLevel::Error,
                            format!("设置自动重载失败：{}", error.message),
                        );
                    }
                }
            }
        }
        if self.apply_config_env_changes() {
            changed = true;
        }
        if self.refresh_core_stamp() {
            changed = true;
        }
        changed
    }

    pub fn sync_texts(&mut self) {
        let (rules, url) = {
            let store = lock_store(&self.store);
            (
                store.settings().rules.join("\n"),
                store.settings().subscription_url.clone(),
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
            CoreEvent::Status(status) => self.status = status,
            CoreEvent::Traffic { up, down } => {
                self.current_up = up;
                self.current_down = down;
                push_sample(&mut self.traffic_up, up);
                push_sample(&mut self.traffic_down, down);
            }
            CoreEvent::Nodes(nodes) => {
                self.nodes = nodes;
                self.clamp_selection();
            }
            CoreEvent::Log(entry) => {
                self.logs.push_front(entry);
                while self.logs.len() > MAX_LOG_LINES {
                    self.logs.pop_back();
                }
            }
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

    fn selected_node(&self) -> Option<PublicNode> {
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

    fn saved_rules_text(&self) -> String {
        let store = lock_store(&self.store);
        store.settings().rules.join("\n")
    }

    fn current_mode(&self) -> ProxyMode {
        let store = lock_store(&self.store);
        store.settings().proxy_mode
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

    fn prev_refresh_minutes(&self) -> u32 {
        let current = self.refresh_minutes();
        let options = crate::store::REFRESH_MINUTE_OPTIONS;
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
        if let Some(action) = self.confirm {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    self.confirm = None;
                    return match action {
                        ConfirmAction::StopCore => vec![AppCommand::StopCore],
                        ConfirmAction::ResetRules => vec![AppCommand::ResetRules],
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
        if self.rules_editing {
            return self.handle_rules_edit(key);
        }
        if self.core_dir_editing {
            return self.handle_core_dir_edit(key);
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
            View::Overview => Vec::new(),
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
                self.subscription_input = self.saved_subscription_url();
            }
            KeyCode::Enter => {
                let url = self.subscription_input.trim().to_string();
                self.subscription_editing = false;
                if url.is_empty() {
                    self.push_toast(ToastLevel::Error, "订阅地址不能为空".to_string());
                } else {
                    self.subscription_input = url.clone();
                    return vec![AppCommand::ImportSubscription(url)];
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
        match key.code {
            KeyCode::Down | KeyCode::Char('j') => {
                self.subscription_focus = self.subscription_focus.next()
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.subscription_focus = self.subscription_focus.previous()
            }
            KeyCode::Char('r') | KeyCode::Char('R') if !has_refresh_modifier(&key) => {
                let url = self.saved_subscription_url();
                if url.trim().is_empty() {
                    self.push_toast(
                        ToastLevel::Error,
                        "尚未配置订阅地址；请先按 Enter 填写地址并导入订阅".to_string(),
                    );
                } else {
                    return vec![AppCommand::RefreshSubscription(url)];
                }
            }
            KeyCode::Left => match self.subscription_focus {
                SubscriptionField::Mode => {
                    if let Some(mode) = self.previous_mode() {
                        return vec![AppCommand::SetMode(mode)];
                    }
                }
                SubscriptionField::Refresh => {
                    return vec![AppCommand::SetRefreshMinutes(self.prev_refresh_minutes())];
                }
                _ => {}
            },
            KeyCode::Right => match self.subscription_focus {
                SubscriptionField::Mode => {
                    if let Some(mode) = self.next_mode() {
                        return vec![AppCommand::SetMode(mode)];
                    }
                }
                SubscriptionField::Refresh => {
                    return vec![AppCommand::SetRefreshMinutes(self.next_refresh_minutes())];
                }
                _ => {}
            },
            KeyCode::Enter => match self.subscription_focus {
                SubscriptionField::Subscription => {
                    self.subscription_input = self.saved_subscription_url();
                    self.subscription_editing = true;
                }
                SubscriptionField::Mode => return vec![AppCommand::SetMode(self.other_mode())],
                SubscriptionField::Refresh => {
                    return vec![AppCommand::SetRefreshMinutes(self.next_refresh_minutes())];
                }
                SubscriptionField::Rules => {
                    self.rules_text = self.saved_rules_text();
                    self.rules_cursor = editor::char_len(&self.rules_text);
                    self.rules_goal_column = None;
                    self.rules_scroll = 0;
                    self.rules_editing = true;
                }
            },
            KeyCode::Char('x') => self.confirm = Some(ConfirmAction::ResetRules),
            _ => {}
        }
        Vec::new()
    }

    fn handle_core_key(&mut self, key: KeyEvent) -> Vec<AppCommand> {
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
            KeyCode::Down | KeyCode::Char('j') => self.core_focus = self.core_focus.next(),
            KeyCode::Up | KeyCode::Char('k') => self.core_focus = self.core_focus.previous(),
            KeyCode::Left | KeyCode::Right if self.core_focus == CoreField::Kind => {
                if self.core_locked("切换核心类型") {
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
                    if self.core_locked("切换核心类型") {
                        return Vec::new();
                    }
                    return vec![AppCommand::SetCoreKind(self.current_core_kind().next())];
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
                CoreField::Cdn | CoreField::Download | CoreField::Lan => {}
            },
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
                    self.core_focus = CoreField::Port;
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
                            self.sync_store_stamp();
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
                if self.target_installed(target) {
                    let hint = match self.update_state.get(&target) {
                        Some(UpdateState::Newer { latest, .. }) => {
                            format!("{} 已安装，发现新版本 {latest}；按 u 更新", target.label())
                        }
                        Some(UpdateState::UpToDate(_)) => {
                            format!("{} 已安装且为最新版本，无需重新下载", target.label())
                        }
                        Some(UpdateState::NoVersion) => {
                            format!("{} 已安装（无版本号）；按 u 可重新下载", target.label())
                        }
                        _ if target == InstallTarget::Geo => {
                            format!("{} 已安装（无版本号）；按 u 可重新下载", target.label())
                        }
                        _ => format!("{} 已安装，无需重新下载；按 u 检查新版本", target.label()),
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
                if self.install_task.is_some() {
                    self.push_toast(
                        ToastLevel::Info,
                        "已有下载任务进行中，请稍后再检查更新".to_string(),
                    );
                    return Vec::new();
                }
                if target == InstallTarget::Geo {
                    if self.target_installed(target) {
                        self.push_toast(
                            ToastLevel::Info,
                            "正在更新 Geo 数据（无版本号，直接重新下载）…".to_string(),
                        );
                        return vec![AppCommand::InstallCore(target)];
                    }
                    self.push_toast(
                        ToastLevel::Info,
                        "Geo 数据未安装，按 Enter 下载".to_string(),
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
                    Some(UpdateState::Unavailable(message)) => {
                        self.push_toast(ToastLevel::Error, message)
                    }
                    Some(UpdateState::Checking) => {
                        self.push_toast(ToastLevel::Info, "正在检查最新版本，请稍候…".to_string())
                    }
                    None => self.push_toast(
                        ToastLevel::Info,
                        format!("{} 未安装，按 Enter 下载", target.label()),
                    ),
                }
            }
            KeyCode::Esc => {
                let Some(task) = self.install_task.as_ref() else {
                    return Vec::new();
                };
                let target = task.target;
                if InstallTarget::ALL.get(self.list_selected).copied() != Some(target) {
                    self.push_toast(
                        ToastLevel::Info,
                        "选中正在下载的项后按 Esc 可取消下载".to_string(),
                    );
                    return Vec::new();
                }
                if crate::ui::cancel_active_install() {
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
                self.sync_store_stamp();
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
                        self.sync_store_stamp();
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
        if let Some(task) = self.install_task.as_mut() {
            task.target = progress.target;
            if progress.percent.is_some() {
                task.percent = progress.percent;
                task.speed = progress.speed;
            }
        }
    }

    fn core_locked(&mut self, action: &str) -> bool {
        if self.status.state == CoreState::Stopped {
            return false;
        }
        self.push_toast(ToastLevel::Error, format!("请先停止核心，再{action}"));
        true
    }

    fn current_core_kind(&self) -> CoreKind {
        let store = lock_store(&self.store);
        store.settings().core_type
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
                match crate::config::validate_port(raw.parse::<u32>().unwrap_or(0), "监听端口")
                {
                    Ok(port) => return vec![AppCommand::SetProxyPort(port)],
                    Err(error) => self.push_toast(ToastLevel::Error, error.message),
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
        let core = self.core.clone();
        match command {
            AppCommand::Quit => return Ok(CommandOutcome::Quit),
            AppCommand::StartCore => {
                let message = if crate::core::geo::is_ready(&crate::paths::runtime_dir()) {
                    "正在启动核心…"
                } else {
                    "正在下载 Geo 数据，完成后启动核心…"
                };
                self.push_toast(ToastLevel::Info, message.to_string());
                let store = self.store.clone();
                return Ok(CommandOutcome::Background(background_start(core, store)));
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
                    core, name,
                )));
            }
            AppCommand::TestNode(name) => {
                self.push_toast(ToastLevel::Info, format!("正在测速：{name}"));
                return Ok(CommandOutcome::Background(background_test_node(core, name)));
            }
            AppCommand::TestAll => {
                self.push_toast(ToastLevel::Info, "正在后台并发测速…".to_string());
                return Ok(CommandOutcome::Background(background_test_all(core)));
            }
            AppCommand::ImportSubscription(url) => {
                self.push_toast(ToastLevel::Info, "正在抓取订阅…".to_string());
                let store = self.store.clone();
                return Ok(CommandOutcome::Background(background_import(
                    core, store, url,
                )));
            }
            AppCommand::RefreshSubscription(url) => {
                self.push_toast(ToastLevel::Info, "正在刷新订阅…".to_string());
                let store = self.store.clone();
                return Ok(CommandOutcome::Background(background_refresh_subscription(
                    core, store, url,
                )));
            }
            AppCommand::SetMode(mode) => {
                let store = self.store.clone();
                return Ok(CommandOutcome::Background(background_set_mode(
                    core, mode, store,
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
                            "测速刷新周期已设置为 {}",
                            crate::store::refresh_period_label(minutes)
                        ),
                    ),
                    Err(message) => self.push_toast(ToastLevel::Error, message),
                }
            }
            AppCommand::SaveRules(rules) => {
                return Ok(CommandOutcome::Background(background_save_rules(
                    core, rules,
                )));
            }
            AppCommand::ResetRules => {
                return Ok(CommandOutcome::Background(background_reset_rules(core)));
            }
            AppCommand::SetCoreKind(kind) => {
                let result = {
                    let mut store = lock_store(&self.store);
                    store.set_core_kind(kind).map_err(|error| error.message)
                };
                match result {
                    Ok(()) => {
                        self.core.clear_delays();
                        self.invalidate_lan();
                        self.reset_core_runtime_state();
                        self.reload_core_stamp();
                        let expected = paths::core_dir().join(kind.file_name());
                        if expected.is_file() {
                            self.push_toast(
                                ToastLevel::Success,
                                format!("已切换核心类型：{}", kind.label()),
                            );
                        } else {
                            self.push_toast(
                                ToastLevel::Info,
                                format!(
                                    "已切换核心类型：{}；未找到核心文件 {}，请自行下载后放入 {}，或执行 vpn-cc core install {}",
                                    kind.label(),
                                    kind.file_name(),
                                    paths::core_dir().display(),
                                    kind.label()
                                ),
                            );
                        }
                    }
                    Err(message) => self.push_toast(ToastLevel::Error, message),
                }
            }
            AppCommand::SetProxyPort(port) => {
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
                let mut states: HashMap<InstallTarget, UpdateState> = HashMap::new();
                for target in InstallTarget::ALL {
                    if let InstallTarget::Core(_) = target {
                        if self.target_installed(target) {
                            states.insert(target, UpdateState::Checking);
                        }
                    }
                }
                self.update_state = states;
                self.push_toast(ToastLevel::Info, "正在检查最新版本…".to_string());
                return Ok(CommandOutcome::Background(background_check_updates()));
            }
            AppCommand::InstallCore(target) => {
                if self.install_task.is_some() {
                    self.push_toast(ToastLevel::Error, "已有下载任务进行中".to_string());
                    return Ok(CommandOutcome::Done);
                }
                self.install_task = Some(InstallTask {
                    target,
                    percent: None,
                    speed: None,
                });
                self.install_failed = None;
                self.install_request = Some(target);
                self.push_toast(ToastLevel::Info, format!("开始下载：{}", target.label()));
            }
            AppCommand::ProbeMirrors => {
                let mirrors = self.mirrors();
                self.mirror_probe.clear();
                for prefix in &mirrors {
                    self.mirror_probe
                        .insert(prefix.clone(), MirrorProbeState::Probing);
                }
                self.mirror_probe
                    .insert(String::new(), MirrorProbeState::Probing);
                self.push_toast(ToastLevel::Info, "正在探测 CDN 镜像延迟…".to_string());
                return Ok(CommandOutcome::Background(background_probe_mirrors(
                    mirrors,
                )));
            }
            AppCommand::SetCoreDir(value) => match paths::save_core_dir(&value) {
                Ok(()) => {
                    self.reset_core_runtime_state();
                    self.reload_config_env_stamp();
                    self.reload_core_stamp();
                    self.invalidate_lan();
                    let dir = paths::core_dir();
                    let kind = self.current_core_kind();
                    let expected = dir.join(kind.file_name());
                    if expected.is_file() {
                        self.push_toast(
                            ToastLevel::Success,
                            format!("核心目录已设置：{}", dir.display()),
                        );
                    } else {
                        self.push_toast(
                            ToastLevel::Info,
                            format!(
                                "核心目录已设置：{}；未找到核心文件 {}，请自行下载后放入核心目录，或执行 vpn-cc core install {}",
                                dir.display(),
                                kind.file_name(),
                                kind.label()
                            ),
                        );
                    }
                }
                Err(error) => self.push_toast(ToastLevel::Error, error.message),
            },
        }
        self.refresh_local();
        self.sync_texts();
        self.sync_store_stamp();
        Ok(CommandOutcome::Done)
    }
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
        core_version: None,
        platform_info: None,
        mirror_probe: None,
        install_done: false,
        install_failed: None,
        update_versions: None,
        rules_saved: false,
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

fn rule_mode_geo_hint(store: &Arc<Mutex<Store>>) -> Option<String> {
    let is_rule = {
        let guard = lock_store(store);
        guard.settings().proxy_mode == ProxyMode::Rule
    };
    if !is_rule {
        return None;
    }
    crate::core::geo::install_hint(&crate::paths::runtime_dir())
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
            core_version: Some(core.detect_version().await.unwrap_or_default()),
            platform_info: None,
            mirror_probe: None,
            install_done: false,
            install_failed: None,
            update_versions: None,
            rules_saved: false,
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
            core_version: None,
            platform_info: Some(crate::platform_info::detect().await),
            mirror_probe: None,
            install_done: false,
            install_failed: None,
            update_versions: None,
            rules_saved: false,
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
            core_version: None,
            platform_info: None,
            mirror_probe: Some(crate::install::probe_mirrors(mirrors, true).await),
            install_done: false,
            install_failed: None,
            update_versions: None,
            rules_saved: false,
        }
    })
}

pub fn background_check_updates() -> BackgroundFuture {
    Box::pin(async move {
        let mut versions: Vec<(InstallTarget, Option<String>)> = Vec::new();
        for target in InstallTarget::ALL {
            match target {
                InstallTarget::Core(kind) => {
                    let executable = paths::core_candidates(kind)
                        .into_iter()
                        .find(|path| path.is_file());
                    let version = match executable {
                        Some(executable) => crate::core::probe_version(kind, &executable).await,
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
            core_version: None,
            platform_info: None,
            mirror_probe: None,
            install_done: false,
            install_failed: None,
            update_versions: Some(versions),
            rules_saved: false,
        }
    })
}

pub fn background_geo(core: Arc<MihomoCore>, store: Arc<Mutex<Store>>) -> BackgroundFuture {
    Box::pin(async move {
        let runtime_dir = crate::paths::runtime_dir();
        match crate::core::geo::ensure_downloaded(&runtime_dir, core.clone()).await {
            Ok(downloaded) => {
                let rule = {
                    let guard = lock_store(&store);
                    guard.settings().proxy_mode == ProxyMode::Rule
                };
                let mut message = "Geo 数据已就绪".to_string();
                if downloaded && rule && core.status().state == CoreState::Running {
                    match core.restart().await {
                        Ok(()) => message.push_str("，核心已重启，GEOSITE / GEOIP 规则生效"),
                        Err(error) => {
                            message.push_str(&format!("，重启核心失败：{}", error.message))
                        }
                    }
                }
                background_result(ToastLevel::Success, message, true)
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

fn background_start(core: Arc<MihomoCore>, store: Arc<Mutex<Store>>) -> BackgroundFuture {
    Box::pin(async move {
        let runtime_dir = crate::paths::runtime_dir();
        let geo_missing = !crate::core::geo::is_ready(&runtime_dir);
        match core.start().await {
            Ok(()) => {
                let address = core.status().proxy_address;
                let mut message = format!("本地代理已启动：{address}");
                if geo_missing {
                    crate::core::geo::spawn_prepare(&runtime_dir, core.clone());
                    message.push_str("；Geo 数据缺失，已在后台开始下载");
                }
                if let Some(hint) = rule_mode_geo_hint(&store) {
                    message.push('；');
                    message.push_str(&hint);
                }
                background_result(ToastLevel::Success, message, true)
            }
            Err(error) => background_result(ToastLevel::Error, error.message, false),
        }
    })
}

fn background_stop(core: Arc<MihomoCore>, daemon: bool) -> BackgroundFuture {
    Box::pin(async move {
        let message = if daemon {
            "后台服务已停止，系统代理已还原为原设置"
        } else {
            "核心已停止，系统代理已还原为原设置"
        };
        match core.stop().await {
            Ok(()) => background_result(ToastLevel::Success, message, true),
            Err(error) => background_result(ToastLevel::Error, error.message, false),
        }
    })
}

fn background_refresh() -> BackgroundFuture {
    Box::pin(async move { background_result(ToastLevel::Info, "状态已刷新", true) })
}

fn background_select_node(core: Arc<MihomoCore>, name: String) -> BackgroundFuture {
    Box::pin(async move {
        match core.select_node(&name, true).await {
            Ok(()) => {
                background_result_saved(ToastLevel::Success, format!("已切换节点：{name}"), true)
            }
            Err(error) => background_result(ToastLevel::Error, error.message, false),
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
                false,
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
    store: Arc<Mutex<Store>>,
) -> BackgroundFuture {
    Box::pin(async move {
        match core.set_mode(mode).await {
            Ok(mode) => {
                let message = match rule_mode_geo_hint(&store) {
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

fn background_save_rules(core: Arc<MihomoCore>, rules: Vec<String>) -> BackgroundFuture {
    Box::pin(async move {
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

fn background_reset_rules(core: Arc<MihomoCore>) -> BackgroundFuture {
    Box::pin(async move {
        match core.reset_rules().await {
            Ok(saved) => {
                let mut result = background_result_saved(
                    ToastLevel::Success,
                    format!("分流规则已重置为默认，共 {} 条", saved.len()),
                    true,
                );
                result.rules_saved = true;
                result
            }
            Err(error) => background_result(ToastLevel::Error, error.message, false),
        }
    })
}

fn background_import(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    url: String,
) -> BackgroundFuture {
    Box::pin(async move { apply_subscription(core, store, url, SubscriptionAction::Import).await })
}

fn background_refresh_subscription(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    url: String,
) -> BackgroundFuture {
    Box::pin(async move { apply_subscription(core, store, url, SubscriptionAction::Refresh).await })
}

#[derive(Clone, Copy)]
enum SubscriptionAction {
    Import,
    Refresh,
}

impl SubscriptionAction {
    fn title(self) -> &'static str {
        match self {
            SubscriptionAction::Import => "订阅已导入",
            SubscriptionAction::Refresh => "订阅已刷新",
        }
    }

    fn verb(self) -> &'static str {
        match self {
            SubscriptionAction::Import => "新增",
            SubscriptionAction::Refresh => "更新",
        }
    }
}

async fn apply_subscription(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    url: String,
    action: SubscriptionAction,
) -> BackgroundResult {
    let proxy_port = if core.is_running() {
        Some(lock_store(&store).settings().mixed_port)
    } else {
        None
    };
    let result = match fetch_subscription(&url, proxy_port).await {
        Ok(result) => result,
        Err(error) => return background_result(ToastLevel::Error, error.message, false),
    };
    let saved = {
        let mut guard = lock_store(&store);
        guard
            .set_subscription(&url, &result)
            .map_err(|error| error.message)
    };
    if let Err(message) = saved {
        return background_result(ToastLevel::Error, message, false);
    }
    let restart_error = core.restart().await.err();
    let geo_missing = !crate::core::geo::is_ready(&crate::paths::runtime_dir());
    if geo_missing {
        crate::core::geo::spawn_prepare(&crate::paths::runtime_dir(), core.clone());
    }
    let mut message = format!(
        "{}：{} {} 个节点，跳过 {} 个",
        action.title(),
        action.verb(),
        result.proxies.len(),
        result.skipped.len()
    );
    if geo_missing {
        message.push_str("；Geo 数据缺失，已在后台开始下载（规则代理下载完成后自动重启核心）");
    }
    match restart_error {
        Some(error) => background_result_saved(
            ToastLevel::Error,
            format!("{message}；重启核心失败：{}", error.message),
            true,
        ),
        None => background_result_saved(ToastLevel::Success, message, true),
    }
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
