use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::AsyncReadExt;
use tokio::sync::{broadcast, mpsc, Notify, OwnedMutexGuard};

use crate::config::{CaptureMode, DnsOptions, ProxyMode, PublicNode};
use crate::core::asset::{self, AssetStatus};
use crate::core::geo;
use crate::core::{Connections, CoreEvent, CoreKind, CoreState, LogEntry, MihomoCore};
use crate::daemon;
use crate::error::{AppError, AppResult};
use crate::install::{self, MirrorMode};
use crate::paths;
use crate::store::{
    lock_store, resolve_subscription_index, Store,
};

use crate::runtime::schedule as scheduler;

use crate::service::dto::*;

const TRAFFIC_HISTORY: usize = 120;
const MAX_LOGS: usize = 200;
const NODE_PAGE_PRESENCE_TTL: Duration = Duration::from_secs(12);
const NODE_PAGE_AUTO_TEST_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Default)]
struct TrafficState {
    down: u64,
    up: u64,
    history: VecDeque<TrafficPoint>,
}

struct JobState {
    job: Job,
    cancel: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
    pid: Arc<AtomicU32>,
    process_start: Option<String>,
    done: Arc<Notify>,
    task: Option<tokio::task::JoinHandle<()>>,
    task_aborted: bool,
}

struct DownloadCleanupJob {
    id: String,
    waitable: bool,
    pid: u32,
    process_start: Option<String>,
    done: Arc<Notify>,
}

struct StopCoreCheck {
    message: String,
    core_stopped: bool,
    proxy_restored: bool,
    ok: bool,
    warning: Option<String>,
}

const RELOAD_RETRY_ATTEMPTS: usize = 3;

pub(crate) async fn reload_and_restart(
    core: &Arc<MihomoCore>,
    store: &Arc<Mutex<Store>>,
) -> AppResult<()> {
    let mut last_conflict = None;
    let was_running = core.is_running();
    for attempt in 0..RELOAD_RETRY_ATTEMPTS {
        lock_store(store).reload()?;
        match core.restart().await {
            Ok(()) if was_running && !core.is_running() => {
                return Err(AppError::conflict("重载失败：核心当前未运行"));
            }
            Ok(()) => return Ok(()),
            Err(error) if error.code == 409 && attempt + 1 < RELOAD_RETRY_ATTEMPTS => {
                last_conflict = Some(error);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            result => return result,
        }
    }
    Err(last_conflict.unwrap_or_else(|| AppError::conflict("重载冲突，请稍后重试")))
}

pub(crate) async fn handle_switch_request(
    core: &Arc<MihomoCore>,
    store: &Arc<Mutex<Store>>,
    request: &crate::daemon::CoreSwitchRequest,
) -> AppResult<()> {
    let outcome: AppResult<crate::core::CoreSwitchResult> = async {
        lock_store(store).reload()?;
        let kind = CoreKind::from_label(&request.kind)
            .ok_or_else(|| AppError::conflict("核心类型仅支持：mihomo / xray / sing-box"))?;
        core.switch_kind(kind).await
    }
    .await;
    let result = match outcome {
        Ok(outcome) => crate::daemon::CoreSwitchResultFile {
            token: request.token.clone(),
            ok: true,
            kind: Some(outcome.kind.label().to_string()),
            previous_kind: Some(outcome.previous_kind.label().to_string()),
            was_running: outcome.was_running,
            switched: outcome.switched,
            started: outcome.started,
            fallback_to_system_proxy: outcome.fallback_to_system_proxy,
            node_switch_error: outcome.node_switch_error,
            message: String::new(),
        },
        Err(error) => {
            eprintln!("[vpn-cc] 核心切换请求失败：{}", error.message);
            crate::daemon::CoreSwitchResultFile {
                token: request.token.clone(),
                ok: false,
                kind: None,
                previous_kind: None,
                was_running: false,
                switched: false,
                started: false,
                fallback_to_system_proxy: false,
                node_switch_error: None,
                message: error.message,
            }
        }
    };
    crate::daemon::write_switch_result(&result)
}

pub(crate) fn terminate_download_tree_verified(pid: u32, expected_start: Option<&str>) {
    crate::system_proxy::terminate_process_tree_if_matches(pid, expected_start);
}

pub(crate) fn configure_download_command(command: &mut tokio::process::Command) {
    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(unix)]
    {
        command.process_group(0);
    }
}

#[cfg(windows)]
#[allow(dead_code)]
pub(crate) struct ProcessJobHandle(std::os::windows::io::OwnedHandle);

#[cfg(windows)]
unsafe extern "system" {
    fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
}

#[cfg(windows)]
pub(crate) fn assign_process_job(child: &tokio::process::Child) -> Option<ProcessJobHandle> {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};

    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;

    #[repr(C)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    struct BasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    struct ExtendedLimitInformation {
        basic_limit_information: BasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    unsafe extern "system" {
        fn CreateJobObjectW(
            security_attributes: *const std::ffi::c_void,
            name: *const u16,
        ) -> *mut std::ffi::c_void;
        fn SetInformationJobObject(
            job: *mut std::ffi::c_void,
            class: i32,
            information: *const std::ffi::c_void,
            length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(
            job: *mut std::ffi::c_void,
            process: *mut std::ffi::c_void,
        ) -> i32;
    }

    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return None;
        }
        let info = ExtendedLimitInformation {
            basic_limit_information: BasicLimitInformation {
                per_process_user_time_limit: 0,
                per_job_user_time_limit: 0,
                limit_flags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                minimum_working_set_size: 0,
                maximum_working_set_size: 0,
                active_process_limit: 0,
                affinity: 0,
                priority_class: 0,
                scheduling_class: 0,
            },
            io_info: IoCounters {
                read_operation_count: 0,
                write_operation_count: 0,
                other_operation_count: 0,
                read_transfer_count: 0,
                write_transfer_count: 0,
                other_transfer_count: 0,
            },
            process_memory_limit: 0,
            job_memory_limit: 0,
            peak_process_memory_used: 0,
            peak_job_memory_used: 0,
        };
        let configured = SetInformationJobObject(
            job,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            (&info as *const ExtendedLimitInformation).cast(),
            std::mem::size_of::<ExtendedLimitInformation>() as u32,
        );
        let assigned = configured != 0
            && match child.raw_handle() {
                Some(handle) => {
                    AssignProcessToJobObject(job, handle as *mut std::ffi::c_void) != 0
                }
                None => false,
            };
        if !assigned {
            CloseHandle(job);
            return None;
        }
        Some(ProcessJobHandle(OwnedHandle::from_raw_handle(job)))
    }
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
    pub capture_mode: Option<String>,
    pub mixed_port: Option<u16>,
    pub refresh_minutes: Option<u32>,
    pub subscription_refresh_hours: Option<u32>,
    pub xray_conn_minutes: Option<u32>,
    pub core_dir: Option<String>,
    pub lan_share: Option<bool>,
    pub block_ads: Option<bool>,
    pub ipv6: Option<bool>,
    pub dns: Option<DnsOptions>,
    pub health_check_url: Option<String>,
    pub probe_samples: Option<u8>,
    pub probe_concurrency: Option<u8>,
    pub probe_timeout_ms: Option<u32>,
    pub mirror_mode: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ProbePatch {
    pub samples: Option<u8>,
    pub concurrency: Option<u8>,
    pub timeout_ms: Option<u32>,
}

struct EnvState {
    stamp: Option<[u8; 32]>,
    core_dir: Option<String>,
    mihomo_path: Option<String>,
}

#[derive(Clone)]
struct NodePagePresence {
    node: String,
    seen_at: Instant,
}

pub struct ControlService {
    pub core: Arc<MihomoCore>,
    pub store: Arc<Mutex<Store>>,
    events: broadcast::Sender<ServiceEvent>,
    jobs: Mutex<Vec<JobState>>,
    traffic: Mutex<TrafficState>,
    platform: Mutex<PlatformDto>,
    lan: Mutex<LanDto>,
    core_versions: Mutex<HashMap<(CoreKind, std::path::PathBuf), Option<String>>>,
    core_generation: AtomicU64,
    last_logs_sig: Mutex<String>,
    logs_state_lock: Mutex<()>,
    last_config_sig: Mutex<String>,
    last_failover_alert: Mutex<Option<String>>,
    last_delay_progress_sig: Mutex<String>,
    node_test_lock: Arc<tokio::sync::Mutex<()>>,
    node_page_presence: Mutex<Option<NodePagePresence>>,
    action_lock: Arc<tokio::sync::Mutex<()>>,
    row_locks: [Arc<tokio::sync::Mutex<()>>; 4],
    web_port: Option<u16>,
    web_launch_source: Option<String>,
    job_seq: AtomicU64,
    geo_prepare_started: AtomicBool,
    shutting_down: AtomicBool,
    background_stop_pending: AtomicBool,
    collector_running: AtomicBool,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    env_files: Vec<std::path::PathBuf>,
    env_state: Mutex<EnvState>,
    env_core_dir_explicit: bool,
    env_mihomo_path_explicit: bool,
}

impl ControlService {
    pub fn new(
        core: Arc<MihomoCore>,
        store: Arc<Mutex<Store>>,
        web_port: Option<u16>,
        web_launch_source: Option<String>,
    ) -> Arc<Self> {
        let (events, _) = broadcast::channel(256);
        let env_files = paths::env_file_paths();
        let (env_stamp, env_core_dir, env_mihomo_path) = match paths::snapshot_env_files(&env_files)
        {
            Some((stamp, core_dir, mihomo_path)) => (Some(stamp), core_dir, mihomo_path),
            None => (None, None, None),
        };
        let env_core_dir_explicit = std::env::var("CORE_DIR")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .is_some()
            && !paths::env_file_key_loaded("CORE_DIR");
        let env_mihomo_path_explicit = std::env::var("MIHOMO_PATH")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .is_some()
            && !paths::env_file_key_loaded("MIHOMO_PATH");
        let service = Arc::new(Self {
            core,
            store,
            events,
            jobs: Mutex::new(Vec::new()),
            traffic: Mutex::new(TrafficState::default()),
            platform: Mutex::new(PlatformDto::default()),
            lan: Mutex::new(LanDto::default()),
            core_versions: Mutex::new(HashMap::new()),
            core_generation: AtomicU64::new(0),
            last_logs_sig: Mutex::new(String::new()),
            logs_state_lock: Mutex::new(()),
            last_config_sig: Mutex::new(String::new()),
            last_failover_alert: Mutex::new(None),
            last_delay_progress_sig: Mutex::new(String::new()),
            node_test_lock: Arc::new(tokio::sync::Mutex::new(())),
            node_page_presence: Mutex::new(None),
            action_lock: Arc::new(tokio::sync::Mutex::new(())),
            row_locks: std::array::from_fn(|_| Arc::new(tokio::sync::Mutex::new(()))),
            web_port,
            web_launch_source,
            job_seq: AtomicU64::new(0),
            geo_prepare_started: AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
            background_stop_pending: AtomicBool::new(false),
            collector_running: AtomicBool::new(false),
            tasks: Mutex::new(Vec::new()),
            env_files,
            env_state: Mutex::new(EnvState {
                stamp: env_stamp,
                core_dir: env_core_dir,
                mihomo_path: env_mihomo_path,
            }),
            env_core_dir_explicit,
            env_mihomo_path_explicit,
        });
        service
    }

    pub fn prepare_geo(self: &Arc<Self>) {
        if geo::needs_prepare_for(&paths::runtime_dir(), self.core.core_kind()) {
            self.spawn_geo_prepare();
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ServiceEvent> {
        self.events.subscribe()
    }

    pub fn receiver_count(&self) -> usize {
        self.events.receiver_count()
    }

    pub fn touch_node_page_presence(&self, name: &str) -> AppResult<Value> {
        let name = name.trim();
        if name.is_empty() {
            return Err(AppError::bad_request("节点名称不能为空"));
        }
        let mut presence = self
            .node_page_presence
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *presence = Some(NodePagePresence {
            node: name.to_string(),
            seen_at: Instant::now(),
        });
        Ok(json!({ "ok": true }))
    }

    pub fn clear_node_page_presence(&self) {
        let mut presence = self
            .node_page_presence
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *presence = None;
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    fn ensure_service_active(&self) -> AppResult<()> {
        if self.is_shutting_down() || self.core.is_exiting() {
            return Err(AppError::conflict("Web 服务正在退出，已拒绝新的操作"));
        }
        Ok(())
    }

    fn spawn_tracked<F>(self: &Arc<Self>, future: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        if self.shutting_down.load(Ordering::SeqCst) {
            return;
        }
        let handle = tokio::spawn(future);
        let mut tasks = self
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        tasks.retain(|task| !task.is_finished());
        if self.shutting_down.load(Ordering::SeqCst) {
            drop(tasks);
            handle.abort();
        } else {
            tasks.push(handle);
        }
    }

    async fn stop_background_tasks(&self) -> AppResult<()> {
        let mut handles = {
            let mut tasks = self
                .tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tasks.drain(..).collect::<Vec<_>>()
        };
        for task in &handles {
            task.abort();
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut unfinished = Vec::new();
        while let Some(mut task) = handles.pop() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                unfinished.push(task);
                unfinished.extend(handles.drain(..));
                break;
            }
            match tokio::time::timeout(remaining, &mut task).await {
                Ok(_) => {}
                Err(_) => {
                    unfinished.push(task);
                    unfinished.extend(handles.drain(..));
                    break;
                }
            }
        }
        if !unfinished.is_empty() {
            let mut tasks = self
                .tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tasks.extend(unfinished);
            self.background_stop_pending.store(true, Ordering::SeqCst);
            return Err(AppError::internal(
                "后台任务未能在规定时间内停止，无法退出 Web 服务",
            ));
        }
        self.background_stop_pending.store(false, Ordering::SeqCst);
        self.geo_prepare_started.store(false, Ordering::SeqCst);
        self.collector_running.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn has_running_download_jobs(&self) -> bool {
        let jobs = self
            .jobs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        jobs.iter().any(|state| {
            state.job.status == "running"
                || download_process_alive(
                    state.pid.load(Ordering::SeqCst),
                    state.process_start.as_deref(),
                )
        })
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

    fn announce_failover_alert(&self, state: &crate::failover::FailoverState, force: bool) {
        let signature = state.alert_signature();
        let changed = {
            let mut last = self
                .last_failover_alert
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if *last != signature || force {
                *last = signature.clone();
                true
            } else {
                false
            }
        };
        if changed && signature.is_some() {
            self.announce("warning", &state.alert_message());
        }
    }

    pub fn sync_store_from_disk(&self) -> (bool, Option<String>) {
        if self.core.is_transitioning() {
            return (false, None);
        }
        let mut store = lock_store(&self.store);
        match store.reload_if_changed() {
            Ok(result) => result,
            Err(error) => (true, Some(format!("重新读取设置失败：{}", error.message))),
        }
    }

    pub fn sync_env_from_disk(&self) -> bool {
        let Some(_action_guard) = self.action_lock.clone().try_lock_owned().ok() else {
            return false;
        };
        if !env_reload_allowed(self.core.status().state, self.core.is_transitioning()) {
            return false;
        }
        let Some((stamp, core_dir, mihomo_path)) = paths::snapshot_env_files(&self.env_files)
        else {
            return false;
        };
        let mut state = self
            .env_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.stamp == Some(stamp) {
            return false;
        }
        state.stamp = Some(stamp);
        let mut changed = false;
        if core_dir != state.core_dir {
            if !self.env_core_dir_explicit {
                paths::set_runtime_core_dir(core_dir.as_deref().unwrap_or(""));
                changed = true;
            }
            state.core_dir = core_dir;
        }
        if mihomo_path != state.mihomo_path {
            if !self.env_mihomo_path_explicit {
                paths::set_runtime_mihomo_path(mihomo_path.as_deref());
                changed = true;
            }
            state.mihomo_path = mihomo_path;
        }
        drop(state);
        if changed {
            self.invalidate_core_identity();
        }
        changed
    }

    fn invalidate_core_identity(&self) {
        self.core_generation.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut versions) = self.core_versions.lock() {
            versions.clear();
        }
    }

    fn core_path_for_kind(&self, kind: CoreKind) -> Option<std::path::PathBuf> {
        if kind == self.core.core_kind() {
            if let Ok(path) = self.core.resolve_core_path() {
                return Some(path);
            }
        }
        Self::installed_core_path(kind)
    }

    fn reload_store_if_changed(&self) {
        let (_, warning) = self.sync_store_from_disk();
        if let Some(warning) = warning {
            self.announce("warning", &warning);
        }
        let _ = self.sync_env_from_disk();
    }

    fn try_action_guard(&self) -> AppResult<OwnedMutexGuard<()>> {
        self.ensure_service_active()?;
        if self.core.is_transitioning() {
            return Err(AppError::conflict("核心正在启动或停止，请稍后重试"));
        }
        self.reload_store_if_changed();
        self.action_lock
            .clone()
            .try_lock_owned()
            .map_err(|_| AppError::conflict("已有配置或订阅操作正在进行中，请稍后重试"))
    }

    fn action_busy(&self) -> bool {
        self.action_lock.clone().try_lock_owned().is_err()
    }

    fn row_lock(&self, target: DownloadTarget) -> Arc<tokio::sync::Mutex<()>> {
        let index = match target {
            DownloadTarget::Core(CoreKind::Mihomo) => 0,
            DownloadTarget::Core(CoreKind::Xray) => 1,
            DownloadTarget::Core(CoreKind::SingBox) => 2,
            DownloadTarget::Geo => 3,
        };
        self.row_locks[index].clone()
    }

    fn try_row_guard(&self, target: DownloadTarget) -> AppResult<OwnedMutexGuard<()>> {
        self.row_lock(target)
            .try_lock_owned()
            .map_err(|_| {
                AppError::conflict(format!(
                    "{} 正在执行其他操作，请稍后重试",
                    target.label()
                ))
            })
    }

    fn emit_runtime_stopped(&self) {
        self.reset_traffic();
        self.send(ServiceEvent::Traffic(self.traffic_snapshot()));
        self.send(ServiceEvent::Connections(Connections::default()));
    }

    pub async fn refresh_lan(&self) {
        self.reload_store_if_changed();
        let status = self.core.status();
        let program = self
            .core
            .resolve_core_path()
            .unwrap_or_else(|_| paths::core_dir().join(self.core.core_kind().file_name()));
        let port = status.mixed_port;
        let snapshot =
            tokio::task::spawn_blocking(move || crate::lan::detect(port, Some(program.as_path())))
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
        let _ = self.core.sync_log_epoch();
        if !self.core.is_running() {
            return Vec::new();
        }
        if self.core.external_running() {
            return self.core.tail_log_file(MAX_LOGS);
        }
        let mut logs = self.core.logs_cached();
        if logs.is_empty() {
            logs = self.core.tail_log_file(MAX_LOGS);
        }
        logs
    }

    pub fn clear_logs(&self) -> AppResult<Value> {
        self.ensure_service_active()?;
        let _logs_guard = self
            .logs_state_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.core.clear_logs()?;
        let logs = self.current_logs();
        if let Ok(mut last) = self.last_logs_sig.lock() {
            *last = logs_signature(&logs);
        }
        self.send(ServiceEvent::Logs(logs));
        Ok(json!({ "ok": true, "message": "运行日志已清理" }))
    }

    fn jobs_list(&self) -> Vec<Job> {
        let jobs = self
            .jobs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        jobs.iter().map(|state| state.job.clone()).collect()
    }

    fn running_job_for(&self, target: &str) -> bool {
        let jobs = self
            .jobs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        jobs.iter()
            .any(|state| state.job.status == "running" && state.job.target == target)
    }

    fn begin_background_geo_job(&self) -> Option<String> {
        let seq = self.job_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let id = format!("job-{}-{seq}", std::process::id());
        let job = Job {
            id: id.clone(),
            kind: "geo".to_string(),
            target: "geo".to_string(),
            label: "Geo 数据".to_string(),
            status: "running".to_string(),
            percent: Some(0),
            speed: None,
            message: "正在准备下载：Geo 数据".to_string(),
            error: None,
            started_at: crate::store::now_iso(),
            finished_at: None,
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let exited = Arc::new(AtomicBool::new(false));
        let pid = Arc::new(AtomicU32::new(0));
        let done = Arc::new(Notify::new());
        {
            let mut jobs = self
                .jobs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if jobs
                .iter()
                .any(|state| state.job.status == "running" && state.job.target == "geo")
            {
                return None;
            }
            if jobs.len() >= 20 {
                if let Some(index) = jobs.iter().position(|state| state.job.status != "running") {
                    jobs.remove(index);
                }
            }
            jobs.push(JobState {
                job: job.clone(),
                cancel,
                exited,
                pid,
                process_start: None,
                done,
                task: None,
                task_aborted: false,
            });
        }
        self.send(ServiceEvent::Job(job));
        self.emit_state();
        Some(id)
    }

    fn job_cancel_requested(&self, id: &str) -> bool {
        let jobs = self
            .jobs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        jobs.iter()
            .find(|state| state.job.id == id)
            .is_some_and(|state| state.cancel.load(Ordering::SeqCst))
    }

    fn ensure_no_core_install_job_allowed(&self) -> AppResult<()> {
        let local_installing = {
            let jobs = self
                .jobs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            jobs.iter().any(|state| {
                state.job.status == "running" && !state.job.target.eq_ignore_ascii_case("geo")
            })
        };
        if let Some(message) = core_config_change_blocked_message(local_installing, false) {
            return Err(AppError::conflict(message));
        }
        Ok(())
    }

    fn ensure_core_config_change_allowed(&self) -> AppResult<install::CoreInstallLocks> {
        self.ensure_no_core_install_job_allowed()?;
        install::acquire_all_core_install_locks().map_err(core_install_lock_error)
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

    fn geo_snapshot(&self) -> GeoDto {
        let runtime_dir = paths::runtime_dir();
        let status = geo::status(&runtime_dir);
        let kind = self.core.core_kind();
        let files = geo::FILES
            .iter()
            .map(|file| {
                let file_status = asset::geo_file(&runtime_dir, &status, file);
                let path = runtime_dir.join(file);
                GeoFileDto {
                    name: (*file).to_string(),
                    status: file_status,
                    status_label: file_status.label().to_string(),
                    bytes: std::fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0),
                }
            })
            .collect();
        let overall = asset::aggregate(
            geo::readiness_files_for(&runtime_dir, kind)
                .iter()
                .map(|file| asset::geo_file(&runtime_dir, &status, file)),
        );
        GeoDto {
            dir: runtime_dir.display().to_string(),
            status: overall,
            status_label: overall.label().to_string(),
            files,
            hint: geo::install_hint_for(&runtime_dir, kind),
        }
    }

    pub fn config_snapshot(&self) -> ConfigSnapshot {
        self.reload_store_if_changed();
        let core_status = self.core.status();
        let kind = self.core.core_kind();
        let geo = self.geo_snapshot();
        let store = lock_store(&self.store);
        let failover = crate::failover::read_state(store.file_path());
        let settings = store.settings();
        ConfigSnapshot {
            subscription_url: settings.subscription_url.clone(),
            updated_at: settings.updated_at.clone(),
            subscriptions: subscription_entries_dto(&settings.subscriptions),
            mixed_port: core_status.mixed_port,
            proxy_mode: core_status.proxy_mode.as_str().to_string(),
            proxy_mode_label: core_status.proxy_mode.label().to_string(),
            capture_mode: settings.capture_mode.as_str().to_string(),
            capture_mode_label: settings.capture_mode.label().to_string(),
            refresh_minutes: settings.refresh_minutes,
            refresh_minute_options: crate::store::REFRESH_MINUTE_OPTIONS.to_vec(),
            subscription_refresh_hours: settings.subscription_refresh_hours,
            subscription_refresh_hour_options: crate::store::SUBSCRIPTION_REFRESH_HOUR_OPTIONS
                .to_vec(),
            subscription_next_refresh_at: store.subscription_next_refresh_at(),
            subscription_last_completed_at: store.subscription_last_completed_at(),
            subscription_refresh_progress: SubscriptionRefreshProgressDto::from(
                crate::subscription_progress::read(&paths::runtime_dir()),
            ),
            next_delay_test_at: store.delay_next_test_at(),
            delay_test_progress: DelayTestProgressDto::from(self.core.delay_test_progress()),
            xray_conn_minutes: settings.xray_conn_minutes,
            core_type: kind.label().to_string(),
            core_type_label: kind.display_name().to_string(),
            core_dir: paths::core_dir().display().to_string(),
            core_dir_raw: paths::core_dir_raw(),
            block_ads: settings.block_ads,
            ipv6: settings.ipv6,
            lan_share: settings.lan_share,
            dns: settings.dns.clone(),
            health_check_url: settings.health_check_url.clone(),
            probe_samples: settings.probe_samples,
            probe_concurrency: settings.probe_concurrency,
            probe_timeout_ms: settings.probe_timeout_ms,
            mirrors: settings.mirrors.clone(),
            mirror_mode: settings.mirror_mode.code().to_string(),
            mirror_mode_label: settings.mirror_mode.label().to_string(),
            rules: settings.rules.clone(),
            skipped: settings.skipped.clone(),
            geo,
            failover,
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
                let path = self.core_path_for_kind(kind);
                let target_path = self.core.core_file_target(kind);
                let version_key = path.as_ref().map(|path| (kind, path.clone()));
                let latest = install::latest_version(kind);
                let has_latest = install::cached_latest_version(kind).is_some();
                let version = (kind == active_kind && status.running && !status.version.is_empty())
                    .then(|| status.version.clone())
                    .or_else(|| {
                        version_key
                            .as_ref()
                            .and_then(|key| versions.get(key).cloned().flatten())
                    });
                let update_available = has_latest
                    && version
                        .as_deref()
                        .is_some_and(|current| install::is_newer_version(&latest, current));
                let file_status = if self.running_job_for(kind.label()) {
                    AssetStatus::Downloading
                } else {
                    asset::core_file(&target_path)
                };
                CoreInfo {
                    kind: kind.label().to_string(),
                    label: kind.label().to_string(),
                    display_name: kind.display_name().to_string(),
                    status: file_status,
                    status_label: file_status.label().to_string(),
                    path: target_path.display().to_string(),
                    version,
                    latest_version: latest,
                    update_available,
                    active: kind == active_kind,
                }
            })
            .collect()
    }

    pub fn status_snapshot(&self) -> StatusSnapshot {
        self.reload_store_if_changed();
        let core_status = self.core.status();
        let kind = self.core.core_kind();
        let core_dir = paths::core_dir();
        let core_path = self.core.core_file_target(kind);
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
                subscriptions: subscription_entries_dto(&settings.subscriptions),
            }
        };
        let daemon = daemon::live_info(&paths::daemon_path())
            .filter(|_| self.core.hosted_by_daemon())
            .map(|info| DaemonDto {
                pid: info.pid,
                log_path: info.log_path,
            });
        let run_mode = if daemon.is_some() {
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
        let core_file_status = if self.running_job_for(kind.label()) {
            AssetStatus::Downloading
        } else {
            asset::core_file(&core_path)
        };
        StatusSnapshot {
            core: core_status,
            kind: kind.label().to_string(),
            kind_label: kind.display_name().to_string(),
            core_dir: core_dir.display().to_string(),
            core_file_status,
            core_file_status_label: core_file_status.label().to_string(),
            core_path: core_path.display().to_string(),
            geo: self.geo_snapshot(),
            subscription,
            run_mode: run_mode.to_string(),
            daemon,
            web: self.web_port.map(|port| WebDto {
                pid: std::process::id(),
                port,
                url: format!("http://127.0.0.1:{port}/"),
                log_path: paths::web_log_path().display().to_string(),
                launch_source: self
                    .web_launch_source
                    .clone()
                    .unwrap_or_else(|| "cli".to_string()),
            }),
            lan,
            platform,
            data_dir: paths::data_directory().display().to_string(),
            storage: paths::storage_info(),
            time: crate::store::now_iso(),
        }
    }

    pub async fn snapshot(&self) -> DashboardSnapshot {
        let status = self.status_snapshot();
        if !status.core.running {
            self.reset_traffic();
        }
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
        let generation = self.core_generation.load(Ordering::SeqCst);
        let local_versions = async {
            let mut versions: HashMap<(CoreKind, std::path::PathBuf), Option<String>> =
                HashMap::new();
            for kind in CoreKind::ALL {
                let Some(path) = self.core_path_for_kind(kind) else {
                    continue;
                };
                let version = crate::core::probe_version(kind, &path).await;
                versions.insert((kind, path), version);
            }
            versions
        };
        let (versions, _) =
            tokio::join!(local_versions, crate::install::refresh_latest_versions());
        if generation == self.core_generation.load(Ordering::SeqCst) {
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

    pub fn probe_nodes_after_load(self: &Arc<Self>) {
        let service = self.clone();
        self.spawn_tracked(async move {
            if service.is_shutting_down() {
                return;
            }
            let Ok(_guard) = service.node_test_lock.clone().try_lock_owned() else {
                return;
            };
            if !service.core.is_running() || service.is_shutting_down() {
                return;
            }
            let interval_secs = {
                let guard = lock_store(&service.store);
                i64::from(guard.settings().refresh_minutes.max(1)) * 60
            };
            let _ = service
                .core
                .test_due_all_triggered(interval_secs, "page")
                .await;
            let nodes = service.core.list_nodes().await;
            service.send(ServiceEvent::Nodes(nodes));
        });
    }

    pub fn start_collector(self: &Arc<Self>) {
        if self.collector_running.swap(true, Ordering::SeqCst) {
            return;
        }
        let service = self.clone();
        self.spawn_tracked(async move {
            let mut receiver = service.core.subscribe();
            loop {
                if service.is_shutting_down() {
                    break;
                }
                tokio::select! {
                    event = receiver.recv() => match event {
                        Ok(CoreEvent::Status(_)) => {
                            if !service.core.is_running() {
                                service.emit_runtime_stopped();
                            }
                            service.send(ServiceEvent::Status(Box::new(service.status_snapshot())));
                        }
                        Ok(CoreEvent::Traffic { up, down }) => {
                            if !service.core.is_running() {
                                continue;
                            }
                            service.push_traffic(up, down);
                            service.send(ServiceEvent::Traffic(service.traffic_snapshot()));
                        }
                        Ok(CoreEvent::Nodes(nodes)) => {
                            service.send(ServiceEvent::Nodes(nodes));
                        }
                        Ok(CoreEvent::Log(_)) => {}
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    },
                    _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                }
            }
        });

        let service = self.clone();
        self.spawn_tracked(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut nodes_tick = 0u32;
            let mut node_auto_test_node: Option<String> = None;
            let mut node_auto_test_at: Option<Instant> = None;
            let mut was_running = service.core.is_running();
            loop {
                ticker.tick().await;
                if service.is_shutting_down() {
                    break;
                }
                let running = service.core.is_running();
                let transitioning = service.core.is_transitioning();
                let active_page_node = {
                    let presence = service
                        .node_page_presence
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .clone();
                    presence.and_then(|presence| {
                        (presence.seen_at.elapsed() <= NODE_PAGE_PRESENCE_TTL)
                            .then_some(presence.node)
                    })
                };
                if node_auto_test_node.as_deref() != active_page_node.as_deref() {
                    node_auto_test_node = active_page_node.clone();
                    node_auto_test_at = active_page_node
                        .as_ref()
                        .map(|_| Instant::now() + NODE_PAGE_AUTO_TEST_INTERVAL);
                }
                if let Some(node) = active_page_node {
                    let due = node_auto_test_at.is_some_and(|at| Instant::now() >= at);
                    if due
                        && running
                        && !transitioning
                        && !service.core.status().busy
                    {
                        if let Ok(guard) = service.node_test_lock.clone().try_lock_owned() {
                            node_auto_test_at = Some(Instant::now() + NODE_PAGE_AUTO_TEST_INTERVAL);
                            let runner = service.clone();
                            service.spawn_tracked(async move {
                                let _guard = guard;
                                let _ = runner.core.test_node_triggered(&node, "page").await;
                                let nodes = runner.core.list_nodes().await;
                                runner.send(ServiceEvent::NodeTested(node));
                                runner.send(ServiceEvent::Nodes(nodes));
                            });
                        }
                    }
                }
                if running && !transitioning {
                    service.core.attach_live_monitor();
                }
                if was_running && !running {
                    service.core.detach_live_monitor();
                    service.emit_runtime_stopped();
                    if service.receiver_count() > 0 {
                        let nodes = service.core.list_nodes().await;
                        service.send(ServiceEvent::Nodes(nodes));
                    }
                }
                was_running = running;
                let (store_reloaded, store_warning) = service.sync_store_from_disk();
                if let Some(warning) = store_warning {
                    service.announce("warning", &warning);
                }
                let env_reloaded = service.sync_env_from_disk();
                if (store_reloaded || env_reloaded) && service.receiver_count() > 0 {
                    service.send(ServiceEvent::Cores(service.core_infos()));
                }
                if env_reloaded && service.receiver_count() > 0 {
                    service.refresh_lan().await;
                }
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
                service.announce_failover_alert(&config.failover, false);
                if config_changed {
                    service.send(ServiceEvent::Config(Box::new(config)));
                }

                {
                    let progress_sig = service.core.delay_test_progress_signature();
                    let changed = {
                        let mut last = service
                            .last_delay_progress_sig
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        if *last != progress_sig {
                            *last = progress_sig;
                            true
                        } else {
                            false
                        }
                    };
                    if changed {
                        let progress = service.core.delay_test_progress();
                        service.send(ServiceEvent::DelayProgress(DelayTestProgressDto::from(
                            progress.clone(),
                        )));
                        if progress.testing && service.receiver_count() > 0 {
                            let nodes = service.core.list_nodes().await;
                            service.send(ServiceEvent::Nodes(nodes));
                        }
                    }
                }

                {
                    let _logs_guard = service
                        .logs_state_lock
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let logs = service.current_logs();
                    let logs_sig = logs_signature(&logs);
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
                }

                if running && !transitioning {
                    let connections = service.core.get_connections().await;
                    if service.core.is_running() && !service.core.is_transitioning() {
                        service.send(ServiceEvent::Connections(connections));
                    }
                }

                nodes_tick = nodes_tick.wrapping_add(1);
                if nodes_tick % 3 == 0 && !transitioning {
                    let nodes = service.core.list_nodes().await;
                    if !service.core.is_transitioning() {
                        service.send(ServiceEvent::Nodes(nodes));
                    }
                }
            }
        });

        let service = self.clone();
        self.spawn_tracked(async move {
            loop {
                if service.is_shutting_down() {
                    break;
                }
                service.refresh_lan().await;
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });

        let service = self.clone();
        self.spawn_tracked(async move {
            if service.is_shutting_down() {
                return;
            }
            let info = crate::platform_info::detect().await;
            if service.is_shutting_down() {
                return;
            }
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
        self.spawn_tracked(async move {
            if service.is_shutting_down() {
                return;
            }
            service.refresh_core_versions().await;
        });

        let service = self.clone();
        self.spawn_tracked(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut delay_scheduler = scheduler::DelayTestScheduler::new();
            let mut schedule_cleared = false;
            loop {
                ticker.tick().await;
                if service.is_shutting_down() {
                    break;
                }
                if service.core.is_running() {
                    schedule_cleared = false;
                } else if !schedule_cleared {
                    scheduler::write_delay_schedule(&service.store, None);
                    let _ = crate::delay_progress::remove(&paths::runtime_dir());
                    schedule_cleared = true;
                }
                let active = service.core.is_running() && service.core.owns_core_process();
                let minutes = {
                    let store = lock_store(&service.store);
                    store.settings().refresh_minutes.max(1)
                };
                if delay_scheduler.due(&service.store, active, minutes) {
                    if let Ok(guard) = service.node_test_lock.clone().try_lock_owned() {
                        delay_scheduler.mark_started(&service.store, minutes);
                        service.emit_state();
                        let core = service.core.clone();
                        let runner = service.clone();
                        let interval_secs = i64::from(minutes) * 60;
                        service.spawn_tracked(async move {
                            let _guard = guard;
                            let _ = core
                                .test_due_all_triggered(interval_secs, "schedule")
                                .await;
                            let nodes = core.list_nodes().await;
                            runner.send(ServiceEvent::Nodes(nodes));
                        });
                    }
                }
            }
        });

        let service = self.clone();
        self.spawn_tracked(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut subscription_scheduler = scheduler::SubscriptionRefreshScheduler::new();
            loop {
                ticker.tick().await;
                if service.is_shutting_down() {
                    break;
                }
                let active = service.core.is_running() && service.core.owns_core_process();
                if !subscription_scheduler.due(&service.store, active) {
                    continue;
                }
                if service.action_busy() || service.core.is_transitioning() {
                    continue;
                }
                let Some(_lease) = subscription_scheduler.try_begin(&service.store) else {
                    continue;
                };
                service.emit_state();
                match service.refresh_all_subscriptions().await {
                    Ok(value) => {
                        let failed = value
                            .get("failed")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        if failed > 0 {
                            eprintln!(
                                "[vpn-cc] 定时刷新完成：失败 {failed} 条订阅"
                            );
                            subscription_scheduler.failure(&service.store);
                        } else {
                            subscription_scheduler.success();
                        }
                    }
                    Err(error) => {
                        subscription_scheduler.failure(&service.store);
                        let message = format!("定时刷新失败：{}", error.message);
                        eprintln!("[vpn-cc] {message}");
                        service.announce("warning", &message);
                    }
                }
            }
        });
    }

    pub async fn handle_external_reload(&self) -> AppResult<Value> {
        let _guard = self.try_action_guard()?;
        let was_running = self.core.is_running();
        reload_and_restart(&self.core, &self.store).await?;
        self.emit_state();
        self.emit_nodes().await;
        let message = if was_running {
            "配置已从外部更新并重载核心"
        } else {
            "配置已从外部更新；核心当前未运行"
        };
        self.announce("success", message);
        Ok(json!({ "ok": true, "message": message }))
    }

    pub async fn handle_control_switch_request(
        &self,
        request: &crate::daemon::CoreSwitchRequest,
    ) -> AppResult<()> {
        self.ensure_service_active()?;
        let _guard = self.action_lock.clone().lock_owned().await;
        self.ensure_service_active()?;
        let result = handle_switch_request(&self.core, &self.store, request).await;
        self.invalidate_core_identity();
        self.emit_state();
        self.emit_nodes().await;
        result
    }

    fn spawn_geo_prepare(self: &Arc<Self>) {
        if self
            .geo_prepare_started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let service = self.clone();
        let runtime = paths::runtime_dir();
        self.spawn_tracked(async move {
            if service.is_shutting_down() {
                return;
            }
            let job_id = service.begin_background_geo_job();
            if let Some(id) = job_id.as_deref() {
                geo::clear_prepare_progress();
                service.update_job_progress(
                    id,
                    Some(0),
                    None,
                    Some("正在准备下载 Geo 数据".to_string()),
                );
            }
            let result = {
                let future = geo::ensure_downloaded(&runtime, service.core.clone());
                tokio::pin!(future);
                let mut ticker = tokio::time::interval(Duration::from_millis(150));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        result = &mut future => break result,
                        _ = ticker.tick() => {
                            if let Some(id) = job_id.as_deref() {
                                if let Some(progress) = geo::current_prepare_progress() {
                                    service.update_job_progress(
                                        id,
                                        progress.percent,
                                        progress.speed,
                                        Some(progress.message),
                                    );
                                }
                            }
                        }
                    }
                }
            };
            if job_id
                .as_deref()
                .is_some_and(|id| service.job_cancel_requested(id))
            {
                if let Some(id) = job_id.as_deref() {
                    service.finish_job(id, "cancelled", "已取消：Geo 数据".to_string(), None);
                }
                service.geo_prepare_started.store(false, Ordering::SeqCst);
                service.emit_state();
                return;
            }
            match result {
                Ok(prepared) => {
                    if prepared {
                        if let Some(warning) = service.restart_after_geo().await {
                            service.announce("warning", &warning);
                        }
                    }
                    if let Some(id) = job_id.as_deref() {
                        let message = if prepared {
                            "Geo 数据下载完成"
                        } else {
                            "Geo 数据已就绪"
                        };
                        service.finish_job(id, "done", message.to_string(), None);
                    }
                    service.geo_prepare_started.store(false, Ordering::SeqCst);
                    service.emit_state();
                }
                Err(error) => {
                    service.geo_prepare_started.store(false, Ordering::SeqCst);
                    if let Some(id) = job_id.as_deref() {
                        service.finish_job(
                            id,
                            "error",
                            "Geo 数据下载失败".to_string(),
                            Some(error.message.clone()),
                        );
                    }
                    service.announce(
                        "warning",
                        &format!(
                            "Geo 数据下载失败：{}；请稍后重试或上传本地 Geo 数据",
                            error.message
                        ),
                    );
                    service.emit_state();
                }
            }
        });
    }

    async fn restart_after_geo(&self) -> Option<String> {
        let status = self.core.status();
        if !geo_restart_needed(status.proxy_mode, status.state) {
            return None;
        }
        let _guard = match self.try_action_guard() {
            Ok(guard) => guard,
            Err(error) => {
                return Some(if error.code == 409 {
                    "Geo 数据已就绪，但核心或配置操作正在进行，未自动重启；稍后请手动重启核心"
                        .to_string()
                } else {
                    format!("Geo 数据已就绪，但无法重载设置：{}", error.message)
                });
            }
        };
        match self.core.restart().await {
            Ok(()) => {
                self.announce("success", "Geo 数据已就绪，核心已重启，规则生效");
                None
            }
            Err(error) => Some(format!(
                "Geo 数据已就绪，但重启核心失败：{}；请稍后手动重启核心",
                error.message
            )),
        }
    }

    pub async fn start_core(self: &Arc<Self>) -> AppResult<Value> {
        let _guard = self.try_action_guard()?;
        if self.core.is_running() {
            self.emit_state();
            return Ok(json!({
                "ok": true,
                "alreadyRunning": true,
                "message": "核心已在运行",
                "status": self.status_snapshot(),
            }));
        }
        let kind = self.core.core_kind();
        let _row_guard = self.try_row_guard(DownloadTarget::Core(kind))?;
        if self.running_job_for(kind.label()) {
            return Err(AppError::conflict(
                "当前核心正在安装或更新，请等待下载任务完成后再启动",
            ));
        }
        let runtime = paths::runtime_dir();
        let geo_missing = !geo::is_ready_for(&runtime, kind);
        let delegated_tun = self.core.needs_tun_helper_start();
        let install_guard = if delegated_tun {
            None
        } else {
            Some(
                install::acquire_core_install_lock(kind).map_err(|error| {
                    if error.code == 409 {
                        AppError::conflict("核心正在安装或更新，请等待下载任务完成后再启动")
                    } else {
                        error
                    }
                })?,
            )
        };
        self.core.start().await?;
        drop(install_guard);
        drop(_guard);
        if geo_missing {
            self.spawn_geo_prepare();
        }
        let mut message = format!(
            "本地代理已启动：{}",
            self.status_snapshot().core.proxy_address
        );
        if geo_missing {
            message
                .push_str("；Geo 数据不可用，已在后台开始下载；规则模式下载完成后会尝试自动重启核心");
        }
        self.emit_state();
        self.emit_nodes().await;
        self.announce("success", &message);
        Ok(json!({ "ok": true, "message": message, "status": self.status_snapshot() }))
    }

    pub async fn prepare_web_exit(self: &Arc<Self>) -> AppResult<Value> {
        self.shutting_down.store(true, Ordering::SeqCst);
        self.core.begin_exit();
        let result = self.prepare_web_exit_inner().await;
        if result.is_err() && !self.background_stop_pending.load(Ordering::SeqCst) {
            self.shutting_down.store(false, Ordering::SeqCst);
            let core = self.core.clone();
            core.cancel_exit();
            self.start_collector();
        }
        result
    }

    pub async fn finalize_web_exit(self: &Arc<Self>) -> AppResult<Value> {
        self.shutting_down.store(true, Ordering::SeqCst);
        self.core.begin_exit();
        self.stop_background_tasks().await?;
        if self.verify_web_exit_cleanup().await.is_ok() {
            return Ok(json!({
                "ok": true,
                "message": "隧道网络配置已还原，核心已停止",
            }));
        }
        let result = self.prepare_web_exit_inner().await?;
        self.verify_web_exit_cleanup().await?;
        Ok(result)
    }

    pub async fn force_stop_for_exit(self: &Arc<Self>) -> AppResult<()> {
        self.shutting_down.store(true, Ordering::SeqCst);
        self.core.begin_exit();
        let mut errors = Vec::new();
        if let Err(error) = self.stop_background_tasks().await {
            errors.push(error.message);
        }
        if let Err(error) = self.cancel_and_wait_download_jobs().await {
            errors.push(error.message);
        }
        match self.stop_core().await {
            Ok(core) => {
                let check = parse_stop_core_result(&core, self.core.has_live_core_process());
                if !check.core_stopped || !check.proxy_restored || !check.ok {
                    errors.push(check.message);
                }
            }
            Err(error) => errors.push(error.message),
        }
        if let Err(error) = self.core.ensure_exit_processes_stopped().await {
            errors.push(error.message);
        }
        if let Err(error) = self.core.restore_network_for_exit().await {
            errors.push(error.message);
        }
        if self.has_running_download_jobs() {
            errors.push(DOWNLOAD_JOBS_PENDING_MESSAGE.to_string());
        }
        if let Err(error) = self.verify_web_exit_cleanup().await {
            errors.push(error.message);
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(AppError::internal(errors.join("；")))
        }
    }

    pub async fn verify_web_exit_cleanup(&self) -> AppResult<()> {
        if self.core.status().state != crate::core::CoreState::Stopped
            || self.core.has_live_core_process()
        {
            return Err(AppError::internal(
                "核心进程尚未完全停止，无法退出 Web 服务",
            ));
        }
        if self.has_running_download_jobs() {
            return Err(AppError::internal(DOWNLOAD_JOBS_PENDING_MESSAGE));
        }
        self.core.ensure_exit_processes_stopped().await?;
        self.core.restore_network_for_exit().await?;
        if self.core.status().system_proxy.enabled {
            return Err(AppError::internal(SYSTEM_PROXY_NOT_RESTORED_MESSAGE));
        }
        Ok(())
    }

    async fn prepare_web_exit_inner(self: &Arc<Self>) -> AppResult<Value> {
        const EXIT_LOCK_TIMEOUT: Duration = Duration::from_secs(15);
        let _guard = tokio::time::timeout(
            EXIT_LOCK_TIMEOUT,
            self.action_lock.clone().lock_owned(),
        )
        .await
        .map_err(|_| {
            AppError::conflict("等待配置或订阅操作结束超时，无法退出 Web 服务；请稍后重试")
        })?;
        let mut row_guards = Vec::with_capacity(4);
        for target in [
            DownloadTarget::Core(CoreKind::Mihomo),
            DownloadTarget::Core(CoreKind::Xray),
            DownloadTarget::Core(CoreKind::SingBox),
            DownloadTarget::Geo,
        ] {
            let guard = tokio::time::timeout(
                EXIT_LOCK_TIMEOUT,
                self.row_lock(target).lock_owned(),
            )
            .await
            .map_err(|_| {
                AppError::conflict(format!(
                    "{} 操作仍在进行，无法退出 Web 服务；请稍后重试",
                    target.label()
                ))
            })?;
            row_guards.push(guard);
        }
        self.cancel_and_wait_download_jobs().await?;
        self.stop_background_tasks().await?;
        self.core.ensure_exit_processes_stopped().await?;
        self.reload_store_if_changed();
        let core_value = match self.stop_core().await {
            Ok(core) => {
                let check = parse_stop_core_result(&core, self.core.has_live_core_process());
                if !check.core_stopped {
                    return Err(AppError::internal(check.message));
                }
                if !check.proxy_restored {
                    let detail = check.warning.unwrap_or(check.message);
                    return Err(AppError::internal(format!(
                        "核心已停止，但系统代理还原失败：{detail}"
                    )));
                }
                if !check.ok {
                    return Err(AppError::internal(check.message));
                }
                core
            }
            Err(error) => return Err(error),
        };
        if self.core.status().state != crate::core::CoreState::Stopped
            || self.core.has_live_core_process()
        {
            return Err(AppError::internal(CORE_NOT_STOPPED_MESSAGE));
        }
        self.core.restore_network_for_exit().await?;
        drop(row_guards);
        drop(_guard);
        Ok(json!({
            "ok": true,
            "message": "隧道网络配置已还原，核心已停止",
            "core": core_value,
        }))
    }

    pub async fn stop_core(&self) -> AppResult<Value> {
        let daemon_hosted = self.core.hosted_by_daemon();
        let stop_result = self.core.stop().await;
        let status = self.core.status();
        if status.state == crate::core::CoreState::Stopped {
            self.emit_runtime_stopped();
        }
        self.emit_state();
        self.emit_nodes().await;
        if let Err(error) = stop_result {
            if status.state != crate::core::CoreState::Stopped {
                return Err(error);
            }
            let core_stopped = !self.core.has_live_core_process();
            let proxy_restored =
                !proxy_restore_failed(&status.last_error, status.system_proxy.enabled);
            let message = if !core_stopped {
                format!("核心停止失败：{}", error.message)
            } else if proxy_restored {
                format!("核心已停止，但停止过程失败：{}", error.message)
            } else {
                let detail = if status.last_error.is_empty() {
                    error.message.clone()
                } else {
                    status.last_error.clone()
                };
                format!("核心已停止，但系统代理还原失败：{detail}")
            };
            if !core_stopped {
                self.announce("error", &message);
            } else {
                self.announce("warning", &message);
            }
            return Ok(json!({
                "ok": false,
                "state": if core_stopped { "stopped" } else { "running" },
                "coreStopped": core_stopped,
                "proxyRestored": proxy_restored,
                "warning": error.message,
                "message": message,
                "status": self.status_snapshot(),
            }));
        }
        let last_error = self.core.status().last_error;
        let core_stopped = !self.core.has_live_core_process();
        let proxy_restored =
            !proxy_restore_failed(&last_error, self.core.status().system_proxy.enabled);
        let message = if !core_stopped {
            "核心停止失败：核心进程仍在运行".to_string()
        } else if !proxy_restored {
            let detail = if last_error.is_empty() {
                "系统代理未能确认已还原，请手动检查系统代理设置".to_string()
            } else {
                last_error.clone()
            };
            format!("核心已停止，但系统代理还原失败：{detail}")
        } else if daemon_hosted {
            "后台服务已停止，系统代理已还原为原设置".to_string()
        } else {
            "核心已停止，系统代理已还原为原设置".to_string()
        };
        let warning = (!proxy_restored).then(|| {
            if last_error.is_empty() {
                "系统代理未能确认已还原，请手动检查系统代理设置".to_string()
            } else {
                last_error
            }
        });
        let ok = core_stopped && proxy_restored;
        let level = if !core_stopped {
            "error"
        } else if proxy_restored {
            "success"
        } else {
            "warning"
        };
        self.announce(level, &message);
        Ok(json!({
            "ok": ok,
            "state": if core_stopped { "stopped" } else { "running" },
            "coreStopped": core_stopped,
            "proxyRestored": proxy_restored,
            "warning": warning,
            "message": message,
            "status": self.status_snapshot(),
        }))
    }

    pub async fn select_node(&self, name: &str) -> AppResult<Value> {
        let _guard = self.try_action_guard()?;
        let name = name.trim();
        if name.is_empty() {
            return Err(AppError::bad_request("节点名称不能为空"));
        }
        self.core.select_node(name, true).await?;
        let nodes = self.emit_nodes().await;
        self.emit_state();
        let message = format!("已设为默认节点：{name}");
        self.announce("success", &message);
        Ok(json!({ "ok": true, "selected": name, "message": message, "nodes": nodes }))
    }

    pub async fn set_backup_node(&self, name: &str) -> AppResult<Value> {
        let _guard = self.try_action_guard()?;
        let name = name.trim();
        if name.is_empty() {
            return Err(AppError::bad_request("备用节点名称不能为空"));
        }
        self.reload_store_if_changed();
        self.core.set_backup_node(name).await?;
        let nodes = self.emit_nodes().await;
        self.emit_state();
        let message = format!("已设为备用节点：{name}");
        self.announce("success", &message);
        Ok(json!({ "ok": true, "backup": name, "message": message, "nodes": nodes }))
    }

    pub async fn test_node(&self, name: &str) -> AppResult<Value> {
        self.ensure_service_active()?;
        self.reload_store_if_changed();
        let _guard = self.node_test_lock.lock().await;
        self.ensure_service_active()?;
        let result = self.core.test_node(name).await?;
        let nodes = self.emit_nodes().await;
        let message = match (result.delay, result.alive) {
            (Some(delay), true) => format!("{}：{} ms", result.name, delay),
            _ => format!("{}：超时", result.name),
        };
        self.announce("success", &message);
        Ok(json!({ "ok": true, "result": result, "message": message, "nodes": nodes }))
    }

    pub fn node_delay_history(&self, name: &str, range: &str) -> AppResult<Value> {
        self.reload_store_if_changed();
        let range = crate::core::DelayRange::parse(range)?;
        let history = self.core.delay_history(name, range)?;
        Ok(json!({
            "ok": true,
            "history": history,
        }))
    }

    pub async fn test_all(&self) -> AppResult<Value> {
        self.ensure_service_active()?;
        self.reload_store_if_changed();
        let _guard = self.node_test_lock.lock().await;
        self.ensure_service_active()?;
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

    async fn apply_subscription(
        self: &Arc<Self>,
        url: String,
        replacing: Option<String>,
        action: SubscriptionApply,
        notify: bool,
    ) -> AppResult<Value> {
        let _guard = self.try_action_guard()?;
        let previous_config = {
            let store = lock_store(&self.store);
            crate::store::subscription_config_fingerprint(store.settings())
        };
        let policy =
            crate::subscription::SubscriptionFetchPolicy::for_core(&self.core, &self.store);
        let result = crate::subscription::fetch_subscription_with_policy(&url, &policy).await?;
        let applied = {
            let mut store = lock_store(&self.store);
            match replacing.as_deref() {
                Some(old_url) => {
                    store.replace_subscription(old_url, &url, &result)?;
                    true
                }
                None if matches!(action, SubscriptionApply::Refresh) => {
                    store.refresh_subscription_if_current(&url, &result)?
                }
                None => {
                    store.set_subscription(&url, &result)?;
                    true
                }
            }
        };
        if !applied {
            let message = "当前订阅已变更，已取消本次刷新".to_string();
            drop(_guard);
            if notify {
                self.emit_state();
                self.emit_nodes().await;
                self.announce("warning", &message);
            }
            return Ok(json!({
                "ok": true,
                "url": url,
                "cancelled": true,
                "message": message,
            }));
        }
        let config_unchanged = {
            let store = lock_store(&self.store);
            previous_config == crate::store::subscription_config_fingerprint(store.settings())
        };
        let (existing_traffic, next_refresh_at) = {
            let store = lock_store(&self.store);
            let existing_traffic = store
                .settings()
                .subscriptions
                .iter()
                .find(|entry| entry.url == url)
                .and_then(|entry| entry.traffic.clone());
            (existing_traffic, store.subscription_next_refresh_at())
        };
        let restart_error = if config_unchanged {
            None
        } else {
            self.core.restart().await.err()
        };
        let geo_missing = !geo::is_ready_for(&paths::runtime_dir(), self.core.core_kind());
        drop(_guard);
        if geo_missing {
            self.spawn_geo_prepare();
        }
        let mut message = format!(
            "{}：更新 {} 个节点，跳过 {} 个",
            action.title(),
            result.proxies.len(),
            result.skipped.len()
        );
        let traffic_note = matches!(action, SubscriptionApply::Refresh).then(|| {
            crate::subscription::userinfo::refresh_traffic_note(
                result.traffic.as_ref(),
                existing_traffic.as_ref(),
            )
        });
        if let Some(note) = &traffic_note {
            message.push_str(note);
        }
        if config_unchanged {
            message.push_str("；配置未变化，无需重启核心");
        }
        if geo_missing {
            message
                .push_str("；Geo 数据不可用，已在后台开始下载；规则模式下载完成后会尝试自动重启核心");
        }
        let warning = restart_error.map(|error| {
            let detail = format!("订阅已保存，但重启核心失败：{}", error.message);
            message.push_str(&format!("；{detail}"));
            detail
        });
        let restart_failed = warning.is_some();
        if notify {
            if matches!(action, SubscriptionApply::Refresh) && !restart_failed {
                scheduler::record_subscription_refresh_completed(&self.store);
            }
            self.emit_state();
            self.emit_nodes().await;
            self.announce(
                if restart_failed {
                    "warning"
                } else {
                    "success"
                },
                &message,
            );
        }
        Ok(json!({
            "ok": true,
            "url": url,
            "message": message,
            "warning": warning,
            "restartFailed": restart_failed,
            "imported": result.proxies.len(),
            "skipped": result.skipped.len(),
            "sourceType": result.source_type,
            "trafficUpdated": result.traffic.is_some(),
            "traffic": result.traffic.as_ref(),
            "trafficNote": traffic_note.as_deref(),
            "nextRefreshAt": next_refresh_at.as_deref(),
        }))
    }

    pub async fn import_subscription(self: &Arc<Self>, url: &str) -> AppResult<Value> {
        let url = url.trim();
        if url.is_empty() {
            return Err(AppError::bad_request("订阅地址不能为空"));
        }
        self.apply_subscription(
            url.to_string(),
            None,
            SubscriptionApply::Import,
            true,
        )
        .await
    }

    pub async fn add_subscription(self: &Arc<Self>, url: &str) -> AppResult<Value> {
        self.reload_store_if_changed();
        let (entry, auto_apply) = {
            let mut store = lock_store(&self.store);
            let auto_apply = store.settings().subscription_url.trim().is_empty();
            let entry = store.add_subscription(url)?;
            (entry, auto_apply)
        };
        if auto_apply {
            return match self
                .apply_subscription(
                    entry.url.clone(),
                    None,
                    SubscriptionApply::Switch,
                    true,
                )
                .await
            {
                Ok(value) => Ok(value),
                Err(error) => {
                    self.emit_state();
                    Err(error)
                }
            };
        }
        let entries = {
            let store = lock_store(&self.store);
            subscription_entries_dto(&store.settings().subscriptions)
        };
        let message = format!("已添加订阅：{}", entry.url);
        self.emit_state();
        self.announce("success", &message);
        Ok(json!({
            "ok": true,
            "url": entry.url,
            "subscriptions": entries,
            "message": message,
        }))
    }

    pub async fn use_subscription(self: &Arc<Self>, target: &str) -> AppResult<Value> {
        self.reload_store_if_changed();
        let url = {
            let store = lock_store(&self.store);
            let settings = store.settings();
            resolve_subscription_index(&settings.subscriptions, target)
                .map(|index| settings.subscriptions[index].url.clone())
                .ok_or_else(|| {
                    AppError::conflict(format!(
                        "未找到订阅：{}；可执行 vpn-cc subscription list 查看序号",
                        target.trim()
                    ))
                })?
        };
        self.apply_subscription(url, None, SubscriptionApply::Switch, true)
            .await
    }

    pub async fn edit_subscription(
        self: &Arc<Self>,
        target: &str,
        url: &str,
    ) -> AppResult<Value> {
        self.reload_store_if_changed();
        let (old_url, is_current) = {
            let store = lock_store(&self.store);
            let settings = store.settings();
            let index = resolve_subscription_index(&settings.subscriptions, target)
                .ok_or_else(|| {
                    AppError::conflict(format!(
                        "未找到订阅：{}；可执行 vpn-cc subscription list 查看序号",
                        target.trim()
                    ))
                })?;
            let old_url = settings.subscriptions[index].url.clone();
            let is_current = settings.subscription_url == old_url;
            (old_url, is_current)
        };
        let new_url = url.trim().to_string();
        if is_current {
            return self
                .apply_subscription(
                    new_url,
                    Some(old_url),
                    SubscriptionApply::Edit,
                    true,
                )
                .await;
        }
        let entry = {
            let mut store = lock_store(&self.store);
            store.edit_subscription_entry(&old_url, &new_url)?
        };
        let entries = {
            let store = lock_store(&self.store);
            subscription_entries_dto(&store.settings().subscriptions)
        };
        let message = format!("已修改订阅地址：{}", entry.url);
        self.emit_state();
        self.announce("success", &message);
        Ok(json!({
            "ok": true,
            "url": entry.url,
            "subscriptions": entries,
            "message": message,
        }))
    }

    pub async fn remove_subscription(self: &Arc<Self>, target: &str) -> AppResult<Value> {
        self.reload_store_if_changed();
        let (url, is_current, remaining) = {
            let store = lock_store(&self.store);
            let settings = store.settings();
            let index = resolve_subscription_index(&settings.subscriptions, target)
                .ok_or_else(|| {
                    AppError::conflict(format!(
                        "未找到订阅：{}；可执行 vpn-cc subscription list 查看序号",
                        target.trim()
                    ))
                })?;
            let url = settings.subscriptions[index].url.clone();
            let is_current = settings.subscription_url == url;
            let remaining = settings
                .subscriptions
                .iter()
                .filter(|entry| entry.url != url)
                .map(|entry| entry.url.clone())
                .collect::<Vec<_>>();
            (url, is_current, remaining)
        };
        if !is_current {
            let removed = {
                let mut store = lock_store(&self.store);
                store.remove_subscription_entry(&url)?
            };
            let entries = {
                let store = lock_store(&self.store);
                subscription_entries_dto(&store.settings().subscriptions)
            };
            let message = format!("已删除订阅：{}", removed.url);
            self.emit_state();
            self.announce("success", &message);
            return Ok(json!({
                "ok": true,
                "removed": removed.url,
                "subscriptions": entries,
                "message": message,
            }));
        }
        if let Some(next) = remaining.first().cloned() {
            let result = self
                .apply_subscription(next.clone(), None, SubscriptionApply::Switch, true)
                .await?;
            let removed = {
                let mut store = lock_store(&self.store);
                store.remove_subscription_entry(&url)?
            };
            let entries = {
                let store = lock_store(&self.store);
                subscription_entries_dto(&store.settings().subscriptions)
            };
            let switch_message = result
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let warned = result
                .get("warning")
                .is_some_and(|value| !value.is_null());
            let message = format!("已删除订阅并切换到：{next}；{switch_message}");
            self.emit_state();
            self.announce(if warned { "warning" } else { "success" }, &message);
            let mut value = result;
            if let Some(map) = value.as_object_mut() {
                map.insert("removed".to_string(), Value::String(removed.url));
                map.insert("switchedTo".to_string(), Value::String(next));
                map.insert(
                    "subscriptions".to_string(),
                    serde_json::to_value(entries).unwrap_or_default(),
                );
                map.insert("message".to_string(), Value::String(message));
            }
            return Ok(value);
        }
        let _guard = self.try_action_guard()?;
        {
            let mut store = lock_store(&self.store);
            store.clear_current_subscription(&url)?;
        }
        let restart_error = self.core.restart().await.err();
        drop(_guard);
        let mut message = format!("已删除订阅：{url}；当前无订阅");
        let warning = restart_error.map(|error| {
            let detail = format!("已清空订阅配置，但重启核心失败：{}", error.message);
            message.push_str(&format!("；{detail}"));
            detail
        });
        self.emit_state();
        self.emit_nodes().await;
        self.announce(
            if warning.is_some() {
                "warning"
            } else {
                "success"
            },
            &message,
        );
        Ok(json!({
            "ok": true,
            "removed": url,
            "message": message,
            "warning": warning,
        }))
    }

    pub async fn refresh_subscription_target(
        self: &Arc<Self>,
        target: Option<&str>,
    ) -> AppResult<Value> {
        self.refresh_subscription_target_inner(target, true).await
    }

    async fn refresh_subscription_target_inner(
        self: &Arc<Self>,
        target: Option<&str>,
        notify: bool,
    ) -> AppResult<Value> {
        self.reload_store_if_changed();
        let (url, is_current) = match target.map(str::trim).filter(|value| !value.is_empty()) {
            Some(target) => {
                let store = lock_store(&self.store);
                let settings = store.settings();
                let index = resolve_subscription_index(&settings.subscriptions, target)
                    .ok_or_else(|| {
                        AppError::conflict(format!(
                            "未找到订阅：{}；可执行 vpn-cc subscription list 查看序号",
                            target
                        ))
                    })?;
                let url = settings.subscriptions[index].url.clone();
                let is_current = settings.subscription_url == url;
                (url, is_current)
            }
            None => {
                let store = lock_store(&self.store);
                let url = store.settings().subscription_url.clone();
                if url.is_empty() {
                    return Err(AppError::conflict(
                        "尚未配置当前订阅；请先添加并切换订阅",
                    ));
                }
                (url, true)
            }
        };
        if is_current {
            return self
                .apply_subscription(url, None, SubscriptionApply::Refresh, notify)
                .await;
        }
        let _guard = self.try_action_guard()?;
        let policy =
            crate::subscription::SubscriptionFetchPolicy::for_core(&self.core, &self.store);
        let result = crate::subscription::fetch_subscription_with_policy(&url, &policy).await?;
        let stamp = crate::store::now_iso();
        let (existing_traffic, next_refresh_at) = {
            let mut store = lock_store(&self.store);
            let existing_traffic = store
                .settings()
                .subscriptions
                .iter()
                .find(|entry| entry.url == url)
                .and_then(|entry| entry.traffic.clone());
            store.set_subscription_updated_at(&url, &stamp, &result)?;
            let next_refresh_at = store.subscription_next_refresh_at();
            (existing_traffic, next_refresh_at)
        };
        drop(_guard);
        let entries = {
            let store = lock_store(&self.store);
            subscription_entries_dto(&store.settings().subscriptions)
        };
        let traffic_note = crate::subscription::userinfo::refresh_traffic_note(
            result.traffic.as_ref(),
            existing_traffic.as_ref(),
        );
        let message = format!(
            "订阅已刷新：更新 {} 个节点，跳过 {} 个（未切换当前订阅）{}",
            result.proxies.len(),
            result.skipped.len(),
            traffic_note
        );
        if notify {
            scheduler::record_subscription_refresh_completed(&self.store);
            self.emit_state();
            self.announce("success", &message);
        }
        Ok(json!({
            "ok": true,
            "url": url,
            "refreshed": true,
            "switched": false,
            "imported": result.proxies.len(),
            "skipped": result.skipped.len(),
            "sourceType": result.source_type,
            "subscriptions": entries,
            "message": message,
            "trafficUpdated": result.traffic.is_some(),
            "traffic": result.traffic.as_ref(),
            "trafficNote": traffic_note,
            "nextRefreshAt": next_refresh_at.as_deref(),
        }))
    }

    async fn apply_refreshed_subscription(
        self: &Arc<Self>,
        url: &str,
        result: crate::subscription::SubResult,
        current_url: &str,
        notify: bool,
    ) -> AppResult<Value> {
        if url == current_url {
            let _guard = self.try_action_guard()?;
            let previous_config = {
                let store = lock_store(&self.store);
                crate::store::subscription_config_fingerprint(store.settings())
            };
            let applied = {
                let mut store = lock_store(&self.store);
                store.refresh_subscription_if_current(url, &result)?
            };
            if !applied {
                let message = "当前订阅已变更，已取消本次刷新".to_string();
                drop(_guard);
                if notify {
                    self.emit_state();
                    self.emit_nodes().await;
                    self.announce("warning", &message);
                }
                return Ok(json!({
                    "ok": true,
                    "url": url,
                    "cancelled": true,
                    "message": message,
                }));
            }
            let config_unchanged = {
                let store = lock_store(&self.store);
                previous_config
                    == crate::store::subscription_config_fingerprint(store.settings())
            };
            let (existing_traffic, next_refresh_at) = {
                let store = lock_store(&self.store);
                let existing_traffic = store
                    .settings()
                    .subscriptions
                    .iter()
                    .find(|entry| entry.url == url)
                    .and_then(|entry| entry.traffic.clone());
                (existing_traffic, store.subscription_next_refresh_at())
            };
            let restart_error = if config_unchanged {
                None
            } else {
                self.core.restart().await.err()
            };
            let geo_missing = !geo::is_ready_for(&paths::runtime_dir(), self.core.core_kind());
            drop(_guard);
            if geo_missing {
                self.spawn_geo_prepare();
            }
            let mut message = format!(
                "订阅已刷新：更新 {} 个节点，跳过 {} 个",
                result.proxies.len(),
                result.skipped.len()
            );
            let traffic_note = crate::subscription::userinfo::refresh_traffic_note(
                result.traffic.as_ref(),
                existing_traffic.as_ref(),
            );
            message.push_str(&traffic_note);
            if config_unchanged {
                message.push_str("；配置未变化，无需重启核心");
            }
            if geo_missing {
                message.push_str(
                    "；Geo 数据不可用，已在后台开始下载；规则模式下载完成后会尝试自动重启核心",
                );
            }
            let warning = restart_error.map(|error| {
                let detail = format!("订阅已保存，但重启核心失败：{}", error.message);
                message.push_str(&format!("；{detail}"));
                detail
            });
            let restart_failed = warning.is_some();
            if notify {
                if !restart_failed {
                    scheduler::record_subscription_refresh_completed(&self.store);
                }
                self.emit_state();
                self.emit_nodes().await;
                self.announce(
                    if restart_failed {
                        "warning"
                    } else {
                        "success"
                    },
                    &message,
                );
            }
            return Ok(json!({
                "ok": true,
                "url": url,
                "message": message,
                "warning": warning,
                "restartFailed": restart_failed,
                "imported": result.proxies.len(),
                "skipped": result.skipped.len(),
                "sourceType": result.source_type,
                "trafficUpdated": result.traffic.is_some(),
                "traffic": result.traffic.as_ref(),
                "trafficNote": traffic_note,
                "nextRefreshAt": next_refresh_at.as_deref(),
            }));
        }
        let _guard = self.try_action_guard()?;
        let stamp = crate::store::now_iso();
        let (existing_traffic, next_refresh_at) = {
            let mut store = lock_store(&self.store);
            let existing_traffic = store
                .settings()
                .subscriptions
                .iter()
                .find(|entry| entry.url == url)
                .and_then(|entry| entry.traffic.clone());
            store.set_subscription_updated_at(url, &stamp, &result)?;
            let next_refresh_at = store.subscription_next_refresh_at();
            (existing_traffic, next_refresh_at)
        };
        drop(_guard);
        let entries = {
            let store = lock_store(&self.store);
            subscription_entries_dto(&store.settings().subscriptions)
        };
        let traffic_note = crate::subscription::userinfo::refresh_traffic_note(
            result.traffic.as_ref(),
            existing_traffic.as_ref(),
        );
        let message = format!(
            "订阅已刷新：更新 {} 个节点，跳过 {} 个（未切换当前订阅）{}",
            result.proxies.len(),
            result.skipped.len(),
            traffic_note
        );
        if notify {
            scheduler::record_subscription_refresh_completed(&self.store);
            self.emit_state();
            self.announce("success", &message);
        }
        Ok(json!({
            "ok": true,
            "url": url,
            "refreshed": true,
            "switched": false,
            "imported": result.proxies.len(),
            "skipped": result.skipped.len(),
            "sourceType": result.source_type,
            "subscriptions": entries,
            "message": message,
            "trafficUpdated": result.traffic.is_some(),
            "traffic": result.traffic.as_ref(),
            "trafficNote": traffic_note,
            "nextRefreshAt": next_refresh_at.as_deref(),
        }))
    }

    pub async fn refresh_all_subscriptions(self: &Arc<Self>) -> AppResult<Value> {
        if self.is_shutting_down() || self.core.is_exiting() {
            return Err(AppError::conflict("Web 服务正在退出，已取消订阅刷新"));
        }
        self.reload_store_if_changed();
        let (urls, current_url) = {
            let store = lock_store(&self.store);
            let settings = store.settings();
            (
                settings
                    .subscriptions
                    .iter()
                    .map(|entry| entry.url.clone())
                    .collect::<Vec<_>>(),
                settings.subscription_url.trim().to_string(),
            )
        };
        if urls.is_empty() {
            return Err(AppError::conflict("订阅列表为空；请先添加订阅"));
        }
        let mut succeeded = 0usize;
        let mut results = Vec::new();
        let mut failures = Vec::new();
        let mut current_traffic_note: Option<String> = None;
        let mut progress = crate::subscription_progress::RefreshProgressTracker::start(
            &paths::runtime_dir(),
            urls.len(),
        );
        let fetched = crate::subscription::fetch_subscriptions_concurrently(
            self.core.clone(),
            self.store.clone(),
            urls,
        )
        .await;
        for (url, fetched_result) in fetched {
            let outcome = match fetched_result {
                Ok(result) => {
                    self.apply_refreshed_subscription(
                        &url,
                        result,
                        &current_url,
                        false,
                    )
                    .await
                }
                Err(error) => Err(error),
            };
            match outcome {
                Ok(value) => {
                    let cancelled = value
                        .get("cancelled")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if cancelled {
                        progress.record(false);
                        failures.push(json!({
                            "url": url,
                            "ok": false,
                            "message": value.get("message").cloned().unwrap_or(Value::Null),
                        }));
                        continue;
                    }
                    let restart_failed = value
                        .get("restartFailed")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if restart_failed {
                        let warning = value.get("warning").cloned().unwrap_or(Value::Null);
                        if let Some(message) = warning.as_str() {
                            eprintln!("[vpn-cc] 定时刷新订阅后重启核心失败：{message}");
                        }
                        progress.record(false);
                        failures.push(json!({
                            "url": url,
                            "ok": false,
                            "saved": true,
                            "message": warning,
                        }));
                        continue;
                    }
                    if url == current_url {
                        if let Some(note) = value.get("trafficNote").and_then(Value::as_str) {
                            current_traffic_note = Some(note.to_string());
                        }
                    }
                    succeeded += 1;
                    progress.record(true);
                    results.push(value);
                }
                Err(error) => {
                    progress.record(false);
                    eprintln!("[vpn-cc] 定时刷新订阅失败：{}", error.message);
                    failures.push(json!({
                        "url": url,
                        "ok": false,
                        "message": error.message,
                    }));
                }
            }
        }
        progress.finish();
        let failed = failures.len();
        if failed == 0 {
            scheduler::record_subscription_refresh_completed(&self.store);
        }
        let mut message = if failed == 0 {
            format!("全部刷新完成：成功 {succeeded} 条")
        } else if succeeded == 0 {
            format!("全部刷新失败：{failed} 条均刷新失败")
        } else {
            format!("全部刷新完成：成功 {succeeded} 条，失败 {failed} 条")
        };
        if let Some(note) = current_traffic_note {
            message.push_str(&note);
        }
        self.emit_state();
        self.emit_nodes().await;
        self.announce(
            if failed > 0 { "warning" } else { "success" },
            &message,
        );
        let (subscriptions, next_refresh_at) = {
            let store = lock_store(&self.store);
            (
                subscription_entries_dto(&store.settings().subscriptions),
                store.subscription_next_refresh_at(),
            )
        };
        Ok(json!({
            "ok": true,
            "refreshed": true,
            "total": succeeded + failed,
            "succeeded": succeeded,
            "failed": failed,
            "results": results,
            "failures": failures,
            "subscriptions": subscriptions,
            "nextRefreshAt": next_refresh_at,
            "message": message,
        }))
    }

    async fn apply_mode(&self, mode: ProxyMode) -> AppResult<Value> {
        self.core.set_mode(mode).await?;
        let mut message = format!("代理模式已切换为 {}", mode.label());
        if mode == ProxyMode::Rule {
            if let Some(hint) = geo::install_hint_for(&paths::runtime_dir(), self.core.core_kind())
            {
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

    pub async fn set_mode(&self, raw: &str) -> AppResult<Value> {
        let mode = ProxyMode::parse(raw)?;
        let _guard = self.try_action_guard()?;
        self.apply_mode(mode).await
    }

    async fn apply_capture_mode(&self, mode: CaptureMode) -> AppResult<Value> {
        self.core.set_capture_mode(mode).await?;
        let message = format!("流量接管已切换为 {}", mode.label());
        self.emit_state();
        self.announce("success", &message);
        Ok(json!({
            "ok": true,
            "captureMode": mode.as_str(),
            "label": mode.label(),
            "message": message,
        }))
    }

    pub async fn set_capture_mode(&self, raw: &str) -> AppResult<Value> {
        let mode = CaptureMode::parse(raw)?;
        let _guard = self.try_action_guard()?;
        self.apply_capture_mode(mode).await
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
        let message = format!("分流规则已重置，共 {} 条", saved.len());
        self.emit_state();
        self.announce("success", &message);
        Ok(json!({ "ok": true, "count": saved.len(), "rules": saved, "message": message }))
    }

    pub async fn test_rules(
        &self,
        target: String,
        rules: Option<Vec<String>>,
    ) -> AppResult<Value> {
        self.reload_store_if_changed();
        let target = target.trim().to_string();
        let _rule_test_guard = self.core.begin_rule_test()?;
        let rules = rules.unwrap_or_else(|| {
            let store = lock_store(&self.store);
            store.settings().rules.clone()
        });
        let store = self.store.clone();
        let runtime_dir = paths::runtime_dir();
        let target_for_task = target.clone();
        let result = tokio::task::spawn_blocking(move || {
            let store = lock_store(&store);
            store.test_rules(&rules, &target_for_task, &runtime_dir)
        })
        .await
        .map_err(|error| AppError::internal(format!("分流测试任务失败：{error}")))??;
        Ok(json!({
            "ok": true,
            "target": target,
            "rule": result.rule,
            "outboundMode": result.outbound_mode,
            "proxyChain": result.proxy_chain,
        }))
    }

    pub async fn set_core_kind(&self, raw: &str) -> AppResult<Value> {
        let kind = CoreKind::from_label(raw)
            .ok_or_else(|| AppError::conflict("核心类型仅支持：mihomo / xray / sing-box"))?;
        let _guard = self.try_action_guard()?;
        self.ensure_no_core_install_job_allowed()?;
        let outcome = self.core.switch_kind(kind).await;
        self.invalidate_core_identity();
        self.emit_state();
        self.emit_nodes().await;
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(error) => {
                self.announce("warning", &error.message);
                return Err(error);
            }
        };
        let expected = self.core.core_file_target(kind);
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
        if outcome.node_switch_error.is_some() {
            self.announce("warning", &message);
        } else {
            self.announce("success", &message);
        }
        if outcome.started {
            let failover = {
                let guard = lock_store(&self.store);
                crate::failover::read_state(guard.file_path())
            };
            if failover.both_unavailable {
                self.announce_failover_alert(&failover, true);
            }
        }
        Ok(json!({
            "ok": true,
            "kind": kind.label(),
            "previousKind": outcome.previous_kind.label(),
            "wasRunning": outcome.was_running,
            "switched": outcome.switched,
            "started": outcome.started,
            "fallbackToSystemProxy": outcome.fallback_to_system_proxy,
            "nodeSwitchError": outcome.node_switch_error,
            "path": expected.display().to_string(),
            "fileStatus": file_status,
            "fileStatusLabel": file_status.label(),
            "message": message,
        }))
    }

    fn apply_core_dir(&self, raw: &str) -> AppResult<Value> {
        if self.core.status().state != crate::core::CoreState::Stopped {
            return Err(AppError::conflict("请先停止核心，再修改核心目录"));
        }
        let _install_lock = self.ensure_core_config_change_allowed()?;
        crate::storage::set_storage_field_unchecked(paths::StorageField::Core, raw)?;
        drop(_install_lock);
        self.invalidate_core_identity();
        let dir = paths::core_dir();
        let kind = self.core.core_kind();
        let expected = self.core.core_file_target(kind);
        let file_status = asset::core_file(&expected);
        let message = if file_status.is_ready() {
            format!("核心目录已设置：{}", dir.display())
        } else {
            format!(
                "核心目录已设置：{}；核心文件{} {}",
                dir.display(),
                file_status.label(),
                expected.display()
            )
        };
        self.emit_state();
        self.announce("success", &message);
        Ok(json!({
            "ok": true,
            "dir": dir.display().to_string(),
            "path": expected.display().to_string(),
            "fileStatus": file_status,
            "fileStatusLabel": file_status.label(),
            "message": message,
        }))
    }

    pub async fn patch_config(&self, patch: ConfigPatch) -> AppResult<Value> {
        let _guard = self.try_action_guard()?;
        if let Some(mode) = patch.proxy_mode.as_deref() {
            ProxyMode::parse(mode)?;
        }
        if let Some(mode) = patch.capture_mode.as_deref() {
            CaptureMode::parse(mode)?;
        }
        if let Some(port) = patch.mixed_port {
            Self::validate_proxy_port(port, self.web_port, self.core.status().state)?;
        }
        if let Some(minutes) = patch.refresh_minutes {
            if !crate::store::REFRESH_MINUTE_OPTIONS.contains(&minutes) {
                return Err(AppError::conflict("延迟检测周期仅支持 5 / 15 / 30 / 60 分钟"));
            }
        }
        if let Some(hours) = patch.subscription_refresh_hours {
            if !crate::store::SUBSCRIPTION_REFRESH_HOUR_OPTIONS.contains(&hours) {
                return Err(AppError::conflict(
                    "定时刷新仅支持 关闭 / 6 / 12 / 24 小时 / 每天 03:00",
                ));
            }
        }
        if let Some(minutes) = patch.xray_conn_minutes {
            if minutes == 0 || minutes > crate::store::MAX_XRAY_CONN_MINUTES {
                return Err(AppError::conflict(format!(
                    "Xray 连接保留时间仅支持 1–{} 分钟",
                    crate::store::MAX_XRAY_CONN_MINUTES
                )));
            }
        }
        if let Some(raw) = patch.core_dir.as_deref() {
            if self.core.status().state != crate::core::CoreState::Stopped {
                return Err(AppError::conflict("请先停止核心，再修改核心目录"));
            }
            if raw.contains('\n') || raw.contains('\r') {
                return Err(AppError::bad_request("核心目录不能包含换行符"));
            }
        }
        if let Some(mode) = patch.mirror_mode.as_deref() {
            MirrorMode::from_code(mode)
                .ok_or_else(|| AppError::conflict("CDN 模式仅支持：mixed / direct / mirror"))?;
        }
        if let Some(dns) = patch.dns.as_ref() {
            crate::config::check_dns_for(self.core.core_kind(), dns)?;
            if dns.enabled {
                crate::config::normalize_dns_servers(&dns.domestic)?;
                crate::config::normalize_dns_servers(&dns.foreign)?;
            } else {
                if !dns.domestic.iter().all(|item| item.trim().is_empty()) {
                    crate::config::normalize_dns_servers(&dns.domestic)?;
                }
                if !dns.foreign.iter().all(|item| item.trim().is_empty()) {
                    crate::config::normalize_dns_servers(&dns.foreign)?;
                }
            }
        }
        if let Some(url) = patch.health_check_url.as_deref() {
            crate::config::normalize_health_check_url(url)?;
        }
        if patch.probe_samples.is_some()
            || patch.probe_concurrency.is_some()
            || patch.probe_timeout_ms.is_some()
        {
            let store = lock_store(&self.store);
            let settings = store.settings();
            let samples = patch.probe_samples.unwrap_or(settings.probe_samples);
            let concurrency = patch.probe_concurrency.unwrap_or(settings.probe_concurrency);
            let timeout_ms = patch.probe_timeout_ms.unwrap_or(settings.probe_timeout_ms);
            crate::store::validate_probe_settings(samples, concurrency, timeout_ms)?;
        }
        let refresh_lan = patch.lan_share.is_some();
        let mut messages = Vec::new();
        if let Some(mode) = patch.capture_mode.as_deref() {
            let mode = CaptureMode::parse(mode)?;
            let value = self.apply_capture_mode(mode).await?;
            if let Some(message) = value.get("message").and_then(Value::as_str) {
                messages.push(message.to_string());
            }
        }
        if let Some(mode) = patch.proxy_mode.as_deref() {
            let mode = ProxyMode::parse(mode)?;
            let value = self.apply_mode(mode).await?;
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
        if let Some(hours) = patch.subscription_refresh_hours {
            let value = self.set_subscription_refresh_hours(hours)?;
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
            let value = self.apply_core_dir(raw)?;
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
        if let Some(url) = patch.health_check_url.as_deref() {
            let value = self.set_health_check_url(url).await?;
            if let Some(message) = value.get("message").and_then(Value::as_str) {
                messages.push(message.to_string());
            }
        }
        if patch.probe_samples.is_some()
            || patch.probe_concurrency.is_some()
            || patch.probe_timeout_ms.is_some()
        {
            let value = self.set_probe_settings(ProbePatch {
                samples: patch.probe_samples,
                concurrency: patch.probe_concurrency,
                timeout_ms: patch.probe_timeout_ms,
            })?;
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
        drop(_guard);
        if refresh_lan {
            self.refresh_lan().await;
        }
        self.emit_state();
        Ok(json!({ "ok": true, "messages": messages, "config": self.config_snapshot() }))
    }

    pub fn validate_proxy_port(
        port: u16,
        web_port: Option<u16>,
        state: CoreState,
    ) -> AppResult<()> {
        crate::config::validate_port(port as u32, "监听端口")?;
        if state != CoreState::Stopped {
            return Err(AppError::conflict("请先停止核心，再修改监听端口"));
        }
        if Some(port) == web_port {
            return Err(AppError::conflict(format!(
                "监听端口 {port} 与 Web 端口相同，请使用其他端口"
            )));
        }
        if port == paths::default_controller_port() {
            return Err(AppError::conflict(format!(
                "监听端口 {port} 与核心控制端口相同，请使用其他端口"
            )));
        }
        Ok(())
    }

    pub fn set_mixed_port(&self, port: u16) -> AppResult<Value> {
        self.reload_store_if_changed();
        Self::validate_proxy_port(port, self.web_port, self.core.status().state)?;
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
        self.reload_store_if_changed();
        {
            let mut store = lock_store(&self.store);
            store.set_refresh_minutes(minutes)?;
        }
        let message = format!(
            "延迟检测周期已设置为 {}",
            crate::store::refresh_period_label(minutes)
        );
        self.emit_state();
        self.announce("success", &message);
        Ok(json!({ "ok": true, "refreshMinutes": minutes, "message": message }))
    }

    pub fn set_subscription_refresh_hours(&self, hours: u32) -> AppResult<Value> {
        self.reload_store_if_changed();
        {
            let mut store = lock_store(&self.store);
            store.set_subscription_refresh_hours(hours)?;
        }
        let label = crate::store::subscription_refresh_hours_label(hours);
        let message = if hours == 0 {
            "定时刷新已关闭".to_string()
        } else {
            format!("定时刷新已设置为 {label}")
        };
        self.emit_state();
        self.announce("success", &message);
        Ok(json!({
            "ok": true,
            "subscriptionRefreshHours": hours,
            "message": message,
        }))
    }

    pub fn set_xray_conn_minutes(&self, minutes: u32) -> AppResult<Value> {
        self.reload_store_if_changed();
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
        self.reload_store_if_changed();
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
        self.reload_store_if_changed();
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
        self.reload_store_if_changed();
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
        self.reload_store_if_changed();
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

    pub async fn set_health_check_url(&self, raw: &str) -> AppResult<Value> {
        self.ensure_service_active()?;
        self.reload_store_if_changed();
        let normalized = {
            let mut store = lock_store(&self.store);
            store.set_health_check_url(raw)?
        };
        let (level, reloaded, message) = match self.core.reload_mihomo_health_check_url().await {
            Ok(true) => (
                "success",
                true,
                "探测地址已保存，核心配置已重载".to_string(),
            ),
            Ok(false) => ("success", false, "探测地址已保存".to_string()),
            Err(error) => (
                "warning",
                false,
                format!(
                    "探测地址已保存；核心配置重载失败，请重启核心后生效：{}",
                    error.message
                ),
            ),
        };
        self.emit_state();
        self.announce(level, &message);
        Ok(json!({
            "ok": true,
            "healthCheckUrl": normalized,
            "reloaded": reloaded,
            "message": message,
        }))
    }

    pub fn set_probe_settings(&self, patch: ProbePatch) -> AppResult<Value> {
        self.reload_store_if_changed();
        let values = {
            let mut store = lock_store(&self.store);
            let settings = store.settings();
            let samples = patch.samples.unwrap_or(settings.probe_samples);
            let concurrency = patch.concurrency.unwrap_or(settings.probe_concurrency);
            let timeout_ms = patch.timeout_ms.unwrap_or(settings.probe_timeout_ms);
            store.set_probe_settings(samples, concurrency, timeout_ms)?;
            (samples, concurrency, timeout_ms)
        };
        let message = "延迟探测配置已保存";
        self.emit_state();
        self.announce("success", message);
        Ok(json!({
            "ok": true,
            "probeSamples": values.0,
            "probeConcurrency": values.1,
            "probeTimeoutMs": values.2,
            "message": message,
        }))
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
        self.ensure_service_active()?;
        self.reload_store_if_changed();
        let saved = {
            let mut store = lock_store(&self.store);
            let mut mirrors = store.settings().mirrors.clone();
            mirrors.push(url.trim().to_string());
            store.set_mirrors(&mirrors)?
        };
        let message = format!("已追加 CDN 镜像，当前共 {} 条", saved.len());
        self.emit_state();
        self.announce("success", &message);
        Ok(json!({ "ok": true, "mirrors": saved, "message": message }))
    }

    pub fn remove_mirror(&self, target: &str) -> AppResult<Value> {
        self.ensure_service_active()?;
        self.reload_store_if_changed();
        let (removed, saved) = {
            let mut store = lock_store(&self.store);
            let mut mirrors = store.settings().mirrors.clone();
            let Some(index) = Self::resolve_mirror_index(&mirrors, target) else {
                return Err(AppError::conflict(format!("未找到 CDN 镜像：{target}")));
            };
            let removed = mirrors.remove(index);
            let saved = store.set_mirrors(&mirrors)?;
            (removed, saved)
        };
        let message = format!("已删除 CDN 镜像：{removed}");
        self.emit_state();
        self.announce("success", &message);
        Ok(json!({ "ok": true, "removed": removed, "mirrors": saved, "message": message }))
    }

    pub fn set_mirror_mode(&self, raw: &str) -> AppResult<Value> {
        self.ensure_service_active()?;
        self.reload_store_if_changed();
        let mode = MirrorMode::from_code(raw)
            .ok_or_else(|| AppError::conflict("CDN 模式仅支持：mixed / direct / mirror"))?;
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
        self.ensure_service_active()?;
        self.reload_store_if_changed();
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
        self.ensure_service_active()?;
        let generation = self.core_generation.load(Ordering::SeqCst);
        let local_versions = async {
            let mut versions: HashMap<(CoreKind, std::path::PathBuf), Option<String>> =
                HashMap::new();
            let mut errors: Vec<String> = Vec::new();
            let mut failed_labels: Vec<String> = Vec::new();
            for kind in CoreKind::ALL {
                let path = self.core_path_for_kind(kind);
                let version = match path.as_ref() {
                    Some(path) => match crate::core::probe_version(kind, path).await {
                        Some(version) => Some(version),
                        None => {
                            errors.push(format!("{} 版本探测失败", kind.display_name()));
                            failed_labels.push(kind.label().to_string());
                            None
                        }
                    },
                    None => None,
                };
                if let Some(path) = path {
                    versions.insert((kind, path), version);
                }
            }
            (versions, errors, failed_labels)
        };
        let ((versions, mut errors, failed_labels), latest_results) = tokio::join!(
            local_versions,
            crate::install::refresh_latest_versions_detailed()
        );
        let mut failed_latest: Vec<String> = Vec::new();
        for (kind, result) in &latest_results {
            if let Err(error) = result {
                failed_latest.push(kind.label().to_string());
                errors.push(format!("{} 最新版本探测失败：{error}", kind.display_name()));
            }
        }
        if generation == self.core_generation.load(Ordering::SeqCst) {
            let mut guard = self
                .core_versions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = versions;
        }
        let cores = self.core_infos();
        self.send(ServiceEvent::Cores(cores.clone()));
        let updates: Vec<String> = cores
            .iter()
            .filter(|core| core.update_available)
            .map(|core| format!("{} {}", core.label, core.latest_version))
            .collect();
        let message =
            crate::install::check_updates_message(&updates, &failed_labels, &failed_latest);
        let level = if !errors.is_empty() {
            "warning"
        } else if updates.is_empty() {
            "info"
        } else {
            "success"
        };
        let error = if errors.is_empty() {
            serde_json::Value::Null
        } else {
            json!({ "message": message })
        };
        self.announce(level, &message);
        Ok(json!({
            "ok": errors.is_empty(),
            "error": error,
            "cores": cores,
            "errors": errors,
            "message": message,
            "level": level
        }))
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
        exited: Arc<AtomicBool>,
        pid_handle: Arc<AtomicU32>,
        install_lock: Option<install::InstallLock>,
    ) {
        let mut command = tokio::process::Command::new(exe);
        command
            .args(&args)
            .env("CORE_DIR", paths::effective_core_dir_env())
            .env(
                "MIHOMO_PATH",
                paths::effective_mihomo_path_env().unwrap_or_default(),
            )
            .env("CORE_MIRROR", &mirror_env)
            .env("CORE_MIRROR_MODE", &mirror_mode)
            .env("VPN_CC_PROGRESS", "1");
        if let Some(lock) = install_lock.as_ref() {
            for (key, value) in lock.child_env() {
                command.env(key, value);
            }
        }
        configure_download_command(&mut command);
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
                self.emit_state();
                return;
            }
        };
        let pid = child.id().unwrap_or(0);
        let process_start = daemon::process_start_key(pid);
        #[cfg(windows)]
        let download_job = assign_process_job(&child);
        #[cfg(windows)]
        if download_job.is_none() {
            let reason = "无法创建 Windows 下载进程组，已终止下载进程".to_string();
            terminate_download_tree_verified(pid, process_start.as_deref());
            self.finish_job(
                &id,
                "error",
                format!("{} 下载失败", target.label()),
                Some(reason.clone()),
            );
            self.announce("error", &format!("{} 下载失败：{reason}", target.label()));
            self.emit_state();
            return;
        }
        #[cfg(windows)]
        let _download_job = download_job;
        if let Ok(mut jobs) = self.jobs.lock() {
            if let Some(state) = jobs.iter_mut().find(|state| state.job.id == id) {
                state.pid.store(pid, Ordering::SeqCst);
                state.process_start = process_start.clone();
            }
        }
        if cancel.load(Ordering::SeqCst) {
            terminate_download_tree_verified(pid, process_start.as_deref());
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
        let mut status_result: Option<std::io::Result<std::process::ExitStatus>> = None;
        {
            let wait = child.wait();
            tokio::pin!(wait);
            let mut channel_open = true;
            while status_result.is_none() {
                tokio::select! {
                    message = receiver.recv(), if channel_open => {
                        match message {
                            Some(text) => {
                                self.apply_progress_text(&id, &text, &mut last_line, &mut last_progress);
                            }
                            None => channel_open = false,
                        }
                    }
                    result = &mut wait => {
                        status_result = Some(result);
                    }
                }
            }
        }
        exited.store(true, Ordering::SeqCst);
        pid_handle.store(0, Ordering::SeqCst);
        #[cfg(windows)]
        drop(_download_job);
        #[cfg(not(windows))]
        terminate_download_tree_verified(pid, process_start.as_deref());
        let _ = tokio::time::timeout(Duration::from_millis(800), async {
            while let Some(text) = receiver.recv().await {
                self.apply_progress_text(&id, &text, &mut last_line, &mut last_progress);
            }
        })
        .await;
        for pump in pumps {
            pump.abort();
        }
        let status = match status_result {
            Some(result) => result,
            None => child.wait().await,
        };
        let label = target.label();
        match status {
            Ok(status) if status.success() => {
                let message = match target {
                    DownloadTarget::Core(_) => format!("{label} 安装完成"),
                    DownloadTarget::Geo => "Geo 数据下载完成".to_string(),
                };
                if matches!(target, DownloadTarget::Geo) {
                    if let Some(warning) = self.restart_after_geo().await {
                        self.announce("warning", &warning);
                    }
                }
                self.finish_job(&id, "done", message.clone(), None);
                self.announce("success", &message);
            }
            _ if cancellation_wins(
                status.as_ref().is_ok_and(|status| status.success()),
                cancel.load(Ordering::SeqCst),
            ) =>
            {
                self.finish_job(&id, "cancelled", format!("已取消：{label}"), None);
                self.announce("info", &format!("已取消下载：{label}"));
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
        self.emit_state();
        if matches!(target, DownloadTarget::Core(_)) {
            self.refresh_core_versions().await;
        }
        self.emit_nodes().await;
    }

    fn apply_progress_text(
        &self,
        id: &str,
        text: &str,
        last_line: &mut String,
        last_progress: &mut (Option<u8>, Option<String>, String),
    ) {
        let (percent, speed, segment) = parse_progress_chunk(text);
        if !segment.is_empty() {
            *last_line = segment.clone();
        }
        let changed = percent != last_progress.0
            || speed != last_progress.1
            || (!segment.is_empty() && segment != last_progress.2);
        if changed {
            *last_progress = (percent, speed.clone(), segment.clone());
            self.update_job_progress(
                id,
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
            jobs.iter_mut()
                .find(|state| state.job.id == id)
                .and_then(|state| {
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

    fn finish_job(&self, id: &str, status: &str, message: String, error: Option<String>) {
        let updated = {
            let mut jobs = self
                .jobs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            jobs.iter_mut()
                .find(|state| state.job.id == id)
                .map(|state| {
                    state.job.status = status.to_string();
                    state.job.message = message;
                    state.job.error = error;
                    state.job.finished_at = Some(crate::store::now_iso());
                    if status != "running" {
                        state.job.speed = None;
                    }
                    if status == "done" && state.job.target.eq_ignore_ascii_case("geo") {
                        state.job.percent = Some(100);
                    }
                    (state.job.clone(), state.done.clone())
                })
        };
        if let Some((job, done)) = updated {
            self.send(ServiceEvent::Job(job));
            done.notify_waiters();
        }
    }

    fn collect_download_jobs_for_exit_cleanup(&self) -> Vec<DownloadCleanupJob> {
        let mut jobs = self
            .jobs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        jobs.iter_mut()
            .filter_map(|state| {
                let pid = state.pid.load(Ordering::SeqCst);
                let alive = download_process_alive(pid, state.process_start.as_deref());
                if state.job.status != "running" && !alive {
                    return None;
                }
                state.cancel.store(true, Ordering::SeqCst);
                Some(DownloadCleanupJob {
                    id: state.job.id.clone(),
                    waitable: state.job.status == "running" && !state.task_aborted,
                    pid,
                    process_start: state.process_start.clone(),
                    done: state.done.clone(),
                })
            })
            .collect()
    }

    async fn cleanup_download_job_for_exit(&self, job: DownloadCleanupJob) -> AppResult<()> {
        if job.waitable {
            let notified = job.done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let running = self
                .jobs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .iter()
                .any(|state| state.job.id == job.id && state.job.status == "running");
            if running && tokio::time::timeout(Duration::from_secs(6), notified).await.is_err() {
                let handle = {
                    let mut jobs = self
                        .jobs
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    jobs.iter_mut()
                        .find(|state| state.job.id == job.id)
                        .and_then(|state| {
                            state.task_aborted = true;
                            state.task.take()
                        })
                };
                if let Some(handle) = handle {
                    handle.abort();
                    let _ = handle.await;
                }
            }
        }
        let (pid, process_start, status_running) = {
            let jobs = self
                .jobs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match jobs.iter().find(|state| state.job.id == job.id) {
                Some(state) => (
                    state.pid.load(Ordering::SeqCst),
                    state.process_start.clone(),
                    state.job.status == "running",
                ),
                None => (0, None, false),
            }
        };
        let mut gone = pid == 0 || !download_process_alive(pid, process_start.as_deref());
        for _ in 0..20 {
            if gone {
                break;
            }
            terminate_download_tree_verified(pid, process_start.as_deref());
            tokio::time::sleep(Duration::from_millis(100)).await;
            gone = !download_process_alive(pid, process_start.as_deref());
        }
        if !gone {
            return Err(AppError::internal(format!(
                "下载任务 {} 的进程未能停止，无法退出 Web 服务",
                job.id
            )));
        }
        {
            let mut jobs = self
                .jobs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(state) = jobs.iter_mut().find(|state| state.job.id == job.id) {
                state.pid.store(0, Ordering::SeqCst);
                state.process_start = None;
            }
        }
        if status_running {
            self.finish_job(
                &job.id,
                "cancelled",
                "下载任务已取消".to_string(),
                None,
            );
        }
        Ok(())
    }

    pub async fn cancel_and_wait_download_jobs(&self) -> AppResult<()> {
        if geo::cancel_prepare() && !geo::wait_prepare_idle(Duration::from_secs(10)).await {
            return Err(AppError::internal(
                "Geo 数据下载未能在规定时间内停止，无法退出 Web 服务",
            ));
        }
        let pending = self.collect_download_jobs_for_exit_cleanup();
        for job in &pending {
            if job.pid != 0 {
                terminate_download_tree_verified(job.pid, job.process_start.as_deref());
            }
        }
        for job in pending {
            self.cleanup_download_job_for_exit(job).await?;
        }
        if self.has_running_download_jobs() {
            return Err(AppError::internal(DOWNLOAD_JOBS_PENDING_MESSAGE));
        }
        Ok(())
    }

    pub fn cancel_job(&self, id: &str) -> AppResult<Job> {
        let (job, cancel, pid, process_start) = {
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
            if state.exited.load(Ordering::SeqCst) {
                return Err(AppError::conflict("下载进程已结束，任务正在结案"));
            }
            state.cancel.store(true, Ordering::SeqCst);
            (
                state.job.clone(),
                state.cancel.clone(),
                state.pid.load(Ordering::SeqCst),
                state.process_start.clone(),
            )
        };
        if job.target.eq_ignore_ascii_case("geo") {
            geo::cancel_prepare();
            self.cancel_external_download_markers(DownloadTarget::Geo);
        }
        if pid != 0 {
            terminate_download_tree_verified(pid, process_start.as_deref());
        }
        let _ = cancel;
        self.announce("info", &format!("正在取消下载：{}", job.label));
        Ok(job)
    }

    pub fn cancel_download(&self, target: &str) -> AppResult<Job> {
        let download_target = DownloadTarget::parse(target)?;
        let target_code = download_target.target_code();
        let local_job = {
            let jobs = self
                .jobs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            jobs.iter()
                .find(|state| state.job.status == "running" && state.job.target == target_code)
                .map(|state| state.job.id.clone())
        };
        if let Some(id) = local_job {
            return self.cancel_job(&id);
        }
        let background_cancelled = matches!(download_target, DownloadTarget::Geo)
            && geo::cancel_prepare();
        let cancelled = self.cancel_external_download_markers(download_target);
        if !cancelled && !background_cancelled {
            return Err(AppError::conflict(format!(
                "{} 当前没有正在进行的下载任务",
                download_target.label()
            )));
        }
        self.announce("info", &format!("正在取消下载：{}", download_target.label()));
        self.emit_state();
        Ok(synthetic_download_job(
            download_target,
            "cancelled",
            format!("已取消下载：{}", download_target.label()),
        ))
    }

    async fn cancel_target_download_job(&self, target_code: &str) -> bool {
        if target_code.eq_ignore_ascii_case("geo") {
            geo::cancel_prepare();
        }
        let pending = {
            let mut jobs = self
                .jobs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            jobs.iter_mut()
                .find(|state| state.job.status == "running" && state.job.target == target_code)
                .map(|state| {
                    state.cancel.store(true, Ordering::SeqCst);
                    (
                        state.job.id.clone(),
                        state.pid.load(Ordering::SeqCst),
                        state.process_start.clone(),
                        state.done.clone(),
                    )
                })
        };
        let Some((id, pid, process_start, done)) = pending else {
            return false;
        };
        if pid != 0 {
            terminate_download_tree_verified(pid, process_start.as_deref());
        }
        let notified = done.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let running = self
            .jobs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .any(|state| state.job.id == id && state.job.status == "running");
        if running {
            let _ = tokio::time::timeout(Duration::from_secs(6), notified).await;
        }
        true
    }

    pub async fn restart_download_job(self: &Arc<Self>, target: &str) -> AppResult<Job> {
        self.ensure_service_active()?;
        let download_target = DownloadTarget::parse(target)?;
        let target_code = download_target.target_code();
        if matches!(download_target, DownloadTarget::Geo) {
            geo::cancel_prepare();
            geo::wait_prepare_idle(Duration::from_secs(2)).await;
        }
        self.ensure_service_active()?;
        self.cancel_target_download_job(&target_code).await;
        let owners = self.cancel_external_marker_owners(download_target);
        for owner in owners.into_iter().flatten() {
            wait_external_owner_exit(&owner).await;
        }
        self.ensure_service_active()?;
        let job = self.start_download_job(target, true).await?;
        self.announce(
            "info",
            &format!("正在重新下载：{}", download_target.label()),
        );
        Ok(job)
    }

    fn cancel_external_download_markers(&self, target: DownloadTarget) -> bool {
        let markers = self.external_download_markers(target);
        let mut cancelled = false;
        for marker in markers {
            if marker.exists() {
                cancelled = true;
                asset::cancel_download_marker(&marker);
            }
        }
        cancelled
    }

    fn cancel_external_marker_owners(
        &self,
        target: DownloadTarget,
    ) -> Vec<Option<asset::DownloadMarkerOwner>> {
        self.external_download_markers(target)
            .into_iter()
            .filter_map(|marker| {
                if marker.exists() {
                    Some(asset::cancel_download_marker(&marker))
                } else {
                    None
                }
            })
            .collect()
    }

    fn external_download_markers(&self, target: DownloadTarget) -> Vec<std::path::PathBuf> {
        match target {
            DownloadTarget::Core(kind) => {
                let path = self.core.core_file_target(kind);
                vec![asset::core_download_marker(&path)]
            }
            DownloadTarget::Geo => {
                let runtime_dir = paths::runtime_dir();
                geo::FILES
                    .iter()
                    .map(|file| asset::geo_download_marker(&runtime_dir, file))
                    .collect()
            }
        }
    }
}

fn synthetic_download_job(target: DownloadTarget, status: &str, message: String) -> Job {
    Job {
        id: format!("target-{}-{status}", target.target_code()),
        kind: match target {
            DownloadTarget::Core(_) => "install".to_string(),
            DownloadTarget::Geo => "geo".to_string(),
        },
        target: target.target_code(),
        label: target.label(),
        status: status.to_string(),
        percent: None,
        speed: None,
        message,
        error: None,
        started_at: crate::store::now_iso(),
        finished_at: Some(crate::store::now_iso()),
    }
}

async fn wait_external_owner_exit(owner: &asset::DownloadMarkerOwner) {
    if owner.pid == 0 || owner.pid == std::process::id() {
        return;
    }
    for _ in 0..40 {
        let alive = match owner.process_start.as_deref() {
            Some(expected) if !expected.is_empty() => {
                crate::daemon::process_start_key(owner.pid).as_deref() == Some(expected)
            }
            _ => crate::system_proxy::process_is_running(owner.pid),
        };
        if !alive {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn core_install_job_lock_error(error: AppError) -> AppError {
    if error.code == 409 {
        AppError::conflict("核心正在安装或更新，请等待当前安装任务完成")
    } else {
        error
    }
}

fn core_install_lock_error(error: AppError) -> AppError {
    if error.code == 409 {
        AppError::conflict("核心正在安装或更新，请等待下载任务完成后再修改核心类型或目录")
    } else {
        error
    }
}

fn core_config_change_blocked_message(
    local_installing: bool,
    external_installing: bool,
) -> Option<&'static str> {
    (local_installing || external_installing)
        .then(|| "核心正在安装或更新，请等待下载任务完成后再修改核心类型或目录")
}

fn cancellation_wins(success: bool, cancelled: bool) -> bool {
    !success && cancelled
}

fn env_reload_allowed(state: crate::core::CoreState, transitioning: bool) -> bool {
    !transitioning && state == crate::core::CoreState::Stopped
}

fn proxy_restore_failed(last_error: &str, proxy_enabled: bool) -> bool {
    proxy_enabled
        || last_error.contains("系统代理还原失败")
        || last_error.contains("系统代理未能确认已还原")
}

fn download_process_alive(pid: u32, expected_start: Option<&str>) -> bool {
    crate::platform::process::process_tree_alive(pid, expected_start)
}

const DOWNLOAD_JOBS_PENDING_MESSAGE: &str = "仍有下载任务未结束，无法退出 Web 服务";
const CORE_NOT_STOPPED_MESSAGE: &str = "核心进程尚未停止，无法退出 Web 服务";
const SYSTEM_PROXY_NOT_RESTORED_MESSAGE: &str =
    "系统代理尚未确认还原，无法退出 Web 服务；请手动检查系统代理设置";

fn parse_stop_core_result(core: &Value, has_live_core: bool) -> StopCoreCheck {
    let message = core
        .get("message")
        .and_then(|item| item.as_str())
        .unwrap_or("核心停止未完成")
        .to_string();
    let core_stopped = core
        .get("coreStopped")
        .and_then(|item| item.as_bool())
        .unwrap_or_else(|| !has_live_core);
    let proxy_restored = core
        .get("proxyRestored")
        .and_then(|item| item.as_bool())
        .unwrap_or(false);
    let warning = core
        .get("warning")
        .and_then(|item| item.as_str())
        .map(str::to_string);
    StopCoreCheck {
        message,
        core_stopped,
        proxy_restored,
        ok: core.get("ok").and_then(|item| item.as_bool()) == Some(true),
        warning,
    }
}



fn geo_restart_needed(mode: ProxyMode, state: crate::core::CoreState) -> bool {
    mode == ProxyMode::Rule && state == crate::core::CoreState::Running
}

fn logs_signature(logs: &[LogEntry]) -> String {
    format!(
        "{}:{}",
        logs.len(),
        logs.first()
            .map(|entry| format!("{}{}", entry.timestamp, entry.message))
            .unwrap_or_default()
    )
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
    pub async fn upload_core(
        &self,
        raw_target: &str,
        files: &[install::UploadFile],
    ) -> AppResult<Value> {
        self.ensure_service_active()?;
        let kind = CoreKind::from_label(raw_target)
            .ok_or_else(|| AppError::bad_request("上传目标仅支持：mihomo / xray / sing-box"))?;
        self.reload_store_if_changed();
        let target = DownloadTarget::Core(kind);
        let _row_guard = self.row_lock(target).lock_owned().await;
        self.ensure_service_active()?;
        if self.core.core_kind() == kind {
            let status = self.core.status();
            if status.running || status.busy || status.state != CoreState::Stopped {
                return Err(AppError::conflict(
                    "当前核心正在使用，请先停止核心后再上传替换",
                ));
            }
        }
        if self.running_job_for(kind.label()) {
            self.cancel_target_download_job(&target.target_code()).await;
        }
        let outcome = install::import_core_files(kind, files).await?;
        self.core_generation.fetch_add(1, Ordering::SeqCst);
        let path = self
            .core_path_for_kind(kind)
            .unwrap_or_else(|| install::target_path(kind));
        if let Ok(mut versions) = self.core_versions.lock() {
            versions.retain(|(existing_kind, _), _| *existing_kind != kind);
            versions.insert((kind, path.clone()), Some(outcome.version.clone()));
        }
        let message = format!(
            "{} 上传替换完成（版本 {}），临时文件已清理；启动核心后生效",
            kind.label(),
            outcome.version
        );
        self.emit_state();
        self.announce("success", &message);
        Ok(json!({
            "ok": true,
            "target": kind.label(),
            "message": message,
            "version": outcome.version,
            "bytes": outcome.bytes,
            "sha256": outcome.digest,
            "path": path.display().to_string(),
        }))
    }

    pub async fn upload_geo(&self, files: &[install::UploadFile]) -> AppResult<Value> {
        self.ensure_service_active()?;
        self.reload_store_if_changed();
        let target = DownloadTarget::Geo;
        let _row_guard = self.row_lock(target).lock_owned().await;
        self.ensure_service_active()?;
        let status = self.core.status();
        if status.running || status.busy || status.state != CoreState::Stopped {
            return Err(AppError::conflict(
                "Geo 数据正在使用，请先停止核心后再上传替换",
            ));
        }
        if self.running_job_for("geo") {
            self.cancel_target_download_job(&target.target_code()).await;
        }
        let runtime_dir = paths::runtime_dir();
        let outcome = geo::import_local(&runtime_dir, files).await?;
        let mut message = outcome.message.clone();
        if !outcome.installed.is_empty() {
            message.push_str("；启动核心后生效");
        }
        let level = if !outcome.warnings.is_empty()
            || (!outcome.installed.is_empty() && !outcome.unchanged.is_empty())
        {
            "warning"
        } else if outcome.installed.is_empty() {
            "info"
        } else {
            "success"
        };
        self.emit_state();
        self.announce(level, &message);
        Ok(json!({
            "ok": true,
            "message": message,
            "level": level,
            "installed": outcome.installed,
            "unchanged": outcome.unchanged,
            "warnings": outcome.warnings,
        }))
    }

    pub async fn start_download_job(self: &Arc<Self>, target: &str, force: bool) -> AppResult<Job> {
        self.ensure_service_active()?;
        let download_target = DownloadTarget::parse(target)?;
        self.reload_store_if_changed();
        let _row_guard = self.row_lock(download_target).lock_owned().await;
        self.ensure_service_active()?;
        if let DownloadTarget::Core(kind) = download_target {
            if self.core.core_kind() == kind {
                let status = self.core.status();
                if status.running || status.busy || status.state != crate::core::CoreState::Stopped
                {
                    return Err(AppError::conflict(
                        "请先停止当前核心，再安装、更新或重装该核心",
                    ));
                }
            }
        }
        let target_code = download_target.target_code();
        let local_job_running = {
            let jobs = self
                .jobs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            jobs.iter()
                .any(|state| state.job.status == "running" && state.job.target == target_code)
        };
        if local_job_running {
            return Err(AppError::conflict(format!(
                "{} 已有下载任务进行中",
                download_target.label()
            )));
        }
        let install_lock = match download_target {
            DownloadTarget::Core(kind) => Some(
                install::acquire_core_install_lock(kind)
                    .map_err(core_install_job_lock_error)?,
            ),
            DownloadTarget::Geo => None,
        };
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
        let exited = Arc::new(AtomicBool::new(false));
        let pid = Arc::new(AtomicU32::new(0));
        let done = Arc::new(Notify::new());
        {
            let mut jobs = self
                .jobs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if jobs
                .iter()
                .any(|state| state.job.status == "running" && state.job.target == target_code)
            {
                return Err(AppError::conflict(format!(
                    "{} 已有下载任务进行中",
                    job.label
                )));
            }
            if jobs.len() >= 20 {
                if let Some(index) = jobs.iter().position(|state| state.job.status != "running") {
                    jobs.remove(index);
                }
            }
            jobs.push(JobState {
                job: job.clone(),
                cancel: cancel.clone(),
                exited: exited.clone(),
                pid: pid.clone(),
                process_start: None,
                done: done.clone(),
                task: None,
                task_aborted: false,
            });
        }
        self.send(ServiceEvent::Job(job.clone()));
        self.emit_state();
        let service = self.clone();
        let job_done = done.clone();
        let job_id = id.clone();
        let handle = tokio::spawn(async move {
            service
                .run_download_job(
                    job_id,
                    download_target,
                    exe,
                    args,
                    mirror_env,
                    mirror_mode,
                    cancel,
                    exited,
                    pid,
                    install_lock,
                )
                .await;
            job_done.notify_one();
        });
        if let Ok(mut jobs) = self.jobs.lock() {
            if let Some(state) = jobs.iter_mut().find(|state| state.job.id == id) {
                state.task = Some(handle);
            }
        }
        Ok(job)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_port_validation_rejects_reserved_and_duplicate_ports() {
        assert!(
            ControlService::validate_proxy_port(18080, Some(18081), CoreState::Stopped).is_ok()
        );
        let error = ControlService::validate_proxy_port(18081, Some(18081), CoreState::Stopped)
            .expect_err("Web 端口冲突");
        assert_eq!(error.code, 409);
        assert!(error.message.contains("Web 端口"));
        let error = ControlService::validate_proxy_port(
            paths::default_controller_port(),
            Some(18081),
            CoreState::Stopped,
        )
        .expect_err("控制端口冲突");
        assert_eq!(error.code, 409);
        assert!(error.message.contains("控制端口"));
        assert!(
            ControlService::validate_proxy_port(18080, Some(18081), CoreState::Running).is_err()
        );
        assert!(ControlService::validate_proxy_port(0, Some(18081), CoreState::Stopped).is_err());
    }

    #[test]
    fn core_install_job_lock_conflicts_are_actionable() {
        let error = core_install_job_lock_error(AppError::conflict("锁已被占用"));
        assert_eq!(error.code, 409);
        assert!(error.message.contains("等待当前安装任务完成"));

        let error = core_install_job_lock_error(AppError::internal("锁文件写入失败"));
        assert_eq!(error.code, 500);
        assert_eq!(error.message, "锁文件写入失败");
    }

    #[test]
    fn core_install_lock_errors_keep_conflict_semantics() {
        let error = core_install_lock_error(AppError::conflict("锁已被占用"));
        assert_eq!(error.code, 409);
        assert!(error.message.contains("正在安装或更新"));

        let error = core_install_lock_error(AppError::internal("锁文件写入失败"));
        assert_eq!(error.code, 500);
        assert_eq!(error.message, "锁文件写入失败");
    }

    #[test]
    fn core_config_changes_are_blocked_by_local_or_external_installs() {
        assert!(core_config_change_blocked_message(true, false).is_some());
        assert!(core_config_change_blocked_message(false, true).is_some());
        assert!(core_config_change_blocked_message(false, false).is_none());
    }

    #[test]
    fn env_reload_requires_stopped_non_transitioning_core() {
        use crate::core::CoreState;

        assert!(env_reload_allowed(CoreState::Stopped, false));
        assert!(!env_reload_allowed(CoreState::Running, false));
        assert!(!env_reload_allowed(CoreState::Starting, false));
        assert!(!env_reload_allowed(CoreState::Stopping, false));
        assert!(!env_reload_allowed(CoreState::Stopped, true));
    }

    #[test]
    fn successful_download_is_not_overridden_by_late_cancel() {
        assert!(!cancellation_wins(true, true));
        assert!(cancellation_wins(false, true));
        assert!(!cancellation_wins(false, false));
    }

    #[test]
    fn proxy_restore_failure_is_distinct_from_stopped_core() {
        assert!(proxy_restore_failed("系统代理还原失败：拒绝访问", false));
        assert!(proxy_restore_failed("", true));
        assert!(!proxy_restore_failed("核心已停止", false));
    }

    #[test]
    fn geo_dto_exposes_asset_status_and_files() {
        let dto = GeoDto {
            dir: "/runtime".to_string(),
            status: AssetStatus::Invalid,
            status_label: AssetStatus::Invalid.label().to_string(),
            files: vec![GeoFileDto {
                name: geo::GEOIP_FILE.to_string(),
                status: AssetStatus::NotReady,
                status_label: AssetStatus::NotReady.label().to_string(),
                bytes: 0,
            }],
            hint: Some("Geo 数据未就绪".to_string()),
        };
        let value = serde_json::to_value(dto).expect("序列化 Geo 状态");
        assert_eq!(value["status"], "invalid");
        assert_eq!(value["statusLabel"], "校验失败");
        assert_eq!(value["files"][0]["name"], geo::GEOIP_FILE);
        assert_eq!(value["files"][0]["status"], "not_ready");
        assert_eq!(value["files"][0]["statusLabel"], "未就绪");
        assert!(value.get("geosite").is_none());
        assert!(value.get("ready").is_none());
    }

    #[test]
    fn geo_auto_restart_requires_running_rule_core() {
        use crate::core::CoreState;

        assert!(geo_restart_needed(ProxyMode::Rule, CoreState::Running));
        assert!(!geo_restart_needed(ProxyMode::Rule, CoreState::Stopped));
        assert!(!geo_restart_needed(ProxyMode::Global, CoreState::Running));
        assert!(!geo_restart_needed(ProxyMode::Rule, CoreState::Starting));
    }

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
