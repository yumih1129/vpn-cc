use crate::tui::{cursor, layout};

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ratatui::crossterm::event::{self, Event, KeyEvent, KeyEventKind};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

use crate::tui::app::{
    background_bootstrap, background_check_updates, background_detect_platform, background_geo,
    background_probe_mirrors, background_probe_version, background_refresh_all_subscriptions,
    App, BackgroundFuture, BackgroundResult, CommandOutcome, InstallProgress, InstallTarget,
    ToastLevel, View, MAX_LOG_LINES,
};
use crate::config::PublicNode;
use crate::core::{
    geo, ConnectionSummary, Connections, CoreEvent, CoreState, DelayHistorySnapshot, DelayRange,
    LogEntry, MihomoCore,
};
use crate::error::{AppError, AppResult};
use crate::paths;
use crate::store::{lock_store, Store};

const MIN_FRAME_INTERVAL: Duration = Duration::from_millis(80);
const LOG_BATCH_INTERVAL: Duration = Duration::from_millis(200);
const UI_EVENT_QUEUE_CAPACITY: usize = 1024;

enum UiEvent {
    Key(KeyEvent),
    Resize,
    Core(CoreEvent),
    Logs(Vec<LogEntry>),
    Conns(Connections),
    ConnsSummary(ConnectionSummary),
    Nodes(Vec<PublicNode>),
    DelayHistory {
        name: String,
        range: DelayRange,
        snapshot: Option<DelayHistorySnapshot>,
    },
    Lan(crate::lan::LanSnapshot),
    Background(u64, BackgroundResult),
    Install(u64, InstallProgress),
    InstallDone(u64, BackgroundResult),
}

fn parse_progress(target: InstallTarget, text: &str) -> InstallProgress {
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
    InstallProgress {
        target,
        percent,
        speed: parse_speed(&segment),
    }
}

fn parse_speed(segment: &str) -> Option<String> {
    let tokens: Vec<&str> = segment.split_whitespace().collect();
    let index = tokens.iter().position(|token| token.ends_with("/s"))?;
    let value = index.checked_sub(1).and_then(|prev| tokens.get(prev))?;
    if !value.chars().any(|ch| ch.is_ascii_digit()) {
        return None;
    }
    Some(format!("{value} {}", tokens[index]))
}

fn concise_install_error(raw: &str) -> String {
    let mut text = raw.trim();
    loop {
        let before = text;
        for prefix in ["错误：", "部分核心安装失败：", "[core] "] {
            if let Some(rest) = text.strip_prefix(prefix) {
                text = rest.trim();
            }
        }
        for label in ["mihomo", "xray", "sing-box", "Geo 数据"] {
            if let Some(rest) = text.strip_prefix(label) {
                if let Some(rest) = rest.strip_prefix('：').or_else(|| rest.strip_prefix(' ')) {
                    text = rest.trim();
                }
            }
            let bracketed = format!("[{label}] ");
            if let Some(rest) = text.strip_prefix(bracketed.as_str()) {
                text = rest.trim();
            }
        }
        if let Some(rest) = text.strip_prefix("线路 ") {
            if let Some((_, tail)) = rest.split_once(' ') {
                text = tail.trim();
            }
        }
        for prefix in ["安装失败：", "下载失败："] {
            if let Some(rest) = text.strip_prefix(prefix) {
                text = rest.trim();
            }
        }
        if text == before {
            break;
        }
    }
    let mut cleaned: String = text.chars().take(16).collect();
    if text.chars().count() > 16 {
        cleaned.push('…');
    }
    cleaned
}

fn install_outcome(
    success: bool,
    cancelled: bool,
    detail: String,
    exit_code: Option<i32>,
) -> Result<(), String> {
    if success {
        Ok(())
    } else if cancelled {
        Err("已取消".to_string())
    } else if detail.is_empty() {
        Err(format!("子命令退出码 {}", exit_code.unwrap_or(-1)))
    } else {
        Err(detail)
    }
}

async fn pump_install<R>(
    mut reader: R,
    target: InstallTarget,
    generation: u64,
    sender: mpsc::Sender<UiEvent>,
    last_line: Arc<Mutex<String>>,
) where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut buffer = [0u8; 4096];
    loop {
        match reader.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                let text = String::from_utf8_lossy(&buffer[..read]).to_string();
                let detail = text
                    .split(['\r', '\n'])
                    .rev()
                    .find(|part| !part.trim().is_empty())
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                if !detail.is_empty() && !detail.contains('%') {
                    if let Ok(mut slot) = last_line.lock() {
                        *slot = detail;
                    }
                }
                let progress = parse_progress(target, &text);
                if progress.percent.is_some() {
                    let _ = sender
                        .try_send(UiEvent::Install(generation, progress));
                }
            }
        }
    }
}

#[derive(Default)]
struct InstallControl {
    pid: AtomicU32,
    process_start: Mutex<Option<String>>,
    cancelled: AtomicBool,
    exited: AtomicBool,
}

static INSTALL_CONTROLS: Mutex<Vec<(InstallTarget, Arc<InstallControl>)>> =
    Mutex::new(Vec::new());

fn terminate_pid(pid: u32, expected_start: Option<&str>) {
    crate::service::terminate_download_tree_verified(pid, expected_start);
}

fn register_install_control(
    target: InstallTarget,
    control: Arc<InstallControl>,
) -> Result<(), Arc<InstallControl>> {
    let mut controls = INSTALL_CONTROLS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some((_, existing)) = controls.iter().find(|(item, _)| *item == target) {
        if !existing.exited.load(Ordering::SeqCst) {
            return Err(control);
        }
    }
    controls.retain(|(item, _)| *item != target);
    controls.push((target, control));
    Ok(())
}

fn unregister_install_control(target: InstallTarget, control: &Arc<InstallControl>) {
    let mut controls = INSTALL_CONTROLS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    controls.retain(|(item, existing)| {
        *item != target || !Arc::ptr_eq(existing, control)
    });
}

pub fn cancel_install(target: InstallTarget) -> bool {
    let control = {
        let controls = INSTALL_CONTROLS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        controls
            .iter()
            .find(|(item, _)| *item == target)
            .map(|(_, control)| control.clone())
    };
    let Some(control) = control else {
        return false;
    };
    if control.exited.load(Ordering::SeqCst) {
        return false;
    }
    let pid = control.pid.swap(0, Ordering::SeqCst);
    if pid == 0 {
        return false;
    }
    control.cancelled.store(true, Ordering::SeqCst);
    let expected_start = control
        .process_start
        .lock()
        .ok()
        .and_then(|start| start.clone());
    terminate_pid(pid, expected_start.as_deref());
    true
}

fn cancel_all_installs() {
    let targets: Vec<InstallTarget> = INSTALL_CONTROLS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .map(|(target, _)| *target)
        .collect();
    for target in targets {
        cancel_install(target);
    }
}

fn acquire_install_guard(
    target: InstallTarget,
) -> Result<Option<crate::install::InstallLock>, String> {
    match target {
        InstallTarget::Core(kind) => crate::install::acquire_core_install_lock(kind)
            .map(Some)
            .map_err(|error| install_lock_error_message(&error)),
        InstallTarget::Geo => Ok(None),
    }
}

fn install_lock_error_message(error: &crate::error::AppError) -> String {
    if error.code == 409 {
        "核心正在安装或更新，请等待当前安装任务完成".to_string()
    } else {
        error.message.clone()
    }
}

fn spawn_install(
    target: InstallTarget,
    generation: u64,
    mirror_env: String,
    mirror_mode: String,
    sender: &mpsc::Sender<UiEvent>,
) {
    let sender = sender.clone();
    let control = Arc::new(InstallControl::default());
    if register_install_control(target, control.clone()).is_err() {
        let result = BackgroundResult {
            level: ToastLevel::Error,
            message: format!("{} 已有下载任务进行中", target.label()),
            refresh: true,
            settings_saved: false,
            subscription_refresh_failed: false,
            install_failed: Some((target, "已有下载任务进行中".to_string())),
            core_version: None,
            platform_info: None,
            mirror_probe: None,
            install_done: Some(target),
            update_versions: None,
            rules_saved: false,
            core_kind_changed: false,
            rule_test: None,
        };
        let _ = sender.try_send(UiEvent::InstallDone(generation, result));
        return;
    }
    tokio::spawn(async move {
        let outcome: Result<(), String> = async {
            let exe =
                std::env::current_exe().map_err(|error| format!("无法定位运行文件：{error}"))?;
            let install_lock = acquire_install_guard(target)?;
            let mut command = tokio::process::Command::new(exe);
            command
                .args(target.command_args())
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
            crate::service::configure_download_command(&mut command);
            let mut child = command
                .spawn()
                .map_err(|error| format!("无法启动下载进程：{error}"))?;
            let pid = child.id().unwrap_or(0);
            let process_start = crate::daemon::process_start_key(pid);
            if let Ok(mut slot) = control.process_start.lock() {
                *slot = process_start.clone();
            }
            #[cfg(windows)]
            let download_job = crate::service::assign_process_job(&child);
            #[cfg(windows)]
            if download_job.is_none() {
                crate::service::terminate_download_tree_verified(pid, process_start.as_deref());
                return Err("无法创建 Windows 下载进程组，已终止下载进程".to_string());
            }
            #[cfg(windows)]
            let _download_job = download_job;
            control.pid.store(pid, Ordering::SeqCst);
            if control.cancelled.load(Ordering::SeqCst) {
                crate::service::terminate_download_tree_verified(pid, process_start.as_deref());
            }
            let stdout = child.stdout.take();
            let stderr = child.stderr.take();
            let last_line = Arc::new(Mutex::new(String::new()));
            let mut pumps = Vec::new();
            if let Some(stdout) = stdout {
                pumps.push(tokio::spawn(pump_install(
                    stdout,
                    target,
                    generation,
                    sender.clone(),
                    last_line.clone(),
                )));
            }
            if let Some(stderr) = stderr {
                pumps.push(tokio::spawn(pump_install(
                    stderr,
                    target,
                    generation,
                    sender.clone(),
                    last_line.clone(),
                )));
            }
            let status = match child.wait().await {
                Ok(status) => status,
                Err(error) => {
                    control.exited.store(true, Ordering::SeqCst);
                    crate::service::terminate_download_tree_verified(pid, process_start.as_deref());
                    if pid != 0 {
                        let _ = control.pid.compare_exchange(
                            pid,
                            0,
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        );
                    }
                    return Err(format!("等待下载进程失败：{error}"));
                }
            };
            control.exited.store(true, Ordering::SeqCst);
            if pid != 0 {
                let _ =
                    control.pid.compare_exchange(pid, 0, Ordering::SeqCst, Ordering::SeqCst);
            }
            #[cfg(windows)]
            drop(_download_job);
            #[cfg(not(windows))]
            crate::service::terminate_download_tree_verified(pid, process_start.as_deref());
            let _ = tokio::time::timeout(Duration::from_millis(800), async {
                for pump in &mut pumps {
                    let _ = pump.await;
                }
            })
            .await;
            for pump in pumps {
                pump.abort();
            }
            install_outcome(
                status.success(),
                control.cancelled.load(Ordering::SeqCst),
                last_line
                    .lock()
                    .map(|slot| slot.clone())
                    .unwrap_or_default(),
                status.code(),
            )
        }
        .await;
        unregister_install_control(target, &control);
        let (level, message, install_failed) = match outcome {
            Ok(()) => (
                ToastLevel::Success,
                format!("{} 下载完成", target.label()),
                None,
            ),
            Err(message) if message == "已取消" => (
                ToastLevel::Info,
                format!("已取消下载：{}", target.label()),
                None,
            ),
            Err(message) => {
                let reason = concise_install_error(&message);
                (
                    ToastLevel::Error,
                    format!("{} 下载失败：{reason}", target.label()),
                    Some((target, reason)),
                )
            }
        };
        let _ = sender.try_send(UiEvent::InstallDone(
            generation,
            BackgroundResult {
                level,
                message,
                refresh: true,
                settings_saved: false,
                subscription_refresh_failed: false,
                install_failed,
                core_version: None,
                platform_info: None,
                mirror_probe: None,
                install_done: Some(target),
                update_versions: None,
                rules_saved: false,
                core_kind_changed: false,
                rule_test: None,
            },
        ));
    });
}

fn spawn_node_test(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    sender: &mpsc::Sender<UiEvent>,
    busy: &Arc<AtomicBool>,
    delay_scheduler: Arc<Mutex<crate::service::scheduler::DelayTestScheduler>>,
    interval_secs: i64,
    minutes: u32,
    trigger: &'static str,
) -> bool {
    if busy.swap(true, Ordering::SeqCst) {
        return false;
    }
    {
        let mut scheduler = delay_scheduler
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        scheduler.mark_started(&store, minutes);
    }
    let core = core.clone();
    let sender = sender.clone();
    let busy = busy.clone();
    tokio::spawn(async move {
        let _ = core
            .test_due_all_triggered(interval_secs, trigger)
            .await;
        let nodes = core.list_nodes().await;
        if core.is_running() && core.owns_core_process() {
            {
                let mut scheduler = delay_scheduler
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                scheduler.mark_finished(&store, minutes);
            }
        }
        busy.store(false, Ordering::SeqCst);
        let _ = sender.send(UiEvent::Nodes(nodes)).await;
    });
    true
}

fn spawn_current_node_test(
    core: &Arc<MihomoCore>,
    sender: &mpsc::Sender<UiEvent>,
    busy: &Arc<AtomicBool>,
    name: String,
) -> bool {
    if busy.swap(true, Ordering::SeqCst) {
        return false;
    }
    let core = core.clone();
    let sender = sender.clone();
    let busy = busy.clone();
    tokio::spawn(async move {
        let _ = core.test_node_triggered(&name, "page").await;
        let nodes = core.list_nodes().await;
        busy.store(false, Ordering::SeqCst);
        let _ = sender.send(UiEvent::Nodes(nodes)).await;
    });
    true
}

fn spawn_command(
    future: BackgroundFuture,
    generation: u64,
    sender: &mpsc::Sender<UiEvent>,
) {
    let sender = sender.clone();
    tokio::spawn(async move {
        let result = future.await;
        let _ = sender.send(UiEvent::Background(generation, result)).await;
    });
}

fn control_result(
    level: ToastLevel,
    message: String,
    refresh: bool,
    settings_saved: bool,
) -> BackgroundResult {
    BackgroundResult {
        level,
        message,
        refresh,
        settings_saved,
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

fn spawn_conns_refresh(
    core: &Arc<MihomoCore>,
    sender: &mpsc::Sender<UiEvent>,
    busy: &Arc<AtomicBool>,
) {
    if busy.swap(true, Ordering::SeqCst) {
        return;
    }
    let core = core.clone();
    let sender = sender.clone();
    let busy = busy.clone();
    tokio::spawn(async move {
        let conns = core.get_connections().await;
        busy.store(false, Ordering::SeqCst);
        let _ = sender.send(UiEvent::Conns(conns)).await;
    });
}

fn spawn_conn_summary_refresh(
    core: &Arc<MihomoCore>,
    sender: &mpsc::Sender<UiEvent>,
    busy: &Arc<AtomicBool>,
) {
    if busy.swap(true, Ordering::SeqCst) {
        return;
    }
    let core = core.clone();
    let sender = sender.clone();
    let busy = busy.clone();
    tokio::spawn(async move {
        let summary = core.get_connections_summary().await;
        busy.store(false, Ordering::SeqCst);
        let _ = sender.send(UiEvent::ConnsSummary(summary)).await;
    });
}

fn spawn_nodes_refresh(
    core: &Arc<MihomoCore>,
    sender: &mpsc::Sender<UiEvent>,
    busy: &Arc<AtomicBool>,
) -> bool {
    if busy.swap(true, Ordering::SeqCst) {
        return false;
    }
    let core = core.clone();
    let sender = sender.clone();
    let busy = busy.clone();
    tokio::spawn(async move {
        let nodes = core.list_nodes().await;
        busy.store(false, Ordering::SeqCst);
        let _ = sender.send(UiEvent::Nodes(nodes)).await;
    });
    true
}

fn spawn_history_refresh(
    core: &Arc<MihomoCore>,
    sender: &mpsc::Sender<UiEvent>,
    busy: &Arc<AtomicBool>,
    name: String,
    range: DelayRange,
) -> bool {
    if busy.swap(true, Ordering::SeqCst) {
        return false;
    }
    let core = core.clone();
    let sender = sender.clone();
    let busy = busy.clone();
    tokio::spawn(async move {
        let lookup_name = name.clone();
        let snapshot = tokio::task::spawn_blocking(move || {
            core.delay_history(&lookup_name, range).ok()
        })
        .await
        .unwrap_or(None);
        busy.store(false, Ordering::SeqCst);
        let _ = sender
            .send(UiEvent::DelayHistory {
                name,
                range,
                snapshot,
            })
            .await;
    });
    true
}

fn spawn_lan_detect(
    port: u16,
    program: Option<std::path::PathBuf>,
    sender: &mpsc::Sender<UiEvent>,
) {
    let sender = sender.clone();
    tokio::spawn(async move {
        let snapshot =
            tokio::task::spawn_blocking(move || crate::lan::detect(port, program.as_deref()))
                .await
                .unwrap_or_default();
        let _ = sender.send(UiEvent::Lan(snapshot)).await;
    });
}

fn subscription_progress_signature() -> String {
    let progress = crate::subscription_progress::read(&paths::runtime_dir());
    serde_json::to_string(&progress).unwrap_or_default()
}

pub async fn run_tui(core: Arc<MihomoCore>, store: Arc<Mutex<Store>>) -> AppResult<()> {
    let cursor_glyph = cursor::glyph_fallback();
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        ratatui::restore();
        default_hook(info);
    }));
    let mut terminal = ratatui::try_init().map_err(|error| {
        AppError::bad_request(format!("当前环境不支持交互式界面（需要真实终端）：{error}"))
    })?;
    let cursor_guard = cursor::CursorStyleGuard::enter();
    let mut app = App::new(core.clone(), store.clone());
    app.cursor_glyph_fallback = cursor_glyph;
    app.bootstrap_local();
    if app.status.running {
        app.sync_core().await;
    }
    core.attach_live_monitor();
    let runtime_dir = paths::runtime_dir();
    let geo_ready = geo::is_ready_for(&runtime_dir, core.core_kind());
    if !geo_ready {
        app.push_toast(
            ToastLevel::Info,
            "Geo 数据不可用：已在后台开始下载".to_string(),
        );
    }

    let (sender, mut receiver) = mpsc::channel::<UiEvent>(UI_EVENT_QUEUE_CAPACITY);
    let key_sender = sender.clone();
    std::thread::spawn(move || loop {
        match event::poll(Duration::from_millis(80)) {
            Ok(true) => match event::read() {
                Ok(Event::Key(key)) => {
                    if key.kind != KeyEventKind::Release
                        && key_sender.blocking_send(UiEvent::Key(key)).is_err()
                    {
                        break;
                    }
                }
                Ok(Event::Resize(_, _)) if key_sender.blocking_send(UiEvent::Resize).is_err() => {
                    break;
                }
                _ => {}
            },
            Ok(false) => {}
            Err(_) => break,
        }
    });
    let mut core_events = core.subscribe();
    let forward_sender = sender.clone();
    tokio::spawn(async move {
        let mut pending_logs: VecDeque<LogEntry> = VecDeque::new();
        let mut flush = tokio::time::interval(LOG_BATCH_INTERVAL);
        flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        flush.tick().await;
        loop {
            tokio::select! {
                event = core_events.recv() => match event {
                    Ok(CoreEvent::Log(entry)) => {
                        if pending_logs.len() >= MAX_LOG_LINES {
                            pending_logs.pop_front();
                        }
                        pending_logs.push_back(entry);
                    }
                    Ok(event) => {
                        if !pending_logs.is_empty() {
                            let batch: Vec<LogEntry> = pending_logs.drain(..).collect();
                            if let Err(TrySendError::Closed(_)) =
                                forward_sender.try_send(UiEvent::Logs(batch))
                            {
                                break;
                            }
                        }
                        if forward_sender.send(UiEvent::Core(event)).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                },
                _ = flush.tick() => {
                    if !pending_logs.is_empty() {
                        let batch: Vec<LogEntry> = pending_logs.drain(..).collect();
                        if let Err(TrySendError::Closed(_)) =
                            forward_sender.try_send(UiEvent::Logs(batch))
                        {
                            break;
                        }
                    }
                }
            }
        }
    });

    let conns_busy = Arc::new(AtomicBool::new(false));
    let conns_summary_busy = Arc::new(AtomicBool::new(false));
    let nodes_busy = Arc::new(AtomicBool::new(false));
    let history_busy = Arc::new(AtomicBool::new(false));
    let node_test_busy = Arc::new(AtomicBool::new(false));
    let control_busy = Arc::new(AtomicBool::new(false));
    let owner = std::process::id();
    app.bump_background_generation();
    if !geo_ready {
        spawn_command(
            background_geo(core.clone(), store.clone(), app.action_lock.clone()),
            app.background_generation(),
            &sender,
        );
    }
    spawn_command(
        background_bootstrap(core.clone(), store.clone()),
        app.background_generation(),
        &sender,
    );

    let mut ticker = tokio::time::interval(Duration::from_millis(200));
    let mut fast_ticker = tokio::time::interval(Duration::from_secs(1));
    fast_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_view = app.view;
    let mut last_running = false;
    let mut schedule_cleared = false;
    let delay_scheduler = Arc::new(Mutex::new(
        crate::service::scheduler::DelayTestScheduler::new(),
    ));
    let mut page_presence_touched_at: Option<tokio::time::Instant> = None;
    let mut page_presence_marked = false;
    let subscription_scheduler = Arc::new(Mutex::new(
        crate::service::scheduler::SubscriptionRefreshScheduler::new(),
    ));
    let mut nodes_refresh_pending = false;
    let mut nodes_periodic_tick = 0u32;
    let mut node_auto_test_ticks = 30u32;
    let mut history_refresh_pending = false;
    let mut last_history_key: Option<(String, DelayRange)> = None;
    let mut lan_pending = false;
    let mut external_logs_tick = 0u32;
    let mut last_delay_progress_sig = app.core.delay_test_progress_signature();
    let mut schedule_snapshot = {
        let store = lock_store(&app.store);
        (
            store.subscription_next_refresh_at(),
            store.delay_next_test_at(),
            store.subscription_last_completed_at(),
            subscription_progress_signature(),
        )
    };
    let shutdown = crate::daemon::control::shutdown_signal();
    tokio::pin!(shutdown);
    let outcome: AppResult<()> = async {
        let mut dirty = true;
        let mut last_draw = tokio::time::Instant::now();
        loop {
            if !control_busy.load(Ordering::SeqCst) {
                if crate::daemon::take_request(&paths::stop_request_path(), owner).is_some() {
                    if !control_busy.swap(true, Ordering::SeqCst) {
                        let core = core.clone();
                        let sender = sender.clone();
                        let busy = control_busy.clone();
                        let generation = app.background_generation();
                        tokio::spawn(async move {
                            let stop_result = core.stop().await;
                            let result = match stop_result {
                                Ok(()) => {
                                    let last_error = core.status().last_error;
                                    if !last_error.is_empty()
                                        && last_error.contains("系统代理")
                                    {
                                        control_result(
                                            ToastLevel::Error,
                                            format!(
                                                "后台请求：核心已停止，但系统代理还原失败：{last_error}"
                                            ),
                                            true,
                                            false,
                                        )
                                    } else {
                                        control_result(
                                            ToastLevel::Info,
                                            "后台请求：核心已停止，系统代理已还原".to_string(),
                                            true,
                                            false,
                                        )
                                    }
                                }
                                Err(error) => {
                                    let status = core.status();
                                    let message = if status.state == CoreState::Stopped {
                                        let proxy_failed = status.system_proxy.enabled
                                            || status.last_error.contains("系统代理还原失败")
                                            || status.last_error.contains("系统代理未能确认已还原");
                                        if proxy_failed {
                                            let detail = if status.last_error.is_empty() {
                                                "系统代理未能确认已还原，请手动检查系统代理设置".to_string()
                                            } else {
                                                status.last_error
                                            };
                                            format!("后台请求：核心已停止，但系统代理还原失败：{detail}")
                                        } else {
                                            format!("后台请求：核心已停止，但停止过程失败：{}", error.message)
                                        }
                                    } else {
                                        error.message
                                    };
                                    control_result(
                                        ToastLevel::Error,
                                        message,
                                        true,
                                        false,
                                    )
                                }
                            };
                            busy.store(false, Ordering::SeqCst);
                            let _ = sender
                                .send(UiEvent::Background(generation, result))
                                .await;
                        });
                    }
                } else if crate::daemon::take_request(&paths::reload_request_path(), owner).is_some() {
                    if !control_busy.swap(true, Ordering::SeqCst) {
                        let core = core.clone();
                        let store = app.store.clone();
                        let sender = sender.clone();
                        let busy = control_busy.clone();
                        let action_lock = app.action_lock.clone();
                        let generation = app.background_generation();
                        tokio::spawn(async move {
                            let outcome: AppResult<()> = async {
                                let _guard = action_lock.lock().await;
                                crate::service::reload_and_restart(&core, &store).await
                            }
                            .await;
                            let result = match outcome {
                                Ok(()) => control_result(
                                    ToastLevel::Info,
                                    "配置已从外部更新并重载核心".to_string(),
                                    true,
                                    true,
                                ),
                                Err(error) => {
                                    if error.code == 409 {
                                        crate::daemon::control::requeue_control_request_if_empty(&paths::reload_request_path(), owner);
                                    }
                                    control_result(
                                        ToastLevel::Error,
                                        error.message,
                                        true,
                                        false,
                                    )
                                }
                            };
                            busy.store(false, Ordering::SeqCst);
                            let _ = sender
                                .send(UiEvent::Background(generation, result))
                                .await;
                        });
                    }
                } else if let Some(request) = crate::daemon::take_switch_request(owner) {
                    if !control_busy.swap(true, Ordering::SeqCst) {
                        let core = core.clone();
                        let store = app.store.clone();
                        let sender = sender.clone();
                        let busy = control_busy.clone();
                        let action_lock = app.action_lock.clone();
                        let generation = app.background_generation();
                        tokio::spawn(async move {
                            let outcome: AppResult<()> = async {
                                let _guard = action_lock.lock().await;
                                crate::service::handle_switch_request(&core, &store, &request).await
                            }
                            .await;
                            let result = match outcome {
                                Ok(()) => {
                                    let mut result = control_result(
                                        ToastLevel::Info,
                                        "外部核心切换请求已处理".to_string(),
                                        true,
                                        true,
                                    );
                                    result.core_kind_changed = true;
                                    result
                                }
                                Err(error) => control_result(
                                    ToastLevel::Error,
                                    error.message,
                                    true,
                                    false,
                                ),
                            };
                            busy.store(false, Ordering::SeqCst);
                            let _ = sender
                                .send(UiEvent::Background(generation, result))
                                .await;
                        });
                    }
                }
            }
            if app.platform_info_pending {
                app.platform_info_pending = false;
                spawn_command(background_detect_platform(), app.background_generation(), &sender);
            }
            if app.core_version_pending {
                app.core_version_pending = false;
                spawn_command(background_probe_version(core.clone()), app.background_generation(), &sender);
            }
            if nodes_refresh_pending && spawn_nodes_refresh(&core, &sender, &nodes_busy) {
                nodes_refresh_pending = false;
            }
            let current_history_key = if app.view == View::Nodes {
                app.current_node()
                    .map(|node| (node.name, app.node_delay_range))
            } else {
                None
            };
            if current_history_key.is_some() && current_history_key != last_history_key {
                history_refresh_pending = true;
            }
            last_history_key = current_history_key.clone();
            if history_refresh_pending {
                if let Some((name, range)) = current_history_key {
                    if spawn_history_refresh(
                        &core,
                        &sender,
                        &history_busy,
                        name,
                        range,
                    ) {
                        history_refresh_pending = false;
                    }
                } else {
                    history_refresh_pending = false;
                }
            }
            if !lan_pending && app.lan_due() {
                let (port, program) = app.lan_query();
                lan_pending = true;
                app.begin_lan();
                spawn_lan_detect(port, program, &sender);
            }
            while let Some(target) = app.install_requests.pop() {
                if let Some(reason) = app.install_blocked_reason(target) {
                    app.install_tasks
                        .retain(|task| task.target != target);
                    app.push_toast(ToastLevel::Error, reason);
                } else {
                    let (mirror_env, mirror_mode) = {
                        let store = lock_store(&app.store);
                        let settings = store.settings();
                        (
                            crate::install::mirror_env_value(&settings.mirrors),
                            settings.mirror_mode.code().to_string(),
                        )
                    };
                    spawn_install(
                        target,
                        app.install_generation(),
                        mirror_env,
                        mirror_mode,
                        &sender,
                    );
                }
            }
            if app.view != last_view {
                let entered_nodes = app.view == View::Nodes;
                last_view = app.view;
                if entered_nodes {
                    nodes_refresh_pending = true;
                    history_refresh_pending = true;
                }
                if app.status.state == CoreState::Running {
                    match app.view {
                        View::Overview => {
                            spawn_conn_summary_refresh(&core, &sender, &conns_summary_busy);
                        }
                        View::Connections => {
                            spawn_conns_refresh(&core, &sender, &conns_busy);
                        }
                        _ => {}
                    }
                }
                if app.view == View::Overview {
                    let log_epoch = core.sync_log_epoch();
                    if log_epoch != app.log_epoch {
                        app.log_epoch = log_epoch;
                        app.logs.clear();
                    }
                    if core.external_running() {
                        app.logs = core.tail_log_file(200).into_iter().collect();
                    }
                }
            }
            let running = app.status.state == CoreState::Running;
            let owns_core = app.core.owns_core_process();
            if running {
                schedule_cleared = false;
            } else if !schedule_cleared {
                crate::service::scheduler::write_delay_schedule(&app.store, None);
                let _ = crate::delay_progress::remove(&paths::runtime_dir());
                schedule_snapshot.1 = None;
                schedule_cleared = true;
            }
            if last_running && !running {
                schedule_snapshot.1 = None;
                dirty = true;
            }
            last_running = running;
            let nodes_page_active = app.view == View::Nodes && running;
            if nodes_page_active {
                if page_presence_touched_at
                    .is_none_or(|at| at.elapsed() >= Duration::from_secs(5))
                {
                    let node_name = app.current_node().map(|node| node.name);
                    let _ = crate::runtime::probe_presence::touch(
                        crate::runtime::probe_presence::PresenceSource::Tui,
                        node_name.as_deref(),
                    );
                    page_presence_touched_at = Some(tokio::time::Instant::now());
                    page_presence_marked = true;
                }
            } else if page_presence_marked || page_presence_touched_at.is_some() {
                crate::runtime::probe_presence::clear(
                    crate::runtime::probe_presence::PresenceSource::Tui,
                );
                page_presence_touched_at = None;
                page_presence_marked = false;
            }
            let refresh_minutes = app.refresh_minutes().max(1);
            let page_active = crate::runtime::probe_presence::is_active();
            let delay_active = running && owns_core;
            let decision = {
                let mut scheduler = delay_scheduler
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                scheduler.due(&app.store, delay_active, page_active, refresh_minutes)
            };
            if decision != crate::service::scheduler::DelayTestDue::None {
                let trigger = match decision {
                    crate::service::scheduler::DelayTestDue::Startup => "startup",
                    crate::service::scheduler::DelayTestDue::Scheduled => "schedule",
                    crate::service::scheduler::DelayTestDue::None => "schedule",
                };
                if spawn_node_test(
                    app.core.clone(),
                    app.store.clone(),
                    &sender,
                    &node_test_busy,
                    delay_scheduler.clone(),
                    i64::from(refresh_minutes) * 60,
                    refresh_minutes,
                    trigger,
                ) {
                    dirty = true;
                }
            }
            let subscription_active = running && owns_core;
            let subscription_due = {
                let mut state = subscription_scheduler
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                state.due(&app.store, subscription_active)
            };
            if subscription_due {
                let lease = {
                    let mut state = subscription_scheduler
                        .lock()
                        .unwrap_or_else(|error| error.into_inner());
                    state.try_begin(&app.store)
                };
                if let Some(lease) = lease {
                    schedule_snapshot.0 = {
                        let store = lock_store(&app.store);
                        store.subscription_next_refresh_at()
                    };
                    dirty = true;
                    let future = background_refresh_all_subscriptions(
                        app.core.clone(),
                        app.store.clone(),
                        app.action_lock.clone(),
                    );
                    let store = app.store.clone();
                    let scheduler = subscription_scheduler.clone();
                    let sender = sender.clone();
                    let generation = app.background_generation();
                    tokio::spawn(async move {
                        let _lease = lease;
                        let result = future.await;
                        {
                            let mut state = scheduler
                                .lock()
                                .unwrap_or_else(|error| error.into_inner());
                            if result.subscription_refresh_failed {
                                state.failure(&store);
                            } else {
                                state.success();
                            }
                        }
                        let _ = sender
                            .send(UiEvent::Background(generation, result))
                            .await;
                    });
                }
            }
            if dirty && last_draw.elapsed() >= MIN_FRAME_INTERVAL {
                terminal
                    .draw(|frame| layout::render(frame, &mut app))
                    .map_err(|error| AppError::internal(format!("界面绘制失败：{error}")))?;
                dirty = false;
                last_draw = tokio::time::Instant::now();
            }
            tokio::select! {
                _ = &mut shutdown => return Ok(()),
                maybe = receiver.recv() => {
                    match maybe {
                        Some(UiEvent::Key(key)) => {
                            for command in app.handle_key(key) {
                                match app.execute(command)? {
                                    CommandOutcome::Quit => return Ok(()),
                                    CommandOutcome::Background(future) => {
                                        spawn_command(future, app.background_generation(), &sender);
                                    }
                                    CommandOutcome::Done => {}
                                }
                            }
                            dirty = true;
                        }
                        Some(UiEvent::Core(event)) => {
                            let affects_view = match &event {
                                CoreEvent::Traffic { .. } | CoreEvent::Log(_) => {
                                    app.view == View::Overview
                                }
                                _ => true,
                            };
                            app.apply_event(event);
                            if affects_view {
                                dirty = true;
                            }
                        }
                        Some(UiEvent::Logs(entries)) => {
                            app.apply_logs(entries);
                            if app.view == View::Overview {
                                dirty = true;
                            }
                        }
                        Some(UiEvent::Conns(conns)) => {
                            let affects_view =
                                matches!(app.view, View::Overview | View::Connections);
                            app.apply_conns(conns);
                            if affects_view {
                                dirty = true;
                            }
                        }
                        Some(UiEvent::ConnsSummary(summary)) => {
                            app.apply_conn_summary(summary);
                            if app.view == View::Overview {
                                dirty = true;
                            }
                        }
                        Some(UiEvent::Nodes(nodes)) => {
                            let affects_view = matches!(app.view, View::Overview | View::Nodes);
                            app.apply_nodes(nodes);
                            if app.view == View::Nodes {
                                history_refresh_pending = true;
                            }
                            if affects_view {
                                dirty = true;
                            }
                        }
                        Some(UiEvent::DelayHistory {
                            name,
                            range,
                            snapshot,
                        }) => {
                            let matches = app.view == View::Nodes
                                && app.node_delay_range == range
                                && app
                                    .current_node()
                                    .is_some_and(|node| node.name == name);
                            if matches {
                                app.node_delay_history = snapshot;
                                dirty = true;
                            }
                        }
                        Some(UiEvent::Lan(snapshot)) => {
                            lan_pending = false;
                            app.apply_lan(snapshot);
                            dirty = true;
                        }
                        Some(UiEvent::Resize) => {
                            let _ = terminal.clear();
                            dirty = true;
                        }
                        Some(UiEvent::Install(generation, progress)) => {
                            if generation == app.install_generation() {
                                app.apply_install_progress(progress);
                            }
                            dirty = true;
                        }
                        Some(UiEvent::InstallDone(generation, result)) => {
                            if generation == app.install_generation() {
                                let refresh = result.refresh;
                                app.apply_background(result);
                                if refresh {
                                    match app.view {
                                        View::Overview => {
                                            spawn_conn_summary_refresh(
                                                &core,
                                                &sender,
                                                &conns_summary_busy,
                                            );
                                        }
                                        View::Connections => {
                                            spawn_conns_refresh(&core, &sender, &conns_busy);
                                        }
                                        _ => {}
                                    }
                                    if !spawn_nodes_refresh(&core, &sender, &nodes_busy) {
                                        nodes_refresh_pending = true;
                                    }
                                }
                            }
                            dirty = true;
                        }
                        Some(UiEvent::Background(generation, result)) => {
                            if generation != app.background_generation() {
                                let mut changed = false;
                                if result.core_kind_changed {
                                    app.handle_core_kind_changed();
                                    changed = true;
                                }
                                if result.core_version.is_some() {
                                    app.core_version_pending = true;
                                    changed = true;
                                }
                                if result.platform_info.is_some() {
                                    app.platform_info_pending = true;
                                    changed = true;
                                }
                                if result.mirror_probe.is_some() {
                                    let mirrors = app.begin_mirror_probe();
                                    spawn_command(
                                        background_probe_mirrors(mirrors),
                                        app.background_generation(),
                                        &sender,
                                    );
                                    changed = true;
                                }
                                if result.update_versions.is_some() {
                                    app.begin_update_check();
                                    spawn_command(
                                        background_check_updates(core.clone()),
                                        app.background_generation(),
                                        &sender,
                                    );
                                    changed = true;
                                }
                                if changed {
                                    dirty = true;
                                }
                                continue;
                            }
                            let refresh = result.refresh;
                            let core_kind_changed = result.core_kind_changed;
                            app.apply_background(result);
                            if core_kind_changed {
                                app.handle_core_kind_changed();
                            }
                            if refresh {
                                match app.view {
                                    View::Overview => {
                                        spawn_conn_summary_refresh(
                                            &core,
                                            &sender,
                                            &conns_summary_busy,
                                        );
                                    }
                                    View::Connections => {
                                        spawn_conns_refresh(&core, &sender, &conns_busy);
                                    }
                                    _ => {}
                                }
                                if !spawn_nodes_refresh(&core, &sender, &nodes_busy) {
                                    nodes_refresh_pending = true;
                                }
                            }
                            dirty = true;
                        }
                        None => return Ok(()),
                    }
                }
                _ = ticker.tick() => {
                    let had_toast = app.toast.is_some();
                    app.tick();
                    if had_toast || app.toast.is_some() {
                        dirty = true;
                    }
                }
                _ = fast_ticker.tick() => {
                    if app.poll_store_changes() {
                        dirty = true;
                        nodes_refresh_pending = true;
                    }
                    if app.refresh_failover_state() {
                        dirty = true;
                    }
                    if app.view == View::Subscription {
                        let next_schedule_snapshot = {
                            let store = lock_store(&app.store);
                            (
                                store.subscription_next_refresh_at(),
                                store.delay_next_test_at(),
                                store.subscription_last_completed_at(),
                                subscription_progress_signature(),
                            )
                        };
                        if next_schedule_snapshot != schedule_snapshot {
                            schedule_snapshot = next_schedule_snapshot;
                            dirty = true;
                        }
                    }
                    if app.view == View::Overview {
                        let log_epoch = core.sync_log_epoch();
                        if log_epoch != app.log_epoch {
                            app.log_epoch = log_epoch;
                            app.logs.clear();
                            if core.external_running() {
                                app.logs = core.tail_log_file(200).into_iter().collect();
                            }
                            dirty = true;
                        }
                    }
                    if app.sync_external_status(core.status()) {
                        dirty = true;
                        nodes_refresh_pending = true;
                        if !app.status.running {
                            core.detach_live_monitor();
                            app.logs.clear();
                        } else if core.external_running() {
                            if app.view == View::Overview {
                                app.logs = core.tail_log_file(200).into_iter().collect();
                            }
                        }
                    }
                    if app.status.running {
                        core.attach_live_monitor();
                    }
                    if matches!(app.view, View::Overview | View::Subscription | View::Nodes) {
                        let progress = core.delay_test_progress();
                        let progress_sig = serde_json::to_string(&progress).unwrap_or_default();
                        if progress_sig != last_delay_progress_sig {
                            last_delay_progress_sig = progress_sig;
                            if matches!(app.view, View::Subscription | View::Nodes) {
                                dirty = true;
                            }
                            if matches!(app.view, View::Overview | View::Nodes) {
                                nodes_refresh_pending = true;
                            }
                        }
                        if progress.testing && app.status.state == CoreState::Running {
                            if matches!(app.view, View::Overview | View::Nodes) {
                                nodes_refresh_pending = true;
                            }
                        }
                    }
                    if app.view == View::Nodes && app.status.state == CoreState::Running {
                        nodes_periodic_tick = nodes_periodic_tick.wrapping_add(1);
                        if nodes_periodic_tick % 3 == 0 {
                            nodes_refresh_pending = true;
                        }
                        if node_auto_test_ticks > 0 {
                            node_auto_test_ticks -= 1;
                        }
                        if node_auto_test_ticks == 0 {
                            if let Some(node) = app.current_node() {
                                if spawn_current_node_test(
                                    &core,
                                    &sender,
                                    &node_test_busy,
                                    node.name,
                                ) {
                                    node_auto_test_ticks = 30;
                                }
                            } else {
                                node_auto_test_ticks = 30;
                            }
                        }
                    } else {
                        nodes_periodic_tick = 0;
                        node_auto_test_ticks = 30;
                    }
                    if core.external_running() && app.view == View::Overview {
                        external_logs_tick = external_logs_tick.wrapping_add(1);
                        if external_logs_tick % 5 == 0 {
                            app.logs = core.tail_log_file(200).into_iter().collect();
                            dirty = true;
                        }
                    } else {
                        external_logs_tick = 0;
                    }
                    if app.status.state == CoreState::Running {
                        match app.view {
                            View::Overview => {
                                spawn_conn_summary_refresh(&core, &sender, &conns_summary_busy);
                            }
                            View::Connections => {
                                spawn_conns_refresh(&core, &sender, &conns_busy);
                            }
                            _ => {}
                        }
                    }
                }
                _ = tokio::time::sleep_until(last_draw + MIN_FRAME_INTERVAL), if dirty => {}
            }
        }
    }
    .await;
    crate::runtime::probe_presence::clear(crate::runtime::probe_presence::PresenceSource::Tui);
    cancel_all_installs();
    drop(cursor_guard);
    ratatui::restore();
    let _action_guard = app.action_lock.clone().try_lock_owned().ok();
    if let Err(error) = app.core.shutdown().await {
        eprintln!("[vpn-cc] 退出清理失败：{}", error.message);
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::CoreKind;

    #[test]
    fn install_lock_errors_and_geo_targets_are_handled() {
        assert!(acquire_install_guard(InstallTarget::Geo).unwrap().is_none());
        assert_eq!(
            install_lock_error_message(&crate::error::AppError::conflict("锁已被占用")),
            "核心正在安装或更新，请等待当前安装任务完成"
        );
        assert_eq!(
            install_lock_error_message(&crate::error::AppError::internal("锁文件写入失败")),
            "锁文件写入失败"
        );
    }

    #[test]
    fn install_outcome_handles_cancel_and_exit_errors() {
        assert_eq!(install_outcome(true, true, String::new(), Some(0)), Ok(()));
        assert_eq!(
            install_outcome(false, true, String::new(), Some(1)),
            Err("已取消".to_string())
        );
        assert_eq!(
            install_outcome(false, false, String::new(), Some(7)),
            Err("子命令退出码 7".to_string())
        );
        assert_eq!(
            install_outcome(false, false, "HTTP 404".to_string(), Some(1)),
            Err("HTTP 404".to_string())
        );
        assert_eq!(install_outcome(true, false, String::new(), Some(0)), Ok(()));
    }

    #[test]
    fn parses_install_progress_segments() {
        let progress = parse_progress(
            InstallTarget::Core(CoreKind::Mihomo),
            "\r[mihomo] mihomo-darwin-arm64-v1.19.35.gz ████░░░░░░  45% 6.2 MB / 14.2 MB  1.8 MB/s  剩余 0:12",
        );
        assert_eq!(progress.percent, Some(45));
        assert_eq!(progress.speed.as_deref(), Some("1.8 MB/s"));

        let progress = parse_progress(
            InstallTarget::Core(CoreKind::Mihomo),
            "[mihomo] 安装完成：/tmp/core/mihomo\n",
        );
        assert!(progress.percent.is_none());
        assert!(progress.speed.is_none());

        let progress = parse_progress(
            InstallTarget::Core(CoreKind::Xray),
            "\r[xray] xray.zip ██████████ 100% 18.2 MB / 18.2 MB  4.0 MB/s  剩余 0:00",
        );
        assert_eq!(progress.percent, Some(100));
        assert_eq!(progress.speed.as_deref(), Some("4.0 MB/s"));
    }

    #[test]
    fn mixed_progress_and_error_chunk_prefers_error_line() {
        let chunk = "\r[mihomo] mihomo.gz ██████████ 100% 14.2 MB / 14.2 MB  1.8 MB/s  剩余 0:00\n错误：部分核心安装失败：mihomo：下载文件大小异常\n";
        let progress = parse_progress(InstallTarget::Core(CoreKind::Mihomo), chunk);
        assert!(progress.percent.is_none());
        assert!(progress.speed.is_none());
        let detail = chunk
            .split(['\r', '\n'])
            .rev()
            .find(|part| !part.trim().is_empty())
            .unwrap_or_default()
            .trim();
        assert_eq!(detail, "错误：部分核心安装失败：mihomo：下载文件大小异常");
        assert!(!detail.contains('%'));
        assert_eq!(concise_install_error(detail), "下载文件大小异常");
    }

    #[test]
    fn keeps_install_error_reason_concise() {
        assert_eq!(
            concise_install_error("[sing-box] 安装失败：下载文件大小异常"),
            "下载文件大小异常"
        );
        assert_eq!(
            concise_install_error("[core] mihomo 安装失败：下载文件大小异常"),
            "下载文件大小异常"
        );
        assert_eq!(
            concise_install_error("[mihomo] 线路 mihomo 下载失败：下载文件大小异常"),
            "下载文件大小异常"
        );
        assert_eq!(
            concise_install_error("[mihomo] 线路不可用：超时"),
            "线路不可用：超时"
        );
        assert_eq!(
            concise_install_error(
                "错误：部分核心安装失败：sing-box：下载线路均不可用（5 条线路探测全部失败）"
            ),
            "下载线路均不可用（5 条线路探测…"
        );
        assert_eq!(
            concise_install_error("mihomo：SHA-256 校验失败：abc"),
            "SHA-256 校验失败：abc"
        );
        assert_eq!(
            concise_install_error("错误：部分核心安装失败：mihomo：下载文件大小异常"),
            "下载文件大小异常"
        );
        assert_eq!(
            concise_install_error("错误：部分核心安装失败：xray：HTTP 404"),
            "HTTP 404"
        );
    }
}
