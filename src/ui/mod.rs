pub mod cursor;
pub mod layout;
pub mod theme;
pub mod views;
pub mod widgets;

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ratatui::crossterm::event::{self, Event, KeyEvent, KeyEventKind};
use tokio::sync::mpsc;

use crate::app::{
    background_bootstrap, background_detect_platform, background_geo, background_probe_version,
    App, BackgroundFuture, BackgroundResult, CommandOutcome, InstallProgress, InstallTarget,
    ToastLevel, View,
};
use crate::config::PublicNode;
use crate::core::{geo, Connections, CoreEvent, CoreState, MihomoCore};
use crate::error::{AppError, AppResult};
use crate::paths;
use crate::store::{lock_store, Store};

const MIN_FRAME_INTERVAL: Duration = Duration::from_millis(80);

enum UiEvent {
    Key(KeyEvent),
    Resize,
    Core(CoreEvent),
    Conns(Connections),
    Nodes(Vec<PublicNode>),
    Lan(crate::lan::LanSnapshot),
    Background(BackgroundResult),
    Install(InstallProgress),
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

async fn pump_install<R>(
    mut reader: R,
    target: InstallTarget,
    sender: mpsc::UnboundedSender<UiEvent>,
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
                    let _ = sender.send(UiEvent::Install(progress));
                }
            }
        }
    }
}

static ACTIVE_INSTALL_PID: AtomicU32 = AtomicU32::new(0);
static INSTALL_CANCELLED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
fn terminate_pid(pid: u32) {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    unsafe {
        kill(pid as i32, 15);
    }
}

#[cfg(windows)]
fn terminate_pid(pid: u32) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = std::process::Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/T", "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

#[cfg(not(any(unix, windows)))]
fn terminate_pid(_pid: u32) {}

pub fn cancel_active_install() -> bool {
    let pid = ACTIVE_INSTALL_PID.swap(0, Ordering::SeqCst);
    if pid == 0 {
        return false;
    }
    INSTALL_CANCELLED.store(true, Ordering::SeqCst);
    terminate_pid(pid);
    true
}

fn spawn_install(
    target: InstallTarget,
    mirror_env: String,
    mirror_mode: String,
    sender: &mpsc::UnboundedSender<UiEvent>,
) {
    let sender = sender.clone();
    tokio::spawn(async move {
        let outcome: Result<(), String> = async {
            let exe =
                std::env::current_exe().map_err(|error| format!("无法定位运行文件：{error}"))?;
            INSTALL_CANCELLED.store(false, Ordering::SeqCst);
            let mut command = tokio::process::Command::new(exe);
            command
                .args(target.command_args())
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
            let mut child = command
                .spawn()
                .map_err(|error| format!("无法启动下载进程：{error}"))?;
            if let Some(pid) = child.id() {
                ACTIVE_INSTALL_PID.store(pid, Ordering::SeqCst);
            }
            let stdout = child.stdout.take();
            let stderr = child.stderr.take();
            let last_line = Arc::new(Mutex::new(String::new()));
            let mut pumps = Vec::new();
            if let Some(stdout) = stdout {
                pumps.push(tokio::spawn(pump_install(
                    stdout,
                    target,
                    sender.clone(),
                    last_line.clone(),
                )));
            }
            if let Some(stderr) = stderr {
                pumps.push(tokio::spawn(pump_install(
                    stderr,
                    target,
                    sender.clone(),
                    last_line.clone(),
                )));
            }
            for pump in pumps {
                let _ = pump.await;
            }
            let status = child
                .wait()
                .await
                .map_err(|error| format!("等待下载进程失败：{error}"))?;
            ACTIVE_INSTALL_PID.store(0, Ordering::SeqCst);
            if status.success() {
                Ok(())
            } else if INSTALL_CANCELLED.swap(false, Ordering::SeqCst) {
                Err("已取消".to_string())
            } else {
                let detail = last_line
                    .lock()
                    .map(|slot| slot.clone())
                    .unwrap_or_default();
                let reason = if detail.is_empty() {
                    format!("子命令退出码 {}", status.code().unwrap_or(-1))
                } else {
                    detail
                };
                Err(reason)
            }
        }
        .await;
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
        let _ = sender.send(UiEvent::Background(BackgroundResult {
            level,
            message,
            refresh: true,
            settings_saved: false,
            install_failed,
            core_version: None,
            platform_info: None,
            mirror_probe: None,
            install_done: true,
            update_versions: None,
            rules_saved: false,
        }));
    });
}

fn spawn_node_test(
    core: Arc<MihomoCore>,
    sender: &mpsc::UnboundedSender<UiEvent>,
    busy: &Arc<AtomicBool>,
) -> bool {
    if busy.swap(true, Ordering::SeqCst) {
        return false;
    }
    let core = core.clone();
    let sender = sender.clone();
    let busy = busy.clone();
    tokio::spawn(async move {
        let _ = core.test_all().await;
        let nodes = core.list_nodes().await;
        busy.store(false, Ordering::SeqCst);
        let _ = sender.send(UiEvent::Nodes(nodes));
    });
    true
}

fn spawn_command(future: BackgroundFuture, sender: &mpsc::UnboundedSender<UiEvent>) {
    let sender = sender.clone();
    tokio::spawn(async move {
        let result = future.await;
        let _ = sender.send(UiEvent::Background(result));
    });
}

fn spawn_conns_refresh(
    core: &Arc<MihomoCore>,
    sender: &mpsc::UnboundedSender<UiEvent>,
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
        let _ = sender.send(UiEvent::Conns(conns));
    });
}

fn spawn_nodes_refresh(
    core: &Arc<MihomoCore>,
    sender: &mpsc::UnboundedSender<UiEvent>,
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
        let _ = sender.send(UiEvent::Nodes(nodes));
    });
    true
}

fn spawn_lan_detect(
    port: u16,
    program: Option<std::path::PathBuf>,
    sender: &mpsc::UnboundedSender<UiEvent>,
) {
    let sender = sender.clone();
    tokio::spawn(async move {
        let snapshot =
            tokio::task::spawn_blocking(move || crate::lan::detect(port, program.as_deref()))
                .await
                .unwrap_or_default();
        let _ = sender.send(UiEvent::Lan(snapshot));
    });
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
    let geo_ready = geo::is_ready(&runtime_dir);
    if !geo_ready {
        app.push_toast(
            ToastLevel::Info,
            "Geo 数据缺失：已在后台开始下载".to_string(),
        );
    }

    let (sender, mut receiver) = mpsc::unbounded_channel::<UiEvent>();
    let key_sender = sender.clone();
    std::thread::spawn(move || loop {
        match event::poll(Duration::from_millis(80)) {
            Ok(true) => match event::read() {
                Ok(Event::Key(key)) => {
                    if key.kind != KeyEventKind::Release
                        && key_sender.send(UiEvent::Key(key)).is_err()
                    {
                        break;
                    }
                }
                Ok(Event::Resize(_, _)) if key_sender.send(UiEvent::Resize).is_err() => break,
                _ => {}
            },
            Ok(false) => {}
            Err(_) => break,
        }
    });
    let mut core_events = core.subscribe();
    let forward_sender = sender.clone();
    tokio::spawn(async move {
        loop {
            match core_events.recv().await {
                Ok(event) => {
                    if forward_sender.send(UiEvent::Core(event)).is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            }
        }
    });

    let conns_busy = Arc::new(AtomicBool::new(false));
    let nodes_busy = Arc::new(AtomicBool::new(false));
    let node_test_busy = Arc::new(AtomicBool::new(false));
    if !geo_ready {
        spawn_command(background_geo(core.clone(), store.clone()), &sender);
    }
    spawn_command(background_bootstrap(core.clone(), store), &sender);

    let mut ticker = tokio::time::interval(Duration::from_millis(200));
    let mut fast_ticker = tokio::time::interval(Duration::from_secs(1));
    fast_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_view = app.view;
    let mut last_running = false;
    let mut node_test_pending = false;
    let mut node_test_at: Option<tokio::time::Instant> = None;
    let mut nodes_refresh_pending = false;
    let mut lan_pending = false;
    let shutdown = crate::cli::shutdown_signal();
    tokio::pin!(shutdown);
    let outcome: AppResult<()> = async {
        let mut dirty = true;
        let mut last_draw = tokio::time::Instant::now();
        loop {
            if app.poll_store_changes() {
                dirty = true;
                nodes_refresh_pending = true;
            }
            if app.platform_info_pending {
                app.platform_info_pending = false;
                spawn_command(background_detect_platform(), &sender);
            }
            if app.core_version_pending {
                app.core_version_pending = false;
                spawn_command(background_probe_version(core.clone()), &sender);
            }
            if nodes_refresh_pending && spawn_nodes_refresh(&core, &sender, &nodes_busy) {
                nodes_refresh_pending = false;
            }
            if !lan_pending && app.lan_due() {
                let (port, program) = app.lan_query();
                lan_pending = true;
                app.begin_lan();
                spawn_lan_detect(port, program, &sender);
            }
            if let Some(target) = app.install_request.take() {
                let (mirror_env, mirror_mode) = {
                    let store = lock_store(&app.store);
                    let settings = store.settings();
                    (
                        crate::install::mirror_env_value(&settings.mirrors),
                        settings.mirror_mode.code().to_string(),
                    )
                };
                spawn_install(target, mirror_env, mirror_mode, &sender);
            }
            if app.view != last_view {
                let entered_nodes = app.view == View::Nodes;
                last_view = app.view;
                if entered_nodes && node_test_at.is_none() {
                    node_test_pending = true;
                }
                if matches!(app.view, View::Overview | View::Connections)
                    && app.status.state == CoreState::Running
                {
                    spawn_conns_refresh(&core, &sender, &conns_busy);
                }
            }
            let running = app.status.state == CoreState::Running;
            if running && !last_running {
                node_test_pending = true;
                node_test_at = None;
            }
            last_running = running;
            if !running {
                node_test_pending = false;
                node_test_at = None;
            }
            if running {
                let due = node_test_pending
                    || node_test_at.is_some_and(|at| tokio::time::Instant::now() >= at);
                if due && spawn_node_test(app.core.clone(), &sender, &node_test_busy) {
                    node_test_pending = false;
                    node_test_at = Some(
                        tokio::time::Instant::now()
                            + Duration::from_secs(app.refresh_minutes() as u64 * 60),
                    );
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
                            if app.poll_store_changes() {
                                nodes_refresh_pending = true;
                            }
                            for command in app.handle_key(key) {
                                match app.execute(command)? {
                                    CommandOutcome::Quit => return Ok(()),
                                    CommandOutcome::Background(future) => {
                                        spawn_command(future, &sender);
                                    }
                                    CommandOutcome::Done => {}
                                }
                            }
                            dirty = true;
                        }
                        Some(UiEvent::Core(event)) => {
                            app.apply_event(event);
                            dirty = true;
                        }
                        Some(UiEvent::Conns(conns)) => {
                            app.apply_conns(conns);
                            dirty = true;
                        }
                        Some(UiEvent::Nodes(nodes)) => {
                            app.apply_nodes(nodes);
                            dirty = true;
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
                        Some(UiEvent::Install(progress)) => {
                            app.apply_install_progress(progress);
                            dirty = true;
                        }
                        Some(UiEvent::Background(result)) => {
                            let refresh = result.refresh;
                            app.apply_background(result);
                            if refresh {
                                spawn_conns_refresh(&core, &sender, &conns_busy);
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
                    if app.status.state == CoreState::Running
                        && matches!(app.view, View::Overview | View::Connections)
                    {
                        spawn_conns_refresh(&core, &sender, &conns_busy);
                    }
                }
            }
        }
    }
    .await;
    drop(cursor_guard);
    ratatui::restore();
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
