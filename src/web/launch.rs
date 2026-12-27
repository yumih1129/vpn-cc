use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::daemon;
use crate::error::{AppError, AppResult};
use crate::paths;
use crate::system_proxy::{
    process_is_running, process_name, process_path, terminate_process_tree_if_matches,
};

const READY_TIMEOUT: Duration = Duration::from_secs(15);
const READY_POLL: Duration = Duration::from_millis(120);
const STOP_WAIT_TIMEOUT: Duration = Duration::from_secs(120);
const PORT_RELEASE_TIMEOUT: Duration = Duration::from_secs(5);
const LOCK_STALE_AFTER: Duration = Duration::from_secs(30);
const ENDPOINT_TIMEOUT: Duration = Duration::from_millis(400);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebInfo {
    pub pid: u32,
    pub port: u16,
    pub started_at: String,
    pub log_path: String,
    pub url: String,
    pub token: String,
    #[serde(default)]
    pub process_start: String,
}

impl WebInfo {
    pub fn open_url(&self) -> String {
        format!("{}?token={}", self.url.trim_end_matches('/'), self.token)
    }
}

#[derive(Clone, Debug)]
pub struct LaunchOutcome {
    pub info: WebInfo,
    pub already_running: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WebLockOwner {
    pid: u32,
    #[serde(default)]
    process_start: Option<String>,
}

#[derive(Debug)]
pub struct WebLock {
    path: PathBuf,
}

impl WebLock {
    pub fn acquire(path: &Path) -> AppResult<Self> {
        let info_path = (path == paths::web_lock_path()).then_some(paths::web_path());
        Self::acquire_with_info(path, info_path.as_deref())
    }

    fn acquire_with_info(path: &Path, info_path: Option<&Path>) -> AppResult<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        if !path.exists() {
            if let Some(error) = missing_lock_conflict(info_path, path) {
                return Err(error);
            }
        }
        for _ in 0..3 {
            match OpenOptions::new().write(true).create_new(true).open(path) {
                Ok(mut file) => {
                    let owner = WebLockOwner {
                        pid: std::process::id(),
                        process_start: process_start_key(std::process::id()),
                    };
                    let result = serde_json::to_vec(&owner)
                        .map_err(|error| {
                            AppError::internal(format!("无法写入 Web 服务锁：{error}"))
                        })
                        .and_then(|data| {
                            file.write_all(&data)?;
                            file.sync_all()?;
                            Ok(())
                        });
                    if let Err(error) = result {
                        let _ = fs::remove_file(path);
                        return Err(error);
                    }
                    return Ok(Self {
                        path: path.to_path_buf(),
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let raw = match fs::read_to_string(path) {
                        Ok(raw) => raw,
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(error) => return Err(error.into()),
                    };
                    let mut owner = parse_lock_owner(&raw);
                    if owner.is_none() {
                        std::thread::sleep(Duration::from_millis(50));
                        let raw = match fs::read_to_string(path) {
                            Ok(raw) => raw,
                            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                            Err(error) => return Err(error.into()),
                        };
                        owner = parse_lock_owner(&raw);
                        if let Some(owner) = &owner {
                            if process_is_running(owner.pid) {
                                return Err(active_lock_conflict(owner.pid));
                            }
                        }
                        if !lock_is_old(path) {
                            return Err(AppError::conflict(
                                "Web 服务锁文件异常或尚未写入完成，请稍后重试",
                            ));
                        }
                        crate::store::retire_stale_lock(path, &raw);
                        continue;
                    }
                    let owner = owner.expect("锁文件持有者已解析");
                    if process_is_running(owner.pid) {
                        if lock_owner_is_live(&owner) {
                            return Err(active_lock_conflict(owner.pid));
                        }
                        if !lock_owner_is_definitely_stale(&owner) {
                            return Err(AppError::conflict(format!(
                                "Web 锁文件 PID {} 仍在运行，但无法确认进程身份；已拒绝创建第二实例，请手动检查锁文件后处理",
                                owner.pid
                            )));
                        }
                    }
                    crate::store::retire_stale_lock(path, &raw);
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(AppError::conflict("无法获取 Web 服务锁，请稍后重试"))
    }
}

impl Drop for WebLock {
    fn drop(&mut self) {
        let Some(owner) = read_lock_owner(&self.path) else {
            return;
        };
        if owner.pid != std::process::id() {
            return;
        }
        if let Some(expected) = owner.process_start.as_deref() {
            if !expected.is_empty()
                && process_start_key(std::process::id()).is_some_and(|actual| actual != expected)
            {
                return;
            }
        }
        let _ = fs::remove_file(&self.path);
    }
}

pub fn read_info(path: &Path) -> Option<WebInfo> {
    let content = fs::read_to_string(path).ok()?;
    serde_json::from_str(&content).ok()
}

fn read_info_for_stop(path: &Path) -> AppResult<Option<WebInfo>> {
    match fs::read_to_string(path) {
        Ok(content) => Ok(serde_json::from_str::<WebInfo>(&content).ok()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => Err(
            AppError::conflict(format!(
                "无法读取 Web 服务信息文件 {}（可能由管理员/root 权限启动），请使用相同管理员权限执行 vpn-cc web stop",
                path.display()
            )),
        ),
        Err(error) => Err(AppError::internal(format!("读取 Web 服务信息失败：{error}"))),
    }
}

fn lock_read_permission_denied(path: &Path) -> bool {
    matches!(
        fs::read_to_string(path),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied
    )
}

pub fn permission_conflict() -> Option<AppError> {
    for path in [paths::web_path(), paths::web_lock_path()] {
        if lock_read_permission_denied(&path) {
            return Some(AppError::conflict(format!(
                "无法读取 Web 服务状态文件 {}（可能由管理员/root 启动），请使用相同管理员权限管理 vpn-cc",
                path.display()
            )));
        }
    }
    None
}

fn info_is_live(info: &WebInfo) -> bool {
    info_is_live_at(info, &paths::web_lock_path(), true)
}

fn info_is_live_at(info: &WebInfo, lock_path: &Path, require_lock: bool) -> bool {
    info_identity_live_at(info, lock_path, require_lock) && web_endpoint_responds(info)
}

fn info_identity_live_at(info: &WebInfo, lock_path: &Path, require_lock: bool) -> bool {
    if !info_identity_matches(info) {
        return false;
    }
    if require_lock {
        let Some(owner) = read_lock_owner(lock_path) else {
            return false;
        };
        if owner.pid != info.pid {
            return false;
        }
        if let Some(expected) = owner.process_start.as_deref() {
            if !expected.is_empty() && process_start_key(info.pid).as_deref() != Some(expected) {
                return false;
            }
        }
    }
    true
}

pub fn live_info() -> Option<WebInfo> {
    let info = read_info(&paths::web_path())?;
    info_is_live(&info).then_some(info)
}

pub fn write_info(info: &WebInfo) -> AppResult<()> {
    crate::store::atomic_write_json(&paths::web_path(), info)
}

pub fn clear_info(pid: u32) {
    clear_info_at(&paths::web_path(), pid);
}

fn clear_info_at(path: &Path, pid: u32) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    if pid != 0 {
        let Ok(info) = serde_json::from_str::<WebInfo>(&content) else {
            return;
        };
        if info.pid != pid {
            return;
        }
    }
    let _ = crate::store::remove_file_if_matches(path, &content);
}

fn clear_info_if_matches(path: &Path, expected: &WebInfo) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let Ok(current) = serde_json::from_str::<WebInfo>(&content) else {
        return;
    };
    if current.pid != expected.pid
        || current.token != expected.token
        || (!expected.process_start.is_empty() && current.process_start != expected.process_start)
    {
        return;
    }
    let _ = crate::store::remove_file_if_matches(path, &content);
}

fn clear_lock_for_pid(lock_path: &Path, pid: u32) {
    let Ok(raw) = fs::read_to_string(lock_path) else {
        return;
    };
    let Some(owner) = parse_lock_owner(&raw) else {
        return;
    };
    if owner.pid != pid || lock_owner_is_live(&owner) {
        return;
    }
    let _ = crate::store::remove_file_if_matches(lock_path, &raw);
}

fn clear_stale_lock(lock_path: &Path) {
    let Ok(raw) = fs::read_to_string(lock_path) else {
        return;
    };
    let Some(owner) = parse_lock_owner(&raw) else {
        return;
    };
    if lock_owner_is_live(&owner) {
        return;
    }
    let _ = crate::store::remove_file_if_matches(lock_path, &raw);
}

fn web_port_accepting(port: u16) -> bool {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    match TcpStream::connect_timeout(&address, Duration::from_millis(150)) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => false,
        Err(_) => crate::core::proc::listening(&[port]).contains(&port),
    }
}

pub fn web_port_available(port: u16) -> bool {
    if web_port_accepting(port) {
        return false;
    }
    #[cfg(not(windows))]
    {
        TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).is_ok()
    }
    #[cfg(windows)]
    {
        !crate::core::proc::listening(&[port]).contains(&port)
    }
}

pub async fn wait_web_port_released(port: u16, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if web_port_available(port) {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

pub fn generate_token() -> AppResult<String> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes)
        .map_err(|error| AppError::internal(format!("无法生成 Web 访问令牌：{error}")))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

pub async fn open_browser(url: &str) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut command = std::process::Command::new("cmd");
        command.args(["/C", "start", "", url]);
        command.creation_flags(CREATE_NO_WINDOW);
        return command.spawn().is_ok();
    }
    #[cfg(target_os = "macos")]
    {
        return std::process::Command::new("open").arg(url).spawn().is_ok();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for program in ["xdg-open", "gio"] {
            let result = if program == "gio" {
                std::process::Command::new(program)
                    .args(["open", url])
                    .spawn()
            } else {
                std::process::Command::new(program).arg(url).spawn()
            };
            if result.is_ok() {
                return true;
            }
        }
        return false;
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = url;
        false
    }
}

enum WaitReady {
    Ready(WebInfo),
    Exited,
    TimedOut,
}

fn ensure_web_port_available(port: u16) -> AppResult<()> {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    match TcpListener::bind(address) {
        Ok(listener) => {
            drop(listener);
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => Err(AppError::conflict(
            format!("Web 端口 {port} 已被占用；可关闭占用程序或使用 --web-port 指定其他端口；如由管理员/root 启动 vpn-cc，请使用相同权限执行 vpn-cc web stop"),
        )),
        Err(error) => Err(AppError::internal(format!(
            "Web 端口 {port} 启动失败：{error}"
        ))),
    }
}

async fn wait_ready(info_path: &Path, child_pid: u32, port: u16) -> WaitReady {
    let deadline = tokio::time::Instant::now() + READY_TIMEOUT;
    loop {
        if let Some(info) = read_info(info_path) {
            if info.pid == child_pid && info.port == port && info_is_live(&info) {
                return WaitReady::Ready(info);
            }
        }
        if !process_is_running(child_pid) {
            return WaitReady::Exited;
        }
        if tokio::time::Instant::now() >= deadline {
            return WaitReady::TimedOut;
        }
        tokio::time::sleep(READY_POLL).await;
    }
}

async fn wait_exit(pid: u32, expected_start: &str, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if !process_identity_matches(pid, expected_start) {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(READY_POLL).await;
    }
}

pub async fn launch(
    port: u16,
    base_args: &[String],
    log_path: &Path,
    launch_source: &str,
) -> AppResult<LaunchOutcome> {
    if let Some(error) = permission_conflict() {
        return Err(error);
    }
    if let Some(info) = live_info() {
        if info.port != port {
            return Err(AppError::conflict(format!(
                "已有 Web 服务运行在端口 {}（请求端口 {port}）；继续使用现有端口，或先执行 vpn-cc web stop",
                info.port
            )));
        }
        return Ok(LaunchOutcome {
            info,
            already_running: true,
        });
    }
    if let Some(error) = missing_lock_conflict(Some(&paths::web_path()), &paths::web_lock_path()) {
        return Err(error);
    }
    ensure_web_port_available(port)?;
    let mut args = base_args.to_vec();
    args.push("__web-serve".to_string());
    args.push("--web-port".to_string());
    args.push(port.to_string());
    args.push("--launch-source".to_string());
    args.push(if launch_source == "icon" { "icon" } else { "cli" }.to_string());
    let child = daemon::spawn_detached_args(&args, log_path)?;
    let child_identity = process_start_key(child);
    match wait_ready(&paths::web_path(), child, port).await {
        WaitReady::Ready(info) => Ok(LaunchOutcome {
            info,
            already_running: false,
        }),
        outcome => {
            let timed_out = matches!(outcome, WaitReady::TimedOut);
            let state_text = if timed_out {
                format!("在 {} 秒内未就绪", READY_TIMEOUT.as_secs())
            } else {
                "启动后提前退出".to_string()
            };
            let mut stopped = !process_is_running(child);
            let mut force_attempted = false;
            if !stopped {
                if let Some(expected) = child_identity.as_deref() {
                    if process_start_key(child).as_deref() == Some(expected) {
                        force_attempted = true;
                        terminate_process_tree_if_matches(child, Some(expected));
                        stopped = wait_exit(child, expected, Duration::from_secs(2)).await;
                    }
                }
            }
            if stopped {
                if let Some(info) = read_info(&paths::web_path()) {
                    let identity_ok = child_identity.as_deref().is_none_or(|expected| {
                        info.process_start.is_empty() || info.process_start == expected
                    });
                    if info.pid == child && identity_ok {
                        clear_info_if_matches(&paths::web_path(), &info);
                    }
                }
                clear_lock_for_pid(&paths::web_lock_path(), child);
            }
            if let Some(info) = live_info() {
                if info.port == port {
                    return Ok(LaunchOutcome {
                        info,
                        already_running: true,
                    });
                }
                return Err(AppError::conflict(format!(
                    "已有 Web 服务运行在端口 {}（请求端口 {port}）；如需重启，请先执行 vpn-cc web stop",
                    info.port
                )));
            }
            if !stopped {
                let reason = if force_attempted {
                    "未能确认停止"
                } else {
                    "无法确认进程身份，已保留信息文件并拒绝强制终止"
                };
                return Err(AppError::internal(format!(
                    "Web 服务{state_text}，{reason}（PID {child}），请查看日志：{}",
                    log_path.display()
                )));
            }
            Err(AppError::internal(format!(
                "Web 服务{state_text}，请查看日志：{}",
                log_path.display()
            )))
        }
    }
}

pub async fn stop() -> AppResult<Option<u32>> {
    stop_with_paths(
        &paths::web_path(),
        &paths::web_lock_path(),
        &paths::web_stop_request_path(),
    )
    .await
}

async fn stop_with_paths(
    info_path: &Path,
    lock_path: &Path,
    request_path: &Path,
) -> AppResult<Option<u32>> {
    let Some(info) = read_info_for_stop(info_path)? else {
        if lock_read_permission_denied(lock_path) {
            return Err(AppError::conflict(format!(
                "无法读取 Web 服务锁文件 {}（可能由管理员/root 权限启动），请使用相同管理员权限执行 vpn-cc web stop",
                lock_path.display()
            )));
        }
        if lock_has_live_holder(lock_path) {
            return Err(unverified_stop_conflict(None, lock_path));
        }
        clear_info_at(info_path, 0);
        clear_stale_lock(lock_path);
        return Ok(None);
    };
    if lock_read_permission_denied(lock_path) {
        return Err(AppError::conflict(format!(
            "无法读取 Web 服务锁文件 {}（可能由管理员/root 权限启动），请使用相同管理员权限执行 vpn-cc web stop",
            lock_path.display()
        )));
    }
    if !info_identity_live_at(&info, lock_path, true) {
        if info_is_stale_at(&info, lock_path) {
            clear_info_at(info_path, 0);
            clear_lock_for_pid(lock_path, info.pid);
            if let Some(request) = daemon::read_request(request_path) {
                if request.owner_pid == info.pid
                    && request.owner_process_start.as_deref().unwrap_or("")
                        == info.process_start.as_str()
                {
                    daemon::clear_request_if_matches(request_path, &request);
                }
            }
            return Ok(None);
        }
        return Err(unverified_stop_conflict(Some(&info), lock_path));
    }
    let result_path = paths::web_stop_result_path();
    let _ = fs::remove_file(&result_path);
    let request = daemon::write_request_with_token(request_path, info.pid)?;
    let process_start = if info.process_start.is_empty() {
        process_start_key(info.pid).unwrap_or_default()
    } else {
        info.process_start.clone()
    };
    let deadline = tokio::time::Instant::now() + STOP_WAIT_TIMEOUT;
    let mut stopped = false;
    let mut prepared = false;
    let mut stop_error: Option<String> = None;
    loop {
        if let Some((ok, message)) = read_stop_result(&result_path, &request.token) {
            let _ = fs::remove_file(&result_path);
            if !ok {
                stop_error = Some(if message.is_empty() {
                    "Web 服务退出准备失败".to_string()
                } else {
                    message
                });
                break;
            }
            prepared = true;
        }
        if !process_identity_matches(info.pid, &process_start) {
            stopped = true;
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    if let Some(message) = stop_error {
        daemon::clear_request_if_matches(request_path, &request);
        let _ = fs::remove_file(&result_path);
        return Err(AppError::conflict(message));
    }
    let _ = fs::remove_file(&result_path);
    if !stopped {
        if !prepared || !info_identity_live_at(&info, lock_path, true) {
            daemon::clear_request_if_matches(request_path, &request);
            return Err(AppError::conflict(format!(
                "Web 服务（PID {}）退出准备未完成，已拒绝强制终止",
                info.pid
            )));
        }
        if process_start.is_empty() {
            daemon::clear_request_if_matches(request_path, &request);
            return Err(unverified_stop_conflict(Some(&info), lock_path));
        }
        terminate_process_tree_if_matches(info.pid, Some(&process_start));
        stopped = wait_exit(info.pid, &process_start, daemon::FORCE_WAIT).await;
    }
    daemon::clear_request_if_matches(request_path, &request);
    if stopped {
        clear_info_if_matches(info_path, &info);
        clear_lock_for_pid(lock_path, info.pid);
        if info.port != 0 && !wait_web_port_released(info.port, PORT_RELEASE_TIMEOUT).await {
            return Err(AppError::conflict(format!(
                "Web 服务（PID {}）已停止，但端口 {} 仍被占用，请检查占用进程",
                info.pid, info.port
            )));
        }
        Ok(Some(info.pid))
    } else {
        Err(AppError::conflict(format!(
            "Web 服务（PID {}）未能停止，请稍后重试",
            info.pid
        )))
    }
}

fn read_stop_result(path: &Path, token: &str) -> Option<(bool, String)> {
    let content = fs::read_to_string(path).ok()?;
    let value: serde_json::Value = serde_json::from_str(&content).ok()?;
    if value.get("token").and_then(|item| item.as_str()) != Some(token) {
        return None;
    }
    let ok = value.get("ok").and_then(|item| item.as_bool())?;
    let message = value
        .get("message")
        .and_then(|item| item.as_str())
        .unwrap_or_default()
        .to_string();
    Some((ok, message))
}

fn parse_lock_owner(raw: &str) -> Option<WebLockOwner> {
    serde_json::from_str(raw).ok().or_else(|| {
        raw.trim().parse::<u32>().ok().map(|pid| WebLockOwner {
            pid,
            process_start: None,
        })
    })
}

fn read_lock_owner(path: &Path) -> Option<WebLockOwner> {
    parse_lock_owner(&fs::read_to_string(path).ok()?)
}

fn lock_owner_is_live(owner: &WebLockOwner) -> bool {
    process_identity_matches(owner.pid, owner.process_start.as_deref().unwrap_or(""))
}

fn lock_owner_is_definitely_stale(owner: &WebLockOwner) -> bool {
    if let Some(expected) = owner.process_start.as_deref() {
        if !expected.is_empty() {
            if let Some(actual) = process_start_key(owner.pid) {
                return actual != expected;
            }
        }
    }
    process_name(owner.pid).is_some_and(|name| !daemon::process_looks_like_vpn_cc(&name))
}

fn lock_has_live_holder(path: &Path) -> bool {
    read_lock_owner(path).is_some_and(|owner| lock_owner_is_live(&owner))
}

fn lock_is_old(path: &Path) -> bool {
    fs::metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|time| time.elapsed().ok())
        .is_some_and(|elapsed| elapsed > LOCK_STALE_AFTER)
}

fn active_lock_conflict(pid: u32) -> AppError {
    AppError::conflict(format!(
        "已有 Web 服务在运行（PID {pid}）；如需重启，请先执行 vpn-cc web stop"
    ))
}

fn missing_lock_conflict(info_path: Option<&Path>, lock_path: &Path) -> Option<AppError> {
    if lock_path.exists() {
        return None;
    }
    let info = read_info(info_path?)?;
    if info_identity_matches(&info) {
        return Some(AppError::conflict(format!(
            "Web 信息指向仍在运行的进程（PID {}，端口 {}），但锁文件缺失；已拒绝创建第二实例，请手动确认进程和锁文件后处理",
            info.pid, info.port
        )));
    }
    None
}

fn info_identity_matches(info: &WebInfo) -> bool {
    if !info.process_start.is_empty() {
        return process_identity_matches(info.pid, &info.process_start);
    }
    if !process_identity_matches(info.pid, "") {
        return false;
    }
    let Ok(started) = chrono::DateTime::parse_from_rfc3339(info.started_at.trim()) else {
        return false;
    };
    let Some(process_start) = daemon::process_start_time(info.pid) else {
        return false;
    };
    let Ok(since_epoch) = process_start.duration_since(std::time::UNIX_EPOCH) else {
        return false;
    };
    let Ok(started_ms) = i64::try_from(since_epoch.as_millis()) else {
        return false;
    };
    (started.timestamp_millis() - started_ms).abs() <= 30_000
}

fn process_identity_matches(pid: u32, expected_start: &str) -> bool {
    if !process_is_running(pid) {
        return false;
    }
    if !expected_start.is_empty() {
        return process_start_key(pid).as_deref() == Some(expected_start);
    }
    if let (Some(path), Ok(current)) = (process_path(pid), std::env::current_exe()) {
        let left = crate::paths::canonical_path(&path);
        let right = crate::paths::canonical_path(&current);
        #[cfg(windows)]
        let matches = left
            .to_string_lossy()
            .eq_ignore_ascii_case(right.to_string_lossy().as_ref());
        #[cfg(not(windows))]
        let matches = left == right;
        if matches {
            return true;
        }
    }
    daemon::is_managed_process(pid)
}

fn info_is_stale_at(info: &WebInfo, lock_path: &Path) -> bool {
    if info_identity_matches(info) {
        return false;
    }
    if process_is_running(info.pid) {
        if info.process_start.is_empty() || process_start_key(info.pid).is_none() {
            return false;
        }
    }
    !lock_has_live_holder(lock_path)
}

fn unverified_stop_conflict(info: Option<&WebInfo>, lock_path: &Path) -> AppError {
    let target = info
        .map(|info| format!("PID {}、端口 {}", info.pid, info.port))
        .unwrap_or_else(|| "未知 PID、端口".to_string());
    AppError::conflict(format!(
        "无法确认 Web 服务身份（{target}，锁文件 {}）；已拒绝强制终止，请手动确认进程、锁文件和端口后处理",
        lock_path.display()
    ))
}

fn web_endpoint_responds(info: &WebInfo) -> bool {
    if info.port == 0
        || info.token.is_empty()
        || !info.token.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return false;
    }
    for attempt in 0..3 {
        if probe_web_endpoint(info) {
            return true;
        }
        if attempt < 2 {
            std::thread::sleep(Duration::from_millis(40));
        }
    }
    false
}

fn probe_web_endpoint(info: &WebInfo) -> bool {
    let address = SocketAddr::from(([127, 0, 0, 1], info.port));
    let Ok(mut stream) = TcpStream::connect_timeout(&address, ENDPOINT_TIMEOUT) else {
        return false;
    };
    if stream.set_read_timeout(Some(ENDPOINT_TIMEOUT)).is_err()
        || stream.set_write_timeout(Some(ENDPOINT_TIMEOUT)).is_err()
    {
        return false;
    }
    let request = format!(
        "GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-VPN-CC-Token: {}\r\nConnection: close\r\n\r\n",
        info.port, info.token
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }
    let mut status = String::new();
    BufReader::new(stream)
        .read_line(&mut status)
        .ok()
        .is_some_and(|_| status.split_whitespace().nth(1) == Some("200"))
}

pub(crate) use crate::daemon::process_start_key;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::SystemTime;

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let nonce = SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "vpn-cc-web-{}-{nonce}-{}",
                std::process::id(),
                NEXT_DIR.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).expect("创建测试目录");
            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sample_info(port: u16) -> WebInfo {
        WebInfo {
            pid: std::process::id(),
            port,
            started_at: "2026-12-23T00:00:00Z".to_string(),
            log_path: "test.log".to_string(),
            url: format!("http://127.0.0.1:{port}/"),
            token: "a".repeat(32),
            process_start: process_start_key(std::process::id()).unwrap_or_default(),
        }
    }

    fn write_info(path: &Path, info: &WebInfo) {
        fs::write(path, serde_json::to_vec(info).expect("序列化 Web 信息")).expect("写入 Web 信息");
    }

    fn write_lock(path: &Path, owner: &WebLockOwner) {
        fs::write(path, serde_json::to_vec(owner).expect("序列化锁")).expect("写入锁");
    }

    fn serve_once(token: &str, status: &str) -> (u16, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("绑定测试端口");
        let port = listener.local_addr().unwrap().port();
        let token = token.to_string();
        let status = status.to_string();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("接受测试连接");
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("设置读取超时");
            let mut request = [0u8; 2048];
            let read = stream.read(&mut request).unwrap_or(0);
            let request = String::from_utf8_lossy(&request[..read]).to_ascii_lowercase();
            let authorized = request.contains("get /api/v1/health ")
                && request.contains(&format!("x-vpn-cc-token: {token}"));
            let response =
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            if authorized {
                let _ = stream.write_all(response.as_bytes());
            } else {
                let _ = stream.write_all(
                    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        (port, handle)
    }

    #[test]
    fn occupied_web_port_is_rejected_before_spawn() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("绑定测试端口");
        let port = listener.local_addr().unwrap().port();
        let error = ensure_web_port_available(port).expect_err("端口占用必须报错");
        assert_eq!(error.code, 409);
        assert!(error.message.contains(&format!("Web 端口 {port} 已被占用")));
        assert!(error.message.contains("--web-port"));
        drop(listener);
        ensure_web_port_available(port).expect("端口释放后应可用");
    }

    #[test]
    fn web_lock_blocks_second_instance_and_releases() {
        let dir = TestDir::new();
        let path = dir.0.join("web.lock");
        let lock = WebLock::acquire(&path).expect("获取锁");
        assert!(WebLock::acquire(&path).is_err());
        drop(lock);
        let lock = WebLock::acquire(&path).expect("重新获取锁");
        let owner = read_lock_owner(&path).expect("读取新锁");
        assert_eq!(owner.process_start, process_start_key(std::process::id()));
        drop(lock);
    }

    #[test]
    fn missing_lock_rejects_running_web_process() {
        let dir = TestDir::new();
        let info_path = dir.0.join("web.json");
        let lock_path = dir.0.join("web.lock");
        let info = sample_info(1);
        write_info(&info_path, &info);
        let error = WebLock::acquire_with_info(&lock_path, Some(&info_path)).expect_err("必须拒绝");
        assert!(error.message.contains("锁文件缺失"));
        assert!(!lock_path.exists());
    }

    #[test]
    fn live_info_requires_matching_lock_and_valid_health_token() {
        let dir = TestDir::new();
        let info_path = dir.0.join("web.json");
        let lock_path = dir.0.join("web.lock");
        let (port, server) = serve_once(&"a".repeat(32), "200 OK");
        let mut info = sample_info(port);
        write_info(&info_path, &info);
        write_lock(
            &lock_path,
            &WebLockOwner {
                pid: info.pid,
                process_start: Some(info.process_start.clone()),
            },
        );
        assert!(info_is_live_at(&info, &lock_path, true));
        assert!(!info_is_live_at(&info, &dir.0.join("missing.lock"), true));
        info.token = "b".repeat(32);
        assert!(!info_is_live_at(&info, &lock_path, true));
        server.join().expect("测试服务退出");
    }

    #[test]
    fn stale_process_start_rejects_reused_pid() {
        let dir = TestDir::new();
        let lock_path = dir.0.join("web.lock");
        let mut info = sample_info(1);
        info.process_start = "stale-process-start".to_string();
        write_lock(
            &lock_path,
            &WebLockOwner {
                pid: info.pid,
                process_start: Some(info.process_start.clone()),
            },
        );
        assert!(!info_is_live_at(&info, &lock_path, true));
    }

    #[test]
    fn stale_lock_for_reused_pid_is_retired() {
        if process_start_key(std::process::id()).is_none() {
            return;
        }
        let dir = TestDir::new();
        let path = dir.0.join("web.lock");
        write_lock(
            &path,
            &WebLockOwner {
                pid: std::process::id(),
                process_start: Some("stale-process-start".to_string()),
            },
        );
        let lock = WebLock::acquire(&path).expect("替换陈旧锁");
        let owner = read_lock_owner(&path).expect("读取替换后的锁");
        assert_eq!(owner.process_start, process_start_key(std::process::id()));
        drop(lock);
    }

    #[test]
    fn fresh_malformed_lock_is_not_removed() {
        let dir = TestDir::new();
        let path = dir.0.join("web.lock");
        fs::write(&path, "").expect("写入异常锁");
        assert!(WebLock::acquire(&path).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "");
    }

    #[test]
    fn legacy_lock_with_running_process_is_not_retired() {
        let dir = TestDir::new();
        let path = dir.0.join("web.lock");
        fs::write(&path, std::process::id().to_string()).expect("写入旧版锁");
        assert!(WebLock::acquire(&path).is_err());
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            std::process::id().to_string()
        );
    }

    #[tokio::test]
    async fn waits_for_web_port_release() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("绑定测试端口");
        let port = listener.local_addr().unwrap().port();
        assert!(!web_port_available(port));
        assert!(!wait_web_port_released(port, Duration::from_millis(80)).await);
        drop(listener);
        assert!(wait_web_port_released(port, Duration::from_secs(1)).await);
    }

    #[tokio::test]
    async fn wait_exit_rejects_reused_pid_identity() {
        let pid = std::process::id();
        assert!(wait_exit(pid, "previous-instance", Duration::ZERO).await);
        assert!(wait_exit(999_999, "", Duration::ZERO).await);
        if let Some(current) = process_start_key(pid) {
            assert!(!wait_exit(pid, &current, Duration::ZERO).await);
        }
    }

    #[tokio::test]
    async fn stop_refuses_unverified_running_process() {
        let dir = TestDir::new();
        let info_path = dir.0.join("web.json");
        let lock_path = dir.0.join("web.lock");
        let request_path = dir.0.join("stop.json");
        let info = sample_info(1);
        write_info(&info_path, &info);
        let error = stop_with_paths(&info_path, &lock_path, &request_path)
            .await
            .expect_err("必须拒绝未验证进程");
        assert!(error.message.contains("已拒绝强制终止"));
        assert!(process_is_running(info.pid));
        assert!(info_path.exists());
        assert!(!request_path.exists());
    }

    #[tokio::test]
    async fn stop_refuses_reused_pid_with_live_lock() {
        let dir = TestDir::new();
        let info_path = dir.0.join("web.json");
        let lock_path = dir.0.join("web.lock");
        let request_path = dir.0.join("stop.json");
        let mut info = sample_info(1);
        info.process_start = "stale-process-start".to_string();
        write_info(&info_path, &info);
        write_lock(
            &lock_path,
            &WebLockOwner {
                pid: info.pid,
                process_start: process_start_key(info.pid),
            },
        );
        let error = stop_with_paths(&info_path, &lock_path, &request_path)
            .await
            .expect_err("必须拒绝 PID 复用");
        assert!(error.message.contains("已拒绝强制终止"));
        assert!(process_is_running(info.pid));
        assert!(info_path.exists());
        assert!(!request_path.exists());
    }

    #[tokio::test]
    async fn stop_clears_stale_info_for_dead_process() {
        let dir = TestDir::new();
        let info_path = dir.0.join("web.json");
        let lock_path = dir.0.join("web.lock");
        let request_path = dir.0.join("stop.json");
        let mut info = sample_info(1);
        info.pid = 999_999;
        info.process_start = "dead".to_string();
        write_info(&info_path, &info);
        write_lock(
            &lock_path,
            &WebLockOwner {
                pid: info.pid,
                process_start: Some("dead".to_string()),
            },
        );
        assert_eq!(
            stop_with_paths(&info_path, &lock_path, &request_path)
                .await
                .unwrap(),
            None
        );
        assert!(!info_path.exists());
        assert!(!lock_path.exists());
    }
}
