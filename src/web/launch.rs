use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::daemon;
use crate::error::{AppError, AppResult};
use crate::paths;
use crate::system_proxy::{process_is_running, terminate_process};

const READY_TIMEOUT: Duration = Duration::from_secs(15);
const READY_POLL: Duration = Duration::from_millis(120);
const STOP_WAIT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebInfo {
    pub pid: u32,
    pub port: u16,
    pub started_at: String,
    pub log_path: String,
    pub url: String,
    pub token: String,
}

impl WebInfo {
    pub fn open_url(&self) -> String {
        format!("{}/?token={}", self.url.trim_end_matches('/'), self.token)
    }
}

#[derive(Clone, Debug)]
pub struct LaunchOutcome {
    pub info: WebInfo,
    pub already_running: bool,
}

pub struct WebLock {
    path: PathBuf,
}

impl WebLock {
    pub fn acquire(path: &Path) -> AppResult<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        for _ in 0..2 {
            match OpenOptions::new().write(true).create_new(true).open(path) {
                Ok(mut file) => {
                    let _ = write!(file, "{}", std::process::id());
                    let _ = file.sync_all();
                    return Ok(Self {
                        path: path.to_path_buf(),
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let holder = std::fs::read_to_string(path)
                        .ok()
                        .and_then(|text| text.trim().parse::<u32>().ok());
                    if let Some(pid) = holder {
                        if process_is_running(pid) && daemon::is_managed_process(pid) {
                            return Err(AppError::conflict(format!(
                                "已有 Web 服务在运行（PID {pid}）；如需重启，请先执行 vpn-cc web stop"
                            )));
                        }
                    }
                    let _ = std::fs::remove_file(path);
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(AppError::conflict("无法获取 Web 服务锁，请稍后重试"))
    }
}

impl Drop for WebLock {
    fn drop(&mut self) {
        let mine = std::process::id().to_string();
        let current = std::fs::read_to_string(&self.path).unwrap_or_default();
        if current.trim() == mine {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

pub fn read_info(path: &Path) -> Option<WebInfo> {
    let content = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&content).ok()
}

fn info_is_live(info: &WebInfo) -> bool {
    if !daemon::is_managed_process(info.pid) || !process_is_running(info.pid) {
        return false;
    }
    let lock_holder = std::fs::read_to_string(paths::web_lock_path())
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok());
    if let Some(holder) = lock_holder {
        if holder != info.pid {
            return false;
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
    if let Some(info) = read_info(&paths::web_path()) {
        if pid != 0 && info.pid != pid {
            return;
        }
    }
    let _ = std::fs::remove_file(paths::web_path());
}

pub fn cleanup_request() {
    let _ = std::fs::remove_file(paths::web_stop_request_path());
}

pub fn generate_token() -> String {
    let mut bytes = [0u8; 16];
    if getrandom::getrandom(&mut bytes).is_err() {
        let stamp = chrono::Local::now()
            .timestamp_nanos_opt()
            .unwrap_or_default()
            .to_string();
        return format!("{:032x}", stamp.parse::<u128>().unwrap_or(0));
    }
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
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

async fn wait_ready(info_path: &Path, child_pid: u32, _port: u16) -> Option<WebInfo> {
    let deadline = tokio::time::Instant::now() + READY_TIMEOUT;
    loop {
        if let Some(info) = read_info(info_path) {
            if info_is_live(&info)
                && tokio::time::timeout(
                    Duration::from_millis(400),
                    tokio::net::TcpStream::connect(("127.0.0.1", info.port)),
                )
                .await
                .is_ok()
            {
                return Some(info);
            }
        }
        if !process_is_running(child_pid) || tokio::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(READY_POLL).await;
    }
}

pub async fn launch(port: u16, base_args: &[String], log_path: &Path) -> AppResult<LaunchOutcome> {
    if let Some(info) = live_info() {
        return Ok(LaunchOutcome {
            info,
            already_running: true,
        });
    }
    let mut args = base_args.to_vec();
    args.push("__web-serve".to_string());
    args.push("--web-port".to_string());
    args.push(port.to_string());
    let child = daemon::spawn_detached_args(&args, log_path)?;
    match wait_ready(&paths::web_path(), child, port).await {
        Some(info) => Ok(LaunchOutcome {
            info,
            already_running: false,
        }),
        None => Err(AppError::internal(format!(
            "Web 服务在 {} 秒内未就绪，请查看日志：{}",
            READY_TIMEOUT.as_secs(),
            log_path.display()
        ))),
    }
}

pub async fn stop() -> AppResult<Option<u32>> {
    let Some(info) = live_info() else {
        clear_info(0);
        cleanup_request();
        return Ok(None);
    };
    let request = paths::web_stop_request_path();
    daemon::write_request(&request, info.pid)?;
    let mut stopped = daemon::wait_exit(info.pid, STOP_WAIT_TIMEOUT).await;
    if !stopped {
        terminate_process(info.pid);
        stopped = daemon::wait_exit(info.pid, daemon::FORCE_WAIT).await;
    }
    daemon::clear_request(&request);
    if stopped {
        clear_info(info.pid);
        Ok(Some(info.pid))
    } else {
        Err(AppError::conflict(format!(
            "Web 服务（PID {}）未能停止，请稍后重试",
            info.pid
        )))
    }
}
