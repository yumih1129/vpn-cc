use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::{AppError, AppResult};
use crate::paths;
use crate::system_proxy::{process_is_running, process_name};

#[cfg(unix)]
extern "C" {
    fn setsid() -> i32;
}
pub const SERVE_SUBCOMMAND: &str = "__serve";
pub const START_TIMEOUT: Duration = Duration::from_secs(40);
pub const STOP_TIMEOUT: Duration = Duration::from_secs(8);
pub const RELOAD_TIMEOUT: Duration = Duration::from_secs(20);
pub const FORCE_WAIT: Duration = Duration::from_secs(3);
pub const CONTROL_POLL: Duration = Duration::from_millis(200);
const READY_POLL: Duration = Duration::from_millis(120);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonInfo {
    pub pid: u32,
    pub started_at: String,
    #[serde(default)]
    pub core_pid: Option<u32>,
    pub log_path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ControlRequest {
    pub owner_pid: u32,
}

pub fn process_looks_like_vpn_cc(name: &str) -> bool {
    let lower = name.trim().trim_matches('"').to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    stem.starts_with("vpn-cc")
}

pub fn is_managed_process(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    process_name(pid).is_some_and(|name| process_looks_like_vpn_cc(&name))
}

pub fn write_info(path: &Path, info: &DaemonInfo) -> AppResult<()> {
    crate::store::atomic_write_json(path, info)
}

pub fn read_info(path: &Path) -> Option<DaemonInfo> {
    let content = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&content).ok()
}

pub fn live_info(path: &Path) -> Option<DaemonInfo> {
    let info = read_info(path)?;
    is_managed_process(info.pid).then_some(info)
}

pub fn clear_info(path: &Path, pid: u32) {
    if let Some(info) = read_info(path) {
        if info.pid != pid {
            return;
        }
    }
    let _ = std::fs::remove_file(path);
}

pub fn write_request(path: &Path, owner_pid: u32) -> AppResult<()> {
    crate::store::atomic_write_json(path, &ControlRequest { owner_pid })
}

pub fn read_request(path: &Path) -> Option<ControlRequest> {
    let content = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&content).ok()
}

pub fn take_request(path: &Path, owner_pid: u32) -> bool {
    let Some(request) = read_request(path) else {
        return false;
    };
    if request.owner_pid != owner_pid {
        return false;
    }
    let _ = std::fs::remove_file(path);
    true
}

pub fn clear_request(path: &Path) {
    let _ = std::fs::remove_file(path);
}

#[derive(Debug)]
pub struct DaemonLock {
    path: PathBuf,
}

impl DaemonLock {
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
                    let mut holder = std::fs::read_to_string(path)
                        .ok()
                        .and_then(|text| text.trim().parse::<u32>().ok());
                    if holder.is_none() {
                        std::thread::sleep(std::time::Duration::from_millis(50));
                        holder = std::fs::read_to_string(path)
                            .ok()
                            .and_then(|text| text.trim().parse::<u32>().ok());
                    }
                    if let Some(pid) = holder {
                        if process_is_running(pid) {
                            return Err(AppError::conflict(format!(
                                "已有后台守护进程运行（PID {pid}）；如需重启，请先执行 vpn-cc stop"
                            )));
                        }
                    }
                    let _ = std::fs::remove_file(path);
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(AppError::conflict("无法获取后台守护进程锁，请稍后重试"))
    }
}

impl Drop for DaemonLock {
    fn drop(&mut self) {
        let mine = std::process::id().to_string();
        let current = std::fs::read_to_string(&self.path).unwrap_or_default();
        if current.trim() == mine {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

const LOG_ROTATE_BYTES: u64 = 1024 * 1024;

pub(crate) fn rotate_log(log_path: &Path) {
    let Ok(metadata) = std::fs::metadata(log_path) else {
        return;
    };
    if metadata.len() <= LOG_ROTATE_BYTES {
        return;
    }
    let rotated = log_path.with_extension("log.1");
    let _ = std::fs::remove_file(&rotated);
    if std::fs::rename(log_path, &rotated).is_err() {
        if let Ok(content) = std::fs::read(log_path) {
            if std::fs::write(&rotated, &content).is_ok() {
                let _ = std::fs::write(log_path, b"");
            }
        }
    }
}

pub fn spawn_detached(extra_args: &[String], log_path: &Path) -> AppResult<u32> {
    let mut args = extra_args.to_vec();
    args.push(SERVE_SUBCOMMAND.to_string());
    spawn_detached_args(&args, log_path)
}

#[cfg(windows)]
struct StdHandleInheritGuard {
    saved: Vec<(isize, u32)>,
}

#[cfg(windows)]
impl StdHandleInheritGuard {
    fn clear() -> Self {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetStdHandle(n_std_handle: u32) -> isize;
            fn GetHandleInformation(h_object: isize, lpdwflags: *mut u32) -> i32;
            fn SetHandleInformation(h_object: isize, dw_mask: u32, dw_flags: u32) -> i32;
        }
        const STD_INPUT_HANDLE: u32 = -10i32 as u32;
        const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
        const STD_ERROR_HANDLE: u32 = -12i32 as u32;
        const HANDLE_FLAG_INHERIT: u32 = 0x1;
        let mut saved = Vec::new();
        for id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            unsafe {
                let handle = GetStdHandle(id);
                if handle == 0 || handle == -1 {
                    continue;
                }
                let mut flags = 0u32;
                if GetHandleInformation(handle, &mut flags) == 0 {
                    continue;
                }
                if flags & HANDLE_FLAG_INHERIT != 0 {
                    if SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) != 0 {
                        saved.push((handle, flags & HANDLE_FLAG_INHERIT));
                    }
                }
            }
        }
        Self { saved }
    }
}

#[cfg(windows)]
impl Drop for StdHandleInheritGuard {
    fn drop(&mut self) {
        #[link(name = "kernel32")]
        extern "system" {
            fn SetHandleInformation(h_object: isize, dw_mask: u32, dw_flags: u32) -> i32;
        }
        const HANDLE_FLAG_INHERIT: u32 = 0x1;
        for (handle, flags) in &self.saved {
            unsafe {
                SetHandleInformation(*handle, HANDLE_FLAG_INHERIT, *flags);
            }
        }
    }
}

pub fn spawn_detached_args(args: &[String], log_path: &Path) -> AppResult<u32> {
    let exe = std::env::current_exe()
        .map_err(|error| AppError::internal(format!("无法解析当前可执行文件：{error}")))?;
    let exe = paths::canonical_path(&exe);
    if let Some(parent) = log_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    rotate_log(log_path);
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)?;
    let stderr = log.try_clone()?;
    let mut command = Command::new(&exe);
    command.args(args);
    command.current_dir(paths::layout_root());
    command
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(stderr));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            command.pre_exec(|| {
                if setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    let _inherit_guard = StdHandleInheritGuard::clear();
    let child = command
        .spawn()
        .map_err(|error| AppError::internal(format!("后台进程启动失败：{error}")))?;
    Ok(child.id())
}

pub async fn wait_ready(info_path: &Path, child_pid: u32, timeout: Duration) -> Option<DaemonInfo> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(info) = read_info(info_path) {
            if info.core_pid.is_some() && is_managed_process(info.pid) {
                return Some(info);
            }
        }
        if !process_is_running(child_pid) || Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(READY_POLL).await;
    }
}

pub async fn wait_exit(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if !process_is_running(pid) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(READY_POLL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vpn-cc-daemon-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        dir
    }

    #[test]
    fn matches_vpn_cc_process_names() {
        assert!(process_looks_like_vpn_cc("vpn-cc"));
        assert!(process_looks_like_vpn_cc("vpn-cc.exe"));
        assert!(process_looks_like_vpn_cc("VPN-CC-0.2.2-windows-x64.exe"));
        assert!(process_looks_like_vpn_cc("\"vpn-cc.exe\""));
        assert!(!process_looks_like_vpn_cc("xray.exe"));
        assert!(!process_looks_like_vpn_cc("mihomo"));
        assert!(!process_looks_like_vpn_cc(""));
    }

    #[test]
    fn writes_and_reads_daemon_info() {
        let dir = temp_dir("info");
        let path = dir.join("daemon.json");
        let info = DaemonInfo {
            pid: 4321,
            started_at: "2026-12-21T10:00:00+08:00".to_string(),
            core_pid: Some(8765),
            log_path: "/tmp/daemon.log".to_string(),
        };
        write_info(&path, &info).expect("写入 daemon 信息");
        let loaded = read_info(&path).expect("读取 daemon 信息");
        assert_eq!(loaded.pid, 4321);
        assert_eq!(loaded.core_pid, Some(8765));
        assert_eq!(loaded.log_path, "/tmp/daemon.log");
        clear_info(&path, 1111);
        assert!(read_info(&path).is_some(), "PID 不匹配时不应清理");
        clear_info(&path, 4321);
        assert!(read_info(&path).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn control_request_requires_matching_owner() {
        let dir = temp_dir("request");
        let path = dir.join("stop.request");
        write_request(&path, 1000).expect("写入请求");
        assert!(!take_request(&path, 2000), "PID 不匹配不应消费请求");
        assert!(read_request(&path).is_some());
        assert!(take_request(&path, 1000), "PID 匹配应消费请求");
        assert!(read_request(&path).is_none(), "消费后应删除请求文件");
        assert!(!take_request(&path, 1000));
        write_request(&path, 1000).expect("重新写入");
        clear_request(&path);
        assert!(read_request(&path).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_lock_rejects_live_holder_and_cleans_stale() {
        let dir = temp_dir("lock");
        let path = dir.join("daemon.lock");
        std::fs::write(&path, format!("{}", std::process::id())).expect("写入持锁 PID");
        let conflict = DaemonLock::acquire(&path).expect_err("当前进程持锁应冲突");
        assert!(conflict.message.contains("已有后台守护进程运行"));
        std::fs::write(&path, "4294967295").expect("写入失效 PID");
        let lock = DaemonLock::acquire(&path).expect("失效锁应可接管");
        let holder: u32 = std::fs::read_to_string(&path)
            .expect("读取锁文件")
            .trim()
            .parse()
            .expect("锁文件应为当前 PID");
        assert_eq!(holder, std::process::id());
        drop(lock);
        assert!(!path.exists(), "释放后应删除锁文件");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
