pub mod control;

use std::collections::HashMap;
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
pub const STOP_TIMEOUT: Duration = Duration::from_secs(60);
pub const RELOAD_TIMEOUT: Duration = Duration::from_secs(20);
pub const SWITCH_TIMEOUT: Duration = Duration::from_secs(90);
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
    #[serde(default)]
    pub process_start: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ControlRequest {
    pub owner_pid: u32,
    #[serde(default)]
    pub owner_process_start: Option<String>,
    #[serde(default)]
    pub token: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoreSwitchRequest {
    pub owner_pid: u32,
    #[serde(default)]
    pub owner_process_start: Option<String>,
    pub token: String,
    pub kind: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoreSwitchResultFile {
    pub token: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_kind: Option<String>,
    #[serde(default)]
    pub was_running: bool,
    #[serde(default)]
    pub switched: bool,
    #[serde(default)]
    pub started: bool,
    #[serde(default)]
    pub fallback_to_system_proxy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_switch_error: Option<String>,
    #[serde(default)]
    pub message: String,
}

pub fn process_looks_like_vpn_cc(name: &str) -> bool {
    let lower = name.trim().trim_matches('"').to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    if stem == "vpn-cc" {
        return true;
    }
    let Some(version) = stem.strip_prefix("vpn-cc-") else {
        return false;
    };
    let mut parts = version.split('-').filter(|part| !part.is_empty());
    parts.next().is_some_and(|part| {
        !part.is_empty() && part.chars().next().is_some_and(|ch| ch.is_ascii_digit())
    })
}

fn executable_digest(path: &Path) -> Option<([u8; 32], u64)> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).ok()?;
    let len = bytes.len() as u64;
    let digest = Sha256::digest(&bytes).into();
    Some((digest, len))
}

static CURRENT_IDENTITY: std::sync::OnceLock<Option<([u8; 32], u64)>> = std::sync::OnceLock::new();
static IDENTITY_CACHE: std::sync::Mutex<
    Option<HashMap<(PathBuf, u64, std::time::SystemTime), bool>>,
> = std::sync::Mutex::new(None);

fn same_executable_path(left: &Path, right: &Path) -> bool {
    let left = crate::paths::canonical_path(left);
    let right = crate::paths::canonical_path(right);
    #[cfg(windows)]
    {
        left.to_string_lossy()
            .eq_ignore_ascii_case(right.to_string_lossy().as_ref())
    }
    #[cfg(not(windows))]
    {
        left == right
    }
}

fn cached_executable_identity(path: &Path, current_identity: ([u8; 32], u64)) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    let Ok(modified) = metadata.modified() else {
        return false;
    };
    let path = crate::paths::canonical_path(path);
    let key = (path.clone(), metadata.len(), modified);
    if let Some(cached) = IDENTITY_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .as_ref()
        .and_then(|cache| cache.get(&key))
        .copied()
    {
        return cached;
    }
    let same = executable_digest(&path)
        .is_some_and(|actual| actual == current_identity && actual.1 == metadata.len());
    IDENTITY_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get_or_insert_with(HashMap::new)
        .insert(key, same);
    same
}

fn executable_or_name_matches(executable_matches: bool, name: Option<&str>) -> bool {
    executable_matches || name.is_some_and(|name| process_looks_like_vpn_cc(name))
}

pub fn is_managed_process(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let mut executable_matches = false;
    if let (Some(path), Ok(current)) = (
        crate::system_proxy::process_path(pid),
        std::env::current_exe(),
    ) {
        if same_executable_path(&path, &current) {
            return true;
        }
        if let Some(current) = *CURRENT_IDENTITY.get_or_init(|| executable_digest(&current)) {
            executable_matches = cached_executable_identity(&path, current);
        }
    }
    executable_or_name_matches(executable_matches, process_name(pid).as_deref())
}

pub(crate) fn process_start_key(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        let content = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let (_, rest) = content.rsplit_once(')')?;
        let start = rest.split_whitespace().nth(19)?;
        return Some(format!("linux:{start}"));
    }
    #[cfg(windows)]
    {
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct FileTime {
            low: u32,
            high: u32,
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut std::ffi::c_void;
            fn GetProcessTimes(
                process: *mut std::ffi::c_void,
                creation: *mut FileTime,
                exit: *mut FileTime,
                kernel: *mut FileTime,
                user: *mut FileTime,
            ) -> i32;
            fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
        }
        let handle = unsafe { OpenProcess(0x1000, 0, pid) };
        if handle.is_null() {
            return None;
        }
        let mut creation = FileTime { low: 0, high: 0 };
        let mut exit = FileTime { low: 0, high: 0 };
        let mut kernel = FileTime { low: 0, high: 0 };
        let mut user = FileTime { low: 0, high: 0 };
        let ok =
            unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
        unsafe {
            CloseHandle(handle);
        }
        if ok == 0 {
            return None;
        }
        let ticks = ((creation.high as u64) << 32) | creation.low as u64;
        return Some(format!("windows:{ticks}"));
    }
    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("/bin/ps")
            .args(["-o", "lstart=", "-p", &pid.to_string()])
            .env("LC_ALL", "C")
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let normalized = text.split_whitespace().collect::<Vec<_>>().join(" ");
        return (!normalized.is_empty()).then(|| format!("macos-ps:{normalized}"));
    }
    #[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
    {
        let output = std::process::Command::new("ps")
            .args(["-o", "lstart=", "-p", &pid.to_string()])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let normalized = text.split_whitespace().collect::<Vec<_>>().join(" ");
        return (!normalized.is_empty()).then(|| format!("unix:{normalized}"));
    }
    #[cfg(not(any(windows, unix)))]
    {
        None
    }
}

pub(crate) fn process_start_time(pid: u32) -> Option<std::time::SystemTime> {
    if pid == 0 {
        return None;
    }
    let millis = process_start_epoch_millis(pid)?;
    Some(std::time::UNIX_EPOCH + std::time::Duration::from_millis(millis))
}

#[cfg(target_os = "linux")]
fn process_start_epoch_millis(pid: u32) -> Option<u64> {
    #[link(name = "c")]
    extern "C" {
        fn sysconf(name: i32) -> i64;
    }
    const SC_CLK_TCK: i32 = 2;
    let content = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, rest) = content.rsplit_once(')')?;
    let ticks = rest.split_whitespace().nth(19)?.parse::<u64>().ok()?;
    let stat = std::fs::read_to_string("/proc/stat").ok()?;
    let btime = stat.lines().find_map(|line| {
        line.strip_prefix("btime ")
            .and_then(|value| value.trim().parse::<u64>().ok())
    })?;
    let clk = unsafe { sysconf(SC_CLK_TCK) };
    let clk = if clk > 0 { clk as u64 } else { 100 };
    let millis = btime
        .saturating_mul(1000)
        .saturating_add(ticks.saturating_mul(1000) / clk);
    Some(millis)
}

#[cfg(windows)]
fn process_start_epoch_millis(pid: u32) -> Option<u64> {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut std::ffi::c_void;
        fn GetProcessTimes(
            process: *mut std::ffi::c_void,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    }
    let handle = unsafe { OpenProcess(0x1000, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut creation = FileTime { low: 0, high: 0 };
    let mut exit = FileTime { low: 0, high: 0 };
    let mut kernel = FileTime { low: 0, high: 0 };
    let mut user = FileTime { low: 0, high: 0 };
    let ok = unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 {
        return None;
    }
    let ticks = ((creation.high as u64) << 32) | creation.low as u64;
    let since_1601_ms = i128::from(ticks / 10_000);
    const EPOCH_DIFF_MS: i128 = 11_644_473_600_000;
    let unix_ms = since_1601_ms - EPOCH_DIFF_MS;
    (unix_ms >= 0).then(|| unix_ms as u64)
}

#[cfg(target_os = "macos")]
fn process_start_epoch_millis(pid: u32) -> Option<u64> {
    #[repr(C)]
    struct ProcBsdInfo {
        flags: u32,
        status: u32,
        xstatus: u32,
        pid: u32,
        ppid: u32,
        uid: u32,
        gid: u32,
        ruid: u32,
        rgid: u32,
        svuid: u32,
        svgid: u32,
        reserved: u32,
        command: [u8; 16],
        name: [u8; 32],
        nfiles: u32,
        pgid: u32,
        pjobc: u32,
        tdev: u32,
        tpgid: u32,
        nice: i32,
        start_seconds: u64,
        start_micros: u64,
    }
    #[link(name = "c")]
    extern "C" {
        fn proc_pidinfo(
            pid: i32,
            flavor: i32,
            arg: u64,
            buffer: *mut std::ffi::c_void,
            size: i32,
        ) -> i32;
    }
    let mut info = ProcBsdInfo {
        flags: 0,
        status: 0,
        xstatus: 0,
        pid: 0,
        ppid: 0,
        uid: 0,
        gid: 0,
        ruid: 0,
        rgid: 0,
        svuid: 0,
        svgid: 0,
        reserved: 0,
        command: [0; 16],
        name: [0; 32],
        nfiles: 0,
        pgid: 0,
        pjobc: 0,
        tdev: 0,
        tpgid: 0,
        nice: 0,
        start_seconds: 0,
        start_micros: 0,
    };
    let size = std::mem::size_of::<ProcBsdInfo>() as i32;
    let read = unsafe {
        proc_pidinfo(
            pid as i32,
            3,
            0,
            (&mut info as *mut ProcBsdInfo).cast(),
            size,
        )
    };
    if read < size || info.pid != pid {
        return None;
    }
    Some(
        info.start_seconds
            .saturating_mul(1000)
            .saturating_add(info.start_micros / 1000),
    )
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn process_start_epoch_millis(pid: u32) -> Option<u64> {
    let output = std::process::Command::new("ps")
        .args(["-o", "etimes=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let elapsed = String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse::<u64>()
        .ok()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_millis() as u64;
    Some(now.saturating_sub(elapsed.saturating_mul(1000)))
}

#[cfg(not(any(unix, windows)))]
fn process_start_epoch_millis(_pid: u32) -> Option<u64> {
    None
}

fn normalized_start(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|value| !value.is_empty())
}

fn identity_matches(pid: u32, expected: Option<&str>) -> bool {
    normalized_start(expected)
        .is_some_and(|expected| process_start_key(pid).as_deref() == Some(expected))
}

fn record_not_older_than_process_by(
    mtime: std::time::SystemTime,
    process_start: std::time::SystemTime,
    slack: Duration,
) -> bool {
    if process_start > mtime {
        return process_start
            .duration_since(mtime)
            .is_ok_and(|gap| gap <= slack);
    }
    true
}

fn legacy_info_identity_matches(path: &Path, info: &DaemonInfo) -> bool {
    let Some(process_start) = process_start_time(info.pid) else {
        return false;
    };
    let Ok(started_at) = chrono::DateTime::parse_from_rfc3339(info.started_at.trim()) else {
        return false;
    };
    let started_ms = started_at.timestamp_millis();
    let Ok(since_epoch) = process_start.duration_since(std::time::UNIX_EPOCH) else {
        return false;
    };
    let process_ms = i64::try_from(since_epoch.as_millis()).ok();
    if !process_ms.is_some_and(|process_ms| started_ms.abs_diff(process_ms) <= 30_000) {
        return false;
    }
    let Ok(mtime) = std::fs::metadata(path).and_then(|metadata| metadata.modified()) else {
        return false;
    };
    record_not_older_than_process_by(mtime, process_start, Duration::from_secs(5))
}

pub(crate) fn legacy_lock_identity_matches(path: &Path, pid: u32) -> bool {
    let Some(process_start) = process_start_time(pid) else {
        return false;
    };
    let Ok(mtime) = std::fs::metadata(path).and_then(|metadata| metadata.modified()) else {
        return false;
    };
    record_not_older_than_process_by(mtime, process_start, Duration::from_secs(5))
}

pub fn write_info(path: &Path, info: &DaemonInfo) -> AppResult<()> {
    let mut normalized = info.clone();
    if normalized.process_start.is_none() && normalized.pid == std::process::id() {
        normalized.process_start = process_start_key(normalized.pid);
    }
    crate::store::atomic_write_json(path, &normalized)
}

pub fn read_info(path: &Path) -> Option<DaemonInfo> {
    let content = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&content).ok()
}

pub(crate) fn sync_core_pid(path: &Path, core_pid: Option<u32>) -> bool {
    let Ok(content) = std::fs::read_to_string(path) else {
        return false;
    };
    let Ok(mut info) = serde_json::from_str::<DaemonInfo>(&content) else {
        return false;
    };
    if info.pid != std::process::id()
        || !process_is_running(info.pid)
        || !is_managed_process(info.pid)
        || info.process_start.as_deref() != process_start_key(info.pid).as_deref()
    {
        return false;
    }
    info.core_pid = core_pid;
    let Ok(body) = serde_json::to_string_pretty(&info) else {
        return false;
    };
    crate::store::replace_text_file_if_matches(path, &content, &format!("{body}\n"))
}

pub fn live_info(path: &Path) -> Option<DaemonInfo> {
    let info = read_info(path)?;
    if info.pid == 0 || !process_is_running(info.pid) {
        return None;
    }
    let verified = match normalized_start(info.process_start.as_deref()) {
        Some(_) => identity_matches(info.pid, info.process_start.as_deref()),
        None => is_managed_process(info.pid) && legacy_info_identity_matches(path, &info),
    };
    verified.then_some(info)
}

pub fn clear_info(path: &Path, pid: u32) {
    let Ok(content) = std::fs::read_to_string(path) else {
        return;
    };
    if let Ok(info) = serde_json::from_str::<DaemonInfo>(&content) {
        if info.pid != pid {
            return;
        }
        if let Some(expected) = normalized_start(info.process_start.as_deref()) {
            if process_is_running(pid) && process_start_key(pid).as_deref() != Some(expected) {
                return;
            }
        }
    }
    let _ = crate::store::remove_file_if_matches(path, &content);
}

pub fn write_request_with_token(path: &Path, owner_pid: u32) -> AppResult<ControlRequest> {
    let request = new_control_request(owner_pid);
    crate::store::atomic_write_json(path, &request)?;
    Ok(request)
}

fn new_control_request(owner_pid: u32) -> ControlRequest {
    static REQUEST_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = REQUEST_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    ControlRequest {
        owner_pid,
        owner_process_start: process_start_key(owner_pid),
        token: format!("{}:{stamp}:{seq}", std::process::id()),
    }
}

fn next_switch_token() -> String {
    static SWITCH_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = SWITCH_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("{}-{stamp}-{seq}", std::process::id())
}

fn switch_request_path(token: &str) -> PathBuf {
    paths::core_switch_dir().join(format!("{token}.request.json"))
}

fn switch_result_path(token: &str) -> PathBuf {
    paths::core_switch_dir().join(format!("{token}.result.json"))
}

fn cleanup_stale_switch_files(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let is_switch_file = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                name.ends_with(".request.json") || name.ends_with(".result.json")
            });
        if !is_switch_file {
            continue;
        }
        let stale = entry
            .metadata()
            .ok()
            .and_then(|meta| meta.modified().ok())
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age > Duration::from_secs(3600));
        if stale {
            let _ = std::fs::remove_file(path);
        }
    }
}

pub fn write_switch_request(owner_pid: u32, kind: &str) -> AppResult<CoreSwitchRequest> {
    let dir = paths::core_switch_dir();
    std::fs::create_dir_all(&dir)?;
    cleanup_stale_switch_files(&dir);
    let request = CoreSwitchRequest {
        owner_pid,
        owner_process_start: process_start_key(owner_pid),
        token: next_switch_token(),
        kind: kind.to_string(),
    };
    crate::store::atomic_write_json(&switch_request_path(&request.token), &request)?;
    Ok(request)
}

pub fn remove_switch_request(request: &CoreSwitchRequest) {
    let path = switch_request_path(&request.token);
    if let Ok(content) = std::fs::read_to_string(&path) {
        if serde_json::from_str::<CoreSwitchRequest>(&content)
            .ok()
            .as_ref()
            == Some(request)
        {
            let _ = crate::store::remove_file_if_matches(&path, &content);
        }
    }
}

pub fn take_switch_request(owner_pid: u32) -> Option<CoreSwitchRequest> {
    let dir = paths::core_switch_dir();
    cleanup_stale_switch_files(&dir);
    let entries = std::fs::read_dir(&dir).ok()?;
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".request.json"))
        })
        .collect();
    paths.sort();
    for path in paths {
        let Ok(content) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(request) = serde_json::from_str::<CoreSwitchRequest>(&content) else {
            continue;
        };
        if request.owner_pid != owner_pid || request.token.is_empty() {
            continue;
        }
        let Some(expected) = normalized_start(request.owner_process_start.as_deref()) else {
            continue;
        };
        if process_start_key(owner_pid).as_deref() != Some(expected) {
            continue;
        }
        if crate::store::remove_file_if_matches(&path, &content) {
            return Some(request);
        }
    }
    None
}

pub fn write_switch_result(result: &CoreSwitchResultFile) -> AppResult<()> {
    let dir = paths::core_switch_dir();
    std::fs::create_dir_all(&dir)?;
    crate::store::atomic_write_json(&switch_result_path(&result.token), result)
}

pub fn read_switch_result(token: &str) -> Option<CoreSwitchResultFile> {
    let content = std::fs::read_to_string(switch_result_path(token)).ok()?;
    let result: CoreSwitchResultFile = serde_json::from_str(&content).ok()?;
    (result.token == token).then_some(result)
}

pub fn clear_switch_result(token: &str) {
    let path = switch_result_path(token);
    let _ = std::fs::remove_file(path);
}

pub(crate) fn write_request_if_absent(path: &Path, owner_pid: u32) -> AppResult<()> {
    let request = new_control_request(owner_pid);
    let body = serde_json::to_vec(&request)
        .map_err(|error| AppError::internal(format!("控制请求序列化失败：{error}")))?;
    let mut file = match OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            if !retire_stale_request(path, owner_pid) {
                return Err(error.into());
            }
            OpenOptions::new().write(true).create_new(true).open(path)?
        }
        Err(error) => return Err(error.into()),
    };
    if let Err(error) = file.write_all(&body).and_then(|_| file.sync_all()) {
        drop(file);
        if let Ok(content) = std::fs::read_to_string(path) {
            if serde_json::from_str::<ControlRequest>(&content)
                .ok()
                .as_ref()
                == Some(&request)
            {
                let _ = crate::store::remove_file_if_matches(path, &content);
            }
        }
        return Err(error.into());
    }
    Ok(())
}

fn retire_stale_request(path: &Path, owner_pid: u32) -> bool {
    let Ok(content) = std::fs::read_to_string(path) else {
        return false;
    };
    match serde_json::from_str::<ControlRequest>(&content) {
        Ok(existing) if existing.owner_pid != owner_pid => false,
        Ok(existing) => {
            if !existing.token.is_empty()
                && existing
                    .owner_process_start
                    .as_deref()
                    .and_then(|value| normalized_start(Some(value)))
                    .is_some_and(|expected| {
                        process_start_key(owner_pid).as_deref() == Some(expected)
                    })
            {
                return false;
            }
            crate::store::remove_file_if_matches(path, &content)
        }
        Err(_) => {
            let old = std::fs::metadata(path)
                .ok()
                .and_then(|meta| meta.modified().ok())
                .and_then(|time| time.elapsed().ok())
                .is_some_and(|age| age > Duration::from_secs(30));
            old && crate::store::remove_file_if_matches(path, &content)
        }
    }
}

pub fn read_request(path: &Path) -> Option<ControlRequest> {
    let content = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&content).ok()
}

pub fn take_request(path: &Path, owner_pid: u32) -> Option<ControlRequest> {
    let content = std::fs::read_to_string(path).ok()?;
    let request: ControlRequest = serde_json::from_str(&content).ok()?;
    if request.owner_pid != owner_pid || request.token.is_empty() {
        return None;
    }
    let Some(expected) = normalized_start(request.owner_process_start.as_deref()) else {
        return None;
    };
    if process_start_key(owner_pid).as_deref() != Some(expected) {
        return None;
    }
    crate::store::remove_file_if_matches(path, &content).then_some(request)
}

pub fn clear_request_if_matches(path: &Path, request: &ControlRequest) -> bool {
    let Some(content) = std::fs::read_to_string(path).ok() else {
        return false;
    };
    let Ok(current) = serde_json::from_str::<ControlRequest>(&content) else {
        return false;
    };
    if current.owner_pid != request.owner_pid
        || current.owner_process_start != request.owner_process_start
        || current.token != request.token
    {
        return false;
    }
    crate::store::remove_file_if_matches(path, &content)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DaemonLockOwner {
    pid: u32,
    #[serde(default)]
    process_start: Option<String>,
}

fn parse_daemon_lock_owner(raw: &str) -> Option<DaemonLockOwner> {
    let text = raw.trim();
    if text.is_empty() {
        return None;
    }
    if text.starts_with('{') {
        let mut owner: DaemonLockOwner = serde_json::from_str(text).ok()?;
        if owner.pid == 0 {
            return None;
        }
        owner.process_start = normalized_start(owner.process_start.as_deref()).map(str::to_string);
        return Some(owner);
    }
    let pid = text.parse::<u32>().ok().filter(|pid| *pid > 0)?;
    Some(DaemonLockOwner {
        pid,
        process_start: None,
    })
}

fn daemon_lock_owner_live(path: &Path, owner: &DaemonLockOwner) -> bool {
    if owner.pid == 0 || !process_is_running(owner.pid) {
        return false;
    }
    match normalized_start(owner.process_start.as_deref()) {
        Some(_) => identity_matches(owner.pid, owner.process_start.as_deref()),
        None => is_managed_process(owner.pid) && legacy_lock_identity_matches(path, owner.pid),
    }
}

#[derive(Debug)]
pub struct DaemonLock {
    path: PathBuf,
    owner: DaemonLockOwner,
}

impl DaemonLock {
    pub fn acquire(path: &Path) -> AppResult<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mine = DaemonLockOwner {
            pid: std::process::id(),
            process_start: normalized_start(process_start_key(std::process::id()).as_deref())
                .map(str::to_string),
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match OpenOptions::new().write(true).create_new(true).open(path) {
                Ok(mut file) => {
                    let body = serde_json::to_vec(&mine).map_err(|error| {
                        AppError::internal(format!("后台守护进程锁序列化失败：{error}"))
                    })?;
                    if let Err(error) = file.write_all(&body).and_then(|_| file.sync_all()) {
                        drop(file);
                        let _ = std::fs::remove_file(path);
                        return Err(error.into());
                    }
                    return Ok(Self {
                        path: path.to_path_buf(),
                        owner: mine,
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let mut raw = std::fs::read_to_string(path).unwrap_or_default();
                    let mut holder = parse_daemon_lock_owner(&raw);
                    if holder.is_none() {
                        std::thread::sleep(Duration::from_millis(50));
                        raw = std::fs::read_to_string(path).unwrap_or_default();
                        holder = parse_daemon_lock_owner(&raw);
                    }
                    match holder {
                        Some(owner) => {
                            if daemon_lock_owner_live(path, &owner) {
                                return Err(AppError::conflict(format!(
                                    "已有后台守护进程运行（PID {}）；如需重启，请先执行 vpn-cc stop",
                                    owner.pid
                                )));
                            }
                            if !crate::store::retire_stale_lock(path, &raw) {
                                if Instant::now() >= deadline {
                                    return Err(AppError::conflict(
                                        "无法获取后台守护进程锁，请稍后重试",
                                    ));
                                }
                                std::thread::sleep(Duration::from_millis(20));
                            }
                        }
                        None => {
                            let stale = std::fs::metadata(path)
                                .ok()
                                .and_then(|meta| meta.modified().ok())
                                .and_then(|time| time.elapsed().ok())
                                .is_some_and(|elapsed| elapsed > Duration::from_secs(30));
                            if !stale {
                                return Err(AppError::conflict(
                                    "后台守护进程锁文件异常或尚未写入完成，请稍后重试",
                                ));
                            }
                            if !crate::store::retire_stale_lock(path, &raw) {
                                if Instant::now() >= deadline {
                                    return Err(AppError::conflict(
                                        "无法获取后台守护进程锁，请稍后重试",
                                    ));
                                }
                                std::thread::sleep(Duration::from_millis(20));
                            }
                        }
                    }
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}

impl Drop for DaemonLock {
    fn drop(&mut self) {
        let current = std::fs::read_to_string(&self.path).unwrap_or_default();
        let Some(owner) = parse_daemon_lock_owner(&current) else {
            return;
        };
        if owner.pid == self.owner.pid && owner.process_start == self.owner.process_start {
            crate::store::remove_file_if_matches(&self.path, &current);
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
    if std::fs::rename(log_path, &rotated).is_err() && std::fs::copy(log_path, &rotated).is_ok() {
        if let Ok(file) = OpenOptions::new().write(true).truncate(true).open(log_path) {
            let _ = file.sync_all();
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
        if let Some(info) = live_info(info_path) {
            if info.pid == child_pid && info.core_pid.is_some() {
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
pub(crate) mod test_support {
    use super::*;

    pub struct UnmanagedProcess {
        child: std::process::Child,
        pub pid: u32,
        pub process_start: String,
    }

    impl Drop for UnmanagedProcess {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    pub fn spawn_unmanaged_process() -> Option<UnmanagedProcess> {
        let mut command = {
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                let mut command = Command::new("powershell.exe");
                command.args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Start-Sleep -Seconds 30",
                ]);
                command.creation_flags(0x0800_0000);
                command
            }
            #[cfg(not(windows))]
            {
                let mut command = Command::new("/bin/sleep");
                command.arg("30");
                command
            }
        };
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = command.spawn().ok()?;
        let pid = child.id();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(process_start) = process_start_key(pid) {
                if crate::system_proxy::process_is_running(pid) {
                    return Some(UnmanagedProcess {
                        child,
                        pid,
                        process_start,
                    });
                }
            }
            if matches!(child.try_wait(), Ok(Some(_))) {
                return None;
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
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
    fn process_start_key_identifies_the_current_instance() {
        assert_eq!(process_start_key(0), None);
        let Some(current) = process_start_key(std::process::id()) else {
            #[cfg(target_os = "macos")]
            panic!("macOS 必须能够读取当前进程启动标识");
            #[cfg(not(target_os = "macos"))]
            return;
        };
        assert_eq!(
            process_start_key(std::process::id()).as_deref(),
            Some(current.as_str())
        );
        assert_ne!(
            process_start_key(std::process::id()).as_deref(),
            Some("stale")
        );
    }

    #[test]
    fn matches_vpn_cc_process_names() {
        assert!(process_looks_like_vpn_cc("vpn-cc"));
        assert!(process_looks_like_vpn_cc("vpn-cc.exe"));
        assert!(process_looks_like_vpn_cc("vpn-cc-0.2.2"));
        assert!(process_looks_like_vpn_cc("VPN-CC-0.2.2-windows-x64.exe"));
        assert!(process_looks_like_vpn_cc("\"vpn-cc.exe\""));
        assert!(!process_looks_like_vpn_cc("vpn-ccfake.exe"));
        assert!(!process_looks_like_vpn_cc("vpn-cc-backup.exe"));
        assert!(!process_looks_like_vpn_cc("xray.exe"));
        assert!(!process_looks_like_vpn_cc("mihomo"));
        assert!(!process_looks_like_vpn_cc(""));
    }

    #[test]
    fn managed_process_falls_back_to_name_when_executable_identity_differs() {
        assert!(executable_or_name_matches(
            false,
            Some("vpn-cc-0.2.2-linux-x64")
        ));
        assert!(executable_or_name_matches(false, Some("vpn-cc.exe")));
        assert!(!executable_or_name_matches(
            false,
            Some("vpn-cc-backup.exe")
        ));
        assert!(!executable_or_name_matches(false, None));
        assert!(executable_or_name_matches(true, None));
    }

    #[test]
    fn identifies_renamed_executable_copies_and_rejects_unrelated_files() {
        use sha2::{Digest, Sha256};
        let dir = temp_dir("identity");
        let current = dir.join("original");
        let copy = dir.join("renamed");
        let unrelated = dir.join("other");
        std::fs::write(&current, b"same application bytes").expect("写入原文件");
        std::fs::write(&copy, b"same application bytes").expect("写入副本");
        std::fs::write(&unrelated, b"different application").expect("写入无关文件");
        let identity: ([u8; 32], u64) = (
            Sha256::digest(std::fs::read(&current).expect("读取原文件")).into(),
            std::fs::metadata(&current).expect("读取元数据").len(),
        );
        assert!(cached_executable_identity(&copy, identity));
        assert!(!cached_executable_identity(&unrelated, identity));
        assert!(is_managed_process(std::process::id()));
        assert!(!is_managed_process(0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn executable_identity_cache_invalidates_when_file_changes() {
        use sha2::{Digest, Sha256};
        let dir = temp_dir("identity-cache");
        let path = dir.join("copy");
        std::fs::write(&path, b"same application bytes").expect("写入副本");
        let identity: ([u8; 32], u64) = (
            Sha256::digest(b"same application bytes").into(),
            b"same application bytes".len() as u64,
        );
        assert!(cached_executable_identity(&path, identity));
        assert!(cached_executable_identity(&path, identity));
        std::fs::write(&path, b"different application bytes").expect("替换副本");
        assert!(!cached_executable_identity(&path, identity));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn executable_identity_cache_avoids_rereading_unchanged_files() {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("identity-cache-hit");
        let path = dir.join("copy");
        std::fs::write(&path, b"same application bytes").expect("写入副本");
        let identity: ([u8; 32], u64) = (
            Sha256::digest(b"same application bytes").into(),
            b"same application bytes".len() as u64,
        );
        assert!(cached_executable_identity(&path, identity));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000))
            .expect("禁止读取副本");
        assert!(cached_executable_identity(&path, identity));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn json_identity_accepts_live_unmanaged_process_and_rejects_mismatch() {
        let Some(process) = test_support::spawn_unmanaged_process() else {
            return;
        };
        assert!(!is_managed_process(process.pid));
        let dir = temp_dir("json-owner-identity");
        let info_path = dir.join("daemon.json");
        let lock_path = dir.join("daemon.lock");
        let info = DaemonInfo {
            pid: process.pid,
            started_at: chrono::Utc::now().to_rfc3339(),
            core_pid: None,
            log_path: "/tmp/daemon.log".to_string(),
            process_start: Some(process.process_start.clone()),
        };
        write_info(&info_path, &info).expect("写入非受管进程信息");
        assert!(live_info(&info_path).is_some());

        std::fs::write(
            &lock_path,
            serde_json::json!({
                "pid": process.pid,
                "processStart": process.process_start.clone(),
            })
            .to_string(),
        )
        .expect("写入非受管进程锁");
        assert!(daemon_lock_owner_live(
            &lock_path,
            &parse_daemon_lock_owner(&std::fs::read_to_string(&lock_path).unwrap()).unwrap()
        ));
        let conflict = DaemonLock::acquire(&lock_path).expect_err("精确启动标识应拒绝第二实例");
        assert!(conflict.message.contains("已有后台守护进程运行"));

        let mut stale = info.clone();
        stale.process_start = Some("previous-instance".to_string());
        write_info(&info_path, &stale).expect("写入启动标识不匹配的信息");
        assert!(live_info(&info_path).is_none());
        std::fs::write(
            &lock_path,
            serde_json::json!({
                "pid": process.pid,
                "processStart": "previous-instance",
            })
            .to_string(),
        )
        .expect("写入启动标识不匹配的锁");
        assert!(!daemon_lock_owner_live(
            &lock_path,
            &parse_daemon_lock_owner(&std::fs::read_to_string(&lock_path).unwrap()).unwrap()
        ));

        let mut legacy = info;
        legacy.process_start = None;
        write_info(&info_path, &legacy).expect("写入旧版信息");
        assert!(live_info(&info_path).is_none());
        std::fs::write(&lock_path, process.pid.to_string()).expect("写入旧版锁");
        assert!(!daemon_lock_owner_live(
            &lock_path,
            &parse_daemon_lock_owner(&std::fs::read_to_string(&lock_path).unwrap()).unwrap()
        ));
        let _ = std::fs::remove_dir_all(&dir);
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
            process_start: Some("linux:4321".to_string()),
        };
        write_info(&path, &info).expect("写入 daemon 信息");
        let loaded = read_info(&path).expect("读取 daemon 信息");
        assert_eq!(loaded.pid, 4321);
        assert_eq!(loaded.core_pid, Some(8765));
        assert_eq!(loaded.log_path, "/tmp/daemon.log");
        assert_eq!(loaded.process_start.as_deref(), Some("linux:4321"));
        clear_info(&path, 1111);
        assert!(read_info(&path).is_some(), "PID 不匹配时不应清理");
        clear_info(&path, 4321);
        assert!(read_info(&path).is_none());
        let legacy: DaemonInfo =
            serde_json::from_str(r#"{"pid":4321,"startedAt":"x","logPath":"/tmp/log"}"#)
                .expect("兼容旧版 DaemonInfo");
        assert_eq!(legacy.process_start, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_core_pid_updates_only_the_current_daemon_instance() {
        let dir = temp_dir("core-pid-sync");
        let path = dir.join("daemon.json");
        let info = DaemonInfo {
            pid: std::process::id(),
            started_at: "2026-12-21T10:00:00+08:00".to_string(),
            core_pid: Some(1),
            log_path: "/tmp/daemon.log".to_string(),
            process_start: process_start_key(std::process::id()),
        };
        write_info(&path, &info).expect("写入 daemon 信息");
        if info.process_start.is_some() {
            assert!(sync_core_pid(&path, Some(2)));
            assert_eq!(read_info(&path).expect("读取信息").core_pid, Some(2));
            assert!(sync_core_pid(&path, None));
            assert_eq!(read_info(&path).expect("读取信息").core_pid, None);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_info_rejects_reused_pid_and_legacy_clear_checks_instance() {
        let dir = temp_dir("info-identity");
        let path = dir.join("daemon.json");
        let pid = std::process::id();
        let Some(current) = process_start_key(pid) else {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        };
        let info = DaemonInfo {
            pid,
            started_at: "2026-12-21T10:00:00+08:00".to_string(),
            core_pid: None,
            log_path: "/tmp/daemon.log".to_string(),
            process_start: Some("stale-instance".to_string()),
        };
        write_info(&path, &info).expect("写入旧实例信息");
        assert!(live_info(&path).is_none(), "启动标识不匹配不应视为存活");
        clear_info(&path, pid);
        assert!(read_info(&path).is_some(), "启动标识不匹配不应清理信息");
        let live = DaemonInfo {
            process_start: Some(current.clone()),
            ..info
        };
        write_info(&path, &live).expect("写入当前实例信息");
        assert!(live_info(&path).is_some());
        let legacy = DaemonInfo {
            process_start: None,
            ..live
        };
        std::fs::write(
            &path,
            serde_json::to_string(&legacy).expect("序列化旧版信息"),
        )
        .expect("写入旧版信息");
        let loaded = read_info(&path).expect("读取旧版信息");
        assert_eq!(loaded.process_start, None);
        clear_info(&path, pid);
        assert!(read_info(&path).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn control_request_requires_matching_owner() {
        let dir = temp_dir("request");
        let path = dir.join("stop.request");
        let pid = std::process::id();
        let Some(current) = process_start_key(pid) else {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        };
        write_request_with_token(&path, pid).expect("写入请求");
        assert!(
            take_request(&path, pid.wrapping_add(1)).is_none(),
            "PID 不匹配不应消费请求"
        );
        assert!(read_request(&path).is_some());
        let taken = take_request(&path, pid).expect("PID 匹配应消费请求");
        assert_eq!(taken.owner_pid, pid);
        assert!(!taken.token.is_empty());
        assert!(read_request(&path).is_none(), "消费后应删除请求文件");
        assert!(take_request(&path, pid).is_none());
        write_request_with_token(&path, pid).expect("重新写入");
        let written = read_request(&path).expect("读取请求");
        assert!(clear_request_if_matches(&path, &written));
        assert!(read_request(&path).is_none());
        write_request_with_token(&path, pid).expect("再次写入");
        let stale = read_request(&path).expect("读取旧请求");
        write_request_with_token(&path, pid).expect("写入新请求");
        assert!(
            !clear_request_if_matches(&path, &stale),
            "旧 token 不应删除新请求"
        );
        assert!(read_request(&path).is_some());
        let legacy: ControlRequest =
            serde_json::from_str(&format!(r#"{{"ownerPid":{pid}}}"#)).expect("兼容旧版请求");
        assert_eq!(legacy.owner_process_start, None);
        std::fs::write(&path, format!(r#"{{"ownerPid":{pid},"token":"legacy"}}"#))
            .expect("写入旧版无启动标识请求");
        assert!(
            take_request(&path, pid).is_none(),
            "旧版无启动标识请求不应被采信"
        );
        assert!(read_request(&path).is_some());
        std::fs::write(
            &path,
            format!(r#"{{"ownerPid":{pid},"ownerProcessStart":"stale","token":"stale-token"}}"#),
        )
        .expect("写入错误实例请求");
        assert!(take_request(&path, pid).is_none(), "实例不匹配不应消费请求");
        assert!(read_request(&path).is_some());
        std::fs::write(
            &path,
            format!(
                r#"{{"ownerPid":{pid},"ownerProcessStart":"{current}","token":"current-token"}}"#
            ),
        )
        .expect("写入当前实例请求");
        assert!(take_request(&path, pid).is_some());
        assert!(read_request(&path).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn requeue_replaces_stale_instance_but_keeps_live_request() {
        let dir = temp_dir("request-requeue");
        let path = dir.join("reload.request");
        let pid = std::process::id();
        let Some(current) = process_start_key(pid) else {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        };
        std::fs::write(
            &path,
            format!(r#"{{"ownerPid":{pid},"ownerProcessStart":"stale","token":"old"}}"#),
        )
        .expect("写入陈旧请求");
        write_request_if_absent(&path, pid).expect("陈旧请求应可重试");
        let replacement = read_request(&path).expect("读取重试请求");
        assert_eq!(
            replacement.owner_process_start.as_deref(),
            Some(current.as_str())
        );
        assert_ne!(replacement.token, "old");
        assert!(write_request_if_absent(&path, pid).is_err());
        assert_eq!(read_request(&path), Some(replacement));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_lock_rejects_live_holder_and_cleans_stale() {
        let dir = temp_dir("lock");
        let path = dir.join("daemon.lock");
        std::fs::write(&path, format!("{}", std::process::id())).expect("写入持锁 PID");
        let conflict = DaemonLock::acquire(&path).expect_err("当前进程持锁应冲突");
        assert!(conflict.message.contains("已有后台守护进程运行"));
        let pid = std::process::id();
        if let Some(current) = process_start_key(pid) {
            std::fs::write(
                &path,
                format!(r#"{{"pid":{pid},"processStart":"{current}"}}"#),
            )
            .expect("写入 JSON 持锁实例");
            let conflict = DaemonLock::acquire(&path).expect_err("当前实例持锁应冲突");
            assert!(conflict.message.contains("已有后台守护进程运行"));
            std::fs::write(&path, format!(r#"{{"pid":{pid},"processStart":"stale"}}"#))
                .expect("写入被复用 PID 的旧锁");
            let lock = DaemonLock::acquire(&path).expect("旧实例锁应可接管");
            let raw = std::fs::read_to_string(&path).expect("读取锁文件");
            let owner = parse_daemon_lock_owner(&raw).expect("锁文件应为 JSON");
            assert_eq!(owner.pid, pid);
            assert_eq!(owner.process_start.as_deref(), Some(current.as_str()));
            drop(lock);
            assert!(!path.exists(), "释放后应删除锁文件");
        }
        std::fs::write(&path, "4294967295").expect("写入失效 PID");
        let lock = DaemonLock::acquire(&path).expect("失效锁应可接管");
        let raw = std::fs::read_to_string(&path).expect("读取锁文件");
        let owner = parse_daemon_lock_owner(&raw).expect("锁文件应为 JSON");
        assert_eq!(owner.pid, std::process::id());
        drop(lock);
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_lock_does_not_steal_recent_invalid_lock() {
        let dir = temp_dir("recent-invalid-lock");
        let path = dir.join("daemon.lock");
        std::fs::write(&path, "").expect("写入空锁文件");
        let conflict = DaemonLock::acquire(&path).expect_err("新锁文件不应被立即接管");
        assert!(conflict.message.contains("尚未写入完成"));
        assert!(path.is_file());
        std::fs::write(&path, "sentinel:1:2:3").expect("写入 sentinel");
        let conflict = DaemonLock::acquire(&path).expect_err("新鲜 sentinel 不应被接管");
        assert!(conflict.message.contains("尚未写入完成"));
        assert_eq!(
            std::fs::read_to_string(&path).expect("读取锁文件"),
            "sentinel:1:2:3"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
