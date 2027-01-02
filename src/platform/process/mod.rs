pub mod ports;

pub use ports::*;

use std::time::Duration;

#[cfg(unix)]
pub(crate) fn ps_pid_exists(pid_text: &str) -> bool {
    for program in ["/bin/ps", "ps"] {
        if let Ok(output) = std::process::Command::new(program)
            .args(["-o", "pid=", "-p", pid_text])
            .output()
        {
            return output.status.success()
                && String::from_utf8_lossy(&output.stdout).trim() == pid_text;
        }
    }
    false
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn ps_process_state(pid_text: &str) -> Result<Option<String>, ()> {
    for program in ["/bin/ps", "ps"] {
        match std::process::Command::new(program)
            .args(["-o", "stat=", "-p", pid_text])
            .output()
        {
            Ok(output) => {
                if !output.status.success() {
                    return Ok(None);
                }
                let state = String::from_utf8_lossy(&output.stdout).trim().to_string();
                return Ok((!state.is_empty()).then_some(state));
            }
            Err(_) => continue,
        }
    }
    Err(())
}

#[cfg(unix)]
pub(crate) fn kill_zero(pid_text: &str) -> Option<bool> {
    for program in ["/bin/kill", "kill"] {
        if let Ok(status) = std::process::Command::new(program)
            .args(["-0", pid_text])
            .status()
        {
            return Some(status.success());
        }
    }
    None
}

#[cfg(unix)]
pub(crate) fn process_is_running_fallback(pid: u32) -> bool {
    let pid_text = pid.to_string();
    match kill_zero(&pid_text) {
        Some(true) => !process_is_zombie(pid),
        Some(false) => ps_pid_exists(&pid_text) && !process_is_zombie(pid),
        None => !ps_pid_exists(&pid_text) || !process_is_zombie(pid),
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn process_is_running_unix(pid: u32) -> bool {
    if std::path::Path::new(&format!("/proc/{pid}")).exists() {
        return !process_is_zombie(pid);
    }
    process_is_running_fallback(pid)
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn process_is_running_unix(pid: u32) -> bool {
    let pid_text = pid.to_string();
    match ps_process_state(&pid_text) {
        Ok(Some(state)) => !ps_stat_is_zombie(&state),
        Ok(None) => kill_zero(&pid_text) == Some(true) && !process_is_zombie(pid),
        Err(()) => process_is_running_fallback(pid),
    }
}

#[cfg(not(unix))]
pub(crate) fn process_is_running_unix(_pid: u32) -> bool {
    false
}

pub(crate) fn file_age_exceeds(path: &std::path::Path, age: Duration) -> bool {
    std::fs::metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|time| time.elapsed().ok())
        .is_some_and(|elapsed| elapsed > age)
}

pub(crate) fn is_managed_owner(pid: u32) -> bool {
    crate::daemon::is_managed_process(pid)
}

pub fn process_is_running(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if cfg!(windows) {
        return process_name(pid).is_some();
    }
    process_is_running_unix(pid)
}

#[cfg(target_os = "linux")]
pub(crate) fn process_is_zombie(pid: u32) -> bool {
    let Ok(content) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some((_, rest)) = content.rsplit_once(')') else {
        return false;
    };
    matches!(rest.trim_start().chars().next(), Some('Z') | Some('X'))
}

#[cfg(any(test, all(unix, not(target_os = "linux"))))]
pub(crate) fn ps_stat_is_zombie(text: &str) -> bool {
    matches!(text.trim_start().chars().next(), Some('Z') | Some('X'))
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn process_is_zombie(pid: u32) -> bool {
    let pid_text = pid.to_string();
    for program in ["/bin/ps", "ps"] {
        if let Ok(output) = std::process::Command::new(program)
            .args(["-o", "stat=", "-p", &pid_text])
            .output()
        {
            return output.status.success()
                && ps_stat_is_zombie(&String::from_utf8_lossy(&output.stdout));
        }
    }
    false
}

#[cfg(windows)]
pub(crate) fn windows_process_image_path(pid: u32) -> Option<std::path::PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut std::ffi::c_void;
        fn QueryFullProcessImageNameW(
            process: *mut std::ffi::c_void,
            flags: u32,
            buffer: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut buffer = [0u16; 1024];
    let mut len = buffer.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut len) };
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 || len == 0 {
        return None;
    }
    let text = OsString::from_wide(&buffer[..len as usize])
        .into_string()
        .ok()?;
    Some(crate::paths::simplify_path(std::path::PathBuf::from(text)))
}

pub fn process_path(pid: u32) -> Option<std::path::PathBuf> {
    if pid == 0 {
        return None;
    }
    #[cfg(windows)]
    {
        return windows_process_image_path(pid);
    }
    #[cfg(not(windows))]
    {
        if let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) {
            let text = exe.to_string_lossy();
            let cleaned = text.trim_end_matches(" (deleted)").trim();
            if !cleaned.is_empty() {
                return Some(crate::paths::simplify_path(std::path::PathBuf::from(
                    cleaned,
                )));
            }
        }
        let pid_text = pid.to_string();
        let args = ["-o", "comm=", "-p", pid_text.as_str()];
        let output = ["/bin/ps", "ps"].into_iter().find_map(|program| {
            std::process::Command::new(program)
                .args(args)
                .output()
                .ok()
                .filter(|output| output.status.success())
        })?;
        let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
        text.starts_with('/')
            .then(|| crate::paths::simplify_path(std::path::PathBuf::from(text)))
    }
}

pub fn process_name(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    if cfg!(windows) {
        let output = windows_process_output(pid)?;
        return windows_process_name(&crate::console::decode_output(&output), pid);
    }
    if let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) {
        if let Some(name) = exe.file_name().and_then(|value| value.to_str()) {
            let name = name.trim_end_matches(" (deleted)").trim();
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    let comm = format!("/proc/{pid}/comm");
    if let Ok(content) = std::fs::read_to_string(&comm) {
        let name = content.trim();
        if !name.is_empty() {
            return Some(name.to_string());
        }
    }
    let pid_text = pid.to_string();
    let args = ["-o", "comm=", "-p", pid_text.as_str()];
    let output = ["/bin/ps", "ps"].into_iter().find_map(|program| {
        std::process::Command::new(program)
            .args(args)
            .output()
            .ok()
            .filter(|output| output.status.success())
    })?;
    let text = String::from_utf8_lossy(&output.stdout);
    let name = text.trim().rsplit(['/', '\\']).next().unwrap_or("").trim();
    (!name.is_empty()).then(|| name.to_string())
}

pub fn process_matches(pid: u32, names: &[String]) -> bool {
    let Some(name) = process_name(pid) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    names.iter().any(|candidate| {
        let candidate = candidate.trim().to_ascii_lowercase();
        !candidate.is_empty() && (lower == candidate || lower == format!("{candidate}.exe"))
    })
}

pub(crate) fn process_start_id(pid: u32) -> Option<String> {
    crate::daemon::process_start_key(pid)
}

pub(crate) fn should_force_kill(original: Option<&str>, current: Option<&str>) -> bool {
    matches!((original, current), (Some(original), Some(current)) if original == current)
}

pub fn terminate_process_if_matches(pid: u32, expected_start: Option<&str>) -> bool {
    if pid == 0 {
        return false;
    }
    if expected_start.is_some_and(|expected| process_start_id(pid).as_deref() != Some(expected)) {
        return false;
    }
    if cfg!(windows) {
        windows_terminate(pid);
        return true;
    }
    let start_id = process_start_id(pid);
    kill_signal(pid, "-TERM");
    for _ in 0..10 {
        if !process_is_running(pid) {
            return true;
        }
        if start_id.is_some() && process_start_id(pid).as_deref() != start_id.as_deref() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let current_start_id = process_start_id(pid);
    if should_force_kill(start_id.as_deref(), current_start_id.as_deref())
        && process_is_running(pid)
    {
        kill_signal(pid, "-KILL");
    }
    true
}

#[cfg(unix)]
extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
}

#[cfg(unix)]
pub(crate) fn signal_group(pgid: u32, signal: i32) -> bool {
    if pgid == 0 || pgid > i32::MAX as u32 {
        return false;
    }
    unsafe { kill(-(pgid as i32), signal) == 0 }
}

pub(crate) fn process_tree_alive(pid: u32, expected_start: Option<&str>) -> bool {
    if pid == 0 {
        return false;
    }
    if process_is_running(pid) {
        return expected_start.is_none_or(|expected| {
            process_start_id(pid).as_deref() == Some(expected)
        });
    }
    #[cfg(unix)]
    {
        return signal_group(pid, 0);
    }
    #[cfg(not(unix))]
    {
        false
    }
}

pub(crate) fn kill_process_tree_if_matches(pid: u32, expected_start: Option<&str>) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(windows)]
    {
        if process_is_running(pid)
            && expected_start
                .is_some_and(|expected| process_start_id(pid).as_deref() != Some(expected))
        {
            return false;
        }
        if !process_is_running(pid) {
            return false;
        }
        windows_terminate(pid);
        true
    }
    #[cfg(unix)]
    {
        if process_is_running(pid)
            && expected_start
                .is_some_and(|expected| process_start_id(pid).as_deref() != Some(expected))
        {
            return false;
        }
        if signal_group(pid, 9) {
            return true;
        }
        if !process_is_running(pid) {
            return false;
        }
        kill_signal(pid, "-KILL");
        true
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (pid, expected_start);
        false
    }
}

pub(crate) fn signal_process_tree_if_matches(pid: u32, expected_start: Option<&str>) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(windows)]
    {
        if process_is_running(pid)
            && expected_start
                .is_some_and(|expected| process_start_id(pid).as_deref() != Some(expected))
        {
            return false;
        }
        if !process_is_running(pid) {
            return false;
        }
        windows_terminate(pid);
        true
    }
    #[cfg(unix)]
    {
        if process_is_running(pid)
            && expected_start
                .is_some_and(|expected| process_start_id(pid).as_deref() != Some(expected))
        {
            return false;
        }
        if signal_group(pid, 15) {
            return true;
        }
        if !process_is_running(pid) {
            return false;
        }
        kill_signal(pid, "-TERM");
        true
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (pid, expected_start);
        false
    }
}

pub fn terminate_process_tree_if_matches(pid: u32, expected_start: Option<&str>) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(windows)]
    {
        if process_is_running(pid)
            && expected_start.is_some_and(|expected| process_start_id(pid).as_deref() != Some(expected))
        {
            return false;
        }
        if !process_is_running(pid) {
            return true;
        }
        windows_terminate(pid);
        for _ in 0..30 {
            if !process_is_running(pid) {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        false
    }
    #[cfg(unix)]
    {
        let leader_reused = || {
            process_is_running(pid)
                && expected_start
                    .is_some_and(|expected| process_start_id(pid).as_deref() != Some(expected))
        };
        if leader_reused() {
            return false;
        }
        let has_group = signal_group(pid, 0);
        let group_dead = || !signal_group(pid, 0);
        if has_group {
            let _ = signal_group(pid, 15);
            for _ in 0..10 {
                if group_dead() && !process_is_running(pid) {
                    return true;
                }
                if leader_reused() {
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            if leader_reused() {
                return false;
            }
            let _ = signal_group(pid, 9);
            for _ in 0..30 {
                if group_dead() && !process_is_running(pid) {
                    return true;
                }
                if leader_reused() {
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            return false;
        }
        if !process_is_running(pid) {
            return true;
        }
        if expected_start.is_some_and(|expected| process_start_id(pid).as_deref() != Some(expected)) {
            return false;
        }
        kill_signal(pid, "-TERM");
        for _ in 0..10 {
            if !process_is_running(pid) {
                return true;
            }
            if leader_reused() {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        if leader_reused() {
            return false;
        }
        kill_signal(pid, "-KILL");
        for _ in 0..30 {
            if !process_is_running(pid) {
                return true;
            }
            if leader_reused() {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        false
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (pid, expected_start);
        false
    }
}

#[cfg(windows)]
pub(crate) fn windows_terminate(pid: u32) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = std::process::Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/T", "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

#[cfg(not(windows))]
pub(crate) fn windows_terminate(_pid: u32) {}

pub(crate) fn kill_signal(pid: u32, signal: &str) {
    let _ = ["/bin/kill", "kill"].into_iter().find_map(|program| {
        std::process::Command::new(program)
            .args([signal, &pid.to_string()])
            .status()
            .ok()
    });
}

#[cfg(windows)]
pub(crate) fn windows_process_output(pid: u32) -> Option<Vec<u8>> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = std::process::Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    output.status.success().then_some(output.stdout)
}

#[cfg(not(windows))]
pub(crate) fn windows_process_output(_pid: u32) -> Option<Vec<u8>> {
    None
}

pub(crate) fn windows_process_name(text: &str, pid: u32) -> Option<String> {
    for line in text.lines() {
        let fields: Vec<&str> = line.split("\",\"").collect();
        if fields.len() < 2 {
            continue;
        }
        let name = fields[0].trim().trim_matches('"');
        let Ok(found) = fields[1].trim().trim_matches('"').parse::<u32>() else {
            continue;
        };
        if found == pid && !name.is_empty() {
            return Some(name.to_string());
        }
    }
    None
}

