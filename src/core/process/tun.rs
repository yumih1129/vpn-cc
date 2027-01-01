use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;

use crate::core::kind::CoreKind;
use crate::error::{AppError, AppResult};
use crate::paths;

#[cfg(windows)]
pub(crate) fn has_tun_privilege() -> bool {
    use std::ffi::c_void;
    use std::ptr;

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
        fn GetTokenInformation(
            token: *mut c_void,
            information_class: u32,
            information: *mut c_void,
            information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION: u32 = 20;
    let mut token: *mut c_void = ptr::null_mut();
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevated: u32 = 0;
        let mut length: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION,
            (&mut elevated as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
            &mut length,
        );
        CloseHandle(token);
        ok != 0 && elevated != 0
    }
}

#[cfg(unix)]
pub(crate) fn has_tun_privilege() -> bool {
    extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() == 0 }
}

#[cfg(not(any(windows, unix)))]
pub(crate) fn has_tun_privilege() -> bool {
    false
}

pub(crate) const TUN_INTERFACE_NAME: &str = "vpn-cc-tun";

pub(crate) fn tun_state_path() -> PathBuf {
    paths::runtime_dir().join("tun-state.json")
}

pub(crate) fn write_tun_state(kind: CoreKind, pid: u32, interface: Option<&str>) {
    let interface = interface
        .map(str::to_string)
        .unwrap_or_else(tun_interface_name);
    let content = serde_json::json!({
        "interface": interface,
        "coreKind": kind.label(),
        "pid": pid,
    });
    let path = tun_state_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = crate::store::atomic_write_text(
        &path,
        &serde_json::to_string(&content).unwrap_or_default(),
        true,
    );
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_utun_indices(output: &str) -> HashSet<u32> {
    output
        .split_whitespace()
        .filter_map(|name| name.strip_prefix("utun"))
        .filter_map(|suffix| suffix.parse::<u32>().ok())
        .collect()
}

#[cfg(target_os = "macos")]
pub(crate) async fn select_macos_utun_name() -> AppResult<String> {
    let mut output = tokio::process::Command::new("/sbin/ifconfig")
        .arg("-l")
        .output()
        .await;
    if !matches!(&output, Ok(result) if result.status.success()) {
        output = tokio::process::Command::new("ifconfig")
            .arg("-l")
            .output()
            .await;
    }
    let output = output
        .map_err(|error| AppError::internal(format!("读取网络接口列表失败：{error}")))?;
    if !output.status.success() {
        return Err(AppError::internal("读取网络接口列表失败"));
    }
    let used = parse_utun_indices(&String::from_utf8_lossy(&output.stdout));
    for index in 10..=2047u32 {
        if !used.contains(&index) {
            return Ok(format!("utun{index}"));
        }
    }
    Err(AppError::internal("未找到可用的 utun 接口名称"))
}

pub(crate) async fn tun_interface_for_core(kind: CoreKind) -> AppResult<String> {
    #[cfg(target_os = "macos")]
    if matches!(kind, CoreKind::Xray | CoreKind::SingBox) {
        return select_macos_utun_name().await;
    }
    let _ = kind;
    Ok(TUN_INTERFACE_NAME.to_string())
}

pub(crate) fn valid_tun_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.')
}

pub(crate) fn tun_interface_name() -> String {
    if let Ok(content) = std::fs::read_to_string(tun_state_path()) {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&content) {
            if let Some(name) = value.get("interface").and_then(|item| item.as_str()) {
                if valid_tun_interface_name(name) {
                    return name.to_string();
                }
            }
        }
    }
    TUN_INTERFACE_NAME.to_string()
}

pub(crate) fn record_tun_interface_from_log(line: &str) {
    let marker = "Tun adapter listening at:";
    let Some(index) = line.find(marker) else {
        return;
    };
    let rest = line[index + marker.len()..].trim_start();
    let name = rest
        .split(|ch: char| ch == '(' || ch == '[' || ch.is_whitespace())
        .next()
        .unwrap_or("");
    if !valid_tun_interface_name(name) {
        return;
    }
    let path = tun_state_path();
    let Ok(content) = std::fs::read_to_string(&path) else {
        return;
    };
    let Ok(mut value) = serde_json::from_str::<serde_json::Value>(&content) else {
        return;
    };
    if value.get("interface").and_then(|item| item.as_str()) == Some(name) {
        return;
    }
    value["interface"] = serde_json::Value::String(name.to_string());
    let _ = crate::store::atomic_write_text(
        &path,
        &serde_json::to_string(&value).unwrap_or_default(),
        true,
    );
}

pub(crate) fn clear_tun_state() {
    let path = tun_state_path();
    if path.is_file() {
        let _ = std::fs::remove_file(path);
    }
}

pub(crate) fn tun_state_exists() -> bool {
    tun_state_path().is_file()
}

pub(crate) async fn run_tun_cleanup_command(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<(), String> {
    let mut command = tokio::process::Command::new(program);
    command
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let output = tokio::time::timeout(timeout, command.output())
        .await
        .map_err(|_| format!("{program} 执行超时（{} 秒）", timeout.as_secs()))?
        .map_err(|error| format!("{program} 启动失败：{error}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let detail = if !stderr.is_empty() {
        stderr
    } else if !stdout.is_empty() {
        stdout
    } else {
        format!("退出码 {}", output.status.code().unwrap_or(-1))
    };
    Err(format!("{program} 清理失败：{detail}"))
}

pub(crate) async fn cleanup_tun_interface_detail(reason: &str) -> Result<(), String> {
    let _ = reason;
    let interface = tun_interface_name();
    #[cfg(windows)]
    {
        let script = format!(
            r#"$ErrorActionPreference = 'Stop'
$name = '{interface}'
function Get-Target {{ @(Get-NetAdapter -Name $name -ErrorAction SilentlyContinue) | Select-Object -First 1 }}
$adapter = Get-Target
if ($null -eq $adapter) {{ exit 0 }}
try {{ $adapter | Remove-NetAdapter -Confirm:$false -ErrorAction Stop }}
catch {{
  try {{ $adapter | Disable-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue }} catch {{}}
  try {{ Remove-NetAdapter -Name $name -Confirm:$false -ErrorAction SilentlyContinue }} catch {{}}
}}
$deadline = (Get-Date).AddSeconds(4)
while ((Get-Date) -lt $deadline) {{
  $left = Get-Target
  if ($null -eq $left) {{ exit 0 }}
  try {{ $left | Remove-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue }} catch {{}}
  Start-Sleep -Milliseconds 150
}}
$left = Get-Target
if ($null -eq $left) {{ exit 0 }}
[Console]::Error.WriteLine("未能移除网络适配器 $name（可能仍被占用或无权限）")
exit 1
"#
        );
        return run_tun_cleanup_command(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", &script],
            Duration::from_secs(15),
        )
        .await;
    }
    #[cfg(target_os = "linux")]
    {
        let script = format!(
            "ip link show dev {interface} >/dev/null 2>&1 || exit 0\nip link del dev {interface} >/dev/null 2>&1 || true\nif ip link show dev {interface} >/dev/null 2>&1; then exit 1; fi\nexit 0"
        );
        return run_tun_cleanup_command("sh", &["-c", &script], Duration::from_secs(5)).await;
    }
    #[cfg(target_os = "macos")]
    {
        let script = format!(
            "ifconfig {interface} >/dev/null 2>&1 || exit 0\nifconfig {interface} destroy >/dev/null 2>&1 || true\nif ifconfig {interface} >/dev/null 2>&1; then exit 1; fi\nexit 0"
        );
        return run_tun_cleanup_command("sh", &["-c", &script], Duration::from_secs(5)).await;
    }
    #[allow(unreachable_code)]
    Err("当前平台不支持清理 TUN 网络接口".to_string())
}

pub(crate) async fn cleanup_tun_interface(reason: &str) -> bool {
    match cleanup_tun_interface_detail(reason).await {
        Ok(()) => true,
        Err(error) => {
            eprintln!("[vpn-cc] TUN 清理失败（{reason}）：{error}");
            false
        }
    }
}

