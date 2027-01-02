#[cfg(not(target_os = "macos"))]
use crate::error::{AppError, AppResult};

#[cfg(target_os = "macos")]
mod imp {
    use crate::error::{AppError, AppResult};
    use sha2::{Digest, Sha256};
    use std::ffi::{c_char, c_int, c_void};
    use std::fs;
    use std::io::{Read, Write};
    use std::net::Shutdown;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::process::Command;
    use std::time::Duration;

    pub const HELPER_LABEL: &str = "com.relayscope.vpn-cc.tun-helper";
    const HELPER_BIN: &str = "/Library/PrivilegedHelperTools/com.relayscope.vpn-cc.tun-helper";
    const HELPER_PLIST: &str = "/Library/LaunchDaemons/com.relayscope.vpn-cc.tun-helper.plist";
    const HELPER_SOCKET: &str = "/var/run/com.relayscope.vpn-cc.tun-helper.sock";
    const HELPER_LAUNCH_ARG: &str = "__tun-helper";
    const LAYOUT_ENV: &str = "VPN_CC_HELPER_LAYOUT_ROOT";
    const OWNER_ENV: &str = "VPN_CC_HELPER_OWNER_UID";

    extern "C" {
        fn geteuid() -> u32;
        fn launch_activate_socket(
            name: *const c_char,
            fds: *mut *mut c_int,
            cnt: *mut usize,
        ) -> c_int;
        fn getpeereid(fd: c_int, euid: *mut u32, egid: *mut u32) -> c_int;
        fn free(ptr: *mut c_void);
    }

    fn current_uid() -> u32 {
        unsafe { geteuid() }
    }

    fn is_root() -> bool {
        current_uid() == 0
    }

    pub fn is_bundle_executable(path: &Path) -> bool {
        let Some(macos_dir) = path.parent() else {
            return false;
        };
        if macos_dir.file_name().and_then(|name| name.to_str()) != Some("MacOS") {
            return false;
        }
        let Some(contents_dir) = macos_dir.parent() else {
            return false;
        };
        if contents_dir.file_name().and_then(|name| name.to_str()) != Some("Contents") {
            return false;
        }
        let Some(app_dir) = contents_dir.parent() else {
            return false;
        };
        app_dir.extension().and_then(|ext| ext.to_str()) == Some("app")
    }

    pub fn can_use_tun_helper() -> bool {
        if is_root() {
            return false;
        }
        let Ok(exe) = std::env::current_exe() else {
            return false;
        };
        let exe = crate::paths::canonical_path(&exe);
        is_bundle_executable(&exe)
    }

    fn shell_quote(value: &str) -> String {
        let mut quoted = String::with_capacity(value.len() + 2);
        quoted.push('\'');
        for ch in value.chars() {
            if ch == '\'' {
                quoted.push_str("'\\''");
            } else {
                quoted.push(ch);
            }
        }
        quoted.push('\'');
        quoted
    }

    fn apple_script_quote(value: &str) -> String {
        let mut quoted = String::with_capacity(value.len() + 2);
        quoted.push('"');
        for ch in value.chars() {
            match ch {
                '\\' => quoted.push_str("\\\\"),
                '"' => quoted.push_str("\\\""),
                '\n' => quoted.push_str("\\n"),
                '\r' => quoted.push_str("\\r"),
                '\t' => quoted.push_str("\\t"),
                _ => quoted.push(ch),
            }
        }
        quoted.push('"');
        quoted
    }

    fn xml_escape(value: &str) -> String {
        let mut escaped = String::with_capacity(value.len());
        for ch in value.chars() {
            match ch {
                '&' => escaped.push_str("&amp;"),
                '<' => escaped.push_str("&lt;"),
                '>' => escaped.push_str("&gt;"),
                '"' => escaped.push_str("&quot;"),
                '\'' => escaped.push_str("&apos;"),
                _ => escaped.push(ch),
            }
        }
        escaped
    }

    fn render_plist(layout_root: &str, owner_uid: u32) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{HELPER_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{HELPER_BIN}</string>
    <string>{HELPER_LAUNCH_ARG}</string>
    <string>{}</string>
    <string>{owner_uid}</string>
  </array>
  <key>RunAtLoad</key>
  <false/>
  <key>KeepAlive</key>
  <false/>
  <key>Sockets</key>
  <dict>
    <key>Listener</key>
    <dict>
      <key>SockPathName</key>
      <string>{HELPER_SOCKET}</string>
      <key>SockType</key>
      <string>stream</string>
      <key>SockPathOwner</key>
      <integer>{owner_uid}</integer>
      <key>SockPathMode</key>
      <integer>384</integer>
    </dict>
  </dict>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
  </dict>
  <key>StandardOutPath</key>
  <string>/var/log/vpn-cc-tun-helper.log</string>
  <key>StandardErrorPath</key>
  <string>/var/log/vpn-cc-tun-helper.log</string>
</dict>
</plist>
"#,
            xml_escape(layout_root)
        )
    }

    fn helper_installed(layout_root: &Path, owner_uid: u32, exe: &Path) -> bool {
        let Ok(plist) = fs::read_to_string(HELPER_PLIST) else {
            return false;
        };
        let layout_xml = xml_escape(&layout_root.to_string_lossy());
        if !plist.contains(&format!("<string>{layout_xml}</string>")) {
            return false;
        }
        if !plist.contains(&format!("<integer>{owner_uid}</integer>")) {
            return false;
        }
        if !Path::new(HELPER_BIN).is_file() || !Path::new(HELPER_SOCKET).exists() {
            return false;
        }
        match (fs::read(exe), fs::read(HELPER_BIN)) {
            (Ok(current), Ok(installed)) => {
                Sha256::digest(&current) == Sha256::digest(&installed)
            }
            _ => false,
        }
    }

    fn install_helper(layout_root: &Path, owner_uid: u32, exe: &Path) -> AppResult<()> {
        let layout_root = layout_root.to_string_lossy();
        let layout_text: &str = &layout_root;
        let plist = render_plist(layout_text, owner_uid);
        let script = format!(
            r#"set -e
launchctl bootout system/{label} >/dev/null 2>&1 || true
sleep 0.2
mkdir -p /Library/PrivilegedHelperTools
rm -f {helper_bin} {helper_plist} {helper_socket}
cp {source} {helper_bin}
chown root:wheel {helper_bin}
chmod 755 {helper_bin}
xattr -dr com.apple.quarantine {helper_bin} >/dev/null 2>&1 || true
cat > {helper_plist} <<'VPN_CC_TUN_HELPER_PLIST'
{plist}VPN_CC_TUN_HELPER_PLIST
chown root:wheel {helper_plist}
chmod 644 {helper_plist}
launchctl enable system/{label} >/dev/null 2>&1 || true
launchctl bootstrap system {helper_plist}
i=0
while [ ! -S {helper_socket} ] && [ "$i" -lt 50 ]; do
  sleep 0.1
  i=$((i + 1))
done
[ -S {helper_socket} ]
"#,
            label = HELPER_LABEL,
            helper_bin = shell_quote(HELPER_BIN),
            helper_plist = shell_quote(HELPER_PLIST),
            helper_socket = shell_quote(HELPER_SOCKET),
            source = shell_quote(&exe.to_string_lossy()),
            plist = plist
        );
        let apple_script = format!(
            "do shell script {} with administrator privileges",
            apple_script_quote(&script)
        );
        let output = Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(apple_script)
            .output()
            .map_err(|error| AppError::internal(format!("无法请求管理员授权：{error}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let canceled = stderr.contains("User canceled")
                || stderr.contains("(-128)")
                || stderr.contains("用户取消");
            if canceled {
                return Err(AppError::conflict("已取消管理员授权"));
            }
            let message = stderr.trim();
            return Err(AppError::conflict(if message.is_empty() {
                "安装 TUN 模式特权服务失败".to_string()
            } else {
                format!("安装 TUN 模式特权服务失败：{message}")
            }));
        }
        if !helper_installed(Path::new(layout_text), owner_uid, exe) {
            return Err(AppError::internal("TUN 模式特权服务安装后校验失败"));
        }
        Ok(())
    }

    pub fn ensure_tun_helper() -> AppResult<()> {
        let exe = std::env::current_exe()
            .map_err(|error| AppError::internal(format!("无法解析当前可执行文件：{error}")))?;
        let exe = crate::paths::canonical_path(&exe);
        if !is_bundle_executable(&exe) {
            return Err(AppError::conflict("TUN 模式管理员服务仅支持 macOS .app 运行"));
        }
        let Some(layout_root) = exe.parent() else {
            return Err(AppError::internal("无法解析 .app 可执行文件目录"));
        };
        let owner_uid = current_uid();
        if helper_installed(layout_root, owner_uid, &exe) {
            return Ok(());
        }
        install_helper(layout_root, owner_uid, &exe)
    }

    pub fn ensure_tun_helper_once() -> AppResult<()> {
        static VERIFIED: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        if VERIFIED.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok(());
        }
        ensure_tun_helper()?;
        VERIFIED.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    fn connect_helper_socket() -> AppResult<UnixStream> {
        let mut last_error = None;
        for _ in 0..30 {
            match UnixStream::connect(HELPER_SOCKET) {
                Ok(stream) => return Ok(stream),
                Err(error) => {
                    last_error = Some(error);
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        Err(AppError::internal(format!(
            "无法连接 TUN 模式特权服务：{}",
            last_error
                .map(|error| error.to_string())
                .unwrap_or_else(|| "未知错误".to_string())
        )))
    }

    pub fn start_tun_daemon() -> AppResult<()> {
        ensure_tun_helper_once()?;
        let mut stream = connect_helper_socket()?;
        stream
            .set_read_timeout(Some(Duration::from_secs(90)))
            .map_err(|error| AppError::internal(format!("设置特权服务读取超时失败：{error}")))?;
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .map_err(|error| AppError::internal(format!("设置特权服务写入超时失败：{error}")))?;
        stream
            .write_all(b"{\"action\":\"start_tun\"}\n")
            .map_err(|error| AppError::internal(format!("发送特权服务请求失败：{error}")))?;
        let _ = stream.shutdown(Shutdown::Write);
        let mut response = String::new();
        stream
            .read_to_string(&mut response)
            .map_err(|error| AppError::internal(format!("读取特权服务响应失败：{error}")))?;
        let value: serde_json::Value = serde_json::from_str(response.trim())
            .map_err(|error| AppError::internal(format!("解析特权服务响应失败：{error}")))?;
        if value.get("ok").and_then(|item| item.as_bool()) == Some(true) {
            return Ok(());
        }
        let message = value
            .get("message")
            .and_then(|item| item.as_str())
            .unwrap_or("TUN 模式特权服务启动失败");
        Err(AppError::conflict(message.to_string()))
    }

    fn read_request_line(stream: &mut UnixStream) -> std::io::Result<String> {
        let mut bytes = Vec::new();
        let mut byte = [0u8; 1];
        while bytes.len() < 4096 {
            let read = stream.read(&mut byte)?;
            if read == 0 {
                break;
            }
            if byte[0] == b'\n' {
                break;
            }
            bytes.push(byte[0]);
        }
        Ok(String::from_utf8_lossy(&bytes).trim().to_string())
    }

    fn write_response(stream: &mut UnixStream, value: serde_json::Value) {
        if let Ok(body) = serde_json::to_string(&value) {
            let _ = stream.write_all(body.as_bytes());
            let _ = stream.write_all(b"\n");
            let _ = stream.flush();
        }
    }

    fn run_helper_server(layout_root: String, owner_uid: u32) -> i32 {
        let layout = Path::new(&layout_root);
        if layout_root.is_empty() || !layout.is_absolute() || owner_uid == 0 {
            eprintln!("invalid helper arguments");
            return 2;
        }
        let name = b"Listener\0";
        let mut fds: *mut c_int = std::ptr::null_mut();
        let mut count: usize = 0;
        let rc = unsafe {
            launch_activate_socket(
                name.as_ptr().cast::<c_char>(),
                &mut fds as *mut *mut c_int,
                &mut count,
            )
        };
        if rc != 0 {
            eprintln!(
                "launch_activate_socket failed: {}",
                std::io::Error::from_raw_os_error(rc)
            );
            return 3;
        }
        if fds.is_null() || count == 0 {
            eprintln!("no activated socket");
            return 3;
        }
        let raw_fds = unsafe { std::slice::from_raw_parts(fds, count).to_vec() };
        unsafe { free(fds.cast::<c_void>()) };
        let mut accepted: Option<UnixStream> = None;
        for fd in raw_fds {
            let listener = unsafe { UnixListener::from_raw_fd(fd) };
            let _ = listener.set_nonblocking(true);
            for _ in 0..40 {
                match listener.accept() {
                    Ok((stream, _)) => {
                        accepted = Some(stream);
                        break;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => break,
                }
            }
            if accepted.is_some() {
                break;
            }
        }
        let Some(mut stream) = accepted else {
            eprintln!("no accepted connection");
            return 3;
        };
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
        let mut peer_uid: u32 = 0;
        let mut peer_gid: u32 = 0;
        let peer_ok = unsafe { getpeereid(stream.as_raw_fd(), &mut peer_uid, &mut peer_gid) == 0 };
        if !peer_ok || peer_uid != owner_uid {
            write_response(
                &mut stream,
                serde_json::json!({ "ok": false, "message": "未授权的调用方" }),
            );
            return 4;
        }
        let line = match read_request_line(&mut stream) {
            Ok(line) => line,
            Err(error) => {
                write_response(
                    &mut stream,
                    serde_json::json!({ "ok": false, "message": format!("读取请求失败：{error}") }),
                );
                return 5;
            }
        };
        let action = serde_json::from_str::<serde_json::Value>(&line)
            .ok()
            .and_then(|value| {
                value
                    .get("action")
                    .and_then(|item| item.as_str())
                    .map(str::to_string)
            });
        if action.as_deref() != Some("start_tun") {
            write_response(
                &mut stream,
                serde_json::json!({ "ok": false, "message": "不支持的特权操作" }),
            );
            return 5;
        }
        let Ok(exe) = std::env::current_exe() else {
            write_response(
                &mut stream,
                serde_json::json!({ "ok": false, "message": "无法解析特权服务路径" }),
            );
            return 6;
        };
        let output = Command::new(&exe)
            .arg("start")
            .arg("-d")
            .env(LAYOUT_ENV, &layout_root)
            .env(OWNER_ENV, owner_uid.to_string())
            .env("PATH", "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin")
            .output();
        match output {
            Ok(output) if output.status.success() => {
                write_response(
                    &mut stream,
                    serde_json::json!({ "ok": true, "message": "隧道核心已由特权服务启动" }),
                );
                0
            }
            Ok(output) => {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                let mut message = String::new();
                if !stdout.trim().is_empty() {
                    message.push_str(stdout.trim());
                }
                if !stderr.trim().is_empty() {
                    if !message.is_empty() {
                        message.push_str("\n");
                    }
                    message.push_str(stderr.trim());
                }
                if message.is_empty() {
                    message = format!("特权服务启动核心失败（退出码 {:?}）", output.status.code());
                }
                write_response(
                    &mut stream,
                    serde_json::json!({ "ok": false, "message": message }),
                );
                0
            }
            Err(error) => {
                write_response(
                    &mut stream,
                    serde_json::json!({ "ok": false, "message": format!("启动特权核心失败：{error}") }),
                );
                0
            }
        }
    }

    pub fn run_helper_if_requested() -> bool {
        let mut args = std::env::args_os();
        let _ = args.next();
        if args.next().and_then(|arg| arg.to_str().map(str::to_string)).as_deref()
            != Some(HELPER_LAUNCH_ARG)
        {
            return false;
        }
        let layout_root = args
            .next()
            .map(|arg| arg.to_string_lossy().into_owned())
            .unwrap_or_default();
        let owner_uid = args
            .next()
            .and_then(|arg| arg.to_string_lossy().parse::<u32>().ok())
            .unwrap_or(0);
        std::process::exit(run_helper_server(layout_root, owner_uid))
    }
}

#[cfg(target_os = "macos")]
pub use imp::{
    can_use_tun_helper, ensure_tun_helper, ensure_tun_helper_once, is_bundle_executable,
    run_helper_if_requested, start_tun_daemon,
};

#[cfg(not(target_os = "macos"))]
pub fn is_bundle_executable(_path: &std::path::Path) -> bool {
    false
}

#[cfg(not(target_os = "macos"))]
pub fn can_use_tun_helper() -> bool {
    false
}

#[cfg(not(target_os = "macos"))]
pub fn ensure_tun_helper() -> AppResult<()> {
    Err(AppError::conflict("TUN 模式管理员服务仅支持 macOS"))
}

#[cfg(not(target_os = "macos"))]
pub fn ensure_tun_helper_once() -> AppResult<()> {
    Err(AppError::conflict("TUN 模式管理员服务仅支持 macOS"))
}

#[cfg(not(target_os = "macos"))]
pub fn start_tun_daemon() -> AppResult<()> {
    Err(AppError::conflict("TUN 模式管理员服务仅支持 macOS"))
}

#[cfg(not(target_os = "macos"))]
pub fn run_helper_if_requested() -> bool {
    false
}
