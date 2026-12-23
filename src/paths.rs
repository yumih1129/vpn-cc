use std::fs;
use std::path::{Path, PathBuf};

use crate::config::mihomo::restrict_dir;
use crate::core::kind::CoreKind;
use crate::error::{AppError, AppResult};

const CORE_DIR_KEY: &str = "CORE_DIR";
const ENV_FILE_KEYS_ENV: &str = "VPN_CC_ENV_FILE_KEYS";

/// 解析可选 export、标准变量名、引号值与空白后的 # 注释，不做变量展开。
/// 双引号仅解义反斜杠和双引号，其余反斜杠按字面保留。
pub fn parse_env_entry(line: &str) -> Option<(String, String)> {
    let mut line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    if let Some(rest) = line.strip_prefix("export") {
        if rest.chars().next().is_some_and(char::is_whitespace) {
            line = rest.trim();
        }
    }
    let (key, raw) = line.split_once('=')?;
    let key = key.trim();
    let mut chars = key.chars();
    let valid = chars
        .next()
        .is_some_and(|ch| ch == '_' || ch.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric());
    if !valid {
        return None;
    }
    Some((key.to_string(), parse_env_value(raw)))
}

fn parse_env_value(raw: &str) -> String {
    let raw = raw.trim();
    let mut chars = raw.chars();
    match chars.next() {
        Some(quote @ ('\'' | '"')) => {
            let mut escaped = false;
            for (offset, ch) in raw.char_indices().skip(1) {
                if ch == quote && !escaped {
                    let trailing = raw[offset + ch.len_utf8()..].trim();
                    if trailing.is_empty() || trailing.starts_with('#') {
                        let value = &raw[..offset];
                        return if quote == '"' {
                            unescape_double_quoted(&value[1..])
                        } else {
                            value[1..].to_string()
                        };
                    }
                    break;
                }
                if quote == '"' && ch == '\\' && !escaped {
                    escaped = true;
                } else {
                    escaped = false;
                }
            }
        }
        _ => {}
    }
    let end = raw
        .char_indices()
        .find(|(offset, ch)| {
            *ch == '#'
                && (*offset == 0
                    || raw[..*offset]
                        .chars()
                        .next_back()
                        .is_some_and(char::is_whitespace))
        })
        .map(|(offset, _)| offset)
        .unwrap_or(raw.len());
    raw[..end].trim().to_string()
}

fn quote_env_value(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len() + 2);
    encoded.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => encoded.push_str("\\\\"),
            '"' => encoded.push_str("\\\""),
            _ => encoded.push(ch),
        }
    }
    encoded.push('"');
    encoded
}

fn unescape_double_quoted(value: &str) -> String {
    let mut decoded = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            decoded.push(ch);
            continue;
        }
        match chars.next() {
            Some('"') => decoded.push('"'),
            Some('\\') => decoded.push('\\'),
            Some(other) => {
                decoded.push('\\');
                decoded.push(other);
            }
            None => decoded.push('\\'),
        }
    }
    decoded
}

pub fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn strip_verbatim_prefix(text: &str) -> Option<String> {
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return Some(format!(r"\\{rest}"));
    }
    let rest = text.strip_prefix(r"\\?\")?;
    let bytes = rest.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        return Some(rest.to_string());
    }
    None
}

pub fn simplify_path(path: PathBuf) -> PathBuf {
    match path.to_str().and_then(strip_verbatim_prefix) {
        Some(text) => PathBuf::from(text),
        None => path,
    }
}

pub fn canonical_path(path: &Path) -> PathBuf {
    simplify_path(fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()))
}

pub fn exe_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let exe = canonical_path(&exe);
    exe.parent().map(Path::to_path_buf)
}

fn is_dev_build(exe_dir: &Path, manifest: &Path) -> bool {
    exe_dir.starts_with(manifest.join("build"))
}

pub fn is_dev_build_exe() -> bool {
    exe_dir()
        .map(|dir| is_dev_build(&dir, &manifest_dir()))
        .unwrap_or(false)
}

pub fn project_root() -> PathBuf {
    let manifest = manifest_dir();
    match exe_dir() {
        Some(exe) if !is_dev_build(&exe, &manifest) => exe,
        _ => manifest,
    }
}

fn env_value(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

pub fn platform_data_directory() -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_default();
    if cfg!(windows) {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("AppData").join("Local"));
        return base.join("RelayScope");
    }
    if cfg!(target_os = "macos") {
        return home
            .join("Library")
            .join("Application Support")
            .join("RelayScope");
    }
    let base = env_value("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".local").join("share"));
    base.join("relayscope")
}

pub fn resolve_data_directory(
    exe_dir: Option<&Path>,
    _manifest: &Path,
    explicit: Option<PathBuf>,
    platform: PathBuf,
) -> PathBuf {
    if let Some(dir) = explicit {
        return dir;
    }
    match exe_dir {
        Some(dir) => dir.join("data"),
        None => platform,
    }
}

pub fn data_directory() -> PathBuf {
    resolve_data_directory(
        exe_dir().as_deref(),
        &manifest_dir(),
        env_value("RELAYSCOPE_DATA_DIR").map(|value| simplify_path(PathBuf::from(value))),
        platform_data_directory(),
    )
}

pub fn layout_root() -> PathBuf {
    exe_dir().unwrap_or_else(project_root)
}

pub fn bin_dir() -> PathBuf {
    layout_root().join("bin")
}

pub fn default_core_dir() -> PathBuf {
    layout_root().join("core")
}

pub fn resolve_core_dir(root: &Path, raw: Option<&str>) -> PathBuf {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        None => root.join("core"),
        Some(value) => {
            let path = PathBuf::from(normalize_core_dir(value));
            if path.is_absolute() {
                path
            } else {
                root.join(path)
            }
        }
    }
}

static CORE_DIR_OVERRIDE: std::sync::OnceLock<std::sync::Mutex<Option<String>>> =
    std::sync::OnceLock::new();
static MIHOMO_PATH_OVERRIDE: std::sync::OnceLock<std::sync::Mutex<Option<Option<String>>>> =
    std::sync::OnceLock::new();
static CONFIG_ENV_KEYS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
    std::sync::OnceLock::new();

pub fn mark_env_file_key(key: &str) {
    let slot =
        CONFIG_ENV_KEYS.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    if let Ok(mut guard) = slot.lock() {
        if let Ok(keys) = std::env::var(ENV_FILE_KEYS_ENV) {
            guard.extend(
                keys.split(',')
                    .filter(|key| !key.is_empty())
                    .map(str::to_string),
            );
        }
        guard.insert(key.to_string());
        publish_env_file_keys(&guard);
    }
}

pub fn mark_explicit_env_key(key: &str) {
    let slot =
        CONFIG_ENV_KEYS.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    if let Ok(mut guard) = slot.lock() {
        guard.remove(key);
        if let Ok(keys) = std::env::var(ENV_FILE_KEYS_ENV) {
            guard.extend(
                keys.split(',')
                    .filter(|item| !item.is_empty())
                    .map(str::to_string),
            );
            guard.remove(key);
        }
        publish_env_file_keys(&guard);
    }
}

pub fn env_file_key_loaded(key: &str) -> bool {
    let slot =
        CONFIG_ENV_KEYS.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    if slot.lock().ok().is_some_and(|guard| guard.contains(key)) {
        return true;
    }
    std::env::var(ENV_FILE_KEYS_ENV)
        .ok()
        .is_some_and(|keys| keys.split(',').any(|candidate| candidate == key))
}

fn publish_env_file_keys(keys: &std::collections::HashSet<String>) {
    let mut keys: Vec<&str> = keys.iter().map(String::as_str).collect();
    keys.sort_unstable();
    std::env::set_var(ENV_FILE_KEYS_ENV, keys.join(","));
}

fn core_dir_override() -> Option<String> {
    let slot = CORE_DIR_OVERRIDE.get_or_init(|| std::sync::Mutex::new(None));
    slot.lock().ok().and_then(|value| value.clone())
}

fn set_core_dir_override(value: &str) {
    let slot = CORE_DIR_OVERRIDE.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(mut guard) = slot.lock() {
        *guard = Some(value.to_string());
    }
}

fn mihomo_path_override() -> Option<Option<String>> {
    let slot = MIHOMO_PATH_OVERRIDE.get_or_init(|| std::sync::Mutex::new(None));
    slot.lock().ok().and_then(|value| value.as_ref().cloned())
}

pub fn set_runtime_core_dir(raw: &str) {
    let value = normalize_core_dir(raw);
    if value.is_empty() {
        set_core_dir_override("core");
    } else {
        set_core_dir_override(&value);
    }
}

pub fn set_runtime_mihomo_path(raw: Option<&str>) {
    let value = raw
        .map(|text| text.trim().trim_matches('"').trim_matches('\'').to_string())
        .filter(|text| !text.is_empty());
    let slot = MIHOMO_PATH_OVERRIDE.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(mut guard) = slot.lock() {
        *guard = Some(value);
    }
}

pub fn parse_env_values(content: &str) -> (Option<String>, Option<String>) {
    let mut core_dir = None;
    let mut mihomo_path = None;
    for line in content.lines() {
        let Some((key, value)) = parse_env_entry(line) else {
            continue;
        };
        let value = (!value.is_empty()).then_some(value);
        match key.as_str() {
            "CORE_DIR" => {
                core_dir = value;
            }
            "MIHOMO_PATH" => {
                mihomo_path = value;
            }
            _ => {}
        }
    }
    (core_dir, mihomo_path)
}

pub fn env_values_from_files(contents: &[String]) -> (Option<String>, Option<String>) {
    let mut core_dir = None;
    let mut mihomo_path = None;
    for content in contents {
        let (dir, mihomo) = parse_env_values(content);
        if core_dir.is_none() {
            core_dir = dir;
        }
        if mihomo_path.is_none() {
            mihomo_path = mihomo;
        }
    }
    (core_dir, mihomo_path)
}

pub fn snapshot_env_files(files: &[PathBuf]) -> Option<([u8; 32], Option<String>, Option<String>)> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let mut contents: Vec<String> = Vec::new();
    for path in files {
        hasher.update(path.to_string_lossy().as_bytes());
        hasher.update([0u8]);
        match fs::read(path) {
            Ok(bytes) => {
                hasher.update([1u8]);
                hasher.update((bytes.len() as u64).to_le_bytes());
                hasher.update(&bytes);
                contents.push(String::from_utf8_lossy(&bytes).into_owned());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                hasher.update([0u8]);
            }
            Err(_) => return None,
        }
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&hasher.finalize());
    let (core_dir, mihomo_path) = env_values_from_files(&contents);
    Some((digest, core_dir, mihomo_path))
}

pub fn env_file_paths() -> Vec<PathBuf> {
    let mut candidates = vec![config_file(), layout_root().join(".env")];
    if is_dev_build_exe() {
        candidates.push(manifest_dir().join(".env"));
    }
    let mut paths: Vec<PathBuf> = Vec::with_capacity(candidates.len());
    for path in candidates {
        if !paths.contains(&path) {
            paths.push(path);
        }
    }
    paths
}

pub fn core_dir_raw() -> String {
    core_dir_override()
        .or_else(|| env_value(CORE_DIR_KEY))
        .map(|value| normalize_core_dir(&value))
        .unwrap_or_else(|| "core".to_string())
}

pub fn effective_core_dir_env() -> String {
    core_dir_raw()
}

pub fn effective_mihomo_path_env() -> Option<String> {
    match mihomo_path_override() {
        Some(value) => value,
        None => env_value("MIHOMO_PATH"),
    }
}

pub fn core_dir() -> PathBuf {
    resolve_core_dir(&layout_root(), Some(core_dir_raw().as_str()))
}

pub fn normalize_core_dir(raw: &str) -> String {
    let value = raw.trim().trim_matches('"').trim_matches('\'').trim();
    if value.is_empty() {
        return "core".to_string();
    }
    let rest = value
        .strip_prefix("~/")
        .or_else(|| value.strip_prefix("~\\"));
    if value == "~" || rest.is_some() {
        if let Some(home) = home_directory() {
            return match rest.filter(|rest| !rest.is_empty()) {
                Some(rest) => home.join(rest).display().to_string(),
                None => home.display().to_string(),
            };
        }
    }
    value.to_string()
}

fn home_directory() -> Option<PathBuf> {
    if cfg!(windows) {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
    } else {
        std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
    }
}

pub fn save_core_dir(raw: &str) -> AppResult<()> {
    if raw.contains('\n') || raw.contains('\r') {
        return Err(AppError::bad_request("核心目录不能包含换行符".to_string()));
    }
    let normalized = normalize_core_dir(raw);
    let value = normalized.as_str();
    let value = if value.is_empty() { "core" } else { value };
    let encoded = quote_env_value(value);
    let file = config_file();
    if let Some(parent) = file.parent() {
        fs::create_dir_all(parent)?;
        restrict_dir(parent);
    }
    let (existing, existed) = match fs::read_to_string(&file) {
        Ok(content) => (content, true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (String::new(), false),
        Err(error) => return Err(error.into()),
    };
    let mut lines: Vec<String> = Vec::new();
    let mut replaced = false;
    for line in existing.lines() {
        let is_key = line
            .split_once('=')
            .map(|(key, _)| key.trim() == CORE_DIR_KEY)
            .unwrap_or(false);
        if is_key {
            lines.push(format!("{CORE_DIR_KEY}={encoded}"));
            replaced = true;
        } else if !line.is_empty() {
            lines.push(line.to_string());
        }
    }
    if !replaced {
        lines.push(format!("{CORE_DIR_KEY}={encoded}"));
    }
    let mut body = lines.join("\n");
    body.push('\n');
    if existed {
        if !crate::store::replace_text_file_if_matches(&file, &existing, &body) {
            return Err(AppError::conflict(
                "环境配置文件已被其他进程修改，请重试".to_string(),
            ));
        }
    } else {
        crate::store::atomic_write_text(&file, &body, true)?;
    }
    set_core_dir_override(value);
    Ok(())
}

pub fn config_dir() -> PathBuf {
    layout_root().join("config")
}

pub fn config_file() -> PathBuf {
    config_dir().join(".env")
}

pub fn core_candidates(kind: CoreKind) -> Vec<PathBuf> {
    if kind == CoreKind::Mihomo {
        let explicit = match mihomo_path_override() {
            Some(value) => value,
            None => env_value("MIHOMO_PATH"),
        };
        if let Some(explicit) = explicit {
            return vec![PathBuf::from(explicit)];
        }
    }
    let name = kind.file_name();
    let mut candidates = vec![core_dir().join(name)];
    if let Some(exe) = exe_dir() {
        let manifest = manifest_dir();
        if is_dev_build(&exe, &manifest) {
            for candidate in [
                manifest.join("core").join(name),
                manifest.join("bak").join("bin").join(name),
            ] {
                if !candidates.contains(&candidate) {
                    candidates.push(candidate);
                }
            }
        }
    }
    candidates
}

pub fn runtime_dir() -> PathBuf {
    data_directory().join("runtime")
}

pub fn session_path() -> PathBuf {
    runtime_dir().join("session.json")
}

pub fn backup_path() -> PathBuf {
    data_directory().join("system-proxy-backup.json")
}

pub fn daemon_path() -> PathBuf {
    runtime_dir().join("daemon.json")
}

pub fn daemon_lock_path() -> PathBuf {
    runtime_dir().join("daemon.lock")
}

pub fn daemon_log_path() -> PathBuf {
    data_directory().join("logs").join("daemon.log")
}

pub fn default_web_port() -> u16 {
    7891
}

pub fn web_path() -> PathBuf {
    runtime_dir().join("web.json")
}

pub fn web_lock_path() -> PathBuf {
    runtime_dir().join("web.lock")
}

pub fn web_stop_request_path() -> PathBuf {
    runtime_dir().join("web.stop.request")
}

pub fn web_log_path() -> PathBuf {
    data_directory().join("logs").join("web.log")
}

pub fn stop_request_path() -> PathBuf {
    runtime_dir().join("stop.request")
}

pub fn reload_request_path() -> PathBuf {
    runtime_dir().join("reload.request")
}

pub fn default_mixed_port() -> u16 {
    7890
}

pub fn default_controller_port() -> u16 {
    9090
}

pub fn core_missing_message(kind: CoreKind) -> AppError {
    let expected = core_dir().join(kind.file_name());
    AppError::conflict(format!(
        "未找到核心文件 {}；请自行下载后放入核心目录，或执行 vpn-cc core install {}",
        expected.display(),
        kind.label()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_relative_and_absolute_core_dir() {
        let root = Path::new("/opt/vpn-cc");
        assert_eq!(
            resolve_core_dir(root, None),
            PathBuf::from("/opt/vpn-cc/core")
        );
        assert_eq!(
            resolve_core_dir(root, Some("  ")),
            PathBuf::from("/opt/vpn-cc/core")
        );
        assert_eq!(
            resolve_core_dir(root, Some("cores/xray")),
            PathBuf::from("/opt/vpn-cc/cores/xray")
        );
        assert_eq!(
            resolve_core_dir(root, Some("/data/vpn/cores")),
            PathBuf::from("/data/vpn/cores")
        );
        assert_eq!(
            resolve_core_dir(root, Some("core")),
            PathBuf::from("/opt/vpn-cc/core")
        );
        let home = home_directory().expect("存在用户主目录");
        assert_eq!(
            resolve_core_dir(root, Some("~/vpn-cores")),
            home.join("vpn-cores")
        );
    }

    #[test]
    fn normalizes_core_dir_input() {
        assert_eq!(normalize_core_dir(""), "core");
        assert_eq!(normalize_core_dir("  core  "), "core");
        assert_eq!(normalize_core_dir("\"cores/xray\""), "cores/xray");
        assert_eq!(normalize_core_dir("/data/cores"), "/data/cores");
        let home = home_directory().expect("存在用户主目录");
        assert_eq!(
            normalize_core_dir("~/vpn-cores"),
            home.join("vpn-cores").display().to_string()
        );
        assert_eq!(normalize_core_dir("~"), home.display().to_string());
    }

    #[test]
    fn rejects_core_dir_with_newline() {
        assert!(save_core_dir("bad\npath").is_err());
    }

    #[test]
    fn parses_env_values() {
        let content = "# comment\nexport MIHOMO_PATH=\"/opt/mihomo\" # inline\nCORE_DIR='cores/xray' # inline\nIGNORED=1\n";
        let (core_dir, mihomo_path) = parse_env_values(content);
        assert_eq!(core_dir.as_deref(), Some("cores/xray"));
        assert_eq!(mihomo_path.as_deref(), Some("/opt/mihomo"));
        assert_eq!(parse_env_values(""), (None, None));
        for raw in ["/opt/core #1", "#cores", r#"C:\cores\"quoted""#] {
            let line = format!("CORE_DIR={}", quote_env_value(raw));
            assert_eq!(
                parse_env_entry(&line),
                Some(("CORE_DIR".to_string(), raw.to_string())),
                "{line}"
            );
        }
    }

    #[test]
    fn parses_export_quotes_and_inline_comments() {
        let content = "\
export CORE_DIR = \"~/cores/xray\" # comment
MIHOMO_PATH='/opt/mihomo #1' # comment
URL=https://example.com/path#fragment
EMPTY= # comment
HASH=abc#def
INVALID-KEY=value
";
        assert_eq!(
            parse_env_entry(content.lines().nth(0).unwrap()),
            Some(("CORE_DIR".to_string(), "~/cores/xray".to_string()))
        );
        assert_eq!(
            parse_env_entry(content.lines().nth(1).unwrap()),
            Some(("MIHOMO_PATH".to_string(), "/opt/mihomo #1".to_string()))
        );
        assert_eq!(
            parse_env_entry(content.lines().nth(2).unwrap()),
            Some((
                "URL".to_string(),
                "https://example.com/path#fragment".to_string()
            ))
        );
        assert_eq!(
            parse_env_entry(content.lines().nth(3).unwrap()),
            Some(("EMPTY".to_string(), String::new()))
        );
        assert_eq!(
            parse_env_entry(content.lines().nth(4).unwrap()),
            Some(("HASH".to_string(), "abc#def".to_string()))
        );
        assert_eq!(parse_env_entry(content.lines().nth(5).unwrap()), None);
        assert_eq!(
            parse_env_entry(r#"WINDOWS_PATH="C:\new\test""#),
            Some(("WINDOWS_PATH".to_string(), r"C:\new\test".to_string()))
        );
    }

    #[test]
    fn merges_env_files_by_priority_and_absence() {
        let files = vec![
            "CORE_DIR=/config/core\nMIHOMO_PATH=/config/mihomo\n".to_string(),
            "CORE_DIR=/root/core\n".to_string(),
        ];
        assert_eq!(
            env_values_from_files(&files),
            (
                Some("/config/core".to_string()),
                Some("/config/mihomo".to_string())
            )
        );
        let empty_override = vec![
            "CORE_DIR=\n".to_string(),
            "CORE_DIR=/root/core\n".to_string(),
        ];
        assert_eq!(
            env_values_from_files(&empty_override),
            (Some("/root/core".to_string()), None),
            "空值不应屏蔽低优先级文件"
        );
        assert_eq!(env_values_from_files(&[]), (None, None));
        let fallback = vec!["CORE_DIR=/root/core\n".to_string()];
        assert_eq!(
            env_values_from_files(&fallback),
            (Some("/root/core".to_string()), None)
        );
    }

    #[test]
    fn strips_windows_verbatim_prefix() {
        assert_eq!(
            simplify_path(PathBuf::from(r"\\?\D:\Github\vpn-cc\dist\data\runtime")),
            PathBuf::from(r"D:\Github\vpn-cc\dist\data\runtime")
        );
        assert_eq!(
            simplify_path(PathBuf::from(r"\\?\UNC\server\share\runtime")),
            PathBuf::from(r"\\server\share\runtime")
        );
        assert_eq!(
            simplify_path(PathBuf::from(r"\\?\Volume{1b2c}\data")),
            PathBuf::from(r"\\?\Volume{1b2c}\data")
        );
        assert_eq!(
            simplify_path(PathBuf::from("/opt/vpn-cc/data")),
            PathBuf::from("/opt/vpn-cc/data")
        );
    }
}
