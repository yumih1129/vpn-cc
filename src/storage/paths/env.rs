use std::fs;
use std::path::PathBuf;

use super::core::{is_dev_build_exe, manifest_dir, normalize_core_dir};
use super::layout::{config_file, layout_root};
use super::{CORE_DIR_KEY, DEFAULT_CORE_SUBDIR, ENV_FILE_KEYS_ENV};

/// 解析可选 export 前缀、标准变量名、引号值与位于空白后的 # 注释，不执行变量展开。
/// 双引号仅解义反斜杠与双引号，其余反斜杠按字面保留。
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

pub fn parse_env_value(raw: &str) -> String {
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

pub fn quote_env_value(value: &str) -> String {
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

pub fn clear_config_env_key(key: &str) {
    let file = config_file();
    let Ok(existing) = fs::read_to_string(&file) else {
        return;
    };
    let mut lines = Vec::new();
    let mut changed = false;
    for line in existing.lines() {
        let is_key = line
            .split_once('=')
            .map(|(name, _)| name.trim() == key)
            .unwrap_or(false);
        if is_key {
            let blank = format!("{key}=");
            if line.trim() != blank.as_str() {
                changed = true;
            }
            lines.push(blank);
        } else {
            lines.push(line.to_string());
        }
    }
    if changed {
        let mut body = lines.join("\n");
        body.push('\n');
        let _ = crate::store::atomic_write_text(&file, &body, true);
    }
}

pub fn clear_legacy_core_dir_override() {
    std::env::remove_var(CORE_DIR_KEY);
    let slot = CORE_DIR_OVERRIDE.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(mut guard) = slot.lock() {
        *guard = Some(DEFAULT_CORE_SUBDIR.to_string());
    }
    clear_config_env_key(CORE_DIR_KEY);
}

pub fn clear_legacy_data_dir_override() {
    std::env::remove_var("RELAYSCOPE_DATA_DIR");
    clear_config_env_key("RELAYSCOPE_DATA_DIR");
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

pub fn core_dir_override() -> Option<String> {
    let slot = CORE_DIR_OVERRIDE.get_or_init(|| std::sync::Mutex::new(None));
    slot.lock().ok().and_then(|value| value.clone())
}

fn set_core_dir_override(value: &str) {
    let slot = CORE_DIR_OVERRIDE.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(mut guard) = slot.lock() {
        *guard = Some(value.to_string());
    }
}

pub fn mihomo_path_override() -> Option<Option<String>> {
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

