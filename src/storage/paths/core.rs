use std::fs;
use std::path::{Path, PathBuf};

use crate::core::kind::CoreKind;

use super::env::mihomo_path_override;
use super::layout::core_dir;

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
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn geteuid() -> u32;
        }
        if unsafe { geteuid() } == 0 {
            if let Ok(root) = std::env::var("VPN_CC_HELPER_LAYOUT_ROOT") {
                let root = root.trim();
                if !root.is_empty() {
                    let path = PathBuf::from(root);
                    if path.is_absolute() {
                        return Some(simplify_path(path));
                    }
                }
            }
        }
    }
    let exe = std::env::current_exe().ok()?;
    let exe = canonical_path(&exe);
    exe.parent().map(Path::to_path_buf)
}

#[cfg(target_os = "macos")]
fn helper_owner_uid() -> Option<u32> {
    extern "C" {
        fn geteuid() -> u32;
    }
    if unsafe { geteuid() } != 0 {
        return None;
    }
    std::env::var("VPN_CC_HELPER_OWNER_UID")
        .ok()
        .and_then(|value| value.trim().parse::<u32>().ok())
        .filter(|uid| *uid != 0)
}

#[cfg(target_os = "macos")]
pub fn apply_helper_owner(path: &Path) {
    extern "C" {
        fn chown(path: *const std::ffi::c_char, owner: u32, group: u32) -> i32;
    }
    let Some(uid) = helper_owner_uid() else {
        return;
    };
    use std::os::unix::ffi::OsStrExt;
    let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    unsafe {
        chown(path.as_ptr(), uid, u32::MAX);
    }
}

#[cfg(target_os = "macos")]
pub fn reclaim_helper_ownership(root: &Path) {
    fn walk(path: &Path) {
        apply_helper_owner(path);
        let Ok(metadata) = fs::symlink_metadata(path) else {
            return;
        };
        if !metadata.is_dir() {
            return;
        }
        let Ok(entries) = fs::read_dir(path) else {
            return;
        };
        for entry in entries.flatten() {
            walk(&entry.path());
        }
    }
    if helper_owner_uid().is_some() {
        walk(root);
    }
}

#[cfg(not(target_os = "macos"))]
pub fn apply_helper_owner(_path: &Path) {}

#[cfg(not(target_os = "macos"))]
pub fn reclaim_helper_ownership(_root: &Path) {}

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

pub fn env_value(name: &str) -> Option<String> {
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

pub fn home_directory() -> Option<PathBuf> {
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

