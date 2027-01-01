use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::config::mihomo::{restrict_dir, restrict_file};
use crate::error::{AppError, AppResult};

static TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn temp_path_for(target: &Path) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut name = target.as_os_str().to_os_string();
    name.push(format!(".{}.{seq}.tmp", std::process::id()));
    PathBuf::from(name)
}

pub fn replace_file(temporary: &Path, target: &Path) -> AppResult<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn MoveFileExW(existing: *const u16, new_name: *const u16, flags: u32) -> i32;
        }
        const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
        const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
        fn wide(path: &Path) -> Vec<u16> {
            path.as_os_str().encode_wide().chain(Some(0)).collect()
        }
        let source = wide(temporary);
        let destination = wide(target);
        let moved = unsafe {
            MoveFileExW(
                source.as_ptr(),
                destination.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if moved == 0 {
            let error = std::io::Error::last_os_error();
            let _ = fs::remove_file(temporary);
            return Err(error.into());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        if let Err(error) = fs::rename(temporary, target) {
            let _ = fs::remove_file(temporary);
            return Err(error.into());
        }
        Ok(())
    }
}

pub(super) fn write_backup_file(source: &Path, backup: &Path, disk_bytes: &[u8]) -> AppResult<()> {
    let temporary = temp_path_for(backup);
    if fs::hard_link(source, &temporary).is_ok() {
        if let Err(error) = replace_file(&temporary, backup) {
            let _ = fs::remove_file(&temporary);
            return Err(error);
        }
        return Ok(());
    }
    let _ = fs::remove_file(&temporary);
    atomic_write_bytes_with_options(backup, disk_bytes, true, true, false)
}

pub fn atomic_write_bytes(file_path: &Path, body: &[u8], private: bool) -> AppResult<()> {
    atomic_write_bytes_with_options(file_path, body, private, true, true)
}

pub fn atomic_write_bytes_with_options(
    file_path: &Path,
    body: &[u8],
    private: bool,
    sync_file: bool,
    sync_parent_dir: bool,
) -> AppResult<()> {
    use std::io::Write;
    if let Some(parent) = file_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
            if private && !restrict_dir(parent) {
                return Err(AppError::internal(format!(
                    "无法收紧目录权限：{}",
                    parent.display()
                )));
            }
            if !private {
                let _ = restrict_dir(parent);
            }
        }
    }
    let temporary = temp_path_for(file_path);
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temporary)?;
        file.write_all(body)?;
        if sync_file {
            file.sync_all()?;
        }
    }
    if private && !restrict_file(&temporary) {
        let _ = fs::remove_file(&temporary);
        return Err(AppError::internal("无法收紧设置文件权限"));
    }
    replace_file(&temporary, file_path)?;
    crate::paths::apply_helper_owner(file_path);
    #[cfg(unix)]
    if sync_parent_dir {
        if let Some(parent) = file_path.parent() {
            if let Ok(dir) = fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
    }
    #[cfg(not(unix))]
    let _ = sync_parent_dir;
    Ok(())
}

pub fn atomic_write_text(file_path: &Path, body: &str, private: bool) -> AppResult<()> {
    atomic_write_bytes(file_path, body.as_bytes(), private)
}

pub fn atomic_copy_file(source: &Path, target: &Path, private: bool) -> AppResult<()> {
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
            if private && !restrict_dir(parent) {
                return Err(AppError::internal(format!(
                    "无法收紧目录权限：{}",
                    parent.display()
                )));
            }
            if !private {
                let _ = restrict_dir(parent);
            }
        }
    }
    let temporary = temp_path_for(target);
    let copied = (|| -> AppResult<()> {
        let mut input = fs::File::open(source)?;
        let mut output = fs::File::create(&temporary)?;
        std::io::copy(&mut input, &mut output)?;
        output.sync_all()?;
        Ok(())
    })();
    if let Err(error) = copied {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    if private && !restrict_file(&temporary) {
        let _ = fs::remove_file(&temporary);
        return Err(AppError::internal("无法收紧设置文件权限"));
    }
    replace_file(&temporary, target)?;
    #[cfg(unix)]
    if let Some(parent) = target.parent() {
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct LockFileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(not(unix))]
    len: u64,
    #[cfg(not(unix))]
    modified: Option<std::time::SystemTime>,
}

fn lock_file_identity(meta: &fs::Metadata) -> LockFileIdentity {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        LockFileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }
    #[cfg(not(unix))]
    {
        LockFileIdentity {
            len: meta.len(),
            modified: meta.modified().ok(),
        }
    }
}

fn read_lock_snapshot(path: &Path) -> Option<(String, LockFileIdentity)> {
    use std::io::Read;
    let mut file = fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    let mut content = String::new();
    file.read_to_string(&mut content).ok()?;
    Some((content, lock_file_identity(&meta)))
}

fn lock_side_path(path: &Path, kind: &str) -> PathBuf {
    let mut side = path.as_os_str().to_os_string();
    side.push(format!(".{kind}"));
    PathBuf::from(side)
}

fn file_stale_longer_than(path: &Path, age: std::time::Duration) -> bool {
    fs::metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|time| time.elapsed().ok())
        .is_some_and(|elapsed| elapsed > age)
}

fn is_sentinel_content(content: &str) -> bool {
    content.trim_start().starts_with("sentinel:")
}

fn acquire_retire_sentinel(path: &Path) -> Option<PathBuf> {
    use std::io::Write;
    let sentinel = lock_side_path(path, "retire-sentinel");
    for attempt in 0..2 {
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&sentinel)
        {
            Ok(mut file) => {
                let token = sentinel_content();
                if file.write_all(token.as_bytes()).is_err() || file.sync_all().is_err() {
                    drop(file);
                    let _ = fs::remove_file(&sentinel);
                    return None;
                }
                return Some(sentinel);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                if attempt == 0
                    && file_stale_longer_than(&sentinel, std::time::Duration::from_secs(30))
                {
                    let sidecar = fs::read_to_string(&sentinel).unwrap_or_default();
                    let path_missing = !path.exists();
                    let path_content = fs::read_to_string(path).unwrap_or_default();
                    let path_sentinel = is_sentinel_content(&path_content);
                    let stale_sidecar_sentinel = is_sentinel_content(&sidecar);
                    let path_sentinel_stale = path_sentinel
                        && file_stale_longer_than(path, std::time::Duration::from_secs(30));
                    if stale_sidecar_sentinel
                        || path_missing
                        || path_sentinel_stale
                        || !path_sentinel
                    {
                        let _ = fs::remove_file(&sentinel);
                        continue;
                    }
                }
                return None;
            }
            Err(_) => return None,
        }
    }
    None
}

fn sentinel_content() -> String {
    let seq = TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or_default();
    format!("sentinel:{}:{stamp}:{seq}", std::process::id())
}

pub(crate) fn replace_text_file_if_matches(path: &Path, expected: &str, replacement: &str) -> bool {
    replace_lock_if_matches(path, expected, replacement.as_bytes())
}

pub(crate) fn rename_file_if_matches(path: &Path, target: &Path, expected: &str) -> bool {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        rename_file_if_matches_exchange(path, target, expected)
    }
    #[cfg(windows)]
    {
        rename_file_if_matches_windows(path, target, expected)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        rename_file_if_matches_fallback(path, target, expected)
    }
}

pub(crate) fn remove_file_if_matches(path: &Path, expected: &str) -> bool {
    let target = temp_path_for(path);
    if !rename_file_if_matches(path, &target, expected) {
        return false;
    }
    let _ = fs::remove_file(target);
    true
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn rename_file_if_matches_exchange(path: &Path, target: &Path, expected: &str) -> bool {
    let Some((snapshot, _)) = read_lock_snapshot(path) else {
        return false;
    };
    if snapshot != expected {
        return false;
    }
    let Some(sentinel) = write_lock_replacement(path, b"") else {
        return false;
    };
    let Some((latest, identity)) = read_lock_snapshot(path) else {
        let _ = fs::remove_file(&sentinel);
        return false;
    };
    if latest != expected {
        let _ = fs::remove_file(&sentinel);
        return false;
    }
    if !exchange_lock_paths(path, &sentinel) {
        let _ = fs::remove_file(&sentinel);
        return false;
    }
    let matched = read_lock_snapshot(&sentinel).is_some_and(|(swapped, swapped_identity)| {
        swapped == expected && swapped_identity == identity
    });
    if !matched {
        if !exchange_lock_paths(path, &sentinel) {
            let _ = fs::rename(&sentinel, path);
        }
        let _ = fs::remove_file(&sentinel);
        return false;
    }
    let moved = fs::rename(&sentinel, target).is_ok();
    if !moved {
        if !exchange_lock_paths(path, &sentinel) {
            let _ = fs::rename(&sentinel, path);
        }
        let _ = fs::remove_file(&sentinel);
        return false;
    }
    let _ = fs::remove_file(path);
    true
}

#[cfg(windows)]
fn rename_file_if_matches_windows(path: &Path, target: &Path, expected: &str) -> bool {
    let Some((snapshot, _)) = read_lock_snapshot(path) else {
        return false;
    };
    if snapshot != expected {
        return false;
    }
    let Some(replacement) = write_lock_replacement(path, b"") else {
        return false;
    };
    let Some((latest, identity)) = read_lock_snapshot(path) else {
        let _ = fs::remove_file(&replacement);
        return false;
    };
    if latest != expected {
        let _ = fs::remove_file(&replacement);
        return false;
    }
    let backup = temp_path_for(path);
    let _ = fs::remove_file(&backup);
    if !replace_file_windows(path, &replacement, Some(&backup)) {
        let _ = fs::remove_file(&replacement);
        let _ = fs::remove_file(&backup);
        return false;
    }
    let matched = read_lock_snapshot(&backup).is_some_and(|(swapped, swapped_identity)| {
        swapped == expected && swapped_identity == identity
    });
    if !matched {
        let _ = replace_file_windows(path, &backup, None);
        let _ = fs::remove_file(&backup);
        return false;
    }
    if fs::rename(&backup, target).is_err() {
        let _ = replace_file_windows(path, &backup, None);
        let _ = fs::remove_file(&backup);
        return false;
    }
    let _ = fs::remove_file(path);
    true
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn rename_file_if_matches_fallback(path: &Path, target: &Path, expected: &str) -> bool {
    let Some((snapshot, identity)) = read_lock_snapshot(path) else {
        return false;
    };
    if snapshot != expected {
        return false;
    }
    let Some((latest, latest_identity)) = read_lock_snapshot(path) else {
        return false;
    };
    if latest != expected || latest_identity != identity {
        return false;
    }
    fs::rename(path, target).is_ok()
}

pub(crate) fn retire_stale_lock(path: &Path, expected: &str) -> bool {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        retire_stale_lock_exchange(path, expected)
    }
    #[cfg(windows)]
    {
        retire_stale_lock_windows(path, expected)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        legacy_claim_stale_lock(path, expected)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn exchange_lock_paths(path: &Path, sentinel: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let (Some(path), Some(sentinel)) = (
        CString::new(path.as_os_str().as_bytes()).ok(),
        CString::new(sentinel.as_os_str().as_bytes()).ok(),
    ) else {
        return false;
    };
    #[cfg(target_os = "linux")]
    {
        #[link(name = "c")]
        extern "C" {
            fn renameat2(oldfd: i32, old: *const i8, newfd: i32, new: *const i8, flags: u32)
                -> i32;
        }
        const RENAME_EXCHANGE: u32 = 2;
        unsafe {
            renameat2(
                -100,
                path.as_ptr(),
                -100,
                sentinel.as_ptr(),
                RENAME_EXCHANGE,
            ) == 0
        }
    }
    #[cfg(target_os = "macos")]
    {
        #[link(name = "c")]
        extern "C" {
            fn renamex_np(old: *const i8, new: *const i8, flags: u32) -> i32;
        }
        const RENAME_SWAP: u32 = 0x2;
        unsafe { renamex_np(path.as_ptr(), sentinel.as_ptr(), RENAME_SWAP) == 0 }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn retire_stale_lock_exchange(path: &Path, expected: &str) -> bool {
    let Some((snapshot, _)) = read_lock_snapshot(path) else {
        return false;
    };
    if snapshot != expected {
        return false;
    }
    let Some(sentinel) = acquire_retire_sentinel(path) else {
        return false;
    };
    let Some((latest, identity)) = read_lock_snapshot(path) else {
        let _ = fs::remove_file(&sentinel);
        return false;
    };
    if latest != expected {
        let _ = fs::remove_file(&sentinel);
        return false;
    }
    if !exchange_lock_paths(path, &sentinel) {
        let _ = fs::remove_file(&sentinel);
        return false;
    }
    let matched = read_lock_snapshot(&sentinel).is_some_and(|(swapped, swapped_identity)| {
        swapped == expected && swapped_identity == identity
    });
    if !matched {
        if !exchange_lock_paths(path, &sentinel) {
            let _ = fs::rename(&sentinel, path);
        }
        let _ = fs::remove_file(&sentinel);
        return false;
    }
    if fs::remove_file(path).is_err() {
        if !exchange_lock_paths(path, &sentinel) {
            let _ = fs::rename(&sentinel, path);
        }
        let _ = fs::remove_file(&sentinel);
        return false;
    }
    let _ = fs::remove_file(&sentinel);
    true
}

#[cfg(windows)]
fn replace_file_windows(replaced: &Path, replacement: &Path, backup: Option<&Path>) -> bool {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn ReplaceFileW(
            replaced: *const u16,
            replacement: *const u16,
            backup: *const u16,
            flags: u32,
            exclude: *mut std::ffi::c_void,
            reserved: *mut std::ffi::c_void,
        ) -> i32;
    }
    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }
    let replaced = wide(replaced);
    let replacement = wide(replacement);
    let backup = backup.map(wide);
    let backup_ptr = backup
        .as_ref()
        .map_or(std::ptr::null(), |value| value.as_ptr());
    const REPLACEFILE_WRITE_THROUGH: u32 = 0x1;
    unsafe {
        ReplaceFileW(
            replaced.as_ptr(),
            replacement.as_ptr(),
            backup_ptr,
            REPLACEFILE_WRITE_THROUGH,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        ) != 0
    }
}

#[cfg(windows)]
fn retire_stale_lock_windows(path: &Path, expected: &str) -> bool {
    let Some((snapshot, _)) = read_lock_snapshot(path) else {
        return false;
    };
    if snapshot != expected {
        return false;
    }
    let Some(sentinel) = acquire_retire_sentinel(path) else {
        return false;
    };
    let Some((latest, identity)) = read_lock_snapshot(path) else {
        let _ = fs::remove_file(&sentinel);
        return false;
    };
    if latest != expected {
        let _ = fs::remove_file(&sentinel);
        return false;
    }
    let backup = lock_side_path(path, "retire-backup");
    let _ = fs::remove_file(&backup);
    if !replace_file_windows(path, &sentinel, Some(&backup)) {
        let _ = fs::remove_file(&sentinel);
        let _ = fs::remove_file(&backup);
        return false;
    }
    let matched = read_lock_snapshot(&backup).is_some_and(|(swapped, swapped_identity)| {
        swapped == expected && swapped_identity == identity
    });
    if !matched {
        if !replace_file_windows(path, &backup, None) {
            let _ = fs::remove_file(path);
            let _ = fs::rename(&backup, path);
        }
        let _ = fs::remove_file(&backup);
        return false;
    }
    if fs::remove_file(path).is_err() {
        let _ = replace_file_windows(path, &backup, None);
        let _ = fs::remove_file(&backup);
        return false;
    }
    let _ = fs::remove_file(&backup);
    true
}

fn write_lock_replacement(path: &Path, body: &[u8]) -> Option<PathBuf> {
    use std::io::Write;
    for _ in 0..4 {
        let replacement = temp_path_for(path);
        let mut file = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&replacement)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return None,
        };
        if file.write_all(body).and_then(|_| file.sync_all()).is_err() {
            drop(file);
            let _ = fs::remove_file(&replacement);
            return None;
        }
        return Some(replacement);
    }
    None
}

pub(crate) fn replace_lock_if_matches(path: &Path, expected: &str, body: &[u8]) -> bool {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        replace_lock_if_matches_exchange(path, expected, body)
    }
    #[cfg(windows)]
    {
        replace_lock_if_matches_windows(path, expected, body)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        replace_lock_if_matches_fallback(path, expected, body)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn replace_lock_if_matches_exchange(path: &Path, expected: &str, body: &[u8]) -> bool {
    let Some((snapshot, _)) = read_lock_snapshot(path) else {
        return false;
    };
    if snapshot != expected {
        return false;
    }
    let Some(replacement) = write_lock_replacement(path, body) else {
        return false;
    };
    let Some((latest, identity)) = read_lock_snapshot(path) else {
        let _ = fs::remove_file(&replacement);
        return false;
    };
    if latest != expected {
        let _ = fs::remove_file(&replacement);
        return false;
    }
    if !exchange_lock_paths(path, &replacement) {
        let _ = fs::remove_file(&replacement);
        return false;
    }
    let matched = read_lock_snapshot(&replacement).is_some_and(|(swapped, swapped_identity)| {
        swapped == expected && swapped_identity == identity
    });
    if matched {
        let _ = fs::remove_file(&replacement);
        return true;
    }
    if !exchange_lock_paths(path, &replacement) && fs::rename(&replacement, path).is_err() {
        return false;
    }
    let _ = fs::remove_file(&replacement);
    false
}

#[cfg(windows)]
fn replace_lock_if_matches_windows(path: &Path, expected: &str, body: &[u8]) -> bool {
    let Some((snapshot, _)) = read_lock_snapshot(path) else {
        return false;
    };
    if snapshot != expected {
        return false;
    }
    let Some(replacement) = write_lock_replacement(path, body) else {
        return false;
    };
    let Some((latest, identity)) = read_lock_snapshot(path) else {
        let _ = fs::remove_file(&replacement);
        return false;
    };
    if latest != expected {
        let _ = fs::remove_file(&replacement);
        return false;
    }
    let backup = temp_path_for(path);
    let _ = fs::remove_file(&backup);
    if !replace_file_windows(path, &replacement, Some(&backup)) {
        let _ = fs::remove_file(&replacement);
        let _ = fs::remove_file(&backup);
        return false;
    }
    let matched = read_lock_snapshot(&backup).is_some_and(|(swapped, swapped_identity)| {
        swapped == expected && swapped_identity == identity
    });
    if !matched {
        if !replace_file_windows(path, &backup, None) {
            if fs::remove_file(path).is_err() || fs::rename(&backup, path).is_err() {
                return false;
            }
        }
        let _ = fs::remove_file(&backup);
        return false;
    }
    let _ = fs::remove_file(&backup);
    true
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn replace_lock_if_matches_fallback(path: &Path, expected: &str, body: &[u8]) -> bool {
    let Some((snapshot, identity)) = read_lock_snapshot(path) else {
        return false;
    };
    if snapshot != expected {
        return false;
    }
    let Some(replacement) = write_lock_replacement(path, body) else {
        return false;
    };
    let current = read_lock_snapshot(path);
    if !current
        .is_some_and(|(latest, latest_identity)| latest == expected && latest_identity == identity)
    {
        let _ = fs::remove_file(&replacement);
        return false;
    }
    if fs::rename(&replacement, path).is_err() {
        let _ = fs::remove_file(&replacement);
        return false;
    }
    true
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn legacy_claim_stale_lock(path: &Path, expected: &str) -> bool {
    let Some((snapshot, _)) = read_lock_snapshot(path) else {
        return false;
    };
    if snapshot != expected {
        return false;
    }
    let claim = lock_side_path(path, "retire-claim");
    let _ = fs::remove_file(&claim);
    if fs::rename(path, &claim).is_err() {
        return false;
    }
    let matched = fs::read_to_string(&claim)
        .ok()
        .is_some_and(|body| body == expected);
    if matched {
        let _ = fs::remove_file(&claim);
        return true;
    }
    let _ = fs::rename(&claim, path);
    let _ = fs::remove_file(&claim);
    false
}

pub(super) fn save_lock_json_owner_is_live(path: &Path, pid: u32, start: Option<&str>) -> bool {
    if !crate::system_proxy::process_is_running(pid) {
        return false;
    }
    if let Some(expected) = start.map(str::trim).filter(|value| !value.is_empty()) {
        return crate::daemon::process_start_key(pid).as_deref() == Some(expected);
    }
    crate::daemon::is_managed_process(pid)
        && crate::daemon::legacy_lock_identity_matches(path, pid)
        && !file_stale_longer_than(path, std::time::Duration::from_secs(30))
}

#[derive(Debug)]
pub(super) struct SaveLock {
    path: PathBuf,
    owner: String,
}

impl SaveLock {
    pub(super) fn acquire(target: &Path) -> AppResult<Self> {
        let mut name = target.as_os_str().to_os_string();
        name.push(".lock");
        let path = PathBuf::from(name);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut attempt = 0u32;
        loop {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(mut file) => {
                    use std::io::Write;
                    let owner = serde_json::to_string(&serde_json::json!({
                        "pid": std::process::id(),
                        "processStart": crate::daemon::process_start_key(std::process::id()),
                    }))
                    .expect("序列化设置锁");
                    if let Err(error) = file
                        .write_all(owner.as_bytes())
                        .and_then(|_| file.sync_all())
                    {
                        drop(file);
                        let _ = fs::remove_file(&path);
                        return Err(error.into());
                    }
                    return Ok(Self { path, owner });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    attempt = attempt.saturating_add(1);
                    let check_holder = attempt == 1 || attempt % 25 == 0;
                    let raw = fs::read_to_string(&path).unwrap_or_default();
                    let holder = raw.trim().parse::<u32>().ok();
                    let stale = match holder {
                        Some(pid) if pid != std::process::id() && check_holder => {
                            !(crate::system_proxy::process_is_running(pid)
                                && crate::daemon::is_managed_process(pid)
                                && crate::daemon::legacy_lock_identity_matches(&path, pid)
                                && !file_stale_longer_than(
                                    &path,
                                    std::time::Duration::from_secs(30),
                                ))
                        }
                        Some(pid) if pid != std::process::id() => false,
                        Some(_) => {
                            file_stale_longer_than(&path, std::time::Duration::from_secs(30))
                        }
                        None => {
                            let owner = serde_json::from_str::<serde_json::Value>(&raw).ok();
                            let pid = owner
                                .as_ref()
                                .and_then(|value| value.get("pid"))
                                .and_then(|value| value.as_u64())
                                .and_then(|value| u32::try_from(value).ok());
                            let start = owner
                                .as_ref()
                                .and_then(|value| value.get("processStart"))
                                .and_then(|value| value.as_str())
                                .map(str::to_string);
                            match pid {
                                Some(pid) if check_holder => {
                                    !save_lock_json_owner_is_live(&path, pid, start.as_deref())
                                }
                                Some(_) => false,
                                None => file_stale_longer_than(
                                    &path,
                                    std::time::Duration::from_secs(30),
                                ),
                            }
                        }
                    };
                    if stale && retire_stale_lock(&path, &raw) {
                        continue;
                    }
                    if std::time::Instant::now() >= deadline {
                        return Err(AppError::conflict(
                            "设置文件正被其他 vpn-cc 进程写入，请稍后重试",
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}

impl Drop for SaveLock {
    fn drop(&mut self) {
        remove_file_if_matches(&self.path, &self.owner);
    }
}

pub(super) fn json_body<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    let mut body = serde_json::to_string_pretty(value)?;
    body.push('\n');
    Ok(body)
}

pub fn atomic_write_json<T: Serialize>(file_path: &Path, value: &T) -> AppResult<()> {
    let body = json_body(value)?;
    atomic_write_text(file_path, &body, true)
}

pub fn atomic_write_json_compact<T: Serialize>(file_path: &Path, value: &T) -> AppResult<()> {
    let mut body = serde_json::to_string(value)?;
    body.push('\n');
    atomic_write_text(file_path, &body, true)
}

