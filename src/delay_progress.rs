use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::AppResult;
use crate::runtime_lock::acquire_runtime_file_lock;

const STALE_AFTER_SECS: i64 = 60;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DelayTestProgress {
    #[serde(default)]
    pub testing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    #[serde(default)]
    pub total: u32,
    #[serde(default)]
    pub completed: u32,
    #[serde(default)]
    pub alive: u32,
    #[serde(default)]
    pub failed: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

pub fn progress_file_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("delay-test-progress.json")
}

fn progress_lock_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("delay-test-progress.lock")
}

fn read_raw(runtime_dir: &Path) -> DelayTestProgress {
    fs::read_to_string(progress_file_path(runtime_dir))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

fn is_stale(progress: &DelayTestProgress) -> bool {
    if !progress.testing {
        return false;
    }
    let stamp = progress
        .updated_at
        .as_deref()
        .or(progress.started_at.as_deref());
    let Some(stamp) = stamp.and_then(|value| {
        chrono::DateTime::parse_from_rfc3339(value.trim()).ok()
    }) else {
        return true;
    };
    chrono::Utc::now()
        .signed_duration_since(stamp.with_timezone(&chrono::Utc))
        .num_seconds()
        > STALE_AFTER_SECS
}

fn read_normalized(runtime_dir: &Path) -> DelayTestProgress {
    let mut progress = read_raw(runtime_dir);
    if is_stale(&progress) {
        progress.testing = false;
    }
    progress
}

pub fn read(runtime_dir: &Path) -> DelayTestProgress {
    read_normalized(runtime_dir)
}

fn write_locked(runtime_dir: &Path, progress: &DelayTestProgress) -> AppResult<()> {
    crate::store::atomic_write_json_compact(&progress_file_path(runtime_dir), progress)
}

pub fn start_run(runtime_dir: &Path, progress: &DelayTestProgress) -> AppResult<bool> {
    fs::create_dir_all(runtime_dir)?;
    let _guard = acquire_runtime_file_lock(
        &progress_lock_path(runtime_dir),
        "等待延迟检测进度状态锁超时，请稍后重试",
    )?;
    let mut current = read_raw(runtime_dir);
    if is_stale(&current) {
        current.testing = false;
    }
    if current.testing && current.run_id.as_deref() != progress.run_id.as_deref() {
        return Ok(false);
    }
    write_locked(runtime_dir, progress)?;
    Ok(true)
}

pub fn update_run(runtime_dir: &Path, progress: &DelayTestProgress) -> AppResult<bool> {
    fs::create_dir_all(runtime_dir)?;
    let _guard = acquire_runtime_file_lock(
        &progress_lock_path(runtime_dir),
        "等待延迟检测进度状态锁超时，请稍后重试",
    )?;
    let current = read_raw(runtime_dir);
    let owned = matches!(
        (current.run_id.as_deref(), progress.run_id.as_deref()),
        (Some(current_id), Some(run_id)) if current_id == run_id
    );
    if !owned {
        return Ok(false);
    }
    write_locked(runtime_dir, progress)?;
    Ok(true)
}

pub fn remove(runtime_dir: &Path) -> AppResult<()> {
    fs::create_dir_all(runtime_dir)?;
    let _guard = acquire_runtime_file_lock(
        &progress_lock_path(runtime_dir),
        "等待延迟检测进度状态锁超时，请稍后重试",
    )?;
    match fs::remove_file(progress_file_path(runtime_dir)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}
