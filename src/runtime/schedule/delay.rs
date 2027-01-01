use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::AppResult;
use crate::runtime_lock::acquire_runtime_file_lock;

#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DelayTestScheduleState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_test_at: Option<String>,
}

pub fn schedule_file_path(settings_path: &Path) -> PathBuf {
    settings_path
        .parent()
        .map(|parent| parent.join("runtime").join("delay-test-schedule.json"))
        .unwrap_or_else(|| PathBuf::from("runtime").join("delay-test-schedule.json"))
}

fn normalize_stamp(stamp: Option<String>) -> Option<String> {
    stamp.and_then(|value| {
        let trimmed = value.trim().to_string();
        (chrono::DateTime::parse_from_rfc3339(&trimmed).is_ok()).then_some(trimmed)
    })
}

fn read_state(path: &Path) -> DelayTestScheduleState {
    fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

fn write_state(
    settings_path: &Path,
    next_test_at: Option<String>,
) -> AppResult<()> {
    let path = schedule_file_path(settings_path);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let lock_path = path.with_extension("lock");
    let _guard = acquire_runtime_file_lock(
        &lock_path,
        "等待延迟检测调度状态锁超时，请稍后重试",
    )?;
    let next = normalize_stamp(next_test_at);
    let current = normalize_stamp(read_state(&path).next_test_at);
    if current == next {
        return Ok(());
    }
    let state = DelayTestScheduleState {
        next_test_at: next,
    };
    crate::store::atomic_write_json_compact(&path, &state)
}

fn remove_state(settings_path: &Path) -> AppResult<()> {
    let path = schedule_file_path(settings_path);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let lock_path = path.with_extension("lock");
    let _guard = acquire_runtime_file_lock(
        &lock_path,
        "等待延迟检测调度状态锁超时，请稍后重试",
    )?;
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub fn read_next_test_at(settings_path: &Path) -> Option<String> {
    normalize_stamp(read_state(&schedule_file_path(settings_path)).next_test_at)
}

pub fn write_next_test_at(settings_path: &Path, stamp: Option<String>) -> AppResult<()> {
    match normalize_stamp(stamp) {
        Some(next) => write_state(settings_path, Some(next)),
        None => remove_state(settings_path),
    }
}
