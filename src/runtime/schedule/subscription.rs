use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::AppResult;
use crate::runtime_lock::acquire_runtime_file_lock;

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SubscriptionScheduleState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_refresh_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_completed_at: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyScheduleState {
    #[serde(default)]
    subscription_next_refresh_at: Option<String>,
}

pub fn schedule_file_path(settings_path: &Path) -> PathBuf {
    settings_path
        .parent()
        .map(|parent| parent.join("runtime").join("subscription-schedule.json"))
        .unwrap_or_else(|| PathBuf::from("runtime").join("subscription-schedule.json"))
}

pub fn refresh_lock_path(settings_path: &Path) -> PathBuf {
    schedule_file_path(settings_path).with_file_name("subscription-refresh.lock")
}

fn normalize_stamp(stamp: Option<String>) -> Option<String> {
    stamp.and_then(|value| {
        let trimmed = value.trim().to_string();
        (chrono::DateTime::parse_from_rfc3339(&trimmed).is_ok()).then_some(trimmed)
    })
}

fn normalize_state(state: SubscriptionScheduleState) -> SubscriptionScheduleState {
    SubscriptionScheduleState {
        next_refresh_at: normalize_stamp(state.next_refresh_at),
        last_completed_at: normalize_stamp(state.last_completed_at),
    }
}

fn read_state(path: &Path) -> SubscriptionScheduleState {
    fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .map(normalize_state)
        .unwrap_or_default()
}

fn write_state(
    settings_path: &Path,
    update: impl FnOnce(SubscriptionScheduleState) -> SubscriptionScheduleState,
) -> AppResult<()> {
    let path = schedule_file_path(settings_path);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let lock_path = path.with_extension("lock");
    let _guard = acquire_runtime_file_lock(
        &lock_path,
        "等待订阅调度状态锁超时，请稍后重试",
    )?;
    let current = read_state(&path);
    let next = normalize_state(update(current.clone()));
    if current.next_refresh_at == next.next_refresh_at
        && current.last_completed_at == next.last_completed_at
    {
        return Ok(());
    }
    if next.next_refresh_at.is_none() && next.last_completed_at.is_none() {
        return match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        };
    }
    crate::store::atomic_write_json_compact(&path, &next)
}

fn fallback_next_refresh_at(hours: u32, updated_at: Option<&str>) -> String {
    let base = if hours == crate::store::SUBSCRIPTION_REFRESH_DAILY_AT {
        chrono::Local::now()
    } else {
        updated_at
            .and_then(|value| chrono::DateTime::parse_from_rfc3339(value.trim()).ok())
            .map(|updated| updated.with_timezone(&chrono::Local))
            .unwrap_or_else(chrono::Local::now)
    };
    crate::store::next_refresh_at_for_hours_from(hours, base).unwrap_or_else(|| {
        (base + chrono::Duration::hours(i64::from(hours)))
            .format("%Y-%m-%dT%H:%M:%S%.3f%:z")
            .to_string()
    })
}

pub fn read_next_refresh_at(settings_path: &Path) -> Option<String> {
    read_state(&schedule_file_path(settings_path)).next_refresh_at
}

pub fn read_last_completed_at(settings_path: &Path) -> Option<String> {
    read_state(&schedule_file_path(settings_path)).last_completed_at
}

pub fn write_next_refresh_at(settings_path: &Path, stamp: Option<String>) -> AppResult<()> {
    let next = normalize_stamp(stamp);
    write_state(settings_path, |mut state| {
        state.next_refresh_at = next;
        state
    })
}

pub fn write_last_completed_at(settings_path: &Path, stamp: Option<String>) -> AppResult<()> {
    let stamp = normalize_stamp(stamp);
    write_state(settings_path, |mut state| {
        state.last_completed_at = stamp;
        state
    })
}

pub fn legacy_next_refresh_at(content: &str) -> Option<String> {
    if !content.contains("subscriptionNextRefreshAt") {
        return None;
    }
    let state: LegacyScheduleState = serde_json::from_str(content).ok()?;
    normalize_stamp(state.subscription_next_refresh_at)
}

pub fn reconcile(
    settings_path: &Path,
    hours: u32,
    updated_at: Option<&str>,
    legacy: Option<&str>,
    force: bool,
) -> AppResult<()> {
    if hours == 0 {
        return write_state(settings_path, |mut state| {
            state.next_refresh_at = None;
            state
        });
    }
    if !force && read_next_refresh_at(settings_path).is_some() {
        return Ok(());
    }
    let next = legacy
        .and_then(|value| normalize_stamp(Some(value.to_string())))
        .unwrap_or_else(|| fallback_next_refresh_at(hours, updated_at));
    write_state(settings_path, |mut current| {
        if force || current.next_refresh_at.is_none() {
            current.next_refresh_at = Some(next);
        }
        current
    })
}
