use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::AppResult;
use crate::runtime_lock::acquire_runtime_file_lock;

const STALE_AFTER_SECS: i64 = 180;
static RUN_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionRefreshProgress {
    #[serde(default)]
    pub refreshing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    #[serde(default)]
    pub total: u32,
    #[serde(default)]
    pub completed: u32,
    #[serde(default)]
    pub succeeded: u32,
    #[serde(default)]
    pub failed: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

pub fn progress_file_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("subscription-refresh-progress.json")
}

fn progress_lock_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("subscription-refresh-progress.lock")
}

fn read_raw(runtime_dir: &Path) -> SubscriptionRefreshProgress {
    fs::read_to_string(progress_file_path(runtime_dir))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

fn is_stale(progress: &SubscriptionRefreshProgress) -> bool {
    if !progress.refreshing {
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

fn read_normalized(runtime_dir: &Path) -> SubscriptionRefreshProgress {
    let mut progress = read_raw(runtime_dir);
    if is_stale(&progress) {
        progress.refreshing = false;
    }
    progress
}

pub fn read(runtime_dir: &Path) -> SubscriptionRefreshProgress {
    read_normalized(runtime_dir)
}

fn write_locked(runtime_dir: &Path, progress: &SubscriptionRefreshProgress) -> AppResult<()> {
    crate::store::atomic_write_json_compact(&progress_file_path(runtime_dir), progress)
}

pub fn start_run(
    runtime_dir: &Path,
    progress: &SubscriptionRefreshProgress,
) -> AppResult<bool> {
    fs::create_dir_all(runtime_dir)?;
    let _guard = acquire_runtime_file_lock(
        &progress_lock_path(runtime_dir),
        "等待订阅刷新进度状态锁超时，请稍后重试",
    )?;
    let mut current = read_raw(runtime_dir);
    if is_stale(&current) {
        current.refreshing = false;
    }
    if current.refreshing && current.run_id.as_deref() != progress.run_id.as_deref() {
        return Ok(false);
    }
    write_locked(runtime_dir, progress)?;
    Ok(true)
}

pub fn update_run(
    runtime_dir: &Path,
    progress: &SubscriptionRefreshProgress,
) -> AppResult<bool> {
    fs::create_dir_all(runtime_dir)?;
    let _guard = acquire_runtime_file_lock(
        &progress_lock_path(runtime_dir),
        "等待订阅刷新进度状态锁超时，请稍后重试",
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

pub struct RefreshProgressTracker {
    runtime_dir: PathBuf,
    progress: SubscriptionRefreshProgress,
    owned: bool,
}

impl RefreshProgressTracker {
    pub fn start(runtime_dir: &Path, total: usize) -> Self {
        let now = crate::store::now_iso();
        let run_id = format!(
            "{}-{}-{}",
            std::process::id(),
            chrono::Local::now().timestamp_millis(),
            RUN_SEQ.fetch_add(1, Ordering::SeqCst)
        );
        let progress = SubscriptionRefreshProgress {
            refreshing: true,
            run_id: Some(run_id),
            started_at: Some(now.clone()),
            finished_at: None,
            total: total as u32,
            completed: 0,
            succeeded: 0,
            failed: 0,
            updated_at: Some(now),
        };
        let owned = match start_run(runtime_dir, &progress) {
            Ok(owned) => owned,
            Err(error) => {
                eprintln!("[vpn-cc] 保存订阅刷新进度失败：{}", error.message);
                false
            }
        };
        Self {
            runtime_dir: runtime_dir.to_path_buf(),
            progress,
            owned,
        }
    }

    pub fn record(&mut self, success: bool) {
        if !self.owned {
            return;
        }
        self.progress.completed = self.progress.completed.saturating_add(1);
        if success {
            self.progress.succeeded = self.progress.succeeded.saturating_add(1);
        } else {
            self.progress.failed = self.progress.failed.saturating_add(1);
        }
        self.progress.updated_at = Some(crate::store::now_iso());
        if !self.write() {
            self.owned = false;
        }
    }

    pub fn finish(&mut self) {
        if !self.owned {
            return;
        }
        self.progress.refreshing = false;
        let now = crate::store::now_iso();
        self.progress.finished_at = Some(now.clone());
        self.progress.updated_at = Some(now);
        self.write();
        self.owned = false;
    }

    fn write(&self) -> bool {
        match update_run(&self.runtime_dir, &self.progress) {
            Ok(true) => true,
            Ok(false) => false,
            Err(error) => {
                eprintln!("[vpn-cc] 更新订阅刷新进度失败：{}", error.message);
                false
            }
        }
    }
}

impl Drop for RefreshProgressTracker {
    fn drop(&mut self) {
        self.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vpn-cc-subscription-progress-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("创建临时目录");
        dir
    }

    #[test]
    fn progress_tracks_lifecycle_and_finishes_on_drop() {
        let dir = temp_dir("lifecycle");
        let mut tracker = RefreshProgressTracker::start(&dir, 2);
        assert!(read(&dir).refreshing);
        tracker.record(true);
        let after_first = read(&dir);
        assert_eq!(after_first.completed, 1);
        assert_eq!(after_first.succeeded, 1);
        assert_eq!(after_first.failed, 0);
        tracker.record(false);
        tracker.finish();
        let finished = read(&dir);
        assert!(!finished.refreshing);
        assert_eq!(finished.total, 2);
        assert_eq!(finished.completed, 2);
        assert_eq!(finished.succeeded, 1);
        assert_eq!(finished.failed, 1);
        assert!(finished.finished_at.is_some());

        let tracker = RefreshProgressTracker::start(&dir, 1);
        drop(tracker);
        let dropped = read(&dir);
        assert!(!dropped.refreshing);
        assert_eq!(dropped.completed, 0);
        assert!(dropped.finished_at.is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_progress_is_not_reported_as_refreshing() {
        let dir = temp_dir("stale");
        let old = "2020-01-01T00:00:00.000+08:00";
        let progress = SubscriptionRefreshProgress {
            refreshing: true,
            run_id: Some("old".to_string()),
            started_at: Some(old.to_string()),
            updated_at: Some(old.to_string()),
            total: 2,
            completed: 0,
            succeeded: 0,
            failed: 0,
            finished_at: None,
        };
        write_locked(&dir, &progress).expect("写入过期进度");
        assert!(!read(&dir).refreshing);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn running_progress_is_not_overwritten_by_another_tracker() {
        let dir = temp_dir("exclusive");
        let mut first = RefreshProgressTracker::start(&dir, 2);
        let mut second = RefreshProgressTracker::start(&dir, 1);
        second.record(true);
        let current = read(&dir);
        assert_eq!(current.total, 2);
        assert_eq!(current.completed, 0);
        assert!(current.refreshing);
        first.record(true);
        assert_eq!(read(&dir).completed, 1);
        first.finish();
        drop(second);
        let finished = read(&dir);
        assert_eq!(finished.total, 2);
        assert!(!finished.refreshing);
        let _ = fs::remove_dir_all(&dir);
    }
}
