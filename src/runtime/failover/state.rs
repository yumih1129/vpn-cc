use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::AppResult;
use crate::runtime_lock::acquire_runtime_file_lock;
use crate::store::atomic_write_json_compact;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FailoverState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_healthy: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_healthy: Option<bool>,
    #[serde(default)]
    pub both_unavailable: bool,
    #[serde(default)]
    pub switch_failed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub switch_error: Option<String>,
    #[serde(default)]
    pub migration_failed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration_error: Option<String>,
    #[serde(default)]
    pub recovery_streak: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_last_success_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

impl FailoverState {
    pub fn has_alert(&self) -> bool {
        self.both_unavailable
            || self.switch_failed
            || self.migration_failed
            || self.notice.is_some()
    }

    pub fn alert_message(&self) -> String {
        self.message
            .clone()
            .or_else(|| self.switch_error.clone())
            .or_else(|| self.migration_error.clone())
            .or_else(|| self.notice.clone())
            .unwrap_or_else(|| "节点故障切换异常".to_string())
    }

    pub fn alert_signature(&self) -> Option<String> {
        self.has_alert().then(|| {
            format!(
                "{}|{}|{}|{}|{}|{}",
                self.alert_message(),
                self.active_node.as_deref().unwrap_or(""),
                self.notice.as_deref().unwrap_or(""),
                self.both_unavailable,
                self.switch_failed,
                self.migration_failed
            )
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ActiveRole {
    Default,
    Backup,
}

impl ActiveRole {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Backup => "backup",
        }
    }
}

pub fn state_file_path(settings_path: &Path) -> PathBuf {
    settings_path
        .parent()
        .map(|parent| parent.join("runtime").join("failover-state.json"))
        .unwrap_or_else(|| PathBuf::from("runtime").join("failover-state.json"))
}

fn commit_lock_path(settings_path: &Path) -> PathBuf {
    settings_path
        .parent()
        .map(|parent| parent.join("runtime").join("failover-commit.lock"))
        .unwrap_or_else(|| PathBuf::from("runtime").join("failover-commit.lock"))
}

pub(crate) async fn acquire_commit_lock(
    settings_path: &Path,
) -> AppResult<crate::runtime_lock::RuntimeFileLockGuard> {
    crate::runtime_lock::acquire_runtime_file_lock_async(
        &commit_lock_path(settings_path),
        std::time::Duration::from_secs(60),
        "等待节点故障切换提交锁超时，请稍后重试",
    )
    .await
}

fn normalize_state(state: FailoverState) -> FailoverState {
    let active_node = state.active_node.and_then(|value| {
        let trimmed = value.trim().to_string();
        (!trimmed.is_empty()).then_some(trimmed)
    });
    let active_role = state
        .active_role
        .filter(|role| matches!(role.as_str(), "default" | "backup"));
    let switch_failed = state.switch_failed;
    let switch_error = state.switch_error.and_then(|value| {
        let trimmed = value.trim().to_string();
        (!trimmed.is_empty()).then_some(trimmed)
    });
    let migration_failed = state.migration_failed;
    let migration_error = state.migration_error.and_then(|value| {
        let trimmed = value.trim().to_string();
        (!trimmed.is_empty()).then_some(trimmed)
    });
    FailoverState {
        active_node,
        active_role,
        default_healthy: state.default_healthy,
        backup_healthy: state.backup_healthy,
        both_unavailable: state.both_unavailable,
        switch_failed,
        switch_error: if switch_failed { switch_error } else { None },
        migration_failed,
        migration_error: if migration_failed { migration_error } else { None },
        recovery_streak: state.recovery_streak,
        recovery_last_success_at: state.recovery_last_success_at,
        message: state.message.and_then(|value| {
            let trimmed = value.trim().to_string();
            (!trimmed.is_empty()).then_some(trimmed)
        }),
        notice: state.notice.and_then(|value| {
            let trimmed = value.trim().to_string();
            (!trimmed.is_empty()).then_some(trimmed)
        }),
        updated_at: state.updated_at.and_then(|value| {
            let trimmed = value.trim().to_string();
            (!trimmed.is_empty()).then_some(trimmed)
        }),
    }
}

pub fn read_state(settings_path: &Path) -> FailoverState {
    fs::read_to_string(state_file_path(settings_path))
        .ok()
        .and_then(|text| serde_json::from_str::<FailoverState>(&text).ok())
        .map(normalize_state)
        .unwrap_or_default()
}

pub fn write_state(settings_path: &Path, state: &FailoverState) -> AppResult<()> {
    let path = state_file_path(settings_path);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let lock_path = path.with_extension("lock");
    let _guard = acquire_runtime_file_lock(
        &lock_path,
        "等待故障切换状态锁超时，请稍后重试",
    )?;
    let next = normalize_state(state.clone());
    let current = read_state(settings_path);
    if current == next {
        return Ok(());
    }
    if next.active_node.is_none()
        && !next.both_unavailable
        && !next.switch_failed
        && !next.migration_failed
        && next.default_healthy.is_none()
        && next.backup_healthy.is_none()
        && next.message.is_none()
        && next.notice.is_none()
        && next.switch_error.is_none()
        && next.migration_error.is_none()
    {
        return match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        };
    }
    atomic_write_json_compact(&path, &next)
}

pub fn clear_state(settings_path: &Path) -> AppResult<()> {
    write_state(settings_path, &FailoverState::default())
}

