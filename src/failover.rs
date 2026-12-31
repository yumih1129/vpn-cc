use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::core::MihomoCore;
use crate::error::AppResult;
use crate::runtime_lock::acquire_runtime_file_lock;
use crate::store::{atomic_write_json_compact, lock_store, now_iso};

const RECOVERY_CONFIRM_CHECKS: u32 = 2;

pub fn check_interval_secs(refresh_minutes: u32) -> u64 {
    u64::from(refresh_minutes.max(1)) * 60
}

pub(crate) fn should_recover_core(core: &Arc<MihomoCore>) -> bool {
    let store = core.store();
    let settings_path = {
        let guard = lock_store(&store);
        guard.file_path().to_path_buf()
    };
    let state = read_state(&settings_path);
    state.switch_failed || state.migration_failed
}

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
enum ActiveRole {
    Default,
    Backup,
}

impl ActiveRole {
    fn as_str(self) -> &'static str {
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

fn decide_role(
    previous_role: ActiveRole,
    default_ok: bool,
    backup_ok: bool,
) -> (ActiveRole, bool) {
    let both_unavailable = !default_ok && !backup_ok;
    let next_role = if default_ok {
        ActiveRole::Default
    } else if backup_ok {
        ActiveRole::Backup
    } else {
        previous_role
    };
    (next_role, both_unavailable)
}

fn cycle_active(core: &Arc<MihomoCore>, generation: u64) -> bool {
    core.failover_generation() == generation
}

async fn probe_health(
    core: &Arc<MihomoCore>,
    default_node: &str,
    backup_node: &str,
) -> AppResult<HashMap<String, bool>> {
    core.probe_failover_nodes(&[
        default_node.to_string(),
        backup_node.to_string(),
    ])
    .await
}

pub(crate) async fn run_cycle(core: &Arc<MihomoCore>, generation: u64) -> AppResult<()> {
    run_cycle_inner(core, generation, true).await
}

pub(crate) async fn run_cycle_reuse(core: &Arc<MihomoCore>, generation: u64) -> AppResult<()> {
    run_cycle_inner(core, generation, false).await
}

async fn run_cycle_inner(
    core: &Arc<MihomoCore>,
    generation: u64,
    restart_monitor: bool,
) -> AppResult<()> {
    if !cycle_active(core, generation) {
        return Ok(());
    }
    let store = core.store();
    let (settings_path, default_node, backup_node, check_interval) = {
        let mut guard = lock_store(&store);
        let _ = guard.reload_if_changed();
        let settings = guard.settings();
        (
            guard.file_path().to_path_buf(),
            settings.selected_node.trim().to_string(),
            settings.backup_node.trim().to_string(),
            check_interval_secs(settings.refresh_minutes) as i64,
        )
    };
    if backup_node.is_empty() {
        let previous = read_state(&settings_path);
        if previous == FailoverState::default() {
            return Ok(());
        }
        if default_node.is_empty() {
            let _commit_guard = core.failover_commit_lock().lock().await;
            let _cross_commit_guard = acquire_commit_lock(&settings_path).await?;
            if cycle_active(core, generation) && read_state(&settings_path) == previous {
                clear_state(&settings_path)?;
            }
            core.notify_nodes_changed();
            return Ok(());
        }
        let active_outside_default = previous
            .active_node
            .as_deref()
            .is_some_and(|name| !name.is_empty() && name != default_node);
        let keep_checking = previous.notice.is_some()
            || previous.has_alert()
            || active_outside_default;
        if !keep_checking {
            let _commit_guard = core.failover_commit_lock().lock().await;
            let _cross_commit_guard = acquire_commit_lock(&settings_path).await?;
            if cycle_active(core, generation)
                && read_state(&settings_path) == previous
            {
                clear_state(&settings_path)?;
            }
            return Ok(());
        }
        if !core.is_running() || core.is_transitioning() || core.status().busy {
            return Ok(());
        }
        let health = core
            .probe_failover_nodes(std::slice::from_ref(&default_node))
            .await?;
        if !cycle_active(core, generation)
            || !core.is_running()
            || core.is_transitioning()
            || core.status().busy
        {
            return Ok(());
        }
        let default_ok = health.get(&default_node).copied().unwrap_or(false);
        let _commit_guard = core.failover_commit_lock().lock().await;
        let _cross_commit_guard = acquire_commit_lock(&settings_path).await?;
        if !cycle_active(core, generation)
            || read_state(&settings_path) != previous
        {
            return Ok(());
        }
        let notice = if default_ok {
            None
        } else {
            Some(format!("核心切换检测：默认节点不可用：{default_node}"))
        };
        let mut state = previous.clone();
        state.active_node = Some(default_node.clone());
        state.active_role = Some("default".to_string());
        state.default_healthy = Some(default_ok);
        state.backup_healthy = None;
        state.both_unavailable = false;
        state.message = None;
        state.switch_failed = false;
        state.switch_error = None;
        state.migration_failed = false;
        state.migration_error = None;
        state.notice = notice.clone();
        let state_changed = state != previous;
        if notice != previous.notice {
            if let Some(notice) = &notice {
                core.add_log(notice, "warn");
            } else {
                core.add_log("默认节点已恢复", "info");
            }
        }
        if state_changed {
            state.updated_at = Some(now_iso());
            write_state(&settings_path, &state)?;
        }
        if active_outside_default && default_ok && core.is_running() {
            let kind = core.core_kind();
            if kind == crate::core::CoreKind::Xray {
                if let Err(error) = core.restart_with_failover_retries().await {
                    state.switch_failed = true;
                    state.switch_error = Some(format!("节点切换失败：{}", error.message));
                    state.updated_at = Some(now_iso());
                    let _ = write_state(&settings_path, &state);
                    core.add_log(&format!("切回默认节点失败：{}", error.message), "error");
                    core.notify_nodes_changed();
                    if restart_monitor {
                        core.start_failover_monitor();
                    }
                    return Ok(());
                }
            } else if let Err(error) = core.select_node(&default_node, false).await {
                core.add_log(&format!("切回默认节点失败：{}", error.message), "warn");
            } else if let Err(error) = core.migrate_connections_or_restart().await {
                state.migration_failed = true;
                state.migration_error = Some(format!("连接迁移失败：{}", error.message));
                state.updated_at = Some(now_iso());
                let _ = write_state(&settings_path, &state);
                core.add_log(&format!("节点切换后迁移连接失败：{}", error.message), "warn");
                if !core.is_running() {
                    if restart_monitor {
                        core.start_failover_monitor();
                    }
                }
            }
        } else if previous.migration_failed && default_ok && core.is_running() {
            if let Err(error) = core.migrate_connections_or_restart().await {
                state.migration_failed = true;
                state.migration_error = Some(format!("连接迁移失败：{}", error.message));
                state.updated_at = Some(now_iso());
                let _ = write_state(&settings_path, &state);
                core.add_log(&format!("节点切换后迁移连接失败：{}", error.message), "warn");
                core.notify_nodes_changed();
                if !core.is_running() {
                    if restart_monitor {
                        core.start_failover_monitor();
                    }
                }
            } else {
                core.add_log("旧连接迁移已恢复", "info");
            }
        }
        if state_changed || active_outside_default {
            core.notify_nodes_changed();
        }
        return Ok(());
    }
    if default_node.is_empty() || default_node == backup_node {
        let previous = read_state(&settings_path);
        if previous == FailoverState::default() {
            return Ok(());
        }
        let active_outside_default = previous
            .active_node
            .as_deref()
            .is_some_and(|name| !name.is_empty() && name != default_node);
        let _commit_guard = core.failover_commit_lock().lock().await;
        let _cross_commit_guard = acquire_commit_lock(&settings_path).await?;
        if !cycle_active(core, generation)
            || read_state(&settings_path) != previous
        {
            return Ok(());
        }
        clear_state(&settings_path)?;
        if active_outside_default && !default_node.is_empty() && core.is_running() {
            if core.core_kind() == crate::core::CoreKind::Xray {
                if let Err(error) = core.restart_with_failover_retries().await {
                    let failed = FailoverState {
                        active_node: Some(default_node.clone()),
                        active_role: Some("default".to_string()),
                        switch_failed: true,
                        switch_error: Some(format!("节点切换失败：{}", error.message)),
                        updated_at: Some(now_iso()),
                        ..FailoverState::default()
                    };
                    let _ = write_state(&settings_path, &failed);
                    core.add_log(&format!("切回默认节点失败：{}", error.message), "error");
                    core.notify_nodes_changed();
                    if restart_monitor {
                        core.start_failover_monitor();
                    }
                    return Ok(());
                }
            } else if let Err(error) = core.select_node(&default_node, false).await {
                core.add_log(&format!("切回默认节点失败：{}", error.message), "warn");
            } else if let Err(error) = core.migrate_connections_or_restart().await {
                let failed = FailoverState {
                    active_node: Some(default_node.clone()),
                    active_role: Some("default".to_string()),
                    migration_failed: true,
                    migration_error: Some(format!("连接迁移失败：{}", error.message)),
                    updated_at: Some(now_iso()),
                    ..FailoverState::default()
                };
                let _ = write_state(&settings_path, &failed);
                core.add_log(&format!("节点切换后迁移连接失败：{}", error.message), "warn");
                if !core.is_running() {
                    if restart_monitor {
                        core.start_failover_monitor();
                    }
                }
            }
        }
        core.notify_nodes_changed();
        return Ok(());
    }
    if !core.is_running() || core.is_transitioning() || core.status().busy {
        return Ok(());
    }
    let kind = core.core_kind();
    let previous = read_state(&settings_path);
    let previous_role = match previous.active_node.as_deref() {
        Some(name) if name == backup_node => ActiveRole::Backup,
        Some(name) if name == default_node => ActiveRole::Default,
        _ => {
            if previous.active_role.as_deref() == Some("backup") {
                ActiveRole::Backup
            } else {
                ActiveRole::Default
            }
        }
    };
    let health = probe_health(core, &default_node, &backup_node).await?;
    if !cycle_active(core, generation)
        || !core.is_running()
        || core.is_transitioning()
        || core.status().busy
    {
        return Ok(());
    }
    let _commit_guard = core.failover_commit_lock().lock().await;
    let _cross_commit_guard = acquire_commit_lock(&settings_path).await?;
    if !cycle_active(core, generation)
        || !core.is_running()
        || core.is_transitioning()
        || core.status().busy
    {
        return Ok(());
    }
    if read_state(&settings_path) != previous {
        return Ok(());
    }
    let current_kind = core.core_kind();
    let (current_default, current_backup) = {
        let mut guard = lock_store(&store);
        let _ = guard.reload_if_changed();
        let settings = guard.settings();
        (
            settings.selected_node.trim().to_string(),
            settings.backup_node.trim().to_string(),
        )
    };
    if current_kind != kind
        || current_default != default_node
        || current_backup != backup_node
    {
        return Ok(());
    }
    let default_ok = health.get(&default_node).copied().unwrap_or(false);
    let backup_ok = health.get(&backup_node).copied().unwrap_or(false);
    let now_ts = chrono::Local::now().timestamp();
    let (recovery_streak, recovery_last_success_at) =
        if previous_role == ActiveRole::Backup && default_ok {
            let can_advance = previous
                .recovery_last_success_at
                .is_none_or(|last| now_ts.saturating_sub(last) >= check_interval);
            if can_advance {
                (
                    previous.recovery_streak.saturating_add(1),
                    Some(now_ts),
                )
            } else {
                (previous.recovery_streak, previous.recovery_last_success_at)
            }
        } else {
            (0, None)
        };
    let recovery_confirmed = previous_role == ActiveRole::Default
        || !backup_ok
        || recovery_streak >= RECOVERY_CONFIRM_CHECKS;
    let effective_default_ok = default_ok && recovery_confirmed;
    let (next_role, _) = decide_role(previous_role, effective_default_ok, backup_ok);
    let both_unavailable = !default_ok && !backup_ok;
    let next_node = match next_role {
        ActiveRole::Default => default_node.clone(),
        ActiveRole::Backup => backup_node.clone(),
    };
    let previous_node = previous
        .active_node
        .clone()
        .filter(|name| name == &default_node || name == &backup_node)
        .unwrap_or_else(|| default_node.clone());
    let needs_switch = next_node != previous_node;
    let mut warnings = Vec::new();
    if !default_ok {
        warnings.push(format!("默认节点不可用：{default_node}"));
    }
    if !default_ok && !backup_ok {
        warnings.push(format!("备用节点不可用：{backup_node}"));
    }
    let preserve_notice = previous
        .notice
        .as_deref()
        .is_some_and(|notice| notice.starts_with("核心切换检测："));
    let notice = if preserve_notice && !warnings.is_empty() {
        Some(format!("核心切换检测：{}", warnings.join("；")))
    } else {
        None
    };
    if notice != previous.notice {
        if let Some(notice) = &notice {
            core.add_log(notice, "warn");
        } else if previous.notice.is_some() {
            core.add_log("核心切换检测告警已解除", "info");
        }
    }
    let mut state = FailoverState {
        active_node: Some(next_node.clone()),
        active_role: Some(next_role.as_str().to_string()),
        default_healthy: Some(default_ok),
        backup_healthy: Some(backup_ok),
        both_unavailable,
        switch_failed: false,
        switch_error: None,
        migration_failed: false,
        migration_error: None,
        recovery_streak: if next_role == ActiveRole::Backup {
            recovery_streak
        } else {
            0
        },
        recovery_last_success_at: if next_role == ActiveRole::Backup {
            recovery_last_success_at
        } else {
            None
        },
        message: both_unavailable
            .then(|| "默认节点与备用节点均不可用，当前核心网络不可用".to_string()),
        notice,
        updated_at: previous.updated_at.clone(),
    };
    let mut switched = false;
    if needs_switch {
        if kind == crate::core::CoreKind::Mihomo {
            match core
                .sync_mihomo_failover_group_mode(next_role == ActiveRole::Backup)
                .await
            {
                Ok(_) => {
                    switched = true;
                }
                Err(error) => {
                    state.active_node = Some(previous_node.clone());
                    state.active_role = Some(previous_role.as_str().to_string());
                    state.switch_failed = true;
                    state.switch_error = Some(format!("节点切换失败：{}", error.message));
                    core.add_log(
                        &format!("节点切换失败：{}", error.message),
                        "warn",
                    );
                }
            }
        } else if kind == crate::core::CoreKind::Xray {
            state.updated_at = Some(now_iso());
            write_state(&settings_path, &state)?;
            match core.restart_with_failover_retries().await {
                Ok(()) => {
                    switched = true;
                }
                Err(error) => {
                    state.active_node = Some(previous_node.clone());
                    state.active_role = Some(previous_role.as_str().to_string());
                    state.switch_failed = true;
                    state.switch_error = Some(format!("节点切换失败：{}", error.message));
                    state.updated_at = Some(now_iso());
                    let _ = write_state(&settings_path, &state);
                    core.add_log(
                        &format!("节点切换失败：{}", error.message),
                        "error",
                    );
                    core.notify_nodes_changed();
                    if restart_monitor {
                        core.start_failover_monitor();
                    }
                    return Ok(());
                }
            }
        } else {
            match core.select_node(&next_node, false).await {
                Ok(()) => {
                    switched = true;
                }
                Err(error) => {
                    state.active_node = Some(previous_node.clone());
                    state.active_role = Some(previous_role.as_str().to_string());
                    state.switch_failed = true;
                    state.switch_error = Some(format!("节点切换失败：{}", error.message));
                    core.add_log(
                        &format!("节点切换失败：{}", error.message),
                        "warn",
                    );
                }
            }
        }
    } else if kind == crate::core::CoreKind::Mihomo {
        match core
            .sync_mihomo_failover_group_mode(next_role == ActiveRole::Backup)
            .await
        {
            Ok(true) => {
                switched = true;
            }
            Ok(false) => {}
            Err(error) => {
                core.add_log(
                    &format!("同步 Mihomo 故障切换模式失败：{}", error.message),
                    "warn",
                );
            }
        }
    }
    if kind != crate::core::CoreKind::Xray && (switched || previous.migration_failed) {
        if kind == crate::core::CoreKind::SingBox {
            state.updated_at = Some(now_iso());
            let _ = write_state(&settings_path, &state);
        }
        match core.migrate_connections_after_failover().await {
            Ok(crate::core::ConnectionMigrationOutcome::Completed) => {
                if previous.migration_failed {
                    core.add_log("旧连接迁移已恢复", "info");
                }
            }
            Ok(crate::core::ConnectionMigrationOutcome::Unsupported) => {
                if kind == crate::core::CoreKind::SingBox && core.is_running() {
                    core.add_log(
                        "当前 sing-box 版本不支持关闭全部连接，改用重启核心迁移连接",
                        "info",
                    );
                    match core.restart_with_failover_retries().await {
                        Ok(()) => {
                            switched = true;
                            if previous.migration_failed {
                                core.add_log("旧连接迁移已恢复", "info");
                            }
                        }
                        Err(error) => {
                            state.active_node = Some(previous_node.clone());
                            state.active_role = Some(previous_role.as_str().to_string());
                            state.switch_failed = true;
                            state.switch_error = Some(format!("节点切换失败：{}", error.message));
                            state.updated_at = Some(now_iso());
                            let _ = write_state(&settings_path, &state);
                            core.add_log(&format!("节点切换失败：{}", error.message), "error");
                            core.notify_nodes_changed();
                            if restart_monitor {
                                core.start_failover_monitor();
                            }
                            return Ok(());
                        }
                    }
                } else {
                    core.add_log(
                        "当前核心版本不支持关闭全部连接，旧连接将在断开后自然释放",
                        "info",
                    );
                }
            }
            Err(error) => {
                let migration_error = format!("连接迁移失败：{}", error.message);
                if !previous.migration_failed
                    || previous.migration_error.as_deref() != Some(migration_error.as_str())
                {
                    core.add_log(
                        &format!("节点切换后迁移连接失败：{}", error.message),
                        "warn",
                    );
                }
                state.migration_failed = true;
                state.migration_error = Some(migration_error);
            }
        }
    }
    let semantic_changed = state.active_node != previous.active_node
        || state.active_role != previous.active_role
        || state.default_healthy != previous.default_healthy
        || state.backup_healthy != previous.backup_healthy
        || state.both_unavailable != previous.both_unavailable
        || state.switch_failed != previous.switch_failed
        || state.switch_error != previous.switch_error
        || state.migration_failed != previous.migration_failed
        || state.migration_error != previous.migration_error
        || state.message != previous.message
        || state.notice != previous.notice;
    if semantic_changed {
        state.updated_at = Some(now_iso());
    }
    write_state(&settings_path, &state)?;
    if both_unavailable && !previous.both_unavailable {
        core.add_log(
            "默认节点与备用节点均不可用，当前核心网络不可用，请检查网络或节点状态",
            "warn",
        );
    } else if !both_unavailable && previous.both_unavailable {
        core.add_log("节点故障已恢复", "info");
    }
    if switched {
        if next_role == ActiveRole::Backup {
            core.add_log(
                &format!("默认节点不可用，已切换到备用节点：{next_node}"),
                "info",
            );
        } else {
            core.add_log(&format!("已切回默认节点：{next_node}"), "info");
        }
    }
    if switched
        || semantic_changed
        || previous.active_node != state.active_node
        || previous.active_node.is_none()
        || previous.active_role != state.active_role
    {
        core.notify_nodes_changed();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failover_interval_tracks_delay_test_minutes() {
        assert_eq!(check_interval_secs(15), 15 * 60);
        assert_eq!(check_interval_secs(30), 30 * 60);
        assert_eq!(check_interval_secs(60), 60 * 60);
    }

    #[test]
    fn alert_signature_ignores_timestamp_changes() {
        let mut first = FailoverState {
            both_unavailable: true,
            message: Some("默认节点与备用节点均不可用，当前核心网络不可用".to_string()),
            updated_at: Some("2026-12-30T00:00:00Z".to_string()),
            ..FailoverState::default()
        };
        let first_signature = first.alert_signature();
        first.updated_at = Some("2026-12-30T00:00:01Z".to_string());
        assert_eq!(first_signature, first.alert_signature());
        assert!(first_signature.is_some());
        first.both_unavailable = false;
        first.message = None;
        assert_eq!(first.alert_signature(), None);
    }

    #[test]
    fn decides_expected_failover_and_recovery_roles() {
        assert_eq!(
            decide_role(ActiveRole::Default, false, true),
            (ActiveRole::Backup, false)
        );
        assert_eq!(
            decide_role(ActiveRole::Backup, true, true),
            (ActiveRole::Default, false)
        );
        assert_eq!(
            decide_role(ActiveRole::Backup, true, false),
            (ActiveRole::Default, false)
        );
        assert_eq!(
            decide_role(ActiveRole::Backup, false, false),
            (ActiveRole::Backup, true)
        );
        assert_eq!(
            decide_role(ActiveRole::Default, true, true),
            (ActiveRole::Default, false)
        );
        assert_eq!(
            decide_role(ActiveRole::Default, false, false),
            (ActiveRole::Default, true)
        );
    }
}
