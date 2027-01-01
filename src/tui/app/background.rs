use std::sync::{Arc, Mutex};

use crate::config::{CaptureMode, ProxyMode};
use crate::core::asset;
use crate::core::{CoreKind, CoreState, MihomoCore};
use crate::paths;
use crate::store::{lock_store, Store};
use crate::subscription::{fetch_subscription_with_policy, SubscriptionFetchPolicy};

use super::state::*;

pub(super) fn acquire_core_install_guard(
    kind: CoreKind,
    action: &str,
) -> Result<crate::install::InstallLock, String> {
    crate::install::acquire_core_install_lock(kind)
        .map_err(|error| core_install_lock_message(action, &error))
}

pub(super) fn acquire_all_core_install_guard(action: &str) -> Result<crate::install::CoreInstallLocks, String> {
    crate::install::acquire_all_core_install_locks()
        .map_err(|error| core_install_lock_message(action, &error))
}

pub(super) fn core_install_lock_message(action: &str, error: &crate::error::AppError) -> String {
    if error.code == 409 {
        format!("核心正在安装或更新，请等待下载任务完成后再{action}")
    } else {
        error.message.clone()
    }
}

pub(super) fn core_change_blocked_message(
    local_installing: bool,
    external_installing: bool,
    action: &str,
) -> Option<String> {
    (local_installing || external_installing)
        .then(|| format!("核心正在安装或更新，请等待下载任务完成后再{action}"))
}

pub(super) fn runtime_state_changed(
    old_state: CoreState,
    old_pid: Option<u32>,
    new_state: CoreState,
    new_pid: Option<u32>,
) -> bool {
    old_state != new_state || old_pid != new_pid
}

pub(super) fn active_install_blocked(
    active_kind: CoreKind,
    target: InstallTarget,
    state: CoreState,
    busy: bool,
) -> Option<String> {
    let InstallTarget::Core(kind) = target else {
        return None;
    };
    (active_kind == kind && (state != CoreState::Stopped || busy))
        .then(|| "请先停止当前核心，再安装、更新或重装该核心".to_string())
}

pub(super) fn background_result(
    level: ToastLevel,
    message: impl Into<String>,
    refresh: bool,
) -> BackgroundResult {
    BackgroundResult {
        level,
        message: message.into(),
        refresh,
        settings_saved: false,
        subscription_refresh_failed: false,
        core_version: None,
        platform_info: None,
        mirror_probe: None,
        install_done: None,
        install_failed: None,
        update_versions: None,
        rules_saved: false,
        core_kind_changed: false,
        rule_test: None,
    }
}

pub(super) fn background_result_saved(
    level: ToastLevel,
    message: impl Into<String>,
    refresh: bool,
) -> BackgroundResult {
    let mut result = background_result(level, message, refresh);
    result.settings_saved = true;
    result
}

pub(super) fn rule_mode_geo_hint(core: &MihomoCore) -> Option<String> {
    if core.status().proxy_mode != ProxyMode::Rule {
        return None;
    }
    crate::core::geo::install_hint_for(&crate::paths::runtime_dir(), core.core_kind())
}

pub fn background_bootstrap(core: Arc<MihomoCore>, store: Arc<Mutex<Store>>) -> BackgroundFuture {
    Box::pin(async move {
        let mut messages: Vec<String> = Vec::new();
        let level = ToastLevel::Info;
        if let Some(pid) = core.historical_pid() {
            messages.push(format!(
                "检测到已在运行的核心（PID {pid}）；按 s 可停止，或执行 vpn-cc stop"
            ));
        } else {
            let ready = {
                let guard = lock_store(&store);
                !guard.settings().subscription_url.is_empty()
                    && !guard.settings().proxies.is_empty()
            };
            let can_start =
                core.status().state == CoreState::Stopped && core.resolve_core_path().is_ok();
            if ready && can_start {
                messages.push("核心未自动启动：按 s 启动核心".to_string());
            }
        }
        background_result(level, messages.join("；"), true)
    })
}

pub fn background_probe_version(core: Arc<MihomoCore>) -> BackgroundFuture {
    Box::pin(async move {
        BackgroundResult {
            level: ToastLevel::Info,
            message: String::new(),
            refresh: false,
            settings_saved: false,
            subscription_refresh_failed: false,
            core_version: Some(core.detect_version().await.unwrap_or_default()),
            platform_info: None,
            mirror_probe: None,
            install_done: None,
            install_failed: None,
            update_versions: None,
            rules_saved: false,
            core_kind_changed: false,
            rule_test: None,
        }
    })
}

pub fn background_detect_platform() -> BackgroundFuture {
    Box::pin(async move {
        BackgroundResult {
            level: ToastLevel::Info,
            message: String::new(),
            refresh: false,
            settings_saved: false,
            subscription_refresh_failed: false,
            core_version: None,
            platform_info: Some(crate::platform_info::detect().await),
            mirror_probe: None,
            install_done: None,
            install_failed: None,
            update_versions: None,
            rules_saved: false,
            core_kind_changed: false,
            rule_test: None,
        }
    })
}

pub fn background_probe_mirrors(mirrors: Vec<String>) -> BackgroundFuture {
    Box::pin(async move {
        BackgroundResult {
            level: ToastLevel::Info,
            message: String::new(),
            refresh: false,
            settings_saved: false,
            subscription_refresh_failed: false,
            core_version: None,
            platform_info: None,
            mirror_probe: Some(crate::install::probe_mirrors(mirrors, true).await),
            install_done: None,
            install_failed: None,
            update_versions: None,
            rules_saved: false,
            core_kind_changed: false,
            rule_test: None,
        }
    })
}

pub fn background_check_updates(core: Arc<MihomoCore>) -> BackgroundFuture {
    Box::pin(async move {
        let latest_results = crate::install::refresh_latest_versions_detailed().await;
        let failed_latest: Vec<String> = latest_results
            .iter()
            .filter_map(|(kind, result)| {
                result.is_err().then(|| kind.label().to_string())
            })
            .collect();
        let mut versions: Vec<(InstallTarget, Option<String>)> = Vec::new();
        let mut failed_local: Vec<String> = Vec::new();
        for target in InstallTarget::ALL {
            match target {
                InstallTarget::Core(kind) => {
                    let executable = if kind == core.core_kind() {
                        core.resolve_core_path().ok()
                    } else {
                        paths::core_candidates(kind)
                            .into_iter()
                            .find(|path| path.is_file())
                    };
                    let version = match executable {
                        Some(executable) => {
                            match crate::core::probe_version(kind, &executable).await {
                                Some(version) => Some(version),
                                None => {
                                    failed_local.push(kind.label().to_string());
                                    None
                                }
                            }
                        }
                        None => None,
                    };
                    versions.push((target, version));
                }
                InstallTarget::Geo => versions.push((target, None)),
            }
        }
        BackgroundResult {
            level: ToastLevel::Info,
            message: String::new(),
            refresh: false,
            settings_saved: false,
            subscription_refresh_failed: false,
            core_version: None,
            platform_info: None,
            mirror_probe: None,
            install_done: None,
            install_failed: None,
            update_versions: Some(UpdateCheckOutcome {
                versions,
                failed_local,
                failed_latest,
            }),
            rules_saved: false,
            core_kind_changed: false,
            rule_test: None,
        }
    })
}

pub(super) fn geo_restart_needed(mode: ProxyMode, state: CoreState) -> bool {
    mode == ProxyMode::Rule && state == CoreState::Running
}

async fn restart_after_geo_download(
    core: &Arc<MihomoCore>,
    action_lock: &tokio::sync::Mutex<()>,
) -> Option<String> {
    let _guard = action_lock.lock().await;
    let status = core.status();
    if !geo_restart_needed(status.proxy_mode, status.state) {
        return None;
    }
    Some(match core.restart().await {
        Ok(()) => "，核心已重启，GEOSITE / GEOIP 规则生效".to_string(),
        Err(error) => format!("，重启核心失败：{}", error.message),
    })
}

pub fn background_geo(
    core: Arc<MihomoCore>,
    _store: Arc<Mutex<Store>>,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let runtime_dir = crate::paths::runtime_dir();
        match crate::core::geo::ensure_downloaded(&runtime_dir, core.clone()).await {
            Ok(_) => {
                let mut message = "Geo 数据已就绪".to_string();
                if let Some(note) = restart_after_geo_download(&core, &action_lock).await {
                    message.push_str(&note);
                }
                let level = if message.contains("失败") {
                    ToastLevel::Error
                } else {
                    ToastLevel::Success
                };
                background_result(level, message, true)
            }
            Err(error) => background_result(
                ToastLevel::Error,
                format!(
                    "Geo 数据下载失败：{}；可执行 vpn-cc geo install 重试",
                    error.message
                ),
                false,
            ),
        }
    })
}

pub(super) fn background_switch_core_kind(
    core: Arc<MihomoCore>,
    kind: CoreKind,
    guard: tokio::sync::OwnedMutexGuard<()>,
) -> BackgroundFuture {
    Box::pin(async move {
        let _guard = guard;
        let outcome = match core.switch_kind(kind).await {
            Ok(outcome) => outcome,
            Err(error) => {
                let mut result = background_result(ToastLevel::Error, error.message, true);
                result.core_kind_changed = true;
                return result;
            }
        };
        let expected = core.core_file_target(kind);
        let file_status = asset::core_file(&expected);
        let mut message = if !outcome.switched {
            format!("当前已是核心类型：{}", kind.label())
        } else if outcome.started {
            if outcome.fallback_to_system_proxy {
                format!(
                    "已切换核心类型并启动：{}（TUN 启动失败，已回退为系统代理）",
                    kind.label()
                )
            } else {
                format!("已切换核心类型并启动：{}", kind.label())
            }
        } else if file_status.is_ready() {
            format!("已切换核心类型：{}", kind.label())
        } else {
            format!(
                "已切换核心类型：{}；核心文件{} {}，请安装核心",
                kind.label(),
                file_status.label(),
                expected.display()
            )
        };
        if let Some(error) = &outcome.node_switch_error {
            message.push_str(&format!("；{error}"));
        }
        let failover_alert = if outcome.started {
            let store = core.store();
            let guard = lock_store(&store);
            let state = crate::failover::read_state(guard.file_path());
            state.both_unavailable.then(|| state.alert_message())
        } else {
            None
        };
        if let Some(alert) = &failover_alert {
            message.push_str(&format!("；{alert}"));
        }
        let mut result = if outcome.node_switch_error.is_some() || failover_alert.is_some() {
            background_result(ToastLevel::Error, message, true)
        } else {
            background_result(ToastLevel::Success, message, true)
        };
        result.core_kind_changed = true;
        result
    })
}

pub(super) fn background_start(
    core: Arc<MihomoCore>,
    _store: Arc<Mutex<Store>>,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let runtime_dir = crate::paths::runtime_dir();
        let geo_missing = !crate::core::geo::is_ready_for(&runtime_dir, core.core_kind());
        let _install_guard = match acquire_core_install_guard(core.core_kind(), "启动核心") {
            Ok(guard) => guard,
            Err(message) => return background_result(ToastLevel::Error, message, false),
        };
        let start_result = {
            let _guard = action_lock.lock().await;
            core.start().await
        };
        drop(_install_guard);
        match start_result {
            Ok(()) => {
                let address = core.status().proxy_address;
                let mut message = format!("本地代理已启动：{address}");
                if geo_missing {
                    match crate::core::geo::ensure_downloaded(&runtime_dir, core.clone()).await {
                        Ok(_) => {
                            message.push_str("；Geo 数据已就绪");
                            if let Some(note) =
                                restart_after_geo_download(&core, &action_lock).await
                            {
                                message.push_str(&note);
                            }
                        }
                        Err(error) => message.push_str(&format!(
                            "；Geo 数据下载失败：{}；可执行 vpn-cc geo install 重试",
                            error.message
                        )),
                    }
                }
                if let Some(hint) = rule_mode_geo_hint(&core) {
                    message.push('；');
                    message.push_str(&hint);
                }
                let level = if message.contains("下载失败") || message.contains("重启核心失败")
                {
                    ToastLevel::Error
                } else {
                    ToastLevel::Success
                };
                background_result(level, message, true)
            }
            Err(error) => background_result(ToastLevel::Error, error.message, false),
        }
    })
}

pub(super) fn background_stop(core: Arc<MihomoCore>, daemon: bool) -> BackgroundFuture {
    Box::pin(async move {
        let stop_result = core.stop().await;
        match stop_result {
            Ok(()) => {
                let status = core.status();
                let proxy_failed = status.system_proxy.enabled
                    || status.last_error.contains("系统代理还原失败")
                    || status.last_error.contains("系统代理未能确认已还原");
                if proxy_failed {
                    let detail = if status.last_error.is_empty() {
                        "系统代理未能确认已还原，请手动检查系统代理设置".to_string()
                    } else {
                        status.last_error
                    };
                    background_result(
                        ToastLevel::Error,
                        format!("核心已停止，但系统代理还原失败：{detail}"),
                        true,
                    )
                } else {
                    let message = if daemon {
                        "后台服务已停止，系统代理已还原为原设置"
                    } else {
                        "核心已停止，系统代理已还原为原设置"
                    };
                    background_result(ToastLevel::Success, message, true)
                }
            }
            Err(error) => {
                let status = core.status();
                if status.state == CoreState::Stopped {
                    let proxy_failed = status.system_proxy.enabled
                        || status.last_error.contains("系统代理还原失败")
                        || status.last_error.contains("系统代理未能确认已还原");
                    let message = if proxy_failed {
                        let detail = if status.last_error.is_empty() {
                            "系统代理未能确认已还原，请手动检查系统代理设置".to_string()
                        } else {
                            status.last_error
                        };
                        format!("核心已停止，但系统代理还原失败：{detail}")
                    } else {
                        format!("核心已停止，但停止过程失败：{}", error.message)
                    };
                    background_result(ToastLevel::Error, message, true)
                } else {
                    background_result(ToastLevel::Error, error.message, true)
                }
            }
        }
    })
}

pub(super) fn background_refresh() -> BackgroundFuture {
    Box::pin(async move { background_result(ToastLevel::Info, "状态已刷新", true) })
}

pub(super) fn background_select_node(
    core: Arc<MihomoCore>,
    name: String,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let _guard = action_lock.lock().await;
        match core.select_node(&name, true).await {
            Ok(()) => {
                background_result_saved(ToastLevel::Success, format!("已设为默认节点：{name}"), true)
            }
            Err(error) => background_result(ToastLevel::Error, error.message, false),
        }
    })
}

pub(super) fn background_set_backup_node(
    core: Arc<MihomoCore>,
    name: String,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let _guard = action_lock.lock().await;
        match core.set_backup_node(&name).await {
            Ok(()) => background_result_saved(
                ToastLevel::Success,
                format!("已设为备用节点：{name}"),
                true,
            ),
            Err(error) => background_result(ToastLevel::Error, error.message, false),
        }
    })
}

pub(super) fn background_set_health_check_url(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    url: String,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let _guard = action_lock.lock().await;
        let normalized = {
            let mut guard = lock_store(&store);
            guard
                .set_health_check_url(&url)
                .map_err(|error| error.message)
        };
        if let Err(message) = normalized {
            return background_result(ToastLevel::Error, message, false);
        }
        match core.reload_mihomo_health_check_url().await {
            Ok(true) => background_result_saved(
                ToastLevel::Success,
                "探测地址已保存，核心配置已重载",
                true,
            ),
            Ok(false) => background_result_saved(
                ToastLevel::Success,
                "探测地址已保存",
                true,
            ),
            Err(error) => background_result_saved(
                ToastLevel::Warning,
                format!(
                    "探测地址已保存；核心配置重载失败，请重启核心后生效：{}",
                    error.message
                ),
                true,
            ),
        }
    })
}

pub(super) fn background_test_node(core: Arc<MihomoCore>, name: String) -> BackgroundFuture {
    Box::pin(async move {
        match core.test_node(&name).await {
            Ok(result) => background_result(
                ToastLevel::Success,
                match (result.delay, result.alive) {
                    (Some(delay), true) => format!("{}：{} ms", result.name, delay),
                    _ => format!("{}：超时", result.name),
                },
                true,
            ),
            Err(error) => background_result(
                ToastLevel::Error,
                format!("{name}：{}", error.message),
                true,
            ),
        }
    })
}

pub(super) fn background_test_all(core: Arc<MihomoCore>) -> BackgroundFuture {
    Box::pin(async move {
        match core.test_all().await {
            Ok(results) => {
                let alive = results.iter().filter(|result| result.alive).count();
                background_result(
                    ToastLevel::Success,
                    format!("测速完成：{}/{} 可用", alive, results.len()),
                    true,
                )
            }
            Err(error) => background_result(ToastLevel::Error, error.message, true),
        }
    })
}

pub(super) fn background_set_mode(
    core: Arc<MihomoCore>,
    mode: ProxyMode,
    _store: Arc<Mutex<Store>>,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let _guard = action_lock.lock().await;
        match core.set_mode(mode).await {
            Ok(mode) => {
                let message = match rule_mode_geo_hint(&core) {
                    Some(hint) if mode == ProxyMode::Rule => {
                        format!("代理模式已切换为 {}；{hint}", mode.label())
                    }
                    _ => format!("代理模式已切换为 {}", mode.label()),
                };
                background_result_saved(ToastLevel::Success, message, true)
            }
            Err(error) => background_result(ToastLevel::Error, error.message, false),
        }
    })
}

pub(super) fn background_set_capture_mode(
    core: Arc<MihomoCore>,
    mode: CaptureMode,
    _store: Arc<Mutex<Store>>,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let _guard = action_lock.lock().await;
        match core.set_capture_mode(mode).await {
            Ok(mode) => background_result_saved(
                ToastLevel::Success,
                format!("流量接管已切换为 {}", mode.label()),
                true,
            ),
            Err(error) => background_result(ToastLevel::Error, error.message, false),
        }
    })
}

pub(super) fn background_save_rules(
    core: Arc<MihomoCore>,
    rules: Vec<String>,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let _guard = action_lock.lock().await;
        match core.set_rules(&rules).await {
            Ok(saved) => {
                let mut result = background_result_saved(
                    ToastLevel::Success,
                    format!("分流规则已保存，共 {} 条", saved.len()),
                    true,
                );
                result.rules_saved = true;
                result
            }
            Err(error) => background_result(ToastLevel::Error, error.message, false),
        }
    })
}

pub(super) fn background_reset_rules(
    core: Arc<MihomoCore>,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let _guard = action_lock.lock().await;
        match core.reset_rules().await {
            Ok(saved) => {
                let mut result = background_result_saved(
                    ToastLevel::Success,
                    format!("分流规则已重置，共 {} 条", saved.len()),
                    true,
                );
                result.rules_saved = true;
                result
            }
            Err(error) => background_result(ToastLevel::Error, error.message, false),
        }
    })
}

pub(super) fn background_test_rules(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    target: String,
    rules: Vec<String>,
) -> BackgroundFuture {
    Box::pin(async move {
        let rule_test_guard = match core.begin_rule_test() {
            Ok(guard) => guard,
            Err(error) => {
                let mut result = background_result(ToastLevel::Info, "", false);
                result.rule_test = Some(RuleTestOutcome {
                    target,
                    rule: None,
                    outbound_mode: None,
                    proxy_chain: Vec::new(),
                    error: Some(error.message),
                });
                return result;
            }
        };
        let runtime_dir = paths::runtime_dir();
        let target_for_task = target.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            let mut store = lock_store(&store);
            if store.needs_reload() {
                store.reload()?;
            }
            store.test_rules(&rules, &target_for_task, &runtime_dir)
        })
        .await;
        drop(rule_test_guard);
        let (rule, outbound_mode, proxy_chain, error) = match outcome {
            Ok(Ok(result)) => (
                result.rule,
                result.outbound_mode,
                result.proxy_chain,
                None,
            ),
            Ok(Err(error)) => (None, None, Vec::new(), Some(error.message)),
            Err(error) => (
                None,
                None,
                Vec::new(),
                Some(format!("分流测试任务失败：{error}")),
            ),
        };
        let mut result = background_result(ToastLevel::Info, "", false);
        result.rule_test = Some(RuleTestOutcome {
            target,
            rule,
            outbound_mode,
            proxy_chain,
            error,
        });
        result
    })
}

pub(super) fn background_import(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    url: String,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        apply_subscription(
            core,
            store,
            url,
            SubscriptionAction::Import,
            None,
            action_lock,
        )
        .await
    })
}

pub(super) fn background_use_subscription(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    url: String,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        apply_subscription(
            core,
            store,
            url,
            SubscriptionAction::Switch,
            None,
            action_lock,
        )
        .await
    })
}

pub(super) fn background_refresh_subscription(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    url: String,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let result = apply_subscription(
            core,
            store.clone(),
            url,
            SubscriptionAction::Refresh,
            None,
            action_lock,
        )
        .await;
        if result.settings_saved
            && result.level != ToastLevel::Error
            && !result.subscription_refresh_failed
        {
            crate::service::scheduler::record_subscription_refresh_completed(&store);
        }
        result
    })
}

pub(crate) fn background_refresh_all_subscriptions(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let urls = {
            let guard = lock_store(&store);
            guard
                .settings()
                .subscriptions
                .iter()
                .map(|entry| entry.url.clone())
                .collect::<Vec<_>>()
        };
        if urls.is_empty() {
            return background_result(
                ToastLevel::Error,
                "订阅列表为空；请先添加订阅".to_string(),
                false,
            );
        }
        let mut succeeded = 0usize;
        let mut failed = 0usize;
        let mut any_settings_saved = false;
        let mut progress = crate::subscription_progress::RefreshProgressTracker::start(
            &crate::paths::runtime_dir(),
            urls.len(),
        );
        let fetched = crate::subscription::fetch_subscriptions_concurrently(
            core.clone(),
            store.clone(),
            urls,
        )
        .await;
        for (url, fetch_result) in fetched {
            let result = apply_subscription_result(
                core.clone(),
                store.clone(),
                url,
                SubscriptionAction::Refresh,
                None,
                action_lock.clone(),
                fetch_result,
            )
            .await;
            if result.settings_saved {
                any_settings_saved = true;
            }
            if result.settings_saved
                && result.level != ToastLevel::Error
                && !result.subscription_refresh_failed
            {
                succeeded += 1;
                progress.record(true);
            } else {
                failed += 1;
                progress.record(false);
            }
        }
        progress.finish();
        if failed == 0 {
            crate::service::scheduler::record_subscription_refresh_completed(&store);
        }
        let message = if failed == 0 {
            format!("全部刷新完成：成功 {succeeded} 条")
        } else if succeeded == 0 {
            format!("全部刷新失败：{failed} 条均刷新失败")
        } else {
            format!("全部刷新完成：成功 {succeeded} 条，失败 {failed} 条")
        };
        let level = if failed == 0 {
            ToastLevel::Success
        } else if succeeded == 0 {
            ToastLevel::Error
        } else {
            ToastLevel::Warning
        };
        let mut out = background_result_saved(level, message, any_settings_saved);
        out.refresh = any_settings_saved;
        out.subscription_refresh_failed = failed > 0;
        out
    })
}

pub(super) fn background_replace_subscription(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    old: String,
    new: String,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        apply_subscription(
            core,
            store,
            new,
            SubscriptionAction::Edit,
            Some(old),
            action_lock,
        )
        .await
    })
}

pub(super) fn background_delete_subscription(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    url: String,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundFuture {
    Box::pin(async move {
        let (is_current, remaining) = {
            let guard = lock_store(&store);
            let settings = guard.settings();
            let is_current = settings.subscription_url == url;
            let remaining = settings
                .subscriptions
                .iter()
                .filter(|entry| entry.url != url)
                .map(|entry| entry.url.clone())
                .collect::<Vec<_>>();
            (is_current, remaining)
        };
        if !is_current {
            let removed = {
                let mut guard = lock_store(&store);
                guard
                    .remove_subscription_entry(&url)
                    .map(|entry| entry.url)
                    .map_err(|error| error.message)
            };
            return match removed {
                Ok(removed) => background_result_saved(
                    ToastLevel::Success,
                    format!("已删除订阅：{removed}"),
                    true,
                ),
                Err(message) => background_result(ToastLevel::Error, message, false),
            };
        }
        if let Some(next) = remaining.first().cloned() {
            let mut result = apply_subscription(
                core.clone(),
                store.clone(),
                next.clone(),
                SubscriptionAction::Switch,
                None,
                action_lock,
            )
            .await;
            if !result.settings_saved {
                return result;
            }
            let removed = {
                let mut guard = lock_store(&store);
                guard
                    .remove_subscription_entry(&url)
                    .map(|entry| entry.url)
                    .map_err(|error| error.message)
            };
            match removed {
                Ok(_) => {
                    let previous = result.message.clone();
                    result.message = format!("已删除订阅并切换到：{next}；{previous}");
                    result.refresh = true;
                    result
                }
                Err(message) => background_result(ToastLevel::Error, message, true),
            }
        } else {
            let restart_error = {
                let _guard = action_lock.lock().await;
                let cleared = {
                    let mut guard = lock_store(&store);
                    guard
                        .clear_current_subscription(&url)
                        .map_err(|error| error.message)
                };
                if let Err(message) = cleared {
                    return background_result(ToastLevel::Error, message, false);
                }
                core.restart().await.err()
            };
            let mut message = format!("已删除订阅：{url}；当前无订阅");
            if let Some(error) = restart_error {
                message.push_str(&format!(
                    "；已清空订阅配置，但重启核心失败：{}",
                    error.message
                ));
            }
            let mut result =
                background_result_saved(ToastLevel::Success, message, true);
            if result.message.contains("重启核心失败") {
                result.level = ToastLevel::Error;
            }
            result
        }
    })
}

#[derive(Clone, Copy)]
enum SubscriptionAction {
    Import,
    Switch,
    Refresh,
    Edit,
}

impl SubscriptionAction {
    fn title(self) -> &'static str {
        match self {
            SubscriptionAction::Import => "订阅已导入",
            SubscriptionAction::Switch => "订阅已切换",
            SubscriptionAction::Refresh => "订阅已刷新",
            SubscriptionAction::Edit => "订阅已更新",
        }
    }

    fn is_refresh(self) -> bool {
        matches!(self, SubscriptionAction::Refresh)
    }

    fn verb(self) -> &'static str {
        match self {
            SubscriptionAction::Import => "新增",
            SubscriptionAction::Refresh => "更新",
            SubscriptionAction::Switch | SubscriptionAction::Edit => "更新",
        }
    }
}

async fn fetch_subscription_result(
    core: &Arc<MihomoCore>,
    store: &Arc<Mutex<Store>>,
    url: &str,
) -> Result<crate::subscription::SubResult, crate::error::AppError> {
    let policy = SubscriptionFetchPolicy::for_core(core, store);
    fetch_subscription_with_policy(url, &policy).await
}

async fn apply_subscription(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    url: String,
    action: SubscriptionAction,
    replacing: Option<String>,
    action_lock: Arc<tokio::sync::Mutex<()>>,
) -> BackgroundResult {
    let fetched = fetch_subscription_result(&core, &store, &url).await;
    apply_subscription_result(
        core,
        store,
        url,
        action,
        replacing,
        action_lock,
        fetched,
    )
    .await
}

async fn apply_subscription_result(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    url: String,
    action: SubscriptionAction,
    replacing: Option<String>,
    action_lock: Arc<tokio::sync::Mutex<()>>,
    fetched: Result<crate::subscription::SubResult, crate::error::AppError>,
) -> BackgroundResult {
    let result = match fetched {
        Ok(result) => result,
        Err(error) => {
            let mut failed = background_result(ToastLevel::Error, error.message, false);
            failed.subscription_refresh_failed = action.is_refresh();
            return failed;
        }
    };
    let (config_unchanged, restart_error, is_current, existing_traffic) = {
        let _guard = action_lock.lock().await;
        let previous_config = {
            let guard = lock_store(&store);
            crate::store::subscription_config_fingerprint(guard.settings())
        };
        let saved = {
            let mut guard = lock_store(&store);
            let existing_traffic = guard
                .settings()
                .subscriptions
                .iter()
                .find(|entry| entry.url == url)
                .and_then(|entry| entry.traffic.clone());
            let outcome = match replacing.as_deref() {
                Some(old) => guard
                    .replace_subscription(old, &url, &result)
                    .map(|_| (true, true)),
                None if action.is_refresh() => {
                    let is_current = guard.settings().subscription_url.trim() == url.trim();
                    if is_current {
                        guard
                            .refresh_subscription_if_current(&url, &result)
                            .map(|applied| (applied, true))
                    } else if guard
                        .settings()
                        .subscriptions
                        .iter()
                        .any(|entry| entry.url == url)
                    {
                        let stamp = crate::store::now_iso();
                        guard
                            .set_subscription_updated_at(&url, &stamp, &result)
                            .map(|_| (true, false))
                    } else {
                        Err(crate::error::AppError::conflict(format!(
                            "未找到订阅：{url}"
                        )))
                    }
                }
                None => guard
                    .set_subscription(&url, &result)
                    .map(|_| (true, true)),
            };
            outcome
                .map(|(applied, is_current)| (applied, is_current, existing_traffic))
                .map_err(|error| error.message)
        };
        let (is_current, existing_traffic) = match saved {
            Ok((true, is_current, existing_traffic)) => (is_current, existing_traffic),
            Ok((false, _, _)) => {
                return background_result(
                    ToastLevel::Info,
                    "当前订阅已变更，已取消本次刷新".to_string(),
                    false,
                );
            }
            Err(message) => {
                let mut failed = background_result(ToastLevel::Error, message, false);
                failed.subscription_refresh_failed = action.is_refresh();
                return failed;
            }
        };
        let config_unchanged = {
            let guard = lock_store(&store);
            previous_config == crate::store::subscription_config_fingerprint(guard.settings())
        };
        let restart_error = if config_unchanged {
            None
        } else {
            core.restart().await.err()
        };
        (
            config_unchanged,
            restart_error,
            is_current,
            existing_traffic,
        )
    };
    let geo_missing =
        !crate::core::geo::is_ready_for(&crate::paths::runtime_dir(), core.core_kind());
    let geo_result = if geo_missing {
        Some(background_geo(core.clone(), store, action_lock).await)
    } else {
        None
    };
    let mut message = if action.is_refresh() && !is_current {
        format!(
            "订阅已刷新：更新 {} 个节点，跳过 {} 个（未切换当前订阅）",
            result.proxies.len(),
            result.skipped.len()
        )
    } else {
        format!(
            "{}：{} {} 个节点，跳过 {} 个",
            action.title(),
            action.verb(),
            result.proxies.len(),
            result.skipped.len()
        )
    };
    if action.is_refresh() {
        message.push_str(&crate::subscription::userinfo::refresh_traffic_note(
            result.traffic.as_ref(),
            existing_traffic.as_ref(),
        ));
    }
    if config_unchanged && (is_current || !action.is_refresh()) {
        message.push_str("；配置未变化，无需重启核心");
    }
    if geo_missing {
        message.push_str(
            "；Geo 数据不可用，已在后台开始下载（规则模式下载完成后按当前状态尝试重启核心）",
        );
    }
    let (_, mut result) = match restart_error {
        Some(error) => {
            let mut failed = background_result_saved(
                ToastLevel::Error,
                format!("{message}；订阅已保存，但重启核心失败：{}", error.message),
                true,
            );
            failed.subscription_refresh_failed = action.is_refresh();
            (ToastLevel::Error, failed)
        }
        None => (
            ToastLevel::Success,
            background_result_saved(ToastLevel::Success, message, true),
        ),
    };
    if let Some(geo_result) = geo_result {
        if !geo_result.message.is_empty() {
            result.message.push('；');
            result.message.push_str(&geo_result.message);
        }
        if geo_result.level == ToastLevel::Error {
            result.level = ToastLevel::Error;
        }
        result.refresh |= geo_result.refresh;
    }
    result
}

