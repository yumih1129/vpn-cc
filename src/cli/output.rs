use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use crate::core::asset;
use crate::core::geo;
use crate::core::{CoreKind, MihomoCore};
use crate::error::AppError;
use crate::paths;
use crate::store::{lock_store, Store, SubscriptionEntry};
use crate::subscription::userinfo::SubscriptionTraffic;

pub(super) fn print_json(value: &Value) {
    match serde_json::to_string_pretty(value) {
        Ok(text) => println!("{text}"),
        Err(_) => println!("{{}}"),
    }
}


pub(super) fn format_cli_updated_at(value: Option<&str>) -> String {
    let Some(raw) = value else {
        return "—".to_string();
    };
    let text: String = raw.replace('T', " ").chars().take(16).collect();
    if text.trim().is_empty() {
        "—".to_string()
    } else {
        text
    }
}

pub(super) fn format_cli_schedule_at(value: Option<&str>) -> String {
    let Some(raw) = value else {
        return "—".to_string();
    };
    chrono::DateTime::parse_from_rfc3339(raw.trim())
        .map(|value| {
            value
                .with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|_| raw.to_string())
}


pub(super) fn subscription_traffic_json(traffic: Option<&SubscriptionTraffic>) -> Value {
    let Some(traffic) = traffic else {
        return Value::Null;
    };
    json!({
        "upload": traffic.upload,
        "download": traffic.download,
        "used": traffic.used_bytes(),
        "total": traffic.total,
        "totalUnlimited": traffic.is_unlimited(),
        "remaining": traffic.remaining_bytes(),
        "usagePercent": traffic.usage_percent(),
        "expire": traffic.expire,
        "expireAt": traffic.expire_at_iso(),
        "expired": traffic.is_expired(),
        "daysLeft": traffic.days_left(),
        "fetchedAt": traffic.fetched_at.as_deref(),
    })
}

pub(super) fn subscription_entry_json(entry: &SubscriptionEntry, current_url: &str) -> Value {
    json!({
        "id": entry.id,
        "url": entry.url,
        "updatedAt": entry.updated_at,
        "current": entry.url == current_url,
        "traffic": subscription_traffic_json(entry.traffic.as_ref()),
        "nodeCount": entry.proxies.len(),
    })
}

pub(super) fn subscription_entries_json(store: &Arc<Mutex<Store>>) -> Vec<Value> {
    let guard = lock_store(store);
    let settings = guard.settings();
    settings
        .subscriptions
        .iter()
        .map(|entry| subscription_entry_json(entry, &settings.subscription_url))
        .collect()
}

pub(super) fn subscription_failure(warnings: &[String]) -> Option<AppError> {
    warnings
        .first()
        .map(|warning| AppError::internal(warning.clone()))
}

pub(super) fn stop_report(core: &MihomoCore, daemon_hosted: bool) -> (String, bool, Option<String>) {
    let status = core.status();
    stopped_report(
        &status.last_error,
        status.system_proxy.enabled,
        daemon_hosted,
    )
}

pub(super) fn stopped_report(
    last_error: &str,
    proxy_enabled: bool,
    daemon_hosted: bool,
) -> (String, bool, Option<String>) {
    let proxy_failed = proxy_enabled
        || last_error.contains("系统代理还原失败")
        || last_error.contains("系统代理未能确认已还原");
    let warning = proxy_failed.then(|| {
        if last_error.is_empty() {
            "系统代理未能确认已还原，请手动检查系统代理设置".to_string()
        } else {
            last_error.to_string()
        }
    });
    let message = if let Some(warning) = &warning {
        format!("核心已停止，但系统代理还原失败：{warning}")
    } else if daemon_hosted {
        "后台服务已停止，系统代理已还原为原设置".to_string()
    } else {
        "核心已停止，系统代理已还原为原设置".to_string()
    };
    (message, !proxy_failed, warning)
}


pub(super) fn config_summary(store: &Arc<Mutex<Store>>) -> Value {
    let delay_progress = crate::delay_progress::read(&paths::runtime_dir());
    let subscription_progress = crate::subscription_progress::read(&paths::runtime_dir());
    let guard = lock_store(store);
    let settings = guard.settings();
    let next_delay_test_at = guard.delay_next_test_at();
    let subscription_next_refresh_at = guard.subscription_next_refresh_at();
    let subscription_last_completed_at = guard.subscription_last_completed_at();
    json!({
        "core": {
            "kind": settings.core_type.label(),
            "dir": paths::core_dir().display().to_string(),
            "dirRaw": paths::core_dir_raw(),
        },
        "proxy": {
            "mode": settings.proxy_mode.as_str(),
            "modeLabel": settings.proxy_mode.label(),
            "captureMode": settings.capture_mode.as_str(),
            "captureModeLabel": settings.capture_mode.label(),
            "port": settings.mixed_port,
            "address": format!("127.0.0.1:{}", settings.mixed_port),
            "probeCycleMinutes": settings.refresh_minutes,
            "xrayConnMinutes": settings.xray_conn_minutes,
            "probeUrl": settings.health_check_url,
        },
        "probeSamples": settings.probe_samples,
        "probeConcurrency": settings.probe_concurrency,
        "probeTimeoutMs": settings.probe_timeout_ms,
        "nextProbeAt": next_delay_test_at,
        "probeProgress": {
            "testing": delay_progress.testing,
            "completed": delay_progress.completed,
            "total": delay_progress.total,
            "alive": delay_progress.alive,
            "failed": delay_progress.failed,
            "finishedAt": delay_progress.finished_at,
        },
        "subscriptionUpdateHours": settings.subscription_refresh_hours,
        "nextSubscriptionUpdateAt": subscription_next_refresh_at,
        "lastSubscriptionUpdateCompletedAt": subscription_last_completed_at,
        "subscriptionUpdateProgress": {
            "refreshing": subscription_progress.refreshing,
            "completed": subscription_progress.completed,
            "total": subscription_progress.total,
            "succeeded": subscription_progress.succeeded,
            "failed": subscription_progress.failed,
            "finishedAt": subscription_progress.finished_at,
        },
        "cdn": {
            "mode": settings.mirror_mode.code(),
            "modeLabel": settings.mirror_mode.label(),
            "mirrors": settings.mirrors,
        },
        "subscription": {
            "currentUrl": (!settings.subscription_url.is_empty())
                .then_some(settings.subscription_url.clone()),
            "subscriptions": settings.subscriptions,
        },
    })
}


pub(super) fn node_json(node: &crate::config::PublicNode) -> Value {
    json!({
        "name": node.name,
        "kind": node.kind,
        "server": node.server,
        "port": node.port,
        "network": node.network,
        "tls": node.tls,
        "delay": node.delay,
        "alive": node.alive,
        "lossRate": node.loss_rate,
        "jitter": node.jitter,
        "selected": node.selected,
    })
}


pub(super) fn file_status_label(runtime: &std::path::Path, status: &geo::GeoStatus, file: &str) -> &'static str {
    asset::geo_file(runtime, status, file).label()
}

pub(super) fn geo_status_json(
    runtime: &std::path::Path,
    kind: CoreKind,
    status: &geo::GeoStatus,
) -> Value {
    let files = geo::FILES
        .iter()
        .map(|file| {
            let file_status = asset::geo_file(runtime, status, file);
            let bytes = std::fs::metadata(runtime.join(file))
                .map(|meta| meta.len())
                .unwrap_or(0);
            (
                (*file).to_string(),
                json!({
                    "status": file_status,
                    "statusLabel": file_status.label(),
                    "bytes": bytes,
                }),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    let overall = asset::aggregate(
        geo::readiness_files_for(runtime, kind)
            .iter()
            .map(|file| asset::geo_file(runtime, status, file)),
    );
    json!({
        "dir": runtime.display().to_string(),
        "status": overall,
        "statusLabel": overall.label(),
        "files": files,
        "hint": geo::install_hint_for_cli(runtime, kind),
    })
}


pub(super) fn ui_bytes(value: u64) -> String {
    crate::tui::widgets::format_bytes(value)
}

pub(super) fn pad_display(text: &str, width: usize) -> String {
    let current = crate::tui::layout::display_width(text);
    if current >= width {
        text.to_string()
    } else {
        format!("{text}{}", " ".repeat(width - current))
    }
}

