use serde::{Deserialize, Serialize};

use crate::config::{
    default_rules, CaptureMode, DnsOptions, Proxy, ProxyMode, SkippedNode, DEFAULT_HEALTH_CHECK_URL,
};
use crate::core::CoreKind;
use crate::error::{AppError, AppResult};
use crate::subscription::id::next_subscription_id;
use crate::subscription::userinfo::SubscriptionTraffic;

pub const REFRESH_MINUTE_OPTIONS: [u32; 4] = [5, 15, 30, 60];
pub const DEFAULT_REFRESH_MINUTES: u32 = 15;
pub const SUBSCRIPTION_REFRESH_DAILY_AT: u32 = 25;
pub const SUBSCRIPTION_REFRESH_DAILY_HOUR: u32 = 3;
pub const SUBSCRIPTION_REFRESH_HOUR_OPTIONS: [u32; 5] = [0, 6, 12, 24, SUBSCRIPTION_REFRESH_DAILY_AT];
pub const DEFAULT_SUBSCRIPTION_REFRESH_HOURS: u32 = 0;
pub const DEFAULT_XRAY_CONN_MINUTES: u32 = 5;
pub const MAX_XRAY_CONN_MINUTES: u32 = 60;
pub const MAX_SUBSCRIPTIONS: usize = 50;
pub const SETTINGS_VERSION: u32 = 2;

pub fn refresh_period_label(minutes: u32) -> String {
    if minutes >= 60 && minutes % 60 == 0 {
        format!("{} 小时", minutes / 60)
    } else {
        format!("{minutes} 分钟")
    }
}

pub fn subscription_refresh_hours_label(hours: u32) -> String {
    if hours == 0 {
        "关闭".to_string()
    } else if hours == SUBSCRIPTION_REFRESH_DAILY_AT {
        format!("每天 {:02}:00", SUBSCRIPTION_REFRESH_DAILY_HOUR)
    } else {
        format!("{hours} 小时")
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionEntry {
    #[serde(default)]
    pub id: String,
    pub url: String,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic: Option<SubscriptionTraffic>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxies: Vec<Proxy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<SkippedNode>,
}

pub fn latest_subscription_updated_at(settings: &Settings) -> Option<&str> {
    let mut latest: Option<(&str, i64)> = None;
    for value in settings
        .subscriptions
        .iter()
        .filter_map(|entry| entry.updated_at.as_deref())
    {
        let timestamp = chrono::DateTime::parse_from_rfc3339(value.trim())
            .map(|value| value.timestamp_millis())
            .unwrap_or(i64::MIN);
        if latest.is_none_or(|(_, best)| timestamp >= best) {
            latest = Some((value, timestamp));
        }
    }
    latest.map(|(value, _)| value)
}

pub fn subscription_schedule_changed(previous: &Settings, next: &Settings) -> bool {
    if previous.subscription_refresh_hours != next.subscription_refresh_hours {
        return true;
    }
    previous.subscriptions.len() != next.subscriptions.len()
        || previous
            .subscriptions
            .iter()
            .zip(&next.subscriptions)
            .any(|(left, right)| {
                left.url != right.url || left.updated_at != right.updated_at
            })
}

pub fn new_unique_subscription_id(existing: &[SubscriptionEntry]) -> String {
    loop {
        let candidate = next_subscription_id();
        if !existing
            .iter()
            .any(|entry| !entry.id.is_empty() && entry.id == candidate)
        {
            return candidate;
        }
    }
}

pub fn normalize_traffic(traffic: Option<SubscriptionTraffic>) -> Option<SubscriptionTraffic> {
    let mut traffic = traffic?;
    if traffic.expire == Some(0) {
        traffic.expire = None;
    }
    let fetched_at = traffic.fetched_at.take().and_then(|value| {
        let trimmed = value.trim().to_string();
        (!trimmed.is_empty()).then_some(trimmed)
    });
    traffic.fetched_at = fetched_at;
    Some(traffic)
}

pub const PROBE_SAMPLES_MIN: u8 = 1;
pub const PROBE_SAMPLES_MAX: u8 = 10;
pub const PROBE_CONCURRENCY_MIN: u8 = 1;
pub const PROBE_CONCURRENCY_MAX: u8 = 32;
pub const PROBE_TIMEOUT_MIN: u32 = 1000;
pub const PROBE_TIMEOUT_MAX: u32 = 15000;
pub const DEFAULT_PROBE_SAMPLES: u8 = 5;
pub const DEFAULT_PROBE_CONCURRENCY: u8 = 8;
pub const DEFAULT_PROBE_TIMEOUT_MS: u32 = 5000;

pub fn validate_probe_settings(samples: u8, concurrency: u8, timeout_ms: u32) -> AppResult<()> {
    if !(PROBE_SAMPLES_MIN..=PROBE_SAMPLES_MAX).contains(&samples) {
        return Err(AppError::bad_request("采样次数仅支持 1–10"));
    }
    if !(PROBE_CONCURRENCY_MIN..=PROBE_CONCURRENCY_MAX).contains(&concurrency) {
        return Err(AppError::bad_request("并发数仅支持 1–32"));
    }
    if !(PROBE_TIMEOUT_MIN..=PROBE_TIMEOUT_MAX).contains(&timeout_ms) {
        return Err(AppError::bad_request("单次超时仅支持 1000–15000 毫秒"));
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    pub version: u32,
    pub subscription_url: String,
    pub updated_at: Option<String>,
    #[serde(default)]
    pub subscriptions: Vec<SubscriptionEntry>,
    pub proxies: Vec<Proxy>,
    pub selected_node: String,
    #[serde(default)]
    pub backup_node: String,
    pub mixed_port: u16,
    pub proxy_mode: ProxyMode,
    pub capture_mode: CaptureMode,
    pub rules: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_yaml: Option<String>,
    #[serde(default)]
    pub rules_override: bool,
    pub block_ads: bool,
    pub ipv6: bool,
    pub dns: DnsOptions,
    #[serde(default = "default_health_check_url")]
    pub health_check_url: String,
    pub lan_share: bool,
    pub skipped: Vec<SkippedNode>,
    pub core_type: CoreKind,
    pub refresh_minutes: u32,
    pub subscription_refresh_hours: u32,
    pub xray_conn_minutes: u32,
    pub mirrors: Vec<String>,
    pub mirror_mode: crate::install::MirrorMode,
    #[serde(default = "default_probe_samples")]
    pub probe_samples: u8,
    #[serde(default = "default_probe_concurrency")]
    pub probe_concurrency: u8,
    #[serde(default = "default_probe_timeout_ms")]
    pub probe_timeout_ms: u32,
}

fn default_health_check_url() -> String {
    DEFAULT_HEALTH_CHECK_URL.to_string()
}

fn default_probe_samples() -> u8 {
    DEFAULT_PROBE_SAMPLES
}

fn default_probe_concurrency() -> u8 {
    DEFAULT_PROBE_CONCURRENCY
}

fn default_probe_timeout_ms() -> u32 {
    DEFAULT_PROBE_TIMEOUT_MS
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            version: SETTINGS_VERSION,
            subscription_url: String::new(),
            updated_at: None,
            subscriptions: Vec::new(),
            proxies: Vec::new(),
            selected_node: String::new(),
            backup_node: String::new(),
            mixed_port: crate::paths::default_mixed_port(),
            proxy_mode: ProxyMode::Global,
            capture_mode: CaptureMode::SystemProxy,
            rules: default_rules(),
            profile_yaml: None,
            rules_override: false,
            block_ads: false,
            ipv6: false,
            dns: DnsOptions::default(),
            health_check_url: default_health_check_url(),
            lan_share: false,
            skipped: Vec::new(),
            core_type: CoreKind::default(),
            refresh_minutes: DEFAULT_REFRESH_MINUTES,
            subscription_refresh_hours: DEFAULT_SUBSCRIPTION_REFRESH_HOURS,
            xray_conn_minutes: DEFAULT_XRAY_CONN_MINUTES,
            mirrors: crate::install::default_mirrors(),
            mirror_mode: crate::install::MirrorMode::default(),
            probe_samples: DEFAULT_PROBE_SAMPLES,
            probe_concurrency: DEFAULT_PROBE_CONCURRENCY,
            probe_timeout_ms: DEFAULT_PROBE_TIMEOUT_MS,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionSummary {
    pub configured: bool,
    pub origin: Option<String>,
    pub updated_at: Option<String>,
    pub skipped: Vec<SkippedNode>,
    pub subscriptions: Vec<SubscriptionEntry>,
}
