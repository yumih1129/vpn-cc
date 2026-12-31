use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use serde::{Deserialize, Serialize};

use crate::config::mihomo::{restrict_dir, restrict_file};
use crate::config::{
    default_rules, normalize_dns_servers, normalize_health_check_url, normalize_rules_for_nodes,
    validate_port, CaptureMode, DnsOptions, NodeTags, Proxy, ProxyMode, SkippedNode,
    DEFAULT_HEALTH_CHECK_URL,
};
use crate::core::CoreKind;
use crate::error::{AppError, AppResult};
use crate::subscription::id::next_subscription_id;
use crate::subscription::userinfo::SubscriptionTraffic;
use crate::subscription::SubResult;

#[derive(Clone, Debug)]
pub struct RuleTestResult {
    pub rule: Option<String>,
    pub outbound_mode: Option<String>,
    pub proxy_chain: Vec<String>,
}

struct RuleSourcePair {
    runtime: String,
    original: String,
}

fn rule_source_pairs(rules: Vec<String>, source_lines: &[String]) -> Vec<RuleSourcePair> {
    rules
        .into_iter()
        .enumerate()
        .map(|(index, runtime)| {
            let original = source_lines
                .get(index)
                .cloned()
                .unwrap_or_else(|| runtime.clone());
            RuleSourcePair { runtime, original }
        })
        .collect()
}

fn apply_effective_rule_pairs(pairs: Vec<RuleSourcePair>, block_ads: bool) -> Vec<RuleSourcePair> {
    let mut last_match = None;
    let mut output = Vec::new();
    for pair in pairs {
        if crate::config::is_match_rule(&pair.runtime) {
            if last_match.is_none() {
                last_match = Some(pair);
            }
        } else {
            output.push(pair);
        }
    }
    match last_match {
        Some(pair) => output.push(pair),
        None => output.push(RuleSourcePair {
            runtime: crate::config::DEFAULT_FALLBACK.to_string(),
            original: crate::config::DEFAULT_FALLBACK.to_string(),
        }),
    }
    if block_ads
        && output.len() < crate::config::MAX_RULES
        && !output
            .iter()
            .any(|pair| pair.runtime.trim().eq_ignore_ascii_case(crate::config::ADS_RULE))
    {
        output.insert(
            0,
            RuleSourcePair {
                runtime: crate::config::ADS_RULE.to_string(),
                original: crate::config::ADS_RULE.to_string(),
            },
        );
    }
    output
}

pub fn now_iso() -> String {
    chrono::Local::now()
        .format("%Y-%m-%dT%H:%M:%S%.3f%:z")
        .to_string()
}

pub fn iso_after_secs(seconds: i64) -> String {
    (chrono::Local::now() + chrono::Duration::seconds(seconds))
        .format("%Y-%m-%dT%H:%M:%S%.3f%:z")
        .to_string()
}

fn local_datetime_for_hour(
    date: chrono::NaiveDate,
    hour: u32,
) -> Option<chrono::DateTime<chrono::Local>> {
    use chrono::TimeZone;
    let naive = date.and_hms_opt(hour.min(23), 0, 0)?;
    match chrono::Local.from_local_datetime(&naive) {
        chrono::LocalResult::Single(value) => Some(value),
        chrono::LocalResult::Ambiguous(first, _) => Some(first),
        chrono::LocalResult::None => {
            let mut candidate = naive;
            for _ in 0..6 {
                candidate += chrono::Duration::hours(1);
                if candidate.date() != date {
                    break;
                }
                match chrono::Local.from_local_datetime(&candidate) {
                    chrono::LocalResult::Single(value) => return Some(value),
                    chrono::LocalResult::Ambiguous(first, _) => return Some(first),
                    chrono::LocalResult::None => {}
                }
            }
            None
        }
    }
}

fn next_daily_local(
    hour: u32,
    now: chrono::DateTime<chrono::Local>,
) -> chrono::DateTime<chrono::Local> {
    let today = now.date_naive();
    for offset in 0..=3 {
        let Some(date) = today.checked_add_days(chrono::Days::new(offset)) else {
            continue;
        };
        if let Some(candidate) = local_datetime_for_hour(date, hour) {
            if candidate > now {
                return candidate;
            }
        }
    }
    now + chrono::Duration::hours(24)
}

pub fn next_refresh_at_for_hours_from(
    hours: u32,
    now: chrono::DateTime<chrono::Local>,
) -> Option<String> {
    if hours == 0 {
        return None;
    }
    let deadline = if hours == SUBSCRIPTION_REFRESH_DAILY_AT {
        next_daily_local(SUBSCRIPTION_REFRESH_DAILY_HOUR, now)
    } else {
        now + chrono::Duration::hours(i64::from(hours))
    };
    Some(deadline.format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string())
}

pub fn next_refresh_at_for_hours(hours: u32) -> Option<String> {
    next_refresh_at_for_hours_from(hours, chrono::Local::now())
}

fn canonical_json_string(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by(|left, right| left.0.cmp(right.0));
            let mut output = String::from("{");
            for (index, (key, item)) in entries.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                output.push_str(&serde_json::to_string(key).unwrap_or_default());
                output.push(':');
                output.push_str(&canonical_json_string(item));
            }
            output.push('}');
            output
        }
        serde_json::Value::Array(items) => {
            let mut output = String::from("[");
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                output.push_str(&canonical_json_string(item));
            }
            output.push(']');
            output
        }
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn normalized_yaml_fingerprint(profile_yaml: &str) -> String {
    if let Ok(value) = serde_yaml::from_str::<serde_yaml::Value>(profile_yaml) {
        if let Ok(json) = serde_json::to_value(&value) {
            return canonical_json_string(&json);
        }
        if let Ok(normalized) = serde_yaml::to_string(&value) {
            return normalized;
        }
    }
    profile_yaml.to_string()
}

fn profile_runtime_fingerprint(settings: &Settings) -> serde_json::Value {
    match settings.core_type {
        CoreKind::Mihomo => serde_json::to_value(
            settings
                .profile_yaml
                .as_deref()
                .map(normalized_yaml_fingerprint),
        )
        .unwrap_or(serde_json::Value::Null),
        CoreKind::Xray | CoreKind::SingBox => {
            let mut groups: Vec<String> = settings
                .profile_yaml
                .as_deref()
                .map(crate::config::profile::group_names)
                .unwrap_or_default()
                .into_iter()
                .collect();
            groups.sort();
            serde_json::to_value((settings.profile_yaml.is_some(), groups))
                .unwrap_or(serde_json::Value::Null)
        }
    }
}

pub fn subscription_config_fingerprint(settings: &Settings) -> serde_json::Value {
    serde_json::to_value((
        &settings.proxies,
        profile_runtime_fingerprint(settings),
        &settings.rules,
        settings.rules_override,
        &settings.selected_node,
    ))
    .unwrap_or(serde_json::Value::Null)
}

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

fn latest_subscription_updated_at(settings: &Settings) -> Option<&str> {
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

fn subscription_schedule_changed(previous: &Settings, next: &Settings) -> bool {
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

fn new_unique_subscription_id(existing: &[SubscriptionEntry]) -> String {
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

fn normalize_traffic(traffic: Option<SubscriptionTraffic>) -> Option<SubscriptionTraffic> {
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

#[derive(Clone, Copy, PartialEq, Eq)]
struct StoreFileStamp {
    modified: Option<std::time::SystemTime>,
    len: u64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl StoreFileStamp {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                modified: meta.modified().ok(),
                len: meta.len(),
                dev: meta.dev(),
                ino: meta.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                modified: meta.modified().ok(),
                len: meta.len(),
            }
        }
    }
}

#[cfg(test)]
const FULL_DIGEST_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(0);
#[cfg(not(test))]
const FULL_DIGEST_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);

pub struct Store {
    settings: Settings,
    file_path: PathBuf,
    warning: Option<String>,
    saved_digest: std::sync::Mutex<Option<[u8; 32]>>,
    existed_on_disk: std::sync::atomic::AtomicBool,
    backup_protected: std::sync::atomic::AtomicBool,
    future_version: std::sync::atomic::AtomicBool,
    missing_reads: std::sync::atomic::AtomicU32,
    file_stamp: Mutex<Option<StoreFileStamp>>,
    last_digest_check: Mutex<Option<std::time::Instant>>,
    loaded: bool,
}

fn digest_bytes(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&Sha256::digest(bytes));
    digest
}

fn normalize_subscription_url(raw: &str) -> AppResult<String> {
    let url = raw.trim();
    if url.is_empty() {
        return Err(AppError::bad_request("订阅地址不能为空"));
    }
    let parsed = url::Url::parse(url).map_err(|_| AppError::bad_request("订阅地址无效"))?;
    match parsed.scheme() {
        "http" | "https" => Ok(url.to_string()),
        _ => Err(AppError::bad_request("订阅地址仅支持：HTTP / HTTPS")),
    }
}

pub fn resolve_subscription_index(entries: &[SubscriptionEntry], target: &str) -> Option<usize> {
    let target = target.trim();
    if target.is_empty() {
        return None;
    }
    if let Ok(number) = target.parse::<usize>() {
        if number >= 1 && number <= entries.len() {
            return Some(number - 1);
        }
    }
    if let Some(index) = entries
        .iter()
        .position(|entry| !entry.id.is_empty() && entry.id.as_str() == target)
    {
        return Some(index);
    }
    let needle = target.trim_end_matches('/').to_ascii_lowercase();
    entries.iter().position(|entry| {
        if entry.url.trim_end_matches('/').to_ascii_lowercase() == needle {
            return true;
        }
        let Ok(parsed) = url::Url::parse(&entry.url) else {
            return false;
        };
        if parsed.origin().ascii_serialization().to_ascii_lowercase() == needle {
            return true;
        }
        let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
        let host_port = parsed
            .port()
            .map(|port| format!("{host}:{port}"))
            .unwrap_or_else(|| host.clone());
        host == needle || host_port == needle
    })
}

pub fn backup_path_for(file_path: &Path) -> PathBuf {
    let mut name = file_path.as_os_str().to_os_string();
    name.push(".bak");
    PathBuf::from(name)
}

impl Store {
    pub fn load(root_dir: Option<&Path>, external_dir: Option<&Path>) -> AppResult<Self> {
        let legacy_path = root_dir
            .map(|root| root.join("data").join("settings.json"))
            .unwrap_or_default();
        let file_path = match external_dir {
            Some(dir) => dir.join("settings.json"),
            None => legacy_path.clone(),
        };
        let mut store = Self {
            settings: Settings::default(),
            file_path: file_path.clone(),
            warning: None,
            saved_digest: std::sync::Mutex::new(None),
            existed_on_disk: std::sync::atomic::AtomicBool::new(false),
            backup_protected: std::sync::atomic::AtomicBool::new(false),
            future_version: std::sync::atomic::AtomicBool::new(false),
            missing_reads: std::sync::atomic::AtomicU32::new(0),
            file_stamp: Mutex::new(None),
            last_digest_check: Mutex::new(None),
            loaded: false,
        };
        if file_path != legacy_path
            && !legacy_path.as_os_str().is_empty()
            && legacy_path.is_file()
            && !file_path.is_file()
        {
            if let Some(parent) = file_path.parent() {
                fs::create_dir_all(parent).map_err(|_| {
                    AppError::internal("无法创建数据目录，请检查路径权限".to_string())
                })?;
                restrict_dir(parent);
            }
            let content = fs::read_to_string(&legacy_path)
                .map_err(|error| AppError::internal(format!("迁移旧设置文件失败：{error}")))?;
            atomic_write_text(&file_path, &content, true).map_err(|error| {
                AppError::internal(format!("迁移旧设置文件失败：{}", error.message))
            })?;
        }
        store.read()?;
        Ok(store)
    }

    pub fn take_warning(&mut self) -> Option<String> {
        self.warning.take()
    }

    fn normalize_settings(mut settings: Settings) -> (Settings, bool, Option<String>) {
        let mut migrated = false;
        if settings.rules.is_empty() {
            if let Some(profile) = settings.profile_yaml.as_deref() {
                let extracted = crate::config::profile::extract_rules(profile);
                if !extracted.is_empty() {
                    if let Ok(rules) = crate::config::profile::normalize_rules(&extracted) {
                        settings.rules = rules;
                    }
                }
            }
            if settings.rules.is_empty() {
                settings.rules = default_rules();
            }
        }
        let normalized_health_url = normalize_health_check_url(&settings.health_check_url)
            .unwrap_or_else(|_| DEFAULT_HEALTH_CHECK_URL.to_string());
        if normalized_health_url != settings.health_check_url {
            settings.health_check_url = normalized_health_url;
            migrated = true;
        }
        let trimmed_backup = settings.backup_node.trim().to_string();
        if trimmed_backup != settings.backup_node {
            settings.backup_node = trimmed_backup;
            migrated = true;
        }
        if !settings.backup_node.is_empty()
            && (settings.backup_node == settings.selected_node
                || !settings
                    .proxies
                    .iter()
                    .any(|proxy| proxy.name == settings.backup_node))
        {
            settings.backup_node.clear();
            migrated = true;
        }
        if settings.mixed_port == 0 {
            settings.mixed_port = crate::paths::default_mixed_port();
        }
        if !REFRESH_MINUTE_OPTIONS.contains(&settings.refresh_minutes) {
            settings.refresh_minutes = DEFAULT_REFRESH_MINUTES;
        }
        if !SUBSCRIPTION_REFRESH_HOUR_OPTIONS.contains(&settings.subscription_refresh_hours) {
            settings.subscription_refresh_hours = DEFAULT_SUBSCRIPTION_REFRESH_HOURS;
            migrated = true;
        }
        if settings.xray_conn_minutes == 0 || settings.xray_conn_minutes > MAX_XRAY_CONN_MINUTES {
            settings.xray_conn_minutes = DEFAULT_XRAY_CONN_MINUTES;
        }
        if !(PROBE_SAMPLES_MIN..=PROBE_SAMPLES_MAX).contains(&settings.probe_samples) {
            settings.probe_samples = DEFAULT_PROBE_SAMPLES;
            migrated = true;
        }
        if !(PROBE_CONCURRENCY_MIN..=PROBE_CONCURRENCY_MAX).contains(&settings.probe_concurrency) {
            settings.probe_concurrency = DEFAULT_PROBE_CONCURRENCY;
            migrated = true;
        }
        if !(PROBE_TIMEOUT_MIN..=PROBE_TIMEOUT_MAX).contains(&settings.probe_timeout_ms) {
            settings.probe_timeout_ms = DEFAULT_PROBE_TIMEOUT_MS;
            migrated = true;
        }
        let raw_subscriptions = std::mem::take(&mut settings.subscriptions);
        let mut subscriptions: Vec<SubscriptionEntry> = Vec::new();
        let mut used_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
        for entry in raw_subscriptions {
            let SubscriptionEntry {
                id: raw_id,
                url: raw_url,
                updated_at,
                traffic,
                proxies,
                skipped,
            } = entry;
            let url = raw_url.trim().to_string();
            if url.is_empty() || subscriptions.iter().any(|item| item.url == url) {
                migrated = true;
                continue;
            }
            if url != raw_url {
                migrated = true;
            }
            let mut id = raw_id.trim().to_string();
            if id.is_empty() || !used_ids.insert(id.clone()) {
                id = new_unique_subscription_id(&subscriptions);
                used_ids.insert(id.clone());
                migrated = true;
            }
            let original_traffic = traffic.clone();
            let normalized_traffic = normalize_traffic(traffic);
            if normalized_traffic != original_traffic {
                migrated = true;
            }
            let updated_at = updated_at.and_then(|value| {
                let trimmed = value.trim().to_string();
                (!trimmed.is_empty()).then_some(trimmed)
            });
            subscriptions.push(SubscriptionEntry {
                id,
                url,
                updated_at,
                traffic: normalized_traffic,
                proxies,
                skipped,
            });
        }
        let current_url = settings.subscription_url.trim().to_string();
        if current_url != settings.subscription_url {
            settings.subscription_url = current_url;
            migrated = true;
        }
        if settings.subscription_url.is_empty() {
            if let Some(first) = subscriptions.first() {
                settings.subscription_url = first.url.clone();
                settings.updated_at = first.updated_at.clone();
                migrated = true;
            }
        } else if let Some(entry) = subscriptions
            .iter_mut()
            .find(|entry| entry.url == settings.subscription_url)
        {
            if settings.updated_at.is_none() {
                settings.updated_at = entry.updated_at.clone();
            } else if entry.updated_at != settings.updated_at {
                entry.updated_at = settings.updated_at.clone();
                migrated = true;
            }
        } else {
            let id = new_unique_subscription_id(&subscriptions);
            subscriptions.insert(
                0,
                SubscriptionEntry {
                    id,
                    url: settings.subscription_url.clone(),
                    updated_at: settings.updated_at.clone(),
                    traffic: None,
                    proxies: Vec::new(),
                    skipped: Vec::new(),
                },
            );
            migrated = true;
        }
        settings.subscriptions = subscriptions;
        let current_url = settings.subscription_url.clone();
        let current_proxies = settings.proxies.clone();
        let current_skipped = settings.skipped.clone();
        if let Some(entry) = settings
            .subscriptions
            .iter_mut()
            .find(|entry| entry.url == current_url)
        {
            if entry.proxies.is_empty() && !current_proxies.is_empty() {
                entry.proxies = current_proxies;
                entry.skipped = current_skipped;
                migrated = true;
            }
        }
        if crate::install::is_prior_default_mirrors(&settings.mirrors) {
            settings.mirrors = crate::install::default_mirrors();
            migrated = true;
        }
        const LEGACY_DEFAULT_RULES: [&str; 13] = [
            "GEOSITE,private,DIRECT",
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
            "IP-CIDR6,::1/128,DIRECT,no-resolve",
            "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
            "GEOSITE,apple-cn,DIRECT",
            "GEOSITE,google-cn,DIRECT",
            "GEOSITE,cn,DIRECT",
            "GEOIP,CN,DIRECT",
            "MATCH,PROXY",
        ];
        if settings
            .rules
            .iter()
            .map(String::as_str)
            .eq(LEGACY_DEFAULT_RULES.iter().copied())
        {
            settings.rules = default_rules();
            migrated = true;
        }
        let mut future_warning = None;
        if settings.version < SETTINGS_VERSION {
            if settings.version < 2 && settings.refresh_minutes == 60 {
                settings.refresh_minutes = DEFAULT_REFRESH_MINUTES;
            }
            settings.version = SETTINGS_VERSION;
            migrated = true;
        } else if settings.version > SETTINGS_VERSION {
            future_warning = Some(format!(
                "设置文件版本（{}）高于当前程序支持的版本（{}），已按兼容模式读取",
                settings.version, SETTINGS_VERSION
            ));
        }
        (settings, migrated, future_warning)
    }

    fn read_text_with_retry(path: &Path) -> std::io::Result<String> {
        match fs::read_to_string(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::thread::sleep(std::time::Duration::from_millis(25));
                fs::read_to_string(path)
            }
            other => other,
        }
    }

    fn recover_corrupt(&mut self, observed: &str) -> AppResult<()> {
        let corrupt = self.corrupt_path();
        atomic_write_text(&corrupt, observed, true)?;
        if !replace_lock_if_matches(&self.file_path, observed, b"") {
            let _ = fs::remove_file(&corrupt);
            let current = fs::read(&self.file_path);
            match &current {
                Ok(current) if current.as_slice() != observed.as_bytes() => return self.read(),
                _ => {
                    self.settings = Settings::default();
                    self.warning = Some(
                        "本地设置文件已变化，未隔离本次读到的损坏内容；已停止自动覆盖以保护新设置，请刷新后重试".to_string(),
                    );
                    self.existed_on_disk
                        .store(current.is_ok(), std::sync::atomic::Ordering::SeqCst);
                    self.backup_protected
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                    self.future_version
                        .store(false, std::sync::atomic::Ordering::SeqCst);
                    if let Ok(mut digest) = self.saved_digest.lock() {
                        *digest = current.ok().map(|bytes| digest_bytes(&bytes));
                    }
                    return Ok(());
                }
            }
        }
        if self.file_path.exists() && !remove_file_if_matches(&self.file_path, "") {
            self.backup_protected
                .store(true, std::sync::atomic::Ordering::SeqCst);
            self.warning = Some(format!(
                "损坏设置已隔离，但清理原文件时发现文件已变化；已停止自动覆盖以保护新设置，请手动检查 {}",
                self.file_path.display()
            ));
            self.existed_on_disk
                .store(true, std::sync::atomic::Ordering::SeqCst);
            if let Ok(mut digest) = self.saved_digest.lock() {
                *digest = fs::read(&self.file_path)
                    .ok()
                    .map(|bytes| digest_bytes(&bytes));
            }
            return Ok(());
        }
        let backup_path = backup_path_for(&self.file_path);
        let backup_body = fs::read_to_string(&backup_path).ok();
        let recovered = backup_body
            .as_deref()
            .and_then(|body| serde_json::from_str::<Settings>(body).ok());
        let recovered_legacy = backup_body
            .as_deref()
            .and_then(crate::subscription::schedule::legacy_next_refresh_at);
        let mut future = false;
        self.warning = Some(match recovered {
            Some(parsed) => {
                let (settings, _, future_warning) = Self::normalize_settings(parsed);
                future = future_warning.is_some();
                self.settings = settings;
                let mut warning = format!(
                    "本地设置文件已损坏，已隔离为 {} 并从备份恢复：{}",
                    corrupt.display(),
                    backup_path.display()
                );
                if let Some(future_warning) = future_warning {
                    warning.push_str(&format!("；{future_warning}"));
                }
                warning
            }
            None => {
                self.settings = Settings::default();
                format!(
                    "本地设置文件已损坏，已隔离为 {} 并重置为默认设置",
                    corrupt.display()
                )
            }
        });
        if let Ok(mut digest) = self.saved_digest.lock() {
            *digest = None;
        }
        self.existed_on_disk
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.backup_protected
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.future_version
            .store(future, std::sync::atomic::Ordering::SeqCst);
        if !future {
            let _ = self.save();
            let _ = self.reconcile_subscription_schedule(recovered_legacy.as_deref(), false);
        }
        Ok(())
    }

    fn current_file_stamp(&self) -> Option<StoreFileStamp> {
        fs::metadata(&self.file_path)
            .ok()
            .map(|meta| StoreFileStamp::from_metadata(&meta))
    }

    fn record_file_stamp(&self, stamp: Option<StoreFileStamp>) {
        if let Ok(mut guard) = self.file_stamp.lock() {
            *guard = stamp;
        }
        if let Ok(mut guard) = self.last_digest_check.lock() {
            *guard = Some(std::time::Instant::now());
        }
    }

    fn refresh_file_stamp(&self) {
        let stamp = self.current_file_stamp();
        self.record_file_stamp(stamp);
    }

    fn file_stamp_recently_checked(&self, stamp: StoreFileStamp) -> bool {
        let cached = self
            .file_stamp
            .lock()
            .ok()
            .and_then(|guard| *guard);
        if cached != Some(stamp) {
            return false;
        }
        self.last_digest_check
            .lock()
            .ok()
            .and_then(|guard| *guard)
            .is_some_and(|at| at.elapsed() < FULL_DIGEST_CHECK_INTERVAL)
    }

    fn note_missing_reload(&self) -> bool {
        let missing = self
            .missing_reads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        if self
            .existed_on_disk
            .load(std::sync::atomic::Ordering::SeqCst)
            && missing >= 2
        {
            self.backup_protected
                .store(false, std::sync::atomic::Ordering::SeqCst);
        }
        self.existed_on_disk
            .load(std::sync::atomic::Ordering::SeqCst)
            && missing >= 2
    }

    fn apply_loaded_content(&mut self, content: String) -> AppResult<()> {
        let legacy_next_refresh =
            crate::subscription::schedule::legacy_next_refresh_at(&content);
        let parsed: Settings = match serde_json::from_str(&content) {
            Ok(parsed) => parsed,
            Err(_) => return self.recover_corrupt(&content),
        };
        let (settings, mut migrated, future_warning) = Self::normalize_settings(parsed);
        if legacy_next_refresh.is_some() {
            migrated = true;
        }
        let previous = self.settings.clone();
        let was_loaded = self.loaded;
        let schedule_changed =
            was_loaded && subscription_schedule_changed(&previous, &settings);
        self.missing_reads
            .store(0, std::sync::atomic::Ordering::SeqCst);
        let future = future_warning.is_some();
        if let Some(warning) = future_warning {
            self.warning = Some(warning);
        }
        self.settings = settings;
        self.existed_on_disk
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.backup_protected
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.future_version
            .store(future, std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut digest) = self.saved_digest.lock() {
            *digest = Some(digest_bytes(content.as_bytes()));
        }
        if migrated && !future {
            self.save()?;
        }
        if !future {
            self.reconcile_subscription_schedule(
                legacy_next_refresh.as_deref(),
                schedule_changed,
            )?;
        }
        Ok(())
    }

    fn read(&mut self) -> AppResult<()> {
        let result = self.read_inner();
        if result.is_ok() {
            self.loaded = true;
            self.refresh_file_stamp();
        }
        result
    }

    fn read_inner(&mut self) -> AppResult<()> {
        let content = match Self::read_text_with_retry(&self.file_path) {
            Ok(content) => content,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let backup_path = backup_path_for(&self.file_path);
                let backup_body = fs::read_to_string(&backup_path).ok();
                if let Some(parsed) = backup_body
                    .as_deref()
                    .and_then(|body| serde_json::from_str::<Settings>(body).ok())
                {
                    let legacy_next_refresh = backup_body
                        .as_deref()
                        .and_then(crate::subscription::schedule::legacy_next_refresh_at);
                    let (settings, _migrated, future_warning) = Self::normalize_settings(parsed);
                    let future = future_warning.is_some();
                    self.settings = settings;
                    let mut warning =
                        format!("本地设置文件缺失，已从备份恢复：{}", backup_path.display());
                    if let Some(future_warning) = future_warning {
                        warning.push_str(&format!("；{future_warning}"));
                    }
                    self.warning = Some(warning);
                    if let Ok(mut digest) = self.saved_digest.lock() {
                        *digest = None;
                    }
                    self.existed_on_disk
                        .store(false, std::sync::atomic::Ordering::SeqCst);
                    self.backup_protected
                        .store(false, std::sync::atomic::Ordering::SeqCst);
                    self.future_version
                        .store(future, std::sync::atomic::Ordering::SeqCst);
                    if !future {
                        let _ = self.save();
                        let _ = self.reconcile_subscription_schedule(
                            legacy_next_refresh.as_deref(),
                            false,
                        );
                    }
                    return Ok(());
                }
                self.settings = Settings::default();
                if let Ok(mut digest) = self.saved_digest.lock() {
                    *digest = None;
                }
                self.existed_on_disk
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                self.backup_protected
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                self.future_version
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                let _ = self.reconcile_subscription_schedule(None, false);
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        self.apply_loaded_content(content)
    }

    pub fn reload(&mut self) -> AppResult<()> {
        self.read()
    }

    pub fn reload_if_changed(&mut self) -> AppResult<(bool, Option<String>)> {
        let metadata = match fs::metadata(&self.file_path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if !self.needs_reload() {
                    return Ok((false, None));
                }
                self.reload()?;
                return Ok((true, self.take_warning()));
            }
            Err(error) => return Err(error.into()),
        };
        let stamp = StoreFileStamp::from_metadata(&metadata);
        if self.file_stamp_recently_checked(stamp) {
            self.missing_reads
                .store(0, std::sync::atomic::Ordering::SeqCst);
            return Ok((false, None));
        }
        let content = match Self::read_text_with_retry(&self.file_path) {
            Ok(content) => content,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if !self.needs_reload() {
                    return Ok((false, None));
                }
                self.reload()?;
                return Ok((true, self.take_warning()));
            }
            Err(error) => return Err(error.into()),
        };
        let new_digest = digest_bytes(content.as_bytes());
        let saved = *self
            .saved_digest
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if saved == Some(new_digest) {
            self.missing_reads
                .store(0, std::sync::atomic::Ordering::SeqCst);
            self.record_file_stamp(Some(stamp));
            return Ok((false, None));
        }
        self.apply_loaded_content(content)?;
        self.refresh_file_stamp();
        Ok((true, self.take_warning()))
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    pub fn file_path(&self) -> &Path {
        &self.file_path
    }

    fn write_subscription_schedule(&self, stamp: Option<String>) -> AppResult<()> {
        let active = self.settings.subscription_refresh_hours > 0
            && !self.settings.subscriptions.is_empty();
        let next = if active { stamp } else { None };
        crate::subscription::schedule::write_next_refresh_at(&self.file_path, next)
    }

    fn reconcile_subscription_schedule(
        &self,
        legacy: Option<&str>,
        force: bool,
    ) -> AppResult<()> {
        if self
            .future_version
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Ok(());
        }
        let hours = if self.settings.subscriptions.is_empty() {
            0
        } else {
            self.settings.subscription_refresh_hours
        };
        let updated_at = latest_subscription_updated_at(&self.settings);
        crate::subscription::schedule::reconcile(
            &self.file_path,
            hours,
            updated_at,
            legacy,
            force,
        )
    }

    pub fn subscription_next_refresh_at(&self) -> Option<String> {
        if self.settings.subscription_refresh_hours == 0
            || self.settings.subscriptions.is_empty()
        {
            return None;
        }
        crate::subscription::schedule::read_next_refresh_at(&self.file_path)
    }

    pub fn subscription_last_completed_at(&self) -> Option<String> {
        crate::subscription::schedule::read_last_completed_at(&self.file_path)
    }

    pub fn set_subscription_last_completed_at(&mut self, stamp: Option<String>) -> AppResult<()> {
        crate::subscription::schedule::write_last_completed_at(&self.file_path, stamp)
    }

    pub fn delay_next_test_at(&self) -> Option<String> {
        crate::delay_schedule::read_next_test_at(&self.file_path)
    }

    pub fn set_delay_next_test_at(&self, stamp: Option<String>) -> AppResult<()> {
        crate::delay_schedule::write_next_test_at(&self.file_path, stamp)
    }

    pub fn needs_reload(&self) -> bool {
        let metadata = match fs::metadata(&self.file_path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return self.note_missing_reload();
            }
            Err(_) => return false,
        };
        let stamp = StoreFileStamp::from_metadata(&metadata);
        if self.file_stamp_recently_checked(stamp) {
            self.missing_reads
                .store(0, std::sync::atomic::Ordering::SeqCst);
            return false;
        }
        match fs::read(&self.file_path) {
            Ok(bytes) => {
                self.missing_reads
                    .store(0, std::sync::atomic::Ordering::SeqCst);
                let saved = *self
                    .saved_digest
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let changed = match saved {
                    Some(saved) => digest_bytes(&bytes) != saved,
                    None => !self
                        .existed_on_disk
                        .load(std::sync::atomic::Ordering::SeqCst),
                };
                if !changed {
                    self.record_file_stamp(Some(stamp));
                }
                changed
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.note_missing_reload()
            }
            Err(_) => false,
        }
    }

    pub fn save(&self) -> AppResult<()> {
        if self
            .backup_protected
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(AppError::conflict(
                "本地设置文件损坏且无法隔离，已禁止自动覆盖；请手动备份或修复后重启 vpn-cc",
            ));
        }
        if self
            .future_version
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(AppError::conflict(
                "设置文件版本高于当前程序支持的版本，已按只读模式打开；请升级 vpn-cc 后再修改设置",
            ));
        }
        if let Some(parent) = self.file_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
                if !restrict_dir(parent) {
                    return Err(AppError::internal(format!(
                        "无法收紧目录权限：{}",
                        parent.display()
                    )));
                }
            }
        }
        let _lock = SaveLock::acquire(&self.file_path)?;
        let existed = self
            .existed_on_disk
            .load(std::sync::atomic::Ordering::SeqCst);
        if !existed && self.file_path.is_file() {
            return Err(AppError::conflict(
                "设置文件已被其他进程创建或修改，请先刷新后重试",
            ));
        }
        let disk = if existed && self.file_path.is_file() {
            let bytes = fs::read(&self.file_path).unwrap_or_default();
            let digest = digest_bytes(&bytes);
            let base = *self
                .saved_digest
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(base) = base {
                if base != digest {
                    return Err(AppError::conflict(
                        "设置文件已被其他进程修改，请先刷新后重试",
                    ));
                }
            }
            Some((bytes, digest))
        } else {
            None
        };
        let body = json_body(&self.settings)?;
        let body_digest = digest_bytes(body.as_bytes());
        if let Some((_, disk_digest)) = disk.as_ref() {
            if *disk_digest == body_digest {
                self.missing_reads
                    .store(0, std::sync::atomic::Ordering::SeqCst);
                if let Ok(mut digest) = self.saved_digest.lock() {
                    *digest = Some(body_digest);
                }
                self.refresh_file_stamp();
                return Ok(());
            }
        }
        if let Some((disk, _)) = disk.as_ref() {
            if !self
                .backup_protected
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                write_backup_file(&self.file_path, &backup_path_for(&self.file_path), disk)?;
            }
        }
        atomic_write_text(&self.file_path, &body, true)?;
        self.existed_on_disk
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.missing_reads
            .store(0, std::sync::atomic::Ordering::SeqCst);
        self.backup_protected
            .store(false, std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut digest) = self.saved_digest.lock() {
            *digest = Some(body_digest);
        }
        self.refresh_file_stamp();
        Ok(())
    }

    fn corrupt_path(&self) -> PathBuf {
        let stamp = chrono::Local::now().format("%Y%m%d%H%M%S%.3f");
        let mut name = self.file_path.as_os_str().to_os_string();
        name.push(format!(".corrupt-{stamp}"));
        PathBuf::from(name)
    }

    fn persist(&mut self, previous: Settings) -> AppResult<()> {
        match self.save() {
            Ok(()) => Ok(()),
            Err(error) => {
                self.settings = previous;
                Err(error)
            }
        }
    }

    fn rollback_settings(&mut self, previous: Settings) {
        let current = self.settings.clone();
        self.settings = previous;
        if self.save().is_err() {
            self.settings = current;
        }
    }

    fn persist_with_schedule(
        &mut self,
        previous: Settings,
        next_schedule: Option<String>,
    ) -> AppResult<()> {
        self.persist(previous.clone())?;
        match self.write_subscription_schedule(next_schedule) {
            Ok(()) => Ok(()),
            Err(error) => {
                self.rollback_settings(previous);
                Err(error)
            }
        }
    }

    fn validate_rules_for_settings(settings: &Settings, raw: &[String]) -> AppResult<Vec<String>> {
        let all_tags = NodeTags::new(&settings.proxies)?;
        let normalized = normalize_rules_for_nodes(raw, &all_tags)?;
        let issues = crate::config::check_rules(settings.core_type, &normalized);
        if !issues.is_empty() {
            let unsupported: std::collections::HashSet<&str> =
                issues.iter().map(|issue| issue.kind.as_str()).collect();
            let rules = normalized
                .iter()
                .filter(|rule| unsupported.contains(crate::config::rule_kind(rule).as_str()))
                .cloned()
                .collect::<Vec<_>>()
                .join("、");
            return Err(AppError::bad_request(format!(
                "当前 {} 核心不支持以下分流规则：{rules}",
                settings.core_type.label()
            )));
        }
        let supported: Vec<&Proxy> = settings
            .proxies
            .iter()
            .filter(|proxy| match settings.core_type {
                CoreKind::Mihomo => true,
                CoreKind::Xray => crate::config::xray::supports_proxy(proxy),
                CoreKind::SingBox => crate::config::singbox::supports_proxy(proxy),
            })
            .collect();
        let tags = NodeTags::from_proxies(supported.iter().copied())?;
        normalize_rules_for_nodes(&normalized, &tags).map_err(|_| {
            AppError::bad_request(format!(
                "分流规则包含当前 {} 核心不支持的节点，请移除对应规则或更换节点",
                settings.core_type.label()
            ))
        })
    }

    pub fn set_subscription(&mut self, url: &str, result: &SubResult) -> AppResult<()> {
        self.apply_subscription(url, None, result)
    }

    pub fn refresh_subscription_if_current(
        &mut self,
        url: &str,
        result: &SubResult,
    ) -> AppResult<bool> {
        if self.settings.subscription_url.trim() != url.trim() {
            return Ok(false);
        }
        match self.set_subscription(url, result) {
            Ok(()) => Ok(true),
            Err(error) if error.code == 409 => {
                self.reload()?;
                if self.settings.subscription_url.trim() != url.trim() {
                    return Ok(false);
                }
                self.set_subscription(url, result)?;
                Ok(true)
            }
            Err(error) => Err(error),
        }
    }

    pub fn replace_subscription(
        &mut self,
        old_url: &str,
        new_url: &str,
        result: &SubResult,
    ) -> AppResult<()> {
        self.apply_subscription(new_url, Some(old_url), result)
    }

    fn apply_subscription(
        &mut self,
        url: &str,
        replacing: Option<&str>,
        result: &SubResult,
    ) -> AppResult<()> {
        let url = normalize_subscription_url(url)?;
        let previous = self.settings.clone();
        let mut candidate = previous.clone();
        let stamp = now_iso();
        candidate.subscription_url = url.clone();
        candidate.updated_at = Some(stamp.clone());
        if let Some(old_url) = replacing.map(str::trim).filter(|old| !old.is_empty()) {
            if old_url != url.as_str() {
                if candidate
                    .subscriptions
                    .iter()
                    .any(|entry| entry.url == url)
                {
                    return Err(AppError::conflict(format!("订阅地址已存在：{url}")));
                }
                let old_index = candidate
                    .subscriptions
                    .iter()
                    .position(|entry| entry.url == old_url);
                let preserved_id = old_index
                    .and_then(|index| candidate.subscriptions.get(index))
                    .map(|entry| entry.id.clone())
                    .filter(|id| !id.is_empty());
                candidate
                    .subscriptions
                    .retain(|entry| entry.url != old_url && entry.url != url);
                let id = preserved_id
                    .unwrap_or_else(|| new_unique_subscription_id(&candidate.subscriptions));
                let entry = SubscriptionEntry {
                    id,
                    url: url.clone(),
                    updated_at: Some(stamp),
                    traffic: result.traffic.clone(),
                    proxies: result.proxies.clone(),
                    skipped: result.skipped.clone(),
                };
                if let Some(index) = old_index {
                    let index = index.min(candidate.subscriptions.len());
                    candidate.subscriptions.insert(index, entry);
                } else {
                    candidate.subscriptions.push(entry);
                }
            } else if let Some(entry) = candidate
                .subscriptions
                .iter_mut()
                .find(|entry| entry.url == url)
            {
                entry.updated_at = Some(stamp);
                if entry.id.is_empty() {
                    entry.id = next_subscription_id();
                }
                if let Some(traffic) = &result.traffic {
                    entry.traffic = Some(traffic.clone());
                }
                entry.proxies = result.proxies.clone();
                entry.skipped = result.skipped.clone();
            } else {
                let id = new_unique_subscription_id(&candidate.subscriptions);
                candidate.subscriptions.push(SubscriptionEntry {
                    id,
                    url: url.clone(),
                    updated_at: Some(stamp),
                    traffic: result.traffic.clone(),
                    proxies: result.proxies.clone(),
                    skipped: result.skipped.clone(),
                });
            }
        } else if let Some(entry) = candidate
            .subscriptions
            .iter_mut()
            .find(|entry| entry.url == url)
        {
            entry.updated_at = Some(stamp);
            if entry.id.is_empty() {
                entry.id = next_subscription_id();
            }
            if let Some(traffic) = &result.traffic {
                entry.traffic = Some(traffic.clone());
            }
            entry.proxies = result.proxies.clone();
            entry.skipped = result.skipped.clone();
        } else {
            if candidate.subscriptions.len() >= MAX_SUBSCRIPTIONS {
                return Err(AppError::conflict(format!(
                    "订阅最多维护 {} 条",
                    MAX_SUBSCRIPTIONS
                )));
            }
            let id = new_unique_subscription_id(&candidate.subscriptions);
            candidate.subscriptions.push(SubscriptionEntry {
                id,
                url: url.clone(),
                updated_at: Some(stamp),
                traffic: result.traffic.clone(),
                proxies: result.proxies.clone(),
                skipped: result.skipped.clone(),
            });
        }
        candidate.proxies = result.proxies.clone();
        candidate.skipped = result.skipped.clone();
        candidate.profile_yaml = result.profile_yaml.clone();
        candidate.rules_override = false;
        if !result
            .proxies
            .iter()
            .any(|proxy| proxy.name == candidate.selected_node)
        {
            candidate.selected_node = result
                .proxies
                .first()
                .map(|proxy| proxy.name.clone())
                .unwrap_or_default();
        }
        if !candidate.backup_node.is_empty()
            && (candidate.backup_node == candidate.selected_node
                || !result
                    .proxies
                    .iter()
                    .any(|proxy| proxy.name == candidate.backup_node))
        {
            candidate.backup_node.clear();
        }
        if !result.profile_rules.is_empty() {
            candidate.rules = crate::config::profile::normalize_rules(&result.profile_rules)?;
        } else {
            if result.profile_yaml.is_none() && previous.profile_yaml.is_some() {
                candidate.rules = default_rules();
            }
            candidate.rules = Self::validate_rules_for_settings(&candidate, &candidate.rules)
                .or_else(|error| {
                    if result.profile_yaml.is_some() {
                        Ok(default_rules())
                    } else {
                        Err(AppError::bad_request(format!(
                            "订阅更新失败：{}",
                            error.message
                        )))
                    }
                })?;
        }
        self.settings = candidate;
        let next_schedule =
            next_refresh_at_for_hours(self.settings.subscription_refresh_hours);
        self.persist_with_schedule(previous, next_schedule)
    }

    pub fn add_subscription(&mut self, raw: &str) -> AppResult<SubscriptionEntry> {
        let url = normalize_subscription_url(raw)?;
        if self
            .settings
            .subscriptions
            .iter()
            .any(|entry| entry.url == url)
        {
            return Err(AppError::conflict(format!("订阅地址已存在：{url}")));
        }
        if self.settings.subscriptions.len() >= MAX_SUBSCRIPTIONS {
            return Err(AppError::conflict(format!(
                "订阅最多维护 {} 条",
                MAX_SUBSCRIPTIONS
            )));
        }
        let previous = self.settings.clone();
        let id = new_unique_subscription_id(&self.settings.subscriptions);
        let entry = SubscriptionEntry {
            id,
            url,
            updated_at: None,
            traffic: None,
            proxies: Vec::new(),
            skipped: Vec::new(),
        };
        self.settings.subscriptions.push(entry.clone());
        self.persist(previous)?;
        Ok(entry)
    }

    pub fn edit_subscription_entry(
        &mut self,
        old_url: &str,
        raw_new: &str,
    ) -> AppResult<SubscriptionEntry> {
        let new_url = normalize_subscription_url(raw_new)?;
        if old_url == new_url {
            return self
                .settings
                .subscriptions
                .iter()
                .find(|entry| entry.url == old_url)
                .cloned()
                .ok_or_else(|| AppError::conflict(format!("未找到订阅：{old_url}")));
        }
        if self
            .settings
            .subscriptions
            .iter()
            .any(|entry| entry.url == new_url)
        {
            return Err(AppError::conflict(format!("订阅地址已存在：{new_url}")));
        }
        let is_current = self.settings.subscription_url == old_url;
        let previous = self.settings.clone();
        let id = {
            let Some(entry) = self
                .settings
                .subscriptions
                .iter_mut()
                .find(|entry| entry.url == old_url)
            else {
                return Err(AppError::conflict(format!("未找到订阅：{old_url}")));
            };
            if entry.id.is_empty() {
                entry.id = next_subscription_id();
            }
            entry.url = new_url.clone();
            entry.updated_at = None;
            entry.traffic = None;
            entry.proxies.clear();
            entry.skipped.clear();
            entry.id.clone()
        };
        if is_current {
            self.settings.subscription_url = new_url.clone();
            self.settings.updated_at = None;
        }
        self.persist(previous)?;
        Ok(SubscriptionEntry {
            id,
            url: new_url,
            updated_at: None,
            traffic: None,
            proxies: Vec::new(),
            skipped: Vec::new(),
        })
    }

    pub fn remove_subscription_entry(&mut self, url: &str) -> AppResult<SubscriptionEntry> {
        let Some(index) = self
            .settings
            .subscriptions
            .iter()
            .position(|entry| entry.url == url)
        else {
            return Err(AppError::conflict(format!("未找到订阅：{url}")));
        };
        let previous = self.settings.clone();
        let removed = self.settings.subscriptions.remove(index);
        let removed_current = self.settings.subscription_url == removed.url;
        if removed_current {
            self.settings.subscription_url.clear();
            self.settings.updated_at = None;
        }
        if self.settings.subscriptions.is_empty() {
            self.persist_with_schedule(previous, None)?;
        } else {
            self.persist(previous)?;
        }
        Ok(removed)
    }

    pub fn set_subscription_updated_at(
        &mut self,
        url: &str,
        stamp: &str,
        result: &SubResult,
    ) -> AppResult<()> {
        if !self
            .settings
            .subscriptions
            .iter()
            .any(|entry| entry.url == url)
        {
            return Err(AppError::conflict(format!("未找到订阅：{url}")));
        }
        let previous = self.settings.clone();
        if let Some(entry) = self
            .settings
            .subscriptions
            .iter_mut()
            .find(|entry| entry.url == url)
        {
            entry.updated_at = Some(stamp.to_string());
            if let Some(traffic) = &result.traffic {
                entry.traffic = Some(traffic.clone());
            }
            entry.proxies = result.proxies.clone();
            entry.skipped = result.skipped.clone();
        }
        let is_current = self.settings.subscription_url == url;
        if is_current {
            self.settings.updated_at = Some(stamp.to_string());
            let next_schedule =
                next_refresh_at_for_hours(self.settings.subscription_refresh_hours);
            self.persist_with_schedule(previous, next_schedule)?;
        } else {
            self.persist(previous)?;
        }
        Ok(())
    }

    pub fn set_subscription_next_refresh_at(&mut self, stamp: Option<String>) -> AppResult<()> {
        self.write_subscription_schedule(stamp)
    }

    pub fn set_subscription_traffic(
        &mut self,
        url: &str,
        traffic: &SubscriptionTraffic,
    ) -> AppResult<()> {
        if !self
            .settings
            .subscriptions
            .iter()
            .any(|entry| entry.url == url)
        {
            return Err(AppError::conflict(format!("未找到订阅：{url}")));
        }
        let previous = self.settings.clone();
        if let Some(entry) = self
            .settings
            .subscriptions
            .iter_mut()
            .find(|entry| entry.url == url)
        {
            entry.traffic = Some(traffic.clone());
        }
        self.persist(previous)
    }

    pub fn clear_current_subscription(&mut self, url: &str) -> AppResult<()> {
        if !self
            .settings
            .subscriptions
            .iter()
            .any(|entry| entry.url == url)
        {
            return Err(AppError::conflict(format!("未找到订阅：{url}")));
        }
        let previous = self.settings.clone();
        self.settings
            .subscriptions
            .retain(|entry| entry.url != url);
        let was_current = self.settings.subscription_url == url;
        if was_current {
            self.settings.subscription_url.clear();
        }
        self.settings.updated_at = None;
        self.settings.proxies.clear();
        self.settings.selected_node.clear();
        self.settings.backup_node.clear();
        self.settings.skipped.clear();
        self.settings.profile_yaml = None;
        self.settings.rules_override = false;
        self.settings.rules = default_rules();
        if self.settings.subscriptions.is_empty() {
            self.persist_with_schedule(previous, None)?;
        } else {
            self.persist(previous)?;
        }
        Ok(())
    }

    pub fn set_selected_node(&mut self, name: &str) -> AppResult<()> {
        let previous = self.settings.clone();
        self.settings.selected_node = name.to_string();
        self.persist(previous)
    }

    pub fn set_backup_node(&mut self, name: &str) -> AppResult<()> {
        let name = name.trim();
        if name.is_empty() {
            return Err(AppError::bad_request("备用节点名称不能为空"));
        }
        if name == self.settings.selected_node {
            return Err(AppError::bad_request("默认节点不能同时设为备用节点"));
        }
        let previous = self.settings.clone();
        self.settings.backup_node = name.to_string();
        self.persist(previous)
    }

    pub fn set_node_roles(&mut self, selected: &str, backup: &str) -> AppResult<()> {
        let selected = selected.trim();
        let backup = backup.trim();
        if selected.is_empty() {
            return Err(AppError::bad_request("默认节点名称不能为空"));
        }
        if selected == backup {
            return Err(AppError::bad_request("默认节点不能同时设为备用节点"));
        }
        let previous = self.settings.clone();
        self.settings.selected_node = selected.to_string();
        self.settings.backup_node = backup.to_string();
        self.persist(previous)
    }

    pub fn restore_selected_node_if_current(
        &mut self,
        previous: &str,
        expected: &str,
    ) -> AppResult<()> {
        if self.settings.selected_node != expected {
            return Err(AppError::conflict(
                "节点选择已在并发操作中变更，未覆盖新选择",
            ));
        }
        self.set_selected_node(previous)
    }

    pub fn restore_node_roles_if_current(
        &mut self,
        previous_selected: &str,
        previous_backup: &str,
        expected_selected: &str,
        expected_backup: &str,
    ) -> AppResult<()> {
        if self.settings.selected_node != expected_selected
            || self.settings.backup_node != expected_backup
        {
            return Err(AppError::conflict(
                "节点选择已在并发操作中变更，未覆盖新选择",
            ));
        }
        self.set_node_roles(previous_selected, previous_backup)
    }

    pub fn set_proxy_mode(&mut self, mode: ProxyMode) -> AppResult<()> {
        let previous = self.settings.clone();
        self.settings.proxy_mode = mode;
        self.persist(previous)
    }

    pub fn set_capture_mode(&mut self, mode: CaptureMode) -> AppResult<()> {
        let previous = self.settings.clone();
        self.settings.capture_mode = mode;
        self.persist(previous)
    }

    pub fn set_mixed_port(&mut self, port: u16) -> AppResult<()> {
        validate_port(port as u32, "监听端口")?;
        let previous = self.settings.clone();
        self.settings.mixed_port = port;
        self.persist(previous)
    }

    pub fn test_rules(
        &self,
        raw: &[String],
        target: &str,
        runtime_dir: &Path,
    ) -> AppResult<RuleTestResult> {
        let settings = &self.settings;
        let kind = settings.core_type;
        let profile_yaml = settings.profile_yaml.as_deref();
        let source_lines: Vec<String> = raw
            .iter()
            .map(|line| line.trim())
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(str::to_string)
            .collect();
        let mut pairs = if kind == CoreKind::Mihomo && profile_yaml.is_some() && !settings.rules_override
        {
            let profile_rules = profile_yaml
                .map(crate::config::profile::extract_rules)
                .unwrap_or_default();
            if !profile_rules.is_empty() && source_lines == settings.rules {
                let mut pairs: Vec<RuleSourcePair> = profile_rules
                    .into_iter()
                    .map(|rule| RuleSourcePair {
                        runtime: rule.clone(),
                        original: rule,
                    })
                    .collect();
                if !pairs
                    .iter()
                    .any(|pair| crate::config::is_match_rule(&pair.runtime))
                {
                    pairs.push(RuleSourcePair {
                        runtime: crate::config::DEFAULT_FALLBACK.to_string(),
                        original: crate::config::DEFAULT_FALLBACK.to_string(),
                    });
                }
                pairs
            } else {
                let normalized = crate::config::profile::normalize_rules(raw)?;
                apply_effective_rule_pairs(
                    rule_source_pairs(normalized, &source_lines),
                    settings.block_ads,
                )
            }
        } else {
            let normalized = if profile_yaml.is_some() {
                crate::config::profile::normalize_rules(raw)?
            } else {
                Self::validate_rules_for_settings(settings, raw)?
            };
            apply_effective_rule_pairs(
                rule_source_pairs(normalized, &source_lines),
                settings.block_ads,
            )
        };
        if let Some(profile_yaml) = profile_yaml {
            if kind != CoreKind::Mihomo {
                let proxy_names: Vec<String> =
                    settings.proxies.iter().map(|proxy| proxy.name.clone()).collect();
                let runtime_rules: Vec<String> =
                    pairs.iter().map(|pair| pair.runtime.clone()).collect();
                let adapted = crate::config::profile::adapt_rules_with_sources_for_core_with_nodes(
                    kind,
                    &runtime_rules,
                    profile_yaml,
                    &proxy_names,
                );
                let previous_pairs = std::mem::take(&mut pairs);
                pairs = adapted
                    .into_iter()
                    .map(|(source_index, runtime)| {
                        let original = source_index
                            .and_then(|index| {
                                previous_pairs
                                    .get(index)
                                    .map(|pair| pair.original.clone())
                            })
                            .unwrap_or_else(|| runtime.clone());
                        RuleSourcePair { runtime, original }
                    })
                    .collect();
            }
        }
        if kind == CoreKind::Xray {
            for pair in &mut pairs {
                if let Some(runtime) =
                    crate::config::xray::without_no_resolve(std::slice::from_ref(&pair.runtime))
                        .into_iter()
                        .next()
                {
                    pair.runtime = runtime;
                }
            }
        }
        let runtime_rules: Vec<String> = pairs.iter().map(|pair| pair.runtime.clone()).collect();
        let Some(matched) = crate::config::rule_test::test_rule_match_for_core(
            &runtime_rules,
            target,
            runtime_dir,
            Some(kind),
        )?
        else {
            return Ok(RuleTestResult {
                rule: None,
                outbound_mode: None,
                proxy_chain: Vec::new(),
            });
        };
        let rule = pairs
            .get(matched.index)
            .map(|pair| pair.original.clone())
            .or_else(|| runtime_rules.get(matched.index).cloned());
        let (outbound_mode, proxy_chain) = self.rule_test_outbound(&matched.outbound);
        Ok(RuleTestResult {
            rule,
            outbound_mode,
            proxy_chain,
        })
    }

    fn rule_test_outbound(&self, outbound: &str) -> (Option<String>, Vec<String>) {
        let trimmed = outbound.trim();
        let upper = trimmed.to_ascii_uppercase();
        match upper.as_str() {
            "" => (None, Vec::new()),
            "DIRECT" | "PASS" | "COMPATIBLE" => {
                (Some("DIRECT".to_string()), vec!["直连".to_string()])
            }
            "REJECT" | "REJECT-DROP" | "REJECT-TINYGIF" => {
                (Some("REJECT".to_string()), vec!["拒绝".to_string()])
            }
            _ => {
                if upper != "PROXY"
                    && self
                        .settings
                        .proxies
                        .iter()
                        .any(|proxy| proxy.name.trim() == trimmed)
                {
                    return (Some("PROXY".to_string()), vec![trimmed.to_string()]);
                }
                let default_node = self.settings.selected_node.trim();
                let backup_node = self.settings.backup_node.trim();
                let active_node = if default_node.is_empty() {
                    String::new()
                } else {
                    crate::failover::read_state(self.file_path())
                        .active_node
                        .filter(|node| {
                            !backup_node.is_empty()
                                && (node == default_node || node == backup_node)
                        })
                        .unwrap_or_else(|| default_node.to_string())
                };
                let target = if upper == "PROXY" {
                    "PROXY".to_string()
                } else {
                    trimmed.to_string()
                };
                let mut chain = Vec::new();
                if !active_node.is_empty() && active_node != target {
                    chain.push(active_node);
                }
                if !target.is_empty() {
                    chain.push(target);
                }
                (Some("PROXY".to_string()), chain)
            }
        }
    }

    pub fn set_rules(&mut self, raw: &[String]) -> AppResult<Vec<String>> {
        let rules = if self.settings.profile_yaml.is_some() {
            crate::config::profile::normalize_rules(raw)?
        } else {
            Self::validate_rules_for_settings(&self.settings, raw)?
        };
        let previous = self.settings.clone();
        self.settings.rules = rules.clone();
        self.settings.rules_override = true;
        self.persist(previous)?;
        Ok(rules)
    }

    pub fn reset_rules(&mut self) -> AppResult<Vec<String>> {
        let previous = self.settings.clone();
        let profile_rules = self
            .settings
            .profile_yaml
            .as_deref()
            .map(crate::config::profile::extract_rules)
            .unwrap_or_default();
        let rules = if profile_rules.is_empty() {
            Self::validate_rules_for_settings(&self.settings, &default_rules())?
        } else {
            crate::config::profile::normalize_rules(&profile_rules)?
        };
        self.settings.rules = rules.clone();
        self.settings.rules_override = false;
        self.persist(previous)?;
        Ok(rules)
    }

    pub fn set_block_ads(&mut self, enabled: bool) -> AppResult<()> {
        let previous = self.settings.clone();
        self.settings.block_ads = enabled;
        self.persist(previous)
    }

    pub fn set_ipv6(&mut self, enabled: bool) -> AppResult<()> {
        let previous = self.settings.clone();
        self.settings.ipv6 = enabled;
        self.persist(previous)
    }

    pub fn set_dns(&mut self, dns: DnsOptions) -> AppResult<DnsOptions> {
        let previous = self.settings.clone();
        let normalized = if dns.enabled {
            DnsOptions {
                enabled: true,
                domestic: normalize_dns_servers(&dns.domestic)?,
                foreign: normalize_dns_servers(&dns.foreign)?,
            }
        } else {
            let domestic = if dns.domestic.iter().all(|item| item.trim().is_empty()) {
                self.settings.dns.domestic.clone()
            } else {
                normalize_dns_servers(&dns.domestic)?
            };
            let foreign = if dns.foreign.iter().all(|item| item.trim().is_empty()) {
                self.settings.dns.foreign.clone()
            } else {
                normalize_dns_servers(&dns.foreign)?
            };
            DnsOptions {
                enabled: false,
                domestic,
                foreign,
            }
        };
        self.settings.dns = normalized.clone();
        self.persist(previous)?;
        Ok(normalized)
    }

    pub fn set_health_check_url(&mut self, raw: &str) -> AppResult<String> {
        let normalized = normalize_health_check_url(raw)?;
        let previous = self.settings.clone();
        self.settings.health_check_url = normalized.clone();
        self.persist(previous)?;
        Ok(normalized)
    }

    pub fn set_probe_settings(
        &mut self,
        samples: u8,
        concurrency: u8,
        timeout_ms: u32,
    ) -> AppResult<()> {
        validate_probe_settings(samples, concurrency, timeout_ms)?;
        let previous = self.settings.clone();
        self.settings.probe_samples = samples;
        self.settings.probe_concurrency = concurrency;
        self.settings.probe_timeout_ms = timeout_ms;
        self.persist(previous)
    }

    pub fn set_lan_share(&mut self, enabled: bool) -> AppResult<()> {
        let previous = self.settings.clone();
        self.settings.lan_share = enabled;
        self.persist(previous)
    }

    fn normalized_rules_for_core_kind(&self, kind: CoreKind) -> AppResult<Option<Vec<String>>> {
        if self.settings.profile_yaml.is_some() {
            return Ok(None);
        }
        let mut candidate = self.settings.clone();
        candidate.core_type = kind;
        Self::validate_rules_for_settings(&candidate, &candidate.rules)
            .map(Some)
            .map_err(|error| AppError::bad_request(format!("无法切换核心：{}", error.message)))
    }

    pub fn validate_core_kind(&self, kind: CoreKind) -> AppResult<()> {
        self.normalized_rules_for_core_kind(kind).map(|_| ())
    }

    pub fn set_core_kind(&mut self, kind: CoreKind) -> AppResult<()> {
        let normalized = self.normalized_rules_for_core_kind(kind)?;
        let previous = self.settings.clone();
        if let Some(rules) = normalized {
            self.settings.rules = rules;
        }
        self.settings.core_type = kind;
        self.persist(previous)
    }

    pub fn restore_settings_snapshot(&mut self, snapshot: Settings) -> AppResult<()> {
        let current = self.settings.clone();
        self.settings = snapshot;
        self.persist(current)
    }

    pub fn set_refresh_minutes(&mut self, minutes: u32) -> AppResult<()> {
        if !REFRESH_MINUTE_OPTIONS.contains(&minutes) {
            return Err(AppError::conflict(
                "延迟检测周期仅支持 5 / 15 / 30 / 60 分钟".to_string(),
            ));
        }
        let previous = self.settings.clone();
        let changed = self.settings.refresh_minutes != minutes;
        let schedule_active = self.delay_next_test_at().is_some();
        self.settings.refresh_minutes = minutes;
        self.persist(previous.clone())?;
        if changed && schedule_active {
            let next = Some(crate::store::iso_after_secs(i64::from(minutes) * 60));
            if let Err(error) = self.set_delay_next_test_at(next) {
                self.rollback_settings(previous);
                return Err(error);
            }
        }
        Ok(())
    }

    pub fn set_subscription_refresh_hours(&mut self, hours: u32) -> AppResult<()> {
        if !SUBSCRIPTION_REFRESH_HOUR_OPTIONS.contains(&hours) {
            return Err(AppError::conflict(
                "定时刷新仅支持 关闭 / 6 / 12 / 24 小时 / 每天 03:00".to_string(),
            ));
        }
        let previous = self.settings.clone();
        let changed = self.settings.subscription_refresh_hours != hours;
        let current_next = self.subscription_next_refresh_at();
        let next = if hours == 0 {
            None
        } else if changed || current_next.is_none() {
            next_refresh_at_for_hours(hours)
        } else {
            current_next
        };
        self.settings.subscription_refresh_hours = hours;
        self.persist_with_schedule(previous, next)
    }

    pub fn set_xray_conn_minutes(&mut self, minutes: u32) -> AppResult<()> {
        if minutes == 0 || minutes > MAX_XRAY_CONN_MINUTES {
            return Err(AppError::conflict(format!(
                "Xray 连接保留时间仅支持 1–{} 分钟",
                MAX_XRAY_CONN_MINUTES
            )));
        }
        let previous = self.settings.clone();
        self.settings.xray_conn_minutes = minutes;
        self.persist(previous)
    }

    pub fn set_mirrors(&mut self, mirrors: &[String]) -> AppResult<Vec<String>> {
        let mut normalized: Vec<String> = Vec::new();
        for raw in mirrors {
            let prefix =
                crate::install::normalize_mirror_prefix(raw).map_err(AppError::conflict)?;
            if !normalized.iter().any(|item| item == &prefix) {
                normalized.push(prefix);
            }
        }
        if normalized.len() > crate::install::MAX_MIRRORS {
            return Err(AppError::conflict(format!(
                "自定义 CDN 镜像最多 {} 条",
                crate::install::MAX_MIRRORS
            )));
        }
        let previous = self.settings.clone();
        self.settings.mirrors = normalized.clone();
        self.persist(previous)?;
        Ok(normalized)
    }

    pub fn set_mirror_mode(&mut self, mode: crate::install::MirrorMode) -> AppResult<()> {
        let previous = self.settings.clone();
        self.settings.mirror_mode = mode;
        self.persist(previous)
    }

    pub fn summary(&self) -> SubscriptionSummary {
        let mut origin = None;
        if !self.settings.subscription_url.is_empty() {
            origin = Some(
                url::Url::parse(&self.settings.subscription_url)
                    .map(|parsed| parsed.origin().ascii_serialization())
                    .unwrap_or_else(|_| "已保存订阅".to_string()),
            );
        }
        SubscriptionSummary {
            configured: !self.settings.subscription_url.is_empty(),
            origin,
            updated_at: self.settings.updated_at.clone(),
            skipped: self.settings.skipped.clone(),
            subscriptions: self.settings.subscriptions.clone(),
        }
    }
}

pub fn lock_store(store: &Mutex<Store>) -> MutexGuard<'_, Store> {
    store
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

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

fn write_backup_file(source: &Path, backup: &Path, disk_bytes: &[u8]) -> AppResult<()> {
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

fn save_lock_json_owner_is_live(path: &Path, pid: u32, start: Option<&str>) -> bool {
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
struct SaveLock {
    path: PathBuf,
    owner: String,
}

impl SaveLock {
    fn acquire(target: &Path) -> AppResult<Self> {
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
        crate::store::remove_file_if_matches(&self.path, &self.owner);
    }
}

fn json_body<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn replace_settings_for_test(store: &mut Store, settings: Settings) -> AppResult<()> {
        let previous = store.settings().clone();
        let schedule_changed = subscription_schedule_changed(&previous, &settings);
        store.settings = settings;
        store.persist(previous.clone())?;
        if let Err(error) = store.reconcile_subscription_schedule(None, schedule_changed) {
            store.rollback_settings(previous);
            return Err(error);
        }
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn file_cas_rename_does_not_move_a_newer_file() {
        let dir =
            std::env::temp_dir().join(format!("vpn-cc-store-file-cas-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("创建临时目录");
        let path = dir.join("settings.json");
        let target = dir.join("settings.corrupt");
        fs::write(&path, "new-valid-settings\n").expect("写入新设置");
        assert!(!rename_file_if_matches(
            &path,
            &target,
            "old-corrupt-settings"
        ));
        assert!(!rename_file_if_matches(
            &path,
            &target,
            "new-valid-settings"
        ));
        assert_eq!(fs::read_to_string(&path).unwrap(), "new-valid-settings\n");
        assert!(!target.exists());
        assert!(rename_file_if_matches(
            &path,
            &target,
            "new-valid-settings\n"
        ));
        assert!(!path.exists());
        assert_eq!(fs::read_to_string(&target).unwrap(), "new-valid-settings\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn stale_lock_claim_never_replaces_a_new_lock() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-store-claim-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("创建临时目录");
        let path = dir.join("settings.json.lock");
        fs::write(&path, "new-owner").expect("写入新锁");
        assert!(!retire_stale_lock(&path, "old-owner"));
        assert_eq!(fs::read_to_string(&path).expect("读取新锁"), "new-owner");
        fs::write(&path, "old-owner").expect("写入旧锁");
        assert!(retire_stale_lock(&path, "old-owner"));
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn concurrent_stale_lock_claims_have_one_winner() {
        let dir =
            std::env::temp_dir().join(format!("vpn-cc-store-claim-race-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("创建临时目录");
        let path = dir.join("settings.json.lock");
        fs::write(&path, "stale").expect("写入旧锁");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let winners = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let path = path.clone();
                let barrier = barrier.clone();
                let winners = winners.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    if retire_stale_lock(&path, "stale") {
                        winners.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().expect("等待锁竞争线程");
        }
        assert_eq!(winners.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn stale_lock_retire_never_deletes_a_concurrently_created_live_lock() {
        let dir = std::env::temp_dir().join(format!(
            "vpn-cc-store-claim-live-race-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("创建临时目录");
        for round in 0..20 {
            let path = dir.join(format!("settings-{round}.json.lock"));
            fs::write(&path, "stale").expect("写入旧锁");
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(9));
            let mut handles = Vec::new();
            for _ in 0..8 {
                let path = path.clone();
                let barrier = barrier.clone();
                handles.push(std::thread::spawn(move || {
                    barrier.wait();
                    retire_stale_lock(&path, "stale");
                }));
            }
            let creator = {
                let path = path.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    for _ in 0..500 {
                        match fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .open(&path)
                        {
                            Ok(mut file) => {
                                use std::io::Write;
                                let _ = file.write_all(b"live-owner");
                                let _ = file.sync_all();
                                return true;
                            }
                            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                                let raw = fs::read_to_string(&path).unwrap_or_default();
                                if raw.trim() == "live-owner" {
                                    return true;
                                }
                                std::thread::sleep(std::time::Duration::from_millis(2));
                            }
                            Err(_) => return false,
                        }
                    }
                    false
                })
            };
            for handle in handles {
                handle.join().expect("等待回收线程");
            }
            assert!(
                creator.join().expect("等待新持有者"),
                "新持有者应成功创建锁"
            );
            assert_eq!(
                fs::read_to_string(&path).expect("读取新锁").trim(),
                "live-owner",
                "并发陈旧锁回收不得删除新创建的活锁"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn fresh_sentinel_lock_is_not_reclaimed_by_save_lock() {
        let dir =
            std::env::temp_dir().join(format!("vpn-cc-store-sentinel-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("创建临时目录");
        let target = dir.join("settings.json");
        fs::write(&target, "{}").expect("写入设置");
        let lock_path = dir.join("settings.json.lock");
        fs::write(&lock_path, "sentinel:1:2:3").expect("写入新鲜 sentinel");
        let error = SaveLock::acquire(&target).expect_err("新鲜 sentinel 应视为占用");
        assert!(error.message.contains("正被其他 vpn-cc 进程写入"));
        assert_eq!(
            fs::read_to_string(&lock_path).expect("读取锁文件"),
            "sentinel:1:2:3"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_lock_json_identity_prefers_matching_start() {
        let Some(process) = crate::daemon::test_support::spawn_unmanaged_process() else {
            return;
        };
        assert!(!crate::daemon::is_managed_process(process.pid));
        let dir =
            std::env::temp_dir().join(format!("vpn-cc-store-json-owner-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("创建临时目录");
        let target = dir.join("settings.json");
        let lock_path = dir.join("settings.json.lock");
        fs::write(&target, "{}").expect("写入设置");
        fs::write(&lock_path, "{}").expect("创建锁文件");
        assert!(save_lock_json_owner_is_live(
            &lock_path,
            process.pid,
            Some(&process.process_start)
        ));
        assert!(!save_lock_json_owner_is_live(
            &lock_path,
            process.pid,
            Some("previous-instance")
        ));
        assert!(!save_lock_json_owner_is_live(&lock_path, process.pid, None));
        assert!(save_lock_json_owner_is_live(
            &lock_path,
            std::process::id(),
            None
        ));

        let raw = serde_json::json!({
            "pid": process.pid,
            "processStart": process.process_start,
        })
        .to_string();
        fs::write(&lock_path, &raw).expect("写入非受管进程锁");
        let error = SaveLock::acquire(&target).expect_err("精确启动标识应拒绝第二实例");
        assert!(error.message.contains("正被其他 vpn-cc 进程写入"));
        assert_eq!(fs::read_to_string(&lock_path).expect("读取锁文件"), raw);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rules_accept_runtime_tags_for_reserved_node_names() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-store-rules-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("创建临时目录");
        let mut store = Store::load(None, Some(dir.as_path())).expect("加载设置");
        let mut settings = store.settings().clone();
        settings.proxies.push(Proxy {
            name: "DIRECT".to_string(),
            kind: "http".to_string(),
            server: "example.com".to_string(),
            port: 443,
            options: std::collections::BTreeMap::new(),
        });
        replace_settings_for_test(&mut store, settings).expect("保存节点");
        let rules = store
            .set_rules(&["MATCH,DIRECT (2)".to_string()])
            .expect("保存运行时节点出口");
        assert_eq!(rules, vec!["MATCH,DIRECT (2)".to_string()]);
        assert_eq!(store.settings().rules, rules);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rule_test_preserves_original_rule_and_returns_outbound_chain() {
        let dir = std::env::temp_dir().join(format!(
            "vpn-cc-store-rule-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("创建临时目录");
        let mut store = Store::load(None, Some(dir.as_path())).expect("加载设置");
        let mut settings = store.settings().clone();
        settings.core_type = CoreKind::Xray;
        settings.selected_node = "日本02".to_string();
        replace_settings_for_test(&mut store, settings).expect("保存设置");
        let raw = vec![
            "DOMAIN-SUFFIX,example.com,DIRECT".to_string(),
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".to_string(),
            "MATCH,PROXY".to_string(),
        ];

        let domain = store
            .test_rules(&raw, "api.example.com", &dir)
            .expect("域名测试");
        assert_eq!(
            domain.rule.as_deref(),
            Some("DOMAIN-SUFFIX,example.com,DIRECT")
        );
        assert_eq!(domain.outbound_mode.as_deref(), Some("DIRECT"));
        assert_eq!(domain.proxy_chain, vec!["直连".to_string()]);

        let ip = store
            .test_rules(&raw, "10.1.2.3", &dir)
            .expect("IP 规则测试");
        assert_eq!(
            ip.rule.as_deref(),
            Some("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve")
        );
        assert_eq!(ip.outbound_mode.as_deref(), Some("DIRECT"));

        let fallback = store
            .test_rules(&raw, "other.invalid", &dir)
            .expect("兜底规则测试");
        assert_eq!(fallback.rule.as_deref(), Some("MATCH,PROXY"));
        assert_eq!(fallback.outbound_mode.as_deref(), Some("PROXY"));
        assert_eq!(
            fallback.proxy_chain,
            vec!["日本02".to_string(), "PROXY".to_string()]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rule_test_explicit_node_target_uses_only_node_chain() {
        let dir = std::env::temp_dir().join(format!(
            "vpn-cc-store-rule-test-node-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("创建临时目录");
        let mut store = Store::load(None, Some(dir.as_path())).expect("加载设置");
        let mut settings = store.settings().clone();
        settings.core_type = CoreKind::Xray;
        settings.selected_node = "其他".to_string();
        for name in ["日本02", "其他"] {
            settings.proxies.push(Proxy {
                name: name.to_string(),
                kind: "http".to_string(),
                server: "example.com".to_string(),
                port: 443,
                options: std::collections::BTreeMap::new(),
            });
        }
        replace_settings_for_test(&mut store, settings).expect("保存节点");
        let raw = vec![
            "DOMAIN-SUFFIX,node.example,日本02".to_string(),
            "MATCH,PROXY".to_string(),
        ];
        let node = store
            .test_rules(&raw, "a.node.example", &dir)
            .expect("显式节点测试");
        assert_eq!(
            node.rule.as_deref(),
            Some("DOMAIN-SUFFIX,node.example,日本02")
        );
        assert_eq!(node.proxy_chain, vec!["日本02".to_string()]);
        let fallback = store
            .test_rules(&raw, "other.invalid", &dir)
            .expect("默认节点测试");
        assert_eq!(
            fallback.proxy_chain,
            vec!["其他".to_string(), "PROXY".to_string()]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rule_test_profile_unsupported_rule_returns_error() {
        let dir = std::env::temp_dir().join(format!(
            "vpn-cc-store-rule-test-profile-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("创建临时目录");
        let mut store = Store::load(None, Some(dir.as_path())).expect("加载设置");
        let mut settings = store.settings().clone();
        settings.core_type = CoreKind::Mihomo;
        let profile_yaml = "rules:\n  - DOMAIN-SUFFIX,example.com,DIRECT\n  - RULE-SET,ads,REJECT\n  - MATCH,PROXY\n";
        settings.profile_yaml = Some(profile_yaml.to_string());
        settings.rules = crate::config::profile::normalize_rules(
            &crate::config::profile::extract_rules(profile_yaml),
        )
        .expect("规范化 profile 规则");
        settings.rules_override = false;
        replace_settings_for_test(&mut store, settings).expect("保存 profile 配置");
        let raw = store.settings().rules.clone();
        let matched = store
            .test_rules(&raw, "a.example.com", &dir)
            .expect("命中前序规则");
        assert_eq!(
            matched.rule.as_deref(),
            Some("DOMAIN-SUFFIX,example.com,DIRECT")
        );
        let error = store
            .test_rules(&raw, "other.invalid", &dir)
            .expect_err("RULE-SET 应返回不支持提示");
        assert!(error.message.contains("分流测试"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rules_reject_nodes_unsupported_by_the_current_core() {
        let dir =
            std::env::temp_dir().join(format!("vpn-cc-store-rule-support-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("创建临时目录");
        let mut store = Store::load(None, Some(dir.as_path())).expect("加载设置");
        let mut settings = store.settings().clone();
        settings.core_type = CoreKind::SingBox;
        for (name, kind) in [("DIRECT", "unsupported"), ("REJECT", "http")] {
            settings.proxies.push(Proxy {
                name: name.to_string(),
                kind: kind.to_string(),
                server: "example.com".to_string(),
                port: 443,
                options: std::collections::BTreeMap::new(),
            });
        }
        replace_settings_for_test(&mut store, settings).expect("保存节点");
        let before = store.settings().rules.clone();
        let error = store
            .set_rules(&["MATCH,DIRECT (2)".to_string()])
            .expect_err("不支持节点出口应报错");
        assert!(error.message.contains("不支持"));
        assert_eq!(store.settings().rules, before);
        let rules = store
            .set_rules(&["MATCH,REJECT (2)".to_string()])
            .expect("受支持节点出口应保存");
        assert_eq!(rules, vec!["MATCH,REJECT (2)".to_string()]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn core_kind_change_rejects_rules_with_unsupported_nodes() {
        let dir =
            std::env::temp_dir().join(format!("vpn-cc-store-core-rules-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("创建临时目录");
        let mut store = Store::load(None, Some(dir.as_path())).expect("加载设置");
        let mut settings = store.settings().clone();
        settings.core_type = CoreKind::Mihomo;
        settings.proxies.push(Proxy {
            name: "DIRECT".to_string(),
            kind: "unsupported".to_string(),
            server: "example.com".to_string(),
            port: 443,
            options: std::collections::BTreeMap::new(),
        });
        replace_settings_for_test(&mut store, settings).expect("保存节点");
        store
            .set_rules(&["MATCH,DIRECT (2)".to_string()])
            .expect("Mihomo 保存节点规则");
        let before = fs::read(store.file_path()).expect("读取设置");
        let error = store
            .set_core_kind(CoreKind::Xray)
            .expect_err("Xray 不支持该节点时应拒绝切换");
        assert!(error.message.contains("无法切换核心"));
        assert_eq!(store.settings().core_type, CoreKind::Mihomo);
        assert_eq!(fs::read(store.file_path()).expect("读取设置"), before);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn subscription_update_rejects_removal_of_a_rule_target() {
        let dir =
            std::env::temp_dir().join(format!("vpn-cc-store-sub-rules-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("创建临时目录");
        let mut store = Store::load(None, Some(dir.as_path())).expect("加载设置");
        let mut settings = store.settings().clone();
        settings.subscription_url = "https://old.example/sub".to_string();
        settings.proxies.push(Proxy {
            name: "DIRECT".to_string(),
            kind: "http".to_string(),
            server: "example.com".to_string(),
            port: 443,
            options: std::collections::BTreeMap::new(),
        });
        replace_settings_for_test(&mut store, settings).expect("保存原订阅");
        store
            .set_rules(&["MATCH,DIRECT (2)".to_string()])
            .expect("保存节点规则");
        let before = fs::read(store.file_path()).expect("读取设置");
        let result = SubResult {
            proxies: Vec::new(),
            skipped: Vec::new(),
            source_type: "json".to_string(),
            profile_yaml: None,
            profile_rules: Vec::new(),
            traffic: None,
        };
        let error = store
            .set_subscription("https://new.example/sub", &result)
            .expect_err("移除规则目标节点后应拒绝订阅更新");
        assert!(error.message.contains("订阅更新失败"));
        assert_eq!(store.settings().subscription_url, "https://old.example/sub");
        assert_eq!(store.settings().proxies.len(), 1);
        assert_eq!(store.settings().rules, vec!["MATCH,DIRECT (2)".to_string()]);
        assert_eq!(fs::read(store.file_path()).expect("读取设置"), before);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn selected_node_rollback_does_not_overwrite_a_new_selection() {
        let dir =
            std::env::temp_dir().join(format!("vpn-cc-store-selection-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("创建临时目录");
        let mut store = Store::load(None, Some(dir.as_path())).expect("加载设置");
        store.set_selected_node("old").expect("保存原选择");
        store.set_selected_node("pending").expect("保存新选择");
        store.set_selected_node("concurrent").expect("保存并发选择");
        assert!(store
            .restore_selected_node_if_current("old", "pending")
            .is_err());
        assert_eq!(store.settings().selected_node, "concurrent");
        store
            .restore_selected_node_if_current("old", "concurrent")
            .expect("恢复当前选择");
        assert_eq!(store.settings().selected_node, "old");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_dns_survives_failed_mode_restart_without_rollback() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-store-pending-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("创建临时目录");
        let mut store = Store::load(None, Some(dir.as_path())).expect("加载设置");
        let pending = DnsOptions {
            enabled: true,
            domestic: vec!["223.5.5.5".to_string()],
            foreign: vec!["https://1.1.1.1/dns-query".to_string()],
        };
        store.set_dns(pending.clone()).expect("保存 pending DNS");
        store.set_proxy_mode(ProxyMode::Rule).expect("保存模式");
        let before = fs::read(store.file_path()).expect("读取设置");
        let failure = crate::core::MihomoCore::restart_failure(AppError::internal("启动失败"));
        assert!(failure.message.contains("设置已保留"));
        assert_eq!(fs::read(store.file_path()).expect("读取设置"), before);
        assert_eq!(store.settings().dns, pending);
        assert_eq!(store.settings().proxy_mode, ProxyMode::Rule);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn deleted_settings_clear_backup_protection_on_reload() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-store-reset-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("创建临时目录");
        let mut store = Store::load(None, Some(dir.as_path())).expect("加载设置");
        store
            .backup_protected
            .store(true, std::sync::atomic::Ordering::SeqCst);
        fs::write(store.file_path(), "replacement").expect("替换设置");
        store.reload().expect("重新读取设置");
        assert!(!store
            .backup_protected
            .load(std::sync::atomic::Ordering::SeqCst));
        store
            .backup_protected
            .store(true, std::sync::atomic::Ordering::SeqCst);
        fs::remove_file(store.file_path()).expect("删除设置");
        store.reload().expect("重新读取缺失设置");
        assert!(!store
            .backup_protected
            .load(std::sync::atomic::Ordering::SeqCst));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn protected_corrupt_settings_are_not_overwritten() {
        let dir =
            std::env::temp_dir().join(format!("vpn-cc-store-protected-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("创建临时目录");
        let mut store = Store::load(None, Some(dir.as_path())).expect("加载设置");
        store.save().expect("保存初始设置");
        let before = fs::read(store.file_path()).expect("读取设置");
        store
            .backup_protected
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(store.set_mixed_port(12345).is_err());
        assert_eq!(fs::read(store.file_path()).expect("读取设置"), before);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_permanent_settings_deletion_after_two_reads() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-store-missing-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("创建临时目录");
        let store = Store::load(None, Some(dir.as_path())).expect("加载设置");
        store.save().expect("保存初始设置");
        fs::remove_file(store.file_path()).expect("删除设置");
        assert!(!store.needs_reload());
        assert!(store.needs_reload());
        let _ = fs::remove_dir_all(&dir);
    }
}
