use chrono::{Local, TimeZone};
use serde::{Deserialize, Serialize};

const USERINFO_SUFFIX: &str = "subscription-userinfo";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionTraffic {
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
    #[serde(default)]
    pub total: u64,
    #[serde(default)]
    pub expire: Option<u64>,
    #[serde(default)]
    pub fetched_at: Option<String>,
}

impl SubscriptionTraffic {
    pub fn used_bytes(&self) -> u64 {
        self.upload.saturating_add(self.download)
    }

    pub fn is_unlimited(&self) -> bool {
        self.total == 0
    }

    pub fn remaining_bytes(&self) -> Option<u64> {
        if self.is_unlimited() {
            None
        } else {
            Some(self.total.saturating_sub(self.used_bytes()))
        }
    }

    pub fn usage_percent(&self) -> Option<f64> {
        if self.total == 0 {
            return None;
        }
        let percent = self.used_bytes() as f64 / self.total as f64 * 100.0;
        Some((percent * 10.0).round() / 10.0)
    }

    fn expire_datetime(&self) -> Option<chrono::DateTime<Local>> {
        let seconds = self.expire?;
        let seconds = i64::try_from(seconds).ok()?;
        Local.timestamp_opt(seconds, 0).single()
    }

    pub fn expire_at_datetime(&self) -> Option<String> {
        self.expire_datetime()
            .map(|value| value.format("%Y-%m-%d %H:%M").to_string())
    }

    pub fn expire_at_iso(&self) -> Option<String> {
        self.expire_datetime()
            .map(|value| value.format("%Y-%m-%dT%H:%M:%S%:z").to_string())
    }

    pub fn expire_at_date(&self) -> Option<String> {
        self.expire_datetime()
            .map(|value| value.format("%Y-%m-%d").to_string())
    }

    pub fn is_expired(&self) -> bool {
        self.expire
            .is_some_and(|expire| expire <= current_unix_seconds())
    }

    pub fn days_left(&self) -> Option<i64> {
        let expire = self.expire?;
        let now = current_unix_seconds();
        if expire <= now {
            Some(0)
        } else {
            Some(((expire - now) as i64 + 86_399) / 86_400)
        }
    }
}

fn current_unix_seconds() -> u64 {
    let now = Local::now().timestamp();
    if now <= 0 {
        0
    } else {
        now as u64
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 7] = ["B", "KB", "MB", "GB", "TB", "PB", "EB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut size = bytes as f64;
    let mut index = 0usize;
    while size >= 1024.0 && index < UNITS.len() - 1 {
        size /= 1024.0;
        index += 1;
    }
    let digits = if size >= 100.0 {
        0
    } else if size >= 10.0 {
        1
    } else {
        2
    };
    format!("{:.*} {}", digits, size, UNITS[index])
}

pub fn format_remaining(traffic: Option<&SubscriptionTraffic>) -> String {
    let Some(traffic) = traffic else {
        return "—".to_string();
    };
    match traffic.remaining_bytes() {
        None => "不限".to_string(),
        Some(remaining) => format_bytes(remaining),
    }
}

pub fn format_expire(traffic: Option<&SubscriptionTraffic>) -> String {
    let Some(traffic) = traffic else {
        return "—".to_string();
    };
    let Some(expire) = traffic.expire else {
        return "永不过期".to_string();
    };
    traffic
        .expire_at_date()
        .unwrap_or_else(|| format!("{expire}"))
}

pub fn format_expire_detail(traffic: Option<&SubscriptionTraffic>) -> String {
    let Some(traffic) = traffic else {
        return "—".to_string();
    };
    let Some(_expire) = traffic.expire else {
        return "永不过期".to_string();
    };
    let Some(datetime) = traffic.expire_at_datetime() else {
        return "—".to_string();
    };
    if traffic.is_expired() {
        format!("{datetime}（已过期）")
    } else {
        let days = traffic.days_left().unwrap_or(0);
        format!("{datetime}（剩余 {days} 天）")
    }
}

pub fn format_traffic_summary(traffic: Option<&SubscriptionTraffic>) -> String {
    match traffic {
        Some(traffic) => format!(
            "剩余流量 {}，到期 {}",
            format_remaining(Some(traffic)),
            format_expire(Some(traffic))
        ),
        None => "未获取流量信息".to_string(),
    }
}

pub fn refresh_traffic_note(
    updated: Option<&SubscriptionTraffic>,
    existing: Option<&SubscriptionTraffic>,
) -> String {
    if let Some(traffic) = updated {
        format!("，{}", format_traffic_summary(Some(traffic)))
    } else if existing.is_some() {
        "，服务端未下发流量信息，已保留上次数据".to_string()
    } else {
        "，服务端未下发流量信息".to_string()
    }
}

pub fn from_headers(
    headers: &reqwest::header::HeaderMap,
    fetched_at: String,
) -> Option<SubscriptionTraffic> {
    let mut explicit = Vec::new();
    let mut meta = Vec::new();
    for (name, value) in headers.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if lower == USERINFO_SUFFIX {
            explicit.push(value);
        } else if lower.ends_with(&format!("-{USERINFO_SUFFIX}")) {
            meta.push(value);
        }
    }
    for value in explicit.into_iter().chain(meta) {
        let Ok(text) = value.to_str() else {
            continue;
        };
        if let Some(traffic) = parse_header_value(text, fetched_at.clone()) {
            return Some(traffic);
        }
    }
    None
}

fn parse_header_value(value: &str, fetched_at: String) -> Option<SubscriptionTraffic> {
    let mut fields = RawFields::default();
    for segment in value.split([';', ',', '\r', '\n']) {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        if segment.contains('=') {
            apply_pair(&mut fields, segment);
        } else {
            for token in segment.split_whitespace() {
                if token.contains('=') {
                    apply_pair(&mut fields, token);
                }
            }
        }
    }
    if !fields.recognized {
        return None;
    }
    Some(SubscriptionTraffic {
        upload: fields.upload.unwrap_or(0),
        download: fields.download.unwrap_or(0),
        total: fields.total.unwrap_or(0),
        expire: fields.expire_raw.and_then(normalize_expire),
        fetched_at: Some(fetched_at),
    })
}

#[derive(Default)]
struct RawFields {
    upload: Option<u64>,
    download: Option<u64>,
    total: Option<u64>,
    expire_raw: Option<u64>,
    recognized: bool,
}

fn apply_pair(fields: &mut RawFields, segment: &str) {
    let Some((key, raw_value)) = segment.split_once('=') else {
        return;
    };
    let key = key.trim().to_ascii_lowercase().replace('_', "-");
    let raw_value = raw_value.trim().trim_matches('"').trim_matches('\'').trim();
    if raw_value.is_empty() {
        return;
    }
    match key.as_str() {
        "upload" | "up" | "uploaded" => {
            if let Some(value) = parse_uint(raw_value) {
                fields.upload = Some(value);
                fields.recognized = true;
            }
        }
        "download" | "down" | "downloaded" => {
            if let Some(value) = parse_uint(raw_value) {
                fields.download = Some(value);
                fields.recognized = true;
            }
        }
        "total" | "totl" | "quota" | "traffic" => {
            if matches!(
                raw_value.to_ascii_lowercase().as_str(),
                "-1" | "unlimited"
            ) {
                fields.total = Some(0);
                fields.recognized = true;
            } else if let Some(value) = parse_uint(raw_value) {
                fields.total = Some(value);
                fields.recognized = true;
            }
        }
        "expire" | "expires" | "expiry" | "expire-at" => {
            let lower = raw_value.to_ascii_lowercase();
            let negative = raw_value.starts_with('-');
            if negative || matches!(lower.as_str(), "never" | "unlimited") {
                fields.expire_raw = Some(0);
                fields.recognized = true;
            } else if let Some(value) = parse_uint(raw_value) {
                fields.expire_raw = Some(value);
                fields.recognized = true;
            }
        }
        _ => {}
    }
}

fn parse_uint(raw: &str) -> Option<u64> {
    let text = raw.trim().trim_matches('"').trim_matches('\'').trim();
    if text.is_empty() {
        return None;
    }
    if let Ok(value) = text.parse::<u64>() {
        return Some(value);
    }
    if let Ok(value) = text.parse::<u128>() {
        return Some(value.min(u64::MAX as u128) as u64);
    }
    if let Ok(value) = text.parse::<f64>() {
        if value.is_finite() && value >= 0.0 {
            let clamped = if value >= u64::MAX as f64 {
                u64::MAX
            } else {
                value as u64
            };
            return Some(clamped);
        }
    }
    None
}

fn normalize_expire(raw: u64) -> Option<u64> {
    if raw == 0 {
        return None;
    }
    let seconds = if raw > 100_000_000_000_000 {
        raw / 1_000_000
    } else if raw > 100_000_000_000 {
        raw / 1_000
    } else {
        raw
    };
    (seconds > 0).then_some(seconds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

    fn headers(name: &str, value: &str) -> HeaderMap {
        let mut map = HeaderMap::new();
        map.insert(
            HeaderName::from_bytes(name.as_bytes()).expect("头名称"),
            HeaderValue::from_bytes(value.as_bytes()).expect("头值"),
        );
        map
    }

    #[test]
    fn parses_standard_userinfo_header() {
        let map = headers(
            "Subscription-Userinfo",
            "upload=1234; download=5678; total=1024000; expire=2218532293",
        );
        let traffic =
            from_headers(&map, "2026-12-27T10:00:00.000+08:00".to_string()).expect("解析流量");
        assert_eq!(traffic.upload, 1234);
        assert_eq!(traffic.download, 5678);
        assert_eq!(traffic.total, 1_024_000);
        assert_eq!(traffic.expire, Some(2_218_532_293));
        assert_eq!(traffic.used_bytes(), 6912);
        assert_eq!(traffic.remaining_bytes(), Some(1_017_088));
        assert_eq!(
            traffic.fetched_at.as_deref(),
            Some("2026-12-27T10:00:00.000+08:00")
        );
    }

    #[test]
    fn treats_missing_or_zero_expire_as_never_expiring() {
        let map = headers("subscription-userinfo", "upload=1; download=2; total=0");
        let traffic = from_headers(&map, "now".to_string()).expect("解析流量");
        assert_eq!(traffic.expire, None);
        assert!(traffic.is_unlimited());
        assert_eq!(traffic.remaining_bytes(), None);
        assert_eq!(format_remaining(Some(&traffic)), "不限");
        assert_eq!(format_expire(Some(&traffic)), "永不过期");
        assert_eq!(format_expire_detail(Some(&traffic)), "永不过期");

        let map = headers(
            "subscription-userinfo",
            "upload=1; download=2; total=100; expire=0",
        );
        let traffic = from_headers(&map, "now".to_string()).expect("解析流量");
        assert_eq!(traffic.expire, None);
        assert!(!traffic.is_unlimited());
        assert_eq!(traffic.remaining_bytes(), Some(97));
    }

    #[test]
    fn tolerates_typos_separators_and_quoting() {
        let map = headers(
            "subscription-userinfo",
            " upload = \"10\" ; totl=1000, download='20'; expire=-1 ",
        );
        let traffic = from_headers(&map, "now".to_string()).expect("解析流量");
        assert_eq!(traffic.upload, 10);
        assert_eq!(traffic.download, 20);
        assert_eq!(traffic.total, 1000);
        assert_eq!(traffic.expire, None);
    }

    #[test]
    fn accepts_object_storage_metadata_prefixes() {
        let map = headers(
            "x-oss-meta-subscription-userinfo",
            "upload=5; download=6; total=100; expire=2218532293",
        );
        let traffic = from_headers(&map, "now".to_string()).expect("解析流量");
        assert_eq!(traffic.upload, 5);
        assert_eq!(traffic.download, 6);

        let mut map = headers("subscription-userinfo", "invalid");
        map.insert(
            HeaderName::from_bytes(b"x-amz-meta-subscription-userinfo").unwrap(),
            HeaderValue::from_static("upload=7; download=8; total=20"),
        );
        let traffic = from_headers(&map, "now".to_string()).expect("回退 meta 头");
        assert_eq!(traffic.upload, 7);
        assert_eq!(traffic.total, 20);
    }

    #[test]
    fn normalizes_expire_milliseconds_and_microseconds() {
        let map = headers(
            "subscription-userinfo",
            "upload=1; total=100; expire=1700000000000",
        );
        let traffic = from_headers(&map, "now".to_string()).expect("解析毫秒到期");
        assert_eq!(traffic.expire, Some(1_700_000_000));

        let map = headers(
            "subscription-userinfo",
            "upload=1; total=100; expire=1700000000000000",
        );
        let traffic = from_headers(&map, "now".to_string()).expect("解析微秒到期");
        assert_eq!(traffic.expire, Some(1_700_000_000));
    }

    #[test]
    fn ignores_empty_or_unknown_headers() {
        let map = headers("subscription-userinfo", "   ");
        assert!(from_headers(&map, "now".to_string()).is_none());
        let map = headers("subscription-userinfo", "foo=bar");
        assert!(from_headers(&map, "now".to_string()).is_none());
        let map = HeaderMap::new();
        assert!(from_headers(&map, "now".to_string()).is_none());
    }

    #[test]
    fn formats_remaining_and_expiry() {
        let traffic = SubscriptionTraffic {
            upload: 1024,
            download: 2048,
            total: 1024 * 1024,
            expire: Some(2_218_532_293),
            fetched_at: None,
        };
        assert_eq!(format_remaining(Some(&traffic)), "1021 KB");
        assert_eq!(format_expire(None), "—");
        assert_eq!(format_expire_detail(None), "—");
        assert_eq!(format_remaining(None), "—");
    }

    #[test]
    fn reports_expired_and_unlimited_states() {
        let traffic = SubscriptionTraffic {
            upload: 2,
            download: 3,
            total: 1,
            expire: Some(1),
            fetched_at: None,
        };
        assert_eq!(traffic.remaining_bytes(), Some(0));
        assert_eq!(traffic.usage_percent(), Some(500.0));
        assert!(traffic.is_expired());
        assert_eq!(traffic.days_left(), Some(0));
        assert!(format_expire_detail(Some(&traffic)).contains("已过期"));
    }
}
