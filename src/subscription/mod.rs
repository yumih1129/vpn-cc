pub mod id;
pub mod parser;
pub mod userinfo;

pub use crate::runtime::schedule::subscription as schedule;
pub use parser::{links, yaml};

use std::time::Duration;

use base64::Engine;
use futures_util::StreamExt;

use crate::config::{Proxy, SkippedNode};
use crate::error::{AppError, AppResult};
use crate::redact::redact;
use crate::subscription::userinfo::SubscriptionTraffic;

pub const MAX_SUBSCRIPTION_BYTES: usize = 5 * 1024 * 1024;
pub const MAX_NODES: usize = 2000;
pub const MAX_SKIPPED_NODES: usize = 100;
const MAX_REASON_CHARS: usize = 256;
const RESERVED_NAMES: [&str; 7] = [
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PROXY",
    "GLOBAL",
    "COMPATIBLE",
    "API",
];
const FETCH_TIMEOUT_SECONDS: u64 = 15;
const SUBSCRIPTION_USER_AGENT: &str = "clash-verge/v2.0.0";
const SUBSCRIPTION_REFRESH_CONCURRENCY: usize = 4;

#[derive(Clone, Debug)]
pub struct SubResult {
    pub proxies: Vec<Proxy>,
    pub skipped: Vec<SkippedNode>,
    pub source_type: String,
    pub profile_yaml: Option<String>,
    pub profile_rules: Vec<String>,
    pub traffic: Option<SubscriptionTraffic>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Ipv4Cidr {
    network: u32,
    prefix: u32,
}

impl Ipv4Cidr {
    fn parse(raw: &str) -> Option<Self> {
        let (ip, prefix) = raw.trim().split_once('/')?;
        let address = ip.trim().parse::<std::net::Ipv4Addr>().ok()?;
        let prefix = prefix.trim().parse::<u32>().ok()?;
        if prefix > 32 {
            return None;
        }
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        Some(Self {
            network: u32::from(address) & mask,
            prefix,
        })
    }

    fn contains(self, address: std::net::Ipv4Addr) -> bool {
        let mask = if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix)
        };
        (u32::from(address) & mask) == self.network
    }
}

#[derive(Clone, Debug, Default)]
pub struct SubscriptionFetchPolicy {
    pub proxy_port: Option<u16>,
    fake_ip_ranges: Vec<Ipv4Cidr>,
}

impl SubscriptionFetchPolicy {
    pub fn new(proxy_port: Option<u16>) -> Self {
        Self {
            proxy_port,
            fake_ip_ranges: Vec::new(),
        }
    }

    pub fn for_core(
        core: &std::sync::Arc<crate::core::MihomoCore>,
        store: &std::sync::Arc<std::sync::Mutex<crate::store::Store>>,
    ) -> Self {
        let status = core.status();
        let running = core.is_running();
        let proxy_port = running.then(|| status.mixed_port);
        let fake_ip_ranges = if running
            && status.capture_mode == crate::config::CaptureMode::Tun
            && core.core_kind() == crate::core::CoreKind::Mihomo
        {
            let guard = crate::store::lock_store(store);
            fake_ip_ranges_from_profile(guard.settings().profile_yaml.as_deref())
        } else {
            Vec::new()
        };
        Self {
            proxy_port,
            fake_ip_ranges,
        }
    }
}

fn fake_ip_ranges_from_profile(profile_yaml: Option<&str>) -> Vec<Ipv4Cidr> {
    let Some(yaml) = profile_yaml else {
        return Vec::new();
    };
    let Ok(root) = serde_yaml::from_str::<serde_yaml::Value>(yaml) else {
        return Vec::new();
    };
    let Some(dns) = root
        .as_mapping()
        .and_then(|mapping| mapping.get(serde_yaml::Value::String("dns".to_string())))
        .and_then(serde_yaml::Value::as_mapping)
    else {
        return Vec::new();
    };
    let mode = dns
        .get(serde_yaml::Value::String("enhanced-mode".to_string()))
        .and_then(serde_yaml::Value::as_str);
    if !mode.is_some_and(|value| value.eq_ignore_ascii_case("fake-ip")) {
        return Vec::new();
    }
    let range = dns
        .get(serde_yaml::Value::String("fake-ip-range".to_string()))
        .and_then(serde_yaml::Value::as_str)
        .unwrap_or("198.18.0.1/16");
    Ipv4Cidr::parse(range).into_iter().collect()
}

fn is_blocked_resolved_ip(ip: std::net::IpAddr, fake_ip_ranges: &[Ipv4Cidr]) -> bool {
    if let std::net::IpAddr::V4(v4) = ip {
        if fake_ip_ranges.iter().any(|range| range.contains(v4)) {
            return false;
        }
    }
    is_blocked_ip(ip)
}

pub(crate) fn sanitize_reason(reason: &str) -> String {
    let cleaned: String = reason
        .chars()
        .map(|ch| {
            if ch.is_control() {
                if matches!(ch, '\n' | '\r' | '\t') {
                    ' '
                } else {
                    '?'
                }
            } else {
                ch
            }
        })
        .collect();
    if cleaned.chars().count() <= MAX_REASON_CHARS {
        cleaned
    } else {
        let mut shortened: String = cleaned.chars().take(MAX_REASON_CHARS - 1).collect();
        shortened.push('…');
        shortened
    }
}

pub fn decode_base64(value: &str) -> Option<String> {
    let normalized: String = value
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .map(|ch| match ch {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    if normalized.is_empty()
        || !normalized
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '+' || ch == '/' || ch == '=')
    {
        return None;
    }
    let trimmed = normalized.trim_end_matches('=');
    let padding = (4 - trimmed.len() % 4) % 4;
    let mut padded = String::with_capacity(trimmed.len() + padding);
    padded.push_str(trimmed);
    for _ in 0..padding {
        padded.push('=');
    }
    base64::engine::general_purpose::STANDARD
        .decode(padded.as_bytes())
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
}

pub fn decode_percent(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut output: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let high = (bytes[index + 1] as char).to_digit(16);
            let low = (bytes[index + 2] as char).to_digit(16);
            if let (Some(high), Some(low)) = (high, low) {
                output.push((high * 16 + low) as u8);
                index += 3;
                continue;
            }
        }
        output.push(bytes[index]);
        index += 1;
    }
    String::from_utf8(output).unwrap_or_else(|_| value.to_string())
}

fn normalized_profile_yaml(yaml: &str, proxies: &[Proxy], skipped: &[SkippedNode]) -> String {
    let raw = crate::config::profile::raw_proxy_names(yaml);
    if raw.is_empty() {
        return yaml.to_string();
    }
    let skipped_indexes: std::collections::HashSet<usize> = skipped
        .iter()
        .filter_map(|item| item.index.checked_sub(1))
        .filter(|index| *index < raw.len())
        .collect();
    let mut renames = std::collections::HashMap::new();
    let mut proxies_iter = proxies.iter();
    for (index, raw_name) in raw.iter().enumerate() {
        if skipped_indexes.contains(&index) {
            continue;
        }
        let Some(proxy) = proxies_iter.next() else {
            break;
        };
        if raw_name != &proxy.name {
            renames.insert(raw_name.clone(), proxy.name.clone());
        }
    }
    crate::config::profile::normalize_yaml_with_map(yaml, &renames)
}

pub fn unique_names(proxies: &mut [Proxy]) {
    let reserved: std::collections::HashSet<String> = RESERVED_NAMES
        .iter()
        .map(|name| name.to_ascii_uppercase())
        .collect();
    let mut used = reserved.clone();
    for proxy in proxies.iter_mut() {
        let base = proxy.name.trim().to_string();
        let mut candidate: String = base.chars().take(128).collect();
        let mut suffix = 2usize;
        while used.contains(&candidate.to_ascii_uppercase()) {
            let marker = format!(" ({suffix})");
            let keep = 128usize.saturating_sub(marker.chars().count());
            let shortened: String = base.chars().take(keep).collect();
            candidate = format!("{shortened}{marker}");
            suffix += 1;
        }
        proxy.name = candidate.clone();
        used.insert(candidate.to_ascii_uppercase());
    }
}

fn truncate_nodes(proxies: &mut Vec<Proxy>, skipped: &mut Vec<SkippedNode>) {
    if proxies.len() <= MAX_NODES {
        return;
    }
    let dropped = proxies.len() - MAX_NODES;
    proxies.truncate(MAX_NODES);
    let reason = format!("节点数量超过 {MAX_NODES} 上限，其余 {dropped} 个已忽略");
    if skipped.len() < MAX_SKIPPED_NODES {
        skipped.push(SkippedNode {
            index: MAX_NODES + 1,
            reason,
        });
    } else if let Some(last) = skipped.last_mut() {
        last.reason = reason;
    }
}

pub fn parse_subscription(content: &str) -> AppResult<SubResult> {
    if content.len() > MAX_SUBSCRIPTION_BYTES {
        return Err(AppError::new("订阅文件超过 5 MB 限制", 413));
    }
    let text = content.trim_start_matches('\u{feff}').trim();
    if text.is_empty() {
        return Err(AppError::unprocessable("订阅内容为空"));
    }
    let mut skipped: Vec<SkippedNode> = Vec::new();

    if let Some(mut proxies) = yaml::parse_yaml_subscription(text, &mut skipped)? {
        truncate_nodes(&mut proxies, &mut skipped);
        unique_names(&mut proxies);
        if proxies.is_empty() {
            return Err(AppError::unprocessable("订阅中没有可用节点"));
        }
        let profile_yaml = normalized_profile_yaml(text, &proxies, &skipped);
        return Ok(SubResult {
            proxies,
            skipped: sanitize_skipped(skipped),
            source_type: "yaml".to_string(),
            profile_rules: crate::config::profile::extract_rules(&profile_yaml),
            profile_yaml: Some(profile_yaml),
            traffic: None,
        });
    }

    let decoded = if text.contains("://") {
        text.to_string()
    } else {
        decode_base64(text).unwrap_or_default()
    };
    if decoded.len() > MAX_SUBSCRIPTION_BYTES {
        return Err(AppError::new("订阅文件超过 5 MB 限制", 413));
    }
    if decoded != text {
        if let Some(mut proxies) = yaml::parse_yaml_subscription(&decoded, &mut skipped)? {
            truncate_nodes(&mut proxies, &mut skipped);
            unique_names(&mut proxies);
            if proxies.is_empty() {
                return Err(AppError::unprocessable("订阅中没有可用节点"));
            }
            let profile_yaml = normalized_profile_yaml(&decoded, &proxies, &skipped);
            return Ok(SubResult {
                proxies,
                skipped: sanitize_skipped(skipped),
                source_type: "yaml".to_string(),
                profile_rules: crate::config::profile::extract_rules(&profile_yaml),
                profile_yaml: Some(profile_yaml),
                traffic: None,
            });
        }
    }
    let mut proxies: Vec<Proxy> = Vec::new();
    let mut skipped_count = 0usize;
    let mut processed = 0usize;
    for (index, line) in decoded
        .lines()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .enumerate()
    {
        if proxies.len() >= MAX_NODES || processed >= MAX_NODES + MAX_SKIPPED_NODES {
            push_link_limit_summary(&mut skipped);
            break;
        }
        processed += 1;
        match links::parse_share_link(line) {
            Ok(proxy) => proxies.push(proxy),
            Err(error) => {
                skipped_count += 1;
                if skipped.len() + 1 < MAX_SKIPPED_NODES {
                    skipped.push(SkippedNode {
                        index: index + 1,
                        reason: sanitize_reason(&error.message),
                    });
                } else {
                    update_link_skipped_summary(&mut skipped, skipped_count, index + 1);
                }
            }
        }
    }
    if proxies.is_empty() {
        let message = match skipped.first() {
            Some(first) => format!("没有可导入的节点：{}", first.reason),
            None => "无法识别订阅格式".to_string(),
        };
        return Err(AppError::unprocessable(sanitize_reason(&message)));
    }
    truncate_nodes(&mut proxies, &mut skipped);
    unique_names(&mut proxies);
    Ok(SubResult {
        proxies,
        skipped: sanitize_skipped(skipped),
        source_type: "links".to_string(),
        profile_yaml: None,
        profile_rules: Vec::new(),
        traffic: None,
    })
}

fn sanitize_skipped(mut skipped: Vec<SkippedNode>) -> Vec<SkippedNode> {
    skipped.truncate(MAX_SKIPPED_NODES);
    for item in &mut skipped {
        item.reason = sanitize_reason(&item.reason);
    }
    skipped
}

fn update_link_skipped_summary(skipped: &mut Vec<SkippedNode>, count: usize, index: usize) {
    let omitted = count.saturating_sub(MAX_SKIPPED_NODES - 1);
    let reason = sanitize_reason(&format!("其余 {omitted} 个无效节点已忽略"));
    if skipped.len() < MAX_SKIPPED_NODES {
        skipped.push(SkippedNode { index, reason });
    } else if let Some(last) = skipped.last_mut() {
        last.reason = reason;
    }
}

fn push_link_limit_summary(skipped: &mut Vec<SkippedNode>) {
    let reason = "订阅解析数量达到上限，其余节点已忽略";
    if skipped.len() < MAX_SKIPPED_NODES {
        skipped.push(SkippedNode {
            index: skipped.len() + 1,
            reason: sanitize_reason(reason),
        });
    } else if let Some(last) = skipped.last_mut() {
        last.reason = sanitize_reason(reason);
    }
}

fn is_blocked_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let octets = v4.octets();
            let shared = octets[0] == 100 && (64..=127).contains(&octets[1]);
            let this_network = octets[0] == 0;
            let ietf = octets[0] == 192 && octets[1] == 0 && octets[2] == 0;
            let doc1 = octets[0] == 192 && octets[1] == 0 && octets[2] == 2;
            let benchmarking = octets[0] == 198 && (octets[1] == 18 || octets[1] == 19);
            let doc2 = octets[0] == 198 && octets[1] == 51 && octets[2] == 100;
            let doc3 = octets[0] == 203 && octets[1] == 0 && octets[2] == 113;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || shared
                || this_network
                || ietf
                || doc1
                || benchmarking
                || doc2
                || doc3
                || octets[0] >= 224
        }
        std::net::IpAddr::V6(v6) => {
            let segments = v6.segments();
            let multicast = (segments[0] & 0xff00) == 0xff00;
            let site_local = (segments[0] & 0xffc0) == 0xfec0;
            let doc = segments[0] == 0x2001 && segments[1] == 0x0db8;
            let embedded_last = std::net::Ipv4Addr::new(
                (segments[6] >> 8) as u8,
                segments[6] as u8,
                (segments[7] >> 8) as u8,
                segments[7] as u8,
            );
            let nat64_well_known = segments[0] == 0x64
                && segments[1] == 0xff9b
                && segments[2..6] == [0, 0, 0, 0]
                && is_blocked_ip(std::net::IpAddr::V4(embedded_last));
            let nat64_local_use = segments[0] == 0x64
                && segments[1] == 0xff9b
                && segments[2] == 1
                && is_blocked_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                    (segments[3] >> 8) as u8,
                    segments[3] as u8,
                    (segments[4] & 0xff) as u8,
                    (segments[5] >> 8) as u8,
                )));
            let ipv4_from_pair = |high: u16, low: u16| {
                std::net::Ipv4Addr::new((high >> 8) as u8, high as u8, (low >> 8) as u8, low as u8)
            };
            let six_to_four = segments[0] == 0x2002
                && is_blocked_ip(std::net::IpAddr::V4(ipv4_from_pair(
                    segments[1],
                    segments[2],
                )));
            let teredo = segments[0] == 0x2001 && segments[1] == 0 && {
                let server = ipv4_from_pair(segments[2], segments[3]);
                let obfuscated = ((segments[6] as u32) << 16) | segments[7] as u32;
                let client = std::net::Ipv4Addr::from(!obfuscated);
                is_blocked_ip(std::net::IpAddr::V4(server))
                    || is_blocked_ip(std::net::IpAddr::V4(client))
            };
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || multicast
                || site_local
                || doc
                || nat64_well_known
                || nat64_local_use
                || six_to_four
                || teredo
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| is_blocked_ip(std::net::IpAddr::V4(mapped)))
                || (segments[..6].iter().all(|segment| *segment == 0)
                    && is_blocked_ip(std::net::IpAddr::V4(embedded_last)))
        }
    }
}

async fn resolve_public_host(
    parsed: &url::Url,
    fake_ip_ranges: &[Ipv4Cidr],
) -> AppResult<Vec<std::net::SocketAddr>> {
    let Some(host) = parsed.host_str() else {
        return Err(AppError::bad_request("订阅地址缺少主机名"));
    };
    let Some(port) = parsed.port_or_known_default() else {
        return Err(AppError::bad_request("订阅地址缺少端口"));
    };
    let stripped = host.trim_matches(['[', ']']);
    if let Ok(ip) = stripped.parse::<std::net::IpAddr>() {
        if !cfg!(test) && is_blocked_ip(ip) {
            return Err(AppError::bad_request("订阅地址不能指向本机或内网地址"));
        }
        return Ok(vec![std::net::SocketAddr::new(ip, port)]);
    }
    if cfg!(test) {
        return Ok(Vec::new());
    }
    let lookup = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((host, port)),
    )
    .await;
    let addrs: Vec<std::net::SocketAddr> = match lookup {
        Ok(Ok(addrs)) => addrs.collect(),
        _ => return Err(AppError::bad_gateway("订阅地址域名解析失败或超时")),
    };
    if addrs.is_empty() {
        return Err(AppError::bad_gateway("订阅地址域名解析失败或超时"));
    }
    if addrs
        .iter()
        .any(|addr| is_blocked_resolved_ip(addr.ip(), fake_ip_ranges))
    {
        return Err(AppError::bad_request("订阅地址解析到本机或内网地址"));
    }
    Ok(addrs)
}

fn subscription_client(
    proxy_port: Option<u16>,
    pinned_host: Option<&str>,
    addrs: &[std::net::SocketAddr],
) -> AppResult<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(FETCH_TIMEOUT_SECONDS));
    if let Some(port) = proxy_port {
        let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).map_err(|error| {
            AppError::internal(sanitize_reason(&redact(&format!(
                "无法创建订阅代理：{}",
                error.without_url()
            ))))
        })?;
        builder = builder.proxy(proxy);
    } else if let Some(host) = pinned_host {
        if !addrs.is_empty() {
            builder = builder.resolve_to_addrs(host, addrs);
        }
    }
    builder.build().map_err(|error| {
        AppError::internal(sanitize_reason(&redact(&format!(
            "无法创建订阅请求：{}",
            error.without_url()
        ))))
    })
}

fn proxy_fallback_allowed(parsed: &url::Url) -> bool {
    parsed
        .host_str()
        .and_then(|host| {
            host.trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .ok()
        })
        .is_some()
}

async fn fetch_response(
    proxy_port: Option<u16>,
    fake_ip_ranges: &[Ipv4Cidr],
    mut parsed: url::Url,
) -> AppResult<reqwest::Response> {
    if proxy_port.is_some() && !proxy_fallback_allowed(&parsed) {
        return Err(AppError::bad_request(
            "域名订阅无法在代理回退中验证最终解析地址，已禁止自动代理回退",
        ));
    }
    let mut hops = 0usize;
    let response = loop {
        if proxy_port.is_some() && !proxy_fallback_allowed(&parsed) {
            return Err(AppError::bad_request(
                "代理回退重定向目标必须为公网 IP 字面量",
            ));
        }
        let addrs = resolve_public_host(&parsed, fake_ip_ranges).await?;
        let stripped = parsed.host_str().unwrap_or("").trim_matches(['[', ']']);
        let is_ip = stripped.parse::<std::net::IpAddr>().is_ok();
        let pinned_host = (!is_ip).then(|| parsed.host_str().unwrap_or("").to_string());
        let client = subscription_client(proxy_port, pinned_host.as_deref(), &addrs)?;
        let response = client
            .get(parsed.clone())
            .header(
                "Accept",
                "text/yaml, application/yaml, text/plain, application/octet-stream",
            )
            .header("User-Agent", SUBSCRIPTION_USER_AGENT)
            .send()
            .await
            .map_err(|error| {
                if error.is_timeout() {
                    AppError::gateway_timeout("请求超时，请检查网络或订阅地址")
                } else {
                    AppError::bad_gateway(sanitize_reason(&redact(&format!(
                        "订阅请求失败：{}",
                        error.without_url()
                    ))))
                }
            })?;
        if response.status().is_redirection() {
            if hops >= 3 {
                return Err(AppError::bad_gateway("订阅地址重定向次数过多"));
            }
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .ok_or_else(|| AppError::bad_gateway("订阅地址重定向缺少目标地址"))?;
            let next = parsed
                .join(location)
                .map_err(|_| AppError::bad_gateway("订阅地址重定向目标无效"))?;
            if !matches!(next.scheme(), "http" | "https") {
                return Err(AppError::bad_gateway("订阅地址重定向仅支持 HTTP / HTTPS"));
            }
            if parsed.scheme() == "https" && next.scheme() != "https" {
                return Err(AppError::bad_gateway(
                    "订阅地址重定向不允许从 HTTPS 降级到 HTTP",
                ));
            }
            parsed = next;
            hops += 1;
            continue;
        }
        if !response.status().is_success() {
            return Err(AppError::bad_gateway(format!(
                "订阅服务器返回 HTTP {}",
                response.status().as_u16()
            )));
        }
        break response;
    };
    Ok(response)
}

async fn fetch_with_client(
    proxy_port: Option<u16>,
    fake_ip_ranges: &[Ipv4Cidr],
    parsed: url::Url,
) -> AppResult<SubResult> {
    let mut response = fetch_response(proxy_port, fake_ip_ranges, parsed).await?;
    let traffic = userinfo::from_headers(response.headers(), crate::store::now_iso());
    if let Some(length) = response.content_length() {
        if length as usize > MAX_SUBSCRIPTION_BYTES {
            return Err(AppError::new("订阅文件超过 5 MB 限制", 413));
        }
    }
    let mut bytes: Vec<u8> = Vec::new();
    loop {
        let chunk = response.chunk().await.map_err(|error| {
            AppError::bad_gateway(sanitize_reason(&redact(&format!(
                "读取订阅内容失败：{}",
                error.without_url()
            ))))
        })?;
        let Some(chunk) = chunk else {
            break;
        };
        if bytes.len() + chunk.len() > MAX_SUBSCRIPTION_BYTES {
            return Err(AppError::new("订阅文件超过 5 MB 限制", 413));
        }
        bytes.extend_from_slice(&chunk);
    }
    let content = String::from_utf8_lossy(&bytes).to_string();
    let parsed = tokio::task::spawn_blocking(move || parse_subscription(&content))
        .await
        .map_err(|error| {
            AppError::internal(sanitize_reason(&redact(&format!(
                "订阅解析任务失败：{error}"
            ))))
        })?;
    let mut result = parsed?;
    result.traffic = traffic;
    Ok(result)
}

async fn fetch_userinfo_with_client(
    proxy_port: Option<u16>,
    fake_ip_ranges: &[Ipv4Cidr],
    parsed: url::Url,
) -> AppResult<Option<SubscriptionTraffic>> {
    let response = fetch_response(proxy_port, fake_ip_ranges, parsed).await?;
    Ok(userinfo::from_headers(
        response.headers(),
        crate::store::now_iso(),
    ))
}

fn parse_subscription_url(url: &str) -> AppResult<url::Url> {
    let parsed = url::Url::parse(url.trim()).map_err(|_| AppError::bad_request("订阅地址无效"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(AppError::bad_request("订阅地址仅支持：HTTP / HTTPS"));
    }
    Ok(parsed)
}

fn combine_fallback_error(direct_error: &AppError, proxy_error: &AppError) -> AppError {
    let message = if direct_error.message == proxy_error.message {
        format!("直连与经本地代理重试均失败：{}", proxy_error.message)
    } else {
        format!(
            "{}；经本地代理重试失败：{}",
            direct_error.message, proxy_error.message
        )
    };
    AppError::new(message, proxy_error.code)
}

enum ProxyFallbackDecision {
    Retry,
    Block(AppError),
}

fn proxy_fallback_decision(parsed: &url::Url, direct_error: &AppError) -> ProxyFallbackDecision {
    if !matches!(direct_error.code, 502 | 504) {
        return ProxyFallbackDecision::Block(direct_error.clone());
    }
    if direct_error.message.contains("域名解析失败") || direct_error.message.contains("本机或内网")
    {
        return ProxyFallbackDecision::Block(direct_error.clone());
    }
    if proxy_fallback_allowed(parsed) {
        ProxyFallbackDecision::Retry
    } else {
        ProxyFallbackDecision::Block(AppError::bad_gateway(format!(
            "{}；域名订阅无法在代理回退中验证最终解析地址，已禁止自动代理回退",
            direct_error.message
        )))
    }
}

pub async fn fetch_subscription(url: &str, proxy_port: Option<u16>) -> AppResult<SubResult> {
    fetch_subscription_with_policy(url, &SubscriptionFetchPolicy::new(proxy_port)).await
}

pub async fn fetch_subscription_with_policy(
    url: &str,
    policy: &SubscriptionFetchPolicy,
) -> AppResult<SubResult> {
    let parsed = parse_subscription_url(url)?;
    let direct_error =
        match fetch_with_client(None, &policy.fake_ip_ranges, parsed.clone()).await {
            Ok(result) => return Ok(result),
            Err(error) => error,
        };
    let Some(port) = policy.proxy_port else {
        return Err(direct_error);
    };
    match proxy_fallback_decision(&parsed, &direct_error) {
        ProxyFallbackDecision::Block(error) => return Err(error),
        ProxyFallbackDecision::Retry => {}
    }
    match fetch_with_client(Some(port), &[], parsed).await {
        Ok(result) => Ok(result),
        Err(proxy_error) => Err(combine_fallback_error(&direct_error, &proxy_error)),
    }
}

pub async fn fetch_subscriptions_concurrently(
    core: std::sync::Arc<crate::core::MihomoCore>,
    store: std::sync::Arc<std::sync::Mutex<crate::store::Store>>,
    urls: Vec<String>,
) -> Vec<(String, AppResult<SubResult>)> {
    let total = urls.len();
    let stream = futures_util::stream::iter(urls.into_iter().enumerate().map(
        move |(index, url)| {
            let core = core.clone();
            let store = store.clone();
            async move {
                let policy = SubscriptionFetchPolicy::for_core(&core, &store);
                let result = fetch_subscription_with_policy(&url, &policy).await;
                (index, url, result)
            }
        },
    ))
    .buffer_unordered(SUBSCRIPTION_REFRESH_CONCURRENCY);
    tokio::pin!(stream);
    let mut fetched: Vec<Option<(String, AppResult<SubResult>)>> =
        (0..total).map(|_| None).collect();
    while let Some((index, url, result)) = stream.next().await {
        if let Some(slot) = fetched.get_mut(index) {
            *slot = Some((url, result));
        }
    }
    fetched.into_iter().flatten().collect()
}

pub async fn fetch_subscription_userinfo(
    url: &str,
    proxy_port: Option<u16>,
) -> AppResult<Option<SubscriptionTraffic>> {
    fetch_subscription_userinfo_with_policy(url, &SubscriptionFetchPolicy::new(proxy_port)).await
}

pub async fn fetch_subscription_userinfo_with_policy(
    url: &str,
    policy: &SubscriptionFetchPolicy,
) -> AppResult<Option<SubscriptionTraffic>> {
    let parsed = parse_subscription_url(url)?;
    let direct_error = match fetch_userinfo_with_client(
        None,
        &policy.fake_ip_ranges,
        parsed.clone(),
    )
    .await
    {
        Ok(traffic) => return Ok(traffic),
        Err(error) => error,
    };
    let Some(port) = policy.proxy_port else {
        return Err(direct_error);
    };
    match proxy_fallback_decision(&parsed, &direct_error) {
        ProxyFallbackDecision::Block(error) => return Err(error),
        ProxyFallbackDecision::Retry => {}
    }
    match fetch_userinfo_with_client(Some(port), &[], parsed).await {
        Ok(traffic) => Ok(traffic),
        Err(proxy_error) => Err(combine_fallback_error(&direct_error, &proxy_error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy(name: &str) -> Proxy {
        Proxy {
            name: name.to_string(),
            kind: "vless".to_string(),
            server: "example.com".to_string(),
            port: 443,
            options: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn proxy_fallback_requires_ip_literal() {
        assert!(proxy_fallback_allowed(
            &url::Url::parse("http://1.1.1.1/sub").unwrap()
        ));
        assert!(!proxy_fallback_allowed(
            &url::Url::parse("https://example.com/sub").unwrap()
        ));
    }

    #[test]
    fn proxy_fallback_decision_preserves_non_retryable_errors() {
        let domain = url::Url::parse("https://example.com/sub").unwrap();
        let bad_request = AppError::bad_request("本机或内网地址");
        assert!(matches!(
            proxy_fallback_decision(&domain, &bad_request),
            ProxyFallbackDecision::Block(error) if error.code == bad_request.code && error.message == bad_request.message
        ));
        let gateway = AppError::bad_gateway("HTTP 502");
        let ProxyFallbackDecision::Block(blocked) = proxy_fallback_decision(&domain, &gateway)
        else {
            panic!("域名回退应被限制");
        };
        assert!(blocked.message.contains("HTTP 502"));
        assert!(blocked.message.contains("已禁止自动代理回退"));
        let dns = AppError::bad_gateway("订阅地址域名解析失败或超时");
        assert!(matches!(
            proxy_fallback_decision(&domain, &dns),
            ProxyFallbackDecision::Block(error) if error.message == dns.message
        ));
        let ip = url::Url::parse("https://1.1.1.1/sub").unwrap();
        assert!(matches!(
            proxy_fallback_decision(&ip, &gateway),
            ProxyFallbackDecision::Retry
        ));
    }

    #[test]
    fn nat64_subscription_urls_block_unsafe_embedded_ipv4() {
        for address in [
            "64:ff9b::7f00:1",
            "64:ff9b::a00:1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::7f00:1",
            "64:ff9b:1:7f00:1::",
            "64:ff9b:1:a00:1::",
            "64:ff9b:1:a9fe:a9fe::",
            "64:ff9b:1:a9fe:a9:fe00:808:808",
        ] {
            assert!(
                is_blocked_ip(address.parse::<std::net::IpAddr>().unwrap()),
                "应阻断订阅 URL 中的 NAT64 内网地址：{address}"
            );
        }
        for address in [
            "64:ff9b::808:808",
            "64:ff9b:1:808:808:808::",
            "64:ff9b:1:808:808::",
            "2606:4700:4700::1111",
        ] {
            assert!(
                !is_blocked_ip(address.parse::<std::net::IpAddr>().unwrap()),
                "不应阻断公网地址：{address}"
            );
        }
    }

    #[test]
    fn fake_ip_profile_ranges_allow_only_fake_ip_domains() {
        let profile = "dns:\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.1/16\n";
        let ranges = fake_ip_ranges_from_profile(Some(profile));
        assert_eq!(ranges.len(), 1);
        assert!(!is_blocked_resolved_ip(
            "198.18.0.21".parse().unwrap(),
            &ranges
        ));
        assert!(is_blocked_resolved_ip("198.18.0.21".parse().unwrap(), &[]));
        for blocked in ["192.168.1.10", "10.0.0.1", "127.0.0.1", "169.254.1.1"] {
            assert!(
                is_blocked_resolved_ip(blocked.parse().unwrap(), &ranges),
                "真实内网或本机地址仍应阻断：{blocked}"
            );
        }
    }

    #[test]
    fn fake_ip_policy_requires_fake_ip_dns_profile() {
        assert!(fake_ip_ranges_from_profile(None).is_empty());
        assert!(fake_ip_ranges_from_profile(Some("dns:\n  enhanced-mode: redir-host\n")).is_empty());
        let ranges = fake_ip_ranges_from_profile(Some("dns:\n  enhanced-mode: fake-ip\n"));
        assert_eq!(ranges.len(), 1);
        assert!(ranges[0].contains("198.18.0.1".parse().unwrap()));
        assert!(!ranges[0].contains("198.19.0.1".parse().unwrap()));
        let custom = fake_ip_ranges_from_profile(Some(
            "dns:\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.19.0.1/16\n",
        ));
        assert_eq!(custom.len(), 1);
        assert!(custom[0].contains("198.19.0.22".parse().unwrap()));
    }

    #[test]
    fn unique_names_avoids_reserved_targets() {
        let mut proxies = vec![
            proxy("DIRECT"),
            proxy("PROXY"),
            proxy("节点"),
            proxy("节点"),
        ];
        unique_names(&mut proxies);
        let names: Vec<&str> = proxies.iter().map(|item| item.name.as_str()).collect();
        assert_eq!(names, vec!["DIRECT (2)", "PROXY (2)", "节点", "节点 (2)"]);
    }

    #[test]
    fn truncates_nodes_beyond_limit() {
        let mut proxies: Vec<Proxy> = (0..MAX_NODES + 3)
            .map(|index| proxy(&format!("node-{index}")))
            .collect();
        let mut skipped = Vec::new();
        truncate_nodes(&mut proxies, &mut skipped);
        assert_eq!(proxies.len(), MAX_NODES);
        assert_eq!(skipped.len(), 1);
        assert!(skipped[0].reason.contains("上限"));
    }

    #[tokio::test]
    async fn falls_back_to_local_proxy_when_direct_fails() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let direct_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定直连端口");
        let direct_port = direct_listener.local_addr().expect("直连地址").port();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = direct_listener.accept().await {
                let _ = stream.shutdown().await;
            }
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定代理端口");
        let proxy_port = proxy_listener.local_addr().expect("代理地址").port();
        let body = "trojan://pass@tr.example.com:443#NodeA";
        tokio::spawn(async move {
            let (mut stream, _) = proxy_listener.accept().await.expect("接受代理连接");
            let mut buffer = [0u8; 2048];
            let _ = stream.read(&mut buffer).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes()).await;
        });

        let url = format!("http://127.0.0.1:{direct_port}/sub");
        let result = fetch_subscription(&url, Some(proxy_port))
            .await
            .expect("经本地代理拉取订阅");
        assert_eq!(result.proxies.len(), 1);
    }
}
