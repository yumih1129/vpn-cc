use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::core::kind::CoreKind;
use crate::error::{AppError, AppResult};

pub const DEFAULT_RULES: [&str; 20] = [
    "GEOSITE,private,DIRECT",
    "IP-CIDR,0.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
    "IP-CIDR,192.0.0.0/24,DIRECT,no-resolve",
    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,224.0.0.0/4,DIRECT,no-resolve",
    "IP-CIDR,240.0.0.0/4,DIRECT,no-resolve",
    "IP-CIDR6,::1/128,DIRECT,no-resolve",
    "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
    "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
    "GEOSITE,apple-cn,DIRECT",
    "GEOSITE,google-cn,DIRECT",
    "GEOSITE,cn,DIRECT",
    "GEOIP,CN,DIRECT,no-resolve",
    "GEOSITE,geolocation-!cn,PROXY",
    "MATCH,PROXY",
];

pub const RULE_POLICIES: [&str; 3] = ["DIRECT", "REJECT", "PROXY"];
pub const MAX_RULES: usize = 128;
pub const ADS_RULE: &str = "GEOSITE,category-ads-all,REJECT";
pub const DEFAULT_FALLBACK: &str = "MATCH,PROXY";

pub const DEFAULT_DNS_DOMESTIC: [&str; 2] = ["223.5.5.5", "119.29.29.29"];
pub const DEFAULT_DNS_FOREIGN: [&str; 2] =
    ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"];
pub const MAX_DNS_SERVERS: usize = 4;
pub const DEFAULT_HEALTH_CHECK_URL: &str = "http://www.gstatic.com/generate_204";

pub fn normalize_health_check_url(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::bad_request("探测地址不能为空"));
    }
    if trimmed.chars().count() > 2048 || trimmed.chars().any(char::is_control) {
        return Err(AppError::bad_request("探测地址无效或过长"));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| AppError::bad_request("探测地址无效"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(AppError::bad_request("探测地址仅支持 http / https"));
    }
    if parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(AppError::bad_request("探测地址缺少有效主机或不支持认证信息"));
    }
    Ok(trimmed.to_string())
}

pub const MIHOMO_RULE_KINDS: [&str; 22] = [
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-WILDCARD",
    "DOMAIN-REGEX",
    "GEOSITE",
    "GEOIP",
    "IP-ASN",
    "IP-CIDR",
    "IP-CIDR6",
    "IP-SUFFIX",
    "SRC-IP-CIDR",
    "SRC-GEOIP",
    "DST-PORT",
    "SRC-PORT",
    "NETWORK",
    "PROCESS-NAME",
    "PROCESS-PATH",
    "MATCH",
    "AND",
    "OR",
    "NOT",
];

pub const XRAY_RULE_KINDS: [&str; 10] = [
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "IP-CIDR",
    "IP-CIDR6",
    "GEOSITE",
    "GEOIP",
    "DST-PORT",
    "NETWORK",
    "MATCH",
];

pub const SINGBOX_RULE_KINDS: [&str; 11] = [
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "IP-CIDR",
    "IP-CIDR6",
    "PROCESS-NAME",
    "GEOSITE",
    "GEOIP",
    "DST-PORT",
    "NETWORK",
    "MATCH",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureMode {
    #[default]
    SystemProxy,
    Tun,
}

impl CaptureMode {
    pub fn parse(value: &str) -> AppResult<Self> {
        match value.trim().to_lowercase().as_str() {
            "system-proxy" | "system_proxy" | "system" | "proxy" => Ok(Self::SystemProxy),
            "tun" | "tunnel" => Ok(Self::Tun),
            _ => Err(AppError::bad_request(
                "流量接管仅支持：system-proxy / tun",
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SystemProxy => "system-proxy",
            Self::Tun => "tun",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::SystemProxy => "系统代理",
            Self::Tun => "TUN 模式",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProxyMode {
    #[default]
    Global,
    Rule,
}

impl ProxyMode {
    pub fn parse(value: &str) -> AppResult<Self> {
        match value.trim().to_lowercase().as_str() {
            "global" => Ok(Self::Global),
            "rule" => Ok(Self::Rule),
            _ => Err(AppError::bad_request("代理模式仅支持：global / rule")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Rule => "rule",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Global => "全局模式",
            Self::Rule => "规则模式",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DnsOptions {
    pub enabled: bool,
    pub domestic: Vec<String>,
    pub foreign: Vec<String>,
}

impl Default for DnsOptions {
    fn default() -> Self {
        Self {
            enabled: true,
            domestic: string_list(&DEFAULT_DNS_DOMESTIC),
            foreign: string_list(&DEFAULT_DNS_FOREIGN),
        }
    }
}

impl DnsOptions {
    pub fn sanitized(&self) -> Self {
        Self {
            enabled: self.enabled,
            domestic: normalize_or_default(&self.domestic, &DEFAULT_DNS_DOMESTIC),
            foreign: normalize_or_default(&self.foreign, &DEFAULT_DNS_FOREIGN),
        }
    }
}

fn string_list(source: &[&str]) -> Vec<String> {
    source.iter().map(|value| value.to_string()).collect()
}

fn normalize_or_default(raw: &[String], fallback: &[&str]) -> Vec<String> {
    normalize_dns_servers(raw).unwrap_or_else(|_| string_list(fallback))
}

fn dns_port_valid(raw: &str) -> bool {
    raw.parse::<u16>().is_ok_and(|port| port > 0)
}

pub fn valid_domain_name(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.chars().count() > 253 {
        return false;
    }
    if host.contains('.') && host.chars().all(|ch| ch.is_ascii_digit() || ch == '.') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.chars().count() <= 63
            && label.chars().next().is_some_and(|ch| ch.is_alphanumeric())
            && label.chars().last().is_some_and(|ch| ch.is_alphanumeric())
            && label.chars().all(|ch| {
                ch.is_alphanumeric() || ch == '-' || matches!(ch, '\u{200c}' | '\u{200d}')
            })
    })
}

pub fn valid_dial_ip(addr: std::net::IpAddr) -> bool {
    match addr {
        std::net::IpAddr::V4(addr) => !addr.is_unspecified() && !addr.is_multicast(),
        std::net::IpAddr::V6(addr) => !addr.is_unspecified() && !addr.is_multicast(),
    }
}

fn dns_host_valid(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    if let Ok(addr) = host.parse::<std::net::IpAddr>() {
        return valid_dial_ip(addr);
    }
    valid_domain_name(host)
}

fn validate_dns_host_port(text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    if let Some(rest) = text.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return false;
        };
        let Ok(addr) = rest[..end].parse::<std::net::Ipv6Addr>() else {
            return false;
        };
        if !valid_dial_ip(addr.into()) {
            return false;
        }
        let after = &rest[end + 1..];
        if after.is_empty() {
            return true;
        }
        return after.strip_prefix(':').is_some_and(dns_port_valid);
    }
    let colons = text.matches(':').count();
    if colons == 0 {
        return dns_host_valid(text);
    }
    if colons == 1 {
        let Some((host, port)) = text.split_once(':') else {
            return false;
        };
        return dns_host_valid(host) && dns_port_valid(port);
    }
    text.parse::<std::net::Ipv6Addr>()
        .ok()
        .is_some_and(|addr| valid_dial_ip(addr.into()))
}

pub fn normalize_dns_servers(raw: &[String]) -> AppResult<Vec<String>> {
    let candidate_count = raw
        .iter()
        .map(|item| item.trim())
        .filter(|item| !item.is_empty())
        .count();
    if candidate_count > MAX_DNS_SERVERS {
        return Err(AppError::bad_request(format!(
            "DNS 上游最多 {MAX_DNS_SERVERS} 个"
        )));
    }
    let mut servers: Vec<String> = Vec::new();
    for item in raw {
        let value = item.trim();
        if value.is_empty() {
            continue;
        }
        if value.chars().count() > 200
            || value
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err(AppError::bad_request(format!("DNS 上游地址无效：{value}")));
        }
        let (scheme, rest) = match value.split_once("://") {
            Some((scheme, rest)) => (Some(scheme.to_ascii_lowercase()), rest),
            None => (None, value),
        };
        if let Some(scheme) = scheme.as_deref() {
            if !matches!(
                scheme,
                "udp" | "tcp" | "tls" | "https" | "quic" | "h3" | "dhcp" | "system"
            ) {
                return Err(AppError::bad_request(format!(
                    "DNS 上游协议不受支持：{scheme}（可用 udp / tcp / tls / https / quic / h3 / dhcp / system）"
                )));
            }
        }
        let host = rest.split('/').next().unwrap_or("");
        let empty_host_allowed = matches!(scheme.as_deref(), Some("system" | "dhcp"));
        if host.is_empty() && !empty_host_allowed {
            return Err(AppError::bad_request(format!("DNS 上游地址无效：{value}")));
        }
        if !empty_host_allowed && !validate_dns_host_port(host) {
            return Err(AppError::bad_request(format!("DNS 上游地址无效：{value}")));
        }
        if matches!(scheme.as_deref(), Some("dhcp")) {
            if rest.contains('/') || (!host.is_empty() && !valid_domain_name(host)) {
                return Err(AppError::bad_request(format!("DNS 上游地址无效：{value}")));
            }
        }
        if matches!(scheme.as_deref(), Some("system")) && !rest.is_empty() {
            return Err(AppError::bad_request(format!("DNS 上游地址无效：{value}")));
        }
        if !servers.iter().any(|existing| existing == value) {
            servers.push(value.to_string());
        }
    }
    if servers.is_empty() {
        return Err(AppError::bad_request("至少需要一个 DNS 上游地址"));
    }
    if servers.len() > MAX_DNS_SERVERS {
        return Err(AppError::bad_request(format!(
            "DNS 上游最多 {MAX_DNS_SERVERS} 个"
        )));
    }
    Ok(servers)
}

const MIHOMO_DNS_SCHEMES: [&str; 8] =
    ["udp", "tcp", "tls", "https", "quic", "h3", "dhcp", "system"];
const XRAY_DNS_SCHEMES: [&str; 3] = ["udp", "tcp", "https"];
const SINGBOX_DNS_SCHEMES: [&str; 8] =
    ["udp", "tcp", "tls", "https", "quic", "h3", "dhcp", "system"];

pub fn dns_schemes(core: CoreKind) -> &'static [&'static str] {
    match core {
        CoreKind::Mihomo => &MIHOMO_DNS_SCHEMES,
        CoreKind::Xray => &XRAY_DNS_SCHEMES,
        CoreKind::SingBox => &SINGBOX_DNS_SCHEMES,
    }
}

pub fn check_dns_for(core: CoreKind, dns: &DnsOptions) -> AppResult<()> {
    if !dns.enabled {
        return Ok(());
    }
    let allowed = dns_schemes(core);
    for item in dns.domestic.iter().chain(dns.foreign.iter()) {
        let value = item.trim();
        let Some((scheme, _)) = value.split_once("://") else {
            continue;
        };
        let scheme = scheme.to_ascii_lowercase();
        if !allowed.contains(&scheme.as_str()) {
            return Err(AppError::bad_request(format!(
                "{} 不支持 DNS 上游协议 {scheme}：{value}（可用 {}）",
                core.label(),
                allowed.join(" / ")
            )));
        }
    }
    Ok(())
}

pub fn validate_dns_options(dns: &DnsOptions) -> AppResult<()> {
    if !dns.enabled {
        return Ok(());
    }
    for servers in [&dns.domestic, &dns.foreign] {
        if !servers.is_empty() {
            normalize_dns_servers(servers)?;
        }
    }
    Ok(())
}

pub fn alpn_values(value: &serde_json::Value) -> Option<Vec<String>> {
    match value {
        serde_json::Value::String(text) => Some(
            text.split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .collect(),
        ),
        serde_json::Value::Array(items) => items
            .iter()
            .map(|item| item.as_str().map(str::to_string))
            .collect(),
        _ => None,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SkippedNode {
    pub index: usize,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Proxy {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub server: String,
    pub port: u16,
    #[serde(flatten)]
    pub options: BTreeMap<String, serde_json::Value>,
}

impl Proxy {
    pub fn network(&self) -> String {
        self.options
            .get("network")
            .and_then(|value| value.as_str())
            .unwrap_or("tcp")
            .to_string()
    }

    pub fn is_tls(&self) -> bool {
        self.options
            .get("tls")
            .and_then(|value| value.as_bool())
            .unwrap_or_else(|| self.tls_by_protocol())
    }

    pub fn tls_by_protocol(&self) -> bool {
        matches!(
            self.kind.trim().to_ascii_lowercase().as_str(),
            "trojan" | "hysteria2" | "hy2" | "hysteria" | "tuic" | "anytls"
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicNode {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub server: String,
    pub port: u16,
    pub network: String,
    pub tls: bool,
    pub selected: bool,
    #[serde(default)]
    pub default: bool,
    #[serde(default)]
    pub backup: bool,
    pub delay: Option<u32>,
    pub alive: Option<bool>,
    #[serde(default)]
    pub loss_rate: Option<f64>,
    #[serde(default)]
    pub jitter: Option<u32>,
}

pub fn public_proxy(proxy: &Proxy, selected_node: &str) -> PublicNode {
    PublicNode {
        name: proxy.name.clone(),
        kind: proxy.kind.clone(),
        server: proxy.server.clone(),
        port: proxy.port,
        network: proxy.network(),
        tls: proxy.is_tls(),
        selected: proxy.name == selected_node,
        default: false,
        backup: false,
        delay: None,
        alive: None,
        loss_rate: None,
        jitter: None,
    }
}

pub fn validate_port(value: u32, label: &str) -> AppResult<u16> {
    if !(1..=65535).contains(&value) {
        return Err(AppError::bad_request(format!(
            "{label}必须是 1–65535 之间的整数"
        )));
    }
    Ok(value as u16)
}

pub fn default_rules() -> Vec<String> {
    DEFAULT_RULES.iter().map(|rule| rule.to_string()).collect()
}
