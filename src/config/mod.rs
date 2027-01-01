pub mod geo_ruleset;
pub mod mihomo;
pub mod mmdb;
pub mod profile;
pub mod rule_test;
pub mod singbox;
pub mod xray;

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

const MIHOMO_RULE_KINDS: [&str; 22] = [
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

const XRAY_RULE_KINDS: [&str; 10] = [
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

const SINGBOX_RULE_KINDS: [&str; 11] = [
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

pub(crate) fn valid_domain_name(host: &str) -> bool {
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

pub(crate) fn valid_dial_ip(addr: std::net::IpAddr) -> bool {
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

pub(crate) fn validate_dns_options(dns: &DnsOptions) -> AppResult<()> {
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

pub(crate) fn alpn_values(value: &serde_json::Value) -> Option<Vec<String>> {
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

#[derive(Default)]
struct RuleFieldLevel {
    token: String,
    field_index: usize,
    in_regex: bool,
    regex_paren: usize,
    bracket_depth: usize,
    brace_depth: usize,
    escaped: bool,
}

pub fn split_rule_fields(rule: &str) -> Vec<String> {
    split_rule_fields_raw(rule, false)
}

fn split_rule_fields_raw(rule: &str, keep_empty: bool) -> Vec<String> {
    let mut fields: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut levels = vec![RuleFieldLevel::default()];
    for ch in rule.chars() {
        let in_regex = levels.last().is_some_and(|level| level.in_regex);
        let level_index = levels.len() - 1;
        if in_regex {
            if levels[level_index].escaped {
                levels[level_index].escaped = false;
                levels[level_index].token.push(ch);
                current.push(ch);
                continue;
            }
            if ch == '\\' {
                levels[level_index].escaped = true;
                levels[level_index].token.push(ch);
                current.push(ch);
                continue;
            }
            if levels[level_index].bracket_depth > 0 {
                if ch == ']' {
                    levels[level_index].bracket_depth = 0;
                }
                levels[level_index].token.push(ch);
                current.push(ch);
                continue;
            }
            let brace_depth = levels[level_index].brace_depth;
            let regex_paren = levels[level_index].regex_paren;
            match ch {
                '[' => {
                    levels[level_index].bracket_depth = 1;
                    levels[level_index].token.push(ch);
                    current.push(ch);
                }
                '{' if brace_depth == 0 => {
                    levels[level_index].brace_depth = 1;
                    levels[level_index].token.push(ch);
                    current.push(ch);
                }
                '}' if brace_depth > 0 => {
                    levels[level_index].brace_depth = 0;
                    levels[level_index].token.push(ch);
                    current.push(ch);
                }
                '(' if brace_depth == 0 => {
                    levels[level_index].regex_paren += 1;
                    levels[level_index].token.push(ch);
                    current.push(ch);
                }
                ')' if regex_paren > 0 && brace_depth == 0 => {
                    levels[level_index].regex_paren -= 1;
                    levels[level_index].token.push(ch);
                    current.push(ch);
                }
                ')' if levels.len() > 1 && brace_depth == 0 => {
                    levels[level_index].in_regex = false;
                    levels.pop();
                    current.push(ch);
                    if let Some(parent) = levels.last_mut() {
                        parent.token.push(ch);
                    }
                }
                ',' if regex_paren == 0
                    && brace_depth == 0
                    && levels[level_index].bracket_depth == 0 =>
                {
                    levels[level_index].in_regex = false;
                    levels[level_index].field_index += 1;
                    levels[level_index].token.clear();
                    if levels.len() == 1 {
                        fields.push(std::mem::take(&mut current));
                    } else {
                        current.push(ch);
                    }
                }
                _ => {
                    levels[level_index].token.push(ch);
                    current.push(ch);
                }
            }
            continue;
        }
        match ch {
            '(' => {
                levels[level_index].token.push(ch);
                current.push(ch);
                levels.push(RuleFieldLevel::default());
            }
            ')' => {
                if levels.len() > 1 {
                    levels.pop();
                    current.push(ch);
                    if let Some(parent) = levels.last_mut() {
                        parent.token.push(ch);
                    }
                } else {
                    current.push(ch);
                }
            }
            ',' => {
                let next_regex = levels[level_index].field_index == 0
                    && levels[level_index]
                        .token
                        .trim()
                        .eq_ignore_ascii_case("DOMAIN-REGEX");
                levels[level_index].field_index += 1;
                levels[level_index].token.clear();
                levels[level_index].in_regex = next_regex;
                if levels.len() == 1 {
                    fields.push(std::mem::take(&mut current));
                } else {
                    current.push(ch);
                }
            }
            _ => {
                levels[level_index].token.push(ch);
                current.push(ch);
            }
        }
    }
    fields.push(current);
    fields
        .into_iter()
        .map(|field| field.trim().to_string())
        .filter(|field| keep_empty || !field.is_empty())
        .collect()
}

pub fn rule_kind(rule: &str) -> String {
    split_rule_fields(rule)
        .first()
        .map(|kind| kind.to_ascii_uppercase())
        .unwrap_or_default()
}

pub fn is_geosite_rule(rule: &str) -> bool {
    contains_rule_kind(rule, "GEOSITE")
}

pub fn is_geoip_rule(rule: &str) -> bool {
    contains_rule_kind(rule, "GEOIP") || contains_rule_kind(rule, "SRC-GEOIP")
}

pub fn is_asn_rule(rule: &str) -> bool {
    contains_rule_kind(rule, "IP-ASN")
}

pub(crate) fn parse_asn_payload(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let digits = lower
        .strip_prefix("asn")
        .or_else(|| lower.strip_prefix("as"))
        .unwrap_or(&lower);
    if digits.is_empty() || !digits.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u32>().ok().filter(|value| *value > 0)
}

fn contains_rule_kind(rule: &str, target: &str) -> bool {
    let kind = rule_kind(rule);
    if kind == target {
        return true;
    }
    if !matches!(kind.as_str(), "AND" | "OR" | "NOT") {
        return false;
    }
    split_rule_fields(rule)
        .get(1)
        .is_some_and(|expression| expression_contains_rule_kind(expression, target, 16))
}

fn expression_contains_rule_kind(expression: &str, target: &str, depth: usize) -> bool {
    if depth == 0 {
        return false;
    }
    let expression = expression.trim();
    let Some(inner) = expression
        .strip_prefix('(')
        .and_then(|rest| rest.strip_suffix(')'))
    else {
        return false;
    };
    for group in split_rule_fields(inner) {
        let Some(content) = group
            .strip_prefix('(')
            .and_then(|rest| rest.strip_suffix(')'))
        else {
            continue;
        };
        let fields = split_rule_fields(content);
        let Some(kind) = fields.first() else {
            continue;
        };
        let kind = kind.to_ascii_uppercase();
        if kind == target {
            return true;
        }
        if matches!(kind.as_str(), "AND" | "OR" | "NOT")
            && fields
                .get(1)
                .is_some_and(|nested| expression_contains_rule_kind(nested, target, depth - 1))
        {
            return true;
        }
    }
    false
}

pub fn is_match_rule(rule: &str) -> bool {
    rule_kind(rule) == "MATCH"
}

pub fn rule_has_no_resolve(rule: &str) -> bool {
    split_rule_fields(rule)
        .last()
        .is_some_and(|part| part.eq_ignore_ascii_case("no-resolve"))
}

fn rule_target_index(parts: &[String]) -> Option<usize> {
    let last = parts.len().checked_sub(1)?;
    if parts[last].eq_ignore_ascii_case("no-resolve") {
        last.checked_sub(1)
    } else {
        Some(last)
    }
}

fn valid_rule_kind_syntax(kind: &str) -> bool {
    let mut chars = kind.chars();
    matches!(chars.next(), Some(first) if first.is_ascii_uppercase())
        && chars.all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '-')
}

fn strip_wrapped_parens(expression: &str) -> Option<String> {
    let text = expression.trim();
    if !text.starts_with('(') || !text.ends_with(')') {
        return None;
    }
    Some(text[1..text.len() - 1].to_string())
}

fn split_top_level_groups(inner: &str) -> Option<Vec<String>> {
    if inner.trim().is_empty() {
        return None;
    }
    let groups = split_rule_fields_raw(inner, true);
    if groups.is_empty() || groups.iter().any(|group| group.trim().is_empty()) {
        return None;
    }
    Some(groups)
}

fn logical_operand_count_invalid(kind: &str, count: usize) -> bool {
    match kind {
        "AND" | "OR" => count < 2,
        "NOT" => count != 1,
        _ => true,
    }
}

fn validate_logical_operands(expression: &str, depth: usize) -> Option<usize> {
    if depth == 0 {
        return None;
    }
    let inner = strip_wrapped_parens(expression)?;
    let groups = split_top_level_groups(&inner)?;
    for group in &groups {
        let content = strip_wrapped_parens(group)?;
        let fields = split_rule_fields(&content);
        if fields.len() < 2 {
            return None;
        }
        let kind = fields[0].to_ascii_uppercase();
        if !valid_rule_kind_syntax(&kind) {
            return None;
        }
        if matches!(kind.as_str(), "AND" | "OR" | "NOT") {
            if fields.len() != 2 {
                return None;
            }
            let count = validate_logical_operands(&fields[1], depth - 1)?;
            if logical_operand_count_invalid(&kind, count) {
                return None;
            }
        } else {
            if kind == "MATCH" || !MIHOMO_RULE_KINDS.contains(&kind.as_str()) {
                return None;
            }
            let payload = if matches!(kind.as_str(), "DST-PORT" | "SRC-PORT") {
                fields[1..].join(",")
            } else {
                if fields.len() != 2 {
                    return None;
                }
                fields[1].clone()
            };
            if !validate_rule_payload(&kind, &payload) {
                return None;
            }
        }
    }
    Some(groups.len())
}

fn validate_cidr_payload(payload: &str, ipv6: bool) -> bool {
    let Some((ip, bits)) = payload.split_once('/') else {
        return false;
    };
    let (Ok(ip), Ok(bits)) = (ip.parse::<std::net::IpAddr>(), bits.parse::<u8>()) else {
        return false;
    };
    match (ipv6, ip) {
        (false, std::net::IpAddr::V4(_)) => bits <= 32,
        (true, std::net::IpAddr::V6(_)) => bits <= 128,
        _ => false,
    }
}

fn validate_ip_suffix_payload(payload: &str) -> bool {
    let (ip, bits) = match payload.split_once('/') {
        Some((ip, bits)) => (ip, Some(bits)),
        None => (payload, None),
    };
    let Ok(ip) = ip.parse::<std::net::IpAddr>() else {
        return false;
    };
    let Some(bits) = bits else {
        return true;
    };
    let Ok(bits) = bits.parse::<u8>() else {
        return false;
    };
    match ip {
        std::net::IpAddr::V4(_) => bits <= 32,
        std::net::IpAddr::V6(_) => bits <= 128,
    }
}

fn validate_process_payload(payload: &str, is_path: bool) -> bool {
    if payload.is_empty()
        || payload.trim().is_empty()
        || payload.chars().any(|ch| ch.is_control() || ch == '\0')
    {
        return false;
    }
    if !is_path && payload.contains(['/', '\\']) {
        return false;
    }
    true
}

pub(crate) fn validate_rule_payload(kind: &str, payload: &str) -> bool {
    if payload.is_empty() || payload.chars().any(|ch| ch.is_control() || ch == '\0') {
        return false;
    }
    match kind {
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-WILDCARD" | "GEOSITE" | "GEOIP"
        | "SRC-GEOIP" => !payload.chars().any(char::is_whitespace),
        "DOMAIN-REGEX" => {
            !payload.chars().any(char::is_whitespace) && regex::Regex::new(payload).is_ok()
        }
        "IP-CIDR" => validate_cidr_payload(payload, false),
        "IP-ASN" => parse_asn_payload(payload).is_some(),
        "IP-CIDR6" => validate_cidr_payload(payload, true),
        "SRC-IP-CIDR" => {
            validate_cidr_payload(payload, false) || validate_cidr_payload(payload, true)
        }
        "IP-SUFFIX" => validate_ip_suffix_payload(payload),
        "DST-PORT" | "SRC-PORT" => {
            !payload.is_empty()
                && payload
                    .split(',')
                    .all(|port| validate_rule_port(port).is_ok())
        }
        "NETWORK" => matches!(payload.to_ascii_lowercase().as_str(), "tcp" | "udp"),
        "PROCESS-NAME" => validate_process_payload(payload, false),
        "PROCESS-PATH" => validate_process_payload(payload, true),
        "AND" | "OR" | "NOT" => validate_logical_operands(payload, 16)
            .is_some_and(|count| !logical_operand_count_invalid(kind, count)),
        _ => true,
    }
}

pub(crate) fn normalize_rule(raw: &str, tags: Option<&NodeTags>) -> AppResult<Option<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(None);
    }
    if trimmed.chars().count() > 256 {
        return Err(AppError::bad_request("单条规则过长（上限 256 字符）"));
    }
    let parts = split_rule_fields(trimmed);
    if parts.len() < 2 {
        return Err(AppError::bad_request(format!("规则格式无效：{trimmed}")));
    }
    let kind = parts[0].to_ascii_uppercase();
    if !valid_rule_kind_syntax(&kind) {
        return Err(AppError::bad_request(format!(
            "规则类型无效：{}",
            parts.join(",")
        )));
    }
    if !MIHOMO_RULE_KINDS.contains(&kind.as_str()) {
        return Err(AppError::bad_request(format!("不支持的规则类型：{kind}")));
    }
    if kind == "MATCH" && parts.len() != 2 {
        return Err(AppError::bad_request("MATCH 规则必须且只能包含一个出口"));
    }
    if kind != "MATCH" && !matches!(kind.as_str(), "AND" | "OR" | "NOT") && parts.len() < 3 {
        return Err(AppError::bad_request(format!(
            "规则缺少载荷或出口：{trimmed}"
        )));
    }
    let Some(target_index) = rule_target_index(&parts) else {
        return Err(AppError::bad_request("规则缺少出口"));
    };
    if !matches!(
        kind.as_str(),
        "MATCH" | "DST-PORT" | "SRC-PORT" | "AND" | "OR" | "NOT"
    ) && target_index != 2
    {
        return Err(AppError::bad_request(format!("规则字段无效：{trimmed}")));
    }
    if parts
        .last()
        .is_some_and(|part| part.eq_ignore_ascii_case("no-resolve"))
        && !matches!(
            kind.as_str(),
            "IP-CIDR" | "IP-CIDR6" | "IP-SUFFIX" | "GEOIP" | "IP-ASN"
        )
    {
        return Err(AppError::bad_request("当前规则类型不支持 no-resolve"));
    }
    let has_no_resolve = parts
        .last()
        .is_some_and(|part| part.eq_ignore_ascii_case("no-resolve"));
    let target = &parts[target_index];
    let builtin = RULE_POLICIES
        .iter()
        .any(|policy| target.eq_ignore_ascii_case(policy));
    let node = tags.and_then(|tags| tags.resolve(target));
    if !builtin && node.is_none() {
        return Err(AppError::bad_request(format!(
            "规则缺少 DIRECT / REJECT / PROXY{} 出口：{}",
            if tags.is_some() {
                " / 有效节点"
            } else {
                ""
            },
            trimmed
        )));
    }
    let mut port_tokens: Vec<String> = Vec::new();
    if kind == "MATCH" {
    } else if matches!(kind.as_str(), "DST-PORT" | "SRC-PORT") {
        if target_index < 2 {
            return Err(AppError::bad_request(format!("{kind} 规则缺少端口")));
        }
        for part in &parts[1..target_index] {
            port_tokens.push(canonical_rule_port(part)?);
        }
    } else if matches!(kind.as_str(), "AND" | "OR" | "NOT") {
        if parts.len() != 3 || !validate_rule_payload(&kind, &parts[1]) {
            return Err(AppError::bad_request(format!(
                "逻辑规则表达式无效：{trimmed}"
            )));
        }
    } else if parts.len() < 3 || !validate_rule_payload(&kind, &parts[1]) {
        return Err(AppError::bad_request(format!("规则载荷无效：{trimmed}")));
    }
    let mut normalized = parts.clone();
    normalized[0] = kind.clone();
    if matches!(kind.as_str(), "DST-PORT" | "SRC-PORT") {
        for (offset, token) in port_tokens.iter().enumerate() {
            normalized[1 + offset] = token.clone();
        }
    }
    if builtin {
        normalized[target_index] = target.to_ascii_uppercase();
    }
    if kind == "NETWORK" {
        let network = normalized[1].to_ascii_lowercase();
        normalized[1] = network;
    }
    if has_no_resolve {
        let last = normalized.len() - 1;
        normalized[last] = "no-resolve".to_string();
    }
    let joined = normalized.join(",");
    if joined.chars().count() > 256 {
        return Err(AppError::bad_request("单条规则过长（上限 256 字符）"));
    }
    Ok(Some(joined))
}

#[derive(Clone, Debug)]
pub struct NodeTags {
    names: Vec<(String, String)>,
}

impl NodeTags {
    pub fn new(proxies: &[Proxy]) -> AppResult<Self> {
        Self::from_proxies(proxies.iter())
    }

    pub fn from_proxies<'a>(proxies: impl IntoIterator<Item = &'a Proxy>) -> AppResult<Self> {
        let proxies: Vec<&Proxy> = proxies.into_iter().collect();
        let reserved = [
            "DIRECT",
            "REJECT",
            "REJECT-DROP",
            "PROXY",
            "GLOBAL",
            "COMPATIBLE",
            "API",
            "MIXED-IN",
            "DIRECT-HTTP",
            "HTTP-IN",
            "SOCKS-IN",
            "PASS",
            "FREEDOM",
            "BLACKHOLE",
            "DNS",
            "VPNCC-AUTO-DEFAULT",
            "VPNCC-AUTO-BACKUP",
        ];
        let reserved_upper: Vec<String> = reserved
            .iter()
            .map(|name| name.to_ascii_uppercase())
            .collect();
        let mut original_upper: Vec<String> = Vec::with_capacity(proxies.len());
        for (index, proxy) in proxies.iter().enumerate() {
            let base = proxy.name.trim();
            if base.is_empty()
                || base.chars().count() > 128
                || base.chars().any(|ch| ch.is_control() || ch == ',')
            {
                return Err(AppError::bad_request(format!(
                    "第 {} 个节点名称无效（不能为空、含逗号/控制字符或超过 128 字符）",
                    index + 1
                )));
            }
            original_upper.push(base.to_ascii_uppercase());
        }
        let mut used: Vec<String> = reserved_upper.clone();
        let mut names = Vec::with_capacity(proxies.len());
        for (index, proxy) in proxies.iter().enumerate() {
            let base = proxy.name.trim().chars().take(120).collect::<String>();
            let own_upper = original_upper[index].clone();
            let mut candidate = if base.to_ascii_uppercase().starts_with("PROBE-IN-") {
                format!("{base} node")
            } else {
                base.clone()
            };
            let conflicts = |candidate: &str, used: &[String]| {
                let upper = candidate.to_ascii_uppercase();
                reserved_upper.iter().any(|name| name == &upper)
                    || used.iter().any(|name| name == &upper)
                    || (upper != own_upper && original_upper.iter().any(|name| name == &upper))
            };
            let mut suffix = 2usize;
            while conflicts(&candidate, &used) {
                candidate = format!("{base} ({suffix})");
                suffix += 1;
            }
            used.push(candidate.to_ascii_uppercase());
            names.push((proxy.name.clone(), candidate));
        }
        Ok(Self { names })
    }

    pub fn tag(&self, original: &str) -> Option<&str> {
        self.names
            .iter()
            .find(|(name, _)| name == original)
            .map(|(_, tag)| tag.as_str())
    }

    pub fn tag_at(&self, index: usize) -> Option<&str> {
        self.names.get(index).map(|(_, tag)| tag.as_str())
    }

    pub fn original(&self, tag: &str) -> Option<&str> {
        self.names
            .iter()
            .find(|(_, candidate)| candidate == tag)
            .map(|(name, _)| name.as_str())
    }

    pub fn tags(&self) -> Vec<String> {
        self.names.iter().map(|(_, tag)| tag.clone()).collect()
    }

    pub fn selected(&self, original: &str) -> String {
        self.tag(original)
            .or_else(|| self.names.first().map(|(_, tag)| tag.as_str()))
            .unwrap_or_default()
            .to_string()
    }

    pub fn resolve(&self, raw: &str) -> Option<String> {
        self.tag(raw)
            .or_else(|| {
                self.names
                    .iter()
                    .find(|(_, tag)| tag == raw)
                    .map(|(_, tag)| tag.as_str())
            })
            .map(str::to_string)
    }
}

pub(crate) fn validate_rule_port(raw: &str) -> AppResult<()> {
    let text = raw;
    let invalid = || {
        AppError::bad_request(format!(
            "规则端口无效：{text}（允许 1–65535 或起止端口范围）"
        ))
    };
    if text.trim() != text || text.is_empty() {
        return Err(invalid());
    }
    let (start, end) = text
        .split_once('-')
        .map(|(start, end)| (start, end))
        .unwrap_or((text, text));
    let start = start.parse::<u16>().map_err(|_| invalid())?;
    let end = end.parse::<u16>().map_err(|_| invalid())?;
    if start == 0 || end == 0 || start > end {
        return Err(invalid());
    }
    Ok(())
}

fn canonical_rule_port(raw: &str) -> AppResult<String> {
    let text = raw.trim();
    let invalid = || {
        AppError::bad_request(format!(
            "规则端口无效：{text}（允许 1–65535 或起止端口范围）"
        ))
    };
    let (start, end) = text
        .split_once(|ch: char| ch == '-' || ch == ':')
        .map(|(start, end)| (start.trim(), end.trim()))
        .unwrap_or((text, text));
    if start.contains(['-', ':'])
        || end.contains(['-', ':'])
        || start.chars().any(char::is_whitespace)
        || end.chars().any(char::is_whitespace)
    {
        return Err(invalid());
    }
    let start = start.parse::<u16>().map_err(|_| invalid())?;
    let end = end.parse::<u16>().map_err(|_| invalid())?;
    if start == 0 || end == 0 || start > end {
        return Err(invalid());
    }
    Ok(if start == end {
        start.to_string()
    } else {
        format!("{start}-{end}")
    })
}

pub fn normalize_rules(raw_rules: &[String]) -> AppResult<Vec<String>> {
    normalize_rules_with_tags(raw_rules, None)
}

pub fn normalize_rules_for_nodes(raw_rules: &[String], tags: &NodeTags) -> AppResult<Vec<String>> {
    normalize_rules_with_tags(raw_rules, Some(tags))
}

pub fn normalize_profile_rules_for_nodes(
    raw_rules: &[String],
    tags: &NodeTags,
) -> AppResult<Vec<String>> {
    normalize_rules_with_tags_limit(raw_rules, Some(tags), None)
}

fn normalize_rules_with_tags(
    raw_rules: &[String],
    tags: Option<&NodeTags>,
) -> AppResult<Vec<String>> {
    normalize_rules_with_tags_limit(raw_rules, tags, Some(MAX_RULES))
}

fn normalize_rules_with_tags_limit(
    raw_rules: &[String],
    tags: Option<&NodeTags>,
    limit: Option<usize>,
) -> AppResult<Vec<String>> {
    let rule_count = raw_rules
        .iter()
        .map(|rule| rule.trim())
        .filter(|rule| !rule.is_empty() && !rule.starts_with('#'))
        .count();
    if let Some(max) = limit {
        if rule_count > max {
            return Err(AppError::bad_request(format!(
                "规则数量超过上限（{max} 条，未包含 MATCH 兜底规则时需为其预留 1 条）"
            )));
        }
        if rule_count == max
            && !raw_rules.iter().map(|rule| rule.trim()).any(|rule| {
                rule.split_once(',')
                    .map(|(kind, _)| kind.trim())
                    .unwrap_or(rule)
                    .eq_ignore_ascii_case("MATCH")
            })
        {
            return Err(AppError::bad_request(format!(
                "规则数量超过上限（{max} 条，未包含 MATCH 兜底规则时需为其预留 1 条）"
            )));
        }
    }
    let mut rules: Vec<String> = Vec::new();
    for raw in raw_rules {
        if let Some(rule) = normalize_rule(raw, tags)? {
            rules.push(rule);
        }
    }
    if rules.is_empty() {
        return Err(AppError::bad_request("至少需要一条分流规则"));
    }
    let rules = ensure_fallback(rules);
    let last = rules.len().saturating_sub(1);
    if rules
        .iter()
        .enumerate()
        .any(|(index, rule)| index != last && is_match_rule(rule))
    {
        return Err(AppError::bad_request(
            "MATCH 兜底规则只能出现一次且必须位于最后一条",
        ));
    }
    if let Some(max) = limit {
        if rules.len() > max {
            return Err(AppError::bad_request(format!(
                "规则数量超过上限（{max} 条，未包含 MATCH 兜底规则时需为其预留 1 条）"
            )));
        }
    }
    Ok(rules)
}

pub fn ensure_fallback(mut rules: Vec<String>) -> Vec<String> {
    if !rules.iter().any(|rule| is_match_rule(rule)) {
        rules.push(DEFAULT_FALLBACK.to_string());
    }
    rules
}

pub fn effective_rules(rules: &[String], block_ads: bool) -> Vec<String> {
    let source = if rules.is_empty() {
        default_rules()
    } else {
        rules.to_vec()
    };
    let mut last_match: Option<String> = None;
    let mut source: Vec<String> = source
        .into_iter()
        .filter(|rule| {
            if is_match_rule(rule) {
                if last_match.is_none() {
                    last_match = Some(rule.clone());
                }
                false
            } else {
                true
            }
        })
        .collect();
    match last_match {
        Some(rule) => source.push(rule),
        None => source.push(DEFAULT_FALLBACK.to_string()),
    }
    if block_ads
        && source.len() < MAX_RULES
        && !source
            .iter()
            .any(|rule| rule.trim().eq_ignore_ascii_case(ADS_RULE))
    {
        source.insert(0, ADS_RULE.to_string());
    }
    source
}

pub fn rule_support(core: CoreKind) -> &'static [&'static str] {
    match core {
        CoreKind::Mihomo => &MIHOMO_RULE_KINDS,
        CoreKind::Xray => &XRAY_RULE_KINDS,
        CoreKind::SingBox => &SINGBOX_RULE_KINDS,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleIssue {
    pub kind: String,
    pub count: usize,
    pub reason: String,
}

pub fn check_rules(core: CoreKind, rules: &[String]) -> Vec<RuleIssue> {
    let mut issues: Vec<RuleIssue> = Vec::new();
    for rule in rules {
        collect_rule_issues(core, rule, &mut issues);
    }
    issues
}

pub fn unsupported_rules_for_core(core: CoreKind, rules: &[String]) -> Vec<RuleIssue> {
    check_rules(core, rules)
}

pub fn validate_rules_for_core(core: CoreKind, rules: &[String]) -> AppResult<()> {
    let issues = unsupported_rules_for_core(core, rules);
    if issues.is_empty() {
        return Ok(());
    }
    let details = issues
        .iter()
        .map(|issue| format!("{}×{}（{}）", issue.kind, issue.count, issue.reason))
        .collect::<Vec<_>>()
        .join("、");
    Err(AppError::bad_request(format!(
        "{} 存在无法完整表达的规则：{details}",
        core.label()
    )))
}

fn collect_rule_issues(core: CoreKind, rule: &str, issues: &mut Vec<RuleIssue>) {
    let parts = split_rule_fields(rule);
    let Some(kind) = parts.first().map(|kind| kind.to_ascii_uppercase()) else {
        return;
    };
    let supported = rule_support(core);
    let reason = if !supported.contains(&kind.as_str()) {
        Some(if kind == "IP-ASN" {
            "当前核心不支持 IP-ASN 规则".to_string()
        } else if matches!(kind.as_str(), "RULE-SET" | "SUB-RULE") {
            "本工具不生成 rule-providers，该类型不会生效".to_string()
        } else {
            "不支持该规则类型".to_string()
        })
    } else if core == CoreKind::SingBox && kind == "GEOIP" {
        let payload = parts
            .get(1)
            .map(|value| value.to_ascii_lowercase())
            .unwrap_or_default();
        (!singbox_geoip_codable(&payload))
            .then(|| format!("仅支持国家码或 private / LAN 的 GEOIP：{payload}"))
    } else {
        None
    };
    if let Some(reason) = reason {
        match issues.iter_mut().find(|issue| issue.kind == kind) {
            Some(issue) => issue.count += 1,
            None => issues.push(RuleIssue {
                kind: kind.clone(),
                count: 1,
                reason,
            }),
        }
    }
    if core == CoreKind::Mihomo && matches!(kind.as_str(), "AND" | "OR" | "NOT") {
        if let Some(expression) = parts.get(1).and_then(|value| strip_wrapped_parens(value)) {
            for group in split_rule_fields(&expression) {
                if let Some(content) = strip_wrapped_parens(&group) {
                    collect_rule_issues(core, &content, issues);
                }
            }
        }
    }
}

pub fn singbox_geoip_codable(payload: &str) -> bool {
    matches!(payload, "private" | "lan")
        || (payload.len() == 2 && payload.chars().all(|ch| ch.is_ascii_alphabetic()))
}
