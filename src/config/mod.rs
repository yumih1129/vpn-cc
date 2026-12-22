pub mod mihomo;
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
pub const DEFAULT_DNS_FOREIGN: [&str; 2] = ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"];
pub const MAX_DNS_SERVERS: usize = 4;

const MIHOMO_RULE_KINDS: [&str; 22] = [
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-WILDCARD",
    "DOMAIN-REGEX",
    "GEOSITE",
    "GEOIP",
    "IP-CIDR",
    "IP-CIDR6",
    "IP-SUFFIX",
    "IP-ASN",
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
            Self::Global => "全局代理",
            Self::Rule => "规则代理",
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

pub fn normalize_dns_servers(raw: &[String]) -> AppResult<Vec<String>> {
    let mut servers: Vec<String> = Vec::new();
    for item in raw {
        let value = item.trim();
        if value.is_empty() {
            continue;
        }
        if value.chars().count() > 200
            || value.chars().any(|ch| ch.is_whitespace() || ch.is_control())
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
        if host.is_empty() {
            return Err(AppError::bad_request(format!("DNS 上游地址无效：{value}")));
        }
        if scheme.is_none()
            && !host
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | ':' | '-' | '_' | '[' | ']'))
        {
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

const MIHOMO_DNS_SCHEMES: [&str; 8] = [
    "udp", "tcp", "tls", "https", "quic", "h3", "dhcp", "system",
];
const XRAY_DNS_SCHEMES: [&str; 3] = ["udp", "tcp", "https"];
const SINGBOX_DNS_SCHEMES: [&str; 8] = [
    "udp", "tcp", "tls", "https", "quic", "h3", "dhcp", "system",
];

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
    pub delay: Option<u32>,
    pub alive: Option<bool>,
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
        delay: None,
        alive: None,
    }
}

pub fn validate_port(value: u32, label: &str) -> AppResult<u16> {
    if !(1..=65535).contains(&value) {
        return Err(AppError::bad_request(format!("{label}必须是 1–65535 之间的整数")));
    }
    Ok(value as u16)
}

pub fn default_rules() -> Vec<String> {
    DEFAULT_RULES.iter().map(|rule| rule.to_string()).collect()
}

pub fn split_rule_fields(rule: &str) -> Vec<String> {
    let mut fields: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;
    for ch in rule.chars() {
        match ch {
            '(' => {
                depth += 1;
                current.push(ch);
            }
            ')' => {
                depth = depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if depth == 0 => {
                fields.push(current.clone());
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    fields.push(current);
    fields
        .into_iter()
        .map(|field| field.trim().to_string())
        .filter(|field| !field.is_empty())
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
    contains_rule_kind(rule, "GEOIP")
}

pub fn is_geo_rule(rule: &str) -> bool {
    is_geosite_rule(rule) || is_geoip_rule(rule)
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
            && fields.get(1).is_some_and(|nested| {
                expression_contains_rule_kind(nested, target, depth - 1)
            })
        {
            return true;
        }
    }
    false
}

pub fn is_match_rule(rule: &str) -> bool {
    rule_kind(rule) == "MATCH"
}

fn normalize_rule(raw: &str) -> AppResult<Option<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(None);
    }
    let parts = split_rule_fields(trimmed);
    if parts.len() < 2 {
        return Err(AppError::bad_request(format!("规则格式无效：{trimmed}")));
    }
    let kind = parts[0].to_ascii_uppercase();
    let mut kind_chars = kind.chars();
    let valid_kind = matches!(kind_chars.next(), Some(first) if first.is_ascii_uppercase())
        && kind_chars.all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '-');
    if !valid_kind {
        return Err(AppError::bad_request(format!(
            "规则类型无效：{}",
            parts.join(",")
        )));
    }
    let mut normalized = Vec::with_capacity(parts.len());
    normalized.push(kind);
    for part in parts.iter().skip(1) {
        let upper = part.to_ascii_uppercase();
        if RULE_POLICIES.contains(&upper.as_str()) {
            normalized.push(upper);
        } else {
            normalized.push(part.clone());
        }
    }
    if !normalized
        .iter()
        .skip(1)
        .any(|part| RULE_POLICIES.contains(&part.as_str()))
    {
        return Err(AppError::bad_request(format!(
            "规则缺少 DIRECT / REJECT / PROXY 出口：{}",
            normalized.join(",")
        )));
    }
    let joined = normalized.join(",");
    if joined.chars().count() > 256 {
        return Err(AppError::bad_request("单条规则过长（上限 256 字符）"));
    }
    Ok(Some(joined))
}

pub fn normalize_rules(raw_rules: &[String]) -> AppResult<Vec<String>> {
    let mut rules: Vec<String> = Vec::new();
    for raw in raw_rules {
        if let Some(rule) = normalize_rule(raw)? {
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
    if rules.len() > MAX_RULES {
        return Err(AppError::bad_request(format!(
            "规则数量超过上限（{MAX_RULES} 条，未包含 MATCH 兜底规则时需为其预留 1 条）"
        )));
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
    let supported = rule_support(core);
    let mut issues: Vec<RuleIssue> = Vec::new();
    for rule in rules {
        let kind = rule_kind(rule);
        if kind.is_empty() {
            continue;
        }
        let reason = if !supported.contains(&kind.as_str()) {
            if kind == "RULE-SET" || kind == "SUB-RULE" {
                Some("本工具不生成 rule-providers，该类型不会生效".to_string())
            } else {
                Some("不支持该规则类型".to_string())
            }
        } else if core == CoreKind::SingBox && kind == "GEOIP" {
            let payload = split_rule_fields(rule)
                .get(1)
                .map(|value| value.to_ascii_lowercase())
                .unwrap_or_default();
            if !singbox_geoip_codable(&payload) {
                Some(format!(
                    "仅支持国家码或 private / LAN 的 GEOIP：{payload}"
                ))
            } else {
                None
            }
        } else {
            None
        };
        if let Some(reason) = reason {
            match issues.iter_mut().find(|issue| issue.kind == kind) {
                Some(issue) => issue.count += 1,
                None => issues.push(RuleIssue {
                    kind,
                    count: 1,
                    reason,
                }),
            }
        }
    }
    issues
}

pub fn singbox_geoip_codable(payload: &str) -> bool {
    matches!(payload, "private" | "lan")
        || (payload.len() == 2 && payload.chars().all(|ch| ch.is_ascii_alphabetic()))
}
