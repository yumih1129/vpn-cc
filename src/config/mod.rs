pub mod mihomo;
pub mod singbox;
pub mod xray;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{AppError, AppResult};

pub const DEFAULT_RULES: [&str; 13] = [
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

pub const RULE_POLICIES: [&str; 3] = ["DIRECT", "REJECT", "PROXY"];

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
            _ => Err(AppError::bad_request("代理模式仅支持 global 或 rule")),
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

pub fn is_geosite_rule(rule: &str) -> bool {
    rule.trim_start().to_ascii_uppercase().starts_with("GEOSITE,")
}

pub fn is_geoip_rule(rule: &str) -> bool {
    rule.trim_start().to_ascii_uppercase().starts_with("GEOIP,")
}

pub fn is_geo_rule(rule: &str) -> bool {
    is_geosite_rule(rule) || is_geoip_rule(rule)
}

pub fn normalize_rules(raw_rules: &[String]) -> AppResult<Vec<String>> {
    if raw_rules.len() > 64 {
        return Err(AppError::bad_request("规则数量超过上限（64 条）"));
    }
    let mut rules = Vec::new();
    for raw in raw_rules {
        let parts: Vec<String> = raw
            .split(',')
            .map(|part| part.trim().to_string())
            .filter(|part| !part.is_empty())
            .collect();
        if parts.len() < 2 || parts.len() > 6 {
            return Err(AppError::bad_request(format!("规则格式无效：{}", raw.trim())));
        }
        if parts.join(",").chars().count() > 256 {
            return Err(AppError::bad_request("单条规则过长（上限 256 字符）"));
        }
        let kind = parts[0].to_uppercase();
        let mut kind_chars = kind.chars();
        let valid_kind = matches!(kind_chars.next(), Some(first) if first.is_ascii_uppercase())
            && kind_chars.all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '-');
        if !valid_kind {
            return Err(AppError::bad_request(format!("规则类型无效：{}", parts.join(","))));
        }
        let mut normalized = Vec::with_capacity(parts.len());
        normalized.push(kind);
        for part in parts.iter().skip(1) {
            let upper = part.to_uppercase();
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
        rules.push(normalized.join(","));
    }
    if rules.is_empty() {
        return Err(AppError::bad_request("至少需要一条分流规则"));
    }
    Ok(rules)
}
