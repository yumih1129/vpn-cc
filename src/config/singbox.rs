use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::config::mihomo::restrict_dir;
use crate::config::{
    default_rules, singbox_geoip_codable, split_rule_fields, validate_port, DnsOptions, Proxy,
    ProxyMode,
};
use crate::core::kind::CoreKind;
use crate::error::{AppError, AppResult};

pub struct SingBoxOptions {
    pub mixed_port: u16,
    pub controller_port: u16,
    pub secret: String,
    pub proxy_mode: ProxyMode,
    pub rules: Vec<String>,
    pub selected_node: String,
    pub dns: DnsOptions,
    pub schema: SingBoxSchema,
    pub lan_share: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SingBoxSchema {
    V12,
    V14,
}

impl SingBoxSchema {
    pub fn from_version(version: Option<&str>) -> AppResult<Self> {
        let Some(raw) = version.map(str::trim).filter(|value| !value.is_empty()) else {
            return Ok(Self::V12);
        };
        let Some((major, minor)) = parse_major_minor(raw) else {
            return Ok(Self::V12);
        };
        match (major, minor) {
            (major, minor) if (major, minor) >= (1, 14) => Ok(Self::V14),
            (major, minor) if (major, minor) >= (1, 12) => Ok(Self::V12),
            _ => Err(AppError::conflict(
                "sing-box 版本过低（需要 1.12 及以上），请执行 vpn-cc core install sing-box 升级",
            )),
        }
    }
}

fn parse_major_minor(raw: &str) -> Option<(u32, u32)> {
    let text = raw.trim_start_matches(|ch: char| !ch.is_ascii_digit());
    let mut parts = text.split('.');
    let major = parts
        .next()?
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect::<String>();
    let minor = parts
        .next()?
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect::<String>();
    Some((major.parse().ok()?, minor.parse().ok()?))
}

pub fn supported_rule_kinds() -> &'static [&'static str] {
    crate::config::rule_support(CoreKind::SingBox)
}

pub fn unsupported_rule_kinds(rules: &[String]) -> Vec<(String, usize)> {
    crate::config::check_rules(CoreKind::SingBox, rules)
        .into_iter()
        .map(|issue| (issue.kind, issue.count))
        .collect()
}

fn opt_str(proxy: &Proxy, key: &str) -> Option<String> {
    proxy.options.get(key).and_then(|value| match value {
        Value::String(text) if !text.is_empty() => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    })
}

fn opt_u64(proxy: &Proxy, key: &str) -> u64 {
    proxy
        .options
        .get(key)
        .and_then(|value| value.as_u64())
        .unwrap_or(0)
}

fn opt_bool(proxy: &Proxy, key: &str) -> bool {
    proxy
        .options
        .get(key)
        .and_then(|value| value.as_bool())
        .unwrap_or(false)
}

fn parse_mbps(raw: &str) -> Option<u64> {
    raw.split(|ch: char| !ch.is_ascii_digit())
        .find(|part| !part.is_empty())
        .and_then(|part| part.parse::<u64>().ok())
}

fn ws_opts(proxy: &Proxy) -> (String, Option<String>) {
    let opts = proxy
        .options
        .get("ws-opts")
        .and_then(|value| value.as_object());
    let path = opts
        .and_then(|opts| opts.get("path"))
        .and_then(|value| value.as_str())
        .filter(|value| !value.is_empty())
        .map(|value| value.to_string())
        .or_else(|| opt_str(proxy, "path"))
        .unwrap_or_else(|| "/".to_string());
    let host = opts
        .and_then(|opts| opts.get("headers"))
        .and_then(|value| value.as_object())
        .and_then(|headers| {
            headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case("host"))
                .and_then(|(_, value)| value.as_str())
                .map(|value| value.to_string())
        })
        .or_else(|| opt_str(proxy, "host"));
    (path, host)
}

fn h2_opts(proxy: &Proxy) -> (String, Option<String>) {
    let opts = proxy
        .options
        .get("h2-opts")
        .and_then(|value| value.as_object());
    let path = opts
        .and_then(|opts| opts.get("path"))
        .and_then(|value| value.as_str())
        .filter(|value| !value.is_empty())
        .map(|value| value.to_string())
        .or_else(|| opt_str(proxy, "path"))
        .unwrap_or_else(|| "/".to_string());
    let host = opts
        .and_then(|opts| opts.get("host"))
        .and_then(|value| match value {
            Value::Array(items) => items
                .iter()
                .find_map(|item| item.as_str().map(|text| text.to_string())),
            Value::String(text) => Some(text.clone()),
            _ => None,
        })
        .filter(|value| !value.is_empty())
        .or_else(|| opt_str(proxy, "host"));
    (path, host)
}

fn grpc_service(proxy: &Proxy) -> Option<String> {
    proxy
        .options
        .get("grpc-opts")
        .and_then(|value| value.as_object())
        .and_then(|opts| opts.get("grpc-service-name"))
        .and_then(|value| value.as_str())
        .filter(|value| !value.is_empty())
        .map(|value| value.to_string())
        .or_else(|| opt_str(proxy, "grpc-service-name"))
}

fn server_name(proxy: &Proxy) -> String {
    opt_str(proxy, "servername")
        .or_else(|| opt_str(proxy, "sni"))
        .unwrap_or_else(|| proxy.server.clone())
}

fn tls_settings(proxy: &Proxy) -> Option<Value> {
    let reality = proxy
        .options
        .get("reality-opts")
        .and_then(|value| value.as_object());
    if !proxy.is_tls() && !proxy.tls_by_protocol() && reality.is_none() {
        return None;
    }
    let mut tls = Map::new();
    tls.insert("enabled".to_string(), json!(true));
    tls.insert("server_name".to_string(), json!(server_name(proxy)));
    if opt_bool(proxy, "skip-cert-verify") {
        tls.insert("insecure".to_string(), json!(true));
    }
    let fingerprint = opt_str(proxy, "client-fingerprint");
    if let Some(reality) = reality {
        tls.insert(
            "utls".to_string(),
            json!({
                "enabled": true,
                "fingerprint": fingerprint.unwrap_or_else(|| "chrome".to_string())
            }),
        );
        let mut settings = Map::new();
        settings.insert("enabled".to_string(), json!(true));
        if let Some(key) = reality.get("public-key").and_then(|value| value.as_str()) {
            settings.insert("public_key".to_string(), json!(key));
        }
        if let Some(short_id) = reality.get("short-id").and_then(|value| value.as_str()) {
            settings.insert("short_id".to_string(), json!(short_id));
        }
        tls.insert("reality".to_string(), Value::Object(settings));
    } else if let Some(fingerprint) = fingerprint {
        tls.insert(
            "utls".to_string(),
            json!({ "enabled": true, "fingerprint": fingerprint }),
        );
    }
    Some(Value::Object(tls))
}

fn transport_settings(proxy: &Proxy) -> Option<Value> {
    match proxy.network().as_str() {
        "ws" => {
            let (path, host) = ws_opts(proxy);
            let mut transport = Map::new();
            transport.insert("type".to_string(), json!("ws"));
            transport.insert("path".to_string(), json!(path));
            if let Some(host) = host {
                transport.insert("headers".to_string(), json!({ "Host": host }));
            }
            Some(Value::Object(transport))
        }
        "grpc" => {
            let mut transport = Map::new();
            transport.insert("type".to_string(), json!("grpc"));
            if let Some(service) = grpc_service(proxy) {
                transport.insert("service_name".to_string(), json!(service));
            }
            Some(Value::Object(transport))
        }
        "h2" => {
            let (path, host) = h2_opts(proxy);
            let mut transport = Map::new();
            transport.insert("type".to_string(), json!("http"));
            transport.insert("path".to_string(), json!(path));
            if let Some(host) = host {
                transport.insert("host".to_string(), json!([host]));
            }
            Some(Value::Object(transport))
        }
        "httpupgrade" => {
            let (path, host) = ws_opts(proxy);
            let mut transport = Map::new();
            transport.insert("type".to_string(), json!("httpupgrade"));
            transport.insert("path".to_string(), json!(path));
            if let Some(host) = host {
                transport.insert("host".to_string(), json!(host));
            }
            Some(Value::Object(transport))
        }
        _ => None,
    }
}

fn build_outbound(proxy: &Proxy) -> Option<Value> {
    let kind = proxy.kind.to_ascii_lowercase();
    let mut out = Map::new();
    out.insert("tag".to_string(), json!(proxy.name.clone()));
    out.insert("server".to_string(), json!(proxy.server.clone()));
    out.insert("server_port".to_string(), json!(proxy.port));
    match kind.as_str() {
        "ss" | "shadowsocks" => {
            out.insert("type".to_string(), json!("shadowsocks"));
            out.insert("method".to_string(), json!(opt_str(proxy, "cipher")?));
            out.insert(
                "password".to_string(),
                json!(opt_str(proxy, "password").unwrap_or_default()),
            );
        }
        "vmess" => {
            out.insert("type".to_string(), json!("vmess"));
            out.insert("uuid".to_string(), json!(opt_str(proxy, "uuid")?));
            out.insert(
                "security".to_string(),
                json!(opt_str(proxy, "cipher").unwrap_or_else(|| "auto".to_string())),
            );
            out.insert("alter_id".to_string(), json!(opt_u64(proxy, "alterId")));
        }
        "vless" => {
            out.insert("type".to_string(), json!("vless"));
            out.insert("uuid".to_string(), json!(opt_str(proxy, "uuid")?));
            if let Some(flow) = opt_str(proxy, "flow") {
                out.insert("flow".to_string(), json!(flow));
            }
            out.insert("packet_encoding".to_string(), json!("xudp"));
        }
        "trojan" => {
            out.insert("type".to_string(), json!("trojan"));
            out.insert("password".to_string(), json!(opt_str(proxy, "password")?));
        }
        "hysteria2" | "hy2" => {
            out.insert("type".to_string(), json!("hysteria2"));
            out.insert(
                "password".to_string(),
                json!(opt_str(proxy, "password").unwrap_or_default()),
            );
            if let Some(obfs) = opt_str(proxy, "obfs") {
                let mut block = Map::new();
                block.insert("type".to_string(), json!(obfs));
                if let Some(password) = opt_str(proxy, "obfs-password") {
                    block.insert("password".to_string(), json!(password));
                }
                out.insert("obfs".to_string(), Value::Object(block));
            }
            if let Some(up) = opt_str(proxy, "up").and_then(|value| parse_mbps(&value)) {
                out.insert("up_mbps".to_string(), json!(up));
            }
            if let Some(down) = opt_str(proxy, "down").and_then(|value| parse_mbps(&value)) {
                out.insert("down_mbps".to_string(), json!(down));
            }
            if let Some(ports) = opt_str(proxy, "ports") {
                let ranges: Vec<String> = ports
                    .split(',')
                    .map(str::trim)
                    .filter(|token| !token.is_empty())
                    .map(|token| {
                        if let Some((start, end)) = token.split_once('-') {
                            format!("{}:{}", start.trim(), end.trim())
                        } else {
                            token.to_string()
                        }
                    })
                    .collect();
                if !ranges.is_empty() {
                    out.insert("server_ports".to_string(), json!(ranges));
                }
            }
            if let Some(interval) = opt_str(proxy, "hop-interval").filter(|value| !value.is_empty()) {
                let normalized = if interval.ends_with('s') {
                    interval
                } else {
                    format!("{interval}s")
                };
                out.insert("hop_interval".to_string(), json!(normalized));
            }
        }
        "socks5" | "socks" => {
            out.insert("type".to_string(), json!("socks"));
            out.insert("version".to_string(), json!("5"));
            if let Some(user) = opt_str(proxy, "username") {
                out.insert("username".to_string(), json!(user));
                out.insert(
                    "password".to_string(),
                    json!(opt_str(proxy, "password").unwrap_or_default()),
                );
            }
        }
        "http" => {
            out.insert("type".to_string(), json!("http"));
            if let Some(user) = opt_str(proxy, "username") {
                out.insert("username".to_string(), json!(user));
                out.insert(
                    "password".to_string(),
                    json!(opt_str(proxy, "password").unwrap_or_default()),
                );
            }
        }
        _ => return None,
    }
    if let Some(tls) = tls_settings(proxy) {
        out.insert("tls".to_string(), tls);
    }
    if let Some(transport) = transport_settings(proxy) {
        out.insert("transport".to_string(), transport);
    }
    Some(Value::Object(out))
}

const GEOSITE_RULE_SET_BASE: &str = "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set";
const GEOIP_RULE_SET_BASE: &str = "https://fastly.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set";

fn rule_set_file(prefix: &str, name: &str) -> (String, String) {
    let lower = name.trim().to_ascii_lowercase();
    let mapped = match lower.strip_suffix("-cn") {
        Some(base) if !base.is_empty() && !base.contains('!') && !base.contains('@') => {
            format!("{base}@cn")
        }
        _ => lower.clone(),
    };
    let file = format!("{prefix}-{mapped}.srs");
    let base = if prefix == "geosite" {
        GEOSITE_RULE_SET_BASE
    } else {
        GEOIP_RULE_SET_BASE
    };
    (
        file.trim_end_matches(".srs").to_string(),
        format!("{base}/{file}"),
    )
}

enum RulePolicy {
    Outbound(String),
    Reject,
}

fn target_policy(raw: &str, node_tags: &[String]) -> Option<RulePolicy> {
    match raw.trim() {
        "DIRECT" => Some(RulePolicy::Outbound("DIRECT".to_string())),
        "REJECT" => Some(RulePolicy::Reject),
        "PROXY" => Some(RulePolicy::Outbound("PROXY".to_string())),
        other if node_tags.iter().any(|tag| tag == other) => {
            Some(RulePolicy::Outbound(other.to_string()))
        }
        _ => None,
    }
}

fn push_rule_set(
    rule_sets: &mut Vec<Value>,
    tags: &mut Vec<String>,
    tag: String,
    url: String,
    schema: SingBoxSchema,
) {
    if tags.iter().any(|existing| existing == &tag) {
        return;
    }
    tags.push(tag.clone());
    let mut set = json!({
        "tag": tag,
        "type": "remote",
        "format": "binary",
        "url": url
    });
    match schema {
        SingBoxSchema::V14 => set["http_client"] = json!("direct-http"),
        SingBoxSchema::V12 => set["download_detour"] = json!("DIRECT"),
    }
    rule_sets.push(set);
}

fn port_match(payload: &str) -> Value {
    let text = payload.trim();
    if text.contains(',') {
        let mut ports: Vec<u16> = Vec::new();
        let mut ranges: Vec<String> = Vec::new();
        for token in text
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
        {
            if let Some((start, end)) = token.split_once('-') {
                ranges.push(format!("{}:{}", start.trim(), end.trim()));
            } else if token.contains(':') {
                ranges.push(token.to_string());
            } else if let Ok(port) = token.parse::<u16>() {
                ports.push(port);
            }
        }
        if ranges.is_empty() && !ports.is_empty() {
            return json!({ "port": ports });
        }
        if !ports.is_empty() {
            for port in ports {
                ranges.push(format!("{port}:{port}"));
            }
        }
        if !ranges.is_empty() {
            return json!({ "port_range": ranges });
        }
    }
    if let Some((start, end)) = text.split_once('-') {
        let range = format!("{}:{}", start.trim(), end.trim());
        return json!({ "port_range": [range] });
    }
    if text.contains(':') {
        return json!({ "port_range": [text] });
    }
    let value = match text.parse::<u16>() {
        Ok(port) => json!(port),
        Err(_) => json!(text),
    };
    json!({ "port": [value] })
}

fn build_route(
    options: &SingBoxOptions,
    node_tags: &[String],
) -> (Vec<Value>, Vec<Value>, Vec<String>, String) {
    if options.proxy_mode == ProxyMode::Global {
        return (Vec::new(), Vec::new(), Vec::new(), "PROXY".to_string());
    }
    let source = if options.rules.is_empty() {
        default_rules()
    } else {
        options.rules.clone()
    };
    let mut rules: Vec<Value> = vec![json!({ "action": "sniff", "timeout": "1s" })];
    let mut rule_sets: Vec<Value> = Vec::new();
    let mut rule_set_tags: Vec<String> = Vec::new();
    let mut final_tag = "PROXY".to_string();
    let mut final_reject = false;
    for line in source {
        let parts = split_rule_fields(&line);
        let Some(kind) = parts.first().map(|kind| kind.to_ascii_uppercase()) else {
            continue;
        };
        if kind == "MATCH" {
            match parts.get(1).map(|raw| raw.trim()) {
                Some(raw) => match target_policy(raw, node_tags) {
                    Some(RulePolicy::Outbound(tag)) => final_tag = tag,
                    Some(RulePolicy::Reject) => final_reject = true,
                    None => final_tag = "PROXY".to_string(),
                },
                None => final_tag = "PROXY".to_string(),
            }
            continue;
        }
        if parts.len() < 3 {
            continue;
        }
        let (payload_owned, policy_raw) = if kind == "DST-PORT" && parts.len() > 3 {
            (
                parts[1..parts.len() - 1].join(","),
                parts[parts.len() - 1].as_str(),
            )
        } else {
            (parts[1].clone(), parts[2].as_str())
        };
        let payload = payload_owned.as_str();
        let Some(policy) = target_policy(policy_raw, node_tags) else {
            continue;
        };
        let mut rule = match kind.as_str() {
            "DOMAIN" => json!({ "domain": [payload] }),
            "DOMAIN-SUFFIX" => json!({ "domain_suffix": [payload] }),
            "DOMAIN-KEYWORD" => json!({ "domain_keyword": [payload] }),
            "IP-CIDR" | "IP-CIDR6" => json!({ "ip_cidr": [payload] }),
            "PROCESS-NAME" => json!({ "process_name": [payload] }),
            "DST-PORT" => port_match(payload),
            "NETWORK" => json!({ "network": [payload.to_ascii_lowercase()] }),
            "GEOSITE" => {
                let (tag, url) = rule_set_file("geosite", payload);
                push_rule_set(
                    &mut rule_sets,
                    &mut rule_set_tags,
                    tag.clone(),
                    url,
                    options.schema,
                );
                json!({ "rule_set": [tag] })
            }
            "GEOIP" => {
                let lower = payload.to_ascii_lowercase();
                if matches!(lower.as_str(), "private" | "lan") {
                    json!({ "ip_is_private": true })
                } else if singbox_geoip_codable(&lower) {
                    let (tag, url) = rule_set_file("geoip", &lower);
                    push_rule_set(
                        &mut rule_sets,
                        &mut rule_set_tags,
                        tag.clone(),
                        url,
                        options.schema,
                    );
                    json!({ "rule_set": [tag] })
                } else {
                    continue;
                }
            }
            _ => continue,
        };
        match policy {
            RulePolicy::Outbound(tag) => rule["outbound"] = json!(tag),
            RulePolicy::Reject => rule["action"] = json!("reject"),
        }
        rules.push(rule);
    }
    if final_reject {
        rules.push(json!({ "action": "reject", "network": ["tcp", "udp"] }));
        final_tag = "DIRECT".to_string();
    }
    (rules, rule_sets, rule_set_tags, final_tag)
}

fn dns_server_value(raw: &str, tag: &str) -> Option<Value> {
    let value = raw.trim();
    let (scheme, rest) = match value.split_once("://") {
        Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
        None => ("udp".to_string(), value),
    };
    let (host, path) = match rest.split_once('/') {
        Some((host, path)) => (host.to_string(), format!("/{path}")),
        None => (rest.to_string(), String::new()),
    };
    if host.is_empty() {
        return None;
    }
    let kind = match scheme.as_str() {
        "system" | "dhcp" => "local",
        "udp" => "udp",
        "tcp" => "tcp",
        "tls" => "tls",
        "https" => "https",
        "quic" => "quic",
        "h3" => "h3",
        _ => return None,
    };
    if kind == "local" {
        return Some(json!({ "type": "local", "tag": tag }));
    }
    let mut server = json!({ "type": kind, "tag": tag, "server": host });
    if matches!(kind, "https" | "h3") && !path.is_empty() {
        server["path"] = json!(path);
    }
    Some(server)
}

fn build_dns(dns: &DnsOptions, rule_set_tags: &[String], schema: SingBoxSchema) -> Value {
    let mut servers: Vec<Value> = vec![json!({ "type": "local", "tag": "dns-local" })];
    let mut domestic_tags: Vec<String> = Vec::new();
    let mut foreign_tags: Vec<String> = Vec::new();
    let mut rules: Vec<Value> = Vec::new();
    if dns.enabled {
        for (index, raw) in dns.domestic.iter().enumerate() {
            let tag = format!("dns-cn-{index}");
            if let Some(server) = dns_server_value(raw, &tag) {
                servers.push(server);
                domestic_tags.push(tag);
            }
        }
        for (index, raw) in dns.foreign.iter().enumerate() {
            let tag = format!("dns-remote-{index}");
            if let Some(server) = dns_server_value(raw, &tag) {
                servers.push(server);
                foreign_tags.push(tag);
            }
        }
        if rule_set_tags.iter().any(|tag| tag == "geosite-private") {
            rules.push(json!({
                "rule_set": ["geosite-private"],
                "action": "route",
                "server": "dns-local"
            }));
        }
        if let Some(tag) = domestic_tags.first() {
            if rule_set_tags
                .iter()
                .any(|existing| existing == "geosite-cn")
            {
                rules.push(json!({
                    "rule_set": ["geosite-cn"],
                    "action": "route",
                    "server": tag
                }));
            }
        }
    }
    let final_server = foreign_tags
        .first()
        .cloned()
        .or_else(|| domestic_tags.first().cloned())
        .unwrap_or_else(|| "dns-local".to_string());
    let mut object = json!({
        "servers": servers,
        "rules": rules,
        "final": final_server
    });
    if schema == SingBoxSchema::V14 {
        object["strategy"] = json!("prefer_ipv4");
    }
    object
}

pub fn create_singbox_config(proxies: &[Proxy], options: &SingBoxOptions) -> AppResult<Value> {
    if proxies.is_empty() {
        return Err(AppError::conflict("请先导入至少一个可用节点"));
    }
    let mixed_port = validate_port(options.mixed_port as u32, "监听端口")?;
    let controller_port = validate_port(options.controller_port as u32, "核心控制端口")?;
    if mixed_port == controller_port {
        return Err(AppError::bad_request("监听端口与控制端口不能相同"));
    }
    if options.secret.len() < 24 {
        return Err(AppError::internal("核心控制密钥无效"));
    }
    let mut outbounds: Vec<Value> = Vec::new();
    let mut node_tags: Vec<String> = Vec::new();
    for proxy in proxies {
        if let Some(outbound) = build_outbound(proxy) {
            node_tags.push(proxy.name.clone());
            outbounds.push(outbound);
        }
    }
    if outbounds.is_empty() {
        return Err(AppError::conflict("订阅节点协议均不受 sing-box 支持"));
    }
    let selected = if node_tags.contains(&options.selected_node) {
        options.selected_node.clone()
    } else {
        node_tags[0].clone()
    };
    let mut group_members: Vec<Value> = node_tags.iter().map(|tag| json!(tag)).collect();
    group_members.push(json!("DIRECT"));
    let selector = json!({
        "type": "selector",
        "tag": "PROXY",
        "outbounds": group_members,
        "default": selected
    });
    let mut all: Vec<Value> = vec![selector];
    all.extend(outbounds);
    all.push(json!({ "type": "direct", "tag": "DIRECT" }));
    let (rules, rule_sets, rule_set_tags, final_tag) = build_route(options, &node_tags);
    let find_process = rules.iter().any(|rule| rule.get("process_name").is_some());
    let mut root = json!({
        "log": { "level": "info", "timestamp": true },
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{controller_port}"),
                "secret": options.secret
            },
            "cache_file": { "enabled": true, "path": "cache-singbox.db" }
        },
        "inbounds": [{
            "type": "mixed",
            "tag": "mixed-in",
            "listen": if options.lan_share { "0.0.0.0" } else { "127.0.0.1" },
            "listen_port": mixed_port
        }],
        "outbounds": all,
        "route": {
            "rules": rules,
            "rule_set": rule_sets,
            "final": final_tag,
            "find_process": find_process,
            "default_domain_resolver": { "server": "dns-local" }
        }
    });
    if options.schema == SingBoxSchema::V14 {
        root["http_clients"] = json!([{ "tag": "direct-http" }]);
        root["route"]["default_http_client"] = json!("direct-http");
    }
    root["dns"] = build_dns(&options.dns, &rule_set_tags, options.schema);
    Ok(root)
}

pub fn write_singbox_config(
    runtime_dir: &Path,
    proxies: &[Proxy],
    options: &SingBoxOptions,
) -> AppResult<PathBuf> {
    let config = create_singbox_config(proxies, options)?;
    let content = serde_json::to_string_pretty(&config)
        .map_err(|error| AppError::internal(format!("运行配置序列化失败：{error}")))?;
    fs::create_dir_all(runtime_dir)?;
    restrict_dir(runtime_dir);
    let path = runtime_dir.join("config-singbox.json");
    crate::store::atomic_write_text(&path, &content, true)?;
    Ok(path)
}
