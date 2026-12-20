use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::config::mihomo::restrict_dir;
use crate::config::{default_rules, validate_port, Proxy, ProxyMode};
use crate::error::{AppError, AppResult};

pub struct SingBoxOptions {
    pub mixed_port: u16,
    pub controller_port: u16,
    pub secret: String,
    pub proxy_mode: ProxyMode,
    pub rules: Vec<String>,
    pub selected_node: String,
}

const SUPPORTED_RULE_KINDS: [&str; 9] = [
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "IP-CIDR",
    "IP-CIDR6",
    "PROCESS-NAME",
    "GEOSITE",
    "GEOIP",
    "MATCH",
];

pub fn supported_rule_kinds() -> &'static [&'static str] {
    &SUPPORTED_RULE_KINDS
}

pub fn unsupported_rule_kinds(rules: &[String]) -> Vec<(String, usize)> {
    crate::config::xray::tally_unsupported(rules, &SUPPORTED_RULE_KINDS)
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

fn target_tag(raw: &str, node_tags: &[String]) -> Option<String> {
    match raw.trim() {
        "DIRECT" => Some("DIRECT".to_string()),
        "REJECT" => Some("REJECT".to_string()),
        "PROXY" => Some("PROXY".to_string()),
        other if node_tags.iter().any(|tag| tag == other) => Some(other.to_string()),
        _ => None,
    }
}

const GEOSITE_RULE_SET_BASE: &str = "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set";
const GEOIP_RULE_SET_BASE: &str = "https://fastly.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set";

fn rule_set_file(prefix: &str, name: &str) -> (String, String) {
    let lower = name.trim().to_ascii_lowercase();
    let mapped = match lower.strip_suffix("-cn") {
        Some(base) if !base.is_empty() => format!("{base}@cn"),
        _ => lower,
    };
    let file = format!("{prefix}-{mapped}.srs");
    let base = if prefix == "geosite" {
        GEOSITE_RULE_SET_BASE
    } else {
        GEOIP_RULE_SET_BASE
    };
    (file.trim_end_matches(".srs").to_string(), format!("{base}/{file}"))
}

fn build_route(options: &SingBoxOptions, node_tags: &[String]) -> (Vec<Value>, Vec<Value>, String) {
    if options.proxy_mode == ProxyMode::Global {
        return (Vec::new(), Vec::new(), "PROXY".to_string());
    }
    let source = if options.rules.is_empty() {
        default_rules()
    } else {
        options.rules.clone()
    };
    let mut rules: Vec<Value> = Vec::new();
    let mut rule_sets: Vec<Value> = Vec::new();
    let mut final_tag = "PROXY".to_string();
    for line in source {
        let parts: Vec<&str> = line.split(',').map(|part| part.trim()).collect();
        let Some(kind) = parts.first().map(|kind| kind.to_uppercase()) else {
            continue;
        };
        if kind == "MATCH" {
            if let Some(target) = parts.get(1).and_then(|raw| target_tag(raw, node_tags)) {
                final_tag = target;
            }
            continue;
        }
        if parts.len() < 3 {
            continue;
        }
        let payload = parts[1];
        let Some(target) = target_tag(parts[2], node_tags) else {
            continue;
        };
        let rule = match kind.as_str() {
            "DOMAIN" => Some(json!({ "domain": [payload], "outbound": target })),
            "DOMAIN-SUFFIX" => Some(json!({ "domain_suffix": [payload], "outbound": target })),
            "DOMAIN-KEYWORD" => Some(json!({ "domain_keyword": [payload], "outbound": target })),
            "IP-CIDR" | "IP-CIDR6" => Some(json!({ "ip_cidr": [payload], "outbound": target })),
            "PROCESS-NAME" => Some(json!({ "process_name": [payload], "outbound": target })),
            "GEOSITE" | "GEOIP" => {
                let prefix = if kind == "GEOSITE" { "geosite" } else { "geoip" };
                let (tag, url) = rule_set_file(prefix, payload);
                if !rule_sets.iter().any(|set| set["tag"] == tag) {
                    rule_sets.push(json!({
                        "tag": tag,
                        "type": "remote",
                        "format": "binary",
                        "url": url,
                        "http_client": "direct-http"
                    }));
                }
                Some(json!({ "rule_set": [tag], "outbound": target }))
            }
            _ => None,
        };
        if let Some(rule) = rule {
            rules.push(rule);
        }
    }
    (rules, rule_sets, final_tag)
}

pub fn create_singbox_config(proxies: &[Proxy], options: &SingBoxOptions) -> AppResult<Value> {
    if proxies.is_empty() {
        return Err(AppError::conflict("请先导入至少一个可用节点"));
    }
    let mixed_port = validate_port(options.mixed_port as u32, "本地代理端口")?;
    let controller_port = validate_port(options.controller_port as u32, "核心控制端口")?;
    if mixed_port == controller_port {
        return Err(AppError::bad_request("本地代理端口与控制端口不能相同"));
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
    all.push(json!({ "type": "block", "tag": "REJECT" }));
    let (rules, rule_sets, final_tag) = build_route(options, &node_tags);
    Ok(json!({
        "log": { "level": "info", "timestamp": true },
        "http_clients": [{ "tag": "direct-http" }],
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
            "listen": "127.0.0.1",
            "listen_port": mixed_port
        }],
        "outbounds": all,
        "route": {
            "rules": rules,
            "rule_set": rule_sets,
            "final": final_tag,
            "default_http_client": "direct-http"
        }
    }))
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
