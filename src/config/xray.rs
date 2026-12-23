use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::config::mihomo::restrict_dir;
use crate::config::{default_rules, validate_port, Proxy, ProxyMode};
use crate::core::kind::CoreKind;
use crate::error::{AppError, AppResult};

pub struct XrayOptions {
    pub mixed_port: u16,
    pub controller_port: u16,
    pub socks_port: Option<u16>,
    pub proxy_mode: ProxyMode,
    pub rules: Vec<String>,
    pub selected_node: String,
    pub geosite_ready: bool,
    pub geoip_ready: bool,
    pub dns: crate::config::DnsOptions,
    pub lan_share: bool,
}

pub fn supported_rule_kinds() -> &'static [&'static str] {
    crate::config::rule_support(CoreKind::Xray)
}

pub fn unsupported_rule_kinds(rules: &[String]) -> Vec<(String, usize)> {
    crate::config::check_rules(CoreKind::Xray, rules)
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

fn stream_settings(proxy: &Proxy) -> Value {
    let mut stream = Map::new();
    let network = proxy.network();
    let xray_network = match network.as_str() {
        "h2" => "http",
        other => other,
    };
    stream.insert("network".to_string(), json!(xray_network));
    let reality = proxy
        .options
        .get("reality-opts")
        .and_then(|value| value.as_object());
    if let Some(reality) = reality {
        stream.insert("security".to_string(), json!("reality"));
        let mut settings = Map::new();
        settings.insert("serverName".to_string(), json!(server_name(proxy)));
        if let Some(key) = reality.get("public-key").and_then(|value| value.as_str()) {
            settings.insert("publicKey".to_string(), json!(key));
        }
        if let Some(short_id) = reality.get("short-id").and_then(|value| value.as_str()) {
            settings.insert("shortId".to_string(), json!(short_id));
        }
        settings.insert(
            "fingerprint".to_string(),
            json!(opt_str(proxy, "client-fingerprint").unwrap_or_else(|| "chrome".to_string())),
        );
        settings.insert("spiderX".to_string(), json!("/"));
        stream.insert("realitySettings".to_string(), Value::Object(settings));
    } else if proxy.is_tls() || proxy.tls_by_protocol() {
        stream.insert("security".to_string(), json!("tls"));
        let mut settings = Map::new();
        settings.insert("serverName".to_string(), json!(server_name(proxy)));
        if opt_bool(proxy, "skip-cert-verify") {
            settings.insert("allowInsecure".to_string(), json!(true));
        }
        if let Some(fingerprint) = opt_str(proxy, "client-fingerprint") {
            settings.insert("fingerprint".to_string(), json!(fingerprint));
        }
        stream.insert("tlsSettings".to_string(), Value::Object(settings));
    }
    match network.as_str() {
        "ws" => {
            let (path, host) = ws_opts(proxy);
            let mut settings = Map::new();
            settings.insert("path".to_string(), json!(path));
            if let Some(host) = host {
                settings.insert("headers".to_string(), json!({ "Host": host }));
            }
            stream.insert("wsSettings".to_string(), Value::Object(settings));
        }
        "grpc" => {
            let mut settings = Map::new();
            if let Some(service) = grpc_service(proxy) {
                settings.insert("serviceName".to_string(), json!(service));
            }
            stream.insert("grpcSettings".to_string(), Value::Object(settings));
        }
        "h2" => {
            let (path, host) = h2_opts(proxy);
            let mut settings = Map::new();
            settings.insert("path".to_string(), json!(path));
            if let Some(host) = host {
                settings.insert("host".to_string(), json!([host]));
            }
            stream.insert("httpSettings".to_string(), Value::Object(settings));
        }
        _ => {}
    }
    Value::Object(stream)
}

fn build_outbound(proxy: &Proxy) -> Option<Value> {
    if proxy.network() == "httpupgrade" {
        return None;
    }
    let kind = proxy.kind.to_ascii_lowercase();
    let address = proxy.server.clone();
    let port = proxy.port;
    let (protocol, settings) = match kind.as_str() {
        "ss" | "shadowsocks" => (
            "shadowsocks",
            json!({
                "servers": [{
                    "address": address,
                    "port": port,
                    "method": opt_str(proxy, "cipher")?,
                    "password": opt_str(proxy, "password").unwrap_or_default()
                }]
            }),
        ),
        "vmess" => (
            "vmess",
            json!({
                "vnext": [{
                    "address": address,
                    "port": port,
                    "users": [{
                        "id": opt_str(proxy, "uuid")?,
                        "alterId": opt_u64(proxy, "alterId"),
                        "security": opt_str(proxy, "cipher").unwrap_or_else(|| "auto".to_string())
                    }]
                }]
            }),
        ),
        "vless" => {
            let mut user = json!({
                "id": opt_str(proxy, "uuid")?,
                "encryption": "none"
            });
            if let Some(flow) = opt_str(proxy, "flow") {
                user["flow"] = json!(flow);
            }
            (
                "vless",
                json!({ "vnext": [{ "address": address, "port": port, "users": [user] }] }),
            )
        }
        "trojan" => (
            "trojan",
            json!({
                "servers": [{
                    "address": address,
                    "port": port,
                    "password": opt_str(proxy, "password")?
                }]
            }),
        ),
        "socks5" | "socks" => {
            let mut server = json!({ "address": address, "port": port });
            if let Some(user) = opt_str(proxy, "username") {
                server["users"] = json!([{
                    "user": user,
                    "pass": opt_str(proxy, "password").unwrap_or_default()
                }]);
            }
            ("socks", json!({ "servers": [server] }))
        }
        "http" => {
            let mut server = json!({ "address": address, "port": port });
            if let Some(user) = opt_str(proxy, "username") {
                server["users"] = json!([{
                    "user": user,
                    "pass": opt_str(proxy, "password").unwrap_or_default()
                }]);
            }
            ("http", json!({ "servers": [server] }))
        }
        _ => return None,
    };
    Some(json!({
        "tag": proxy.name.clone(),
        "protocol": protocol,
        "settings": settings,
        "streamSettings": stream_settings(proxy)
    }))
}

fn target_tag(raw: &str, node_tags: &[String], selected: &str) -> Option<String> {
    match raw.trim() {
        "DIRECT" => Some("DIRECT".to_string()),
        "REJECT" => Some("REJECT".to_string()),
        "PROXY" => Some(selected.to_string()),
        other if node_tags.iter().any(|tag| tag == other) => Some(other.to_string()),
        _ => None,
    }
}

fn build_routing(
    _runtime_dir: &Path,
    options: &XrayOptions,
    node_tags: &[String],
    selected: &str,
) -> Vec<Value> {
    if options.proxy_mode == ProxyMode::Global {
        return vec![json!({ "type": "field", "network": "tcp,udp", "outboundTag": selected })];
    }
    let source = if options.rules.is_empty() {
        default_rules()
    } else {
        options.rules.clone()
    };
    let mut rules: Vec<Value> = Vec::new();
    let mut fallback = false;
    for line in source {
        let parts: Vec<&str> = line.split(',').map(|part| part.trim()).collect();
        let Some(kind) = parts.first().map(|kind| kind.to_uppercase()) else {
            continue;
        };
        if kind == "MATCH" {
            if let Some(target) = parts
                .get(1)
                .and_then(|raw| target_tag(raw, node_tags, selected))
            {
                rules.push(json!({ "type": "field", "network": "tcp,udp", "outboundTag": target }));
                fallback = true;
            }
            continue;
        }
        if parts.len() < 3 {
            continue;
        }
        let (payload, target_raw) = if kind == "DST-PORT" && parts.len() > 3 {
            (parts[1..parts.len() - 1].join(","), parts[parts.len() - 1])
        } else {
            (parts[1].to_string(), parts[2])
        };
        let payload = payload.as_str();
        let Some(target) = target_tag(target_raw, node_tags, selected) else {
            continue;
        };
        let rule = match kind.as_str() {
            "DOMAIN" => Some(json!({
                "type": "field",
                "domain": [format!("full:{payload}")],
                "outboundTag": target
            })),
            "DOMAIN-SUFFIX" => Some(json!({
                "type": "field",
                "domain": [format!("domain:{payload}")],
                "outboundTag": target
            })),
            "DOMAIN-KEYWORD" => Some(json!({
                "type": "field",
                "domain": [format!("keyword:{payload}")],
                "outboundTag": target
            })),
            "IP-CIDR" | "IP-CIDR6" => Some(json!({
                "type": "field",
                "ip": [payload],
                "outboundTag": target
            })),
            "GEOSITE" if options.geosite_ready => Some(json!({
                "type": "field",
                "domain": [format!("geosite:{payload}")],
                "outboundTag": target
            })),
            "GEOIP" if options.geoip_ready => Some(json!({
                "type": "field",
                "ip": [format!("geoip:{}", payload.to_ascii_lowercase())],
                "outboundTag": target
            })),
            "DST-PORT" => Some(json!({
                "type": "field",
                "port": payload,
                "outboundTag": target
            })),
            "NETWORK" => Some(json!({
                "type": "field",
                "network": payload.to_ascii_lowercase(),
                "outboundTag": target
            })),
            _ => None,
        };
        if let Some(rule) = rule {
            rules.push(rule);
        }
    }
    if !fallback {
        rules.push(json!({ "type": "field", "network": "tcp,udp", "outboundTag": selected }));
    }
    rules
}

fn xray_dns(options: &XrayOptions) -> Option<Value> {
    let dns = options.dns.sanitized();
    if !dns.enabled || !options.geosite_ready || !options.geoip_ready {
        return None;
    }
    let mut servers: Vec<Value> = Vec::new();
    for raw in &dns.domestic {
        servers.push(json!({
            "address": raw,
            "domains": ["geosite:cn"],
            "expectIPs": ["geoip:cn"]
        }));
    }
    for raw in &dns.foreign {
        servers.push(json!({ "address": raw }));
    }
    if servers.is_empty() {
        return None;
    }
    Some(json!({
        "servers": servers,
        "queryStrategy": "UseIPv4"
    }))
}

pub fn supports_proxy(proxy: &Proxy) -> bool {
    build_outbound(proxy).is_some()
}

pub fn build_probe_config(proxies: &[Proxy], ports: &[u16]) -> AppResult<Value> {
    if proxies.is_empty() || proxies.len() != ports.len() {
        return Err(AppError::bad_request(
            "测速节点与端口数量不匹配".to_string(),
        ));
    }
    let mut inbounds: Vec<Value> = Vec::with_capacity(proxies.len());
    let mut outbounds: Vec<Value> = Vec::with_capacity(proxies.len() + 2);
    let mut rules: Vec<Value> = Vec::with_capacity(proxies.len());
    for (index, (proxy, port)) in proxies.iter().zip(ports.iter()).enumerate() {
        let Some(outbound) = build_outbound(proxy) else {
            return Err(AppError::bad_request(format!(
                "节点 {} 不受 xray 支持",
                proxy.name
            )));
        };
        outbounds.push(outbound);
        let inbound_tag = format!("probe-in-{index}");
        inbounds.push(json!({
            "tag": inbound_tag,
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "http",
            "settings": { "timeout": 0 }
        }));
        rules.push(json!({
            "type": "field",
            "inboundTag": [inbound_tag],
            "outboundTag": proxy.name
        }));
    }
    outbounds.push(json!({ "tag": "DIRECT", "protocol": "freedom", "settings": {} }));
    outbounds.push(json!({ "tag": "REJECT", "protocol": "blackhole", "settings": {} }));
    Ok(json!({
        "log": { "loglevel": "warning" },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": { "domainStrategy": "IPIfNonMatch", "rules": rules }
    }))
}

pub fn create_xray_config(
    runtime_dir: &Path,
    proxies: &[Proxy],
    options: &XrayOptions,
) -> AppResult<Value> {
    if proxies.is_empty() {
        return Err(AppError::conflict("请先导入至少一个可用节点"));
    }
    let mixed_port = validate_port(options.mixed_port as u32, "监听端口")?;
    let controller_port = validate_port(options.controller_port as u32, "核心控制端口")?;
    if controller_port == mixed_port {
        return Err(AppError::bad_request("监听端口与控制端口不能相同"));
    }
    if let Some(socks_port) = options.socks_port {
        if socks_port == mixed_port {
            return Err(AppError::bad_request("监听端口与 SOCKS 端口不能相同"));
        }
        if socks_port == controller_port {
            return Err(AppError::bad_request("SOCKS 端口与控制端口不能相同"));
        }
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
        return Err(AppError::conflict("订阅节点协议均不受 xray 支持"));
    }
    let selected = if node_tags.contains(&options.selected_node) {
        options.selected_node.clone()
    } else {
        node_tags[0].clone()
    };
    outbounds.push(json!({ "tag": "DIRECT", "protocol": "freedom", "settings": {} }));
    outbounds.push(json!({ "tag": "REJECT", "protocol": "blackhole", "settings": {} }));
    let listen = if options.lan_share {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };
    let mut rules = build_routing(runtime_dir, options, &node_tags, &selected);
    rules.insert(
        0,
        json!({
            "type": "field",
            "inboundTag": ["api"],
            "outboundTag": "api"
        }),
    );
    let mut inbounds = vec![json!({
        "tag": "http-in",
        "listen": listen,
        "port": mixed_port,
        "protocol": "http",
        "settings": { "timeout": 0 },
        "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
    })];
    if let Some(socks_port) = options.socks_port {
        if socks_port != mixed_port {
            inbounds.push(json!({
                "tag": "socks-in",
                "listen": listen,
                "port": socks_port,
                "protocol": "socks",
                "settings": { "auth": "noauth", "udp": true },
                "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
            }));
        }
    }
    inbounds.push(json!({
        "tag": "api",
        "listen": "127.0.0.1",
        "port": controller_port,
        "protocol": "dokodemo-door",
        "settings": { "address": "127.0.0.1" }
    }));
    let mut root = json!({
        "log": { "loglevel": "warning" },
        "api": { "tag": "api", "services": ["StatsService"] },
        "stats": {},
        "policy": {
            "system": {
                "statsInboundUplink": true,
                "statsInboundDownlink": true,
                "statsOutboundUplink": true,
                "statsOutboundDownlink": true
            }
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": { "domainStrategy": "IPIfNonMatch", "rules": rules }
    });
    if let Some(dns) = xray_dns(options) {
        root["dns"] = dns;
    }
    Ok(root)
}

pub fn write_xray_config(
    runtime_dir: &Path,
    proxies: &[Proxy],
    options: &XrayOptions,
) -> AppResult<PathBuf> {
    let config = create_xray_config(runtime_dir, proxies, options)?;
    let content = serde_json::to_string_pretty(&config)
        .map_err(|error| AppError::internal(format!("运行配置序列化失败：{error}")))?;
    fs::create_dir_all(runtime_dir)?;
    restrict_dir(runtime_dir);
    let path = runtime_dir.join("config-xray.json");
    crate::store::atomic_write_text(&path, &content, true)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn proxy(name: &str, kind: &str, options: &[(&str, Value)]) -> Proxy {
        let mut map = BTreeMap::new();
        for (key, value) in options {
            map.insert(key.to_string(), value.clone());
        }
        Proxy {
            name: name.to_string(),
            kind: kind.to_string(),
            server: "example.com".to_string(),
            port: 443,
            options: map,
        }
    }

    fn options(mode: ProxyMode, socks_port: Option<u16>) -> XrayOptions {
        XrayOptions {
            mixed_port: 7890,
            controller_port: 9090,
            socks_port,
            proxy_mode: mode,
            rules: Vec::new(),
            selected_node: "A".to_string(),
            geosite_ready: true,
            geoip_ready: true,
            dns: crate::config::DnsOptions::default(),
            lan_share: false,
        }
    }

    #[test]
    fn httpupgrade_nodes_are_skipped_instead_of_breaking_startup() {
        let proxies = vec![
            proxy(
                "ws",
                "vless",
                &[("uuid", json!("id")), ("network", json!("ws"))],
            ),
            proxy(
                "upgrade",
                "vless",
                &[("uuid", json!("id")), ("network", json!("httpupgrade"))],
            ),
        ];
        let config = create_xray_config(Path::new("."), &proxies, &options(ProxyMode::Rule, None))
            .expect("生成 xray 配置");
        let tags: Vec<&str> = config["outbounds"]
            .as_array()
            .expect("出站列表")
            .iter()
            .filter_map(|item| item["tag"].as_str())
            .collect();
        assert!(tags.contains(&"ws"));
        assert!(!tags.contains(&"upgrade"));
    }

    #[test]
    fn h2_transport_uses_xray_http_network() {
        let proxies = vec![proxy(
            "A",
            "vless",
            &[
                ("uuid", json!("id")),
                ("network", json!("h2")),
                ("tls", json!(true)),
            ],
        )];
        let config = create_xray_config(Path::new("."), &proxies, &options(ProxyMode::Rule, None))
            .expect("生成 xray 配置");
        let stream = &config["outbounds"][0]["streamSettings"];
        assert_eq!(stream["network"], "http");
        assert_eq!(stream["httpSettings"]["path"], "/");
    }

    #[test]
    fn trojan_without_explicit_tls_still_uses_tls() {
        let proxies = vec![proxy("A", "trojan", &[("password", json!("pw"))])];
        let config = create_xray_config(Path::new("."), &proxies, &options(ProxyMode::Rule, None))
            .expect("生成 xray 配置");
        assert_eq!(config["outbounds"][0]["streamSettings"]["security"], "tls");
    }

    #[test]
    fn socks_inbound_is_added_when_port_available() {
        let proxies = vec![proxy(
            "A",
            "trojan",
            &[("password", json!("pw")), ("tls", json!(true))],
        )];
        let config = create_xray_config(
            Path::new("."),
            &proxies,
            &options(ProxyMode::Rule, Some(7891)),
        )
        .expect("生成 xray 配置");
        let inbounds = config["inbounds"].as_array().expect("入站列表");
        assert_eq!(inbounds.len(), 3);
        let socks = inbounds
            .iter()
            .find(|inbound| inbound["tag"] == "socks-in")
            .expect("socks 入站");
        assert_eq!(socks["protocol"], "socks");
        assert_eq!(socks["port"], 7891);
        assert!(inbounds.iter().any(|inbound| inbound["tag"] == "api"));
    }

    #[test]
    fn h2_transport_reads_h2_opts() {
        let proxies = vec![proxy(
            "A",
            "vless",
            &[
                ("uuid", json!("id")),
                ("network", json!("h2")),
                ("tls", json!(true)),
                (
                    "h2-opts",
                    json!({ "path": "/h2", "host": ["cdn.example.com"] }),
                ),
            ],
        )];
        let config = create_xray_config(Path::new("."), &proxies, &options(ProxyMode::Rule, None))
            .expect("生成 xray 配置");
        let settings = &config["outbounds"][0]["streamSettings"]["httpSettings"];
        assert_eq!(settings["path"], "/h2");
        assert_eq!(settings["host"][0], "cdn.example.com");
    }

    #[test]
    fn probe_config_maps_each_inbound_to_its_node() {
        let proxies = vec![
            proxy(
                "A",
                "vless",
                &[("uuid", json!("id-a")), ("tls", json!(true))],
            ),
            proxy("B", "trojan", &[("password", json!("pw-b"))]),
        ];
        let config = build_probe_config(&proxies, &[17890, 17891]).expect("生成测速配置");
        let inbounds = config["inbounds"].as_array().expect("入站列表");
        assert_eq!(inbounds.len(), 2);
        assert_eq!(inbounds[0]["port"], 17890);
        assert_eq!(inbounds[1]["port"], 17891);
        let rules = config["routing"]["rules"].as_array().expect("路由规则");
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["inboundTag"][0], inbounds[0]["tag"]);
        assert_eq!(rules[0]["outboundTag"], "A");
        assert_eq!(rules[1]["outboundTag"], "B");
        let outbounds = config["outbounds"].as_array().expect("出站列表");
        assert_eq!(outbounds.len(), 4);
        assert_eq!(outbounds[0]["tag"], "A");
        assert_eq!(outbounds[1]["tag"], "B");
        assert!(supports_proxy(&proxies[0]));
    }

    #[test]
    fn probe_config_rejects_mismatched_inputs() {
        let proxies = vec![proxy("A", "vless", &[("uuid", json!("id"))])];
        assert!(build_probe_config(&proxies, &[1, 2]).is_err());
        assert!(build_probe_config(&[], &[]).is_err());
    }
}
