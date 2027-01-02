use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::config::mihomo::restrict_dir;
use crate::config::{
    alpn_values, default_rules, normalize_rules_for_nodes, split_rule_fields, validate_dns_options,
    validate_port, validate_rule_payload, validate_rules_for_core, NodeTags, Proxy, ProxyMode,
};
use crate::core::kind::CoreKind;
use crate::error::{AppError, AppResult};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XraySchema {
    Nested,
    Flat,
}

impl XraySchema {
    pub fn from_version(version: Option<&str>) -> Self {
        match version.and_then(crate::install::version_parts) {
            Some((major, minor, _)) if (major, minor) < (26, 12) => Self::Nested,
            _ => Self::Flat,
        }
    }
}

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
    pub profile_rules: bool,
    pub tun: bool,
    pub tun_interface: String,
    pub schema: XraySchema,
}

pub fn has_no_resolve_rules(rules: &[String]) -> bool {
    rules
        .iter()
        .any(|rule| crate::config::rule_has_no_resolve(rule))
}

pub fn without_no_resolve(rules: &[String]) -> Vec<String> {
    rules
        .iter()
        .map(|rule| {
            let mut parts = crate::config::split_rule_fields(rule);
            if parts
                .last()
                .is_some_and(|field| field.eq_ignore_ascii_case("no-resolve"))
            {
                parts.pop();
            }
            parts.join(",")
        })
        .collect()
}

fn opt_str(proxy: &Proxy, key: &str) -> Option<String> {
    proxy.options.get(key).and_then(|value| match value {
        Value::String(text) if !text.is_empty() => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    })
}

fn opt_uuid(proxy: &Proxy) -> Option<String> {
    let uuid = opt_str(proxy, "uuid")?;
    let uuid = uuid.trim();
    (!uuid.is_empty()).then(|| uuid.to_string())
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

fn ws_opts(proxy: &Proxy) -> AppResult<(String, Map<String, Value>)> {
    let empty_opts = Map::new();
    let opts = match proxy.options.get("ws-opts") {
        None => &empty_opts,
        Some(Value::Object(opts)) => opts,
        Some(_) => return Err(AppError::bad_request("节点 ws-opts 须为对象")),
    };
    let path = opts
        .get("path")
        .and_then(|value| value.as_str())
        .filter(|value| !value.is_empty())
        .map(|value| value.to_string())
        .or_else(|| opt_str(proxy, "path"))
        .unwrap_or_else(|| "/".to_string());
    let mut headers = match opts.get("headers") {
        None => Map::new(),
        Some(Value::Object(headers)) => headers.clone(),
        Some(_) => return Err(AppError::bad_request("节点 ws-opts.headers 须为对象")),
    };
    for (key, value) in &headers {
        if value
            .as_str()
            .is_none_or(|value| value.is_empty() || value.chars().any(char::is_control))
            || key.is_empty()
            || !key.chars().all(|ch| {
                ch.is_ascii_alphanumeric()
                    || matches!(
                        ch,
                        '!' | '#'
                            | '$'
                            | '%'
                            | '&'
                            | '\''
                            | '*'
                            | '+'
                            | '-'
                            | '.'
                            | '^'
                            | '_'
                            | '`'
                            | '|'
                            | '~'
                    )
            })
        {
            return Err(AppError::bad_request("节点 WebSocket headers 无效"));
        }
    }
    if let Some(host) = opt_str(proxy, "host") {
        if !headers.keys().any(|key| key.eq_ignore_ascii_case("host")) {
            headers.insert("Host".to_string(), json!(host));
        }
    }
    Ok((path, headers))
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

fn stream_settings(proxy: &Proxy) -> Option<Value> {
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
        settings.insert(
            "spiderX".to_string(),
            json!(reality
                .get("spider-x")
                .and_then(|value| value.as_str())
                .filter(|value| !value.is_empty())
                .unwrap_or("/")),
        );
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
        if let Some(alpn) = proxy.options.get("alpn").and_then(alpn_values) {
            settings.insert("alpn".to_string(), json!(alpn));
        }
        stream.insert("tlsSettings".to_string(), Value::Object(settings));
    }
    match network.as_str() {
        "ws" => {
            let (path, headers) = ws_opts(proxy).ok()?;
            let mut settings = Map::new();
            settings.insert("path".to_string(), json!(path));
            if !headers.is_empty() {
                settings.insert("headers".to_string(), Value::Object(headers));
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
    Some(Value::Object(stream))
}

fn build_outbound(proxy: &Proxy, tag: &str, schema: XraySchema) -> Option<Value> {
    if proxy.network() == "httpupgrade" {
        return None;
    }
    let kind = proxy.kind.to_ascii_lowercase();
    if matches!(kind.as_str(), "ss" | "shadowsocks") && proxy.options.contains_key("plugin") {
        return None;
    }
    if proxy.options.contains_key("reality-opts") && proxy.options.contains_key("alpn") {
        return None;
    }
    if proxy.options.contains_key("packet-encoding") {
        return None;
    }
    let address = proxy.server.clone();
    let port = proxy.port;
    let (protocol, settings) = match schema {
        XraySchema::Flat => build_flat_settings(proxy, &kind, &address, port)?,
        XraySchema::Nested => build_nested_settings(proxy, &kind, &address, port)?,
    };
    Some(json!({
        "tag": tag,
        "protocol": protocol,
        "settings": settings,
        "streamSettings": stream_settings(proxy)?
    }))
}

fn build_flat_settings(
    proxy: &Proxy,
    kind: &str,
    address: &str,
    port: u16,
) -> Option<(&'static str, Value)> {
    let settings = match kind {
        "ss" | "shadowsocks" => (
            "shadowsocks",
            json!({
                "address": address,
                "port": port,
                "method": opt_str(proxy, "cipher")?,
                "password": opt_str(proxy, "password").unwrap_or_default()
            }),
        ),
        "vmess" => (
            "vmess",
            json!({
                "address": address,
                "port": port,
                "id": opt_uuid(proxy)?,
                "security": opt_str(proxy, "cipher").unwrap_or_else(|| "auto".to_string())
            }),
        ),
        "vless" => {
            let mut settings = json!({
                "address": address,
                "port": port,
                "id": opt_uuid(proxy)?,
                "encryption": opt_str(proxy, "encryption").unwrap_or_else(|| "none".to_string())
            });
            if let Some(flow) = opt_str(proxy, "flow") {
                settings["flow"] = json!(flow);
            }
            ("vless", settings)
        }
        "trojan" => (
            "trojan",
            json!({
                "address": address,
                "port": port,
                "password": opt_str(proxy, "password")?
            }),
        ),
        "socks5" | "socks" => {
            let mut settings = json!({ "address": address, "port": port });
            if let Some(user) = opt_str(proxy, "username") {
                settings["user"] = json!(user);
                settings["pass"] = json!(opt_str(proxy, "password").unwrap_or_default());
            }
            ("socks", settings)
        }
        "http" => {
            let mut settings = json!({ "address": address, "port": port });
            if let Some(user) = opt_str(proxy, "username") {
                settings["user"] = json!(user);
                settings["pass"] = json!(opt_str(proxy, "password").unwrap_or_default());
            }
            ("http", settings)
        }
        _ => return None,
    };
    Some(settings)
}

fn build_nested_settings(
    proxy: &Proxy,
    kind: &str,
    address: &str,
    port: u16,
) -> Option<(&'static str, Value)> {
    let settings = match kind {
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
                        "id": opt_uuid(proxy)?,
                        "alterId": opt_u64(proxy, "alterId"),
                        "security": opt_str(proxy, "cipher").unwrap_or_else(|| "auto".to_string())
                    }]
                }]
            }),
        ),
        "vless" => {
            let mut user = json!({
                "id": opt_uuid(proxy)?,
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
    Some(settings)
}

fn target_tag(raw: &str, tags: &NodeTags, selected: &str) -> Option<String> {
    match raw.trim() {
        "DIRECT" => Some("DIRECT".to_string()),
        "REJECT" => Some("REJECT".to_string()),
        "PROXY" => Some(selected.to_string()),
        other => tags.resolve(other),
    }
}

fn build_routing(
    _runtime_dir: &Path,
    options: &XrayOptions,
    tags: &NodeTags,
    selected: &str,
    source: &[String],
) -> AppResult<Vec<Value>> {
    if options.proxy_mode == ProxyMode::Global {
        return Ok(vec![
            json!({ "type": "field", "network": "tcp,udp", "outboundTag": selected }),
        ]);
    }
    let mut rules: Vec<Value> = Vec::new();
    let mut fallback = false;
    for line in source {
        let parts = split_rule_fields(line);
        let Some(kind) = parts.first().map(|kind| kind.to_uppercase()) else {
            return Err(AppError::bad_request(format!("规则格式无效：{line}")));
        };
        if kind == "MATCH" {
            let Some(target) = parts.get(1).and_then(|raw| target_tag(raw, tags, selected)) else {
                return Err(AppError::bad_request(format!("MATCH 规则出口无效：{line}")));
            };
            rules.push(json!({ "type": "field", "network": "tcp,udp", "outboundTag": target }));
            fallback = true;
            continue;
        }
        if parts.len() < 3 {
            return Err(AppError::bad_request(format!("规则缺少载荷或出口：{line}")));
        }
        let (payload, target) = if kind == "DST-PORT" {
            let Some(target_index) = (2..parts.len())
                .rev()
                .find(|index| target_tag(parts[*index].as_str(), tags, selected).is_some())
            else {
                return Err(AppError::bad_request(format!("规则出口无效：{line}")));
            };
            let Some(target) = target_tag(parts[target_index].as_str(), tags, selected) else {
                return Err(AppError::bad_request(format!("规则出口无效：{line}")));
            };
            (parts[1..target_index].join(","), target)
        } else {
            let Some(target) = target_tag(parts[2].as_str(), tags, selected) else {
                return Err(AppError::bad_request(format!("规则出口无效：{line}")));
            };
            (parts[1].clone(), target)
        };
        let payload = payload.as_str();
        if !validate_rule_payload(&kind, payload) {
            return Err(AppError::bad_request(format!("规则载荷无效：{line}")));
        }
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
            "GEOSITE" | "GEOIP" => None,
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
            _ => return Err(AppError::bad_request(format!("规则类型无法表达：{kind}"))),
        };
        if let Some(rule) = rule {
            rules.push(rule);
        }
    }
    if !fallback {
        rules.push(json!({ "type": "field", "network": "tcp,udp", "outboundTag": selected }));
    }
    Ok(rules)
}

fn xray_dns(options: &XrayOptions) -> Option<Value> {
    let dns = options.dns.sanitized();
    if !dns.enabled {
        return None;
    }
    let mut servers: Vec<Value> = Vec::new();
    for raw in &dns.domestic {
        let mut server = json!({ "address": raw });
        if options.geosite_ready {
            server["domains"] = json!(["geosite:cn"]);
            server["skipFallback"] = json!(true);
        }
        if options.geoip_ready {
            server["expectIPs"] = json!(["geoip:cn"]);
        }
        servers.push(server);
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
    build_outbound(proxy, "probe", XraySchema::Flat).is_some()
}

pub fn build_probe_config(
    proxies: &[Proxy],
    ports: &[u16],
    schema: XraySchema,
    bind_interface: Option<&str>,
) -> AppResult<Value> {
    if proxies.is_empty() || proxies.len() != ports.len() {
        return Err(AppError::bad_request(
            "测速节点与端口数量不匹配".to_string(),
        ));
    }
    let mut inbounds: Vec<Value> = Vec::with_capacity(proxies.len());
    let mut outbounds: Vec<Value> = Vec::with_capacity(proxies.len() + 2);
    let mut rules: Vec<Value> = Vec::with_capacity(proxies.len());
    let tags = NodeTags::new(proxies)?;
    let mut used_ports = std::collections::HashSet::new();
    for (index, (proxy, port)) in proxies.iter().zip(ports.iter()).enumerate() {
        let port = validate_port(*port as u32, "测速端口")?;
        if !used_ports.insert(port) {
            return Err(AppError::bad_request("测速端口不能重复"));
        }
        let tag = tags
            .tag_at(index)
            .ok_or_else(|| AppError::internal("节点 tag 映射缺失"))?;
        let Some(mut outbound) = build_outbound(proxy, tag, schema) else {
            return Err(AppError::bad_request(format!(
                "节点 {} 不受 xray 支持",
                proxy.name
            )));
        };
        if let Some(interface) = bind_interface {
            if let Some(object) = outbound.as_object_mut() {
                if !object.contains_key("streamSettings") {
                    object.insert("streamSettings".to_string(), json!({}));
                }
                if let Some(stream) = object
                    .get_mut("streamSettings")
                    .and_then(|value| value.as_object_mut())
                {
                    stream.insert("sockopt".to_string(), json!({ "interface": interface }));
                }
            }
        }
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
            "outboundTag": tag
        }));
    }
    outbounds.push(json!({ "tag": "DIRECT", "protocol": "freedom", "settings": {} }));
    outbounds.push(json!({ "tag": "REJECT", "protocol": "blackhole", "settings": {} }));
    Ok(json!({
        "log": { "loglevel": "warning" },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": { "domainStrategy": "AsIs", "rules": rules }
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
        let socks_port = validate_port(socks_port as u32, "SOCKS 端口")?;
        if socks_port == mixed_port {
            return Err(AppError::bad_request("监听端口与 SOCKS 端口不能相同"));
        }
        if socks_port == controller_port {
            return Err(AppError::bad_request("SOCKS 端口与控制端口不能相同"));
        }
    }
    validate_dns_options(&options.dns)?;
    crate::config::check_dns_for(CoreKind::Xray, &options.dns)?;
    let mut outbounds: Vec<Value> = Vec::new();
    let supported: Vec<&Proxy> = proxies
        .iter()
        .filter(|proxy| supports_proxy(proxy))
        .collect();
    let tags = NodeTags::from_proxies(supported.iter().copied())?;
    let source = if options.proxy_mode == ProxyMode::Rule {
        let source = if options.rules.is_empty() {
            without_no_resolve(&default_rules())
        } else {
            options.rules.clone()
        };
        let source = if options.profile_rules {
            crate::config::normalize_profile_rules_for_nodes(&source, &tags)?
        } else {
            normalize_rules_for_nodes(&source, &tags)?
        };
        if has_no_resolve_rules(&source) {
            return Err(AppError::bad_request(
                "Xray 不支持逐规则 no-resolve，请先移除该选项后再生成配置",
            ));
        }
        validate_rules_for_core(CoreKind::Xray, &source)?;
        source
    } else {
        Vec::new()
    };
    for (index, proxy) in supported.iter().enumerate() {
        if let Some(outbound) = build_outbound(
            proxy,
            tags.tag_at(index)
                .ok_or_else(|| AppError::internal("节点 tag 映射缺失"))?,
            options.schema,
        ) {
            outbounds.push(outbound);
        }
    }
    if outbounds.is_empty() {
        return Err(AppError::conflict("订阅节点协议均不受 xray 支持"));
    }
    let selected = tags.selected(&options.selected_node);
    outbounds.push(json!({ "tag": "DIRECT", "protocol": "freedom", "settings": {} }));
    outbounds.push(json!({ "tag": "REJECT", "protocol": "blackhole", "settings": {} }));
    let listen = if options.lan_share {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };
    let api_tag = "api".to_string();
    let mut rules = build_routing(runtime_dir, options, &tags, &selected, &source)?;
    rules.insert(
        0,
        json!({
            "type": "field",
            "inboundTag": [api_tag.clone()],
            "outboundTag": api_tag.clone()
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
        "tag": api_tag.clone(),
        "listen": "127.0.0.1",
        "port": controller_port,
        "protocol": "dokodemo-door",
        "settings": { "address": "127.0.0.1" }
    }));
    if options.tun {
        inbounds.push(json!({
            "tag": "tun-in",
            "protocol": "tun",
            "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] },
            "settings": {
                "name": options.tun_interface.as_str(),
                "mtu": 1500,
                "gateway": ["172.19.0.1/30"],
                "dns": ["1.1.1.1"],
                "autoSystemRoutingTable": ["0.0.0.0/0", "::/0"],
                "autoOutboundsInterface": "auto",
                "autoSystemWfpBlockLeak": ["dns"]
            }
        }));
    }
    let loglevel = if options.tun { "info" } else { "warning" };
    let mut root = json!({
        "log": { "loglevel": loglevel },
        "api": { "tag": api_tag, "services": ["StatsService"] },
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
            profile_rules: false,
            tun: false,
            tun_interface: "vpn-cc-tun".to_string(),
            schema: XraySchema::Flat,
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
    fn outbounds_use_flat_settings_schema() {
        let proxies = vec![
            proxy(
                "vless-node",
                "vless",
                &[
                    ("uuid", json!("11111111-1111-4111-8111-111111111111")),
                    ("network", json!("ws")),
                    ("encryption", json!("mlkem768x25519plus.native.0rtt.demo")),
                    ("flow", json!("xtls-rprx-vision")),
                ],
            ),
            proxy(
                "vmess-node",
                "vmess",
                &[
                    ("uuid", json!("22222222-2222-4222-8222-222222222222")),
                    ("cipher", json!("aes-128-gcm")),
                    ("alterId", json!(0)),
                ],
            ),
            proxy("trojan-node", "trojan", &[("password", json!("pw"))]),
            proxy(
                "ss-node",
                "shadowsocks",
                &[("cipher", json!("aes-256-gcm")), ("password", json!("pw"))],
            ),
            proxy(
                "socks-node",
                "socks5",
                &[("username", json!("u")), ("password", json!("p"))],
            ),
            proxy(
                "http-node",
                "http",
                &[("username", json!("u")), ("password", json!("p"))],
            ),
        ];
        let mut opts = options(ProxyMode::Global, None);
        opts.selected_node = "vless-node".to_string();
        let config = create_xray_config(Path::new("."), &proxies, &opts).expect("生成 xray 配置");
        let outbounds = config["outbounds"].as_array().expect("出站列表");
        let find = |tag: &str| {
            outbounds
                .iter()
                .find(|item| item["tag"] == tag)
                .unwrap_or_else(|| panic!("缺少出站 {tag}"))
        };
        for tag in [
            "vless-node",
            "vmess-node",
            "trojan-node",
            "ss-node",
            "socks-node",
            "http-node",
        ] {
            let settings = &find(tag)["settings"];
            assert_eq!(settings["address"], "example.com");
            assert_eq!(settings["port"], 443);
            assert!(settings.get("vnext").is_none());
            assert!(settings.get("servers").is_none());
        }
        let vless = &find("vless-node")["settings"];
        assert_eq!(vless["encryption"], "mlkem768x25519plus.native.0rtt.demo");
        assert_eq!(vless["flow"], "xtls-rprx-vision");
        let vmess = &find("vmess-node")["settings"];
        assert_eq!(vmess["security"], "aes-128-gcm");
        assert!(vmess.get("alterId").is_none());
        let trojan = &find("trojan-node")["settings"];
        assert_eq!(trojan["password"], "pw");
        let ss = &find("ss-node")["settings"];
        assert_eq!(ss["method"], "aes-256-gcm");
        assert_eq!(ss["password"], "pw");
        let socks = &find("socks-node")["settings"];
        assert_eq!(socks["user"], "u");
        assert_eq!(socks["pass"], "p");
    }

    #[test]
    fn schema_selects_flat_or_nested_by_version() {
        assert_eq!(XraySchema::from_version(Some("26.11.9")), XraySchema::Nested);
        assert_eq!(XraySchema::from_version(Some("25.10.1")), XraySchema::Nested);
        assert_eq!(XraySchema::from_version(Some("26.12.0")), XraySchema::Flat);
        assert_eq!(XraySchema::from_version(Some("26.12.22")), XraySchema::Flat);
        assert_eq!(XraySchema::from_version(Some("27.1.0")), XraySchema::Flat);
        assert_eq!(XraySchema::from_version(None), XraySchema::Flat);
        assert_eq!(XraySchema::from_version(Some("unknown")), XraySchema::Flat);
    }

    #[test]
    fn old_xray_uses_nested_settings_schema() {
        let proxies = vec![
            proxy(
                "vless-node",
                "vless",
                &[("uuid", json!("id-vless")), ("network", json!("ws"))],
            ),
            proxy(
                "vmess-node",
                "vmess",
                &[
                    ("uuid", json!("id-vmess")),
                    ("cipher", json!("auto")),
                    ("alterId", json!(0)),
                ],
            ),
            proxy("trojan-node", "trojan", &[("password", json!("pw"))]),
            proxy(
                "ss-node",
                "shadowsocks",
                &[("cipher", json!("aes-256-gcm")), ("password", json!("pw"))],
            ),
            proxy(
                "socks-node",
                "socks5",
                &[("username", json!("u")), ("password", json!("p"))],
            ),
            proxy(
                "http-node",
                "http",
                &[("username", json!("u")), ("password", json!("p"))],
            ),
        ];
        let mut opts = options(ProxyMode::Global, None);
        opts.selected_node = "vless-node".to_string();
        opts.schema = XraySchema::Nested;
        let config = create_xray_config(Path::new("."), &proxies, &opts).expect("生成旧版 xray 配置");
        let outbounds = config["outbounds"].as_array().expect("出站列表");
        let find = |tag: &str| {
            outbounds
                .iter()
                .find(|item| item["tag"] == tag)
                .unwrap_or_else(|| panic!("缺少出站 {tag}"))
        };
        let vless = &find("vless-node")["settings"];
        assert_eq!(vless["vnext"][0]["address"], "example.com");
        assert_eq!(vless["vnext"][0]["users"][0]["id"], "id-vless");
        assert!(vless.get("address").is_none());
        let vmess = &find("vmess-node")["settings"];
        assert_eq!(vmess["vnext"][0]["users"][0]["alterId"], 0);
        let trojan = &find("trojan-node")["settings"];
        assert_eq!(trojan["servers"][0]["password"], "pw");
        assert!(trojan.get("password").is_none());
        let ss = &find("ss-node")["settings"];
        assert_eq!(ss["servers"][0]["method"], "aes-256-gcm");
        let socks = &find("socks-node")["settings"];
        assert_eq!(socks["servers"][0]["users"][0]["user"], "u");
        let http = &find("http-node")["settings"];
        assert_eq!(http["servers"][0]["users"][0]["pass"], "p");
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
        let config = build_probe_config(&proxies, &[17890, 17891], XraySchema::Flat, Some("en0"))
            .expect("生成测速配置");
        assert_eq!(config["routing"]["domainStrategy"], "AsIs");
        assert_eq!(config["outbounds"][0]["streamSettings"]["sockopt"]["interface"], "en0");
        assert_eq!(config["outbounds"][1]["streamSettings"]["sockopt"]["interface"], "en0");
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
        assert!(build_probe_config(&proxies, &[1, 2], XraySchema::Flat, None).is_err());
        assert!(build_probe_config(&proxies, &[0], XraySchema::Flat, None).is_err());
        assert!(build_probe_config(
            &[proxies[0].clone(), proxies[0].clone()],
            &[1, 1],
            XraySchema::Flat,
            None
        )
        .is_err());
        assert!(build_probe_config(&[], &[], XraySchema::Flat, None).is_err());
    }
}
