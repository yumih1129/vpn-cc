use std::collections::BTreeMap;

use serde_yaml::{Mapping, Value};

use crate::config::{valid_dial_ip, valid_domain_name, validate_port, Proxy, SkippedNode};
use crate::error::{AppError, AppResult};

use crate::subscription::sanitize_reason;

const YAML_KEYS: &[&str] = &[
    "name",
    "type",
    "server",
    "port",
    "cipher",
    "password",
    "username",
    "uuid",
    "alterId",
    "sni",
    "udp",
    "tls",
    "servername",
    "network",
    "ws-opts",
    "http-upgrade-opts",
    "grpc-opts",
    "reality-opts",
    "client-fingerprint",
    "flow",
    "skip-cert-verify",
    "allowInsecure",
    "insecure",
    "allow_insecure",
    "security",
    "plugin",
    "plugin-opts",
    "obfs",
    "obfs-password",
    "up",
    "down",
    "auth",
    "auth_str",
    "ports",
    "alpn",
    "smux",
    "dialer-proxy",
    "ip-version",
    "interface-name",
    "routing-mark",
    "tfo",
    "mptcp",
    "underlying-proxy",
    "protocol",
    "packet-encoding",
    "udp-over-tcp",
    "xudp",
    "global-padding",
    "authenticated-length",
    "encryption",
    "public-key",
    "short-id",
    "fingerprint",
    "name-cert-verify",
    "certificate",
    "private-key",
    "hop-interval",
    "obfs-min-packet-size",
    "obfs-max-packet-size",
    "ws-path",
    "ws-headers",
    "http-opts",
    "h2-opts",
    "udp-mtu",
    "cwnd",
    "address",
    "ip",
    "psk",
    "token",
    "auth-str",
    "preshared-key",
    "reserved",
    "mtu",
    "persistent-keepalive",
    "remote-dns-resolve",
    "dns",
    "allowed-ips",
];

const EXTRA_OPTION_KEYS: &[&str] = &["protocol-param", "obfs-param", "h2-opts", "http-opts"];

const KNOWN_TYPES: &[&str] = &[
    "ss",
    "ssr",
    "vmess",
    "vless",
    "trojan",
    "hysteria",
    "hysteria2",
    "snell",
    "tuic",
    "wireguard",
    "anytls",
    "socks5",
    "http",
    "socks",
];

pub fn parse_yaml_subscription(
    text: &str,
    skipped: &mut Vec<SkippedNode>,
) -> AppResult<Option<Vec<Proxy>>> {
    let document: Value = match serde_yaml::from_str(text) {
        Ok(value) => value,
        Err(error) if looks_like_yaml(text) => {
            return Err(AppError::unprocessable(format!(
                "YAML 解析失败：{}",
                sanitize_reason(&error.to_string())
            )));
        }
        Err(_) => return Ok(None),
    };
    let Some(mapping) = document.as_mapping() else {
        return Ok(None);
    };
    let Some(items) = mapping
        .get(Value::String("proxies".to_string()))
        .and_then(|value| value.as_sequence())
    else {
        return Ok(None);
    };
    let mut proxies = Vec::new();
    let mut skipped_count = 0usize;
    let mut processed = 0usize;
    let mut limit_reached = false;
    for (index, item) in items.iter().enumerate() {
        if proxies.len() >= crate::subscription::MAX_NODES
            || processed >= crate::subscription::MAX_NODES + crate::subscription::MAX_SKIPPED_NODES
        {
            limit_reached = true;
            break;
        }
        processed += 1;
        match normalize_yaml_proxy(item) {
            Ok(proxy) => proxies.push(proxy),
            Err(error) => {
                skipped_count += 1;
                if skipped.len() + 1 < crate::subscription::MAX_SKIPPED_NODES {
                    skipped.push(SkippedNode {
                        index: index + 1,
                        reason: sanitize_reason(&error.message),
                    });
                } else {
                    update_skipped_summary(skipped, skipped_count, index + 1);
                }
            }
        }
    }
    if limit_reached {
        push_skipped_summary(skipped, "订阅解析数量达到上限，其余节点已忽略");
    }
    if proxies.is_empty() {
        let message = match skipped.first() {
            Some(first) => format!("订阅中没有可用节点：{}", first.reason),
            None => "订阅中没有可用节点".to_string(),
        };
        return Err(AppError::unprocessable(message));
    }
    Ok(Some(proxies))
}

fn looks_like_yaml(text: &str) -> bool {
    let trimmed = text.trim_start();
    trimmed.starts_with("proxies:")
        || trimmed.starts_with('-')
        || trimmed.starts_with('{')
        || trimmed.starts_with('[')
        || trimmed.contains("proxies:")
}

fn update_skipped_summary(skipped: &mut Vec<SkippedNode>, count: usize, index: usize) {
    let omitted = count.saturating_sub(crate::subscription::MAX_SKIPPED_NODES - 1);
    let reason = sanitize_reason(&format!("其余 {omitted} 个无效节点已忽略"));
    if skipped.len() < crate::subscription::MAX_SKIPPED_NODES {
        skipped.push(SkippedNode { index, reason });
    } else if let Some(last) = skipped.last_mut() {
        last.reason = reason;
    }
}

fn push_skipped_summary(skipped: &mut Vec<SkippedNode>, message: &str) {
    if skipped.len() < crate::subscription::MAX_SKIPPED_NODES {
        skipped.push(SkippedNode {
            index: skipped.len() + 1,
            reason: sanitize_reason(message),
        });
    } else if let Some(last) = skipped.last_mut() {
        last.reason = sanitize_reason(message);
    }
}

fn normalize_yaml_proxy(input: &Value) -> AppResult<Proxy> {
    let map = input
        .as_mapping()
        .ok_or_else(|| AppError::bad_request("节点不是有效对象"))?;
    let name = scalar_string(map, "name")
        .ok_or_else(|| AppError::bad_request("节点缺少名称、类型或服务器"))?;
    let kind = scalar_string(map, "type")
        .ok_or_else(|| AppError::bad_request("节点缺少名称、类型或服务器"))?;
    let server = scalar_string(map, "server")
        .ok_or_else(|| AppError::bad_request("节点缺少名称、类型或服务器"))?;
    let port = yaml_port(map.get(Value::String("port".to_string())));
    let mut options = BTreeMap::new();
    for key in YAML_KEYS.iter().chain(EXTRA_OPTION_KEYS.iter()) {
        if matches!(*key, "name" | "type" | "server" | "port") {
            continue;
        }
        if let Some(value) = map.get(Value::String(key.to_string())) {
            let mut converted = yaml_to_json(value)?;
            coerce_bool_field(key, &mut converted);
            options.insert(key.to_string(), converted);
        }
    }
    normalize_common(Proxy {
        name,
        kind,
        server,
        port,
        options,
    })
}

pub(crate) fn normalize_common(mut proxy: Proxy) -> AppResult<Proxy> {
    proxy.name = proxy.name.trim().to_string();
    proxy.kind = proxy.kind.trim().to_lowercase();
    match proxy.kind.as_str() {
        "hy2" => proxy.kind = "hysteria2".to_string(),
        "shadowsocks" => proxy.kind = "ss".to_string(),
        _ => {}
    }
    for key in ["obfs", "ports", "hop-interval"] {
        if proxy
            .options
            .get(key)
            .and_then(serde_json::Value::as_str)
            .is_some_and(|value| value.trim().is_empty())
        {
            proxy.options.remove(key);
        }
    }
    proxy.server = proxy.server.trim().to_string();
    if proxy.name.is_empty() || proxy.kind.is_empty() || proxy.server.is_empty() {
        return Err(AppError::bad_request("节点缺少名称、类型或服务器"));
    }
    if proxy.server.starts_with('[') && proxy.server.ends_with(']') {
        proxy.server = proxy.server[1..proxy.server.len() - 1].to_string();
    }
    if !valid_server(&proxy.server) {
        return Err(AppError::bad_request("节点服务器地址无效"));
    }
    if proxy.name.chars().any(|ch| ch.is_control() || ch == ',') {
        return Err(AppError::bad_request("节点名称包含非法字符"));
    }
    if proxy.name.chars().count() > 128 {
        return Err(AppError::bad_request("节点名称过长"));
    }
    if !KNOWN_TYPES.contains(&proxy.kind.as_str()) {
        return Err(AppError::bad_request(format!(
            "不支持的节点类型：{}",
            proxy.kind
        )));
    }
    proxy.port = validate_port(proxy.port as u32, "节点端口")?;
    if let Some(value) = proxy.options.get("alterId") {
        let valid = value.as_u64().is_some_and(|value| value <= u32::MAX as u64)
            || value
                .as_str()
                .and_then(|text| text.trim().parse::<u64>().ok())
                .is_some_and(|value| value <= u32::MAX as u64);
        if !valid {
            return Err(AppError::bad_request(
                "节点 alterId 必须是非负整数且不超过 u32 上限",
            ));
        }
        if let Some(value) = proxy.options.get_mut("alterId") {
            let parsed = value.as_u64().or_else(|| {
                value
                    .as_str()
                    .and_then(|text| text.trim().parse::<u64>().ok())
            });
            if let Some(parsed) = parsed {
                *value = serde_json::Value::Number(parsed.into());
            }
        }
    }
    normalize_ws_options(&mut proxy)?;
    normalize_transport_options(&proxy)?;
    normalize_fingerprint(&mut proxy)?;
    normalize_alpn(&mut proxy)?;
    normalize_insecure_options(&mut proxy)?;
    normalize_packet_encoding(&mut proxy)?;
    validate_proxy_fields(&mut proxy)?;
    if !proxy.options.contains_key("servername") {
        if let Some(sni) = proxy.options.remove("sni") {
            proxy.options.insert("servername".to_string(), sni);
        }
    } else {
        proxy.options.remove("sni");
    }
    Ok(proxy)
}

fn valid_server(server: &str) -> bool {
    match server.parse::<std::net::IpAddr>() {
        Ok(addr) => valid_dial_ip(addr),
        Err(_) => server.chars().count() <= 254 && valid_domain_name(server),
    }
}

fn normalize_ws_options(proxy: &mut Proxy) -> AppResult<()> {
    let has_ws_opts = proxy.options.contains_key("ws-opts");
    let mut opts = match proxy.options.get("ws-opts") {
        None => serde_json::Map::new(),
        Some(serde_json::Value::Object(opts)) => opts.clone(),
        Some(_) => return Err(AppError::bad_request("节点 ws-opts 必须是对象")),
    };
    if let Some(value) = opts.get("path") {
        if value.as_str().is_none() {
            return Err(AppError::bad_request("节点 ws-opts.path 必须是字符串"));
        }
    }
    let mut headers = match opts.get("headers") {
        None => serde_json::Map::new(),
        Some(serde_json::Value::Object(headers)) => headers.clone(),
        Some(_) => return Err(AppError::bad_request("节点 ws-opts.headers 必须是对象")),
    };
    validate_ws_headers(&headers)?;
    if let Some(value) = proxy.options.get("ws-path") {
        let path = value
            .as_str()
            .ok_or_else(|| AppError::bad_request("节点 ws-path 必须是字符串"))?;
        opts.entry("path".to_string())
            .or_insert_with(|| json_text(path));
    }
    if let Some(value) = proxy.options.get("ws-headers") {
        let aliases = value
            .as_object()
            .ok_or_else(|| AppError::bad_request("节点 ws-headers 必须是对象"))?;
        validate_ws_headers(aliases)?;
        for (key, value) in aliases {
            if key.eq_ignore_ascii_case("host")
                && headers
                    .keys()
                    .any(|existing| existing.eq_ignore_ascii_case("host"))
            {
                continue;
            }
            headers.entry(key.clone()).or_insert_with(|| value.clone());
        }
    }
    let host_keys: Vec<String> = headers
        .keys()
        .filter(|key| key.eq_ignore_ascii_case("host"))
        .cloned()
        .collect();
    if host_keys.len() > 1 {
        return Err(AppError::bad_request("节点 WebSocket Host 头重复"));
    }
    if let Some(key) = host_keys.first() {
        let host = headers
            .remove(key)
            .and_then(|value| value.as_str().map(str::to_string))
            .ok_or_else(|| AppError::bad_request("节点 WebSocket Host 必须是字符串"))?;
        headers.insert("Host".to_string(), json_text(host));
    }
    if !headers.is_empty() {
        opts.insert("headers".to_string(), serde_json::Value::Object(headers));
    }
    if has_ws_opts
        || proxy.options.contains_key("ws-path")
        || proxy.options.contains_key("ws-headers")
    {
        opts.entry("path".to_string())
            .or_insert_with(|| json_text("/"));
        proxy
            .options
            .insert("ws-opts".to_string(), serde_json::Value::Object(opts));
    }
    proxy.options.remove("ws-path");
    proxy.options.remove("ws-headers");
    Ok(())
}

fn validate_transport_text(
    opts: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    label: &str,
) -> AppResult<()> {
    let Some(value) = opts.get(key) else {
        return Ok(());
    };
    let text = value
        .as_str()
        .ok_or_else(|| AppError::bad_request(format!("节点 {label}.{key} 必须是字符串")))?;
    if text.chars().count() > 4096 || text.chars().any(char::is_control) {
        return Err(AppError::bad_request(format!(
            "节点 {label}.{key} 包含非法字符"
        )));
    }
    Ok(())
}

fn validate_transport_hosts(
    opts: &serde_json::Map<String, serde_json::Value>,
    label: &str,
) -> AppResult<()> {
    let Some(value) = opts.get("host") else {
        return Ok(());
    };
    let valid = match value {
        serde_json::Value::String(text) => {
            !text.is_empty() && text.chars().count() <= 255 && !text.chars().any(char::is_control)
        }
        serde_json::Value::Array(items) => {
            !items.is_empty()
                && items.iter().all(|item| {
                    item.as_str().is_some_and(|text| {
                        !text.is_empty()
                            && text.chars().count() <= 255
                            && !text.chars().any(char::is_control)
                    })
                })
        }
        _ => false,
    };
    if !valid {
        return Err(AppError::bad_request(format!(
            "节点 {label}.host 必须是主机名字符串或字符串数组"
        )));
    }
    Ok(())
}

fn normalize_transport_options(proxy: &Proxy) -> AppResult<()> {
    if let Some(value) = proxy.options.get("h2-opts") {
        let opts = value
            .as_object()
            .ok_or_else(|| AppError::bad_request("节点 h2-opts 必须是对象"))?;
        validate_transport_text(opts, "path", "h2-opts")?;
        validate_transport_hosts(opts, "h2-opts")?;
    }
    if let Some(value) = proxy.options.get("grpc-opts") {
        let opts = value
            .as_object()
            .ok_or_else(|| AppError::bad_request("节点 grpc-opts 必须是对象"))?;
        validate_transport_text(opts, "grpc-service-name", "grpc-opts")?;
    }
    if let Some(value) = proxy.options.get("http-upgrade-opts") {
        let opts = value
            .as_object()
            .ok_or_else(|| AppError::bad_request("节点 http-upgrade-opts 必须是对象"))?;
        validate_transport_text(opts, "path", "http-upgrade-opts")?;
        validate_transport_hosts(opts, "http-upgrade-opts")?;
        if let Some(headers) = opts.get("headers") {
            let headers = headers.as_object().ok_or_else(|| {
                AppError::bad_request("节点 http-upgrade-opts.headers 必须是对象")
            })?;
            validate_ws_headers(headers)?;
        }
    }
    Ok(())
}

fn validate_ws_headers(headers: &serde_json::Map<String, serde_json::Value>) -> AppResult<()> {
    if headers.len() > 32 {
        return Err(AppError::bad_request("节点 WebSocket headers 过多"));
    }
    for (key, value) in headers {
        let value = value
            .as_str()
            .ok_or_else(|| AppError::bad_request("节点 WebSocket headers 值必须是字符串"))?;
        if key.is_empty()
            || key.chars().count() > 128
            || value.is_empty()
            || value.chars().count() > 4096
            || value.chars().any(|ch| ch.is_control())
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
    Ok(())
}

fn normalize_fingerprint(proxy: &mut Proxy) -> AppResult<()> {
    if let Some(value) = proxy.options.get("client-fingerprint") {
        if !value.as_str().is_some_and(|text| !text.is_empty()) {
            return Err(AppError::bad_request(
                "节点 client-fingerprint 必须是非空字符串",
            ));
        }
    } else if let Some(value) = proxy.options.get("fingerprint") {
        let fingerprint = value
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| AppError::bad_request("节点 fingerprint 必须是非空字符串"))?;
        proxy
            .options
            .insert("client-fingerprint".to_string(), json_text(fingerprint));
    }
    proxy.options.remove("fingerprint");
    Ok(())
}

fn normalize_alpn(proxy: &mut Proxy) -> AppResult<()> {
    let Some(value) = proxy.options.get("alpn") else {
        return Ok(());
    };
    let values: Vec<&str> = match value {
        serde_json::Value::String(text) => text.split(',').map(str::trim).collect(),
        serde_json::Value::Array(items) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .ok_or_else(|| AppError::bad_request("节点 alpn 数组必须包含字符串"))
            })
            .collect::<AppResult<_>>()?,
        _ => return Err(AppError::bad_request("节点 alpn 必须是字符串或字符串数组")),
    };
    if values.is_empty()
        || values.len() > 16
        || values.iter().any(|value| {
            value.is_empty()
                || value.chars().count() > 255
                || value
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control())
        })
    {
        return Err(AppError::bad_request("节点 alpn 值无效"));
    }
    Ok(())
}

fn normalize_insecure_options(proxy: &mut Proxy) -> AppResult<()> {
    let mut insecure = match proxy.options.get("skip-cert-verify") {
        None => false,
        Some(value) => value
            .as_bool()
            .ok_or_else(|| AppError::bad_request("节点 skip-cert-verify 必须是布尔值"))?,
    };
    for key in ["allowInsecure", "insecure", "allow_insecure"] {
        if let Some(value) = proxy.options.get(key) {
            let value = value
                .as_bool()
                .ok_or_else(|| AppError::bad_request(format!("节点 {key} 必须是布尔值")))?;
            insecure |= value;
        }
        proxy.options.remove(key);
    }
    if insecure {
        proxy.options.insert(
            "skip-cert-verify".to_string(),
            serde_json::Value::Bool(true),
        );
    }
    Ok(())
}

fn normalize_packet_encoding(proxy: &mut Proxy) -> AppResult<()> {
    if let Some(value) = proxy.options.get("packet-encoding") {
        let value = value
            .as_str()
            .ok_or_else(|| AppError::bad_request("节点 packet-encoding 必须是字符串"))?;
        if !matches!(value, "packetaddr" | "xudp") {
            return Err(AppError::bad_request("不支持的 packet-encoding 值"));
        }
    }
    Ok(())
}

fn json_text(value: impl Into<String>) -> serde_json::Value {
    serde_json::Value::String(value.into())
}

fn is_valid_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                *byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn text_option<'a>(proxy: &'a Proxy, key: &str) -> Option<&'a str> {
    proxy
        .options
        .get(key)
        .and_then(|value| value.as_str())
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn nonempty_option(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(text) => !text.trim().is_empty(),
        serde_json::Value::Array(items) => !items.is_empty(),
        serde_json::Value::Object(map) => !map.is_empty(),
        _ => false,
    }
}

fn require_text_option(proxy: &Proxy, key: &str, label: &str) -> AppResult<()> {
    if text_option(proxy, key).is_some() {
        Ok(())
    } else {
        Err(AppError::bad_request(format!("{label}节点缺少 {key}")))
    }
}

fn require_one_of_text(proxy: &Proxy, keys: &[&str], label: &str) -> AppResult<()> {
    if keys.iter().any(|key| text_option(proxy, key).is_some()) {
        Ok(())
    } else {
        Err(AppError::bad_request(format!(
            "{label}节点缺少 {}",
            keys.join(" / ")
        )))
    }
}

fn validate_uuid_option(proxy: &mut Proxy, label: &str) -> AppResult<()> {
    let value = proxy
        .options
        .get_mut("uuid")
        .ok_or_else(|| AppError::bad_request(format!("{label}节点缺少 UUID")))?;
    let uuid = value
        .as_str()
        .map(str::trim)
        .ok_or_else(|| AppError::bad_request(format!("{label}节点 UUID 格式无效")))?;
    if !is_valid_uuid(uuid) {
        return Err(AppError::bad_request(format!("{label}节点 UUID 格式无效")));
    }
    *value = serde_json::Value::String(uuid.to_string());
    Ok(())
}

fn validate_proxy_fields(proxy: &mut Proxy) -> AppResult<()> {
    if let Some(value) = proxy.options.get("network") {
        let Some(text) = value.as_str() else {
            return Err(AppError::bad_request("节点 network 必须是字符串"));
        };
        let network = text.trim().to_ascii_lowercase();
        if !matches!(
            network.as_str(),
            "tcp" | "ws" | "grpc" | "h2" | "httpupgrade"
        ) {
            return Err(AppError::bad_request(format!("不支持的传输方式：{text}")));
        }
        proxy
            .options
            .insert("network".to_string(), serde_json::Value::String(network));
    }
    if let Some(reality) = proxy.options.get("reality-opts") {
        let public_key = reality
            .get("public-key")
            .and_then(|value| value.as_str())
            .map(str::trim)
            .filter(|value| !value.is_empty());
        if public_key.is_none() {
            return Err(AppError::bad_request("Reality 节点缺少 public-key"));
        }
    }
    match proxy.kind.as_str() {
        "ss" => {
            require_text_option(proxy, "cipher", "SS ")?;
            require_text_option(proxy, "password", "SS ")?;
        }
        "ssr" => {
            require_text_option(proxy, "cipher", "SSR ")?;
            require_text_option(proxy, "password", "SSR ")?;
            require_text_option(proxy, "protocol", "SSR ")?;
            require_text_option(proxy, "obfs", "SSR ")?;
        }
        "vmess" => validate_uuid_option(proxy, "VMess ")?,
        "vless" => validate_uuid_option(proxy, "VLESS ")?,
        "trojan" => require_text_option(proxy, "password", "Trojan ")?,
        "hysteria" => require_one_of_text(
            proxy,
            &["password", "auth", "auth_str", "auth-str"],
            "Hysteria ",
        )?,
        "hysteria2" => {
            require_one_of_text(
                proxy,
                &["password", "auth", "auth_str", "auth-str"],
                "Hysteria2 ",
            )?;
            if text_option(proxy, "password").is_none() {
                let password = ["auth", "auth_str", "auth-str"]
                    .iter()
                    .find_map(|key| text_option(proxy, key).map(|value| value.to_string()));
                if let Some(password) = password {
                    proxy
                        .options
                        .insert("password".to_string(), serde_json::Value::String(password));
                }
            }
            for key in ["auth", "auth_str", "auth-str"] {
                proxy.options.remove(key);
            }
        }
        "snell" => require_text_option(proxy, "psk", "Snell ")?,
        "tuic" => {
            validate_uuid_option(proxy, "TUIC ")?;
            require_one_of_text(proxy, &["password", "token"], "TUIC ")?;
        }
        "wireguard" => {
            require_text_option(proxy, "private-key", "WireGuard ")?;
            require_text_option(proxy, "public-key", "WireGuard ")?;
            let has_address = ["address", "ip"]
                .iter()
                .any(|key| proxy.options.get(*key).is_some_and(nonempty_option));
            if !has_address {
                return Err(AppError::bad_request("WireGuard 节点缺少 address / ip"));
            }
        }
        "anytls" => require_text_option(proxy, "password", "AnyTLS ")?,
        "socks5" | "socks" | "http" => {}
        _ => {}
    }
    Ok(())
}

fn coerce_bool_field(key: &str, value: &mut serde_json::Value) {
    if !matches!(
        key,
        "tls"
            | "skip-cert-verify"
            | "allowInsecure"
            | "insecure"
            | "allow_insecure"
            | "udp"
            | "tfo"
            | "mptcp"
            | "udp-over-tcp"
            | "xudp"
    ) {
        return;
    }
    if let Some(number) = value.as_u64() {
        if number == 1 {
            *value = serde_json::Value::Bool(true);
        } else if number == 0 {
            *value = serde_json::Value::Bool(false);
        }
        return;
    }
    if let Some(text) = value.as_str() {
        match text.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => *value = serde_json::Value::Bool(true),
            "false" | "0" | "no" | "off" => *value = serde_json::Value::Bool(false),
            _ => {}
        }
    }
}

fn scalar_string(map: &Mapping, key: &str) -> Option<String> {
    let value = map.get(Value::String(key.to_string()))?;
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn yaml_port(value: Option<&Value>) -> u16 {
    let raw = match value {
        Some(Value::Number(number)) => number.as_u64().and_then(|port| u32::try_from(port).ok()),
        Some(Value::String(text)) => text.trim().parse::<u32>().ok(),
        _ => None,
    };
    match raw {
        Some(port) if (1..=65535).contains(&port) => port as u16,
        _ => 0,
    }
}

fn yaml_to_json(value: &Value) -> AppResult<serde_json::Value> {
    serde_json::to_value(value)
        .map_err(|error| AppError::bad_request(format!("节点字段无效：{error}")))
}
