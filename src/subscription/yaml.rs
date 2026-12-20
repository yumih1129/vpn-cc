use std::collections::BTreeMap;

use serde_yaml::{Mapping, Value};

use crate::config::{validate_port, Proxy, SkippedNode};
use crate::error::{AppError, AppResult};

const YAML_KEYS: [&str; 38] = [
    "name",
    "type",
    "server",
    "port",
    "cipher",
    "password",
    "uuid",
    "alterId",
    "sni",
    "udp",
    "tls",
    "servername",
    "network",
    "ws-opts",
    "grpc-opts",
    "reality-opts",
    "client-fingerprint",
    "flow",
    "skip-cert-verify",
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
];

const EXTRA_OPTION_KEYS: [&str; 4] = [
    "protocol-param",
    "obfs-param",
    "h2-opts",
    "http-opts",
];

pub fn parse_yaml_subscription(
    text: &str,
    skipped: &mut Vec<SkippedNode>,
) -> AppResult<Option<Vec<Proxy>>> {
    let document: Value = match serde_yaml::from_str(text) {
        Ok(value) => value,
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
    for (index, item) in items.iter().enumerate() {
        match normalize_yaml_proxy(item) {
            Ok(proxy) => proxies.push(proxy),
            Err(error) => skipped.push(SkippedNode {
                index: index + 1,
                reason: error.message,
            }),
        }
    }
    if proxies.is_empty() {
        return Err(AppError::unprocessable("订阅中没有可用节点"));
    }
    Ok(Some(proxies))
}

fn normalize_yaml_proxy(input: &Value) -> AppResult<Proxy> {
    let map = input
        .as_mapping()
        .ok_or_else(|| AppError::bad_request("节点不是有效对象"))?;
    let name = scalar_string(map, "name").ok_or_else(|| AppError::bad_request("节点缺少名称、类型或服务器"))?;
    let kind = scalar_string(map, "type").ok_or_else(|| AppError::bad_request("节点缺少名称、类型或服务器"))?;
    let server = scalar_string(map, "server")
        .ok_or_else(|| AppError::bad_request("节点缺少名称、类型或服务器"))?;
    let port = yaml_port(map.get(Value::String("port".to_string())));
    let mut options = BTreeMap::new();
    for key in YAML_KEYS.iter().chain(EXTRA_OPTION_KEYS.iter()) {
        if matches!(*key, "name" | "type" | "server" | "port") {
            continue;
        }
        if let Some(value) = map.get(Value::String(key.to_string())) {
            options.insert(key.to_string(), yaml_to_json(value)?);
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
    proxy.server = proxy.server.trim().to_string();
    if proxy.name.is_empty() || proxy.kind.is_empty() || proxy.server.is_empty() {
        return Err(AppError::bad_request("节点缺少名称、类型或服务器"));
    }
    if proxy.name.contains('\n') || proxy.name.contains('\r') {
        return Err(AppError::bad_request("节点名称包含非法字符"));
    }
    proxy.port = validate_port(proxy.port as u32, "节点端口")?;
    if !proxy.options.contains_key("servername") {
        if let Some(sni) = proxy.options.remove("sni") {
            proxy.options.insert("servername".to_string(), sni);
        }
    } else {
        proxy.options.remove("sni");
    }
    Ok(proxy)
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
        Some(Value::Number(number)) => number.as_u64().map(|port| port as u32),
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
