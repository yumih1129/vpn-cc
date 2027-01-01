use std::collections::BTreeMap;

use url::Url;

use crate::config::Proxy;
use crate::error::{AppError, AppResult};

use crate::subscription::decode_base64;
use super::yaml::normalize_common;

const TRANSPORTS: [&str; 5] = ["tcp", "ws", "grpc", "h2", "httpupgrade"];

fn boolean_param(value: &str) -> bool {
    matches!(
        value.to_lowercase().as_str(),
        "1" | "true" | "yes" | "tls" | "reality"
    )
}

fn json_text(value: impl Into<String>) -> serde_json::Value {
    serde_json::Value::String(value.into())
}

struct Params(BTreeMap<String, String>);

impl Params {
    fn from_url(url: &Url) -> Self {
        let mut map = BTreeMap::new();
        for (key, value) in url.query_pairs() {
            map.insert(key.to_string(), value.to_string());
        }
        Self(map)
    }

    fn from_map(map: BTreeMap<String, String>) -> Self {
        Self(map)
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(|value| value.as_str())
    }

    fn has(&self, key: &str) -> bool {
        self.0.contains_key(key)
    }
}

fn name_from_url(url: &Url, fallback: String) -> String {
    url.fragment()
        .map(crate::subscription::decode_percent)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or(fallback)
}

fn url_port(url: &Url) -> u16 {
    url.port().unwrap_or(0)
}

fn parse_ws_headers(raw: &str) -> AppResult<serde_json::Map<String, serde_json::Value>> {
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) {
        let object = value
            .as_object()
            .ok_or_else(|| AppError::bad_request("WebSocket headers 必须是对象"))?;
        if object
            .values()
            .any(|value| !value.is_string() || value.as_str().is_some_and(|text| text.is_empty()))
        {
            return Err(AppError::bad_request("WebSocket headers 值必须是字符串"));
        }
        return Ok(object.clone());
    }
    let mut headers = serde_json::Map::new();
    for part in raw.split(';') {
        let (key, value) = part
            .split_once('=')
            .ok_or_else(|| AppError::bad_request("WebSocket headers 格式无效"))?;
        if key.is_empty() || value.is_empty() {
            return Err(AppError::bad_request("WebSocket headers 格式无效"));
        }
        headers.insert(key.to_string(), json_text(value));
    }
    Ok(headers)
}

fn add_transport(proxy: &mut Proxy, params: &Params, host: &str) -> AppResult<()> {
    let network = params
        .get("net")
        .filter(|value| !value.is_empty())
        .or_else(|| params.get("type").filter(|value| !value.is_empty()))
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    if !TRANSPORTS.contains(&network.as_str()) {
        return Err(AppError::bad_request(format!(
            "不支持的传输方式：{network}"
        )));
    }
    if network != "tcp" {
        proxy
            .options
            .insert("network".to_string(), json_text(network.clone()));
    }
    let transport_path = params
        .get("path")
        .filter(|value| !value.is_empty())
        .or_else(|| params.get("serviceName"));
    let transport_host = params
        .get("host")
        .filter(|value| !value.is_empty())
        .unwrap_or(host);
    if network == "ws" {
        let mut opts = serde_json::Map::new();
        if let Some(path) = transport_path {
            opts.insert("path".to_string(), json_text(path));
        }
        let mut headers = params
            .get("headers")
            .or_else(|| params.get("ws-headers"))
            .map(parse_ws_headers)
            .transpose()?
            .unwrap_or_default();
        if !transport_host.is_empty() && !headers.keys().any(|key| key.eq_ignore_ascii_case("host"))
        {
            headers.insert("Host".to_string(), json_text(transport_host));
        }
        if !headers.is_empty() {
            opts.insert("headers".to_string(), serde_json::Value::Object(headers));
        }
        proxy
            .options
            .insert("ws-opts".to_string(), serde_json::Value::Object(opts));
    }
    if network == "grpc" {
        let service = transport_path.unwrap_or("");
        let mut opts = serde_json::Map::new();
        opts.insert("grpc-service-name".to_string(), json_text(service));
        proxy
            .options
            .insert("grpc-opts".to_string(), serde_json::Value::Object(opts));
    }
    if network == "h2" {
        let mut opts = serde_json::Map::new();
        if !transport_host.is_empty() {
            opts.insert(
                "host".to_string(),
                serde_json::Value::Array(vec![json_text(transport_host)]),
            );
        }
        if let Some(path) = transport_path {
            opts.insert("path".to_string(), json_text(path));
        }
        proxy
            .options
            .insert("h2-opts".to_string(), serde_json::Value::Object(opts));
    }
    if network == "httpupgrade" {
        let mut opts = serde_json::Map::new();
        if let Some(path) = transport_path {
            opts.insert("path".to_string(), json_text(path));
        }
        if !transport_host.is_empty() {
            let mut headers = serde_json::Map::new();
            headers.insert("Host".to_string(), json_text(transport_host));
            opts.insert("headers".to_string(), serde_json::Value::Object(headers));
        }
        proxy.options.insert(
            "http-upgrade-opts".to_string(),
            serde_json::Value::Object(opts),
        );
    }
    Ok(())
}

fn add_tls(proxy: &mut Proxy, params: &Params, security: &str) {
    let mode = if security.is_empty() {
        params
            .get("security")
            .or_else(|| params.get("tls"))
            .unwrap_or("")
            .to_ascii_lowercase()
    } else {
        security.to_ascii_lowercase()
    };
    let tls_enabled = boolean_param(&mode) || (mode.is_empty() && params.has("sni"));
    proxy
        .options
        .insert("tls".to_string(), serde_json::Value::Bool(tls_enabled));
    if let Some(servername) = params
        .get("sni")
        .or_else(|| params.get("servername"))
        .or_else(|| params.get("peer"))
    {
        if !servername.is_empty() {
            proxy
                .options
                .insert("servername".to_string(), json_text(servername));
        }
    }
    let insecure = params
        .get("allowInsecure")
        .map(boolean_param)
        .unwrap_or(false)
        || params.get("insecure").map(boolean_param).unwrap_or(false)
        || params
            .get("allow_insecure")
            .map(boolean_param)
            .unwrap_or(false);
    if insecure {
        proxy.options.insert(
            "skip-cert-verify".to_string(),
            serde_json::Value::Bool(true),
        );
    }
    if let Some(fingerprint) = params
        .get("fp")
        .or_else(|| params.get("client-fingerprint"))
        .filter(|value| !value.is_empty())
    {
        proxy
            .options
            .insert("client-fingerprint".to_string(), json_text(fingerprint));
    }
    if !proxy.options.contains_key("alpn") {
        if let Some(alpn) = params.get("alpn").filter(|value| !value.is_empty()) {
            let values: Vec<serde_json::Value> = alpn
                .split(',')
                .filter(|part| !part.is_empty())
                .map(json_text)
                .collect();
            proxy
                .options
                .insert("alpn".to_string(), serde_json::Value::Array(values));
        }
    }
    if mode == "reality" {
        proxy
            .options
            .entry("client-fingerprint".to_string())
            .or_insert_with(|| json_text("chrome"));
        let mut reality = serde_json::Map::new();
        let public_key = params.get("pbk").unwrap_or("");
        reality.insert("public-key".to_string(), json_text(public_key));
        if let Some(short_id) = params.get("sid").filter(|value| !value.is_empty()) {
            reality.insert("short-id".to_string(), json_text(short_id));
        }
        if let Some(spider) = params.get("spx").filter(|value| !value.is_empty()) {
            reality.insert("spider-x".to_string(), json_text(spider));
        }
        proxy.options.insert(
            "reality-opts".to_string(),
            serde_json::Value::Object(reality),
        );
    }
}

fn add_packet_encoding(proxy: &mut Proxy, params: &Params) {
    if let Some(value) = params
        .get("packetEncoding")
        .or_else(|| params.get("packet-encoding"))
    {
        proxy
            .options
            .insert("packet-encoding".to_string(), json_text(value));
    }
}

pub fn parse_share_link(line: &str) -> AppResult<Proxy> {
    let scheme = line.split(':').next().unwrap_or("").to_lowercase();
    match scheme.as_str() {
        "ss" => parse_ss(line),
        "vmess" => parse_vmess(line),
        "vless" => parse_vless(line),
        "trojan" => parse_trojan(line),
        "hysteria2" | "hy2" => parse_hysteria2(line),
        _ => {
            let label = if scheme.is_empty() {
                "未知".to_string()
            } else {
                crate::subscription::sanitize_reason(&scheme)
            };
            Err(AppError::bad_request(format!("不支持的协议：{label}")))
        }
    }
    .map_err(|error| AppError::new(crate::subscription::sanitize_reason(&error.message), error.code))
}

fn parse_ss(line: &str) -> AppResult<Proxy> {
    let rest = line.get(5..).unwrap_or("");
    let body = rest.split(['?', '#']).next().unwrap_or("");
    let mut normalized = line.to_string();
    if !body.contains('@') {
        if let Some(decoded) = decode_base64(body) {
            if decoded.contains('@') {
                let tail = rest.get(body.len()..).unwrap_or("");
                normalized = format!("ss://{decoded}{tail}");
            }
        }
    }
    let url = Url::parse(&normalized).map_err(|_| AppError::bad_request("SS 节点链接无效"))?;
    let username = crate::subscription::decode_percent(url.username());
    let password = url
        .password()
        .map(crate::subscription::decode_percent)
        .unwrap_or_default();
    let mut credentials = format!("{username}:{password}");
    if password.is_empty() {
        if let Some(decoded) = decode_base64(&username) {
            if decoded.contains(':') {
                credentials = decoded;
            }
        }
    }
    let Some(separator) = credentials.find(':') else {
        return Err(AppError::bad_request("SS 节点缺少加密方式或密码"));
    };
    if separator < 1 {
        return Err(AppError::bad_request("SS 节点缺少加密方式或密码"));
    }
    let host = url.host_str().unwrap_or("").to_string();
    let port = url_port(&url);
    let mut options = BTreeMap::new();
    options.insert(
        "cipher".to_string(),
        json_text(credentials[..separator].to_string()),
    );
    options.insert(
        "password".to_string(),
        json_text(credentials[separator + 1..].to_string()),
    );
    options.insert("udp".to_string(), serde_json::Value::Bool(true));

    let plugin = url
        .query_pairs()
        .find(|(key, _)| key == "plugin")
        .map(|(_, value)| value.to_string());
    if let Some(plugin) = plugin {
        let parts: Vec<String> = plugin.split(';').map(|part| part.to_string()).collect();
        let plugin_name = parts.first().cloned().unwrap_or_default();
        let plugin_args: Vec<String> = parts.iter().skip(1).cloned().collect();
        if matches!(plugin_name.as_str(), "obfs-local" | "simple-obfs") {
            options.insert("plugin".to_string(), json_text("obfs-local"));
            let mut plugin_opts = serde_json::Map::new();
            plugin_opts.insert("mode".to_string(), json_text("http"));
            for part in &plugin_args {
                let (key, value) = part.split_once('=').unwrap_or((part.as_str(), ""));
                if key == "obfs" {
                    plugin_opts.insert("mode".to_string(), json_text(value));
                }
                if key == "obfs-host" {
                    plugin_opts.insert("host".to_string(), json_text(value));
                }
            }
            options.insert(
                "plugin-opts".to_string(),
                serde_json::Value::Object(plugin_opts),
            );
        } else if plugin_name == "v2ray-plugin" {
            options.insert("plugin".to_string(), json_text("v2ray-plugin"));
            let mut plugin_opts = serde_json::Map::new();
            plugin_opts.insert("mode".to_string(), json_text("websocket"));
            plugin_opts.insert(
                "tls".to_string(),
                serde_json::Value::Bool(plugin_args.iter().any(|part| part == "tls")),
            );
            let host_option = plugin_args
                .iter()
                .find(|part| part.starts_with("host="))
                .map(|part| part[5..].to_string())
                .unwrap_or_default();
            let path_option = plugin_args.iter().find_map(|part| {
                part.strip_prefix("path=")
                    .map(|value| value.to_string())
                    .filter(|value| !value.is_empty())
            });
            plugin_opts.insert("host".to_string(), json_text(host_option));
            if let Some(path_option) = path_option {
                plugin_opts.insert("path".to_string(), json_text(path_option));
            }
            options.insert(
                "plugin-opts".to_string(),
                serde_json::Value::Object(plugin_opts),
            );
        } else {
            let label = if plugin_name.is_empty() {
                "未知".to_string()
            } else {
                plugin_name
            };
            return Err(AppError::bad_request(format!("不支持的 SS 插件：{label}")));
        }
    }

    normalize_common(Proxy {
        name: name_from_url(&url, format!("{host}:{port}")),
        kind: "ss".to_string(),
        server: host,
        port,
        options,
    })
}

fn json_port(value: &serde_json::Value) -> u16 {
    let raw = match value {
        serde_json::Value::Number(number) => {
            number.as_u64().and_then(|port| u32::try_from(port).ok())
        }
        serde_json::Value::String(text) => text.trim().parse::<u32>().ok(),
        _ => None,
    };
    match raw {
        Some(port) if (1..=65535).contains(&port) => port as u16,
        _ => 0,
    }
}

fn parse_vmess(line: &str) -> AppResult<Proxy> {
    let raw = line.get(8..).unwrap_or("");
    let payload = raw.split('#').next().unwrap_or(raw);
    let decoded = decode_base64(payload)
        .ok_or_else(|| AppError::bad_request("VMess 节点不是有效的 Base64 JSON"))?;
    let value: serde_json::Value = serde_json::from_str(&decoded)
        .map_err(|_| AppError::bad_request("VMess 节点不是有效的 Base64 JSON"))?;
    let text_field = |key: &str| {
        value
            .get(key)
            .filter(|item| !item.is_null())
            .map(|item| match item {
                serde_json::Value::String(text) => text.clone(),
                other => other.to_string(),
            })
    };
    let mut raw_params = BTreeMap::new();
    for key in [
        "net",
        "host",
        "path",
        "tls",
        "sni",
        "security",
        "pbk",
        "sid",
        "spx",
        "fp",
        "client-fingerprint",
        "allowInsecure",
        "insecure",
        "allow_insecure",
        "packetEncoding",
        "packet-encoding",
    ] {
        if let Some(item) = text_field(key) {
            raw_params.insert(key.to_string(), item);
        }
    }
    let params = Params::from_map(raw_params);
    let uuid = text_field("id").unwrap_or_default();
    if uuid.is_empty() {
        return Err(AppError::bad_request("VMess 节点缺少 UUID"));
    }
    let host = text_field("add").unwrap_or_default();
    let port = value.get("port").map(json_port).unwrap_or(0);
    let name = value
        .get("ps")
        .and_then(|item| item.as_str())
        .filter(|text| !text.is_empty())
        .map(|text| text.to_string())
        .unwrap_or_else(|| format!("{host}:{port}"));
    let alter_id = text_field("aid")
        .map(|text| {
            text.trim()
                .parse::<u32>()
                .map_err(|_| AppError::bad_request("VMess alterId 必须是非负整数且不超过 u32 上限"))
        })
        .transpose()?
        .unwrap_or(0);
    let cipher = value
        .get("scy")
        .and_then(|item| item.as_str())
        .filter(|text| !text.is_empty())
        .unwrap_or("auto")
        .to_string();
    let mut options = BTreeMap::new();
    options.insert("uuid".to_string(), json_text(uuid));
    options.insert(
        "alterId".to_string(),
        serde_json::Value::Number(alter_id.into()),
    );
    options.insert("cipher".to_string(), json_text(cipher));
    options.insert("udp".to_string(), serde_json::Value::Bool(true));
    if let Some(alpn) = value.get("alpn").filter(|value| !value.is_null()) {
        options.insert("alpn".to_string(), alpn.clone());
    }
    let mut proxy = Proxy {
        name,
        kind: "vmess".to_string(),
        server: host,
        port,
        options,
    };
    let tls_flag = match value.get("tls") {
        Some(serde_json::Value::String(text)) => text.to_lowercase(),
        Some(serde_json::Value::Bool(true)) => "true".to_string(),
        _ => String::new(),
    };
    let security = if tls_flag == "reality" {
        "reality".to_string()
    } else if matches!(tls_flag.as_str(), "tls" | "true" | "1") {
        "tls".to_string()
    } else if let Some(security) = value.get("security").and_then(|item| item.as_str()) {
        security.to_ascii_lowercase()
    } else {
        "none".to_string()
    };
    add_tls(&mut proxy, &params, &security);
    add_transport(&mut proxy, &params, "")?;
    add_packet_encoding(&mut proxy, &params);
    normalize_common(proxy)
}

fn parse_vless(line: &str) -> AppResult<Proxy> {
    let url = Url::parse(line).map_err(|_| AppError::bad_request("VLESS 节点链接无效"))?;
    let params = Params::from_url(&url);
    let uuid = crate::subscription::decode_percent(url.username());
    if uuid.is_empty() {
        return Err(AppError::bad_request("VLESS 节点缺少 UUID"));
    }
    let host = url.host_str().unwrap_or("").to_string();
    let port = url_port(&url);
    let mut options = BTreeMap::new();
    options.insert("uuid".to_string(), json_text(uuid));
    options.insert("udp".to_string(), serde_json::Value::Bool(true));
    if let Some(flow) = params.get("flow").filter(|value| !value.is_empty()) {
        options.insert("flow".to_string(), json_text(flow));
    }
    let security = params.get("security").unwrap_or("none").to_string();
    let mut proxy = Proxy {
        name: name_from_url(&url, format!("{host}:{port}")),
        kind: "vless".to_string(),
        server: host,
        port,
        options,
    };
    add_tls(&mut proxy, &params, &security);
    add_transport(&mut proxy, &params, "")?;
    add_packet_encoding(&mut proxy, &params);
    normalize_common(proxy)
}

fn parse_trojan(line: &str) -> AppResult<Proxy> {
    let url = Url::parse(line).map_err(|_| AppError::bad_request("Trojan 节点链接无效"))?;
    let params = Params::from_url(&url);
    let password = crate::subscription::decode_percent(url.username());
    if password.is_empty() {
        return Err(AppError::bad_request("Trojan 节点缺少密码"));
    }
    let host = url.host_str().unwrap_or("").to_string();
    let port = url_port(&url);
    let mut options = BTreeMap::new();
    options.insert("password".to_string(), json_text(password));
    options.insert("udp".to_string(), serde_json::Value::Bool(true));
    if let Some(flow) = params.get("flow").filter(|value| !value.is_empty()) {
        options.insert("flow".to_string(), json_text(flow));
    }
    let security = params.get("security").unwrap_or("tls").to_string();
    let mut proxy = Proxy {
        name: name_from_url(&url, format!("{host}:{port}")),
        kind: "trojan".to_string(),
        server: host,
        port,
        options,
    };
    add_tls(&mut proxy, &params, &security);
    add_transport(&mut proxy, &params, "")?;
    add_packet_encoding(&mut proxy, &params);
    normalize_common(proxy)
}

fn parse_hysteria2(line: &str) -> AppResult<Proxy> {
    let normalized = match line.get(..6) {
        Some(prefix) if prefix.eq_ignore_ascii_case("hy2://") => {
            format!("hysteria2://{}", &line[6..])
        }
        _ => line.to_string(),
    };
    let url =
        Url::parse(&normalized).map_err(|_| AppError::bad_request("Hysteria2 节点链接无效"))?;
    let params = Params::from_url(&url);
    let mut password = crate::subscription::decode_percent(url.username());
    if password.is_empty() {
        password = params
            .get("auth")
            .or_else(|| params.get("auth_str"))
            .unwrap_or("")
            .to_string();
    }
    if password.is_empty() {
        return Err(AppError::bad_request("Hysteria2 节点缺少认证信息"));
    }
    let host = url.host_str().unwrap_or("").to_string();
    let port = url_port(&url);
    let mut options = BTreeMap::new();
    options.insert("password".to_string(), json_text(password));
    if let Some(sni) = params.get("sni").filter(|value| !value.is_empty()) {
        options.insert("servername".to_string(), json_text(sni));
    }
    if params.get("insecure").map(boolean_param).unwrap_or(false) {
        options.insert(
            "skip-cert-verify".to_string(),
            serde_json::Value::Bool(true),
        );
    }
    if let Some(obfs) = params.get("obfs").filter(|value| !value.is_empty()) {
        options.insert("obfs".to_string(), json_text(obfs));
    }
    if let Some(obfs_password) = params
        .get("obfs-password")
        .filter(|value| !value.is_empty())
    {
        options.insert("obfs-password".to_string(), json_text(obfs_password));
    }
    if let Some(up) = params.get("up").filter(|value| !value.is_empty()) {
        options.insert("up".to_string(), json_text(up));
    }
    if let Some(down) = params.get("down").filter(|value| !value.is_empty()) {
        options.insert("down".to_string(), json_text(down));
    }
    if let Some(ports) = params
        .get("mport")
        .filter(|value| !value.is_empty())
        .or_else(|| params.get("ports").filter(|value| !value.is_empty()))
    {
        options.insert("ports".to_string(), json_text(ports));
    }
    if let Some(interval) = params
        .get("hop-interval")
        .filter(|value| !value.is_empty())
        .or_else(|| params.get("hopInterval").filter(|value| !value.is_empty()))
    {
        options.insert("hop-interval".to_string(), json_text(interval));
    }
    normalize_common(Proxy {
        name: name_from_url(&url, format!("{host}:{port}")),
        kind: "hysteria2".to_string(),
        server: host,
        port,
        options,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vmess_link(payload: serde_json::Value) -> String {
        use base64::Engine;
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(payload.to_string().as_bytes());
        format!("vmess://{encoded}")
    }

    #[test]
    fn hysteria_short_prefix_with_multibyte_suffix_does_not_panic() {
        assert!(parse_share_link("hy2:节点名称").is_err());
        assert!(parse_share_link("hy2:/中文").is_err());
    }

    #[test]
    fn hysteria2_ignores_empty_optional_parameters() {
        let proxy = parse_share_link(
            "hysteria2://pass@hy.example.com:443?obfs=&mport=&hop-interval=#empty",
        )
        .expect("空可选参数应可忽略");
        assert!(!proxy.options.contains_key("obfs"));
        assert!(!proxy.options.contains_key("ports"));
        assert!(!proxy.options.contains_key("hop-interval"));
    }

    #[test]
    fn vmess_header_type_is_not_treated_as_transport() {
        let link = vmess_link(serde_json::json!({
            "v": "2",
            "ps": "vmess-node",
            "add": "example.com",
            "port": "443",
            "id": "11111111-2222-3333-4444-555555555555",
            "aid": "0",
            "net": "tcp",
            "type": "http",
            "tls": "tls"
        }));
        let proxy = parse_share_link(&link).expect("vmess 节点应可解析");
        assert_eq!(proxy.name, "vmess-node");
        assert_eq!(proxy.network(), "tcp");
        assert!(proxy.is_tls());
    }

    #[test]
    fn vmess_without_net_defaults_to_tcp() {
        let link = vmess_link(serde_json::json!({
            "ps": "legacy-node",
            "add": "example.com",
            "port": 8080,
            "id": "11111111-2222-3333-4444-555555555555",
            "type": "none"
        }));
        let proxy = parse_share_link(&link).expect("vmess 节点应可解析");
        assert_eq!(proxy.network(), "tcp");
        assert_eq!(proxy.port, 8080);
    }

    #[test]
    fn httpupgrade_transport_keeps_path_and_host() {
        let link = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&net=httpupgrade&host=cdn.example.com&path=%2Fws#n";
        let proxy = parse_share_link(link).expect("解析 httpupgrade 节点");
        assert_eq!(proxy.network(), "httpupgrade");
        let opts = proxy
            .options
            .get("http-upgrade-opts")
            .expect("http-upgrade-opts");
        assert_eq!(opts["path"], "/ws");
        assert_eq!(opts["headers"]["Host"], "cdn.example.com");
    }

    #[test]
    fn vmess_alter_id_accepts_string_and_number() {
        let string_aid = vmess_link(serde_json::json!({
            "ps": "legacy",
            "add": "example.com",
            "port": "443",
            "id": "11111111-2222-3333-4444-555555555555",
            "aid": "64",
            "net": "tcp"
        }));
        let proxy = parse_share_link(&string_aid).expect("解析 vmess 节点");
        assert_eq!(proxy.options.get("alterId"), Some(&serde_json::json!(64)));

        let number_aid = vmess_link(serde_json::json!({
            "ps": "modern",
            "add": "example.com",
            "port": 443,
            "id": "11111111-2222-3333-4444-555555555555",
            "aid": 0
        }));
        let proxy = parse_share_link(&number_aid).expect("解析 vmess 节点");
        assert_eq!(proxy.options.get("alterId"), Some(&serde_json::json!(0)));
    }
}
