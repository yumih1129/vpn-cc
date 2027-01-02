use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::config::geo_ruleset::{GeoStore, SiteRule};
use crate::config::mihomo::restrict_dir;
use crate::config::{
    alpn_values, default_rules, rule_has_no_resolve, singbox_geoip_codable, split_rule_fields,
    validate_dns_options, validate_port, validate_rule_payload, validate_rule_port,
    validate_rules_for_core, DnsOptions, NodeTags, Proxy, ProxyMode,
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
    pub profile_rules: bool,
    pub tun: bool,
    pub tun_interface: String,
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

fn parse_mbps(raw: &str) -> Option<u64> {
    let lower = raw.trim().to_ascii_lowercase();
    let (number, factor) = if let Some(number) = lower.strip_suffix("gbps") {
        (number.trim(), 1000.0)
    } else if let Some(number) = lower.strip_suffix("mbps") {
        (number.trim(), 1.0)
    } else if let Some(number) = lower.strip_suffix("kbps") {
        (number.trim(), 0.001)
    } else if let Some(number) = lower.strip_suffix('g') {
        (number.trim(), 1000.0)
    } else if let Some(number) = lower.strip_suffix('m') {
        (number.trim(), 1.0)
    } else if let Some(number) = lower.strip_suffix('k') {
        (number.trim(), 0.001)
    } else {
        (lower.as_str(), 1.0)
    };
    if number.is_empty() || !number.chars().all(|ch| ch.is_ascii_digit() || ch == '.') {
        return None;
    }
    let value: f64 = number.parse().ok()?;
    if !value.is_finite() || value <= 0.0 {
        return None;
    }
    let scaled = value * factor;
    if !scaled.is_finite() || scaled > u32::MAX as f64 {
        return None;
    }
    Some(scaled.round().max(1.0) as u64)
}

fn ws_opts(proxy: &Proxy) -> AppResult<(String, Map<String, Value>)> {
    let empty_opts = Map::new();
    let opts = match proxy.options.get("ws-opts") {
        None => &empty_opts,
        Some(Value::Object(opts)) => opts,
        Some(_) => return Err(AppError::bad_request("节点 ws-opts 必须是对象")),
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
        Some(_) => return Err(AppError::bad_request("节点 ws-opts.headers 必须是对象")),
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

fn httpupgrade_opts(proxy: &Proxy) -> (String, Option<String>) {
    let (fallback_path, fallback_headers) =
        ws_opts(proxy).unwrap_or_else(|_| ("/".to_string(), Map::new()));
    let fallback_host = fallback_headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("host"))
        .and_then(|(_, value)| value.as_str())
        .map(str::to_string);
    let Some(opts) = proxy
        .options
        .get("http-upgrade-opts")
        .and_then(|value| value.as_object())
    else {
        return (fallback_path, fallback_host);
    };
    let path = opts
        .get("path")
        .and_then(|value| value.as_str())
        .filter(|value| !value.is_empty())
        .map(|value| value.to_string())
        .or_else(|| opt_str(proxy, "path"))
        .unwrap_or(fallback_path);
    let host = opts
        .get("headers")
        .and_then(|value| value.as_object())
        .and_then(|headers| {
            headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case("host"))
                .and_then(|(_, value)| value.as_str())
                .map(|value| value.to_string())
        })
        .or_else(|| {
            opts.get("host").and_then(|value| match value {
                Value::Array(items) => items
                    .iter()
                    .find_map(|item| item.as_str().map(|text| text.to_string())),
                Value::String(text) => Some(text.clone()),
                _ => None,
            })
        })
        .filter(|value| !value.is_empty())
        .or_else(|| opt_str(proxy, "host"))
        .or(fallback_host);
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
    if let Some(alpn) = proxy.options.get("alpn").and_then(alpn_values) {
        tls.insert("alpn".to_string(), json!(alpn));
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

fn transport_settings(proxy: &Proxy) -> AppResult<Option<Value>> {
    match proxy.network().as_str() {
        "tcp" => Ok(None),
        "ws" => {
            let (path, headers) = ws_opts(proxy)?;
            let mut transport = Map::new();
            transport.insert("type".to_string(), json!("ws"));
            transport.insert("path".to_string(), json!(path));
            if !headers.is_empty() {
                transport.insert("headers".to_string(), Value::Object(headers));
            }
            Ok(Some(Value::Object(transport)))
        }
        "grpc" => {
            let mut transport = Map::new();
            transport.insert("type".to_string(), json!("grpc"));
            if let Some(service) = grpc_service(proxy) {
                transport.insert("service_name".to_string(), json!(service));
            }
            Ok(Some(Value::Object(transport)))
        }
        "h2" => {
            let (path, host) = h2_opts(proxy);
            let mut transport = Map::new();
            transport.insert("type".to_string(), json!("http"));
            transport.insert("path".to_string(), json!(path));
            if let Some(host) = host {
                transport.insert("host".to_string(), json!([host]));
            }
            Ok(Some(Value::Object(transport)))
        }
        "httpupgrade" => {
            let (path, host) = httpupgrade_opts(proxy);
            let mut transport = Map::new();
            transport.insert("type".to_string(), json!("httpupgrade"));
            transport.insert("path".to_string(), json!(path));
            if let Some(host) = host {
                transport.insert("host".to_string(), json!(host));
            }
            Ok(Some(Value::Object(transport)))
        }
        other => Err(AppError::bad_request(format!(
            "不支持的节点传输协议：{other}"
        ))),
    }
}

fn parse_server_ports(raw: &str) -> Option<Vec<String>> {
    let mut ranges: Vec<String> = Vec::new();
    for token in raw.split(',') {
        let token = token.trim();
        if token.is_empty() {
            return None;
        }
        let (start_raw, end_raw) = token
            .split_once('-')
            .or_else(|| token.split_once(':'))
            .map(|(start, end)| (start.trim(), end.trim()))
            .unwrap_or((token, token));
        let (Ok(start), Ok(end)) = (start_raw.parse::<u16>(), end_raw.parse::<u16>()) else {
            return None;
        };
        if start == 0 || end == 0 || start > end {
            return None;
        }
        if start == end {
            ranges.push(start.to_string());
        } else {
            ranges.push(format!("{start}:{end}"));
        }
    }
    (!ranges.is_empty()).then_some(ranges)
}

fn normalize_hop_interval(raw: &str) -> Option<String> {
    let value = raw.trim().to_ascii_lowercase();
    if value.is_empty() {
        return None;
    }
    let valid_number = |number: &str| {
        !number.is_empty()
            && number.chars().all(|ch| ch.is_ascii_digit() || ch == '.')
            && number
                .parse::<f64>()
                .is_ok_and(|value| value.is_finite() && value > 0.0)
    };
    if value.chars().all(|ch| ch.is_ascii_digit()) {
        return (value.parse::<u64>().is_ok_and(|seconds| seconds > 0))
            .then_some(format!("{value}s"));
    }
    for suffix in ["ms", "s", "m", "h"] {
        if let Some(number) = value.strip_suffix(suffix) {
            return valid_number(number).then_some(value);
        }
    }
    None
}

fn sip003_escape(value: &str) -> String {
    let mut escaped = String::new();
    for ch in value.chars() {
        if matches!(ch, '\\' | ';' | '=') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

fn ss_plugin_opts(plugin: &str, opts: &Map<String, Value>) -> Option<String> {
    let allowed = match plugin {
        "obfs-local" => &["mode", "host"][..],
        "v2ray-plugin" => &["mode", "host", "path", "tls"][..],
        _ => return None,
    };
    if opts.keys().any(|key| !allowed.contains(&key.as_str())) {
        return None;
    }
    match plugin {
        "obfs-local" => {
            let mode = match opts.get("mode") {
                None => "http".to_string(),
                Some(Value::String(mode)) if !mode.is_empty() => mode.clone(),
                Some(_) => return None,
            };
            let mut value = format!("obfs={}", sip003_escape(&mode));
            if let Some(host) = opts.get("host") {
                let host = host.as_str()?;
                if !host.is_empty() {
                    value.push_str(&format!(";obfs-host={}", sip003_escape(host)));
                }
            }
            Some(value)
        }
        "v2ray-plugin" => {
            if let Some(mode) = opts.get("mode") {
                if mode.as_str() != Some("websocket") {
                    return None;
                }
            }
            let mut value = "mode=websocket".to_string();
            for key in ["host", "path"] {
                if let Some(raw) = opts.get(key) {
                    let text = raw.as_str()?;
                    if !text.is_empty() {
                        value.push_str(&format!(";{key}={}", sip003_escape(text)));
                    }
                }
            }
            if let Some(tls) = opts.get("tls") {
                if tls.as_bool()? {
                    value.push_str(";tls");
                }
            }
            Some(value)
        }
        _ => None,
    }
}

fn build_outbound(proxy: &Proxy, tag: &str) -> Option<Value> {
    let kind = proxy.kind.to_ascii_lowercase();
    let mut out = Map::new();
    out.insert("tag".to_string(), json!(tag));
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
            if proxy.options.contains_key("plugin") {
                let Some(plugin) = opt_str(proxy, "plugin") else {
                    return None;
                };
                let empty_opts = Map::new();
                let opts = match proxy.options.get("plugin-opts") {
                    None => &empty_opts,
                    Some(serde_json::Value::Object(opts)) => opts,
                    Some(_) => return None,
                };
                let plugin = match plugin.to_ascii_lowercase().as_str() {
                    "obfs" | "obfs-local" | "simple-obfs" => "obfs-local",
                    "v2ray-plugin" => "v2ray-plugin",
                    _ => return None,
                };
                out.insert("plugin".to_string(), json!(plugin));
                out.insert(
                    "plugin_opts".to_string(),
                    json!(ss_plugin_opts(plugin, opts)?),
                );
            }
        }
        "vmess" => {
            out.insert("type".to_string(), json!("vmess"));
            out.insert("uuid".to_string(), json!(opt_uuid(proxy)?));
            out.insert(
                "security".to_string(),
                json!(opt_str(proxy, "cipher").unwrap_or_else(|| "auto".to_string())),
            );
            out.insert("alter_id".to_string(), json!(opt_u64(proxy, "alterId")));
            if proxy.options.contains_key("packet-encoding") {
                let Some(encoding) = opt_str(proxy, "packet-encoding") else {
                    return None;
                };
                if !matches!(encoding.as_str(), "packetaddr" | "xudp") {
                    return None;
                }
                out.insert("packet_encoding".to_string(), json!(encoding));
            }
        }
        "vless" => {
            out.insert("type".to_string(), json!("vless"));
            out.insert("uuid".to_string(), json!(opt_uuid(proxy)?));
            if let Some(flow) = opt_str(proxy, "flow") {
                out.insert("flow".to_string(), json!(flow));
            }
            if proxy.options.contains_key("packet-encoding") {
                let Some(encoding) = opt_str(proxy, "packet-encoding") else {
                    return None;
                };
                if !matches!(encoding.as_str(), "packetaddr" | "xudp") {
                    return None;
                }
                out.insert("packet_encoding".to_string(), json!(encoding));
            }
        }
        "trojan" => {
            out.insert("type".to_string(), json!("trojan"));
            out.insert("password".to_string(), json!(opt_str(proxy, "password")?));
        }
        "hysteria2" | "hy2" => {
            out.insert("type".to_string(), json!("hysteria2"));
            let password = ["password", "auth", "auth_str", "auth-str"]
                .iter()
                .find_map(|key| opt_str(proxy, key))
                .unwrap_or_default();
            out.insert("password".to_string(), json!(password));
            if proxy.options.contains_key("obfs") {
                let Some(obfs) = opt_str(proxy, "obfs") else {
                    return None;
                };
                if !obfs.eq_ignore_ascii_case("salamander") {
                    return None;
                }
                let mut block = Map::new();
                block.insert("type".to_string(), json!("salamander"));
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
            if proxy.options.contains_key("ports") {
                let Some(ports) = opt_str(proxy, "ports") else {
                    return None;
                };
                let ranges = parse_server_ports(&ports)?;
                out.insert("server_ports".to_string(), json!(ranges));
            }
            if proxy.options.contains_key("hop-interval") {
                let Some(interval) = opt_str(proxy, "hop-interval") else {
                    return None;
                };
                out.insert(
                    "hop_interval".to_string(),
                    json!(normalize_hop_interval(&interval)?),
                );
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
    if let Some(transport) = transport_settings(proxy).ok()? {
        out.insert("transport".to_string(), transport);
    }
    Some(Value::Object(out))
}

fn rule_set_tag(prefix: &str, name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    let mapped = match lower.strip_suffix("-cn") {
        Some(base) if !base.is_empty() && !base.contains('!') && !base.contains('@') => {
            format!("{base}@cn")
        }
        _ => lower,
    };
    format!("{prefix}-{mapped}")
}

fn safe_file_component(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("_{byte:02x}"));
        }
    }
    out
}

fn ensure_local_rule_set(
    runtime_dir: &Path,
    base_tag: String,
    content: &Value,
    rule_sets: &mut Vec<Value>,
    tags: &mut Vec<String>,
    contents: &mut std::collections::HashMap<String, String>,
) -> AppResult<String> {
    let serialized = serde_json::to_string(content)
        .map_err(|error| AppError::internal(format!("本地规则集序列化失败：{error}")))?;
    let mut suffix = 2usize;
    loop {
        let tag = if suffix == 2 {
            base_tag.clone()
        } else {
            format!("{base_tag}-{suffix}")
        };
        if let Some(existing) = contents.get(&tag) {
            if existing == &serialized {
                return Ok(tag);
            }
            suffix += 1;
            continue;
        }
        let path = write_local_rule_set(runtime_dir, &tag, content)?;
        push_rule_set(rule_sets, tags, tag.clone(), path);
        contents.insert(tag.clone(), serialized);
        return Ok(tag);
    }
}

fn write_local_rule_set(runtime_dir: &Path, tag: &str, content: &Value) -> AppResult<String> {
    let dir = runtime_dir.join("singbox-rulesets");
    fs::create_dir_all(&dir)?;
    restrict_dir(&dir);
    let filename = format!("{}.json", safe_file_component(tag));
    let path = dir.join(&filename);
    let text = serde_json::to_string(content)
        .map_err(|error| AppError::internal(format!("本地规则集序列化失败：{error}")))?;
    crate::store::atomic_write_text(&path, &text, true)?;
    Ok(format!("singbox-rulesets/{filename}"))
}

fn site_rule_set_value(rule: &SiteRule) -> Value {
    let mut head = Map::new();
    if !rule.domain.is_empty() {
        head.insert("domain".to_string(), json!(rule.domain));
    }
    if !rule.domain_suffix.is_empty() {
        head.insert("domain_suffix".to_string(), json!(rule.domain_suffix));
    }
    if !rule.domain_keyword.is_empty() {
        head.insert("domain_keyword".to_string(), json!(rule.domain_keyword));
    }
    if !rule.domain_regex.is_empty() {
        head.insert("domain_regex".to_string(), json!(rule.domain_regex));
    }
    json!({ "version": 2, "rules": [Value::Object(head)] })
}

fn geoip_rule_set_value(cidrs: &[String]) -> Value {
    json!({ "version": 2, "rules": [{ "ip_cidr": cidrs }] })
}

enum RulePolicy {
    Outbound(String),
    Reject,
}

fn target_policy(raw: &str, tags: &NodeTags) -> Option<RulePolicy> {
    match raw.trim() {
        "DIRECT" => Some(RulePolicy::Outbound("DIRECT".to_string())),
        "REJECT" => Some(RulePolicy::Reject),
        "PROXY" => Some(RulePolicy::Outbound("PROXY".to_string())),
        other => tags.resolve(other).map(RulePolicy::Outbound),
    }
}

fn push_rule_set(rule_sets: &mut Vec<Value>, tags: &mut Vec<String>, tag: String, path: String) {
    if tags.iter().any(|existing| existing == &tag) {
        return;
    }
    tags.push(tag.clone());
    rule_sets.push(json!({
        "tag": tag,
        "type": "local",
        "format": "source",
        "path": path
    }));
}

fn ensure_domestic_dns_rule_set(
    runtime_dir: &Path,
    geo: &GeoStore,
    enabled: bool,
    rule_sets: &mut Vec<Value>,
    tags: &mut Vec<String>,
) -> AppResult<()> {
    if !enabled || tags.iter().any(|tag| tag == "geosite-cn") {
        return Ok(());
    }
    let Some(site) = geo.site("cn") else {
        return Ok(());
    };
    let tag = "geosite-cn".to_string();
    let path = write_local_rule_set(runtime_dir, &tag, &site_rule_set_value(site))?;
    push_rule_set(rule_sets, tags, tag, path);
    Ok(())
}

fn port_match(payload: &str) -> Option<Value> {
    let text = payload.trim();
    let mut ports: Vec<u16> = Vec::new();
    let mut ranges: Vec<String> = Vec::new();
    for token in text
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
    {
        if validate_rule_port(token).is_err() {
            return None;
        }
        if let Some((start, end)) = token.split_once(|ch: char| ch == '-' || ch == ':') {
            ranges.push(format!("{}:{}", start.trim(), end.trim()));
        } else if let Ok(port) = token.parse::<u16>() {
            ports.push(port);
        }
    }
    if ranges.is_empty() && !ports.is_empty() {
        return Some(json!({ "port": ports }));
    }
    ports.sort_unstable();
    ports.dedup();
    for port in ports {
        ranges.push(format!("{port}:{port}"));
    }
    ranges.sort();
    ranges.dedup();
    if ranges.is_empty() {
        None
    } else {
        Some(json!({ "port_range": ranges }))
    }
}

fn build_route(
    runtime_dir: &Path,
    options: &SingBoxOptions,
    tags: &NodeTags,
    geo: &GeoStore,
    source: &[String],
) -> AppResult<(Vec<Value>, Vec<Value>, Vec<String>, String)> {
    if options.proxy_mode == ProxyMode::Global {
        return Ok((Vec::new(), Vec::new(), Vec::new(), "PROXY".to_string()));
    }
    let mut rules: Vec<Value> = vec![json!({ "action": "sniff", "timeout": "1s" })];
    let mut rule_sets: Vec<Value> = Vec::new();
    let mut rule_set_tags: Vec<String> = Vec::new();
    let mut rule_set_contents: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut final_tag = "PROXY".to_string();
    let mut final_reject = false;
    let mut resolve_inserted = false;
    for line in source {
        let parts = split_rule_fields(line);
        let Some(kind) = parts.first().map(|kind| kind.to_ascii_uppercase()) else {
            return Err(AppError::bad_request(format!("规则格式无效：{line}")));
        };
        if kind == "MATCH" {
            let Some(raw) = parts.get(1).map(|raw| raw.trim()) else {
                return Err(AppError::bad_request(format!("MATCH 规则缺少出口：{line}")));
            };
            match target_policy(raw, tags) {
                Some(RulePolicy::Outbound(tag)) => final_tag = tag,
                Some(RulePolicy::Reject) => final_reject = true,
                None => return Err(AppError::bad_request(format!("规则出口无效：{line}"))),
            }
            continue;
        }
        if parts.len() < 3 {
            return Err(AppError::bad_request(format!("规则缺少载荷或出口：{line}")));
        }
        let no_resolve = rule_has_no_resolve(line);
        let (payload_owned, policy) = if kind == "DST-PORT" {
            let Some(policy_index) = (2..parts.len())
                .rev()
                .find(|index| target_policy(parts[*index].as_str(), tags).is_some())
            else {
                return Err(AppError::bad_request(format!("规则出口无效：{line}")));
            };
            let Some(policy) = target_policy(parts[policy_index].as_str(), tags) else {
                return Err(AppError::bad_request(format!("规则出口无效：{line}")));
            };
            (parts[1..policy_index].join(","), policy)
        } else {
            let Some(policy) = target_policy(parts[2].as_str(), tags) else {
                return Err(AppError::bad_request(format!("规则出口无效：{line}")));
            };
            (parts[1].clone(), policy)
        };
        let payload = payload_owned.as_str();
        if !validate_rule_payload(&kind, payload) {
            return Err(AppError::bad_request(format!("规则载荷无效：{line}")));
        }
        let mut rule = match kind.as_str() {
            "DOMAIN" => json!({ "domain": [payload] }),
            "DOMAIN-SUFFIX" => json!({ "domain_suffix": [payload] }),
            "DOMAIN-KEYWORD" => json!({ "domain_keyword": [payload] }),
            "IP-CIDR" | "IP-CIDR6" => json!({ "ip_cidr": [payload] }),
            "PROCESS-NAME" => json!({ "process_name": [payload] }),
            "DST-PORT" => match port_match(payload) {
                Some(value) => value,
                None => return Err(AppError::bad_request(format!("规则端口无效：{line}"))),
            },
            "NETWORK" => json!({ "network": [payload.to_ascii_lowercase()] }),
            "GEOSITE" => {
                let Some(site) = geo.site(payload) else {
                    continue;
                };
                let base_tag = rule_set_tag("geosite", payload);
                let content = site_rule_set_value(site);
                let tag = ensure_local_rule_set(
                    runtime_dir,
                    base_tag,
                    &content,
                    &mut rule_sets,
                    &mut rule_set_tags,
                    &mut rule_set_contents,
                )?;
                json!({ "rule_set": [tag] })
            }
            "GEOIP" => {
                let lower = payload.to_ascii_lowercase();
                if matches!(lower.as_str(), "private" | "lan") {
                    json!({ "ip_is_private": true })
                } else if singbox_geoip_codable(&lower) {
                    let Some(cidrs) = geo.ip(&lower) else {
                        continue;
                    };
                    let base_tag = rule_set_tag("geoip", &lower);
                    let content = geoip_rule_set_value(cidrs);
                    let tag = ensure_local_rule_set(
                        runtime_dir,
                        base_tag,
                        &content,
                        &mut rule_sets,
                        &mut rule_set_tags,
                        &mut rule_set_contents,
                    )?;
                    json!({ "rule_set": [tag] })
                } else {
                    return Err(AppError::bad_request(format!("GEOIP 规则无法表达：{line}")));
                }
            }
            _ => return Err(AppError::bad_request(format!("规则类型无法表达：{kind}"))),
        };
        if !resolve_inserted
            && !no_resolve
            && matches!(kind.as_str(), "IP-CIDR" | "IP-CIDR6" | "GEOIP")
        {
            rules.push(json!({ "action": "resolve" }));
            resolve_inserted = true;
        }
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
    Ok((rules, rule_sets, rule_set_tags, final_tag))
}

fn parse_dns_port(raw: &str) -> Option<u16> {
    let port = raw.trim().parse::<u16>().ok()?;
    (port > 0).then_some(port)
}

fn split_dns_host_port(raw: &str) -> Option<(String, Option<u16>)> {
    let text = raw.trim();
    if text.is_empty() {
        return None;
    }
    if let Some(rest) = text.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        if host.is_empty() {
            return None;
        }
        let after = &rest[end + 1..];
        if after.is_empty() {
            return Some((host.to_string(), None));
        }
        let port = parse_dns_port(after.strip_prefix(':')?)?;
        return Some((host.to_string(), Some(port)));
    }
    let colons = text.matches(':').count();
    if colons == 0 {
        return Some((text.to_string(), None));
    }
    if colons == 1 {
        let (host, port) = text.rsplit_once(':')?;
        if host.is_empty() {
            return None;
        }
        return Some((host.to_string(), Some(parse_dns_port(port)?)));
    }
    text.parse::<std::net::Ipv6Addr>()
        .ok()
        .map(|_| (text.to_string(), None))
}

fn dns_default_port(kind: &str) -> u16 {
    match kind {
        "tls" | "quic" => 853,
        "https" | "h3" => 443,
        _ => 53,
    }
}

fn dns_server_value(raw: &str, tag: &str) -> Option<Value> {
    let value = raw.trim();
    let (scheme, rest) = match value.split_once("://") {
        Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
        None => ("udp".to_string(), value),
    };
    let kind = match scheme.as_str() {
        "system" => "local",
        "dhcp" => "dhcp",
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
    if kind == "dhcp" {
        let mut server = json!({ "type": "dhcp", "tag": tag });
        if !rest.is_empty() {
            server["interface"] = json!(rest);
        }
        return Some(server);
    }
    let (host_port, path) = match rest.split_once('/') {
        Some((host, path)) => (host, format!("/{path}")),
        None => (rest, String::new()),
    };
    let (host, port) = split_dns_host_port(host_port)?;
    let port = port.unwrap_or_else(|| dns_default_port(kind));
    let mut server = json!({
        "type": kind,
        "tag": tag,
        "server": host,
        "server_port": port
    });
    if matches!(kind, "https" | "h3") && !path.is_empty() {
        server["path"] = json!(path);
    }
    Some(server)
}

fn push_dns_fallback_chain(
    rules: &mut Vec<Value>,
    condition: Option<Value>,
    tags: &[String],
    prefix: &str,
) {
    for (index, server) in tags.iter().enumerate() {
        let eval_tag = format!("{prefix}-{index}");
        let mut evaluate = condition.clone().unwrap_or_else(|| json!({}));
        evaluate["action"] = json!("evaluate");
        evaluate["server"] = json!(server);
        evaluate["tag"] = json!(eval_tag);
        rules.push(evaluate);
        let mut respond = condition.clone().unwrap_or_else(|| json!({}));
        respond["match_response"] = json!(eval_tag);
        respond["action"] = json!("respond");
        rules.push(respond);
    }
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
        let domestic_rule = rule_set_tags
            .iter()
            .any(|existing| existing == "geosite-cn")
            .then(|| json!({ "rule_set": ["geosite-cn"] }));
        match schema {
            SingBoxSchema::V14 => {
                if let Some(condition) = domestic_rule {
                    if domestic_tags.len() > 1 {
                        push_dns_fallback_chain(
                            &mut rules,
                            Some(condition),
                            &domestic_tags,
                            "dns-cn-eval",
                        );
                    } else if let Some(tag) = domestic_tags.first() {
                        let mut route = condition;
                        route["action"] = json!("route");
                        route["server"] = json!(tag);
                        rules.push(route);
                    }
                }
                if foreign_tags.len() > 1 {
                    push_dns_fallback_chain(&mut rules, None, &foreign_tags, "dns-remote-eval");
                }
            }
            SingBoxSchema::V12 => {
                if let Some(tag) = domestic_tags.first() {
                    if let Some(mut route) = domestic_rule {
                        route["action"] = json!("route");
                        route["server"] = json!(tag);
                        rules.push(route);
                    }
                }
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

pub fn supports_proxy(proxy: &Proxy) -> bool {
    build_outbound(proxy, "probe").is_some()
}

pub fn build_probe_config(
    proxies: &[Proxy],
    ports: &[u16],
    bind_interface: Option<&str>,
) -> AppResult<Value> {
    if proxies.is_empty() || proxies.len() != ports.len() {
        return Err(AppError::bad_request(
            "测速节点与端口数量不匹配".to_string(),
        ));
    }
    let tags = NodeTags::new(proxies)?;
    let mut inbounds: Vec<Value> = Vec::with_capacity(proxies.len());
    let mut outbounds: Vec<Value> = Vec::with_capacity(proxies.len() + 1);
    let mut rules: Vec<Value> = Vec::with_capacity(proxies.len());
    let mut used_ports = std::collections::HashSet::new();
    for (index, (proxy, port)) in proxies.iter().zip(ports.iter()).enumerate() {
        let port = validate_port(*port as u32, "测速端口")?;
        if !used_ports.insert(port) {
            return Err(AppError::bad_request("测速端口不能重复"));
        }
        let tag = tags
            .tag_at(index)
            .ok_or_else(|| AppError::internal("节点 tag 映射缺失"))?;
        let Some(mut outbound) = build_outbound(proxy, tag) else {
            return Err(AppError::bad_request(format!(
                "节点 {} 不受 sing-box 支持",
                proxy.name
            )));
        };
        if let Some(interface) = bind_interface {
            if let Some(object) = outbound.as_object_mut() {
                object.insert("bind_interface".to_string(), json!(interface));
            }
        }
        outbounds.push(outbound);
        let inbound_tag = format!("probe-in-{index}");
        inbounds.push(json!({
            "type": "mixed",
            "tag": inbound_tag,
            "listen": "127.0.0.1",
            "listen_port": port
        }));
        rules.push(json!({
            "inbound": [inbound_tag],
            "outbound": tag
        }));
    }
    outbounds.push(json!({ "type": "direct", "tag": "DIRECT" }));
    Ok(json!({
        "log": { "level": "error" },
        "dns": {
            "servers": [{ "type": "local", "tag": "dns-local" }],
            "final": "dns-local"
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": "DIRECT",
            "default_domain_resolver": { "server": "dns-local" }
        }
    }))
}

pub fn create_singbox_config_with_runtime_dir(
    runtime_dir: &Path,
    proxies: &[Proxy],
    options: &SingBoxOptions,
) -> AppResult<Value> {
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
    validate_dns_options(&options.dns)?;
    crate::config::check_dns_for(CoreKind::SingBox, &options.dns)?;
    let mut outbounds: Vec<Value> = Vec::new();
    let supported: Vec<&Proxy> = proxies
        .iter()
        .filter(|proxy| supports_proxy(proxy))
        .collect();
    let tags = NodeTags::from_proxies(supported.iter().copied())?;
    let source = if options.proxy_mode == ProxyMode::Rule {
        let source = if options.rules.is_empty() {
            default_rules()
        } else {
            options.rules.clone()
        };
        let source = if options.profile_rules {
            crate::config::normalize_profile_rules_for_nodes(&source, &tags)?
        } else {
            crate::config::normalize_rules_for_nodes(&source, &tags)?
        };
        validate_rules_for_core(CoreKind::SingBox, &source)?;
        source
    } else {
        Vec::new()
    };
    for (index, proxy) in supported.iter().enumerate() {
        if let Some(outbound) = build_outbound(
            proxy,
            tags.tag_at(index)
                .ok_or_else(|| AppError::internal("节点 tag 映射缺失"))?,
        ) {
            outbounds.push(outbound);
        }
    }
    if outbounds.is_empty() {
        return Err(AppError::conflict("订阅节点协议均不受 sing-box 支持"));
    }
    let selected = tags.selected(&options.selected_node);
    let mut group_members: Vec<Value> = tags.tags().into_iter().map(|tag| json!(tag)).collect();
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
    let geo = GeoStore::load(runtime_dir);
    let (rules, mut rule_sets, mut rule_set_tags, final_tag) =
        build_route(runtime_dir, options, &tags, &geo, &source)?;
    ensure_domestic_dns_rule_set(
        runtime_dir,
        &geo,
        options.dns.enabled,
        &mut rule_sets,
        &mut rule_set_tags,
    )?;
    let find_process = rules.iter().any(|rule| rule.get("process_name").is_some());
    let mut inbounds = vec![json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": if options.lan_share { "0.0.0.0" } else { "127.0.0.1" },
        "listen_port": mixed_port
    })];
    if options.tun {
        inbounds.push(json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": options.tun_interface.as_str(),
            "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
            "auto_route": true,
            "strict_route": false
        }));
    }
    let mut root = json!({
        "log": { "level": "info", "timestamp": true },
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{controller_port}"),
                "secret": options.secret
            },
            "cache_file": { "enabled": true, "path": "cache-singbox.db" }
        },
        "inbounds": inbounds,
        "outbounds": all,
        "route": {
            "rules": rules,
            "rule_set": rule_sets,
            "final": final_tag,
            "find_process": find_process,
            "default_domain_resolver": { "server": "dns-local" }
        }
    });
    if options.tun {
        root["route"]["auto_detect_interface"] = json!(true);
    }
    root["dns"] = build_dns(&options.dns, &rule_set_tags, options.schema);
    Ok(root)
}

pub fn write_singbox_config(
    runtime_dir: &Path,
    proxies: &[Proxy],
    options: &SingBoxOptions,
) -> AppResult<PathBuf> {
    let config = create_singbox_config_with_runtime_dir(runtime_dir, proxies, options)?;
    let content = serde_json::to_string_pretty(&config)
        .map_err(|error| AppError::internal(format!("运行配置序列化失败：{error}")))?;
    fs::create_dir_all(runtime_dir)?;
    restrict_dir(runtime_dir);
    let path = runtime_dir.join("config-singbox.json");
    crate::store::atomic_write_text(&path, &content, true)?;
    Ok(path)
}
