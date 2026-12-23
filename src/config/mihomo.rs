use std::fs;
use std::path::{Path, PathBuf};

use serde_yaml::{Mapping, Value};

use crate::config::{
    default_rules, is_geoip_rule, is_geosite_rule, validate_port, DnsOptions, Proxy, ProxyMode,
};
use crate::error::{AppError, AppResult};

pub(crate) const GEOX_URLS: [(&str, &str); 4] = [
    (
        "geoip",
        "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.metadb",
    ),
    (
        "geosite",
        "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat",
    ),
    (
        "mmdb",
        "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/country.mmdb",
    ),
    (
        "asn",
        "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/ASN.mmdb",
    ),
];

pub struct ConfigOptions {
    pub mixed_port: u16,
    pub controller_port: u16,
    pub secret: String,
    pub proxy_mode: ProxyMode,
    pub rules: Vec<String>,
    pub geosite_ready: bool,
    pub geoip_ready: bool,
    pub dns: DnsOptions,
    pub ipv6: bool,
    pub sniffer: bool,
    pub lan_share: bool,
}

fn text(value: impl Into<String>) -> Value {
    Value::String(value.into())
}

fn proxy_to_yaml(proxy: &Proxy) -> AppResult<Value> {
    let mut mapping = Mapping::new();
    mapping.insert(text("name"), text(proxy.name.clone()));
    mapping.insert(text("type"), text(proxy.kind.clone()));
    mapping.insert(text("server"), text(proxy.server.clone()));
    mapping.insert(text("port"), Value::Number(proxy.port.into()));
    let kind = proxy.kind.trim().to_ascii_lowercase();
    let implicit_tls = matches!(
        kind.as_str(),
        "trojan" | "hysteria2" | "hy2" | "hysteria" | "tuic" | "anytls"
    );
    for (key, value) in &proxy.options {
        let mut key = key.clone();
        if key == "servername" && implicit_tls {
            key = "sni".to_string();
        } else if key == "sni" && !implicit_tls {
            key = "servername".to_string();
        }
        if implicit_tls && key == "tls" {
            continue;
        }
        let yaml_value = serde_yaml::to_value(value)
            .map_err(|error| AppError::internal(format!("节点字段序列化失败：{error}")))?;
        mapping.insert(text(key), yaml_value);
    }
    Ok(Value::Mapping(mapping))
}

pub fn create_mihomo_config(proxies: &[Proxy], options: &ConfigOptions) -> AppResult<Value> {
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

    let mut geo = Mapping::new();
    for (key, url) in GEOX_URLS {
        geo.insert(text(key), text(url));
    }

    let mut group = Mapping::new();
    group.insert(text("name"), text("PROXY"));
    group.insert(text("type"), text("select"));
    let mut group_proxies: Vec<Value> = proxies
        .iter()
        .map(|proxy| text(proxy.name.clone()))
        .collect();
    group_proxies.push(text("DIRECT"));
    group.insert(text("proxies"), Value::Sequence(group_proxies));

    let rules: Vec<Value> = match options.proxy_mode {
        ProxyMode::Rule => {
            let source = if options.rules.is_empty() {
                default_rules()
            } else {
                options.rules.clone()
            };
            let source: Vec<String> = source
                .into_iter()
                .filter(|rule| {
                    if is_geosite_rule(rule) {
                        options.geosite_ready
                    } else if is_geoip_rule(rule) {
                        options.geoip_ready
                    } else {
                        true
                    }
                })
                .collect();
            source.into_iter().map(text).collect()
        }
        ProxyMode::Global => vec![text("MATCH,PROXY")],
    };

    let mut proxies_yaml = Vec::with_capacity(proxies.len());
    for proxy in proxies {
        proxies_yaml.push(proxy_to_yaml(proxy)?);
    }

    let mut root = Mapping::new();
    root.insert(text("mixed-port"), Value::Number(mixed_port.into()));
    root.insert(text("allow-lan"), Value::Bool(options.lan_share));
    root.insert(
        text("bind-address"),
        text(if options.lan_share {
            "0.0.0.0"
        } else {
            "127.0.0.1"
        }),
    );
    root.insert(text("mode"), text("rule"));
    root.insert(text("log-level"), text("info"));
    root.insert(text("ipv6"), Value::Bool(options.ipv6));
    root.insert(
        text("external-controller"),
        text(format!("127.0.0.1:{controller_port}")),
    );
    root.insert(text("secret"), text(options.secret.clone()));
    root.insert(text("unified-delay"), Value::Bool(true));
    root.insert(text("tcp-concurrent"), Value::Bool(true));
    root.insert(text("find-process-mode"), text("always"));
    root.insert(text("geox-url"), Value::Mapping(geo));
    root.insert(text("proxies"), Value::Sequence(proxies_yaml));
    root.insert(
        text("proxy-groups"),
        Value::Sequence(vec![Value::Mapping(group)]),
    );
    if let Some(dns) = dns_mapping(options) {
        root.insert(text("dns"), Value::Mapping(dns));
    }
    if options.sniffer {
        root.insert(text("sniffer"), Value::Mapping(sniffer_mapping()));
    }
    root.insert(text("rules"), Value::Sequence(rules));
    Ok(Value::Mapping(root))
}

fn server_list(items: &[String]) -> Value {
    Value::Sequence(items.iter().map(|item| text(item.clone())).collect())
}

fn bootstrap_dns(dns: &DnsOptions) -> Vec<String> {
    let mut servers: Vec<String> = dns
        .domestic
        .iter()
        .chain(dns.foreign.iter())
        .map(|item| item.trim())
        .filter(|item| !item.contains("://"))
        .filter(|item| {
            item.parse::<std::net::IpAddr>().is_ok()
                || item
                    .split_once(':')
                    .is_some_and(|(host, _)| host.parse::<std::net::IpAddr>().is_ok())
        })
        .take(2)
        .map(str::to_string)
        .collect();
    if servers.is_empty() {
        servers = vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()];
    }
    servers
}

fn dns_mapping(options: &ConfigOptions) -> Option<Mapping> {
    let dns = options.dns.sanitized();
    if !dns.enabled {
        return None;
    }
    let mut mapping = Mapping::new();
    mapping.insert(text("enable"), Value::Bool(true));
    mapping.insert(text("ipv6"), Value::Bool(options.ipv6));
    mapping.insert(text("enhanced-mode"), text("redir-host"));
    mapping.insert(
        text("default-nameserver"),
        server_list(&bootstrap_dns(&dns)),
    );
    mapping.insert(text("nameserver"), server_list(&dns.domestic));
    mapping.insert(text("proxy-server-nameserver"), server_list(&dns.domestic));
    if options.geoip_ready {
        mapping.insert(text("fallback"), server_list(&dns.foreign));
        let mut filter = Mapping::new();
        filter.insert(text("geoip"), Value::Bool(true));
        filter.insert(text("geoip-code"), text("CN"));
        mapping.insert(text("fallback-filter"), Value::Mapping(filter));
    }
    if options.geosite_ready {
        let mut policy = Mapping::new();
        policy.insert(text("geosite:private"), server_list(&dns.domestic));
        policy.insert(text("geosite:cn"), server_list(&dns.domestic));
        policy.insert(text("geosite:geolocation-!cn"), server_list(&dns.foreign));
        mapping.insert(text("nameserver-policy"), Value::Mapping(policy));
    }
    Some(mapping)
}

fn sniffer_mapping() -> Mapping {
    let mut sniff = Mapping::new();
    let mut http = Mapping::new();
    http.insert(
        text("ports"),
        Value::Sequence(vec![text("80"), text("8080-8880")]),
    );
    http.insert(text("override-destination"), Value::Bool(true));
    let mut tls = Mapping::new();
    tls.insert(
        text("ports"),
        Value::Sequence(vec![text("443"), text("8443")]),
    );
    let mut quic = Mapping::new();
    quic.insert(
        text("ports"),
        Value::Sequence(vec![text("443"), text("8443")]),
    );
    sniff.insert(text("HTTP"), Value::Mapping(http));
    sniff.insert(text("TLS"), Value::Mapping(tls));
    sniff.insert(text("QUIC"), Value::Mapping(quic));
    let mut mapping = Mapping::new();
    mapping.insert(text("enable"), Value::Bool(true));
    mapping.insert(text("parse-pure-ip"), Value::Bool(true));
    mapping.insert(text("sniff"), Value::Mapping(sniff));
    mapping
}
pub fn serialize_mihomo_config(proxies: &[Proxy], options: &ConfigOptions) -> AppResult<String> {
    let config = create_mihomo_config(proxies, options)?;
    serde_yaml::to_string(&config)
        .map_err(|error| AppError::internal(format!("运行配置序列化失败：{error}")))
}

pub fn write_mihomo_config(
    runtime_dir: &Path,
    proxies: &[Proxy],
    options: &ConfigOptions,
) -> AppResult<PathBuf> {
    let content = serialize_mihomo_config(proxies, options)?;
    fs::create_dir_all(runtime_dir)?;
    restrict_dir(runtime_dir);
    let config_path = runtime_dir.join("config.yaml");
    crate::store::atomic_write_text(&config_path, &content, true)?;
    Ok(config_path)
}

pub fn restrict_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(windows)]
    {
        restrict_windows_acl(path);
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
    }
}

pub fn restrict_dir(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    #[cfg(windows)]
    {
        restrict_windows_acl(path);
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
    }
}

#[cfg(windows)]
fn current_user_sid() -> Option<String> {
    use std::os::windows::process::CommandExt;
    use std::sync::OnceLock;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    static SID: OnceLock<Option<String>> = OnceLock::new();
    SID.get_or_init(|| {
        let output = std::process::Command::new("whoami")
            .args(["/user", "/fo", "csv", "/nh"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        let text = crate::console::decode_output(&output.stdout);
        let sid = text.trim().rsplit(',').next()?.trim().trim_matches('"');
        (sid.starts_with("S-1-")).then(|| sid.to_string())
    })
    .clone()
}

#[cfg(windows)]
fn restrict_windows_acl(path: &Path) {
    use std::os::windows::process::CommandExt;
    use std::sync::Mutex;
    use std::sync::OnceLock;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    static RESTRICTED: OnceLock<Mutex<std::collections::HashMap<String, Option<std::time::SystemTime>>>> =
        OnceLock::new();
    let Some(sid) = current_user_sid() else {
        return;
    };
    let created = if path.is_dir() {
        path.metadata().ok().and_then(|meta| meta.created().ok())
    } else {
        None
    };
    let key = path.display().to_string();
    let cache = RESTRICTED.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if guard.get(&key) == Some(&created) {
            return;
        }
    }
    let suffix = if path.is_dir() { "(OI)(CI)F" } else { "F" };
    let grant = format!("*{sid}:{suffix}");
    let system_grant = format!("*S-1-5-18:{suffix}");
    let output = std::process::Command::new("icacls")
        .args([
            &key,
            "/inheritance:r",
            "/grant:r",
            &grant,
            "/grant:r",
            &system_grant,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    if output.is_ok_and(|output| output.status.success()) {
        if let Ok(mut guard) = cache.lock() {
            guard.insert(key, created);
        }
    }
}
