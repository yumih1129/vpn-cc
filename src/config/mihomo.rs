use std::fs;
use std::path::{Path, PathBuf};

use serde_yaml::{Mapping, Value};

use crate::config::{default_rules, is_geoip_rule, is_geosite_rule, validate_port, Proxy, ProxyMode};
use crate::error::{AppError, AppResult};

pub(crate) const GEOX_URLS: [(&str, &str); 4] = [
    ("geoip", "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.metadb"),
    ("geosite", "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat"),
    ("mmdb", "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/country.mmdb"),
    ("asn", "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/ASN.mmdb"),
];

pub struct ConfigOptions {
    pub mixed_port: u16,
    pub controller_port: u16,
    pub secret: String,
    pub proxy_mode: ProxyMode,
    pub rules: Vec<String>,
    pub geosite_ready: bool,
    pub geoip_ready: bool,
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
    for (key, value) in &proxy.options {
        let yaml_value = serde_yaml::to_value(value)
            .map_err(|error| AppError::internal(format!("节点字段序列化失败：{error}")))?;
        mapping.insert(text(key.clone()), yaml_value);
    }
    Ok(Value::Mapping(mapping))
}

pub fn create_mihomo_config(proxies: &[Proxy], options: &ConfigOptions) -> AppResult<Value> {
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

    let mut geo = Mapping::new();
    for (key, url) in GEOX_URLS {
        geo.insert(text(key), text(url));
    }

    let mut group = Mapping::new();
    group.insert(text("name"), text("PROXY"));
    group.insert(text("type"), text("select"));
    let mut group_proxies: Vec<Value> = proxies.iter().map(|proxy| text(proxy.name.clone())).collect();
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
    root.insert(text("allow-lan"), Value::Bool(false));
    root.insert(text("bind-address"), text("127.0.0.1"));
    root.insert(text("mode"), text("rule"));
    root.insert(text("log-level"), text("info"));
    root.insert(text("ipv6"), Value::Bool(false));
    root.insert(text("external-controller"), text(format!("127.0.0.1:{controller_port}")));
    root.insert(text("secret"), text(options.secret.clone()));
    root.insert(text("unified-delay"), Value::Bool(true));
    root.insert(text("tcp-concurrent"), Value::Bool(true));
    root.insert(text("find-process-mode"), text("always"));
    root.insert(text("geox-url"), Value::Mapping(geo));
    root.insert(text("proxies"), Value::Sequence(proxies_yaml));
    root.insert(text("proxy-groups"), Value::Sequence(vec![Value::Mapping(group)]));
    root.insert(text("rules"), Value::Sequence(rules));
    Ok(Value::Mapping(root))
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
    #[cfg(not(unix))]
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
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}
