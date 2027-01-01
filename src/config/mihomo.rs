use std::fs;
use std::path::{Path, PathBuf};

use serde_yaml::{Mapping, Value};

use crate::config::{
    default_rules, is_asn_rule, is_geoip_rule, is_geosite_rule, normalize_rules_for_nodes,
    split_rule_fields, validate_port, DnsOptions, NodeTags, Proxy, ProxyMode, RULE_POLICIES,
};
use crate::error::{AppError, AppResult};

pub(crate) const GEOX_URLS: [(&str, &str); 4] = [
    (
        "geoip",
        "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat",
    ),
    (
        "geosite",
        "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat",
    ),
    (
        "mmdb",
        "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.metadb",
    ),
    (
        "asn",
        "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/GeoLite2-ASN.mmdb",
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
    pub asn_ready: bool,
    pub dns: DnsOptions,
    pub ipv6: bool,
    pub sniffer: bool,
    pub lan_share: bool,
    pub tun: bool,
    pub profile_yaml: Option<String>,
    pub rules_override: bool,
    pub selected_node: String,
    pub backup_node: String,
    pub health_check_url: String,
}

pub(crate) const FAILOVER_DEFAULT_GROUP: &str = "VPNCC-AUTO-DEFAULT";
pub(crate) const FAILOVER_BACKUP_GROUP: &str = "VPNCC-AUTO-BACKUP";
const FALLBACK_INTERVAL_SECS: u64 = 86_400;

fn text(value: impl Into<String>) -> Value {
    Value::String(value.into())
}

fn select_group(name: &str, members: &[&str]) -> Mapping {
    let mut group = Mapping::new();
    group.insert(text("name"), text(name));
    group.insert(text("type"), text("select"));
    group.insert(
        text("proxies"),
        Value::Sequence(members.iter().map(|item| text(*item)).collect()),
    );
    group
}

fn fallback_mapping(name: &str, members: &[&str], health_url: &str) -> Mapping {
    let mut group = Mapping::new();
    group.insert(text("name"), text(name));
    group.insert(text("type"), text("fallback"));
    group.insert(
        text("proxies"),
        Value::Sequence(members.iter().map(|item| text(*item)).collect()),
    );
    group.insert(text("url"), text(health_url));
    group.insert(
        text("interval"),
        Value::Number(FALLBACK_INTERVAL_SECS.into()),
    );
    group.insert(text("lazy"), Value::Bool(true));
    group
}

fn failover_groups(
    options: &ConfigOptions,
    tags: &NodeTags,
    health_url: &str,
) -> Option<(Mapping, Mapping, Mapping)> {
    let default_node = options.selected_node.trim();
    let backup_node = options.backup_node.trim();
    if default_node.is_empty() || backup_node.is_empty() || default_node == backup_node {
        return None;
    }
    let default_tag = tags.tag(default_node)?;
    let backup_tag = tags.tag(backup_node)?;
    if default_tag == backup_tag {
        return None;
    }
    let outer = select_group(
        "PROXY",
        &[FAILOVER_DEFAULT_GROUP, FAILOVER_BACKUP_GROUP],
    );
    let default_group =
        fallback_mapping(FAILOVER_DEFAULT_GROUP, &[default_tag, backup_tag], health_url);
    let backup_group =
        fallback_mapping(FAILOVER_BACKUP_GROUP, &[backup_tag, default_tag], health_url);
    Some((outer, default_group, backup_group))
}

fn failover_node_targets(options: &ConfigOptions, tags: &NodeTags) -> std::collections::HashSet<String> {
    let mut targets = std::collections::HashSet::new();
    for name in [options.selected_node.trim(), options.backup_node.trim()] {
        if name.is_empty() {
            continue;
        }
        targets.insert(name.to_ascii_lowercase());
        if let Some(tag) = tags.tag(name) {
            targets.insert(tag.to_ascii_lowercase());
        }
    }
    targets
}

fn rewrite_profile_group_members(
    groups: &mut [Value],
    node_targets: &std::collections::HashSet<String>,
) {
    if node_targets.is_empty() {
        return;
    }
    for group in groups.iter_mut() {
        let Some(mapping) = group.as_mapping_mut() else {
            continue;
        };
        let Some(Value::Sequence(members)) =
            mapping.get_mut(Value::String("proxies".to_string()))
        else {
            continue;
        };
        let mut rewritten: Vec<Value> = Vec::with_capacity(members.len());
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for member in members.iter() {
            let Some(name) = member.as_str() else {
                continue;
            };
            let target = if node_targets.contains(&name.trim().to_ascii_lowercase()) {
                "PROXY"
            } else {
                name
            };
            if seen.insert(target.trim().to_ascii_lowercase()) {
                rewritten.push(text(target));
            }
        }
        *members = rewritten;
    }
}

fn rule_redirect_targets(
    tags: &NodeTags,
    extra_targets: &[String],
) -> std::collections::HashSet<String> {
    let mut targets: std::collections::HashSet<String> = extra_targets
        .iter()
        .map(|name| name.trim().to_ascii_lowercase())
        .collect();
    for tag in tags.tags() {
        targets.insert(tag.trim().to_ascii_lowercase());
    }
    targets
}

fn rewrite_rule_target_to_proxy(
    rule: &str,
    targets: &std::collections::HashSet<String>,
) -> String {
    let trimmed = rule.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return rule.to_string();
    }
    if trimmed.to_ascii_uppercase().starts_with("SUB-RULE,") {
        return rule.to_string();
    }
    let mut parts = split_rule_fields(trimmed);
    if parts.len() < 2 {
        return rule.to_string();
    }
    let last = parts.len() - 1;
    let target_index = if parts[last].eq_ignore_ascii_case("no-resolve") {
        if last == 0 {
            return rule.to_string();
        }
        last - 1
    } else {
        last
    };
    let target = parts[target_index].trim();
    let upper = target.to_ascii_uppercase();
    if !matches!(
        upper.as_str(),
        "DIRECT" | "REJECT" | "REJECT-DROP" | "REJECT-TINYGIF" | "PASS" | "PROXY"
    ) && targets.contains(&target.to_ascii_lowercase())
    {
        parts[target_index] = "PROXY".to_string();
    }
    parts.join(",")
}

fn rewrite_profile_sub_rules(
    root: &mut Mapping,
    targets: &std::collections::HashSet<String>,
) {
    if let Some(Value::Mapping(sub_rules)) =
        root.get_mut(Value::String("sub-rules".to_string()))
    {
        for rules in sub_rules.values_mut() {
            if let Value::Sequence(items) = rules {
                for item in items.iter_mut() {
                    if let Some(rule) = item.as_str() {
                        *item = Value::String(rewrite_rule_target_to_proxy(rule, targets));
                    }
                }
            }
        }
    }
}

fn proxy_to_yaml(proxy: &Proxy, tag: &str) -> AppResult<Value> {
    let kind = proxy.kind.trim().to_ascii_lowercase();
    let mut mapping = Mapping::new();
    mapping.insert(text("name"), text(tag));
    mapping.insert(
        text("type"),
        text(if kind == "socks" {
            "socks5"
        } else {
            kind.as_str()
        }),
    );
    mapping.insert(text("server"), text(proxy.server.clone()));
    mapping.insert(text("port"), Value::Number(proxy.port.into()));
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
        } else if matches!(kind.as_str(), "hysteria2" | "hy2")
            && matches!(key.as_str(), "auth" | "auth_str" | "auth-str")
        {
            key = "password".to_string();
        }
        if implicit_tls && key == "tls" {
            continue;
        }
        let mut yaml_value = serde_yaml::to_value(value)
            .map_err(|error| AppError::internal(format!("节点字段序列化失败：{error}")))?;
        if matches!(kind.as_str(), "ss" | "shadowsocks") && key == "plugin" {
            if let Some(name) = yaml_value.as_str() {
                if matches!(
                    name.to_ascii_lowercase().as_str(),
                    "obfs-local" | "simple-obfs"
                ) {
                    yaml_value = text("obfs");
                }
            }
        }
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
    crate::config::validate_dns_options(&options.dns)?;
    crate::config::check_dns_for(crate::core::kind::CoreKind::Mihomo, &options.dns)?;
    let health_check_url =
        crate::config::normalize_health_check_url(&options.health_check_url)?;

    let mut geo = Mapping::new();
    for (key, url) in GEOX_URLS {
        geo.insert(text(key), text(url));
    }
    if let Some(profile_yaml) = options.profile_yaml.as_deref() {
        return create_mihomo_profile_config(
            profile_yaml,
            proxies,
            options,
            &health_check_url,
            mixed_port,
            controller_port,
            geo,
        );
    }

    let tags = NodeTags::new(proxies)?;
    let failover = failover_groups(options, &tags, &health_check_url);
    let failover_active = failover.is_some();
    let groups_yaml = if let Some((outer, default_group, backup_group)) = failover {
        vec![
            Value::Mapping(outer),
            Value::Mapping(default_group),
            Value::Mapping(backup_group),
        ]
    } else {
        let mut members: Vec<String> = tags.tags();
        members.push("DIRECT".to_string());
        let member_refs: Vec<&str> = members.iter().map(String::as_str).collect();
        vec![Value::Mapping(select_group("PROXY", &member_refs))]
    };

    let rules: Vec<Value> = match options.proxy_mode {
        ProxyMode::Rule => {
            let source = if options.rules.is_empty() {
                default_rules()
            } else {
                options.rules.clone()
            };
            let source = normalize_rules_for_nodes(&source, &tags)?;
            crate::config::validate_rules_for_core(crate::core::kind::CoreKind::Mihomo, &source)?;
            let redirect_targets = rule_redirect_targets(&tags, &[]);
            let source: Vec<String> = source
                .into_iter()
                .filter(|rule| rule_available(options, rule))
                .map(|rule| rewrite_rule_node(&rule, &tags))
                .map(|rule| {
                    if failover_active {
                        rewrite_rule_target_to_proxy(&rule, &redirect_targets)
                    } else {
                        rule
                    }
                })
                .collect();
            source.into_iter().map(text).collect()
        }
        ProxyMode::Global => vec![text("MATCH,PROXY")],
    };

    let mut proxies_yaml = Vec::with_capacity(proxies.len());
    for (index, proxy) in proxies.iter().enumerate() {
        proxies_yaml.push(proxy_to_yaml(
            proxy,
            tags.tag_at(index)
                .ok_or_else(|| AppError::internal("节点 tag 映射缺失"))?,
        )?);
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
    root.insert(text("geodata-mode"), Value::Bool(false));
    root.insert(text("unified-delay"), Value::Bool(true));
    root.insert(text("tcp-concurrent"), Value::Bool(true));
    root.insert(text("find-process-mode"), text("always"));
    root.insert(text("geox-url"), Value::Mapping(geo));
    root.insert(text("proxies"), Value::Sequence(proxies_yaml));
    root.insert(text("proxy-groups"), Value::Sequence(groups_yaml));
    let mut dns = dns_mapping(options);
    if options.tun && dns.is_none() {
        let mut fallback = Mapping::new();
        fallback.insert(text("enable"), Value::Bool(true));
        fallback.insert(text("ipv6"), Value::Bool(options.ipv6));
        fallback.insert(text("enhanced-mode"), text("redir-host"));
        fallback.insert(
            text("nameserver"),
            server_list(&["223.5.5.5".to_string(), "119.29.29.29".to_string()]),
        );
        dns = Some(fallback);
    }
    if let Some(dns) = dns {
        root.insert(text("dns"), Value::Mapping(dns));
    }
    if options.sniffer {
        root.insert(text("sniffer"), Value::Mapping(sniffer_mapping()));
    }
    if options.tun {
        root.insert(text("tun"), Value::Mapping(tun_mapping()));
    }
    root.insert(text("rules"), Value::Sequence(rules));
    Ok(Value::Mapping(root))
}

fn tun_mapping() -> Mapping {
    let mut tun = Mapping::new();
    tun.insert(text("enable"), Value::Bool(true));
    tun.insert(text("device"), text("vpn-cc-tun"));
    tun.insert(text("stack"), text("system"));
    tun.insert(text("auto-route"), Value::Bool(true));
    tun.insert(text("auto-detect-interface"), Value::Bool(true));
    tun.insert(
        text("dns-hijack"),
        Value::Sequence(vec![text("any:53")]),
    );
    tun
}

fn raw_proxy_names(root: &Mapping) -> Vec<String> {
    root.get(Value::String("proxies".to_string()))
        .and_then(Value::as_sequence)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_mapping())
                .filter_map(|proxy| {
                    proxy
                        .get(Value::String("name".to_string()))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|name| !name.is_empty())
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default()
}

fn ensure_match_rule(mut rules: Vec<Value>) -> Vec<Value> {
    let has_match = rules.iter().any(|rule| {
        rule.as_str()
            .is_some_and(|text| crate::config::is_match_rule(text))
    });
    if !has_match {
        rules.push(text("MATCH,PROXY"));
    }
    rules
}

fn rule_available(options: &ConfigOptions, rule: &str) -> bool {
    !(is_geosite_rule(rule) && !options.geosite_ready)
        && !(is_geoip_rule(rule) && !options.geoip_ready)
        && !(is_asn_rule(rule) && !options.asn_ready)
}

fn generated_mihomo_rules(options: &ConfigOptions, tags: &NodeTags) -> AppResult<Vec<Value>> {
    let source = if options.rules.is_empty() {
        default_rules()
    } else {
        options.rules.clone()
    };
    let source = normalize_rules_for_nodes(&source, tags)?;
    crate::config::validate_rules_for_core(crate::core::kind::CoreKind::Mihomo, &source)?;
    let source: Vec<String> = source
        .into_iter()
        .filter(|rule| rule_available(options, rule))
        .map(|rule| rewrite_rule_node(&rule, tags))
        .collect();
    Ok(source.into_iter().map(text).collect())
}

fn create_mihomo_profile_config(
    profile_yaml: &str,
    proxies: &[Proxy],
    options: &ConfigOptions,
    health_check_url: &str,
    mixed_port: u16,
    controller_port: u16,
    geo: Mapping,
) -> AppResult<Value> {
    let value: Value = serde_yaml::from_str(profile_yaml)
        .map_err(|error| AppError::internal(format!("订阅配置解析失败：{error}")))?;
    let Some(mut root) = value.as_mapping().cloned() else {
        return Err(AppError::internal("订阅配置不是有效对象"));
    };
    for key in [
        "tun",
        "listeners",
        "port",
        "socks-port",
        "redir-port",
        "tproxy-port",
        "authentication",
        "skip-auth-prefixes",
        "external-ui",
        "external-ui-url",
        "external-ui-name",
        "external-controller-tls",
        "external-controller-unix",
        "external-controller-pipe",
        "external-controller-cors",
        "external-controller-cors-allow-private-network",
        "external-doh-server",
        "web",
        "profile",
        "interface-name",
        "routing-mark",
        "ebpf",
    ] {
        root.remove(Value::String(key.to_string()));
    }
    if let Some(Value::Mapping(dns)) = root.get_mut(Value::String("dns".to_string())) {
        dns.remove(Value::String("listen".to_string()));
        dns.remove(Value::String("listen-routing-mark".to_string()));
    }
    sanitize_providers(&mut root);

    let tags = NodeTags::new(proxies)?;
    let raw_names = raw_proxy_names(&root);
    if !raw_names.is_empty()
        && raw_names.len() == proxies.len()
        && raw_names != tags.tags()
    {
        let renames: std::collections::HashMap<String, String> = raw_names
            .iter()
            .cloned()
            .zip(tags.tags())
            .filter(|(old, new)| old != new)
            .collect();
        if !renames.is_empty() {
            rename_profile_nodes(&mut root, &renames);
        }
    }
    let raw_names = raw_proxy_names(&root);
    if raw_names.is_empty() {
        let mut proxies_yaml = Vec::with_capacity(proxies.len());
        for (index, proxy) in proxies.iter().enumerate() {
            proxies_yaml.push(proxy_to_yaml(
                proxy,
                tags.tag_at(index)
                    .ok_or_else(|| AppError::internal("节点 tag 映射缺失"))?,
            )?);
        }
        root.insert(text("proxies"), Value::Sequence(proxies_yaml));
    }

    let mut groups = root
        .get(Value::String("proxy-groups".to_string()))
        .and_then(Value::as_sequence)
        .cloned()
        .unwrap_or_default();
    let proxy_group_index = groups.iter().position(|group| {
        group
            .as_mapping()
            .and_then(|mapping| mapping.get(Value::String("name".to_string())))
            .and_then(Value::as_str)
            .is_some_and(|name| name.eq_ignore_ascii_case("PROXY"))
    });
    let failover = failover_groups(options, &tags, health_check_url);
    let failover_active = failover.is_some();
    let node_targets = if failover_active {
        failover_node_targets(options, &tags)
    } else {
        std::collections::HashSet::new()
    };
    let redirect_targets = if failover_active {
        let mut extra_targets: Vec<String> =
            proxies.iter().map(|proxy| proxy.name.clone()).collect();
        for group in &groups {
            if let Some(name) = group
                .as_mapping()
                .and_then(|mapping| mapping.get(Value::String("name".to_string())))
                .and_then(Value::as_str)
            {
                extra_targets.push(name.to_string());
            }
        }
        rule_redirect_targets(&tags, &extra_targets)
    } else {
        std::collections::HashSet::new()
    };
    if failover_active {
        rewrite_profile_group_members(&mut groups, &node_targets);
    }
    if let Some((outer, default_group, backup_group)) = failover {
        let mut new_groups: Vec<Value> = Vec::new();
        let mut outer_slot = Some(outer);
        for group in groups {
            let name = group
                .as_mapping()
                .and_then(|mapping| mapping.get(Value::String("name".to_string())))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if name.eq_ignore_ascii_case("PROXY") {
                if let Some(outer) = outer_slot.take() {
                    new_groups.push(Value::Mapping(outer));
                }
                continue;
            }
            if name == FAILOVER_DEFAULT_GROUP || name == FAILOVER_BACKUP_GROUP {
                continue;
            }
            new_groups.push(group);
        }
        if let Some(outer) = outer_slot.take() {
            new_groups.push(Value::Mapping(outer));
        }
        new_groups.push(Value::Mapping(default_group));
        new_groups.push(Value::Mapping(backup_group));
        groups = new_groups;
    } else if proxy_group_index.is_none() {
        let names = if raw_names.is_empty() {
            tags.tags()
        } else {
            raw_names
        };
        let mut members: Vec<String> = names;
        members.push("DIRECT".to_string());
        let member_refs: Vec<&str> = members.iter().map(String::as_str).collect();
        groups.push(Value::Mapping(select_group("PROXY", &member_refs)));
    }
    root.insert(text("proxy-groups"), Value::Sequence(groups));

    let mut rules = match options.proxy_mode {
        ProxyMode::Global => vec![text("MATCH,PROXY")],
        ProxyMode::Rule => {
            let raw_rules = root
                .get(Value::String("rules".to_string()))
                .and_then(Value::as_sequence)
                .cloned()
                .unwrap_or_default();
            if options.rules_override {
                let edited: Vec<Value> = options
                    .rules
                    .iter()
                    .map(|rule| rule.trim())
                    .filter(|rule| {
                        !rule.is_empty() && !rule.starts_with('#') && rule_available(options, rule)
                    })
                    .map(text)
                    .collect();
                if edited.is_empty() {
                    generated_mihomo_rules(options, &tags)?
                } else {
                    edited
                }
            } else if raw_rules.is_empty() {
                generated_mihomo_rules(options, &tags)?
            } else {
                let raw_rules: Vec<Value> = raw_rules
                    .into_iter()
                    .filter(|value| {
                        value
                            .as_str()
                            .map_or(true, |rule| rule_available(options, rule))
                    })
                    .collect();
                ensure_match_rule(raw_rules)
            }
        }
    };
    if failover_active {
        rules = rules
            .into_iter()
            .map(|rule| match rule.as_str() {
                Some(value) => Value::String(rewrite_rule_target_to_proxy(
                    value,
                    &redirect_targets,
                )),
                None => rule,
            })
            .collect();
        rewrite_profile_sub_rules(&mut root, &redirect_targets);
    }
    root.insert(text("rules"), Value::Sequence(rules));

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
    root.insert(text("geodata-mode"), Value::Bool(false));
    root.insert(text("unified-delay"), Value::Bool(true));
    root.insert(text("tcp-concurrent"), Value::Bool(true));
    root.insert(text("find-process-mode"), text("always"));
    root.insert(text("geox-url"), Value::Mapping(geo));
    if root.contains_key(Value::String("dns".to_string())) {
        if options.tun {
            ensure_profile_tun_dns(&mut root, options);
        }
    } else if let Some(dns) = dns_mapping(options) {
        root.insert(text("dns"), Value::Mapping(dns));
    } else if options.tun {
        ensure_profile_tun_dns(&mut root, options);
    }
    if options.sniffer && !root.contains_key(Value::String("sniffer".to_string())) {
        root.insert(text("sniffer"), Value::Mapping(sniffer_mapping()));
    }
    if options.tun {
        root.insert(text("tun"), Value::Mapping(tun_mapping()));
    }
    Ok(Value::Mapping(root))
}

fn sanitize_providers(root: &mut Mapping) {
    for key in ["proxy-providers", "rule-providers"] {
        let Some(Value::Mapping(providers)) = root.get_mut(Value::String(key.to_string())) else {
            continue;
        };
        providers.retain(|_, value| {
            let Some(mapping) = value.as_mapping() else {
                return false;
            };
            let kind = mapping
                .get(Value::String("type".to_string()))
                .and_then(Value::as_str)
                .unwrap_or_default();
            let url = mapping
                .get(Value::String("url".to_string()))
                .and_then(Value::as_str)
                .unwrap_or_default();
            kind.eq_ignore_ascii_case("http")
                && (url.starts_with("http://") || url.starts_with("https://"))
        });
    }
}

fn rename_profile_nodes(root: &mut Mapping, renames: &std::collections::HashMap<String, String>) {
    if let Some(Value::Sequence(proxies)) = root.get_mut(Value::String("proxies".to_string())) {
        for proxy in proxies.iter_mut() {
            if let Some(mapping) = proxy.as_mapping_mut() {
                if let Some(Value::String(name)) =
                    mapping.get_mut(Value::String("name".to_string()))
                {
                    if let Some(new_name) = renames.get(name.as_str()) {
                        *name = new_name.clone();
                    }
                }
            }
        }
    }
    if let Some(Value::Sequence(groups)) =
        root.get_mut(Value::String("proxy-groups".to_string()))
    {
        for group in groups.iter_mut() {
            if let Some(mapping) = group.as_mapping_mut() {
                if let Some(Value::Sequence(members)) =
                    mapping.get_mut(Value::String("proxies".to_string()))
                {
                    for member in members.iter_mut() {
                        if let Some(name) = member.as_str() {
                            if let Some(new_name) = renames.get(name) {
                                *member = text(new_name.clone());
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(Value::Sequence(rules)) = root.get_mut(Value::String("rules".to_string())) {
        rename_rule_values(rules, renames);
    }
    if let Some(Value::Mapping(sub_rules)) =
        root.get_mut(Value::String("sub-rules".to_string()))
    {
        for rules in sub_rules.values_mut() {
            if let Some(rules) = rules.as_sequence_mut() {
                rename_rule_values(rules, renames);
            }
        }
    }
}

fn rename_rule_values(
    rules: &mut [Value],
    renames: &std::collections::HashMap<String, String>,
) {
    for rule in rules.iter_mut() {
        let Some(text_value) = rule.as_str() else {
            continue;
        };
        let mut parts = split_rule_fields(text_value);
        for part in parts.iter_mut() {
            if let Some(new_name) = renames.get(part.as_str()) {
                *part = new_name.clone();
            }
        }
        *rule = text(parts.join(","));
    }
}

fn ensure_profile_tun_dns(root: &mut Mapping, options: &ConfigOptions) {
    let dns_key = Value::String("dns".to_string());
    match root.get_mut(&dns_key) {
        Some(Value::Mapping(dns)) => {
            dns.insert(text("enable"), Value::Bool(true));
        }
        _ => {
            let mut dns = dns_mapping(options).unwrap_or_else(|| {
                let mut fallback = Mapping::new();
                fallback.insert(text("enable"), Value::Bool(true));
                fallback.insert(text("ipv6"), Value::Bool(false));
                fallback.insert(text("enhanced-mode"), text("redir-host"));
                fallback.insert(
                    text("nameserver"),
                    server_list(&["223.5.5.5".to_string(), "119.29.29.29".to_string()]),
                );
                fallback
            });
            dns.insert(text("enable"), Value::Bool(true));
            root.insert(dns_key, Value::Mapping(dns));
        }
    }
}

fn rewrite_rule_node(rule: &str, tags: &NodeTags) -> String {
    let mut parts = split_rule_fields(rule);
    let Some(last) = parts.last_mut() else {
        return rule.to_string();
    };
    let target = if last.eq_ignore_ascii_case("no-resolve") {
        let Some(target) = parts
            .len()
            .checked_sub(2)
            .and_then(|index| parts.get_mut(index))
        else {
            return rule.to_string();
        };
        target
    } else {
        last
    };
    if RULE_POLICIES
        .iter()
        .any(|policy| target.eq_ignore_ascii_case(policy))
    {
        return parts.join(",");
    }
    if let Some(tag) = tags.resolve(target) {
        *target = tag;
    }
    parts.join(",")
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

pub fn sync_health_check_url(config_path: &Path, health_check_url: &str) -> AppResult<bool> {
    let health_check_url =
        crate::config::normalize_health_check_url(health_check_url)?;
    let content = fs::read_to_string(config_path)?;
    let value: Value = serde_yaml::from_str(&content)
        .map_err(|error| AppError::internal(format!("运行配置解析失败：{error}")))?;
    let Some(mut root) = value.as_mapping().cloned() else {
        return Err(AppError::internal("运行配置不是有效对象"));
    };
    let mut has_failover_group = false;
    let mut changed = false;
    if let Some(Value::Sequence(groups)) =
        root.get_mut(Value::String("proxy-groups".to_string()))
    {
        for group in groups.iter_mut() {
            let Some(mapping) = group.as_mapping_mut() else {
                continue;
            };
            let name = mapping
                .get(Value::String("name".to_string()))
                .and_then(Value::as_str)
                .unwrap_or_default();
            if name != FAILOVER_DEFAULT_GROUP && name != FAILOVER_BACKUP_GROUP {
                continue;
            }
            has_failover_group = true;
            let current = mapping
                .get(Value::String("url".to_string()))
                .and_then(Value::as_str);
            if current != Some(health_check_url.as_str()) {
                mapping.insert(
                    Value::String("url".to_string()),
                    Value::String(health_check_url.clone()),
                );
                changed = true;
            }
        }
    }
    if !has_failover_group {
        return Ok(false);
    }
    if changed {
        let body = serde_yaml::to_string(&Value::Mapping(root))
            .map_err(|error| AppError::internal(format!("运行配置序列化失败：{error}")))?;
        crate::store::atomic_write_text(config_path, &body, true)?;
    }
    Ok(true)
}

pub fn restrict_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ok = fs::set_permissions(path, fs::Permissions::from_mode(0o600)).is_ok();
        if ok {
            crate::paths::apply_helper_owner(path);
        }
        return ok;
    }
    #[cfg(windows)]
    {
        return restrict_windows_acl(path);
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        true
    }
}

pub fn restrict_dir(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ok = fs::set_permissions(path, fs::Permissions::from_mode(0o700)).is_ok();
        if ok {
            crate::paths::apply_helper_owner(path);
        }
        return ok;
    }
    #[cfg(windows)]
    {
        return restrict_windows_acl(path);
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        true
    }
}

#[cfg(windows)]
fn restrict_windows_acl(path: &Path) -> bool {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
        fn GetTokenInformation(
            token: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn CreateWellKnownSid(
            sid_type: u32,
            domain_sid: *const c_void,
            sid: *mut c_void,
            size: *mut u32,
        ) -> i32;
        fn IsValidSid(sid: *const c_void) -> i32;
        fn EqualSid(left: *const c_void, right: *const c_void) -> i32;
        fn InitializeAcl(acl: *mut c_void, size: u32, revision: u32) -> i32;
        fn AddAccessAllowedAceEx(
            acl: *mut c_void,
            revision: u32,
            inheritance_flags: u32,
            access_mask: u32,
            sid: *const c_void,
        ) -> i32;
        fn GetNamedSecurityInfoW(
            name: *const u16,
            object_type: u32,
            security_information: u32,
            owner: *mut *mut c_void,
            group: *mut *mut c_void,
            dacl: *mut *mut c_void,
            sacl: *mut *mut c_void,
            security_descriptor: *mut *mut c_void,
        ) -> u32;
        fn SetNamedSecurityInfoW(
            name: *mut u16,
            object_type: u32,
            security_information: u32,
            owner: *const c_void,
            group: *const c_void,
            dacl: *const c_void,
            sacl: *const c_void,
        ) -> u32;
        fn GetSecurityDescriptorControl(
            descriptor: *const c_void,
            control: *mut u16,
            revision: *mut u32,
        ) -> i32;
        fn GetAce(acl: *const c_void, index: u32, ace: *mut *mut c_void) -> i32;
        fn GetLengthSid(sid: *const c_void) -> u32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn LocalAlloc(flags: u32, size: usize) -> *mut c_void;
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
    }

    struct LocalMemory(*mut c_void);
    impl Drop for LocalMemory {
        fn drop(&mut self) {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
    struct ProcessToken(*mut c_void);
    impl Drop for ProcessToken {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }
    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }
    #[repr(C)]
    struct AceHeader {
        kind: u8,
        flags: u8,
        size: u16,
    }
    #[repr(C)]
    struct AccessAllowedAce {
        header: AceHeader,
        mask: u32,
        sid_start: u32,
    }

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const SE_DACL_PROTECTED: u16 = 0x1000;
    const ACL_REVISION: u32 = 2;
    const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
    const OBJECT_INHERIT_ACE: u32 = 0x1;
    const CONTAINER_INHERIT_ACE: u32 = 0x2;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const WIN_LOCAL_SYSTEM_SID: u32 = 22;
    const LMEM_ZEROINIT: u32 = 0x40;
    const ERROR_SUCCESS: u32 = 0;

    fn align4(size: usize) -> usize {
        size.next_multiple_of(4)
    }

    unsafe fn local_sid(size: usize) -> Option<LocalMemory> {
        let memory = unsafe { LocalAlloc(LMEM_ZEROINIT, size) };
        (!memory.is_null()).then_some(LocalMemory(memory))
    }

    unsafe fn ace_sid(ace: *const c_void) -> *const c_void {
        unsafe { ace.cast::<u8>().add(8).cast() }
    }

    unsafe fn ace_matches(ace: *const c_void, sid: *const c_void, mask: u32, flags: u32) -> bool {
        unsafe {
            let allowed = &*ace.cast::<AccessAllowedAce>();
            allowed.header.kind == ACCESS_ALLOWED_ACE_TYPE
                && allowed.header.flags as u32 == flags
                && allowed.mask == mask
                && allowed.header.size as usize >= 8 + GetLengthSid(ace_sid(ace)) as usize
                && EqualSid(ace_sid(ace), sid) != 0
        }
    }

    unsafe fn current_user_sid() -> Option<LocalMemory> {
        unsafe {
            let process = GetCurrentProcess();
            let mut token = ptr::null_mut();
            if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
                return None;
            }
            let token = ProcessToken(token);
            let mut size = 0;
            GetTokenInformation(token.0, TOKEN_USER, ptr::null_mut(), 0, &mut size);
            if size == 0 {
                return None;
            }
            let memory = local_sid(size as usize)?;
            if GetTokenInformation(token.0, TOKEN_USER, memory.0, size, &mut size) == 0 {
                return None;
            }
            let token_user = &*memory.0.cast::<TokenUser>();
            (IsValidSid(token_user.user.sid) != 0).then_some(memory)
        }
    }

    unsafe fn system_sid() -> Option<LocalMemory> {
        unsafe {
            let mut size = 0;
            CreateWellKnownSid(
                WIN_LOCAL_SYSTEM_SID,
                ptr::null(),
                ptr::null_mut(),
                &mut size,
            );
            let memory = local_sid(size as usize)?;
            if CreateWellKnownSid(WIN_LOCAL_SYSTEM_SID, ptr::null(), memory.0, &mut size) == 0 {
                return None;
            }
            Some(memory)
        }
    }

    impl TokenUser {
        unsafe fn sid(&self) -> *const c_void {
            self.user.sid
        }
    }

    unsafe fn build_dacl(
        user: *const c_void,
        system: *const c_void,
        is_dir: bool,
    ) -> Option<LocalMemory> {
        unsafe {
            let mut sids = vec![user];
            if EqualSid(user, system) == 0 {
                sids.push(system);
            }
            let mut size = align4(std::mem::size_of::<u32>() * 2);
            for sid in &sids {
                size += align4(8 + GetLengthSid(*sid) as usize);
            }
            let memory = local_sid(size)?;
            let acl = memory.0;
            if InitializeAcl(acl, size as u32, ACL_REVISION) == 0 {
                return None;
            }
            let inheritance = if is_dir {
                OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
            } else {
                0
            };
            for sid in sids {
                if AddAccessAllowedAceEx(acl, ACL_REVISION, inheritance, FILE_ALL_ACCESS, sid) == 0
                {
                    return None;
                }
            }
            Some(memory)
        }
    }

    unsafe fn dacl_matches(
        dacl: *const c_void,
        user: *const c_void,
        system: *const c_void,
        is_dir: bool,
    ) -> bool {
        unsafe {
            if dacl.is_null() {
                return false;
            }
            let same = EqualSid(user, system) != 0;
            let expected = if same { 1 } else { 2 };
            let ace_count = dacl.cast::<u16>().add(2).read_unaligned() as usize;
            if ace_count != expected {
                return false;
            }
            let flags = if is_dir {
                OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
            } else {
                0
            };
            let mut matched_user = false;
            let mut matched_system = false;
            for index in 0..ace_count {
                let mut ace = ptr::null_mut();
                if GetAce(dacl, index as u32, &mut ace) == 0 {
                    return false;
                }
                if same {
                    if !ace_matches(ace, user, FILE_ALL_ACCESS, flags) {
                        return false;
                    }
                    matched_user = true;
                    continue;
                }
                if ace_matches(ace, user, FILE_ALL_ACCESS, flags) {
                    if matched_user {
                        return false;
                    }
                    matched_user = true;
                } else if ace_matches(ace, system, FILE_ALL_ACCESS, flags) {
                    if matched_system {
                        return false;
                    }
                    matched_system = true;
                } else {
                    return false;
                }
            }
            if same {
                matched_user
            } else {
                matched_user && matched_system
            }
        }
    }

    unsafe fn apply_and_verify(
        name: &mut [u16],
        dacl: *const c_void,
        user: *const c_void,
        system: *const c_void,
        is_dir: bool,
    ) -> bool {
        unsafe {
            let security_information =
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
            if SetNamedSecurityInfoW(
                name.as_mut_ptr(),
                SE_FILE_OBJECT,
                security_information,
                ptr::null(),
                ptr::null(),
                dacl,
                ptr::null(),
            ) != ERROR_SUCCESS
            {
                return false;
            }
            let mut descriptor = ptr::null_mut();
            let mut actual_dacl = ptr::null_mut();
            let result = GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut actual_dacl,
                ptr::null_mut(),
                &mut descriptor,
            );
            if result != ERROR_SUCCESS {
                return false;
            }
            let descriptor = LocalMemory(descriptor);
            let mut control = 0;
            let mut revision = 0;
            GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) != 0
                && control & SE_DACL_PROTECTED != 0
                && dacl_matches(actual_dacl, user, system, is_dir)
        }
    }

    let is_dir = path.is_dir();
    let mut name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    unsafe {
        let Some(user) = current_user_sid() else {
            return false;
        };
        let Some(system) = system_sid() else {
            return false;
        };
        let Some(dacl) = build_dacl((*user.0.cast::<TokenUser>()).sid(), system.0, is_dir) else {
            return false;
        };
        apply_and_verify(
            &mut name,
            dacl.0,
            (*user.0.cast::<TokenUser>()).sid(),
            system.0,
            is_dir,
        )
    }
}
