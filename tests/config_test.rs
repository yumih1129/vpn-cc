use std::collections::BTreeMap;

use serde_json::json;

use vpn_cc::config::mihomo::{create_mihomo_config, serialize_mihomo_config, ConfigOptions};
use vpn_cc::config::singbox::{
    self, create_singbox_config, create_singbox_config_with_runtime_dir, SingBoxOptions,
    SingBoxSchema,
};
use vpn_cc::config::xray::{self, create_xray_config, XrayOptions, XraySchema};
use vpn_cc::config::{
    check_dns_for, dns_has_multiple_upstreams, effective_rules, is_geo_rule, is_geoip_rule,
    is_geosite_rule, normalize_dns_servers, normalize_rules, normalize_rules_for_nodes,
    rule_support, unsupported_rules_for_core, validate_rules_for_core, DnsOptions, NodeTags, Proxy,
    ProxyMode, MAX_DNS_SERVERS, MAX_RULES,
};
use vpn_cc::core::CoreKind;

fn sample_proxy(name: &str) -> Proxy {
    let mut options = BTreeMap::new();
    options.insert("tls".to_string(), serde_json::Value::Bool(true));
    Proxy {
        name: name.to_string(),
        kind: "vless".to_string(),
        server: "example.com".to_string(),
        port: 443,
        options,
    }
}

fn options(mode: ProxyMode, rules: Vec<String>) -> ConfigOptions {
    ConfigOptions {
        mixed_port: 7890,
        controller_port: 9090,
        secret: "0123456789abcdef0123456789abcdef".to_string(),
        proxy_mode: mode,
        rules,
        geosite_ready: true,
        geoip_ready: true,
        asn_ready: true,
        dns: DnsOptions::default(),
        ipv6: false,
        sniffer: false,
        lan_share: false,
        tun: false,
        profile_yaml: None,
        rules_override: false,
        selected_node: String::new(),
        backup_node: String::new(),
        health_check_url: vpn_cc::config::DEFAULT_HEALTH_CHECK_URL.to_string(),
    }
}

fn pb_varint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
    out
}

fn pb_bytes(field: u32, data: &[u8]) -> Vec<u8> {
    let mut out = pb_varint(((field as u64) << 3) | 2);
    out.extend(pb_varint(data.len() as u64));
    out.extend_from_slice(data);
    out
}

fn pb_uint(field: u32, value: u64) -> Vec<u8> {
    let mut out = pb_varint((field as u64) << 3);
    out.extend(pb_varint(value));
    out
}

fn encode_geosite(entries: &[(&str, &[(u64, &str)])]) -> Vec<u8> {
    let mut list = Vec::new();
    for (code, domains) in entries {
        let mut entry = pb_bytes(1, code.as_bytes());
        for (kind, value) in domains.iter() {
            let mut domain = pb_uint(1, *kind);
            domain.extend(pb_bytes(2, value.as_bytes()));
            entry.extend(pb_bytes(2, &domain));
        }
        list.extend(pb_bytes(1, &entry));
    }
    list
}

fn encode_geoip(entries: &[(&str, &[([u8; 4], u64)])]) -> Vec<u8> {
    let mut list = Vec::new();
    for (code, cidrs) in entries {
        let mut entry = pb_bytes(1, code.as_bytes());
        for (ip, prefix) in cidrs.iter() {
            let mut cidr = pb_bytes(1, ip);
            cidr.extend(pb_uint(2, *prefix));
            entry.extend(pb_bytes(2, &cidr));
        }
        list.extend(pb_bytes(1, &entry));
    }
    list
}

fn sample_geosite() -> Vec<u8> {
    encode_geosite(&[
        ("private", &[(2u64, "localhost")]),
        ("apple-cn", &[(2u64, "apple.com")]),
        ("google@cn", &[(2u64, "google.cn")]),
        ("cn", &[(2u64, "cn"), (0u64, "keyword-cn")]),
        ("geolocation-!cn", &[(2u64, "example.org")]),
    ])
}

fn sample_geoip() -> Vec<u8> {
    encode_geoip(&[("cn", &[([1, 0, 2, 0], 24u64)])])
}

fn write_verified_geo(dir: &std::path::Path, geosite: &[u8], geoip: &[u8]) {
    use sha2::{Digest, Sha256};
    std::fs::create_dir_all(dir).expect("创建 Geo 临时目录");
    for (name, bytes) in [("GeoSite.dat", geosite), ("geoip.dat", geoip)] {
        std::fs::write(dir.join(name), bytes).expect("写入 Geo 数据");
        let digest = Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        std::fs::write(
            dir.join(format!("{name}.ready")),
            format!("bytes={}\nsha256={digest}\n", bytes.len()),
        )
        .expect("写入 Geo 校验标记");
    }
}

#[test]
fn mihomo_uses_native_fallback_groups_for_default_and_backup() {
    let proxies = vec![sample_proxy("A"), sample_proxy("B")];
    let mut opts = options(ProxyMode::Rule, Vec::new());
    opts.selected_node = "A".to_string();
    opts.backup_node = "B".to_string();
    let config = create_mihomo_config(&proxies, &opts).expect("生成原生 fallback 策略组");
    let groups = config["proxy-groups"].as_sequence().expect("策略组");
    let find = |name: &str| {
        groups
            .iter()
            .find(|group| group["name"].as_str() == Some(name))
            .cloned()
            .expect("策略组存在")
    };
    let outer = find("PROXY");
    assert_eq!(outer["type"].as_str(), Some("select"));
    let outer_members: Vec<&str> = outer["proxies"]
        .as_sequence()
        .expect("外层成员")
        .iter()
        .filter_map(|value| value.as_str())
        .collect();
    assert_eq!(
        outer_members,
        vec!["VPNCC-AUTO-DEFAULT", "VPNCC-AUTO-BACKUP"]
    );
    let default_fallback = find("VPNCC-AUTO-DEFAULT");
    assert_eq!(default_fallback["type"].as_str(), Some("fallback"));
    let default_members: Vec<&str> = default_fallback["proxies"]
        .as_sequence()
        .expect("默认优先成员")
        .iter()
        .filter_map(|value| value.as_str())
        .collect();
    assert_eq!(default_members, vec!["A", "B"]);
    assert_eq!(
        default_fallback["url"].as_str(),
        Some("http://www.gstatic.com/generate_204")
    );
    assert_eq!(default_fallback["interval"].as_u64(), Some(86_400));
    assert_eq!(default_fallback["lazy"].as_bool(), Some(true));
    let backup_fallback = find("VPNCC-AUTO-BACKUP");
    assert_eq!(backup_fallback["type"].as_str(), Some("fallback"));
    let backup_members: Vec<&str> = backup_fallback["proxies"]
        .as_sequence()
        .expect("备用优先成员")
        .iter()
        .filter_map(|value| value.as_str())
        .collect();
    assert_eq!(backup_members, vec!["B", "A"]);
}

#[test]
fn mihomo_failover_preserves_profile_groups_and_rewrites_member_nodes() {
    let proxies = vec![sample_proxy("A"), sample_proxy("B")];
    let yaml = r#"
proxy-groups:
  - name: Custom
    type: select
    proxies: [A, DIRECT]
  - name: Auto
    type: select
    proxies: [A, B]
  - name: Top
    type: select
    proxies: [Auto, DIRECT]
sub-rules:
  custom:
    - DOMAIN-SUFFIX,example.com,Custom
    - DOMAIN,node.example,A
    - MATCH,Custom
rules:
  - DOMAIN-SUFFIX,openai.com,Custom
  - DOMAIN,auto.example,Auto
  - DOMAIN,node.example,A
  - MATCH,Custom
"#;
    let mut opts = options(ProxyMode::Rule, Vec::new());
    opts.profile_yaml = Some(yaml.to_string());
    opts.selected_node = "A".to_string();
    opts.backup_node = "B".to_string();
    let config = create_mihomo_config(&proxies, &opts).expect("生成 profile 故障切换配置");
    let groups = config["proxy-groups"].as_sequence().expect("策略组");
    fn group_members<'a>(
        groups: &'a [serde_yaml::Value],
        name: &str,
    ) -> Vec<&'a str> {
        groups
            .iter()
            .find(|group| group["name"].as_str() == Some(name))
            .and_then(|group| group["proxies"].as_sequence())
            .expect("策略组存在")
            .iter()
            .filter_map(|member| member.as_str())
            .collect()
    }
    assert_eq!(group_members(groups, "Custom"), vec!["PROXY", "DIRECT"]);
    assert_eq!(group_members(groups, "Auto"), vec!["PROXY"]);
    assert_eq!(group_members(groups, "Top"), vec!["Auto", "DIRECT"]);
    let rules: Vec<&str> = config["rules"]
        .as_sequence()
        .expect("规则")
        .iter()
        .filter_map(|rule| rule.as_str())
        .collect();
    assert_eq!(
        rules,
        vec![
            "DOMAIN-SUFFIX,openai.com,PROXY",
            "DOMAIN,auto.example,PROXY",
            "DOMAIN,node.example,PROXY",
            "MATCH,PROXY"
        ]
    );
    let sub_rules: Vec<&str> = config["sub-rules"]["custom"]
        .as_sequence()
        .expect("子规则")
        .iter()
        .filter_map(|rule| rule.as_str())
        .collect();
    assert_eq!(
        sub_rules,
        vec![
            "DOMAIN-SUFFIX,example.com,PROXY",
            "DOMAIN,node.example,PROXY",
            "MATCH,PROXY"
        ]
    );
}

#[test]
fn mihomo_failover_rewrites_generated_rules_targeting_nodes() {
    let proxies = vec![sample_proxy("A"), sample_proxy("B")];
    let mut opts = options(
        ProxyMode::Rule,
        vec![
            "DOMAIN,node.example,A".to_string(),
            "DOMAIN,direct.example,DIRECT".to_string(),
            "MATCH,B".to_string(),
        ],
    );
    opts.selected_node = "A".to_string();
    opts.backup_node = "B".to_string();
    let config = create_mihomo_config(&proxies, &opts).expect("生成节点目标的故障切换配置");
    let rules: Vec<&str> = config["rules"]
        .as_sequence()
        .expect("规则")
        .iter()
        .filter_map(|rule| rule.as_str())
        .collect();
    assert_eq!(
        rules,
        vec![
            "DOMAIN,node.example,PROXY",
            "DOMAIN,direct.example,DIRECT",
            "MATCH,PROXY"
        ]
    );
}

#[test]
fn mihomo_failover_avoids_internal_group_name_collisions() {
    let proxies = vec![
        sample_proxy("VPNCC-AUTO-DEFAULT"),
        sample_proxy("VPNCC-AUTO-BACKUP"),
    ];
    let mut opts = options(ProxyMode::Rule, Vec::new());
    opts.selected_node = "VPNCC-AUTO-DEFAULT".to_string();
    opts.backup_node = "VPNCC-AUTO-BACKUP".to_string();
    let config = create_mihomo_config(&proxies, &opts).expect("内部组名冲突应自动改名");
    let proxy_names: Vec<&str> = config["proxies"]
        .as_sequence()
        .expect("节点")
        .iter()
        .filter_map(|proxy| proxy["name"].as_str())
        .collect();
    assert_eq!(
        proxy_names,
        vec!["VPNCC-AUTO-DEFAULT (2)", "VPNCC-AUTO-BACKUP (2)"]
    );
    let groups = config["proxy-groups"].as_sequence().expect("策略组");
    let default_group = groups
        .iter()
        .find(|group| group["name"] == "VPNCC-AUTO-DEFAULT")
        .expect("默认优先组");
    let members: Vec<&str> = default_group["proxies"]
        .as_sequence()
        .expect("默认优先成员")
        .iter()
        .filter_map(|member| member.as_str())
        .collect();
    assert_eq!(
        members,
        vec!["VPNCC-AUTO-DEFAULT (2)", "VPNCC-AUTO-BACKUP (2)"]
    );
}

#[test]
fn mihomo_failover_uses_configured_health_check_url() {
    let proxies = vec![sample_proxy("A"), sample_proxy("B")];
    let mut opts = options(ProxyMode::Rule, Vec::new());
    opts.selected_node = "A".to_string();
    opts.backup_node = "B".to_string();
    opts.health_check_url = "https://example.com/health".to_string();
    let config = create_mihomo_config(&proxies, &opts).expect("自定义健康检查地址");
    let groups = config["proxy-groups"].as_sequence().expect("策略组");
    let default_group = groups
        .iter()
        .find(|group| group["name"] == "VPNCC-AUTO-DEFAULT")
        .expect("默认优先组");
    assert_eq!(default_group["url"].as_str(), Some("https://example.com/health"));
    opts.health_check_url = "ftp://example.com/health".to_string();
    assert!(create_mihomo_config(&proxies, &opts).is_err());
}

#[test]
fn mihomo_trojan_uses_sni_and_hysteria2_uses_sni() {
    let mut options_map = BTreeMap::new();
    options_map.insert(
        "servername".to_string(),
        serde_json::Value::String("cdn.example.com".to_string()),
    );
    options_map.insert(
        "password".to_string(),
        serde_json::Value::String("pass".to_string()),
    );
    options_map.insert("tls".to_string(), serde_json::Value::Bool(true));
    let proxy = Proxy {
        name: "T".to_string(),
        kind: "trojan".to_string(),
        server: "1.2.3.4".to_string(),
        port: 443,
        options: options_map,
    };
    let config = create_mihomo_config(&[proxy], &options(ProxyMode::Global, Vec::new()))
        .expect("生成 mihomo 配置");
    let proxies = config["proxies"].as_sequence().expect("proxies");
    let trojan = proxies[0].as_mapping().expect("节点");
    let key = serde_yaml::Value::String("sni".to_string());
    assert_eq!(
        trojan.get(&key).and_then(|value| value.as_str()),
        Some("cdn.example.com")
    );
    assert!(!trojan.contains_key(serde_yaml::Value::String("servername".to_string())));
}

#[test]
fn geo_rules_are_filtered_by_type() {
    let mut opts = options(ProxyMode::Rule, Vec::new());
    opts.geosite_ready = false;
    let config = create_mihomo_config(&[sample_proxy("A")], &opts).expect("按类型过滤");
    let rules: Vec<String> = config["rules"]
        .as_sequence()
        .expect("规则列表")
        .iter()
        .filter_map(|rule| rule.as_str().map(|rule| rule.to_string()))
        .collect();
    assert!(rules.iter().all(|rule| !rule.starts_with("GEOSITE,")));
    assert!(rules.iter().any(|rule| rule.starts_with("GEOIP,")));
    assert_eq!(rules.last().map(|rule| rule.as_str()), Some("MATCH,PROXY"));

    opts.geosite_ready = true;
    opts.geoip_ready = false;
    let config = create_mihomo_config(&[sample_proxy("A")], &opts).expect("按类型过滤");
    let rules: Vec<String> = config["rules"]
        .as_sequence()
        .expect("规则列表")
        .iter()
        .filter_map(|rule| rule.as_str().map(|rule| rule.to_string()))
        .collect();
    assert!(rules.iter().any(|rule| rule.starts_with("GEOSITE,")));
    assert!(rules.iter().all(|rule| !rule.starts_with("GEOIP,")));
}

#[test]
fn generates_minimal_local_only_config() {
    let yaml = serialize_mihomo_config(
        &[sample_proxy("节点 A")],
        &options(ProxyMode::Global, Vec::new()),
    )
    .expect("配置生成");
    let value: serde_yaml::Value = serde_yaml::from_str(&yaml).expect("YAML 解析");
    assert_eq!(value["allow-lan"], serde_yaml::Value::Bool(false));
    assert_eq!(value["bind-address"].as_str(), Some("127.0.0.1"));
    assert_eq!(value["mixed-port"].as_u64(), Some(7890));
    assert_eq!(
        value["external-controller"].as_str(),
        Some("127.0.0.1:9090")
    );
    assert_eq!(value["proxy-groups"][0]["name"].as_str(), Some("PROXY"));
    assert_eq!(
        value["rules"].as_sequence().map(|rules| rules.len()),
        Some(1)
    );
    assert!(!yaml.to_lowercase().contains("subscription"));
}

#[test]
fn rule_mode_uses_defaults_and_custom_rules() {
    let default_config =
        create_mihomo_config(&[sample_proxy("A")], &options(ProxyMode::Rule, Vec::new()))
            .expect("默认规则");
    let rules = default_config["rules"].as_sequence().expect("规则列表");
    assert_eq!(rules.len(), 20);
    assert_eq!(
        rules.last().and_then(|rule| rule.as_str()),
        Some("MATCH,PROXY")
    );

    let custom = create_mihomo_config(
        &[sample_proxy("A")],
        &options(
            ProxyMode::Rule,
            vec!["IP-CIDR,10.0.0.0/8,DIRECT".to_string()],
        ),
    )
    .expect("自定义规则");
    assert_eq!(
        custom["rules"][0].as_str(),
        Some("IP-CIDR,10.0.0.0/8,DIRECT")
    );
}

#[test]
fn normalizes_and_rejects_rules() {
    let normalized =
        normalize_rules(&["  domain-suffix , example.com , proxy ".to_string()]).expect("合法规则");
    assert_eq!(
        normalized,
        vec!["DOMAIN-SUFFIX,example.com,PROXY", "MATCH,PROXY"]
    );
    assert!(normalize_rules(&["MATCH".to_string()]).is_err());
    assert!(normalize_rules(&["DST-PORT,80,443-8443,DIRECT,no-resolve".to_string()]).is_err());
    assert!(normalize_rules(&["MATCH,DIRECTX".to_string()]).is_err());
    assert!(normalize_rules(&[]).is_err());
    let too_many: Vec<String> = (0..129).map(|_| "MATCH,PROXY".to_string()).collect();
    assert!(normalize_rules(&too_many).is_err());
    let comment_heavy: Vec<String> = std::iter::repeat_n("# 注释".to_string(), 200)
        .chain(std::iter::once("MATCH,PROXY".to_string()))
        .collect();
    assert_eq!(
        normalize_rules(&comment_heavy).expect("注释不计入规则上限"),
        vec!["MATCH,PROXY"]
    );
    let full_without_fallback: Vec<String> = (0..128)
        .map(|_| "DOMAIN,example.com,DIRECT".to_string())
        .collect();
    assert!(
        normalize_rules(&full_without_fallback).is_err(),
        "自动补齐 MATCH 兜底后超过 128 条上限应报错"
    );
}

#[test]
fn rejects_invalid_options() {
    let mut conflict = options(ProxyMode::Global, Vec::new());
    conflict.controller_port = 7890;
    assert!(create_mihomo_config(&[sample_proxy("A")], &conflict).is_err());

    let mut weak = options(ProxyMode::Global, Vec::new());
    weak.secret = "short".to_string();
    assert!(create_mihomo_config(&[sample_proxy("A")], &weak).is_err());

    let valid = options(ProxyMode::Global, Vec::new());
    assert!(create_mihomo_config(&[], &valid).is_err());
}

fn singbox_proxy(name: &str) -> Proxy {
    let mut options = BTreeMap::new();
    options.insert(
        "uuid".to_string(),
        serde_json::Value::String("11111111-2222-3333-4444-555555555555".to_string()),
    );
    Proxy {
        name: name.to_string(),
        kind: "vless".to_string(),
        server: "example.com".to_string(),
        port: 443,
        options,
    }
}

fn singbox_options(mode: ProxyMode, rules: Vec<String>) -> SingBoxOptions {
    SingBoxOptions {
        mixed_port: 7890,
        controller_port: 9090,
        secret: "0123456789abcdef0123456789abcdef".to_string(),
        proxy_mode: mode,
        rules,
        selected_node: "A".to_string(),
        dns: DnsOptions::default(),
        schema: SingBoxSchema::V14,
        lan_share: false,
        profile_rules: false,
        tun: false,
        tun_interface: "vpn-cc-tun".to_string(),
    }
}

#[test]
fn singbox_rule_mode_generates_local_rule_sets_from_verified_geo() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-singbox-geo-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    write_verified_geo(&dir, &sample_geosite(), &sample_geoip());
    let config = create_singbox_config_with_runtime_dir(
        &dir,
        &[singbox_proxy("A")],
        &singbox_options(ProxyMode::Rule, Vec::new()),
    )
    .expect("生成 sing-box 规则模式配置");
    let route = &config["route"];
    let rule_sets = route["rule_set"].as_array().expect("rule_set 列表");
    let tags: Vec<&str> = rule_sets
        .iter()
        .filter_map(|set| set["tag"].as_str())
        .collect();
    assert_eq!(
        tags,
        vec![
            "geosite-private",
            "geosite-apple@cn",
            "geosite-google@cn",
            "geosite-cn",
            "geoip-cn",
            "geosite-geolocation-!cn"
        ],
        "默认规则里的 GEOSITE / GEOIP 应转成 sing-box 本地 rule_set"
    );
    for set in rule_sets {
        assert_eq!(set["type"], "local");
        assert_eq!(set["format"], "source");
        assert!(set.get("url").is_none(), "不应依赖远程规则集：{set}");
        assert!(set.get("http_client").is_none());
        assert!(set.get("download_detour").is_none());
        let relative = set["path"].as_str().expect("本地规则集路径");
        assert!(relative.starts_with("singbox-rulesets/"));
        let file = dir.join(relative);
        let content: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&file).expect("读取本地规则集"))
                .expect("解析本地规则集 JSON");
        assert_eq!(content["version"], 2);
        assert!(content["rules"]
            .as_array()
            .is_some_and(|rules| !rules.is_empty()));
    }
    let content_of = |tag: &str| -> serde_json::Value {
        let set = rule_sets
            .iter()
            .find(|set| set["tag"] == tag)
            .expect("规则集存在");
        let path = dir.join(set["path"].as_str().expect("路径"));
        serde_json::from_str(&std::fs::read_to_string(path).expect("读取规则集")).expect("JSON")
    };
    let private = content_of("geosite-private");
    assert!(private["rules"][0]["domain_suffix"]
        .as_array()
        .is_some_and(|items| items.iter().any(|item| item == "localhost")));
    let cn = content_of("geosite-cn");
    assert!(cn["rules"][0]["domain_suffix"]
        .as_array()
        .is_some_and(|items| items.iter().any(|item| item == "cn")));
    assert!(cn["rules"][0]["domain_keyword"]
        .as_array()
        .is_some_and(|items| items.iter().any(|item| item == "keyword-cn")));
    let geoip = content_of("geoip-cn");
    assert!(geoip["rules"][0]["ip_cidr"]
        .as_array()
        .is_some_and(|items| items.iter().any(|item| item == "1.0.2.0/24")));
    assert!(config.get("http_clients").is_none());
    assert!(route.get("default_http_client").is_none());
    let rules = route["rules"].as_array().expect("规则列表");
    for tag in ["geosite-private", "geosite-cn", "geoip-cn"] {
        assert!(
            rules
                .iter()
                .any(|rule| rule["rule_set"][0] == tag && rule["outbound"] == "DIRECT"),
            "缺少指向 DIRECT 的 {tag} 规则"
        );
    }
    assert!(
        rules
            .iter()
            .any(|rule| rule["ip_cidr"][0] == "10.0.0.0/8" && rule["outbound"] == "DIRECT"),
        "内网 IP-CIDR 规则应保留"
    );
    assert_eq!(route["final"], "PROXY");

    let custom = create_singbox_config_with_runtime_dir(
        &dir,
        &[singbox_proxy("A")],
        &singbox_options(
            ProxyMode::Rule,
            vec![
                "GEOSITE,geolocation-!cn,PROXY".to_string(),
                "DOMAIN-SUFFIX,example.com,DIRECT".to_string(),
                "MATCH,DIRECT".to_string(),
            ],
        ),
    )
    .expect("生成自定义规则配置");
    let custom_tags: Vec<&str> = custom["route"]["rule_set"]
        .as_array()
        .expect("rule_set 列表")
        .iter()
        .filter_map(|set| set["tag"].as_str())
        .collect();
    assert_eq!(custom_tags, vec!["geosite-geolocation-!cn", "geosite-cn"]);
    assert!(custom["dns"]["rules"]
        .as_array()
        .expect("DNS 规则")
        .iter()
        .any(|rule| rule["rule_set"][0] == "geosite-cn" && rule["server"] == "dns-cn-0"));
    assert_eq!(custom["route"]["final"], "DIRECT");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn singbox_degrades_without_verified_geo_and_never_uses_remote_rule_sets() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-singbox-nogeo-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    std::fs::write(dir.join("GeoSite.dat"), sample_geosite()).expect("写入未校验 GeoSite");
    std::fs::write(dir.join("geoip.dat"), sample_geoip()).expect("写入未校验 GeoIP");
    let config = create_singbox_config_with_runtime_dir(
        &dir,
        &[singbox_proxy("A")],
        &singbox_options(ProxyMode::Rule, Vec::new()),
    )
    .expect("无 Geo 数据也应可生成配置");
    assert!(config["route"]["rule_set"]
        .as_array()
        .expect("rule_set 列表")
        .is_empty());
    let serialized = config.to_string();
    assert!(!serialized.contains(".srs"));
    assert!(!serialized.contains("jsdelivr"));
    assert!(!serialized.contains("\"url\""));
    let rules = config["route"]["rules"].as_array().expect("规则列表");
    assert!(rules
        .iter()
        .all(|rule| !rule.to_string().contains("geosite") && !rule.to_string().contains("geoip")));

    let malformed =
        std::env::temp_dir().join(format!("vpn-cc-singbox-badgeo-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&malformed);
    write_verified_geo(&malformed, b"not-protobuf", b"not-protobuf");
    let config = create_singbox_config_with_runtime_dir(
        &malformed,
        &[singbox_proxy("A")],
        &singbox_options(ProxyMode::Rule, Vec::new()),
    )
    .expect("损坏的 Geo 数据应降级而不是阻断启动");
    assert!(config["route"]["rule_set"]
        .as_array()
        .expect("rule_set 列表")
        .is_empty());
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&malformed);
}

#[test]
fn singbox_global_mode_has_no_rules() {
    let config = create_singbox_config(
        &[singbox_proxy("A")],
        &singbox_options(ProxyMode::Global, Vec::new()),
    )
    .expect("生成 sing-box 全局模式配置");
    assert!(config["route"]["rules"]
        .as_array()
        .expect("规则列表")
        .is_empty());
    assert!(config["route"]["rule_set"]
        .as_array()
        .expect("rule_set 列表")
        .is_empty());
    assert_eq!(config["route"]["final"], "PROXY");
}

fn xray_options(mode: ProxyMode, rules: Vec<String>) -> XrayOptions {
    XrayOptions {
        mixed_port: 7890,
        controller_port: 9090,
        socks_port: Some(7891),
        proxy_mode: mode,
        rules,
        selected_node: "A".to_string(),
        geosite_ready: true,
        geoip_ready: true,
        dns: DnsOptions::default(),
        lan_share: false,
        profile_rules: false,
        tun: false,
        tun_interface: "vpn-cc-tun".to_string(),
        schema: XraySchema::Flat,
    }
}

#[test]
fn xray_rule_mode_translates_geosite_and_geoip() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-xray-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let config = create_xray_config(
        &dir,
        &[singbox_proxy("A")],
        &xray_options(ProxyMode::Rule, Vec::new()),
    )
    .expect("生成 xray 规则模式配置");
    let rules = config["routing"]["rules"].as_array().expect("规则列表");
    for name in [
        "geosite:private",
        "geosite:apple-cn",
        "geosite:google-cn",
        "geosite:cn",
    ] {
        assert!(
            rules
                .iter()
                .any(|rule| rule["domain"][0] == name && rule["outboundTag"] == "DIRECT"),
            "缺少指向 DIRECT 的 {name} 规则"
        );
    }
    assert!(
        rules
            .iter()
            .any(|rule| rule["ip"][0] == "geoip:cn" && rule["outboundTag"] == "DIRECT"),
        "缺少指向 DIRECT 的 geoip:cn 规则"
    );
    assert!(rules
        .iter()
        .any(|rule| rule["ip"][0] == "10.0.0.0/8" && rule["outboundTag"] == "DIRECT"));
    let last = rules.last().expect("兜底规则");
    assert_eq!(last["outboundTag"], "A", "兜底应走所选节点");
    assert_eq!(config["routing"]["domainStrategy"], "IPIfNonMatch");

    let mut degraded = xray_options(ProxyMode::Rule, Vec::new());
    degraded.geosite_ready = false;
    degraded.geoip_ready = false;
    let config = create_xray_config(&dir, &[singbox_proxy("A")], &degraded).expect("生成降级配置");
    let rules = config["routing"]["rules"].as_array().expect("规则列表");
    assert!(
        rules
            .iter()
            .all(|rule| !rule.to_string().contains("geosite:")
                && !rule.to_string().contains("geoip:")),
        "Geo 数据未就绪时应跳过 geosite / geoip 规则"
    );
    assert!(rules
        .iter()
        .any(|rule| rule["ip"][0] == "127.0.0.0/8" && rule["outboundTag"] == "DIRECT"));

    let custom = create_xray_config(
        &dir,
        &[singbox_proxy("A")],
        &xray_options(
            ProxyMode::Rule,
            vec![
                "DOMAIN-KEYWORD,ads,DIRECT".to_string(),
                "IP-CIDR,10.0.0.0/8,PROXY".to_string(),
                "MATCH,DIRECT".to_string(),
            ],
        ),
    )
    .expect("生成自定义规则配置");
    let rules = custom["routing"]["rules"].as_array().expect("规则列表");
    assert!(rules
        .iter()
        .any(|rule| rule["domain"][0] == "keyword:ads" && rule["outboundTag"] == "DIRECT"));
    assert_eq!(rules.last().expect("兜底规则")["outboundTag"], "DIRECT");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn xray_global_mode_routes_all_traffic_to_node() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-xray-g-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let config = create_xray_config(
        &dir,
        &[singbox_proxy("A")],
        &xray_options(ProxyMode::Global, Vec::new()),
    )
    .expect("生成 xray 全局模式配置");
    let rules = config["routing"]["rules"].as_array().expect("规则列表");
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0]["outboundTag"], "api");
    assert_eq!(rules[1]["outboundTag"], "A");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rule_support_lists_match_translators() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-rules-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    for kind in xray::supported_rule_kinds() {
        let rule = if *kind == "MATCH" {
            "MATCH,PROXY".to_string()
        } else if *kind == "DST-PORT" {
            format!("{kind},443,DIRECT")
        } else if *kind == "NETWORK" {
            format!("{kind},tcp,DIRECT")
        } else if *kind == "IP-CIDR" {
            format!("{kind},10.0.0.0/8,DIRECT")
        } else if *kind == "IP-CIDR6" {
            format!("{kind},::1/128,DIRECT")
        } else if *kind == "GEOIP" {
            "GEOIP,cn,DIRECT".to_string()
        } else {
            format!("{kind},sample,DIRECT")
        };
        assert!(
            xray::unsupported_rule_kinds(std::slice::from_ref(&rule)).is_empty(),
            "xray 支持列表与判定不一致：{kind}"
        );
        let config = create_xray_config(
            &dir,
            &[singbox_proxy("A")],
            &xray_options(ProxyMode::Rule, vec![rule]),
        )
        .expect("生成 xray 配置");
        let translated = config["routing"]["rules"].as_array().expect("规则列表");
        if *kind == "MATCH" {
            assert_eq!(
                translated.len(),
                2,
                "MATCH 规则应只产生 API 与兜底规则：{kind}"
            );
            assert_eq!(translated[0]["outboundTag"], "api", "首条规则应为 API 入站");
            assert_eq!(
                translated[1]["outboundTag"], "A",
                "MATCH,PROXY 应走所选节点"
            );
        } else {
            assert!(
                translated.len() >= 2,
                "xray 未翻译规则：{kind}（应包含该规则 + 兜底规则）"
            );
            assert!(
                translated
                    .iter()
                    .any(|rule| rule["outboundTag"] == "DIRECT"),
                "xray 未把 {kind} 翻译为指向 DIRECT 的规则"
            );
        }
    }
    for kind in singbox::supported_rule_kinds() {
        let rule = if *kind == "MATCH" {
            "MATCH,DIRECT".to_string()
        } else if *kind == "GEOIP" {
            "GEOIP,CN,DIRECT".to_string()
        } else if *kind == "DST-PORT" {
            format!("{kind},443,DIRECT")
        } else if *kind == "NETWORK" {
            format!("{kind},tcp,DIRECT")
        } else if *kind == "IP-CIDR" {
            format!("{kind},10.0.0.0/8,DIRECT")
        } else if *kind == "IP-CIDR6" {
            format!("{kind},::1/128,DIRECT")
        } else {
            format!("{kind},sample,DIRECT")
        };
        assert!(
            singbox::unsupported_rule_kinds(std::slice::from_ref(&rule)).is_empty(),
            "sing-box 支持列表与判定不一致：{kind}"
        );
        let config = create_singbox_config(
            &[singbox_proxy("A")],
            &singbox_options(ProxyMode::Rule, vec![rule]),
        )
        .expect("生成 sing-box 配置");
        if *kind == "MATCH" {
            assert_eq!(config["route"]["final"], "DIRECT");
        } else {
            assert!(
                !config["route"]["rules"]
                    .as_array()
                    .expect("规则列表")
                    .is_empty(),
                "sing-box 未翻译规则：{kind}"
            );
        }
    }
    let leftover = vec![
        "RULE-SET,custom,REJECT".to_string(),
        "PROCESS-NAME,curl,PROXY".to_string(),
        "GEOIP,twitter,DIRECT".to_string(),
        "DOMAIN-SUFFIX,example.com,DIRECT".to_string(),
    ];
    assert_eq!(
        xray::unsupported_rule_kinds(&leftover),
        vec![("RULE-SET".to_string(), 1), ("PROCESS-NAME".to_string(), 1),],
        "xray 应报告不支持的规则类型并计数"
    );
    assert_eq!(
        singbox::unsupported_rule_kinds(&leftover),
        vec![("RULE-SET".to_string(), 1), ("GEOIP".to_string(), 1)],
        "sing-box 支持 PROCESS-NAME 与国家码 GEOIP，RULE-SET 与非国家码 GEOIP 未支持"
    );
    assert!(singbox::supported_rule_kinds().contains(&"PROCESS-NAME"));
    assert!(!xray::supported_rule_kinds().contains(&"PROCESS-NAME"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lan_share_exposes_proxy_on_all_interfaces() {
    let mut mihomo = options(ProxyMode::Global, Vec::new());
    mihomo.lan_share = true;
    let config = create_mihomo_config(&[sample_proxy("A")], &mihomo).expect("生成局域网共享配置");
    assert_eq!(config["allow-lan"], serde_yaml::Value::Bool(true));
    assert_eq!(config["bind-address"].as_str(), Some("0.0.0.0"));
    let disabled = create_mihomo_config(
        &[sample_proxy("A")],
        &options(ProxyMode::Global, Vec::new()),
    )
    .expect("生成默认配置");
    assert_eq!(disabled["allow-lan"], serde_yaml::Value::Bool(false));
    assert_eq!(disabled["bind-address"].as_str(), Some("127.0.0.1"));

    let dir = std::env::temp_dir().join(format!("vpn-cc-lan-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let mut xray = xray_options(ProxyMode::Global, Vec::new());
    xray.lan_share = true;
    let config =
        create_xray_config(&dir, &[singbox_proxy("A")], &xray).expect("生成 xray 局域网配置");
    let inbounds = config["inbounds"].as_array().expect("入站列表");
    assert!(inbounds.len() >= 2);
    assert!(
        inbounds
            .iter()
            .filter(|inbound| inbound["tag"] != "api")
            .all(|inbound| inbound["listen"] == "0.0.0.0"),
        "xray 代理入站应监听 0.0.0.0：{inbounds:?}"
    );
    assert!(
        inbounds
            .iter()
            .any(|inbound| inbound["tag"] == "api" && inbound["listen"] == "127.0.0.1"),
        "xray API 入站应仅监听本机"
    );

    let mut singbox = singbox_options(ProxyMode::Global, Vec::new());
    singbox.lan_share = true;
    let config =
        create_singbox_config(&[singbox_proxy("A")], &singbox).expect("生成 sing-box 局域网配置");
    assert_eq!(config["inbounds"][0]["listen"], "0.0.0.0");
    let disabled = create_singbox_config(
        &[singbox_proxy("A")],
        &singbox_options(ProxyMode::Global, Vec::new()),
    )
    .expect("生成 sing-box 默认配置");
    assert_eq!(disabled["inbounds"][0]["listen"], "127.0.0.1");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rejects_match_rule_before_the_last_entry() {
    assert!(
        normalize_rules(&["MATCH,PROXY".to_string(), "DOMAIN,a.com,DIRECT".to_string()]).is_err()
    );
    assert!(normalize_rules(&["MATCH,PROXY".to_string(), "MATCH,DIRECT".to_string()]).is_err());
    assert_eq!(
        normalize_rules(&["DOMAIN,a.com,DIRECT".to_string()]).expect("补齐兜底"),
        vec!["DOMAIN,a.com,DIRECT", "MATCH,PROXY"]
    );
    assert_eq!(
        effective_rules(
            &["MATCH,PROXY".to_string(), "DOMAIN,a.com,DIRECT".to_string()],
            false
        ),
        vec!["DOMAIN,a.com,DIRECT", "MATCH,PROXY"],
        "启动时应把 MATCH 兜底移到末尾"
    );
    assert_eq!(
        effective_rules(
            &[
                "MATCH,DIRECT".to_string(),
                "DOMAIN,a.com,DIRECT".to_string(),
                "MATCH,PROXY".to_string()
            ],
            false
        ),
        vec!["DOMAIN,a.com,DIRECT", "MATCH,DIRECT"],
        "多个 MATCH 时应保留第一条并归位到末尾"
    );
}

#[test]
fn detects_geo_rules_nested_in_logical_rules() {
    assert!(is_geosite_rule("AND,((GEOSITE,cn),(NETWORK,tcp)),PROXY"));
    assert!(is_geoip_rule("NOT,((GEOIP,cn)),DIRECT"));
    assert!(is_geoip_rule("SRC-GEOIP,cn,DIRECT"));
    assert!(is_geoip_rule("AND,((SRC-GEOIP,cn),(NETWORK,tcp)),DIRECT"));
    assert!(is_geo_rule("OR,((GEOSITE,cn),(DOMAIN,a.com)),PROXY"));
    assert!(!is_geo_rule("DOMAIN,a.com,DIRECT"));
    assert!(
        !is_geo_rule("AND,((DOMAIN-SUFFIX,geosite),(DOMAIN,a.com)),PROXY"),
        "逻辑规则载荷中的 geosite 不应被误判为 GEOSITE 规则类型"
    );
    assert!(
        !is_geo_rule("AND,((DOMAIN-KEYWORD,geoip),(NETWORK,tcp)),PROXY"),
        "逻辑规则载荷中的 geoip 不应被误判为 GEOIP 规则类型"
    );
    assert!(
        !is_geo_rule("AND,((DOMAIN-REGEX,(GEOSITE,.*)),(NETWORK,tcp)),PROXY"),
        "正则载荷中的 (GEOSITE, 不应被误判为 GEOSITE 子规则"
    );
    assert!(
        is_geosite_rule("AND,((OR,((GEOSITE,cn),(DOMAIN,a.com))),(NETWORK,tcp)),PROXY"),
        "嵌套逻辑规则内的 GEOSITE 应被识别"
    );
}

#[test]
fn dns_scheme_support_is_checked_per_core() {
    let dns = DnsOptions {
        enabled: true,
        domestic: vec!["system://".to_string()],
        foreign: vec!["https://1.1.1.1/dns-query".to_string()],
    };
    assert!(check_dns_for(CoreKind::Mihomo, &dns).is_ok());
    assert!(
        check_dns_for(CoreKind::Xray, &dns).is_err(),
        "xray 不支持 system:// DNS 上游"
    );
    let disabled = DnsOptions {
        enabled: false,
        ..dns.clone()
    };
    assert!(check_dns_for(CoreKind::Xray, &disabled).is_ok());
}

#[test]
fn singbox_port_range_and_node_match_target() {
    let singbox = singbox_options(
        ProxyMode::Rule,
        vec![
            "DST-PORT,8000-8010,DIRECT".to_string(),
            "MATCH,A".to_string(),
        ],
    );
    let config =
        create_singbox_config(&[singbox_proxy("A")], &singbox).expect("生成 sing-box 配置");
    let rules = config["route"]["rules"].as_array().expect("路由规则");
    let range = rules
        .iter()
        .find(|rule| rule.get("port_range").is_some())
        .expect("应生成端口范围规则");
    assert_eq!(range["port_range"], serde_json::json!(["8000:8010"]));
    assert_eq!(range["outbound"], "DIRECT");
    assert_eq!(config["route"]["final"], "A", "MATCH 应支持指向节点");
}

#[test]
fn reserved_node_names_are_mapped_without_mutating_proxies() {
    let proxies = vec![
        singbox_proxy("DIRECT"),
        singbox_proxy("PROXY"),
        singbox_proxy("API"),
        singbox_proxy("PROXY"),
    ];
    let original_names: Vec<String> = proxies.iter().map(|proxy| proxy.name.clone()).collect();
    let rules = vec![
        "DOMAIN,direct.example,PROXY".to_string(),
        "DOMAIN,node.example,DIRECT (2)".to_string(),
        "DOMAIN,proxy.example,PROXY (2)".to_string(),
        "DOMAIN,duplicate.example,PROXY (3)".to_string(),
        "MATCH,PROXY".to_string(),
    ];
    let mut sb = singbox_options(ProxyMode::Rule, rules.clone());
    sb.selected_node = "DIRECT".to_string();
    let config = create_singbox_config(&proxies, &sb).expect("sing-box 保留名映射");
    assert_eq!(config["outbounds"][1]["tag"], "DIRECT (2)");
    assert_eq!(config["outbounds"][0]["default"], "DIRECT (2)");
    let sb_rules = config["route"]["rules"].as_array().expect("规则");
    assert!(sb_rules.iter().any(|rule| rule["outbound"] == "DIRECT (2)"));
    assert!(sb_rules.iter().any(|rule| rule["outbound"] == "PROXY (3)"));
    assert_eq!(config["route"]["final"], "PROXY");

    let mut mihomo_opts = options(ProxyMode::Rule, rules.clone());
    mihomo_opts.geosite_ready = true;
    let config = create_mihomo_config(&proxies, &mihomo_opts).expect("mihomo 保留名映射");
    let members: Vec<&str> = config["proxy-groups"][0]["proxies"]
        .as_sequence()
        .expect("组成员")
        .iter()
        .filter_map(|name| name.as_str())
        .collect();
    assert_eq!(
        members,
        vec!["DIRECT (2)", "PROXY (2)", "API (2)", "PROXY (3)", "DIRECT"]
    );
    let mihomo_rules: Vec<&str> = config["rules"]
        .as_sequence()
        .expect("规则")
        .iter()
        .filter_map(|rule| rule.as_str())
        .collect();
    assert!(mihomo_rules.contains(&"DOMAIN,proxy.example,PROXY (2)"));
    assert!(mihomo_rules.contains(&"DOMAIN,duplicate.example,PROXY (3)"));
    assert!(mihomo_rules.contains(&"DOMAIN,node.example,DIRECT (2)"));

    let mut xray_opts = xray_options(ProxyMode::Rule, rules);
    xray_opts.selected_node = "DIRECT".to_string();
    let dir = std::env::temp_dir().join(format!("vpn-cc-reserved-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let config = create_xray_config(&dir, &proxies, &xray_opts).expect("xray 保留名映射");
    assert_eq!(config["outbounds"][0]["tag"], "DIRECT (2)");
    assert_eq!(config["api"]["tag"], "api");
    let xray_rules = config["routing"]["rules"].as_array().expect("规则");
    assert!(xray_rules
        .iter()
        .any(|rule| rule["outboundTag"] == "PROXY (2)"));
    assert!(xray_rules
        .iter()
        .any(|rule| rule["outboundTag"] == "PROXY (3)"));
    let tags = vpn_cc::config::NodeTags::new(&proxies).expect("tag 映射");
    assert_eq!(tags.original("PROXY (3)"), Some("PROXY"));
    assert_eq!(tags.tag("direct"), None);
    assert_eq!(
        proxies
            .iter()
            .map(|proxy| proxy.name.as_str())
            .collect::<Vec<_>>(),
        original_names
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unsupported_selected_node_falls_back_to_first_supported_outbound() {
    let mut unsupported = singbox_proxy("unsupported");
    unsupported.kind = "wireguard".to_string();
    let proxies = vec![unsupported, singbox_proxy("supported")];
    let mut sb = singbox_options(ProxyMode::Rule, Vec::new());
    sb.selected_node = "unsupported".to_string();
    let config = create_singbox_config(&proxies, &sb).expect("sing-box 降级选择");
    assert_eq!(config["outbounds"][1]["tag"], "supported");
    assert_eq!(config["outbounds"][0]["default"], "supported");
    assert_eq!(config["route"]["final"], "PROXY");

    let dir = std::env::temp_dir().join(format!("vpn-cc-unsupported-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let mut xr = xray_options(ProxyMode::Global, Vec::new());
    xr.selected_node = "unsupported".to_string();
    let config = create_xray_config(&dir, &proxies, &xr).expect("xray 降级选择");
    assert_eq!(config["routing"]["rules"][1]["outboundTag"], "supported");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn invalid_numeric_rule_values_fail_config_generation() {
    let rules = vec![
        "DST-PORT,0,DIRECT".to_string(),
        "DST-PORT,65536,DIRECT".to_string(),
        "DST-PORT,9000-8000,DIRECT".to_string(),
        "IP-CIDR,10.0.0.0/99,DIRECT".to_string(),
        "NETWORK,icmp,DIRECT".to_string(),
        "MATCH,PROXY".to_string(),
    ];
    assert!(normalize_rules(&rules[..5]).is_err());
    assert!(create_singbox_config(
        &[singbox_proxy("A")],
        &singbox_options(ProxyMode::Rule, rules.clone()),
    )
    .is_err());
    let dir = std::env::temp_dir().join(format!("vpn-cc-invalid-rules-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    assert!(create_xray_config(
        &dir,
        &[singbox_proxy("A")],
        &xray_options(ProxyMode::Rule, rules.clone()),
    )
    .is_err());
    assert!(create_mihomo_config(&[sample_proxy("A")], &options(ProxyMode::Rule, rules),).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn singbox_rejects_out_of_range_bandwidth_and_malformed_numbers() {
    let mut proxy = singbox_proxy("HY");
    proxy.kind = "hysteria2".to_string();
    proxy
        .options
        .insert("password".to_string(), serde_json::json!("pw"));
    proxy.options.insert(
        "up".to_string(),
        serde_json::json!("999999999999999999999Gbps"),
    );
    proxy
        .options
        .insert("down".to_string(), serde_json::json!("4294967296Mbps"));
    let config = create_singbox_config(
        &[proxy.clone()],
        &singbox_options(ProxyMode::Global, Vec::new()),
    )
    .expect("异常带宽应跳过");
    assert!(config["outbounds"][1].get("up_mbps").is_none());
    assert!(config["outbounds"][1].get("down_mbps").is_none());
    proxy
        .options
        .insert("up".to_string(), serde_json::json!("25Mbps"));
    proxy
        .options
        .insert("down".to_string(), serde_json::json!("1.5Gbps"));
    let config = create_singbox_config(&[proxy], &singbox_options(ProxyMode::Global, Vec::new()))
        .expect("合法带宽");
    assert_eq!(config["outbounds"][1]["up_mbps"], 25);
    assert_eq!(config["outbounds"][1]["down_mbps"], 1500);
}

#[test]
fn singbox_probe_config_maps_each_inbound_to_node() {
    let proxies = vec![singbox_proxy("A"), singbox_proxy("B")];
    let config = singbox::build_probe_config(&proxies, &[17890, 17891], Some("en0"))
        .expect("生成测速配置");
    let inbounds = config["inbounds"].as_array().expect("入站列表");
    assert_eq!(inbounds.len(), 2);
    assert_eq!(inbounds[0]["type"], "mixed");
    assert_eq!(inbounds[0]["listen_port"], 17890);
    assert_eq!(inbounds[1]["listen_port"], 17891);
    let rules = config["route"]["rules"].as_array().expect("路由规则");
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0]["inbound"][0], inbounds[0]["tag"]);
    assert_eq!(rules[0]["outbound"], "A");
    assert_eq!(rules[1]["outbound"], "B");
    let outbounds = config["outbounds"].as_array().expect("出站列表");
    assert_eq!(outbounds.len(), 3);
    assert_eq!(outbounds[0]["bind_interface"], "en0");
    assert_eq!(outbounds[1]["bind_interface"], "en0");
    assert_eq!(outbounds[2]["tag"], "DIRECT");
    assert!(singbox::supports_proxy(&proxies[0]));
    assert!(singbox::build_probe_config(&proxies, &[17890], None).is_err());
    assert!(singbox::build_probe_config(&proxies, &[17890, 17890], None).is_err());
    assert!(singbox::build_probe_config(&proxies, &[17890, 0], None).is_err());
    assert!(singbox::build_probe_config(&[], &[], None).is_err());
}

#[test]
fn xray_probe_tags_are_unique_and_keep_original_names() {
    let proxies = vec![
        singbox_proxy("DIRECT"),
        singbox_proxy("DIRECT"),
        singbox_proxy("probe-in-0"),
    ];
    let config = xray::build_probe_config(
        &proxies,
        &[17890, 17891, 17892],
        XraySchema::Flat,
        None,
    )
    .expect("测速配置");
    assert_eq!(config["outbounds"][0]["tag"], "DIRECT (2)");
    assert_eq!(config["outbounds"][1]["tag"], "DIRECT (3)");
    assert_eq!(config["routing"]["rules"][0]["outboundTag"], "DIRECT (2)");
    assert_eq!(config["routing"]["rules"][1]["outboundTag"], "DIRECT (3)");
    assert_eq!(config["outbounds"][2]["tag"], "probe-in-0 node");
    assert_eq!(proxies[0].name, "DIRECT");
    assert_eq!(proxies[1].name, "DIRECT");
}

#[test]
fn mihomo_keeps_builtin_rule_targets() {
    let proxies = vec![
        sample_proxy("DIRECT"),
        sample_proxy("REJECT"),
        sample_proxy("PROXY"),
    ];
    let rules = vec![
        "DOMAIN,a.example,DIRECT".to_string(),
        "DOMAIN,b.example,REJECT".to_string(),
        "DOMAIN,c.example,PROXY".to_string(),
        "MATCH,PROXY".to_string(),
    ];
    let config = create_mihomo_config(&proxies, &options(ProxyMode::Rule, rules.clone()))
        .expect("mihomo 内置出口");
    let emitted: Vec<&str> = config["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|rule| rule.as_str())
        .collect();
    let expected: Vec<&str> = rules.iter().map(String::as_str).collect();
    assert_eq!(emitted, expected);
}

#[test]
fn node_resolution_avoids_generated_tags_shadowing_original_names() {
    let tags = NodeTags::new(&[sample_proxy("DIRECT"), sample_proxy("DIRECT (2)")]).unwrap();
    assert_eq!(tags.tag("DIRECT"), Some("DIRECT (3)"));
    assert_eq!(tags.tag("DIRECT (2)"), Some("DIRECT (2)"));
    assert_eq!(tags.resolve("DIRECT (3)"), Some("DIRECT (3)".to_string()));
    assert_eq!(tags.resolve("DIRECT (2)"), Some("DIRECT (2)".to_string()));
    assert_eq!(tags.original("DIRECT (3)"), Some("DIRECT"));
    assert_eq!(tags.original("DIRECT (2)"), Some("DIRECT (2)"));
    let tags = NodeTags::new(&[
        sample_proxy("DIRECT"),
        sample_proxy("DIRECT (2)"),
        sample_proxy("DIRECT (3)"),
    ])
    .unwrap();
    let runtime_tags = tags.tags();
    assert_eq!(runtime_tags, vec!["DIRECT (4)", "DIRECT (2)", "DIRECT (3)"]);
    for tag in &runtime_tags {
        assert_eq!(
            tags.resolve(tag),
            Some(tag.clone()),
            "运行时 tag 必须可解析"
        );
    }
    assert_eq!(tags.tag("DIRECT"), Some("DIRECT (4)"));
    assert_eq!(tags.original("DIRECT (4)"), Some("DIRECT"));
}

#[test]
fn custom_node_rule_targets_require_node_aware_normalization() {
    let tags = NodeTags::new(&[sample_proxy("Node A")]).unwrap();
    let rules = vec![
        "DOMAIN,a.example,Node A".to_string(),
        "MATCH,Node A".to_string(),
    ];
    assert!(normalize_rules(&rules).is_err());
    assert_eq!(normalize_rules_for_nodes(&rules, &tags).unwrap(), rules);
    assert!(normalize_rules_for_nodes(&["MATCH,missing".to_string()], &tags).is_err());
}

#[test]
fn rule_validation_rejects_invalid_address_families_and_networks() {
    for rule in [
        "IP-CIDR,::1/128,DIRECT",
        "IP-CIDR6,10.0.0.0/8,DIRECT",
        "IP-CIDR,10.0.0.0/33,DIRECT",
        "IP-CIDR6,::1/129,DIRECT",
        "NETWORK,icmp,DIRECT",
        "DOMAIN,example.com,DIRECT,no-resolve",
        "DST-PORT,443,DIRECT,no-resolve",
        "SRC-PORT,12345,DIRECT,no-resolve",
    ] {
        assert!(normalize_rules(&[rule.to_string()]).is_err(), "{rule}");
    }
    assert_eq!(
        normalize_rules(&[
            "IP-CIDR6,::1/128,DIRECT".to_string(),
            "NETWORK,TCP,DIRECT".to_string()
        ])
        .unwrap(),
        vec![
            "IP-CIDR6,::1/128,DIRECT",
            "NETWORK,tcp,DIRECT",
            "MATCH,PROXY"
        ]
    );
    assert!(create_mihomo_config(
        &[sample_proxy("A")],
        &options(
            ProxyMode::Rule,
            vec![
                "IP-CIDR,::1/128,DIRECT".to_string(),
                "IP-CIDR6,10.0.0.0/8,DIRECT".to_string(),
                "NETWORK,icmp,DIRECT".to_string(),
                "DOMAIN,valid.example,DIRECT".to_string(),
                "MATCH,PROXY".to_string(),
            ],
        ),
    )
    .is_err());
}

#[test]
fn ads_rule_respects_maximum_without_dropping_user_rules() {
    let mut full: Vec<String> = (0..MAX_RULES - 1)
        .map(|_| "DOMAIN,example.com,DIRECT".to_string())
        .collect();
    full.push("MATCH,PROXY".to_string());
    let effective = effective_rules(&full, true);
    assert_eq!(effective, full);
    assert!(!effective
        .iter()
        .any(|rule| rule.contains("category-ads-all")));
    full.pop();
    full.pop();
    let effective = effective_rules(&full, true);
    assert_eq!(effective.len(), MAX_RULES);
    assert_eq!(effective[0], "GEOSITE,category-ads-all,REJECT");
    assert_eq!(&effective[1..effective.len() - 1], full.as_slice());
    assert_eq!(effective.last().unwrap(), "MATCH,PROXY");
}

#[test]
fn rule_payload_validation_covers_extended_kinds_and_logical_expressions() {
    let valid = [
        "SRC-IP-CIDR,192.168.0.0/16,DIRECT",
        "SRC-IP-CIDR,fc00::/7,DIRECT",
        "SRC-PORT,80,443-8443,DIRECT",
        "SRC-PORT,80,443:8443,DIRECT",
        "DST-PORT,8000 - 8010,DIRECT",
        "PROCESS-NAME,curl,DIRECT",
        "PROCESS-PATH,/usr/bin/curl,DIRECT",
        "DOMAIN-KEYWORD,ads,DIRECT",
        "DOMAIN-REGEX,^ads\\.example$,DIRECT",
        "DOMAIN-REGEX,^a{1,3}$,DIRECT",
        "DOMAIN-REGEX,^[a,b]$,DIRECT",
        "DOMAIN-REGEX,^[(]$,DIRECT",
        "IP-SUFFIX,10.0.0.0/8,DIRECT",
        "IP-ASN,13335,DIRECT",
        "IP-ASN,AS13335,DIRECT,no-resolve",
        "AND,((DOMAIN,a.com),(IP-ASN,13335)),PROXY",
        "AND,((DOMAIN,a.com),(NETWORK,tcp)),PROXY",
        "AND,((DOMAIN-REGEX,^[(]$),(NETWORK,tcp)),PROXY",
        "OR,((DOMAIN,a.com),(DOMAIN,b.com)),DIRECT",
        "NOT,((DOMAIN,a.com)),DIRECT",
        "AND,((OR,((DOMAIN,a.com),(DOMAIN,b.com))),(NETWORK,tcp)),PROXY",
    ];
    for rule in valid {
        assert!(
            normalize_rules(&[rule.to_string()]).is_ok(),
            "应接受合法规则：{rule}"
        );
    }
    let invalid = [
        "SRC-IP-CIDR,10.0.0.0/33,DIRECT",
        "SRC-IP-CIDR,fc00::/129,DIRECT",
        "SRC-IP-CIDR6,fc00::/7,DIRECT",
        "SRC-IP-CIDR6,10.0.0.0/8,DIRECT",
        "SRC-PORT,0,DIRECT",
        "AND,((DST-PORT,80:81),(NETWORK,tcp)),DIRECT",
        "SRC-PORT,65536,DIRECT",
        "SRC-PORT,443-80,DIRECT",
        "SRC-PORT,abc,DIRECT",
        "DST-PORT,abc,DIRECT",
        "IP-ASN,0,DIRECT",
        "IP-ASN,AS-1,DIRECT",
        "IP-ASN,foo,DIRECT",
        "PROCESS-NAME,curl/path,DIRECT",
        "PROCESS-NAME,,DIRECT",
        "DOMAIN-KEYWORD,a b,DIRECT",
        "DOMAIN-REGEX,[,DIRECT",
        "IP-SUFFIX,10.0.0.0/33,DIRECT",
        "AND,((DOMAIN,a.com)),PROXY",
        "OR,((DOMAIN,a.com)),DIRECT",
        "NOT,((DOMAIN,a.com),(NETWORK,tcp)),DIRECT",
        "AND,((DOMAIN,a.com),(NETWORK,icmp)),PROXY",
        "AND,((DOMAIN,a.com),(BOGUS,x)),PROXY",
        "RULE-SET,custom,DIRECT",
        "BOGUS,x,DIRECT",
        "AND,(),PROXY",
        "AND,((DOMAIN,a.com),(NETWORK,tcp),),PROXY",
    ];
    for rule in invalid {
        assert!(
            normalize_rules(&[rule.to_string()]).is_err(),
            "应拒绝非法规则：{rule}"
        );
    }
    assert_eq!(
        normalize_rules(&["SRC-PORT,80,443:8443,DIRECT".to_string()]).unwrap(),
        vec!["SRC-PORT,80,443-8443,DIRECT", "MATCH,PROXY"]
    );
    assert_eq!(
        normalize_rules(&["DOMAIN-REGEX,^a{1,3}$,DIRECT".to_string()]).unwrap(),
        vec!["DOMAIN-REGEX,^a{1,3}$,DIRECT", "MATCH,PROXY"]
    );
}

#[test]
fn xray_dns_servers_remain_available_without_geo_conditions() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-xray-dns-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let mut degraded = xray_options(ProxyMode::Rule, Vec::new());
    degraded.geosite_ready = false;
    degraded.geoip_ready = false;
    let config = create_xray_config(&dir, &[singbox_proxy("A")], &degraded)
        .expect("生成无 Geo 的 xray 配置");
    let servers = config["dns"]["servers"].as_array().expect("DNS 服务器列表");
    assert!(servers.len() >= 2);
    assert!(servers
        .iter()
        .all(|server| server.get("domains").is_none() && server.get("expectIPs").is_none()));
    assert!(!config["dns"].to_string().contains("geosite:"));
    assert!(!config["dns"].to_string().contains("geoip:"));

    let mut site_only = xray_options(ProxyMode::Rule, Vec::new());
    site_only.geosite_ready = true;
    site_only.geoip_ready = false;
    let config = create_xray_config(&dir, &[singbox_proxy("A")], &site_only)
        .expect("生成仅 geosite 的 xray 配置");
    let servers = config["dns"]["servers"].as_array().expect("DNS 服务器列表");
    assert!(servers
        .iter()
        .any(|server| server["domains"][0] == "geosite:cn"
            && server["skipFallback"].as_bool() == Some(true)));
    assert!(servers
        .iter()
        .all(|server| server.get("expectIPs").is_none()));

    let mut ip_only = xray_options(ProxyMode::Rule, Vec::new());
    ip_only.geosite_ready = false;
    ip_only.geoip_ready = true;
    let config = create_xray_config(&dir, &[singbox_proxy("A")], &ip_only)
        .expect("生成仅 geoip 的 xray 配置");
    let servers = config["dns"]["servers"].as_array().expect("DNS 服务器列表");
    assert!(servers
        .iter()
        .any(|server| server["expectIPs"][0] == "geoip:cn"));
    assert!(servers.iter().all(|server| server.get("domains").is_none()));

    let mut disabled = xray_options(ProxyMode::Rule, Vec::new());
    disabled.dns.enabled = false;
    let config = create_xray_config(&dir, &[singbox_proxy("A")], &disabled)
        .expect("生成关闭 DNS 的 xray 配置");
    assert!(config.get("dns").is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn singbox_dns_splits_host_port_and_accepts_local_dns_schemes() {
    let mut sb = singbox_options(ProxyMode::Global, Vec::new());
    sb.dns = DnsOptions {
        enabled: true,
        domestic: vec![
            "223.5.5.5:5353".to_string(),
            "udp://[2001:db8::1]:5354".to_string(),
            "system://".to_string(),
        ],
        foreign: vec![
            "https://[2606:4700:4700::1111]/dns-query".to_string(),
            "dhcp://".to_string(),
            "tls://2001:db8::2".to_string(),
        ],
    };
    let config = create_singbox_config(&[singbox_proxy("A")], &sb).expect("生成 sing-box DNS 配置");
    let servers = config["dns"]["servers"].as_array().expect("DNS 服务器列表");
    let find = |tag: &str| {
        servers
            .iter()
            .find(|server| server["tag"] == tag)
            .unwrap_or_else(|| panic!("缺少 DNS 服务器 {tag}"))
    };
    let cn0 = find("dns-cn-0");
    assert_eq!(cn0["type"], "udp");
    assert_eq!(cn0["server"], "223.5.5.5");
    assert_eq!(cn0["server_port"], 5353);
    let cn1 = find("dns-cn-1");
    assert_eq!(cn1["type"], "udp");
    assert_eq!(cn1["server"], "2001:db8::1");
    assert_eq!(cn1["server_port"], 5354);
    let cn2 = find("dns-cn-2");
    assert_eq!(cn2["type"], "local");
    assert!(cn2.get("server").is_none());
    let remote0 = find("dns-remote-0");
    assert_eq!(remote0["type"], "https");
    assert_eq!(remote0["server"], "2606:4700:4700::1111");
    assert_eq!(remote0["server_port"], 443);
    assert_eq!(remote0["path"], "/dns-query");
    let remote1 = find("dns-remote-1");
    assert_eq!(remote1["type"], "dhcp");
    assert!(remote1.get("server").is_none());
    let remote2 = find("dns-remote-2");
    assert_eq!(remote2["type"], "tls");
    assert_eq!(remote2["server"], "2001:db8::2");
    assert_eq!(remote2["server_port"], 853);
}

#[test]
fn singbox_v14_dns_references_all_upstreams_with_fallback_chain() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-singbox-dns-chain-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    write_verified_geo(&dir, &sample_geosite(), &sample_geoip());
    let mut sb = singbox_options(ProxyMode::Rule, Vec::new());
    sb.dns = DnsOptions {
        enabled: true,
        domestic: vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()],
        foreign: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
    };
    let config = create_singbox_config_with_runtime_dir(&dir, &[singbox_proxy("A")], &sb)
        .expect("生成 sing-box V14 DNS 配置");
    let rules = config["dns"]["rules"].as_array().expect("DNS 规则");
    for server in ["dns-cn-0", "dns-cn-1", "dns-remote-0", "dns-remote-1"] {
        assert!(
            rules
                .iter()
                .any(|rule| rule["action"] == "evaluate" && rule["server"] == server),
            "备用 DNS {server} 应被引用"
        );
    }
    assert!(rules.iter().any(|rule| rule["action"] == "respond"
        && rule.get("match_response").is_some()
        && rule.get("response_rcode").is_none()));
    assert_eq!(config["dns"]["final"], "dns-remote-0");

    let mut v12 = singbox_options(ProxyMode::Rule, Vec::new());
    v12.dns = sb.dns.clone();
    v12.schema = SingBoxSchema::V12;
    let config = create_singbox_config_with_runtime_dir(&dir, &[singbox_proxy("A")], &v12)
        .expect("生成 sing-box V12 DNS 配置");
    let rules = config["dns"]["rules"].as_array().expect("DNS 规则");
    assert!(rules
        .iter()
        .all(|rule| rule["action"] != "evaluate" && rule["action"] != "respond"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ss_plugins_are_mapped_or_rejected_per_core() {
    for (link, plugin) in [
        (
            "ss://YWVzLTEyOC1nY206cGFzcw@ss.example.com:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com#obfs",
            "obfs-local",
        ),
        (
            "ss://YWVzLTEyOC1nY206cGFzcw@ss.example.com:8388?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dcdn.example.com%3Bpath%3D%2Fws%3Btls#ws",
            "v2ray-plugin",
        ),
    ] {
        let proxy = vpn_cc::subscription::parse_subscription(link)
            .expect("解析 SS 插件")
            .proxies
            .remove(0);
        let mihomo = create_mihomo_config(
            std::slice::from_ref(&proxy),
            &options(ProxyMode::Global, Vec::new()),
        )
        .expect("Mihomo SS 插件");
        let expected_mihomo = if plugin == "obfs-local" { "obfs" } else { plugin };
        assert_eq!(
            mihomo["proxies"][0]["plugin"].as_str(),
            Some(expected_mihomo)
        );

        let singbox = create_singbox_config(
            std::slice::from_ref(&proxy),
            &singbox_options(ProxyMode::Global, Vec::new()),
        )
        .expect("sing-box SS 插件");
        let outbound = &singbox["outbounds"][1];
        assert_eq!(outbound["plugin"], plugin);
        assert!(outbound.get("obfs").is_none());
        assert!(outbound.get("transport").is_none());
        assert!(outbound["plugin_opts"].is_string());
        if plugin == "obfs-local" {
            assert_eq!(
                outbound["plugin_opts"],
                "obfs=http;obfs-host=cdn.example.com"
            );
        } else {
            assert_eq!(
                outbound["plugin_opts"],
                "mode=websocket;host=cdn.example.com;path=/ws;tls"
            );
        }

        assert!(!xray::supports_proxy(&proxy));
        let dir = std::env::temp_dir().join(format!("vpn-cc-ss-plugin-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        assert!(create_xray_config(
            &dir,
            std::slice::from_ref(&proxy),
            &xray_options(ProxyMode::Global, Vec::new()),
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn singbox_ss_plugin_opts_escape_sip003_delimiters() {
    let mut proxy = singbox_proxy("SS");
    proxy.kind = "ss".to_string();
    proxy
        .options
        .insert("cipher".to_string(), json!("aes-128-gcm"));
    proxy.options.insert("password".to_string(), json!("pw"));
    proxy
        .options
        .insert("plugin".to_string(), json!("obfs-local"));
    proxy.options.insert(
        "plugin-opts".to_string(),
        json!({"mode": "http;=x\\y", "host": "ho;st=z\\q"}),
    );
    let config = create_singbox_config(
        std::slice::from_ref(&proxy),
        &singbox_options(ProxyMode::Global, Vec::new()),
    )
    .expect("生成 SIP003 obfs 配置");
    assert_eq!(
        config["outbounds"][1]["plugin_opts"],
        r#"obfs=http\;\=x\\y;obfs-host=ho\;st\=z\\q"#
    );

    proxy
        .options
        .insert("plugin".to_string(), json!("v2ray-plugin"));
    proxy.options.insert(
        "plugin-opts".to_string(),
        json!({"mode": "websocket", "path": "/a;b=c\\d", "tls": false}),
    );
    let config = create_singbox_config(
        std::slice::from_ref(&proxy),
        &singbox_options(ProxyMode::Global, Vec::new()),
    )
    .expect("生成 SIP003 v2ray-plugin 配置");
    assert_eq!(
        config["outbounds"][1]["plugin_opts"],
        r#"mode=websocket;path=/a\;b\=c\\d"#
    );
}

#[test]
fn alpn_is_written_to_singbox_and_xray_tls_schemas() {
    let mut proxy = singbox_proxy("A");
    proxy.options.insert("tls".to_string(), json!(true));
    proxy
        .options
        .insert("alpn".to_string(), json!(["h2", "http/1.1"]));
    let singbox = create_singbox_config(
        std::slice::from_ref(&proxy),
        &singbox_options(ProxyMode::Global, Vec::new()),
    )
    .expect("sing-box ALPN");
    assert_eq!(
        singbox["outbounds"][1]["tls"]["alpn"],
        json!(["h2", "http/1.1"])
    );

    let dir = std::env::temp_dir().join(format!("vpn-cc-alpn-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let xray = create_xray_config(
        &dir,
        std::slice::from_ref(&proxy),
        &xray_options(ProxyMode::Global, Vec::new()),
    )
    .expect("xray ALPN");
    assert_eq!(
        xray["outbounds"][0]["streamSettings"]["tlsSettings"]["alpn"],
        json!(["h2", "http/1.1"])
    );

    proxy.options.insert(
        "reality-opts".to_string(),
        json!({ "public-key": "key", "short-id": "abcd" }),
    );
    assert!(!xray::supports_proxy(&proxy));
    assert!(create_xray_config(
        &dir,
        std::slice::from_ref(&proxy),
        &xray_options(ProxyMode::Global, Vec::new()),
    )
    .is_err());
    let singbox = create_singbox_config(
        std::slice::from_ref(&proxy),
        &singbox_options(ProxyMode::Global, Vec::new()),
    )
    .expect("sing-box Reality ALPN");
    assert_eq!(
        singbox["outbounds"][1]["tls"]["alpn"],
        json!(["h2", "http/1.1"])
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unsupported_rules_fail_closed_and_ip_asn_is_not_downloaded() {
    let rules = vec![
        "AND,((DOMAIN,a.com),(PROCESS-PATH,/usr/bin/curl)),PROXY".to_string(),
        "DOMAIN-REGEX,^ads\\.example$,DIRECT".to_string(),
    ];
    assert_eq!(
        unsupported_rules_for_core(CoreKind::Xray, &rules)
            .iter()
            .map(|issue| issue.kind.as_str())
            .collect::<Vec<_>>(),
        vec!["AND", "DOMAIN-REGEX"]
    );
    assert!(validate_rules_for_core(CoreKind::Xray, &rules).is_err());
    assert!(validate_rules_for_core(CoreKind::SingBox, &rules).is_err());
    assert!(unsupported_rules_for_core(
        CoreKind::Mihomo,
        &["AND,((DOMAIN,a.com),(IP-ASN,13335)),PROXY".to_string()]
    )
    .is_empty());
    assert!(
        validate_rules_for_core(CoreKind::Mihomo, &["IP-ASN,13335,DIRECT".to_string()]).is_ok()
    );
    assert!(normalize_rules(&["IP-ASN,13335,DIRECT".to_string()]).is_ok());
    assert!(rule_support(CoreKind::Mihomo).contains(&"IP-ASN"));
    assert_eq!(
        unsupported_rules_for_core(CoreKind::Xray, &["IP-ASN,13335,DIRECT".to_string()])
            .iter()
            .map(|issue| issue.kind.as_str())
            .collect::<Vec<_>>(),
        vec!["IP-ASN"]
    );

    let yaml = serialize_mihomo_config(
        &[sample_proxy("A")],
        &options(ProxyMode::Global, Vec::new()),
    )
    .expect("Mihomo 配置");
    assert!(yaml.contains("GeoLite2-ASN.mmdb"));
    assert!(yaml.contains("geoip.metadb"));
}

#[test]
fn packet_encoding_is_preserved_only_when_the_core_can_express_it() {
    for kind in ["vless", "vmess"] {
        let mut proxy = singbox_proxy("A");
        proxy.kind = kind.to_string();
        proxy.options.insert("tls".to_string(), json!(true));
        proxy
            .options
            .insert("packet-encoding".to_string(), json!("packetaddr"));
        let singbox = create_singbox_config(
            std::slice::from_ref(&proxy),
            &singbox_options(ProxyMode::Global, Vec::new()),
        )
        .expect("sing-box packetaddr");
        assert_eq!(singbox["outbounds"][1]["packet_encoding"], "packetaddr");
        assert!(!xray::supports_proxy(&proxy));

        proxy
            .options
            .insert("packet-encoding".to_string(), json!("xudp"));
        assert!(!xray::supports_proxy(&proxy));
        let dir = std::env::temp_dir().join(format!("vpn-cc-packet-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        assert!(create_xray_config(
            &dir,
            std::slice::from_ref(&proxy),
            &xray_options(ProxyMode::Global, Vec::new()),
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn generated_uuid_fields_are_trimmed() {
    let mut proxy = singbox_proxy("A");
    proxy.options.insert(
        "uuid".to_string(),
        json!(" 11111111-2222-3333-4444-555555555555 "),
    );
    let singbox = create_singbox_config(
        std::slice::from_ref(&proxy),
        &singbox_options(ProxyMode::Global, Vec::new()),
    )
    .expect("sing-box UUID");
    assert_eq!(
        singbox["outbounds"][1]["uuid"],
        "11111111-2222-3333-4444-555555555555"
    );
    let dir = std::env::temp_dir().join(format!("vpn-cc-uuid-trim-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let xray = create_xray_config(
        &dir,
        std::slice::from_ref(&proxy),
        &xray_options(ProxyMode::Global, Vec::new()),
    )
    .expect("xray UUID");
    assert_eq!(
        xray["outbounds"][0]["settings"]["vnext"][0]["users"][0]["id"],
        "11111111-2222-3333-4444-555555555555"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dns_host_validation_and_upstream_capability_helpers_are_strict() {
    for valid in [
        "example.com",
        "example.com.",
        "例子.测试",
        "1.1.1.1",
        "2606:4700:4700::1111",
        "[2606:4700:4700::1111]:5353",
    ] {
        assert!(
            normalize_dns_servers(&[valid.to_string()]).is_ok(),
            "合法 DNS 主机：{valid}"
        );
    }
    for invalid in [
        "http://example.com",
        "bad..example.com",
        "-bad.example.com",
        "bad-.example.com",
        "bad_host.example.com",
        "999.999.999.999",
        "example.com:0",
        "[::1",
    ] {
        assert!(
            normalize_dns_servers(&[invalid.to_string()]).is_err(),
            "非法 DNS 主机：{invalid}"
        );
        let mut sb = singbox_options(ProxyMode::Global, Vec::new());
        sb.dns = DnsOptions {
            enabled: true,
            domestic: vec![invalid.to_string()],
            foreign: Vec::new(),
        };
        assert!(create_singbox_config(&[singbox_proxy("A")], &sb).is_err());
    }
    let dns = DnsOptions::default();
    assert!(dns_has_multiple_upstreams(&dns));
    assert!(!dns_has_multiple_upstreams(&DnsOptions {
        domestic: vec!["1.1.1.1".to_string()],
        foreign: vec!["1.1.1.1".to_string()],
        ..dns
    }));
}

#[test]
fn yaml_username_is_used_by_all_three_cores() {
    let content = r#"
proxies:
  - {name: http, type: http, server: example.com, port: 8080, username: alice, password: secret}
  - {name: socks5, type: socks5, server: example.com, port: 1080, username: alice, password: secret}
  - {name: socks, type: socks, server: example.com, port: 1081, username: alice, password: secret}
"#;
    let proxies = vpn_cc::subscription::parse_subscription(content)
        .expect("解析认证节点")
        .proxies;
    assert!(proxies
        .iter()
        .all(|proxy| proxy.options["username"] == "alice"));

    let mihomo = create_mihomo_config(&proxies, &options(ProxyMode::Global, Vec::new()))
        .expect("Mihomo 认证");
    assert!(mihomo["proxies"]
        .as_sequence()
        .expect("Mihomo 节点")
        .iter()
        .all(|proxy| proxy["username"] == "alice"));
    assert_eq!(mihomo["proxies"][2]["type"].as_str(), Some("socks5"));

    let singbox = create_singbox_config(&proxies, &singbox_options(ProxyMode::Global, Vec::new()))
        .expect("sing-box 认证");
    for outbound in &singbox["outbounds"].as_array().expect("sing-box 出站")[1..4] {
        assert_eq!(outbound["username"], "alice");
    }

    let dir = std::env::temp_dir().join(format!("vpn-cc-yaml-user-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let xray = create_xray_config(&dir, &proxies, &xray_options(ProxyMode::Global, Vec::new()))
        .expect("Xray 认证");
    for outbound in &xray["outbounds"].as_array().expect("Xray 出站")[..3] {
        assert_eq!(
            outbound["settings"]["servers"][0]["users"][0]["user"],
            "alice"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn singbox_dhcp_interface_and_no_resolve_ip_rules_are_supported() {
    let mut sb = singbox_options(ProxyMode::Global, Vec::new());
    sb.dns = DnsOptions {
        enabled: true,
        domestic: vec!["dhcp://eth0".to_string(), "system://".to_string()],
        foreign: vec!["1.1.1.1".to_string()],
    };
    let config = create_singbox_config(&[singbox_proxy("A")], &sb).expect("DHCP DNS");
    assert_eq!(config["route"]["find_process"], true);
    assert_eq!(config["dns"]["servers"][1]["type"], "dhcp");
    assert_eq!(config["dns"]["servers"][1]["interface"], "eth0");
    assert_eq!(config["dns"]["servers"][2]["type"], "local");

    assert!(normalize_rules(&["GEOIP,cn,DIRECT,no-resolve".to_string()]).is_ok());
    assert!(normalize_rules(&["SRC-GEOIP,cn,DIRECT,no-resolve".to_string()]).is_err());
    assert!(normalize_rules(&["DST-PORT,443,DIRECT,no-resolve".to_string()]).is_err());
    assert!(normalize_rules(&["SRC-PORT,12345,DIRECT,no-resolve".to_string()]).is_err());
}

#[test]
fn singbox_no_resolve_uses_ordered_resolve_action() {
    let source = vec![
        "IP-CIDR,10.0.0.0/8,DIRECT,NO-RESOLVE".to_string(),
        "IP-CIDR,192.0.2.0/24,DIRECT".to_string(),
        "MATCH,PROXY".to_string(),
    ];
    assert_eq!(
        normalize_rules(&source).unwrap(),
        vec![
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,192.0.2.0/24,DIRECT",
            "MATCH,PROXY"
        ]
    );
    let config = create_singbox_config(
        &[singbox_proxy("A")],
        &singbox_options(ProxyMode::Rule, source.clone()),
    )
    .expect("生成 no-resolve 顺序路由");
    let rules = config["route"]["rules"].as_array().unwrap();
    assert_eq!(rules[1]["ip_cidr"][0], "10.0.0.0/8");
    assert_eq!(rules[2]["action"], "resolve");
    assert_eq!(rules[3]["ip_cidr"][0], "192.0.2.0/24");
    assert!(!rules[1].to_string().contains("resolve"));

    assert!(xray::has_no_resolve_rules(&source));
    let dir = std::env::temp_dir().join(format!("vpn-cc-no-resolve-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    assert!(create_xray_config(
        &dir,
        &[singbox_proxy("A")],
        &xray_options(ProxyMode::Rule, source.clone()),
    )
    .is_err());
    let xray = create_xray_config(
        &dir,
        &[singbox_proxy("A")],
        &xray_options(ProxyMode::Rule, xray::without_no_resolve(&source)),
    )
    .expect("Xray 使用移除 no-resolve 后的规则");
    assert!(!xray["routing"]["rules"].to_string().contains("no-resolve"));
    let _ = std::fs::remove_dir_all(&dir);

    let defaults = create_singbox_config(
        &[singbox_proxy("A")],
        &singbox_options(ProxyMode::Rule, Vec::new()),
    )
    .expect("默认规则可用");
    assert!(defaults["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|rule| rule["ip_cidr"][0] == "10.0.0.0/8"));
}

#[test]
fn websocket_custom_headers_are_mapped_or_rejected() {
    let mut proxy = singbox_proxy("A");
    proxy.options.insert("network".to_string(), json!("ws"));
    proxy.options.insert(
        "ws-opts".to_string(),
        json!({
            "path": "/ws",
            "headers": {
                "Host": "cdn.example.com",
                "User-Agent": "vpn-cc",
                "X-Test": "enabled"
            }
        }),
    );
    let singbox = create_singbox_config(
        std::slice::from_ref(&proxy),
        &singbox_options(ProxyMode::Global, Vec::new()),
    )
    .expect("sing-box WebSocket headers");
    assert_eq!(
        singbox["outbounds"][1]["transport"]["headers"],
        json!({
            "Host": "cdn.example.com",
            "User-Agent": "vpn-cc",
            "X-Test": "enabled"
        })
    );
    let dir = std::env::temp_dir().join(format!("vpn-cc-ws-headers-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let xray = create_xray_config(
        &dir,
        std::slice::from_ref(&proxy),
        &xray_options(ProxyMode::Global, Vec::new()),
    )
    .expect("xray WebSocket headers");
    assert_eq!(
        xray["outbounds"][0]["streamSettings"]["wsSettings"]["headers"],
        json!({
            "Host": "cdn.example.com",
            "User-Agent": "vpn-cc",
            "X-Test": "enabled"
        })
    );
    proxy.options.get_mut("ws-opts").expect("ws-opts")["headers"]["X-Test"] = json!(123);
    assert!(!singbox::supports_proxy(&proxy));
    assert!(!xray::supports_proxy(&proxy));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn hysteria2_invalid_obfs_ports_and_hop_interval_fail_closed() {
    let mut proxy = singbox_proxy("HY");
    proxy.kind = "hysteria2".to_string();
    proxy.options.insert("password".to_string(), json!("pw"));
    proxy
        .options
        .insert("obfs".to_string(), json!("salamander"));
    proxy
        .options
        .insert("obfs-password".to_string(), json!("obfs-pw"));
    proxy
        .options
        .insert("ports".to_string(), json!("443,10000-10010"));
    proxy
        .options
        .insert("hop-interval".to_string(), json!("30"));
    assert!(singbox::supports_proxy(&proxy));
    let config = create_singbox_config(
        std::slice::from_ref(&proxy),
        &singbox_options(ProxyMode::Global, Vec::new()),
    )
    .expect("合法 Hysteria2");
    assert_eq!(
        config["outbounds"][1]["server_ports"],
        json!(["443", "10000:10010"])
    );
    assert_eq!(config["outbounds"][1]["hop_interval"], "30s");

    proxy.options.insert("obfs".to_string(), json!("other"));
    assert!(!singbox::supports_proxy(&proxy));
    proxy
        .options
        .insert("obfs".to_string(), json!("salamander"));
    for ports in ["443,", "0", "65536", "100-1", "abc"] {
        proxy.options.insert("ports".to_string(), json!(ports));
        assert!(!singbox::supports_proxy(&proxy), "{ports}");
    }
    proxy.options.insert("ports".to_string(), json!("443"));
    for interval in ["", "0", "-1", "abc", "1x"] {
        proxy
            .options
            .insert("hop-interval".to_string(), json!(interval));
        assert!(!singbox::supports_proxy(&proxy), "{interval}");
    }
}

#[test]
fn mihomo_profile_preserves_subscription_configuration() {
    let yaml = r#"
mixed-port: 1111
tun:
  enable: true
external-controller: 0.0.0.0:9999
proxy-groups:
  - name: Group
    type: select
    proxies: [A, DIRECT]
rules:
  - DOMAIN-SUFFIX,openai.com,Group
  - MATCH,Group
dns:
  enable: true
  enhanced-mode: fake-ip
  listen: 0.0.0.0:1053
rule-providers:
  r:
    type: http
    behavior: domain
    url: https://example.com/r.yaml
"#;
    let mut opts = options(ProxyMode::Rule, Vec::new());
    opts.profile_yaml = Some(yaml.to_string());
    let config = create_mihomo_config(&[sample_proxy("A")], &opts).expect("profile config");
    assert_eq!(config["mixed-port"], 7890);
    assert_eq!(config["external-controller"], "127.0.0.1:9090");
    assert!(config.get("tun").is_none());
    assert_eq!(config["proxy-groups"][0]["name"], "Group");
    assert!(config["proxy-groups"]
        .as_sequence()
        .expect("proxy-groups")
        .iter()
        .any(|group| group["name"] == "PROXY"));
    assert_eq!(config["rules"][0], "DOMAIN-SUFFIX,openai.com,Group");
    assert_eq!(config["dns"]["enhanced-mode"], "fake-ip");
    assert!(config["dns"].get("listen").is_none());
    assert_eq!(
        config["rule-providers"]["r"]["url"],
        "https://example.com/r.yaml"
    );
}

#[test]
fn profile_rules_are_adapted_for_secondary_cores() {
    let profile = r#"
proxies:
  - name: NodeA
    type: trojan
    server: example.com
    port: 443
    password: pass
proxy-groups:
  - name: Group
    type: select
    proxies: [NodeA]
rules:
  - DOMAIN-SUFFIX,openai.com,Group
  - DOMAIN,node.example,NodeA
  - RULE-SET,r,Group
  - MATCH,Group
"#;
    let rules = vec![
        "DOMAIN-SUFFIX,openai.com,Group".to_string(),
        "DOMAIN,node.example,NodeA".to_string(),
        "RULE-SET,r,Group".to_string(),
        "MATCH,Group".to_string(),
    ];
    let adapted = vpn_cc::config::profile::adapt_rules_for_core(CoreKind::Xray, &rules, profile);
    assert_eq!(
        adapted,
        vec![
            "DOMAIN-SUFFIX,openai.com,PROXY".to_string(),
            "DOMAIN,node.example,PROXY".to_string(),
            "MATCH,PROXY".to_string()
        ]
    );
}

#[test]
fn profile_group_selection_follows_rule_targets_without_touching_unrelated_groups() {
    let yaml = r#"
proxy-groups:
  - name: Top
    type: select
    proxies: [Auto, DIRECT]
  - name: Auto
    type: select
    proxies: [NodeA, NodeB]
  - name: Unrelated
    type: select
    proxies: [NodeA, DIRECT]
rules:
  - DOMAIN-SUFFIX,openai.com,Top
  - MATCH,Top
"#;
    let selections = vpn_cc::config::profile::group_selections_for_node(yaml, "NodeA");
    assert!(selections.contains(&("Auto".to_string(), "NodeA".to_string())));
    assert!(selections.contains(&("Top".to_string(), "Auto".to_string())));
    assert!(!selections
        .iter()
        .any(|(group, _)| group == "Unrelated"));
}

#[test]
fn profile_group_selection_handles_case_insensitive_group_members() {
    let yaml = r#"
proxy-groups:
  - name: Top
    type: select
    proxies: [auto, DIRECT]
  - name: Auto
    type: select
    proxies: [NodeA, NodeB]
rules:
  - DOMAIN-SUFFIX,example.com,TOP
  - MATCH,TOP
"#;
    let selections = vpn_cc::config::profile::group_selections_for_node(yaml, "NodeA");
    assert!(selections.contains(&("Auto".to_string(), "NodeA".to_string())));
    assert!(selections.contains(&("Top".to_string(), "auto".to_string())));
}

#[test]
fn profile_normalize_yaml_rewrites_renamed_nodes() {
    let yaml = r#"
proxies:
  - name: DIRECT
    type: trojan
    server: example.com
    port: 443
    password: pass
proxy-groups:
  - name: Group
    type: select
    proxies: [DIRECT, DIRECT]
rules:
  - DOMAIN-SUFFIX,openai.com,DIRECT
  - MATCH,Group
"#;
    let renamed = vpn_cc::config::profile::normalize_yaml(
        yaml,
        &["DIRECT (2)".to_string(), "DIRECT (3)".to_string()],
    );
    assert!(renamed.contains("DIRECT (2)"));
    assert!(renamed.contains("DIRECT (3)"));
    assert!(renamed.contains("DOMAIN-SUFFIX,openai.com,DIRECT (2)"));
}

#[test]
fn capture_mode_tun_generates_core_tun_configuration() {
    let mut mihomo_opts = options(ProxyMode::Global, Vec::new());
    let plain = create_mihomo_config(&[sample_proxy("A")], &mihomo_opts).expect("mihomo");
    assert!(plain.get("tun").is_none());
    mihomo_opts.tun = true;
    let tun = create_mihomo_config(&[sample_proxy("A")], &mihomo_opts).expect("mihomo tun");
    assert_eq!(tun["tun"]["enable"], true);
    assert_eq!(tun["tun"]["auto-route"], true);

    let mut sb_opts = singbox_options(ProxyMode::Global, Vec::new());
    let plain = create_singbox_config(&[sample_proxy("A")], &sb_opts).expect("sing-box");
    assert!(!plain["inbounds"]
        .as_array()
        .expect("inbounds")
        .iter()
        .any(|item| item["type"] == "tun"));
    sb_opts.tun = true;
    sb_opts.tun_interface = "utun10".to_string();
    let tun = create_singbox_config(&[sample_proxy("A")], &sb_opts).expect("sing-box tun");
    let sb_tun = tun["inbounds"]
        .as_array()
        .expect("inbounds")
        .iter()
        .find(|item| item["type"] == "tun")
        .expect("sing-box tun inbound");
    assert_eq!(sb_tun["interface_name"], "utun10");
    assert_eq!(tun["route"]["auto_detect_interface"], true);

    let dir = std::env::temp_dir().join(format!("vpn-cc-tun-xray-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut xr_opts = xray_options(ProxyMode::Global, Vec::new());
    let plain = create_xray_config(&dir, &[sample_proxy("A")], &xr_opts).expect("xray");
    assert_eq!(plain["log"]["loglevel"], "warning");
    assert!(!plain["inbounds"]
        .as_array()
        .expect("inbounds")
        .iter()
        .any(|item| item["protocol"] == "tun"));
    xr_opts.tun = true;
    xr_opts.tun_interface = "utun11".to_string();
    let tun = create_xray_config(&dir, &[sample_proxy("A")], &xr_opts).expect("xray tun");
    assert_eq!(tun["log"]["loglevel"], "info");
    let xray_tun = tun["inbounds"]
        .as_array()
        .expect("inbounds")
        .iter()
        .find(|item| item["protocol"] == "tun")
        .expect("xray tun inbound");
    assert_eq!(xray_tun["settings"]["name"], "utun11");
    assert_eq!(xray_tun["sniffing"]["enabled"], true);
    assert_eq!(xray_tun["sniffing"]["destOverride"][1], "tls");
}

#[test]
fn rule_resource_limits_are_checked_before_payload_parsing() {
    let rules: Vec<String> = (0..MAX_RULES + 1)
        .map(|_| "DOMAIN-REGEX,[,DIRECT".to_string())
        .collect();
    let error = normalize_rules(&rules).expect_err("规则数量上限");
    assert!(error.message.contains("规则数量超过上限"));

    let dns = vec!["bad..host".to_string(); MAX_DNS_SERVERS + 1];
    let error = normalize_dns_servers(&dns).expect_err("DNS 数量上限");
    assert!(error.message.contains("DNS 上游最多"));
}
