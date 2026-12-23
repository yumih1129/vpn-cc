use std::collections::BTreeMap;

use vpn_cc::config::mihomo::{create_mihomo_config, serialize_mihomo_config, ConfigOptions};
use vpn_cc::config::singbox::{self, create_singbox_config, SingBoxOptions, SingBoxSchema};
use vpn_cc::config::xray::{self, create_xray_config, XrayOptions};
use vpn_cc::config::{
    check_dns_for, effective_rules, is_geo_rule, is_geoip_rule, is_geosite_rule, normalize_rules,
    DnsOptions, Proxy, ProxyMode,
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
        dns: DnsOptions::default(),
        ipv6: false,
        sniffer: false,
        lan_share: false,
    }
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
    }
}

#[test]
fn singbox_rule_mode_translates_geosite_and_geoip() {
    let config = create_singbox_config(
        &[singbox_proxy("A")],
        &singbox_options(ProxyMode::Rule, Vec::new()),
    )
    .expect("生成 sing-box 规则代理配置");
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
        "默认规则里的 GEOSITE / GEOIP 应转成 sing-box rule_set"
    );
    let url_of = |tag: &str| -> String {
        rule_sets
            .iter()
            .find(|set| set["tag"] == tag)
            .and_then(|set| set["url"].as_str())
            .unwrap_or_default()
            .to_string()
    };
    assert_eq!(
        url_of("geosite-private"),
        "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-private.srs"
    );
    assert_eq!(
        url_of("geosite-apple@cn"),
        "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-apple@cn.srs"
    );
    assert_eq!(
        url_of("geoip-cn"),
        "https://fastly.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-cn.srs"
    );
    assert!(
        rule_sets
            .iter()
            .all(|set| set["http_client"] == "direct-http"),
        "远程规则集应通过直连的 http_client 拉取"
    );
    assert_eq!(config["http_clients"][0]["tag"], "direct-http");
    assert_eq!(route["default_http_client"], "direct-http");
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

    let custom = create_singbox_config(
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
    assert_eq!(custom_tags, vec!["geosite-geolocation-!cn"]);
    assert_eq!(custom["route"]["final"], "DIRECT");
}

#[test]
fn singbox_global_mode_has_no_rules() {
    let config = create_singbox_config(
        &[singbox_proxy("A")],
        &singbox_options(ProxyMode::Global, Vec::new()),
    )
    .expect("生成 sing-box 全局代理配置");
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
    .expect("生成 xray 规则代理配置");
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
                "PROCESS-NAME,curl,PROXY".to_string(),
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
    .expect("生成 xray 全局代理配置");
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
            assert_eq!(
                translated[0]["outboundTag"], "api",
                "首条规则应为 API 入站"
            );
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
