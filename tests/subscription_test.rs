use base64::Engine;
use serde_json::json;

use vpn_cc::config::public_proxy;
use vpn_cc::redact::redact;
use vpn_cc::subscription::parse_subscription;

fn encode(value: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(value.as_bytes())
}

#[test]
fn parses_yaml_subscription_and_skips_invalid() {
    let content = r#"
proxies:
  - name: "香港 01"
    type: vless
    server: hk.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    sni: hk.example.com
    tls: true
    network: ws
    ws-opts:
      path: /ws
  - name: "坏节点"
    type: ss
    server: bad.example.com
    port: 99999
  - name: "香港 01"
    type: trojan
    server: hk2.example.com
    port: "443"
    password: secret
"#;
    let result = parse_subscription(content).expect("解析 YAML");
    assert_eq!(result.source_type, "yaml");
    assert_eq!(result.proxies.len(), 2);
    assert_eq!(result.skipped.len(), 1);
    assert_eq!(result.proxies[0].name, "香港 01");
    assert_eq!(result.proxies[1].name, "香港 01 (2)");
    assert_eq!(
        result.proxies[0]
            .options
            .get("servername")
            .and_then(|value| value.as_str()),
        Some("hk.example.com")
    );
    assert!(!result.proxies[0].options.contains_key("sni"));
}

#[test]
fn parses_share_link_bundle() {
    let vmess = r#"{"v":"2","ps":"VM 节点","add":"vm.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto","net":"ws","host":"cdn.example.com","path":"/vm","tls":"tls"}"#;
    let lines = [
        "vless://11111111-2222-3333-4444-555555555555@vl.example.com:443?security=reality&sni=www.example.com&pbk=abcdef&sid=12ab&type=grpc&serviceName=svc&packetEncoding=packetaddr#VL%20节点".to_string(),
        "trojan://pass%40word@tr.example.com:443?sni=tr.example.com&type=ws&path=%2Ftr#Trojan".to_string(),
        "ss://YWVzLTEyOC1nY206cGFzcw@ss.example.com:8388#SS".to_string(),
        "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@old.example.com:8388#Legacy".to_string(),
        "hysteria2://auth@hy.example.com:443?sni=hy.example.com&insecure=1#HY2".to_string(),
        format!("vmess://{}", encode(vmess)),
        "wireguard://x@y:1#W".to_string(),
    ];
    let bundle = encode(&lines.join("\n"));
    let result = parse_subscription(&bundle).expect("解析 Base64 订阅");
    assert_eq!(result.source_type, "links");
    assert_eq!(result.proxies.len(), 6);
    assert_eq!(result.skipped.len(), 1);

    let vless = &result.proxies[0];
    assert_eq!(vless.name, "VL 节点");
    assert_eq!(vless.kind, "vless");
    assert_eq!(
        vless
            .options
            .get("servername")
            .and_then(|value| value.as_str()),
        Some("www.example.com")
    );
    assert_eq!(
        vless.options.get("tls").and_then(|value| value.as_bool()),
        Some(true)
    );
    assert_eq!(
        vless
            .options
            .get("client-fingerprint")
            .and_then(|value| value.as_str()),
        Some("chrome")
    );
    assert_eq!(
        vless
            .options
            .get("reality-opts")
            .and_then(|value| value.get("public-key"))
            .and_then(|value| value.as_str()),
        Some("abcdef")
    );
    assert_eq!(vless.network(), "grpc");
    assert_eq!(
        vless
            .options
            .get("packet-encoding")
            .and_then(|value| value.as_str()),
        Some("packetaddr")
    );

    let trojan = &result.proxies[1];
    assert_eq!(
        trojan
            .options
            .get("password")
            .and_then(|value| value.as_str()),
        Some("pass@word")
    );
    assert_eq!(
        trojan
            .options
            .get("ws-opts")
            .and_then(|value| value.get("path"))
            .and_then(|value| value.as_str()),
        Some("/tr")
    );

    let ss = &result.proxies[2];
    assert_eq!(
        ss.options.get("cipher").and_then(|value| value.as_str()),
        Some("aes-128-gcm")
    );
    assert_eq!(
        ss.options.get("password").and_then(|value| value.as_str()),
        Some("pass")
    );
    let legacy = &result.proxies[3];
    assert_eq!(
        legacy
            .options
            .get("cipher")
            .and_then(|value| value.as_str()),
        Some("aes-256-gcm")
    );

    let hy2 = &result.proxies[4];
    assert_eq!(hy2.kind, "hysteria2");
    assert_eq!(
        hy2.options
            .get("skip-cert-verify")
            .and_then(|value| value.as_bool()),
        Some(true)
    );

    let vm = &result.proxies[5];
    assert_eq!(vm.name, "VM 节点");
    assert_eq!(vm.network(), "ws");
    assert_eq!(
        vm.options
            .get("ws-opts")
            .and_then(|value| value.get("headers"))
            .and_then(|value| value.get("Host"))
            .and_then(|value| value.as_str()),
        Some("cdn.example.com")
    );
}

#[test]
fn public_node_and_log_redaction_hide_secrets() {
    let result =
        parse_subscription("trojan://secret-password@tr.example.com:443#Node").expect("解析");
    let node = public_proxy(&result.proxies[0], "");
    let serialized = serde_json::to_string(&node).expect("序列化");
    assert!(!serialized.contains("secret-password"));
    assert!(!serialized.contains("password"));

    let text = redact("trojan://secret-password@tr.example.com:443 token=abc123 Bearer xyz.abc");
    assert!(!text.contains("secret-password"));
    assert!(!text.contains("abc123"));
    assert!(!text.contains("xyz.abc"));
    assert!(
        redact("ss://YWVzLTEyOC1nY206cGFzcw@ss.example.com:8388#SS").contains("[代理链接已隐藏]")
    );
}

#[test]
fn rejects_invalid_subscriptions() {
    assert!(parse_subscription("").is_err());
    assert!(parse_subscription("hello world").is_err());
    assert!(parse_subscription("wireguard://x@y:1#W").is_err());
}

#[test]
fn reserved_names_and_large_numeric_fields_are_handled() {
    let content = r#"
proxies:
  - {name: DIRECT, type: vless, server: a.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555}
  - {name: direct, type: vless, server: b.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555}
  - {name: PROXY, type: vless, server: c.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555}
  - {name: bad, type: vless, server: d.example.com, port: 18446744073709551615, uuid: 11111111-2222-3333-4444-555555555555}
  - {name: bad, type: vmess, server: e.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, alterId: 4294967296}
  - {name: "bad,name", type: vless, server: f.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555}
"#;
    let result = parse_subscription(content).expect("解析边界订阅");
    let names: Vec<&str> = result
        .proxies
        .iter()
        .map(|proxy| proxy.name.as_str())
        .collect();
    assert_eq!(names, vec!["DIRECT (2)", "direct (3)", "PROXY (2)"]);
    assert_eq!(result.skipped.len(), 3);
    assert!(result
        .skipped
        .iter()
        .all(|item| item.reason.contains("端口")
            || item.reason.contains("alterId")
            || item.reason.contains("名称")));
}

#[test]
fn skips_nodes_with_invalid_uuid_in_yaml_and_links() {
    let content = r#"
proxies:
  - {name: bad-vmess, type: vmess, server: a.example.com, port: 443, uuid: not-a-uuid}
  - {name: bad-vless, type: vless, server: b.example.com, port: 443, uuid: 1234}
  - {name: good, type: vless, server: c.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555}
"#;
    let result = parse_subscription(content).expect("解析 YAML");
    assert_eq!(result.proxies.len(), 1);
    assert_eq!(result.proxies[0].name, "good");
    assert_eq!(result.skipped.len(), 2);
    assert!(result
        .skipped
        .iter()
        .all(|item| item.reason.contains("UUID")));

    let bad_vmess = r#"{"ps":"bad-vm","add":"vm.example.com","port":"443","id":"not-a-uuid"}"#;
    let lines = [
        format!("vmess://{}", encode(bad_vmess)),
        "vless://bad-uuid@vl.example.com:443?security=tls#bad-vl".to_string(),
        "trojan://pass@tr.example.com:443#good".to_string(),
    ];
    let result = parse_subscription(&encode(&lines.join("\n"))).expect("解析链接订阅");
    assert_eq!(result.proxies.len(), 1);
    assert_eq!(result.proxies[0].name, "good");
    assert_eq!(result.skipped.len(), 2);
    assert!(result
        .skipped
        .iter()
        .all(|item| item.reason.contains("UUID")));
}

#[test]
fn yaml_network_is_whitelisted_and_normalized() {
    let content = r#"
proxies:
  - {name: ws, type: vless, server: a.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, network: WS}
  - {name: grpc, type: vless, server: b.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, network: grpc}
  - {name: quic, type: vless, server: c.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, network: quic}
  - {name: kcp, type: vless, server: d.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, network: kcp}
  - {name: bad-type, type: vless, server: e.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, network: 123}
"#;
    let result = parse_subscription(content).expect("解析 YAML");
    let names: Vec<&str> = result
        .proxies
        .iter()
        .map(|proxy| proxy.name.as_str())
        .collect();
    assert_eq!(names, vec!["ws", "grpc"]);
    assert_eq!(result.proxies[0].network(), "ws");
    assert_eq!(result.proxies[1].network(), "grpc");
    assert_eq!(result.skipped.len(), 3);
    assert!(result
        .skipped
        .iter()
        .all(|item| item.reason.contains("传输") || item.reason.contains("network")));
}

#[test]
fn wireguard_requires_keys_and_address_and_protocol_fields_are_checked() {
    let content = r#"
proxies:
  - {name: good-wg, type: wireguard, server: wg.example.com, port: 51820, private-key: priv, public-key: pub, address: 10.0.0.2/32}
  - {name: good-wg-ip, type: wireguard, server: wg2.example.com, port: 51820, private-key: priv, public-key: pub, ip: 10.0.0.3/32}
  - {name: wg-no-private, type: wireguard, server: wg.example.com, port: 51820, public-key: pub, address: 10.0.0.2/32}
  - {name: wg-no-public, type: wireguard, server: wg.example.com, port: 51820, private-key: priv, address: 10.0.0.2/32}
  - {name: wg-no-address, type: wireguard, server: wg.example.com, port: 51820, private-key: priv, public-key: pub}
  - {name: good-vless, type: vless, server: v.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555}
  - {name: bad-ss, type: ss, server: s.example.com, port: 443, password: pw}
  - {name: bad-ss-pw, type: ss, server: s2.example.com, port: 443, cipher: aes-128-gcm}
  - {name: bad-trojan, type: trojan, server: t.example.com, port: 443}
  - {name: bad-hy2, type: hysteria2, server: h.example.com, port: 443}
  - {name: bad-snell, type: snell, server: n.example.com, port: 443, cipher: aes-128-gcm}
  - {name: bad-tuic, type: tuic, server: u.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555}
  - {name: bad-anytls, type: anytls, server: a.example.com, port: 443}
  - {name: bad-reality, type: vless, server: r.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, reality-opts: {public-key: ""}}
"#;
    let result = parse_subscription(content).expect("解析 YAML");
    let names: Vec<&str> = result
        .proxies
        .iter()
        .map(|proxy| proxy.name.as_str())
        .collect();
    assert_eq!(names, vec!["good-wg", "good-wg-ip", "good-vless"]);
    assert_eq!(result.skipped.len(), 11);
    assert!(result
        .skipped
        .iter()
        .any(|item| item.reason.contains("private-key")));
    assert!(result
        .skipped
        .iter()
        .any(|item| item.reason.contains("public-key")));
    assert!(result
        .skipped
        .iter()
        .any(|item| item.reason.contains("address")));
    assert!(result
        .skipped
        .iter()
        .any(|item| item.reason.contains("cipher")));
    assert!(result
        .skipped
        .iter()
        .any(|item| item.reason.contains("password")));
}

#[test]
fn yaml_ws_aliases_fingerprint_and_alpn_are_normalized() {
    let content = r#"
proxies:
  - name: normalized
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: ws
    ws-path: /alias
    ws-headers:
      host: alias.example.com
    fingerprint: firefox
    alpn: h2,http/1.1
"#;
    let proxy = parse_subscription(content)
        .expect("解析归一化节点")
        .proxies
        .remove(0);
    assert_eq!(proxy.options["ws-opts"]["path"], "/alias");
    assert_eq!(
        proxy.options["ws-opts"]["headers"]["Host"],
        "alias.example.com"
    );
    assert_eq!(proxy.options["client-fingerprint"], "firefox");
    assert!(!proxy.options.contains_key("fingerprint"));
    assert!(!proxy.options.contains_key("ws-path"));
    assert!(!proxy.options.contains_key("ws-headers"));
    assert_eq!(proxy.options["alpn"], "h2,http/1.1");
}

#[test]
fn explicit_ws_and_fingerprint_fields_take_priority_over_aliases() {
    let content = r#"
proxies:
  - name: priority
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    ws-opts:
      path: /explicit
      headers:
        Host: explicit.example.com
    ws-path: /alias
    ws-headers:
      host: alias.example.com
    client-fingerprint: chrome
    fingerprint: firefox
"#;
    let proxy = parse_subscription(content)
        .expect("解析优先级节点")
        .proxies
        .remove(0);
    assert_eq!(proxy.options["ws-opts"]["path"], "/explicit");
    assert_eq!(
        proxy.options["ws-opts"]["headers"]["Host"],
        "explicit.example.com"
    );
    assert_eq!(
        proxy.options["ws-opts"]["headers"]
            .as_object()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(proxy.options["client-fingerprint"], "chrome");
}

#[test]
fn yaml_rejects_malformed_ws_alpn_and_fingerprint_structures() {
    for fields in [
        "ws-opts: nope",
        "ws-opts: {path: 123}",
        "ws-opts: {headers: nope}",
        "ws-path: 123",
        "ws-headers: [host]",
        "alpn: [h2, 123]",
        "alpn: []",
        "fingerprint: 123",
    ] {
        let content = format!(
            "proxies:\n  - name: bad\n    type: vless\n    server: example.com\n    port: 443\n    uuid: 11111111-2222-3333-4444-555555555555\n    {fields}\n"
        );
        assert!(parse_subscription(&content).is_err(), "应拒绝：{fields}");
    }
}

#[test]
fn vmess_json_preserves_tls_extensions_and_reality() {
    let payload = serde_json::json!({
        "v": "2",
        "ps": "secure",
        "add": "example.com",
        "port": "443",
        "id": "11111111-2222-3333-4444-555555555555",
        "net": "ws",
        "tls": "reality",
        "sni": "cdn.example.com",
        "alpn": ["h2", "http/1.1"],
        "fp": "chrome",
        "allowInsecure": 1,
        "pbk": "public-key",
        "sid": "abcd"
    });
    let link = format!("vmess://{}", encode(&payload.to_string()));
    let proxy = parse_subscription(&link)
        .expect("解析 VMess TLS 扩展")
        .proxies
        .remove(0);
    assert_eq!(proxy.options["alpn"], json!(["h2", "http/1.1"]));
    assert_eq!(proxy.options["client-fingerprint"], "chrome");
    assert_eq!(proxy.options["skip-cert-verify"], true);
    assert_eq!(proxy.options["reality-opts"]["public-key"], "public-key");
    assert_eq!(proxy.options["reality-opts"]["short-id"], "abcd");

    let mut payload = payload;
    payload["tls"] = serde_json::json!("tls");
    payload["alpn"] = serde_json::json!("h2,http/1.1");
    payload["insecure"] = serde_json::json!("true");
    payload
        .as_object_mut()
        .expect("JSON 对象")
        .remove("allowInsecure");
    let link = format!("vmess://{}", encode(&payload.to_string()));
    let proxy = parse_subscription(&link)
        .expect("解析 VMess 字符串 ALPN")
        .proxies
        .remove(0);
    assert_eq!(proxy.options["alpn"], "h2,http/1.1");
    assert_eq!(proxy.options["skip-cert-verify"], true);

    payload["security"] = serde_json::json!("reality");
    payload.as_object_mut().expect("JSON 对象").remove("tls");
    let link = format!("vmess://{}", encode(&payload.to_string()));
    let proxy = parse_subscription(&link)
        .expect("解析 VMess security 字段")
        .proxies
        .remove(0);
    assert_eq!(proxy.options["reality-opts"]["public-key"], "public-key");
}

#[test]
fn base64_yaml_is_retried_before_link_parsing() {
    let yaml = r#"
proxies:
  - {name: base64-yaml, type: trojan, server: example.com, port: 443, password: secret}
"#;
    let result = parse_subscription(&encode(yaml)).expect("解析 Base64 YAML");
    assert_eq!(result.source_type, "yaml");
    assert_eq!(result.proxies[0].name, "base64-yaml");
}

#[test]
fn server_validation_rejects_urls_and_host_port_but_keeps_ipv6_and_idn() {
    let content = r#"
proxies:
  - {name: url, type: trojan, server: "http://example.com", port: 443, password: secret}
  - {name: host-port, type: trojan, server: example.com:443, port: 443, password: secret}
  - {name: ipv6, type: trojan, server: "2001:4860:4860::8888", port: 443, password: secret}
  - {name: idn, type: trojan, server: "例子.测试", port: 443, password: secret}
  - {name: nat64-private, type: trojan, server: "64:ff9b::a00:1", port: 443, password: secret}
"#;
    let result = parse_subscription(content).expect("解析服务器边界");
    assert_eq!(
        result
            .proxies
            .iter()
            .map(|proxy| proxy.name.as_str())
            .collect::<Vec<_>>(),
        vec!["ipv6", "idn", "nat64-private"]
    );
    assert_eq!(result.skipped.len(), 2);
}

#[test]
fn yaml_syntax_errors_keep_details_and_terminal_controls_are_removed() {
    let error = parse_subscription("proxies:\n  - name: \"\u{1b}]0;evil").expect_err("YAML 错误");
    assert!(error.message.contains("YAML 解析失败"));
    assert!(!error.message.contains('\u{1b}'));

    let content = format!(
        "trojan://pass@example.com:443#good\n\u{1b}]0;{}://bad",
        "x".repeat(400)
    );
    let result = parse_subscription(&content).expect("解析含控制字符订阅");
    assert_eq!(result.proxies.len(), 1);
    assert_eq!(result.skipped.len(), 1);
    assert!(!result.skipped[0].reason.contains('\u{1b}'));
    assert!(result.skipped[0].reason.chars().count() <= 256);
}

#[test]
fn unique_names_shortens_base_for_multi_digit_suffixes() {
    let mut proxies: Vec<vpn_cc::config::Proxy> = (0..10)
        .map(|_| vpn_cc::config::Proxy {
            name: "长".repeat(200),
            kind: "trojan".to_string(),
            server: "example.com".to_string(),
            port: 443,
            options: std::collections::BTreeMap::new(),
        })
        .collect();
    vpn_cc::subscription::unique_names(&mut proxies);
    let names: Vec<&str> = proxies.iter().map(|proxy| proxy.name.as_str()).collect();
    assert_eq!(names.len(), 10);
    assert!(names.iter().all(|name| name.chars().count() <= 128));
    assert_eq!(
        names
            .iter()
            .map(|name| name.to_ascii_lowercase())
            .collect::<std::collections::HashSet<_>>()
            .len(),
        10
    );
    assert!(names[9].ends_with(" (10)"));
}

#[test]
fn subscription_size_node_and_skipped_limits_bound_results() {
    let oversized = "x".repeat(vpn_cc::subscription::MAX_SUBSCRIPTION_BYTES + 1);
    assert!(parse_subscription(&oversized).is_err());

    let mut lines = vec!["trojan://pass@example.com:443#good".to_string()];
    lines.extend(std::iter::repeat_n("invalid://node".to_string(), 2100));
    let result = parse_subscription(&lines.join("\n")).expect("解析限量订阅");
    assert_eq!(result.proxies.len(), 1);
    assert!(result.skipped.len() <= vpn_cc::subscription::MAX_SKIPPED_NODES);
    assert!(result.skipped.last().unwrap().reason.contains("上限"));
}

#[test]
fn uuid_whitespace_is_trimmed_and_written_back() {
    let content = r#"
proxies:
  - {name: yaml, type: vless, server: a.example.com, port: 443, uuid: " 11111111-2222-3333-4444-555555555555 "}
"#;
    let proxy = parse_subscription(content)
        .expect("解析带空白 UUID")
        .proxies
        .remove(0);
    assert_eq!(
        proxy.options["uuid"],
        "11111111-2222-3333-4444-555555555555"
    );

    let link = "vless://%2011111111-2222-3333-4444-555555555555%20@vl.example.com:443#trimmed";
    let proxy = parse_subscription(link)
        .expect("解析链接带空白 UUID")
        .proxies
        .remove(0);
    assert_eq!(
        proxy.options["uuid"],
        "11111111-2222-3333-4444-555555555555"
    );
}

#[test]
fn websocket_link_headers_preserve_custom_fields() {
    let link = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=ws&path=%2Fws&headers=%7B%22Host%22%3A%22cdn.example.com%22%2C%22User-Agent%22%3A%22vpn-cc%22%7D#ws";
    let proxy = parse_subscription(link)
        .expect("解析 WebSocket headers")
        .proxies
        .remove(0);
    assert_eq!(
        proxy.options["ws-opts"]["headers"],
        json!({"Host": "cdn.example.com", "User-Agent": "vpn-cc"})
    );
}
