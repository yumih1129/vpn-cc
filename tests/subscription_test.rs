use base64::Engine;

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
        "vless://11111111-2222-3333-4444-555555555555@vl.example.com:443?security=reality&sni=www.example.com&pbk=abcdef&sid=12ab&type=grpc&serviceName=svc#VL%20节点".to_string(),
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
        vless.options.get("servername").and_then(|value| value.as_str()),
        Some("www.example.com")
    );
    assert_eq!(
        vless.options.get("tls").and_then(|value| value.as_bool()),
        Some(true)
    );
    assert_eq!(
        vless.options.get("client-fingerprint").and_then(|value| value.as_str()),
        Some("chrome")
    );
    assert_eq!(
        vless.options
            .get("reality-opts")
            .and_then(|value| value.get("public-key"))
            .and_then(|value| value.as_str()),
        Some("abcdef")
    );
    assert_eq!(vless.network(), "grpc");

    let trojan = &result.proxies[1];
    assert_eq!(
        trojan.options.get("password").and_then(|value| value.as_str()),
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
        legacy.options.get("cipher").and_then(|value| value.as_str()),
        Some("aes-256-gcm")
    );

    let hy2 = &result.proxies[4];
    assert_eq!(hy2.kind, "hysteria2");
    assert_eq!(
        hy2.options.get("skip-cert-verify").and_then(|value| value.as_bool()),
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
    assert!(redact("ss://YWVzLTEyOC1nY206cGFzcw@ss.example.com:8388#SS")
        .contains("[代理链接已隐藏]"));
}

#[test]
fn rejects_invalid_subscriptions() {
    assert!(parse_subscription("").is_err());
    assert!(parse_subscription("hello world").is_err());
    assert!(parse_subscription("wireguard://x@y:1#W").is_err());
}
