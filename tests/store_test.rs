use std::fs;

use vpn_cc::config::ProxyMode;
use vpn_cc::store::{Store, SETTINGS_VERSION};
use vpn_cc::subscription::parse_subscription;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("vpn-cc-test-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("创建临时目录");
    dir
}

#[test]
fn defaults_and_persistence_round_trip() {
    let dir = temp_dir("store");
    let mut store = Store::load(None, Some(&dir)).expect("加载默认设置");
    assert_eq!(store.settings().mixed_port, 7890);
    assert_eq!(store.settings().proxy_mode, ProxyMode::Global);
    assert_eq!(
        store.settings().refresh_minutes,
        30,
        "默认刷新周期应为 30 分钟"
    );
    assert_eq!(store.settings().rules.len(), 20);
    assert!(!store.settings().block_ads);
    assert!(!store.settings().ipv6);
    assert!(store.settings().dns.enabled);

    let result = parse_subscription(
        "trojan://pass@tr.example.com:443#NodeA\ntrojan://pass@tr2.example.com:443#NodeB",
    )
    .expect("解析订阅");
    store
        .set_subscription("https://example.com/sub?token=secret", &result)
        .expect("保存订阅");
    store.set_selected_node("NodeB").expect("切换节点");
    store.set_proxy_mode(ProxyMode::Rule).expect("切换模式");
    store.set_lan_share(true).expect("开启局域网共享");
    store
        .set_rules(&["domain-suffix,example.com,proxy".to_string()])
        .expect("保存规则");

    let summary = store.summary();
    assert_eq!(summary.origin.as_deref(), Some("https://example.com"));
    let reloaded = Store::load(None, Some(&dir)).expect("重新加载");
    assert_eq!(reloaded.settings().selected_node, "NodeB");
    assert_eq!(reloaded.settings().proxy_mode, ProxyMode::Rule);
    assert!(reloaded.settings().lan_share);
    assert_eq!(
        reloaded.settings().rules,
        vec!["DOMAIN-SUFFIX,example.com,PROXY", "MATCH,PROXY"]
    );
    assert_eq!(reloaded.settings().proxies.len(), 2);
    assert!(dir.join("settings.json").is_file());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn future_version_normalizes_in_memory_without_persisting_migrations() {
    let dir = temp_dir("future-version");
    let original = serde_json::json!({
        "version": SETTINGS_VERSION + 1,
        "mirrors": vpn_cc::install::legacy_mirrors(),
        "mixedPort": 12345,
    });
    let body = serde_json::to_vec_pretty(&original).unwrap();
    fs::write(dir.join("settings.json"), &body).unwrap();
    let mut store = Store::load(None, Some(&dir)).expect("读取高版本设置");
    assert_eq!(store.settings().version, SETTINGS_VERSION + 1);
    assert_eq!(store.settings().mixed_port, 12345);
    assert_eq!(store.settings().mirrors, vpn_cc::install::default_mirrors());
    assert!(store
        .take_warning()
        .is_some_and(|warning| warning.contains("高于")));
    assert_eq!(fs::read(dir.join("settings.json")).unwrap(), body);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn core_kind_change_rejects_unsupported_rule_types_without_dropping_them() {
    let dir = temp_dir("store-core-rule-type");
    let mut store = Store::in_directory(&dir).expect("加载设置");
    store
        .set_rules(&["DOMAIN-WILDCARD,*.example.com,PROXY".to_string()])
        .expect("Mihomo 支持通配域名规则");
    let before = store.settings().rules.clone();
    let error = store
        .set_core_kind(vpn_cc::core::CoreKind::Xray)
        .expect_err("Xray 不支持 DOMAIN-WILDCARD");
    assert!(error.message.contains("DOMAIN-WILDCARD"));
    assert_eq!(store.settings().rules, before);
    assert_eq!(store.settings().core_type, vpn_cc::core::CoreKind::Mihomo);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn migrates_legacy_settings_and_rejects_corrupt_file() {
    let root = temp_dir("legacy-root");
    let external = temp_dir("legacy-external");
    fs::create_dir_all(root.join("data")).expect("创建旧目录");
    fs::write(
        root.join("data").join("settings.json"),
        r#"{"subscriptionUrl":"https://example.com/sub","proxies":[],"rules":["MATCH,PROXY"]}"#,
    )
    .expect("写入旧设置");
    let store = Store::load(Some(&root), Some(&external)).expect("迁移旧设置");
    assert_eq!(store.settings().subscription_url, "https://example.com/sub");
    assert_eq!(store.settings().rules, vec!["MATCH,PROXY"]);
    assert!(external.join("settings.json").is_file());

    let corrupt = temp_dir("corrupt");
    fs::write(corrupt.join("settings.json"), "{not json").expect("写入损坏设置");
    let mut recovered = Store::load(None, Some(&corrupt)).expect("损坏设置应回退默认值");
    assert!(recovered.take_warning().is_some(), "应返回损坏恢复告警");
    assert_eq!(recovered.settings().mixed_port, 7890);
    assert!(
        fs::read_dir(&corrupt)
            .expect("读取目录")
            .filter_map(|entry| entry.ok())
            .any(|entry| entry.file_name().to_string_lossy().contains(".corrupt-")),
        "损坏设置应隔离保留"
    );

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&external);
    let _ = fs::remove_dir_all(&corrupt);
}

#[test]
fn subscription_profile_rules_survive_edit_and_reset() {
    let dir = temp_dir("profile-rules");
    let mut store = Store::in_directory(&dir).expect("open store");
    let yaml = r#"
proxies:
  - name: A
    type: trojan
    server: example.com
    port: 443
    password: pass
proxy-groups:
  - name: Group
    type: select
    proxies: [A, DIRECT]
rules:
  - DOMAIN-SUFFIX,openai.com,Group
  - MATCH,Group
"#;
    let result = parse_subscription(yaml).expect("parse profile");
    store
        .set_subscription("https://example.com/sub", &result)
        .expect("save subscription");
    assert!(store.settings().profile_yaml.is_some());
    assert_eq!(
        store.settings().rules,
        vec![
            "DOMAIN-SUFFIX,openai.com,Group".to_string(),
            "MATCH,Group".to_string()
        ]
    );
    store
        .set_rules(&["DOMAIN,example.com,DIRECT".to_string()])
        .expect("edit rules");
    assert!(store.settings().rules_override);
    store.reset_rules().expect("reset rules");
    assert!(!store.settings().rules_override);
    assert_eq!(
        store.settings().rules,
        vec![
            "DOMAIN-SUFFIX,openai.com,Group".to_string(),
            "MATCH,Group".to_string()
        ]
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn migrates_legacy_refresh_minutes_default() {
    let dir_old_default = temp_dir("refresh-v1-60");
    fs::write(
        dir_old_default.join("settings.json"),
        r#"{"version":1,"refreshMinutes":60}"#,
    )
    .expect("写入旧版本设置");
    let store = Store::load(None, Some(&dir_old_default)).expect("加载旧版本设置");
    assert_eq!(
        store.settings().refresh_minutes,
        30,
        "v1 的默认 60 分钟应迁移为新的默认 30 分钟"
    );
    assert_eq!(store.settings().version, 2, "迁移后应写入新版本号");
    let persisted = fs::read_to_string(dir_old_default.join("settings.json")).expect("读回设置");
    assert!(
        persisted.contains("\"refreshMinutes\": 30") || persisted.contains("\"refreshMinutes\":30"),
        "迁移结果应落盘：{persisted}"
    );
    let reloaded = Store::load(None, Some(&dir_old_default)).expect("重新加载");
    assert_eq!(reloaded.settings().refresh_minutes, 30);

    let dir_custom = temp_dir("refresh-v1-15");
    fs::write(
        dir_custom.join("settings.json"),
        r#"{"version":1,"refreshMinutes":15}"#,
    )
    .expect("写入旧版本设置");
    let custom = Store::load(None, Some(&dir_custom)).expect("加载旧版本设置");
    assert_eq!(
        custom.settings().refresh_minutes,
        15,
        "用户已选的非默认值不应被迁移覆盖"
    );

    let _ = fs::remove_dir_all(&dir_old_default);
    let _ = fs::remove_dir_all(&dir_custom);
}
