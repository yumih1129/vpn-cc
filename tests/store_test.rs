use std::fs;

use vpn_cc::config::ProxyMode;
use vpn_cc::core::CoreKind;
use vpn_cc::store::{
    next_refresh_at_for_hours_from, subscription_config_fingerprint,
    subscription_refresh_hours_label, Settings, Store, SETTINGS_VERSION,
    SUBSCRIPTION_REFRESH_DAILY_AT, SUBSCRIPTION_REFRESH_HOUR_OPTIONS,
};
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
        15,
        "默认延迟检测周期应为 15 分钟"
    );
    assert_eq!(
        store.settings().subscription_refresh_hours,
        0,
        "默认订阅更新应关闭"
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
fn health_check_url_persists_and_rejects_invalid_values() {
    let dir = temp_dir("store-health-url");
    let mut store = Store::in_directory(&dir).expect("加载设置");
    assert_eq!(
        store.settings().health_check_url,
        vpn_cc::config::DEFAULT_HEALTH_CHECK_URL
    );
    assert!(store.set_health_check_url("ftp://example.com/health").is_err());
    assert!(store.set_health_check_url("not-a-url").is_err());
    let normalized = store
        .set_health_check_url("  https://example.com/health  ")
        .expect("保存健康检查地址");
    assert_eq!(normalized, "https://example.com/health");
    let reloaded = Store::in_directory(&dir).expect("重新加载设置");
    assert_eq!(
        reloaded.settings().health_check_url,
        "https://example.com/health"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn backup_node_persists_and_clears_when_removed() {
    let dir = temp_dir("store-backup");
    let mut store = Store::in_directory(&dir).expect("加载设置");
    let both = parse_subscription(
        "trojan://pass@a.example.com:443#NodeA\ntrojan://pass@b.example.com:443#NodeB",
    )
    .expect("解析订阅");
    store
        .set_subscription("https://example.com/sub", &both)
        .expect("保存订阅");
    store.set_selected_node("NodeA").expect("设置默认节点");
    store.set_backup_node("NodeB").expect("设置备用节点");
    assert_eq!(store.settings().backup_node, "NodeB");
    let reloaded = Store::load(None, Some(&dir)).expect("重新加载");
    assert_eq!(reloaded.settings().backup_node, "NodeB");
    let error = store.set_backup_node("NodeA").expect_err("默认节点不能设为备用");
    assert!(error.message.contains("默认节点"));
    store
        .set_node_roles("NodeB", "NodeA")
        .expect("默认与备用互换");
    assert_eq!(store.settings().selected_node, "NodeB");
    assert_eq!(store.settings().backup_node, "NodeA");
    let only_b =
        parse_subscription("trojan://pass@b.example.com:443#NodeB").expect("解析新订阅");
    assert!(store
        .refresh_subscription_if_current("https://example.com/sub", &only_b)
        .expect("刷新订阅"));
    assert_eq!(store.settings().backup_node, "");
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
        15,
        "v1 的默认 60 分钟应迁移为新的默认 15 分钟"
    );
    assert_eq!(store.settings().version, 2, "迁移后应写入新版本号");
    let persisted = fs::read_to_string(dir_old_default.join("settings.json")).expect("读回设置");
    assert!(
        persisted.contains("\"refreshMinutes\": 15") || persisted.contains("\"refreshMinutes\":15"),
        "迁移结果应落盘：{persisted}"
    );
    let reloaded = Store::load(None, Some(&dir_old_default)).expect("重新加载");
    assert_eq!(reloaded.settings().refresh_minutes, 15);

    let dir_custom = temp_dir("refresh-v1-30");
    fs::write(
        dir_custom.join("settings.json"),
        r#"{"version":1,"refreshMinutes":30}"#,
    )
    .expect("写入旧版本设置");
    let custom = Store::load(None, Some(&dir_custom)).expect("加载旧版本设置");
    assert_eq!(
        custom.settings().refresh_minutes,
        30,
        "用户已选的非默认值不应被迁移覆盖"
    );

    let _ = fs::remove_dir_all(&dir_old_default);
    let _ = fs::remove_dir_all(&dir_custom);
}

#[test]
fn refresh_minutes_accepts_high_frequency_option() {
    let dir = temp_dir("refresh-5");
    let mut store = Store::in_directory(&dir).expect("加载设置");
    store.set_refresh_minutes(5).expect("应支持 5 分钟周期");
    assert_eq!(store.settings().refresh_minutes, 5);
    assert!(store.set_refresh_minutes(10).is_err(), "不支持的周期应报错");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn subscription_schedule_tracks_refresh_cycles_in_runtime_state() {
    let dir = temp_dir("subscription-schedule");
    let mut store = Store::in_directory(&dir).expect("加载设置");
    assert!(store.subscription_next_refresh_at().is_none());
    let parsed =
        parse_subscription("trojan://pass@a.example.com:443#NodeA").expect("解析订阅");
    store
        .set_subscription("https://example.com/sub", &parsed)
        .expect("保存订阅");

    store
        .set_subscription_refresh_hours(6)
        .expect("开启订阅更新");
    let next = store
        .subscription_next_refresh_at()
        .expect("应生成下次刷新时间");
    assert!(chrono::DateTime::parse_from_rfc3339(&next).is_ok());
    let schedule_file = dir.join("runtime").join("subscription-schedule.json");
    assert!(schedule_file.is_file());
    let schedule_body = fs::read_to_string(&schedule_file).expect("读取调度状态");
    assert!(schedule_body.contains("nextRefreshAt"));
    assert!(!schedule_body.contains("\n  "), "调度状态应使用紧凑 JSON");

    let settings_before = fs::read(dir.join("settings.json")).expect("读取设置");
    let saved = "2030-01-02T03:04:05.000+08:00".to_string();
    store
        .set_subscription_next_refresh_at(Some(saved.clone()))
        .expect("更新下次刷新时间");
    assert_eq!(
        store.subscription_next_refresh_at().as_deref(),
        Some(saved.as_str())
    );
    assert_eq!(
        fs::read(dir.join("settings.json")).expect("读取设置"),
        settings_before,
        "更新调度状态不应重写 settings.json"
    );

    fs::write(&schedule_file, r#"{"nextRefreshAt":"invalid"}"#).expect("写入无效调度状态");
    assert!(store.subscription_next_refresh_at().is_none());
    store
        .set_subscription_next_refresh_at(Some(saved.clone()))
        .expect("恢复有效调度状态");
    store
        .set_subscription_refresh_hours(0)
        .expect("关闭订阅更新");
    assert!(store.subscription_next_refresh_at().is_none());
    assert!(!schedule_file.exists(), "关闭订阅更新后应清理调度状态文件");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn refresh_subscription_if_current_cancels_after_switch() {
    let dir = temp_dir("refresh-if-current");
    let mut store = Store::in_directory(&dir).expect("加载设置");
    let first =
        parse_subscription("trojan://pass@a.example.com:443#NodeA").expect("解析订阅A");
    let second =
        parse_subscription("trojan://pass@b.example.com:443#NodeB").expect("解析订阅B");
    store
        .set_subscription("https://example.com/a", &first)
        .expect("保存订阅A");
    assert!(store
        .refresh_subscription_if_current("https://example.com/a", &first)
        .expect("刷新当前订阅"));
    store
        .set_subscription("https://example.com/b", &second)
        .expect("切换到订阅B");
    assert!(!store
        .refresh_subscription_if_current("https://example.com/a", &first)
        .expect("旧订阅刷新应取消"));
    assert_eq!(store.settings().subscription_url, "https://example.com/b");
    assert_eq!(store.settings().proxies[0].name, "NodeB");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn refresh_subscription_if_current_reloads_on_conflict() {
    let dir = temp_dir("refresh-if-current-conflict");
    let mut store = Store::in_directory(&dir).expect("加载设置");
    let first =
        parse_subscription("trojan://pass@a.example.com:443#NodeA").expect("解析订阅A");
    let second =
        parse_subscription("trojan://pass@b.example.com:443#NodeB").expect("解析订阅B");
    store
        .set_subscription("https://example.com/a", &first)
        .expect("保存订阅A");
    let mut external = Store::in_directory(&dir).expect("外部加载设置");
    external
        .set_subscription("https://example.com/b", &second)
        .expect("外部切换订阅B");
    assert!(!store
        .refresh_subscription_if_current("https://example.com/a", &first)
        .expect("冲突后重新读取并取消旧订阅刷新"));
    assert_eq!(store.settings().subscription_url, "https://example.com/b");
    let reloaded = Store::in_directory(&dir).expect("重新加载设置");
    assert_eq!(reloaded.settings().subscription_url, "https://example.com/b");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn migrates_legacy_schedule_from_backup_and_corrupt_recovery() {
    let legacy = "2030-01-02T03:04:05.000+08:00";
    let body = format!(
        r#"{{"version":{SETTINGS_VERSION},"subscriptionUrl":"https://example.com/sub","subscriptionRefreshHours":6,"subscriptionNextRefreshAt":"{legacy}","subscriptions":[{{"id":"sub-1","url":"https://example.com/sub"}}]}}"#
    );

    let missing = temp_dir("legacy-schedule-backup");
    fs::write(missing.join("settings.json.bak"), &body).expect("写入备份");
    let store = Store::load(None, Some(&missing)).expect("从备份恢复");
    assert_eq!(store.subscription_next_refresh_at().as_deref(), Some(legacy));
    let restored = fs::read_to_string(missing.join("settings.json")).expect("读取恢复设置");
    assert!(!restored.contains("subscriptionNextRefreshAt"));
    let _ = fs::remove_dir_all(&missing);

    let corrupt = temp_dir("legacy-schedule-corrupt");
    fs::write(corrupt.join("settings.json.bak"), &body).expect("写入备份");
    fs::write(corrupt.join("settings.json"), "{invalid").expect("写入损坏设置");
    let mut store = Store::load(None, Some(&corrupt)).expect("损坏恢复");
    assert!(store
        .take_warning()
        .is_some_and(|warning| warning.contains("已损坏")));
    assert_eq!(store.subscription_next_refresh_at().as_deref(), Some(legacy));
    let _ = fs::remove_dir_all(&corrupt);
}

#[test]
fn reconciles_schedule_when_missing_or_disabled() {
    let dir = temp_dir("schedule-reconcile");
    let body = format!(
        r#"{{"version":{SETTINGS_VERSION},"subscriptionUrl":"https://example.com/sub","subscriptionRefreshHours":6,"subscriptions":[{{"id":"sub-1","url":"https://example.com/sub","updatedAt":"2030-01-02T03:04:05.000+08:00"}}]}}"#
    );
    fs::write(dir.join("settings.json"), &body).expect("写入设置");
    let mut store = Store::load(None, Some(&dir)).expect("加载设置");
    let next = store
        .subscription_next_refresh_at()
        .expect("缺失调度状态应补算");
    let parsed = chrono::DateTime::parse_from_rfc3339(&next).expect("调度时间格式有效");
    let expected =
        chrono::DateTime::parse_from_rfc3339("2030-01-02T09:04:05.000+08:00").expect("期望时间");
    assert_eq!(parsed.timestamp_millis(), expected.timestamp_millis());

    let schedule_file = dir.join("runtime").join("subscription-schedule.json");
    fs::remove_file(&schedule_file).expect("删除调度状态");
    store = Store::load(None, Some(&dir)).expect("重新加载设置");
    assert!(
        store.subscription_next_refresh_at().is_some(),
        "调度状态缺失时应重新补算"
    );
    store
        .set_subscription_refresh_hours(0)
        .expect("关闭订阅更新");
    assert!(!schedule_file.exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn migrates_legacy_subscription_schedule_to_runtime_state() {
    let dir = temp_dir("legacy-subscription-schedule");
    let legacy = "2030-01-02T03:04:05.000+08:00";
    fs::write(
        dir.join("settings.json"),
        format!(
            r#"{{"version":{SETTINGS_VERSION},"subscriptionUrl":"https://example.com/sub","subscriptionRefreshHours":6,"subscriptionNextRefreshAt":"{legacy}","subscriptions":[{{"id":"sub-1","url":"https://example.com/sub"}}]}}"#
        ),
    )
    .expect("写入旧设置");
    let store = Store::load(None, Some(&dir)).expect("加载旧设置");
    assert_eq!(store.subscription_next_refresh_at().as_deref(), Some(legacy));
    let settings = fs::read_to_string(dir.join("settings.json")).expect("读取设置");
    assert!(!settings.contains("subscriptionNextRefreshAt"));
    let schedule = fs::read_to_string(dir.join("runtime").join("subscription-schedule.json"))
        .expect("读取调度状态");
    assert!(schedule.contains(legacy));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn reload_if_changed_uses_metadata_and_reads_external_updates() {
    let dir = temp_dir("reload-if-changed");
    let mut store = Store::in_directory(&dir).expect("加载设置");
    store.set_selected_node("NodeA").expect("保存节点");
    assert_eq!(store.reload_if_changed().expect("检查变更"), (false, None));

    let mut other = Store::in_directory(&dir).expect("加载另一个实例");
    other.set_selected_node("NodeB").expect("外部保存节点");

    let (changed, warning) = store.reload_if_changed().expect("重新加载");
    assert!(changed);
    assert!(warning.is_none());
    assert_eq!(store.settings().selected_node, "NodeB");
    assert_eq!(store.reload_if_changed().expect("再次检查"), (false, None));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn reload_recomputes_schedule_when_external_refresh_hours_changes() {
    let dir = temp_dir("schedule-external-edit");
    let mut store = Store::in_directory(&dir).expect("加载设置");
    let parsed =
        parse_subscription("trojan://pass@a.example.com:443#NodeA").expect("解析订阅");
    store
        .set_subscription("https://example.com/sub", &parsed)
        .expect("保存订阅");
    store
        .set_subscription_refresh_hours(6)
        .expect("开启订阅更新");
    let updated_at = store
        .settings()
        .subscriptions
        .iter()
        .find(|entry| entry.url == "https://example.com/sub")
        .and_then(|entry| entry.updated_at.clone())
        .expect("订阅更新时间");
    let settings_path = dir.join("settings.json");
    let mut value: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&settings_path).expect("读取设置"))
            .expect("解析设置");
    value["subscriptionRefreshHours"] = serde_json::json!(12);
    fs::write(&settings_path, serde_json::to_vec_pretty(&value).expect("序列化设置"))
        .expect("外部写入设置");
    store.reload().expect("重新加载设置");
    let next = store
        .subscription_next_refresh_at()
        .expect("外部修改周期后应重算调度");
    let actual = chrono::DateTime::parse_from_rfc3339(&next).expect("有效调度时间");
    let expected = chrono::DateTime::parse_from_rfc3339(&updated_at).expect("有效更新时间")
        + chrono::Duration::hours(12);
    assert_eq!(actual.timestamp_millis(), expected.timestamp_millis());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn subscription_fingerprint_uses_effective_runtime_content_per_core() {
    let mut mihomo = Settings::default();
    mihomo.core_type = CoreKind::Mihomo;
    mihomo.profile_yaml = Some("dns:\n  enable: true\nproxies:\n  - name: A\n".to_string());
    let base = subscription_config_fingerprint(&mihomo);
    mihomo.profile_yaml = Some(
        "# comment\ndns:\n  enable: true\nproxies:\n  - name: A\n".to_string(),
    );
    assert_eq!(
        base,
        subscription_config_fingerprint(&mihomo),
        "Mihomo 仅注释或格式变化不应触发重启"
    );
    mihomo.profile_yaml = Some("dns:\n  enable: false\nproxies:\n  - name: A\n".to_string());
    assert_ne!(
        base,
        subscription_config_fingerprint(&mihomo),
        "Mihomo 有效配置变化应触发重启"
    );

    for kind in [CoreKind::Xray, CoreKind::SingBox] {
        let mut settings = Settings::default();
        settings.core_type = kind;
        settings.profile_yaml = Some(
            "proxy-groups:\n  - name: PROXY\n    type: select\n".to_string(),
        );
        let base = subscription_config_fingerprint(&settings);
        settings.profile_yaml = Some(
            "proxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [A, B]\n"
                .to_string(),
        );
        assert_eq!(
            base,
            subscription_config_fingerprint(&settings),
            "{:?} 忽略未被运行配置使用的分组内容变化",
            kind
        );
        settings.profile_yaml = Some(
            "proxy-groups:\n  - name: OTHER\n    type: select\n".to_string(),
        );
        assert_ne!(
            base,
            subscription_config_fingerprint(&settings),
            "{:?} 规则适配依赖的分组名变化应触发重启",
            kind
        );
        settings.profile_yaml = Some(
            "proxy-groups:\n  - name: PROXY\n    type: select\n".to_string(),
        );
        settings.rules = vec!["MATCH,DIRECT".to_string()];
        assert_ne!(
            base,
            subscription_config_fingerprint(&settings),
            "{:?} 有效规则变化应触发重启",
            kind
        );
    }
}

#[test]
fn daily_subscription_refresh_targets_next_local_three_am() {
    use chrono::{Datelike, Local, TimeZone, Timelike};
    let base = Local
        .with_ymd_and_hms(2026, 1, 15, 10, 30, 0)
        .single()
        .expect("本机时间");
    let next = next_refresh_at_for_hours_from(SUBSCRIPTION_REFRESH_DAILY_AT, base)
        .expect("每日刷新应生成下次时间");
    let parsed = chrono::DateTime::parse_from_rfc3339(&next)
        .expect("有效时间格式")
        .with_timezone(&Local);
    assert_eq!(
        parsed.date_naive(),
        chrono::NaiveDate::from_ymd_opt(2026, 1, 16).unwrap()
    );
    assert_eq!(
        (parsed.hour(), parsed.minute(), parsed.second()),
        (3, 0, 0)
    );

    let early = Local
        .with_ymd_and_hms(2026, 1, 15, 2, 30, 0)
        .single()
        .expect("本机时间");
    let same_day = next_refresh_at_for_hours_from(SUBSCRIPTION_REFRESH_DAILY_AT, early)
        .expect("每日刷新应生成下次时间");
    let parsed = chrono::DateTime::parse_from_rfc3339(&same_day)
        .expect("有效时间格式")
        .with_timezone(&Local);
    assert_eq!(
        parsed.date_naive(),
        chrono::NaiveDate::from_ymd_opt(2026, 1, 15).unwrap()
    );
    assert_eq!(
        (parsed.hour(), parsed.minute(), parsed.second()),
        (3, 0, 0)
    );
}

#[test]
fn daily_refresh_missing_schedule_uses_future_local_three_am() {
    use chrono::Timelike;
    let dir = temp_dir("daily-refresh-reconcile");
    let old = "2020-01-01T03:00:00.000+08:00";
    let body = format!(
        r#"{{"version":{SETTINGS_VERSION},"subscriptionRefreshHours":{},"subscriptions":[{{"id":"sub-1","url":"https://example.com/sub","updatedAt":"{old}"}}]}}"#,
        SUBSCRIPTION_REFRESH_DAILY_AT
    );
    fs::write(dir.join("settings.json"), &body).expect("写入设置");
    let store = Store::load(None, Some(&dir)).expect("加载设置");
    let next = store
        .subscription_next_refresh_at()
        .expect("应补算下次每日刷新时间");
    let parsed = chrono::DateTime::parse_from_rfc3339(&next)
        .expect("有效时间格式")
        .with_timezone(&chrono::Local);
    assert_eq!(
        (parsed.hour(), parsed.minute(), parsed.second()),
        (3, 0, 0)
    );
    assert!(parsed > chrono::Local::now());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn daily_subscription_refresh_option_is_supported() {
    assert!(SUBSCRIPTION_REFRESH_HOUR_OPTIONS.contains(&SUBSCRIPTION_REFRESH_DAILY_AT));
    assert_eq!(
        subscription_refresh_hours_label(SUBSCRIPTION_REFRESH_DAILY_AT),
        "每天 03:00"
    );
    let dir = temp_dir("daily-refresh-option");
    let mut store = Store::in_directory(&dir).expect("加载设置");
    let parsed =
        parse_subscription("trojan://pass@a.example.com:443#NodeA").expect("解析订阅");
    store
        .set_subscription("https://example.com/sub", &parsed)
        .expect("保存订阅");
    store
        .set_subscription_refresh_hours(SUBSCRIPTION_REFRESH_DAILY_AT)
        .expect("开启每日刷新");
    let next = store
        .subscription_next_refresh_at()
        .expect("应生成下次刷新时间");
    let parsed = chrono::DateTime::parse_from_rfc3339(&next)
        .expect("有效时间格式")
        .with_timezone(&chrono::Local);
    assert_eq!(
        (parsed.hour(), parsed.minute(), parsed.second()),
        (3, 0, 0)
    );
    assert!(parsed > chrono::Local::now());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn refresh_if_current_retries_after_unrelated_external_change() {
    let dir = temp_dir("refresh-if-current-retry");
    let mut store = Store::in_directory(&dir).expect("加载设置");
    let first =
        parse_subscription("trojan://pass@a.example.com:443#NodeA").expect("解析订阅A");
    let second =
        parse_subscription("trojan://pass@b.example.com:443#NodeB").expect("解析订阅B");
    store
        .set_subscription("https://example.com/a", &first)
        .expect("保存订阅A");
    let mut external = Store::in_directory(&dir).expect("外部加载设置");
    external.set_mixed_port(12345).expect("外部修改端口");
    assert!(store
        .refresh_subscription_if_current("https://example.com/a", &second)
        .expect("冲突重载后重试刷新"));
    assert_eq!(store.settings().mixed_port, 12345);
    assert_eq!(store.settings().proxies[0].name, "NodeB");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn non_current_subscription_refresh_updates_its_nodes() {
    let dir = temp_dir("subscription-entry-nodes");
    let mut store = Store::in_directory(&dir).expect("加载设置");
    let first =
        parse_subscription("trojan://pass@a.example.com:443#NodeA").expect("解析订阅A");
    let second =
        parse_subscription("trojan://pass@b.example.com:443#NodeB").expect("解析订阅B");
    store
        .set_subscription("https://example.com/a", &first)
        .expect("保存订阅A");
    store
        .add_subscription("https://example.com/b")
        .expect("添加订阅B");
    store
        .set_subscription_updated_at(
            "https://example.com/b",
            "2030-01-02T03:04:05.000+08:00",
            &second,
        )
        .expect("刷新非当前订阅B");
    let entry = store
        .settings()
        .subscriptions
        .iter()
        .find(|entry| entry.url == "https://example.com/b")
        .expect("订阅B存在");
    assert_eq!(entry.proxies.len(), 1);
    assert_eq!(entry.proxies[0].name, "NodeB");
    assert!(entry.skipped.is_empty());
    assert_eq!(store.settings().proxies[0].name, "NodeA");
    let reloaded = Store::in_directory(&dir).expect("重新加载设置");
    let persisted = reloaded
        .settings()
        .subscriptions
        .iter()
        .find(|entry| entry.url == "https://example.com/b")
        .expect("持久化订阅B存在");
    assert_eq!(persisted.proxies[0].name, "NodeB");
    let _ = fs::remove_dir_all(&dir);
}
