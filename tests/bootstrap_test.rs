use std::fs;
use std::path::PathBuf;

use vpn_cc::bootstrap;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vpn-cc-boot-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("创建临时目录");
    dir
}

#[test]
fn initializes_clean_layout_once() {
    let root = temp_dir("root");
    let data_dir = root.join("data");

    let report = bootstrap::initialize_layout(&root, &data_dir).expect("首次初始化");
    assert!(report.initialized);
    assert!(root.join("bin").is_dir());
    assert!(
        fs::read_dir(root.join("bin")).expect("读取 bin").next().is_none(),
        "bin 目录应为空（不预置核心）"
    );
    assert!(root.join("config").join(".env").is_file());
    assert!(data_dir.join("runtime").is_dir());
    assert!(data_dir.join(bootstrap::MARKER_FILE).is_file());
    assert!(root.join("core").is_dir());
    assert!(
        fs::read_dir(root.join("core")).expect("读取 core").next().is_none(),
        "core 目录应为空（不预置核心）"
    );

    let settings: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(data_dir.join("settings.json")).expect("读取设置"))
            .expect("解析设置");
    assert_eq!(settings["subscriptionUrl"].as_str(), Some(""));
    assert_eq!(settings["selectedNode"].as_str(), Some(""));
    assert_eq!(settings["proxies"].as_array().map(|items| items.len()), Some(0));
    assert_eq!(settings["mixedPort"].as_u64(), Some(7890));
    assert_eq!(settings["proxyMode"].as_str(), Some("global"));
    assert_eq!(settings["coreType"].as_str(), Some("mihomo"));

    fs::write(data_dir.join("settings.json"), r#"{"mixedPort":7899}"#).expect("修改设置");
    let second = bootstrap::initialize_layout(&root, &data_dir).expect("二次运行");
    assert!(!second.initialized);
    assert_eq!(
        fs::read_to_string(data_dir.join("settings.json")).expect("读取现有设置"),
        r#"{"mixedPort":7899}"#
    );

    let _ = fs::remove_dir_all(&root);
}
