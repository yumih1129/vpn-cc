use std::path::{Path, PathBuf};

use vpn_cc::paths;

#[test]
fn resolves_data_directory_next_to_exe() {
    let manifest = Path::new("/work/vpn-cc");
    let platform = PathBuf::from("/platform/RelayScope");

    let dev_dir = Path::new("/work/vpn-cc/build/release");
    assert_eq!(
        paths::resolve_data_directory(Some(dev_dir), manifest, None, platform.clone()),
        dev_dir.join("data")
    );

    let dist_dir = Path::new("/opt/vpn");
    assert_eq!(
        paths::resolve_data_directory(Some(dist_dir), manifest, None, platform.clone()),
        dist_dir.join("data")
    );

    assert_eq!(
        paths::resolve_data_directory(
            Some(dev_dir),
            manifest,
            Some(PathBuf::from("explicit-data")),
            platform.clone()
        ),
        PathBuf::from("explicit-data")
    );

    assert_eq!(
        paths::resolve_data_directory(None, manifest, None, platform.clone()),
        platform
    );
}

#[test]
fn normalizes_storage_subdir_relative_or_absolute() {
    assert_eq!(
        paths::normalize_storage_subdir(paths::StorageField::Core, "cores/xray").unwrap(),
        "cores/xray"
    );
    let core_absolute = paths::layout_root().join("cores/xray");
    assert_eq!(
        paths::normalize_storage_subdir(
            paths::StorageField::Core,
            core_absolute.to_string_lossy().as_ref()
        )
        .unwrap(),
        "cores/xray"
    );
    let external = std::env::temp_dir().join("vpn-cc-core-external");
    assert_eq!(
        paths::normalize_storage_subdir(
            paths::StorageField::Core,
            external.to_string_lossy().as_ref()
        )
        .unwrap(),
        paths::simplify_path(external).display().to_string()
    );
    assert!(paths::normalize_storage_subdir(paths::StorageField::Core, "../core").is_err());
}

#[test]
fn resolves_core_directory_relative_or_absolute() {
    let root = Path::new("/opt/vpn");
    assert_eq!(
        paths::resolve_core_dir(root, None),
        PathBuf::from("/opt/vpn/core")
    );
    assert_eq!(
        paths::resolve_core_dir(root, Some("")),
        PathBuf::from("/opt/vpn/core")
    );
    assert_eq!(
        paths::resolve_core_dir(root, Some("cores/custom")),
        PathBuf::from("/opt/vpn/cores/custom")
    );
    let absolute = std::env::temp_dir().join("vpn-cc-cores");
    assert_eq!(
        paths::resolve_core_dir(root, absolute.to_str()),
        absolute
    );
}

#[test]
fn core_kind_labels_and_file_names() {
    use vpn_cc::core::CoreKind;
    assert_eq!(CoreKind::default(), CoreKind::Mihomo);
    assert_eq!(CoreKind::from_label("mihomo"), Some(CoreKind::Mihomo));
    assert_eq!(CoreKind::from_label("xray"), Some(CoreKind::Xray));
    assert_eq!(CoreKind::from_label("sing-box"), Some(CoreKind::SingBox));
    assert_eq!(CoreKind::from_label("unknown"), None);
    assert_eq!(CoreKind::Mihomo.next(), CoreKind::Xray);
    assert_eq!(CoreKind::Mihomo.previous(), CoreKind::SingBox);
    let expected = if cfg!(windows) {
        ["mihomo.exe", "xray.exe", "sing-box.exe"]
    } else {
        ["mihomo", "xray", "sing-box"]
    };
    for (kind, name) in CoreKind::ALL.into_iter().zip(expected) {
        assert_eq!(kind.file_name(), name);
    }
}
