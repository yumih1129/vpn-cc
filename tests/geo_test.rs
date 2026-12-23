use std::sync::{Arc, Mutex};

use vpn_cc::core::geo;
use vpn_cc::core::{CoreKind, CoreOptions, MihomoCore};
use vpn_cc::store::Store;

fn core_for(dir: &std::path::Path) -> Arc<MihomoCore> {
    let store = Arc::new(Mutex::new(Store::load(None, Some(dir)).expect("加载设置")));
    MihomoCore::new(
        store,
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    )
}

fn write_ready_xray_sources(dir: &std::path::Path) {
    use sha2::{Digest, Sha256};
    for (file, bytes) in [
        (geo::GEOSITE_FILE, b"geosite".as_slice()),
        (geo::GEOIP_FILE, b"geoip".as_slice()),
    ] {
        let digest = Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        std::fs::write(dir.join(file), bytes).unwrap();
        std::fs::write(
            dir.join(format!("{file}.ready")),
            format!("bytes={}\nsha256={digest}\n", bytes.len()),
        )
        .unwrap();
        std::fs::create_dir_all(dir.join(geo::XRAY_ASSET_DIR)).unwrap();
        let target = if file == geo::GEOSITE_FILE {
            "geosite.dat"
        } else {
            "geoip.dat"
        };
        std::fs::write(dir.join(geo::XRAY_ASSET_DIR).join(target), bytes).unwrap();
    }
}

fn set_old_lock(path: &std::path::Path, contents: &str) {
    std::fs::write(path, contents).unwrap();
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(45);
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(old))
        .unwrap();
}

#[tokio::test]
async fn stale_current_pid_numeric_lock_is_retired() {
    let dir =
        std::env::temp_dir().join(format!("vpn-cc-stale-current-lock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    write_ready_xray_sources(&dir);
    let lock = dir.join("geo.lock");
    let holder = std::process::id().to_string();
    set_old_lock(&lock, &holder);
    let assets = geo::prepare_xray_assets(&dir, &core_for(&dir))
        .await
        .expect("当前 PID 的陈旧的数字锁应被回收");
    assert_eq!(assets, dir.join(geo::XRAY_ASSET_DIR));
    assert!(!lock.exists(), "新 JSON 锁释放后应被删除");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn damaged_old_geo_lock_is_retired() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-damaged-old-lock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    write_ready_xray_sources(&dir);
    let lock = dir.join("geo.lock");
    set_old_lock(&lock, "corrupted");
    geo::prepare_xray_assets(&dir, &core_for(&dir))
        .await
        .expect("损坏旧锁应被清理");
    assert!(!lock.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mihomo_readiness_does_not_require_xray_geoip() {
    use sha2::{Digest, Sha256};
    let dir = std::env::temp_dir().join(format!("vpn-cc-mihomo-ready-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (file, bytes) in [
        (geo::GEOSITE_FILE, b"geosite".as_slice()),
        (geo::MMDB_FILE, b"mmdb".as_slice()),
    ] {
        let digest = Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        std::fs::write(dir.join(file), bytes).unwrap();
        std::fs::write(
            dir.join(format!("{file}.ready")),
            format!("bytes={}\nsha256={digest}\n", bytes.len()),
        )
        .unwrap();
    }
    let status = geo::status(&dir);
    assert!(status.ready());
    assert!(!status.geoip);
    assert_eq!(status.missing(), vec![geo::GEOIP_FILE]);
    assert!(geo::install_hint(&dir).is_none());
    assert!(!geo::ensure_downloaded(&dir, core_for(&dir)).await.unwrap());
    assert!(!geo::xray_assets_ready(&dir));
    assert_eq!(geo::DEFAULT_FILES, geo::FILES);
    assert_eq!(geo::MIHOMO_FILES, [geo::GEOSITE_FILE, geo::MMDB_FILE]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn singbox_readiness_requires_geoip_while_mihomo_does_not() {
    use sha2::{Digest, Sha256};
    let dir = std::env::temp_dir().join(format!("vpn-cc-singbox-geo-ready-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (file, bytes) in [
        (geo::GEOSITE_FILE, b"geosite".as_slice()),
        (geo::MMDB_FILE, b"mmdb".as_slice()),
    ] {
        let digest = Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        std::fs::write(dir.join(file), bytes).unwrap();
        std::fs::write(
            dir.join(format!("{file}.ready")),
            format!("bytes={}\nsha256={digest}\n", bytes.len()),
        )
        .unwrap();
    }
    assert!(geo::is_ready(&dir));
    assert!(geo::is_ready_for(&dir, CoreKind::Mihomo));
    assert!(!geo::is_ready_for(&dir, CoreKind::SingBox));
    assert!(!geo::is_ready_for(&dir, CoreKind::Xray));
    assert!(geo::install_hint_for(&dir, CoreKind::SingBox)
        .is_some_and(|hint| hint.contains(geo::GEOIP_FILE)));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn xray_assets_can_be_prepared_from_partial_ready_sources() {
    use sha2::{Digest, Sha256};
    let dir = std::env::temp_dir().join(format!("vpn-cc-xray-partial-geo-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let bytes = b"geosite".as_slice();
    let digest = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    std::fs::write(dir.join(geo::GEOSITE_FILE), bytes).unwrap();
    std::fs::write(
        dir.join(format!("{}.ready", geo::GEOSITE_FILE)),
        format!("bytes={}\nsha256={digest}\n", bytes.len()),
    )
    .unwrap();
    let (dir_assets, geosite, geoip) = geo::prepare_xray_assets_from_ready(&dir)
        .expect("准备部分 xray 资源")
        .expect("应复制已就绪 GeoSite");
    assert!(geosite);
    assert!(!geoip);
    assert!(dir_assets.join("geosite.dat").is_file());
    assert!(!dir_assets.join("geoip.dat").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rejects_ready_marker_without_digest() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-geo-weak-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    std::fs::write(dir.join(geo::GEOSITE_FILE), b"geosite-bytes").expect("写入 GeoSite.dat");
    std::fs::write(dir.join(format!("{}.ready", geo::GEOSITE_FILE)), "bytes=13").expect("写标记");
    std::fs::write(dir.join(geo::MMDB_FILE), b"country-bytes").expect("写入 Country.mmdb");
    std::fs::write(dir.join(format!("{}.ready", geo::MMDB_FILE)), "bytes=13").expect("写标记");
    assert!(!geo::is_ready(&dir));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rejects_same_size_geo_corruption() {
    use sha2::{Digest, Sha256};
    let dir = std::env::temp_dir().join(format!("vpn-cc-geo-corrupt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let original = b"geosite-bytes";
    let digest = Sha256::digest(original)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    std::fs::write(dir.join(geo::GEOSITE_FILE), b"geosite-byteX").expect("写入损坏文件");
    std::fs::write(
        dir.join(format!("{}.ready", geo::GEOSITE_FILE)),
        format!("bytes=13\nsha256={digest}\n"),
    )
    .expect("写标记");
    assert!(!geo::status(&dir).geosite);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ready_cache_rechecks_changed_digest_marker() {
    use sha2::{Digest, Sha256};
    let dir = std::env::temp_dir().join(format!("vpn-cc-geo-marker-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let original = b"geosite-bytes";
    let digest = Sha256::digest(original)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    std::fs::write(dir.join(geo::GEOSITE_FILE), original).expect("写入 GeoSite.dat");
    let marker = dir.join(format!("{}.ready", geo::GEOSITE_FILE));
    std::fs::write(
        &marker,
        format!("bytes={}\nsha256={digest}\n", original.len()),
    )
    .expect("写标记");
    assert!(geo::status(&dir).geosite);
    std::fs::write(
        &marker,
        format!("bytes={}\nsha256={}\n", original.len(), "0".repeat(64)),
    )
    .expect("改写的标记");
    assert!(!geo::status(&dir).geosite);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn prepares_xray_assets_from_ready_geo_files() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-xray-assets-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    use sha2::{Digest, Sha256};
    let geosite = b"geosite-bytes";
    let geoip = b"geoip-bytes";
    let mmdb = b"country-bytes";
    let geosite_digest = Sha256::digest(geosite)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let geoip_digest = Sha256::digest(geoip)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let mmdb_digest = Sha256::digest(mmdb)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    std::fs::write(dir.join(geo::GEOSITE_FILE), geosite).expect("写入 GeoSite.dat");
    std::fs::write(
        dir.join(format!("{}.ready", geo::GEOSITE_FILE)),
        format!("bytes={}\nsha256={geosite_digest}\n", geosite.len()),
    )
    .expect("写标记");
    std::fs::write(dir.join(geo::GEOIP_FILE), geoip).expect("写入 geoip.dat");
    std::fs::write(
        dir.join(format!("{}.ready", geo::GEOIP_FILE)),
        format!("bytes={}\nsha256={geoip_digest}\n", geoip.len()),
    )
    .expect("写标记");
    std::fs::write(dir.join(geo::MMDB_FILE), mmdb).expect("写入 Country.mmdb");
    std::fs::write(
        dir.join(format!("{}.ready", geo::MMDB_FILE)),
        format!("bytes={}\nsha256={mmdb_digest}\n", mmdb.len()),
    )
    .expect("写标记");
    let core = core_for(&dir);
    let assets = geo::prepare_xray_assets(&dir, &core)
        .await
        .expect("准备 xray 资源");
    assert_eq!(assets, dir.join(geo::XRAY_ASSET_DIR));
    assert_eq!(
        std::fs::read(assets.join("geosite.dat")).expect("geosite.dat"),
        b"geosite-bytes"
    );
    assert_eq!(
        std::fs::read(assets.join("geoip.dat")).expect("geoip.dat"),
        b"geoip-bytes"
    );
    let corrupted = b"geoip-byteX";
    assert_eq!(corrupted.len(), geoip.len());
    std::fs::write(assets.join("geoip.dat"), corrupted).expect("损坏目标文件");
    let filetime = std::fs::FileTimes::new();
    let future = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
    std::fs::File::options()
        .write(true)
        .open(assets.join("geoip.dat"))
        .expect("打开目标文件")
        .set_times(filetime.set_modified(future))
        .expect("设置目标修改时间");
    let assets = geo::prepare_xray_assets(&dir, &core)
        .await
        .expect("重新复制损坏资源");
    assert_eq!(std::fs::read(assets.join("geoip.dat")).unwrap(), geoip);
    assert_eq!(geo::status(&dir).geoip, true);
    let status = geo::status(&dir);
    assert!(status.ready(), "missing: {:?}", status.missing());
    let _ = std::fs::remove_dir_all(&dir);
}
