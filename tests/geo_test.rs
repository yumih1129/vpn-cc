use std::sync::{Arc, Mutex};

use vpn_cc::core::geo;
use vpn_cc::core::{CoreOptions, MihomoCore};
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

#[tokio::test]
async fn prepares_xray_assets_from_ready_geo_files() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-xray-assets-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    std::fs::write(dir.join(geo::GEOSITE_FILE), b"geosite-bytes").expect("写入 GeoSite.dat");
    std::fs::write(dir.join(format!("{}.ready", geo::GEOSITE_FILE)), "bytes=13").expect("写标记");
    std::fs::write(dir.join(geo::GEOIP_FILE), b"geoip-bytes").expect("写入 geoip.dat");
    std::fs::write(dir.join(format!("{}.ready", geo::GEOIP_FILE)), "bytes=11").expect("写标记");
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
    let _ = std::fs::remove_dir_all(&dir);
}
