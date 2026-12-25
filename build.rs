fn main() {
    println!("cargo:rerun-if-env-changed=VPN_CC_EMBED_ICON");

    #[cfg(windows)]
    {
        if std::env::var("VPN_CC_EMBED_ICON").as_deref() == Ok("1") {
            println!("cargo:rerun-if-changed=src/assets/icons/windows/vpn-cc.rc");
            println!("cargo:rerun-if-changed=src/assets/icons/windows/vpn-cc.ico");
            embed_resource::compile(
                "src/assets/icons/windows/vpn-cc.rc",
                embed_resource::NONE,
            )
            .manifest_optional()
            .unwrap();
        }
    }
}
