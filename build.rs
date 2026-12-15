fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "macos" {
        println!("cargo:rerun-if-changed=src/ble/macos_cb.m");
        println!("cargo:rerun-if-changed=src/macos_dnssd.c");
        cc::Build::new()
            .file("src/ble/macos_cb.m")
            .flag("-fobjc-arc")
            .flag("-Wno-deprecated-declarations")
            .compile("xh_macos_cb");
        cc::Build::new()
            .file("src/macos_dnssd.c")
            .compile("xh_macos_dnssd");
        println!("cargo:rustc-link-lib=framework=CoreBluetooth");
        println!("cargo:rustc-link-lib=framework=Foundation");
    }
}
