use flate2::{write::GzEncoder, Compression};
use std::io::Write;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=src/integrations/console.html");
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let html = std::fs::read("src/integrations/console.html").expect("read console.html");
    let mut enc = GzEncoder::new(Vec::new(), Compression::best());
    enc.write_all(&html).expect("gzip console.html");
    let gz = enc.finish().expect("finish gzip console.html");
    std::fs::write(out_dir.join("console.html.gz"), gz).expect("write console.html.gz");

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
