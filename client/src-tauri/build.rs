fn main() {
    // the edition is baked in at build time (lib.rs EDITION): `ANON_EDITION=admin` for our team build
    println!("cargo:rerun-if-env-changed=ANON_EDITION");
    tauri_build::build();
    // Tauri links the Common Controls v6 manifest only into binaries. Make the
    // same resource available to the Windows library test harness (updater.rs).
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-search=native={}", std::env::var("OUT_DIR").unwrap());
    }
}
