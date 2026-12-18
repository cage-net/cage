use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || env::var_os("CARGO_FEATURE_STATIC_LINK").is_none()
    {
        return;
    }
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());

    let lib_dir = match env::var("NFAPI_LIB_DIR") {
        Ok(dir) => PathBuf::from(dir),
        Err(_) => manifest_dir.join("lib"),
    };

    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=nfapi");
    println!("cargo:rerun-if-env-changed=NFAPI_LIB_DIR");

    // Copy nfapi.dll to OUT_DIR so that tests or downstream binaries can locate it during test runs.
    let dll_source = lib_dir.join("nfapi.dll");
    if dll_source.exists()
        && let Ok(out_dir) = env::var("OUT_DIR")
    {
        let out_path = PathBuf::from(&out_dir);
        let _ = fs::copy(&dll_source, out_path.join("nfapi.dll"));

        // Also copy to profile directory (e.g. target/debug/ or target/release/)
        if let Some(target_dir) = out_path.ancestors().nth(3) {
            let _ = fs::copy(&dll_source, target_dir.join("nfapi.dll"));
            let _ = fs::copy(&dll_source, target_dir.join("deps").join("nfapi.dll"));
        }
    }
}
