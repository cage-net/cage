fn main() {
    tauri_build::build();

    #[cfg(target_os = "macos")]
    {
        cc::Build::new()
            .file("../../macos/host/ProxyControl.m")
            .file("../../macos/host/SystemProxy.m")
            .file("../../macos/host/MenuBar.m")
            .file("../../macos/host/TrafficPanel.m")
            .file("../../macos/host/ProfileShare.m")
            .file("../../macos/host/UpdateHttp.m")
            .file("../../macos/host/ProfileDiscovery.c")
            .file("../../macos/shared/LogXPC.c")
            .flag("-fobjc-arc")
            .flag("-fblocks")
            .compile("macos_host");
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=NetworkExtension");
        println!("cargo:rustc-link-lib=framework=SystemExtensions");
        println!("cargo:rustc-link-lib=framework=AppKit");
        println!("cargo:rustc-link-lib=framework=Security");
        println!("cargo:rustc-link-lib=framework=SystemConfiguration");
        println!("cargo:rerun-if-changed=../../macos/host/SystemProxy.m");
        println!("cargo:rerun-if-changed=../../macos/shared/LogXPC.c");
        println!("cargo:rerun-if-changed=../../macos/host/ProxyControl.m");
        println!("cargo:rerun-if-changed=../../macos/host/MenuBar.m");
        println!("cargo:rerun-if-changed=../../macos/host/TrafficPanel.h");
        println!("cargo:rerun-if-changed=../../macos/host/TrafficPanel.m");
        println!("cargo:rerun-if-changed=../../macos/host/ProfileShare.m");
        println!("cargo:rerun-if-changed=../../macos/host/UpdateHttp.m");
        println!("cargo:rerun-if-changed=../../macos/host/ProfileDiscovery.c");
    }
}
