fn main() {
    #[cfg(target_os = "macos")]
    {
        println!("cargo:rerun-if-changed=objc/touchid.m");
        cc::Build::new()
            .file("objc/touchid.m")
            .flag("-fobjc-arc")
            .compile("cloak_touchid");
        println!("cargo:rustc-link-lib=framework=LocalAuthentication");
        println!("cargo:rustc-link-lib=framework=Foundation");
    }
}
