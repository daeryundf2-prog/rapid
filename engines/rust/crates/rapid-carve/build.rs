fn main() {
    #[cfg(feature = "python")]
    pyo3_build_config::add_extension_module_link_args();
    println!("cargo:rerun-if-env-changed=RAPID_NATIVE_SOURCE_DIGEST");
    println!("cargo:rerun-if-env-changed=RAPID_NATIVE_BUILD_COMMIT");
    println!(
        "cargo:rustc-env=RAPID_NATIVE_SOURCE_DIGEST={}",
        std::env::var("RAPID_NATIVE_SOURCE_DIGEST").unwrap_or_default()
    );
}
