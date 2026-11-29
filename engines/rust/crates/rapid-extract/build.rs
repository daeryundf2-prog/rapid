fn main() {
    // macOS needs `-undefined dynamic_lookup` for a Python extension cdylib built by plain cargo
    // (no-op on other targets and without `python`).
    #[cfg(feature = "python")]
    pyo3_build_config::add_extension_module_link_args();
    // Digest of this crate's sources, set by scripts/build-native-accel.py and exposed to Python as
    // SOURCE_DIGEST (empty for a plain cargo build): rapidtriage refuses a build whose digest is not
    // the checkout's (rapidtriage.core.native_engines.stale_build_problem).
    println!("cargo:rerun-if-env-changed=RAPID_NATIVE_SOURCE_DIGEST");
    println!(
        "cargo:rustc-env=RAPID_NATIVE_SOURCE_DIGEST={}",
        std::env::var("RAPID_NATIVE_SOURCE_DIGEST").unwrap_or_default()
    );
}
