//! Detect nightly toolchain: the SM3 arm64 path (`vsm3ss1q_u32` group,
//! `stdarch_neon_sm4`) is only reachable when the `nightly_sm3` cfg is on.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let out = std::process::Command::new(rustc)
        .arg("-vV")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    if out.contains("release: nightly") || out.contains("nightly-") {
        println!("cargo:rustc-cfg=nightly_sm3");
    }
}
