fn main() {
    let dir = std::env::var("OPENSSL_DIR").unwrap_or_else(|_| {
        if cfg!(target_os = "macos") {
            "/opt/homebrew/opt/openssl@3".into()
        } else {
            "/usr".into()
        }
    });
    let obj = format!("{}/crypto.o", std::env::var("OUT_DIR").unwrap());
    assert!(std::process::Command::new("cc")
        .args([
            "-O3",
            "-c",
            "crypto.c",
            "-o",
            &obj,
            &format!("-I{dir}/include")
        ])
        .status()
        .unwrap()
        .success());
    println!("cargo:rustc-link-arg={obj}");
    println!("cargo:rustc-link-search=native={dir}/lib");
    println!("cargo:rustc-link-lib=crypto");
    println!("cargo:rerun-if-changed=crypto.c");
    println!("cargo:rerun-if-env-changed=OPENSSL_DIR");
}
