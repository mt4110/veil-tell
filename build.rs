use std::env;
use std::path::PathBuf;
use std::process::Command;

fn emit_git_sha() {
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
    if let Some(sha) = env::var("GITHUB_SHA")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        let short: String = sha.chars().take(7).collect();
        println!("cargo:rustc-env=VEIL_GIT_SHA={short}");
        return;
    }
    let sha = Command::new("git")
        .args(["rev-parse", "--short=7", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=VEIL_GIT_SHA={sha}");
}

fn main() {
    emit_git_sha();
    println!("cargo:rerun-if-changed=src/infrastructure/nss_hesiod.c");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR missing"));
    let out_so = out_dir.join("libnss_hesiod.so.2");
    let cc = env::var_os("CC").unwrap_or_else(|| "cc".into());
    let status = Command::new(&cc)
        .args([
            "-shared",
            "-fPIC",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wl,-soname,libnss_hesiod.so.2",
            "src/infrastructure/nss_hesiod.c",
            "-o",
        ])
        .arg(&out_so)
        .status()
        .unwrap_or_else(|e| panic!("failed to invoke C compiler {:?}: {e}", cc));
    assert!(
        status.success(),
        "C compiler {:?} failed building libnss_hesiod.so.2 with {status}",
        cc
    );
}
