use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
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
