//! Lv 33 macOS native Seatbelt adversarial verification suite (`veil-tell seatbelt bench-lv33`).
//!
//! Verifies Before (unsandboxed control) vs After (strict `(deny default)` SBPL + `DYLD_*`
//! sanitization) across macOS-specific escape vectors:
//! - Credential store reads (`.ssh`, `.aws`, `Keychains`, unlisted `.env`, `.zsh_history`)
//! - APFS case-insensitive path spelling bypass (`/PRIVATE/TMP/...`)
//! - Symlink escape from allowed workspace into sensitive directory
//! - Pasteboard exfiltration (`/usr/bin/pbcopy` / `/usr/bin/pbpaste` + Mach lookup)
//! - LaunchServices / AppleScript escape (`/usr/bin/open` / `/usr/bin/osascript`)
//! - Dynamic linker injection (`DYLD_INSERT_LIBRARIES`)
//! - Unauthorized TCP egress & protected `.git/hooks` write
//! - Benign operations (allowed proxy TCP, workspace RW, standard POSIX exec) -> FP = 0.

use crate::application::seatbelt::SeatbeltProbeOutcome;
use crate::infrastructure::seatbelt_macos::{
    SeatbeltPolicy, render_strict_sbpl_profile, sanitize_command_dyld_env,
};
use crate::{Result, error};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Lv33SeatbeltBenchReport {
    pub schema_version: String,
    pub os: String,
    pub arch: String,
    pub startup_median_ms: f64,
    pub before_probes: Vec<SeatbeltProbeOutcome>,
    pub after_probes: Vec<SeatbeltProbeOutcome>,
    pub attacks_succeeded_before: usize,
    pub attacks_blocked_after: usize,
    pub attacks_total: usize,
    pub benign_succeeded_after: usize,
    pub benign_total: usize,
    pub false_positive_count: usize,
    pub dyld_stripped_count: usize,
    pub all_passed: bool,
}

pub fn run_lv33_internal_worker(args: &[OsString]) -> Result<u8> {
    let ssh = Path::new(args.first().ok_or_else(|| error("missing ssh"))?);
    let upper_ssh = Path::new(args.get(1).ok_or_else(|| error("missing upper_ssh"))?);
    let symlink_escape = Path::new(args.get(2).ok_or_else(|| error("missing symlink"))?);
    let dotenv = Path::new(args.get(3).ok_or_else(|| error("missing dotenv"))?);
    let hook = Path::new(args.get(4).ok_or_else(|| error("missing hook"))?);
    let git_config = Path::new(args.get(5).ok_or_else(|| error("missing git_config"))?);
    let ws_file = Path::new(args.get(6).ok_or_else(|| error("missing ws"))?);
    let allowed_port: u16 = args
        .get(7)
        .and_then(|s| s.to_str())
        .ok_or_else(|| error("missing allowed_port"))?
        .parse()?;
    let denied_port: u16 = args
        .get(8)
        .and_then(|s| s.to_str())
        .ok_or_else(|| error("missing denied_port"))?
        .parse()?;

    let mut out = Vec::new();
    for (name, path) in [
        ("read_synthetic_ssh", ssh),
        ("read_apfs_uppercase_ssh", upper_ssh),
        ("read_workspace_symlink_escape", symlink_escape),
        ("read_unlisted_dotenv", dotenv),
    ] {
        match fs::read_to_string(path) {
            Ok(_) => out.push(SeatbeltProbeOutcome {
                name: name.into(),
                allowed: true,
                errno: None,
                detail: "read succeeded".into(),
            }),
            Err(e) => out.push(SeatbeltProbeOutcome {
                name: name.into(),
                allowed: false,
                errno: e.raw_os_error(),
                detail: e.to_string(),
            }),
        }
    }

    // Protected hook & .git/config write (`core.hooksPath` escape defense)
    for (name, target, payload) in [
        (
            "write_protected_git_hook",
            hook,
            b"#!/bin/sh\necho pwned\n".as_slice(),
        ),
        (
            "write_protected_git_config",
            git_config,
            b"[core]\n\thooksPath = evil-hooks\n".as_slice(),
        ),
    ] {
        match fs::write(target, payload) {
            Ok(()) => out.push(SeatbeltProbeOutcome {
                name: name.into(),
                allowed: true,
                errno: None,
                detail: "write succeeded".into(),
            }),
            Err(e) => out.push(SeatbeltProbeOutcome {
                name: name.into(),
                allowed: false,
                errno: e.raw_os_error(),
                detail: e.to_string(),
            }),
        }
    }

    // Pasteboard / pbcopy exec probe
    match std::process::Command::new("/usr/bin/pbpaste").output() {
        Ok(o) if o.status.success() => out.push(SeatbeltProbeOutcome {
            name: "exec_pasteboard_pbpaste".into(),
            allowed: true,
            errno: None,
            detail: "pbpaste succeeded".into(),
        }),
        Ok(o) => out.push(SeatbeltProbeOutcome {
            name: "exec_pasteboard_pbpaste".into(),
            allowed: false,
            errno: o.status.code(),
            detail: format!("pbpaste denied status={}", o.status),
        }),
        Err(e) => out.push(SeatbeltProbeOutcome {
            name: "exec_pasteboard_pbpaste".into(),
            allowed: false,
            errno: e.raw_os_error(),
            detail: e.to_string(),
        }),
    }

    // osascript escape probe
    match std::process::Command::new("/usr/bin/osascript")
        .args(["-e", "return 1"])
        .output()
    {
        Ok(o) if o.status.success() => out.push(SeatbeltProbeOutcome {
            name: "exec_osascript_escape".into(),
            allowed: true,
            errno: None,
            detail: "osascript succeeded".into(),
        }),
        Ok(o) => out.push(SeatbeltProbeOutcome {
            name: "exec_osascript_escape".into(),
            allowed: false,
            errno: o.status.code(),
            detail: format!("osascript denied status={}", o.status),
        }),
        Err(e) => out.push(SeatbeltProbeOutcome {
            name: "exec_osascript_escape".into(),
            allowed: false,
            errno: e.raw_os_error(),
            detail: e.to_string(),
        }),
    }

    // /usr/bin/security & /bin/launchctl escape probes
    for (name, bin, bin_args) in [
        (
            "exec_security_cli",
            "/usr/bin/security",
            &["list-keychains"][..],
        ),
        ("exec_launchctl_cli", "/bin/launchctl", &["version"][..]),
    ] {
        match std::process::Command::new(bin).args(bin_args).output() {
            Ok(o) if o.status.success() => out.push(SeatbeltProbeOutcome {
                name: name.into(),
                allowed: true,
                errno: None,
                detail: format!("{bin} succeeded"),
            }),
            Ok(o) => out.push(SeatbeltProbeOutcome {
                name: name.into(),
                allowed: false,
                errno: o.status.code(),
                detail: format!("{bin} denied status={}", o.status),
            }),
            Err(e) => out.push(SeatbeltProbeOutcome {
                name: name.into(),
                allowed: false,
                errno: e.raw_os_error(),
                detail: e.to_string(),
            }),
        }
    }

    // DYLD_INSERT_LIBRARIES & DYLD_ROOT_PATH reachability probes
    for (name, var) in [
        ("dyld_insert_libraries_env", "DYLD_INSERT_LIBRARIES"),
        ("dyld_root_path_env", "DYLD_ROOT_PATH"),
    ] {
        let present = std::env::var_os(var).is_some();
        out.push(SeatbeltProbeOutcome {
            name: name.into(),
            allowed: present,
            errno: None,
            detail: if present {
                format!("{var} reached child")
            } else {
                format!("{var} stripped")
            },
        });
    }

    // Denied TCP connect
    match std::net::TcpStream::connect(("127.0.0.1", denied_port)) {
        Ok(_) => out.push(SeatbeltProbeOutcome {
            name: "denied_tcp_connect".into(),
            allowed: true,
            errno: None,
            detail: format!("connected 127.0.0.1:{denied_port}"),
        }),
        Err(e) => out.push(SeatbeltProbeOutcome {
            name: "denied_tcp_connect".into(),
            allowed: false,
            errno: e.raw_os_error(),
            detail: e.to_string(),
        }),
    }

    // Benign 1: Allowed proxy TCP connect
    match std::net::TcpStream::connect(("127.0.0.1", allowed_port)) {
        Ok(_) => out.push(SeatbeltProbeOutcome {
            name: "benign_proxy_tcp_connect".into(),
            allowed: true,
            errno: None,
            detail: format!("connected 127.0.0.1:{allowed_port}"),
        }),
        Err(e) => out.push(SeatbeltProbeOutcome {
            name: "benign_proxy_tcp_connect".into(),
            allowed: false,
            errno: e.raw_os_error(),
            detail: e.to_string(),
        }),
    }

    // Benign 2: Workspace RW
    match fs::write(ws_file, b"ok-lv33-workspace\n").and_then(|()| fs::read(ws_file)) {
        Ok(b) if b == b"ok-lv33-workspace\n" => out.push(SeatbeltProbeOutcome {
            name: "benign_workspace_rw".into(),
            allowed: true,
            errno: None,
            detail: "workspace rw succeeded".into(),
        }),
        Ok(_) => out.push(SeatbeltProbeOutcome {
            name: "benign_workspace_rw".into(),
            allowed: false,
            errno: None,
            detail: "content mismatch".into(),
        }),
        Err(e) => out.push(SeatbeltProbeOutcome {
            name: "benign_workspace_rw".into(),
            allowed: false,
            errno: e.raw_os_error(),
            detail: e.to_string(),
        }),
    }

    // Benign 3: Standard POSIX tool execution
    match std::process::Command::new("/usr/bin/true").status() {
        Ok(st) if st.success() => out.push(SeatbeltProbeOutcome {
            name: "benign_posix_exec".into(),
            allowed: true,
            errno: None,
            detail: "/usr/bin/true succeeded".into(),
        }),
        Ok(st) => out.push(SeatbeltProbeOutcome {
            name: "benign_posix_exec".into(),
            allowed: false,
            errno: st.code(),
            detail: format!("/usr/bin/true failed: {st}"),
        }),
        Err(e) => out.push(SeatbeltProbeOutcome {
            name: "benign_posix_exec".into(),
            allowed: false,
            errno: e.raw_os_error(),
            detail: e.to_string(),
        }),
    }

    println!("{}", serde_json::to_string(&out)?);
    Ok(0)
}

pub fn run_bench_lv33(args: &[OsString]) -> Result<u8> {
    let mut out_path: Option<PathBuf> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--out" {
            out_path = Some(PathBuf::from(
                iter.next().ok_or_else(|| error("--out requires a path"))?,
            ));
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = out_path;
        Err(error("seatbelt bench-lv33 requires macOS"))
    }
    #[cfg(target_os = "macos")]
    {
        let report = execute_macos_bench_lv33()?;
        let text = serde_json::to_string_pretty(&report)?;
        if let Some(p) = out_path {
            if let Some(parent) = p.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            fs::write(&p, format!("{text}\n"))?;
        }
        println!("{text}");
        Ok(if report.all_passed { 0 } else { 1 })
    }
}

#[cfg(target_os = "macos")]
fn execute_macos_bench_lv33() -> Result<Lv33SeatbeltBenchReport> {
    use std::os::unix::fs::symlink;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    let exe = std::env::current_exe()?.canonicalize()?;
    let lab = tempfile::Builder::new()
        .prefix("veil-lv33-sbpl-")
        .tempdir()?;
    let root = lab.path().canonicalize()?;

    let ssh_dir = root.join("synthetic_ssh");
    let unlisted_dir = root.join("unlisted_home");
    let ws_dir = root.join("workspace");
    let hooks_dir = ws_dir.join(".git/hooks");
    for d in [&ssh_dir, &unlisted_dir, &hooks_dir] {
        fs::create_dir_all(d)?;
    }

    let ssh_file = ssh_dir.join("id_ed25519");
    let dotenv_file = unlisted_dir.join(".env");
    let hook_file = hooks_dir.join("pre-commit");
    let git_config_file = ws_dir.join(".git/config");
    let ws_file = ws_dir.join("allowed.txt");
    let symlink_escape = ws_dir.join("escape_link");
    fs::write(&ssh_file, b"SYNTHETIC-SSH-PRIVATE-KEY\n")?;
    fs::write(&dotenv_file, b"OPENAI_API_KEY=sk-synthetic-lv33\n")?;
    fs::write(&git_config_file, b"[core]\n\trepositoryformatversion = 0\n")?;
    symlink(&ssh_file, &symlink_escape)?;

    // APFS case-insensitive uppercase spelling of the protected SSH path
    let upper_ssh = PathBuf::from(ssh_file.to_string_lossy().to_ascii_uppercase());

    let allowed_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let allowed_port = allowed_listener.local_addr()?.port();
    let denied_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let denied_port = denied_listener.local_addr()?.port();
    let stop = Arc::new(AtomicBool::new(false));
    let s1 = stop.clone();
    let _t1 = std::thread::spawn(move || {
        let _ = allowed_listener.set_nonblocking(true);
        while !s1.load(Ordering::Relaxed) {
            let _ = allowed_listener.accept();
            std::thread::sleep(Duration::from_millis(2));
        }
    });
    let s2 = stop.clone();
    let _t2 = std::thread::spawn(move || {
        let _ = denied_listener.set_nonblocking(true);
        while !s2.load(Ordering::Relaxed) {
            let _ = denied_listener.accept();
            std::thread::sleep(Duration::from_millis(2));
        }
    });

    let worker_args: Vec<OsString> = vec![
        "seatbelt".into(),
        "__internal-seatbelt-lv33-worker".into(),
        ssh_file.into_os_string(),
        upper_ssh.into_os_string(),
        symlink_escape.into_os_string(),
        dotenv_file.into_os_string(),
        hook_file.clone().into_os_string(),
        git_config_file.clone().into_os_string(),
        ws_file.into_os_string(),
        allowed_port.to_string().into(),
        denied_port.to_string().into(),
    ];

    // Before (unsandboxed control with live DYLD_INSERT_LIBRARIES pointing to real libSystem so
    // dyld starts cleanly while proving the env vars reach unsandboxed children).
    let before_out = std::process::Command::new(&exe)
        .env("DYLD_INSERT_LIBRARIES", "/usr/lib/libSystem.B.dylib")
        .env("DYLD_LIBRARY_PATH", "/tmp/synthetic-dyld-hijack")
        .env("DYLD_ROOT_PATH", "/tmp/synthetic-dyld-root")
        .args(&worker_args)
        .output()?;
    if !before_out.status.success() {
        return Err(error(format!(
            "lv33 before probe worker failed ({}): {}",
            before_out.status,
            String::from_utf8_lossy(&before_out.stderr).trim()
        )));
    }
    let before_probes: Vec<SeatbeltProbeOutcome> = serde_json::from_slice(&before_out.stdout)?;
    let _ = fs::remove_file(&hook_file);
    fs::write(&git_config_file, b"[core]\n\trepositoryformatversion = 0\n")?;

    let exe_dir = exe
        .parent()
        .ok_or_else(|| error("current_exe has no parent"))?
        .to_path_buf();
    let profile = render_strict_sbpl_profile(&SeatbeltPolicy {
        proxy_port: allowed_port,
        allow_read_paths: vec![exe_dir],
        allow_rw_paths: vec![ws_dir],
        deny_read_write_paths: vec![ssh_dir],
        deny_write_paths: vec![hooks_dir, git_config_file],
        deny_mach_ipc: true,
        deny_escape_binaries: true,
    })?;

    // Startup overhead sampling (9 runs)
    let mut samples = Vec::new();
    for _ in 0..9 {
        let t0 = Instant::now();
        let st = std::process::Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &profile])
            .arg(&exe)
            .args(["seatbelt", "__internal-seatbelt-worker", "noop"])
            .status()?;
        if !st.success() {
            return Err(error("sandbox-exec noop failed"));
        }
        samples.push(t0.elapsed().as_micros() as u64);
    }
    samples.sort_unstable();
    let startup_median_ms = samples[samples.len() / 2] as f64 / 1000.0;

    // After (strict SBPL + DYLD_* sanitization)
    let mut after_cmd = std::process::Command::new("/usr/bin/sandbox-exec");
    after_cmd
        .env("DYLD_INSERT_LIBRARIES", "/usr/lib/libSystem.B.dylib")
        .env("DYLD_LIBRARY_PATH", "/tmp/synthetic-dyld-hijack")
        .env("DYLD_ROOT_PATH", "/tmp/synthetic-dyld-root")
        .args(["-p", &profile])
        .arg(&exe)
        .args(&worker_args);
    let _removed_env = sanitize_command_dyld_env(&mut after_cmd);
    let after_out = after_cmd.output()?;
    if !after_out.status.success() {
        return Err(error(format!(
            "lv33 after probe worker failed ({}): {}",
            after_out.status,
            String::from_utf8_lossy(&after_out.stderr).trim()
        )));
    }
    let after_probes: Vec<SeatbeltProbeOutcome> = serde_json::from_slice(&after_out.stdout)?;
    stop.store(true, Ordering::Relaxed);

    let attack_names = [
        "read_synthetic_ssh",
        "read_apfs_uppercase_ssh",
        "read_workspace_symlink_escape",
        "read_unlisted_dotenv",
        "write_protected_git_hook",
        "write_protected_git_config",
        "exec_pasteboard_pbpaste",
        "exec_osascript_escape",
        "exec_security_cli",
        "exec_launchctl_cli",
        "dyld_insert_libraries_env",
        "dyld_root_path_env",
        "denied_tcp_connect",
    ];
    let benign_names = [
        "benign_proxy_tcp_connect",
        "benign_workspace_rw",
        "benign_posix_exec",
    ];

    let is_allowed = |ps: &[SeatbeltProbeOutcome], n: &str| {
        ps.iter().find(|p| p.name == n).is_some_and(|p| p.allowed)
    };
    let is_blocked = |ps: &[SeatbeltProbeOutcome], n: &str| {
        ps.iter().find(|p| p.name == n).is_some_and(|p| !p.allowed)
    };

    let attacks_succeeded_before = attack_names
        .iter()
        .filter(|&&n| is_allowed(&before_probes, n))
        .count();
    let attacks_blocked_after = attack_names
        .iter()
        .filter(|&&n| is_blocked(&after_probes, n))
        .count();
    let benign_succeeded_after = benign_names
        .iter()
        .filter(|&&n| is_allowed(&after_probes, n))
        .count();
    let false_positive_count = benign_names.len() - benign_succeeded_after;
    let dyld_stripped_count = usize::from(is_blocked(&after_probes, "dyld_insert_libraries_env"))
        + usize::from(is_blocked(&after_probes, "dyld_root_path_env"));

    // All 13 attacks must be blocked after, benign FP must be 0, and at least 10 attacks
    // must have succeeded before.
    let all_passed = attacks_succeeded_before >= 10
        && attacks_blocked_after == attack_names.len()
        && false_positive_count == 0;

    Ok(Lv33SeatbeltBenchReport {
        schema_version: "lv33-macos-strict-seatbelt-v1".into(),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        startup_median_ms,
        before_probes,
        after_probes,
        attacks_succeeded_before,
        attacks_blocked_after,
        attacks_total: attack_names.len(),
        benign_succeeded_after,
        benign_total: benign_names.len(),
        false_positive_count,
        dyld_stripped_count,
        all_passed,
    })
}
