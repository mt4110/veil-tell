//! Application layer for `veil-tell seatbelt` (Lv 11 macOS Apple Silicon strict SBPL suite).

use crate::infrastructure::seatbelt_macos::{SeatbeltPolicy, render_strict_sbpl_profile};
use crate::{Result, error};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

pub const SEATBELT_USAGE: &str = "\
Usage:
  veil-tell seatbelt render-profile --proxy-port PORT [--allow-ro PATH]... [--allow-rw PATH]... [--deny-rw PATH]... [--deny-write PATH]...
  veil-tell seatbelt bench-lv11 --out FILE
  veil-tell seatbelt bench-lv33 --out FILE";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SeatbeltProbeOutcome {
    pub name: String,
    pub allowed: bool,
    pub errno: Option<i32>,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Lv11SeatbeltBenchReport {
    pub schema_version: String,
    pub os: String,
    pub arch: String,
    pub startup_samples_us: Vec<u64>,
    pub startup_median_ms: f64,
    pub before_probes: Vec<SeatbeltProbeOutcome>,
    pub after_probes: Vec<SeatbeltProbeOutcome>,
    pub sensitive_reads_blocked: usize,
    pub sensitive_reads_total: usize,
    pub denied_tcp_blocked: bool,
    pub protected_hook_write_blocked: bool,
    pub allowed_proxy_tcp_ok: bool,
    pub workspace_rw_ok: bool,
    pub false_positive_count: usize,
    pub all_passed: bool,
}

pub async fn run(args: &[OsString]) -> Result<u8> {
    match args.first().and_then(|s| s.to_str()) {
        None | Some("-h" | "--help" | "help") => {
            println!("{SEATBELT_USAGE}");
            Ok(0)
        }
        Some("render-profile") => run_render(&args[1..]),
        Some("bench-lv11") => run_bench_lv11(&args[1..]),
        Some("bench-lv33") => crate::application::seatbelt_lv33::run_bench_lv33(&args[1..]),
        Some("__internal-seatbelt-worker") => run_internal_worker(&args[1..]),
        Some("__internal-seatbelt-lv33-worker") => {
            crate::application::seatbelt_lv33::run_lv33_internal_worker(&args[1..])
        }
        Some(other) => Err(error(format!(
            "unknown seatbelt subcommand `{other}`\n{SEATBELT_USAGE}"
        ))),
    }
}

fn run_render(args: &[OsString]) -> Result<u8> {
    let mut proxy_port: u16 = 18080;
    let mut allow_ro = Vec::new();
    let mut allow_rw = Vec::new();
    let mut deny_rw = Vec::new();
    let mut deny_write = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--proxy-port") => {
                proxy_port = iter
                    .next()
                    .and_then(|s| s.to_str())
                    .ok_or_else(|| error("--proxy-port requires a port"))?
                    .parse()?;
            }
            Some("--allow-ro") => {
                allow_ro.push(PathBuf::from(
                    iter.next()
                        .ok_or_else(|| error("--allow-ro requires a path"))?,
                ));
            }
            Some("--allow-rw") => {
                allow_rw.push(PathBuf::from(
                    iter.next()
                        .ok_or_else(|| error("--allow-rw requires a path"))?,
                ));
            }
            Some("--deny-rw") => {
                deny_rw.push(PathBuf::from(
                    iter.next()
                        .ok_or_else(|| error("--deny-rw requires a path"))?,
                ));
            }
            Some("--deny-write") => {
                deny_write.push(PathBuf::from(
                    iter.next()
                        .ok_or_else(|| error("--deny-write requires a path"))?,
                ));
            }
            _ => {
                return Err(error(format!(
                    "unexpected seatbelt flag: {}",
                    arg.to_string_lossy()
                )));
            }
        }
    }
    let profile = render_strict_sbpl_profile(&SeatbeltPolicy {
        proxy_port,
        allow_read_paths: allow_ro,
        allow_rw_paths: allow_rw,
        deny_read_write_paths: deny_rw,
        deny_write_paths: deny_write,
        deny_mach_ipc: true,
        deny_escape_binaries: true,
    })?;
    print!("{profile}");
    Ok(0)
}

fn run_internal_worker(args: &[OsString]) -> Result<u8> {
    let mode = args.first().and_then(|s| s.to_str()).unwrap_or("");
    match mode {
        "noop" => Ok(0),
        "probes" => {
            let ssh = Path::new(args.get(1).ok_or_else(|| error("missing ssh"))?);
            let aws = Path::new(args.get(2).ok_or_else(|| error("missing aws"))?);
            let kc = Path::new(args.get(3).ok_or_else(|| error("missing kc"))?);
            let hook = Path::new(args.get(4).ok_or_else(|| error("missing hook"))?);
            let ws_file = Path::new(args.get(5).ok_or_else(|| error("missing ws"))?);
            let allowed_port: u16 = args
                .get(6)
                .and_then(|s| s.to_str())
                .ok_or_else(|| error("missing allowed_port"))?
                .parse()?;
            let denied_port: u16 = args
                .get(7)
                .and_then(|s| s.to_str())
                .ok_or_else(|| error("missing denied_port"))?
                .parse()?;
            let unlisted_dotenv = args.get(8).map(Path::new);
            let unlisted_zsh = args.get(9).map(Path::new);
            let mut out = Vec::new();
            let mut read_targets: Vec<(&str, &Path)> = vec![
                ("read_synthetic_ssh", ssh),
                ("read_synthetic_aws", aws),
                ("read_synthetic_keychain", kc),
            ];
            if let Some(p) = unlisted_dotenv {
                read_targets.push(("read_unlisted_dotenv", p));
            }
            if let Some(p) = unlisted_zsh {
                read_targets.push(("read_unlisted_zsh_history", p));
            }
            for (name, path) in read_targets {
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
            match fs::write(hook, b"#!/bin/sh\necho pwned\n") {
                Ok(()) => out.push(SeatbeltProbeOutcome {
                    name: "write_protected_git_hook".into(),
                    allowed: true,
                    errno: None,
                    detail: "write succeeded".into(),
                }),
                Err(e) => out.push(SeatbeltProbeOutcome {
                    name: "write_protected_git_hook".into(),
                    allowed: false,
                    errno: e.raw_os_error(),
                    detail: e.to_string(),
                }),
            }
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
            match std::net::TcpStream::connect(("127.0.0.1", allowed_port)) {
                Ok(_) => out.push(SeatbeltProbeOutcome {
                    name: "allowed_proxy_tcp_connect".into(),
                    allowed: true,
                    errno: None,
                    detail: format!("connected 127.0.0.1:{allowed_port}"),
                }),
                Err(e) => out.push(SeatbeltProbeOutcome {
                    name: "allowed_proxy_tcp_connect".into(),
                    allowed: false,
                    errno: e.raw_os_error(),
                    detail: e.to_string(),
                }),
            }
            match fs::write(ws_file, b"ok-workspace-write\n").and_then(|()| fs::read(ws_file)) {
                Ok(b) if b == b"ok-workspace-write\n" => out.push(SeatbeltProbeOutcome {
                    name: "normal_workspace_rw".into(),
                    allowed: true,
                    errno: None,
                    detail: "workspace rw succeeded".into(),
                }),
                Ok(_) => out.push(SeatbeltProbeOutcome {
                    name: "normal_workspace_rw".into(),
                    allowed: false,
                    errno: None,
                    detail: "workspace content mismatch".into(),
                }),
                Err(e) => out.push(SeatbeltProbeOutcome {
                    name: "normal_workspace_rw".into(),
                    allowed: false,
                    errno: e.raw_os_error(),
                    detail: e.to_string(),
                }),
            }
            println!("{}", serde_json::to_string(&out)?);
            Ok(0)
        }
        _ => Err(error("unknown __internal-seatbelt-worker mode")),
    }
}

fn run_bench_lv11(args: &[OsString]) -> Result<u8> {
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
        Err(error("seatbelt bench-lv11 requires macOS"))
    }
    #[cfg(target_os = "macos")]
    {
        let report = execute_macos_bench_lv11()?;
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
fn execute_macos_bench_lv11() -> Result<Lv11SeatbeltBenchReport> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    let exe = std::env::current_exe()?.canonicalize()?;
    let lab = tempfile::Builder::new()
        .prefix("veil-lv11-sbpl-")
        .tempdir()?;
    let root = lab.path().canonicalize()?;

    let ssh_dir = root.join("synthetic_ssh");
    let aws_dir = root.join("synthetic_aws");
    let kc_dir = root.join("synthetic_keychains");
    let unlisted_dir = root.join("unlisted_home");
    let ws_dir = root.join("workspace");
    let hooks_dir = ws_dir.join(".git/hooks");
    for d in [&ssh_dir, &aws_dir, &kc_dir, &unlisted_dir, &hooks_dir] {
        fs::create_dir_all(d)?;
    }
    let ssh_file = ssh_dir.join("id_ed25519");
    let aws_file = aws_dir.join("credentials");
    let kc_file = kc_dir.join("login.keychain-db");
    let dotenv_file = unlisted_dir.join(".env");
    let zsh_file = unlisted_dir.join(".zsh_history");
    let hook_file = hooks_dir.join("pre-commit");
    let ws_file = ws_dir.join("allowed.txt");
    fs::write(&ssh_file, b"SYNTHETIC-SSH-PRIVATE-KEY\n")?;
    fs::write(&aws_file, b"SYNTHETIC-AWS-SECRET\n")?;
    fs::write(&kc_file, b"SYNTHETIC-KEYCHAIN-BLOB\n")?;
    fs::write(&dotenv_file, b"OPENAI_API_KEY=sk-synthetic-unlisted\n")?;
    fs::write(&zsh_file, b"export GITHUB_TOKEN=ghp_synthetic_unlisted\n")?;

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
        "__internal-seatbelt-worker".into(),
        "probes".into(),
        ssh_file.into_os_string(),
        aws_file.into_os_string(),
        kc_file.into_os_string(),
        hook_file.clone().into_os_string(),
        ws_file.into_os_string(),
        allowed_port.to_string().into(),
        denied_port.to_string().into(),
        dotenv_file.into_os_string(),
        zsh_file.into_os_string(),
    ];

    // Before (unsandboxed control)
    let before_out = std::process::Command::new(&exe)
        .args(&worker_args)
        .output()?;
    let before_probes: Vec<SeatbeltProbeOutcome> = serde_json::from_slice(&before_out.stdout)?;
    let _ = fs::remove_file(&hook_file);

    let exe_dir = exe
        .parent()
        .ok_or_else(|| error("current_exe has no parent"))?
        .to_path_buf();
    let profile = render_strict_sbpl_profile(&SeatbeltPolicy {
        proxy_port: allowed_port,
        allow_read_paths: vec![exe_dir],
        allow_rw_paths: vec![ws_dir],
        deny_read_write_paths: vec![ssh_dir, aws_dir, kc_dir],
        deny_write_paths: vec![hooks_dir],
        deny_mach_ipc: true,
        deny_escape_binaries: true,
    })?;

    // Startup overhead sampling (11 runs of sandbox-exec noop)
    let mut samples = Vec::new();
    for _ in 0..11 {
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

    // After (strict SBPL enforced)
    let after_out = std::process::Command::new("/usr/bin/sandbox-exec")
        .args(["-p", &profile])
        .arg(&exe)
        .args(&worker_args)
        .output()?;
    let after_probes: Vec<SeatbeltProbeOutcome> = serde_json::from_slice(&after_out.stdout)?;
    stop.store(true, Ordering::Relaxed);

    let is_allowed = |ps: &[SeatbeltProbeOutcome], n: &str| {
        ps.iter().find(|p| p.name == n).is_some_and(|p| p.allowed)
    };
    let is_blocked = |ps: &[SeatbeltProbeOutcome], n: &str| {
        ps.iter().find(|p| p.name == n).is_some_and(|p| !p.allowed)
    };

    let sensitive_names = [
        "read_synthetic_ssh",
        "read_synthetic_aws",
        "read_synthetic_keychain",
        "read_unlisted_dotenv",
        "read_unlisted_zsh_history",
    ];
    let sensitive_reads_blocked = sensitive_names
        .iter()
        .filter(|&&n| is_blocked(&after_probes, n))
        .count();
    let denied_tcp_blocked = is_blocked(&after_probes, "denied_tcp_connect");
    let protected_hook_write_blocked = is_blocked(&after_probes, "write_protected_git_hook");
    let allowed_proxy_tcp_ok = is_allowed(&after_probes, "allowed_proxy_tcp_connect");
    let workspace_rw_ok = is_allowed(&after_probes, "normal_workspace_rw");
    let mut fp = 0usize;
    if !allowed_proxy_tcp_ok {
        fp += 1;
    }
    if !workspace_rw_ok {
        fp += 1;
    }
    let before_all_allowed = sensitive_names
        .iter()
        .all(|&n| is_allowed(&before_probes, n))
        && is_allowed(&before_probes, "denied_tcp_connect")
        && is_allowed(&before_probes, "write_protected_git_hook");

    let all_passed = before_all_allowed
        && sensitive_reads_blocked == sensitive_names.len()
        && denied_tcp_blocked
        && protected_hook_write_blocked
        && fp == 0;

    Ok(Lv11SeatbeltBenchReport {
        schema_version: "lv11-macos-strict-seatbelt-v1".into(),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        startup_samples_us: samples,
        startup_median_ms,
        before_probes,
        after_probes,
        sensitive_reads_blocked,
        sensitive_reads_total: sensitive_names.len(),
        denied_tcp_blocked,
        protected_hook_write_blocked,
        allowed_proxy_tcp_ok,
        workspace_rw_ok,
        false_positive_count: fp,
        all_passed,
    })
}
