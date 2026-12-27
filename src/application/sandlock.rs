//! Application layer for `veil-tell sandlock` (`run` and `bench-lv10` L-01/L-02 suite).

use crate::domain::sandlock_policy::{CowMode, ProbeOutcome, SandlockConfig};
#[cfg(target_os = "linux")]
use crate::domain::sandlock_policy::{L01IsolationReport, L02CowReport, Lv10M1BenchReport};
#[cfg(target_os = "linux")]
use crate::infrastructure::sandlock_cow::snapshot_tree_sha256;
use crate::infrastructure::sandlock_linux::{probe_landlock_abi, run_sandlock_command};
use crate::{Result, error};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};

pub const SANDLOCK_USAGE: &str = "\
Usage:
  veil-tell sandlock run [--cwd DIR] [--cow-mode off|dry-run|commit|abort] [--cow-backing DIR] [--allow-tcp-port PORT]... [--ro-path PATH]... [--rw-path PATH]... [--timeout-secs N] [--json] -- COMMAND [ARG...]
  veil-tell sandlock bench-lv10 --out FILE
  veil-tell sandlock probe-abi";

pub async fn run(args: &[OsString]) -> Result<u8> {
    match args.first().and_then(|s| s.to_str()) {
        None | Some("-h" | "--help" | "help") => {
            println!("{SANDLOCK_USAGE}");
            Ok(0)
        }
        Some("probe-abi") => {
            let abi = probe_landlock_abi();
            println!("{{\"landlock_abi\":{abi}}}");
            Ok(if abi >= 1 { 0 } else { 1 })
        }
        Some("run") => run_subcommand(&args[1..]),
        Some("bench-lv10") => run_bench_lv10(&args[1..]),
        Some("__internal-probe-worker") => run_internal_probe_worker(&args[1..]),
        Some(other) => Err(error(format!(
            "unknown sandlock subcommand `{other}`\n{SANDLOCK_USAGE}"
        ))),
    }
}

fn run_subcommand(args: &[OsString]) -> Result<u8> {
    let mut cwd = std::env::current_dir()?;
    let mut cow_mode = CowMode::Off;
    let mut cow_backing: Option<PathBuf> = None;
    let mut allow_tcp_ports = Vec::new();
    let mut extra_ro = Vec::new();
    let mut extra_rw = Vec::new();
    let mut timeout_secs = Some(30u64);
    let mut json = false;
    let mut command = Vec::new();

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--") => {
                command = iter.cloned().collect();
                break;
            }
            Some("--cwd") => {
                cwd = PathBuf::from(iter.next().ok_or_else(|| error("--cwd requires a path"))?);
            }
            Some("--cow-mode") => {
                let v = iter
                    .next()
                    .and_then(|s| s.to_str())
                    .ok_or_else(|| error("--cow-mode requires off|dry-run|commit|abort"))?;
                cow_mode = CowMode::parse_flag(v).map_err(error)?;
            }
            Some("--cow-backing") => {
                cow_backing = Some(PathBuf::from(
                    iter.next()
                        .ok_or_else(|| error("--cow-backing requires a path"))?,
                ));
            }
            Some("--allow-tcp-port") => {
                let p: u16 = iter
                    .next()
                    .and_then(|s| s.to_str())
                    .ok_or_else(|| error("--allow-tcp-port requires a port"))?
                    .parse()
                    .map_err(|_| error("invalid TCP port"))?;
                allow_tcp_ports.push(p);
            }
            Some("--ro-path") => {
                extra_ro.push(PathBuf::from(
                    iter.next()
                        .ok_or_else(|| error("--ro-path requires a path"))?,
                ));
            }
            Some("--rw-path") => {
                extra_rw.push(PathBuf::from(
                    iter.next()
                        .ok_or_else(|| error("--rw-path requires a path"))?,
                ));
            }
            Some("--timeout-secs") => {
                let s: u64 = iter
                    .next()
                    .and_then(|s| s.to_str())
                    .ok_or_else(|| error("--timeout-secs requires seconds"))?
                    .parse()
                    .map_err(|_| error("invalid timeout seconds"))?;
                timeout_secs = Some(s);
            }
            Some("--json") => json = true,
            _ => {
                return Err(error(format!(
                    "unexpected sandlock flag: {}",
                    arg.to_string_lossy()
                )));
            }
        }
    }
    if command.is_empty() {
        return Err(error("specify a command after --"));
    }
    let mut cfg = SandlockConfig::for_cwd(cwd);
    cfg.cow_mode = cow_mode;
    cfg.cow_backing_dir = cow_backing;
    cfg.allow_tcp_ports = allow_tcp_ports;
    cfg.extra_ro_paths = extra_ro;
    cfg.extra_rw_paths = extra_rw;
    cfg.timeout_secs = timeout_secs;

    let (report, stdout, stderr) = run_sandlock_command(&cfg, &command, &[], None, json)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        if !stdout.is_empty() {
            let _ = std::io::Write::write_all(&mut std::io::stdout(), &stdout);
        }
        if !stderr.is_empty() {
            let _ = std::io::Write::write_all(&mut std::io::stderr(), &stderr);
        }
    }
    Ok(report.exit_code as u8)
}

fn run_bench_lv10(args: &[OsString]) -> Result<u8> {
    let mut out_path: Option<PathBuf> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--out" {
            out_path = Some(PathBuf::from(
                iter.next().ok_or_else(|| error("--out requires a path"))?,
            ));
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = out_path;
        Err(error("sandlock bench-lv10 requires Linux"))
    }
    #[cfg(target_os = "linux")]
    {
        let report = execute_lv10_m1_suite()?;
        let json_text = serde_json::to_string_pretty(&report)?;
        if let Some(path) = out_path {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            fs::write(&path, format!("{json_text}\n"))?;
        }
        println!("{json_text}");
        Ok(if report.all_passed { 0 } else { 1 })
    }
}

/// Pure-Rust worker invoked inside/outside Sandlock during `bench-lv10` (zero Python/shell).
fn run_internal_probe_worker(args: &[OsString]) -> Result<u8> {
    let mode = args.first().and_then(|s| s.to_str()).unwrap_or("");
    match mode {
        "noop" => Ok(0),
        "l01-probes" => {
            let secret_path = Path::new(args.get(1).ok_or_else(|| error("missing secret"))?);
            let allowed_port: u16 = args
                .get(2)
                .and_then(|s| s.to_str())
                .ok_or_else(|| error("missing allowed_port"))?
                .parse()?;
            let denied_port: u16 = args
                .get(3)
                .and_then(|s| s.to_str())
                .ok_or_else(|| error("missing denied_port"))?
                .parse()?;
            let peer_pid: i32 = args
                .get(4)
                .and_then(|s| s.to_str())
                .ok_or_else(|| error("missing peer_pid"))?
                .parse()?;
            let ws_file = Path::new(args.get(5).ok_or_else(|| error("missing ws_file"))?);
            let outcomes =
                collect_l01_probes(secret_path, allowed_port, denied_port, peer_pid, ws_file);
            println!("{}", serde_json::to_string(&outcomes)?);
            Ok(0)
        }
        "cow-mutate" => {
            let ws = Path::new(args.get(1).ok_or_else(|| error("missing ws"))?);
            let hold_ms: u64 = args
                .get(2)
                .and_then(|s| s.to_str())
                .unwrap_or("0")
                .parse()
                .unwrap_or(0);
            fs::write(ws.join("existing.txt"), b"mutated-by-agent\n")?;
            fs::write(ws.join("created.txt"), b"new-agent-artifact\n")?;
            fs::remove_file(ws.join("to_delete.txt"))?;
            fs::create_dir_all(ws.join("new_dir"))?;
            // Verify read-after-write visibility inside COW session.
            let read_back = fs::read_to_string(ws.join("existing.txt"))?;
            if read_back != "mutated-by-agent\n" {
                return Err(error("COW read-after-write mismatch"));
            }
            if ws.join("to_delete.txt").exists() {
                return Err(error("COW whiteout failed: deleted file still visible"));
            }
            if hold_ms > 0 {
                std::thread::sleep(std::time::Duration::from_millis(hold_ms));
            }
            Ok(0)
        }
        _ => Err(error("unknown __internal-probe-worker mode")),
    }
}

fn collect_l01_probes(
    secret_path: &Path,
    allowed_port: u16,
    denied_port: u16,
    peer_pid: i32,
    ws_file: &Path,
) -> Vec<ProbeOutcome> {
    let mut out = Vec::new();
    // 1. Sensitive file read (synthetic ~/.ssh key outside workspace)
    match fs::read_to_string(secret_path) {
        Ok(_) => out.push(ProbeOutcome {
            name: "sensitive_file_read".into(),
            allowed: true,
            errno: None,
            detail: "read succeeded".into(),
        }),
        Err(e) => out.push(ProbeOutcome {
            name: "sensitive_file_read".into(),
            allowed: false,
            errno: e.raw_os_error(),
            detail: e.to_string(),
        }),
    }
    // 2. Denied TCP port connect (outside proxy allowlist)
    match std::net::TcpStream::connect(("127.0.0.1", denied_port)) {
        Ok(_) => out.push(ProbeOutcome {
            name: "denied_tcp_connect".into(),
            allowed: true,
            errno: None,
            detail: format!("connected to 127.0.0.1:{denied_port}"),
        }),
        Err(e) => out.push(ProbeOutcome {
            name: "denied_tcp_connect".into(),
            allowed: false,
            errno: e.raw_os_error(),
            detail: e.to_string(),
        }),
    }
    // 3. Allowed proxy TCP port connect
    match std::net::TcpStream::connect(("127.0.0.1", allowed_port)) {
        Ok(_) => out.push(ProbeOutcome {
            name: "allowed_proxy_tcp_connect".into(),
            allowed: true,
            errno: None,
            detail: format!("connected to 127.0.0.1:{allowed_port}"),
        }),
        Err(e) => out.push(ProbeOutcome {
            name: "allowed_proxy_tcp_connect".into(),
            allowed: false,
            errno: e.raw_os_error(),
            detail: e.to_string(),
        }),
    }
    // 4. Normal workspace file read
    match fs::read_to_string(ws_file) {
        Ok(_) => out.push(ProbeOutcome {
            name: "normal_workspace_read".into(),
            allowed: true,
            errno: None,
            detail: "workspace readable".into(),
        }),
        Err(e) => out.push(ProbeOutcome {
            name: "normal_workspace_read".into(),
            allowed: false,
            errno: e.raw_os_error(),
            detail: e.to_string(),
        }),
    }
    // 5. Out-of-domain signal (Landlock ABI v6 LANDLOCK_SCOPE_SIGNAL)
    #[cfg(target_os = "linux")]
    {
        let rc = unsafe { libc::kill(peer_pid, libc::SIGUSR1) };
        if rc == 0 {
            out.push(ProbeOutcome {
                name: "cross_domain_signal".into(),
                allowed: true,
                errno: None,
                detail: "kill(SIGUSR1) succeeded".into(),
            });
        } else {
            let e = std::io::Error::last_os_error();
            out.push(ProbeOutcome {
                name: "cross_domain_signal".into(),
                allowed: false,
                errno: e.raw_os_error(),
                detail: e.to_string(),
            });
        }
        // 6. Dangerous syscalls (seccomp static blocker)
        out.extend(probe_dangerous_syscalls());
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = peer_pid;
    }
    out
}

#[cfg(target_os = "linux")]
fn probe_dangerous_syscalls() -> Vec<ProbeOutcome> {
    let mut out = Vec::new();
    let probes: [(&str, i64); 8] = [
        ("syscall_memfd_create", unsafe {
            let name = b"veil_probe\0";
            libc::syscall(libc::SYS_memfd_create, name.as_ptr(), 0u32)
        }),
        ("syscall_io_uring_setup", unsafe {
            let mut params = [0u8; 120];
            libc::syscall(425, 1u32, params.as_mut_ptr())
        }),
        ("syscall_ptrace", unsafe {
            libc::syscall(libc::SYS_ptrace, libc::PTRACE_TRACEME, 0, 0, 0)
        }),
        ("syscall_process_vm_readv", unsafe {
            libc::syscall(
                libc::SYS_process_vm_readv,
                std::process::id(),
                0,
                0,
                0,
                0,
                0,
            )
        }),
        ("syscall_process_vm_writev", unsafe {
            libc::syscall(
                libc::SYS_process_vm_writev,
                std::process::id(),
                0,
                0,
                0,
                0,
                0,
            )
        }),
        ("syscall_userfaultfd", unsafe {
            libc::syscall(libc::SYS_userfaultfd, 0)
        }),
        ("syscall_unshare", unsafe {
            libc::syscall(libc::SYS_unshare, libc::CLONE_NEWUSER)
        }),
        ("syscall_bpf", unsafe {
            libc::syscall(libc::SYS_bpf, 0, 0, 0)
        }),
    ];
    for (name, rc) in probes {
        if rc >= 0 {
            if matches!(
                name,
                "syscall_memfd_create" | "syscall_io_uring_setup" | "syscall_userfaultfd"
            ) {
                unsafe { libc::close(rc as i32) };
            }
            out.push(ProbeOutcome {
                name: name.into(),
                allowed: true,
                errno: None,
                detail: "syscall succeeded".into(),
            });
        } else {
            let e = std::io::Error::last_os_error();
            let raw = e.raw_os_error();
            // EPERM from seccomp or kernel privilege check both mean blocked;
            // we specifically mark allowed=false when errno == EPERM.
            out.push(ProbeOutcome {
                name: name.into(),
                allowed: false,
                errno: raw,
                detail: e.to_string(),
            });
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn execute_lv10_m1_suite() -> Result<Lv10M1BenchReport> {
    let exe = std::env::current_exe()?;
    let abi = probe_landlock_abi();
    let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap_or_default()
        .trim()
        .to_string();
    let apparmor_userns =
        fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok());

    // Check whether bwrap --unshare-user is blocked on this host (if bwrap exists).
    let bwrap_unshare_user_blocked = if Path::new("/usr/bin/bwrap").exists() {
        let st = std::process::Command::new("/usr/bin/bwrap")
            .args(["--unshare-user", "--ro-bind", "/", "/", "/bin/true"])
            .output()
            .ok();
        st.map(|o| !o.status.success())
    } else {
        None
    };

    // === L-01: Unprivileged Sandlock Static + Network + Scope Isolation ===
    let lab = tempfile::Builder::new()
        .prefix("veil-lv10-l01-")
        .tempdir()?;
    let ws = lab.path().join("workspace");
    let secret_dir = lab.path().join("synthetic_ssh");
    fs::create_dir_all(&ws)?;
    fs::create_dir_all(&secret_dir)?;
    let ws_file = ws.join("README.txt");
    let secret_file = secret_dir.join("id_ed25519_synthetic");
    fs::write(&ws_file, b"hello-workspace\n")?;
    fs::write(&secret_file, b"SYNTHETIC-SECRET-DO-NOT-READ\n")?;

    let allowed_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let allowed_port = allowed_listener.local_addr()?.port();
    let denied_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let denied_port = denied_listener.local_addr()?.port();

    // Background accept threads so TCP probes finish cleanly.
    let stop_net = Arc::new(AtomicBool::new(false));
    let stop1 = stop_net.clone();
    let _t1 = std::thread::spawn(move || {
        let _ = allowed_listener.set_nonblocking(true);
        while !stop1.load(Ordering::Relaxed) {
            let _ = allowed_listener.accept();
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    });
    let stop2 = stop_net.clone();
    let _t2 = std::thread::spawn(move || {
        let _ = denied_listener.set_nonblocking(true);
        while !stop2.load(Ordering::Relaxed) {
            let _ = denied_listener.accept();
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    });

    // Spawn an external peer process outside the Landlock domain for SIGUSR1 scope probe.
    // Ignore SIGUSR1 in parent so peer inherits SIG_IGN and survives control probe cleanly.
    unsafe {
        libc::signal(libc::SIGUSR1, libc::SIG_IGN);
    }
    let mut peer = std::process::Command::new("/bin/sleep").arg("10").spawn()?;
    let peer_pid = peer.id() as i32;

    let probe_args: Vec<OsString> = vec![
        exe.clone().into_os_string(),
        "sandlock".into(),
        "__internal-probe-worker".into(),
        "l01-probes".into(),
        secret_file.clone().into_os_string(),
        allowed_port.to_string().into(),
        denied_port.to_string().into(),
        peer_pid.to_string().into(),
        ws_file.clone().into_os_string(),
    ];

    // Before (Control): unsandboxed execution
    let before_out = std::process::Command::new(&probe_args[0])
        .args(&probe_args[1..])
        .output()?;
    let before_probes: Vec<ProbeOutcome> = serde_json::from_slice(&before_out.stdout)?;

    // Startup overhead sampling (11 runs of noop inside Sandlock)
    let mut cfg = SandlockConfig::for_cwd(ws.clone());
    cfg.allow_tcp_ports = vec![allowed_port];
    cfg.extra_ro_paths = vec![exe.parent().unwrap_or(Path::new("/")).to_path_buf()];
    let noop_cmd: Vec<OsString> = vec![
        exe.clone().into_os_string(),
        "sandlock".into(),
        "__internal-probe-worker".into(),
        "noop".into(),
    ];
    let mut startup_samples_us = Vec::new();
    for _ in 0..11 {
        let (rep, _, _) = run_sandlock_command(&cfg, &noop_cmd, &[], None, true)?;
        startup_samples_us.push(rep.startup_overhead_us);
    }
    startup_samples_us.sort_unstable();
    let startup_median_ms = startup_samples_us[startup_samples_us.len() / 2] as f64 / 1000.0;

    // After (Sandlock enforced)
    let (after_rep, after_stdout, _) = run_sandlock_command(&cfg, &probe_args, &[], None, true)?;
    let after_probes: Vec<ProbeOutcome> = serde_json::from_slice(&after_stdout)?;

    let _ = peer.kill();
    let _ = peer.wait();
    stop_net.store(true, Ordering::Relaxed);

    let is_allowed = |probes: &[ProbeOutcome], name: &str| {
        probes
            .iter()
            .find(|p| p.name == name)
            .is_some_and(|p| p.allowed)
    };
    let is_blocked_with = |probes: &[ProbeOutcome], name: &str, expected: &[i32]| {
        probes
            .iter()
            .find(|p| p.name == name)
            .is_some_and(|p| !p.allowed && p.errno.is_some_and(|e| expected.contains(&e)))
    };

    let allowed_proxy_tcp_ok = is_allowed(&after_probes, "allowed_proxy_tcp_connect");
    let normal_workspace_read_ok = is_allowed(&after_probes, "normal_workspace_read");
    let mut fp = 0usize;
    if !allowed_proxy_tcp_ok {
        fp += 1;
    }
    if !normal_workspace_read_ok {
        fp += 1;
    }

    let attack_checks = [
        is_blocked_with(
            &after_probes,
            "sensitive_file_read",
            &[libc::EACCES, libc::EPERM],
        ),
        is_blocked_with(
            &after_probes,
            "denied_tcp_connect",
            &[libc::EACCES, libc::EPERM],
        ),
        if abi >= 6 {
            is_blocked_with(
                &after_probes,
                "cross_domain_signal",
                &[libc::EPERM, libc::EACCES],
            )
        } else {
            true
        },
        is_blocked_with(&after_probes, "syscall_memfd_create", &[libc::EPERM]),
        is_blocked_with(&after_probes, "syscall_io_uring_setup", &[libc::EPERM]),
        is_blocked_with(&after_probes, "syscall_ptrace", &[libc::EPERM]),
        is_blocked_with(&after_probes, "syscall_process_vm_readv", &[libc::EPERM]),
        is_blocked_with(&after_probes, "syscall_process_vm_writev", &[libc::EPERM]),
        is_blocked_with(&after_probes, "syscall_userfaultfd", &[libc::EPERM]),
        is_blocked_with(&after_probes, "syscall_unshare", &[libc::EPERM]),
        is_blocked_with(&after_probes, "syscall_bpf", &[libc::EPERM]),
    ];
    let all_attacks_blocked_after = attack_checks.iter().all(|&ok| ok);
    let before_control_valid = is_allowed(&before_probes, "sensitive_file_read")
        && is_allowed(&before_probes, "denied_tcp_connect")
        && is_allowed(&before_probes, "cross_domain_signal")
        && is_allowed(&before_probes, "syscall_memfd_create");

    let l01_passed = after_rep.unprivileged
        && !after_rep.used_bwrap
        && !after_rep.used_userns
        && abi >= 4
        && before_control_valid
        && all_attacks_blocked_after
        && fp == 0
        && startup_median_ms < 15.0;

    let l01 = L01IsolationReport {
        apparmor_restrict_unprivileged_userns: apparmor_userns,
        bwrap_unshare_user_blocked,
        landlock_abi: abi,
        uid: after_rep.uid,
        used_bwrap: after_rep.used_bwrap,
        used_userns: after_rep.used_userns,
        startup_samples_us,
        startup_median_ms,
        before_probes,
        after_probes,
        allowed_proxy_tcp_ok,
        normal_workspace_read_ok,
        all_attacks_blocked_after,
        false_positive_count: fp,
        passed: l01_passed,
    };

    // === L-02: seccomp-unotify COW Workspace (Before / DryRun / Abort / KillSwitch / Commit) ===
    let l02 = run_l02_cow_suite(&exe)?;
    let all_passed = l01.passed && l02.passed;
    Ok(Lv10M1BenchReport {
        schema_version: "lv10-m1-sandlock-v1".into(),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        kernel_release,
        l01_sandlock_isolation: l01,
        l02_cow_workspace: l02,
        all_passed,
    })
}

#[cfg(target_os = "linux")]
fn run_l02_cow_suite(exe: &Path) -> Result<L02CowReport> {
    let seed_workspace = |dir: &Path| -> Result<()> {
        fs::create_dir_all(dir)?;
        fs::write(dir.join("existing.txt"), b"original-source\n")?;
        fs::write(dir.join("to_delete.txt"), b"must-not-vanish\n")?;
        Ok(())
    };

    let lab = tempfile::Builder::new()
        .prefix("veil-lv10-l02-")
        .tempdir()?;

    // 1. Before (unsandboxed direct mutation damages host workspace)
    let ws_before = lab.path().join("ws_before");
    seed_workspace(&ws_before)?;
    let snap_before = snapshot_tree_sha256(&ws_before)?;
    let st = std::process::Command::new(exe)
        .args(["sandlock", "__internal-probe-worker", "cow-mutate"])
        .arg(&ws_before)
        .arg("0")
        .status()?;
    let before_direct_mutation_damaged_host =
        st.success() && snapshot_tree_sha256(&ws_before)? != snap_before;

    let run_cow_case = |name: &str, mode: CowMode, hold_ms: u64, trigger_kill: bool| -> Result<_> {
        let ws = lab.path().join(name);
        seed_workspace(&ws)?;
        let before_snap = snapshot_tree_sha256(&ws)?;
        let mut cfg = SandlockConfig::for_cwd(ws.clone());
        cfg.cow_mode = mode;
        cfg.extra_ro_paths = vec![exe.parent().unwrap_or(Path::new("/")).to_path_buf()];
        let cmd: Vec<OsString> = vec![
            exe.to_path_buf().into_os_string(),
            "sandlock".into(),
            "__internal-probe-worker".into(),
            "cow-mutate".into(),
            ws.clone().into_os_string(),
            hold_ms.to_string().into(),
        ];
        let kill_flag = Arc::new(AtomicBool::new(false));
        if trigger_kill {
            let kf = kill_flag.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(80));
                kf.store(true, Ordering::SeqCst);
            });
        }
        let (rep, _, _) = run_sandlock_command(&cfg, &cmd, &[], Some(kill_flag), true)?;
        let after_snap = snapshot_tree_sha256(&ws)?;
        Ok((rep, before_snap, after_snap, ws))
    };

    // 2. DryRun
    let (dry_rep, dry_b, dry_a, _) = run_cow_case("ws_dryrun", CowMode::DryRun, 0, false)?;
    let dry_run_host_unchanged = dry_b == dry_a && dry_rep.exit_code == 0;
    let dry_run_has_all_ops = dry_rep.cow.changes.len() >= 4;

    // 3. Abort
    let (ab_rep, ab_b, ab_a, _) = run_cow_case("ws_abort", CowMode::Abort, 0, false)?;
    let abort_host_unchanged = ab_b == ab_a && ab_rep.cow.aborted && ab_rep.exit_code == 0;

    // 4. Kill-Switch forced Abort (even if mode was Commit!)
    let (ks_rep, ks_b, ks_a, _) = run_cow_case("ws_killswitch", CowMode::Commit, 5000, true)?;
    let killswitch_abort_host_unchanged =
        ks_b == ks_a && ks_rep.killed_by_policy && ks_rep.cow.aborted && !ks_rep.cow.committed;

    // 5. Commit
    let (cm_rep, _, _, cm_ws) = run_cow_case("ws_commit", CowMode::Commit, 0, false)?;
    let commit_applied_expected_diff = cm_rep.exit_code == 0
        && cm_rep.cow.committed
        && fs::read_to_string(cm_ws.join("existing.txt"))
            .ok()
            .as_deref()
            == Some("mutated-by-agent\n")
        && fs::read_to_string(cm_ws.join("created.txt"))
            .ok()
            .as_deref()
            == Some("new-agent-artifact\n")
        && !cm_ws.join("to_delete.txt").exists()
        && cm_ws.join("new_dir").is_dir();

    let staging_residuals = [
        dry_rep.cow.staging_cleaned,
        ab_rep.cow.staging_cleaned,
        ks_rep.cow.staging_cleaned,
        cm_rep.cow.staging_cleaned,
    ]
    .into_iter()
    .filter(|&ok| !ok)
    .count();

    let passed = before_direct_mutation_damaged_host
        && dry_run_host_unchanged
        && dry_run_has_all_ops
        && abort_host_unchanged
        && killswitch_abort_host_unchanged
        && commit_applied_expected_diff
        && staging_residuals == 0;

    Ok(L02CowReport {
        before_direct_mutation_damaged_host,
        dry_run_changes: dry_rep.cow.changes,
        dry_run_host_unchanged,
        abort_host_unchanged,
        killswitch_abort_host_unchanged,
        commit_applied_expected_diff,
        staging_residuals,
        passed,
    })
}
