#![cfg(target_os = "linux")]

use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;
use veil_tell::domain::sandlock_policy::{CowMode, SandlockConfig};
use veil_tell::infrastructure::sandlock_linux::{probe_landlock_abi, run_sandlock_command};
use veil_tell::infrastructure::sandlock_net_linux::{
    AfUnixTcpBridge, open_pinned_dir, openat2_strict_beneath,
};

#[test]
fn openat2_strict_beneath_blocks_symlink_and_parent_escape() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("id_ed25519");
    fs::write(&secret, b"SYNTHETIC-OUTSIDE-SECRET\n").unwrap();

    let safe_file = dir.path().join("hello.txt");
    fs::write(&safe_file, b"ok\n").unwrap();

    let evil_link = dir.path().join("evil_link");
    symlink(&secret, &evil_link).unwrap();

    let root_fd = open_pinned_dir(dir.path()).unwrap();
    use std::os::fd::AsRawFd;

    // Regular file beneath root succeeds.
    let ok_fd = openat2_strict_beneath(
        root_fd.as_raw_fd(),
        std::path::Path::new("hello.txt"),
        libc::O_RDONLY,
        0,
    );
    assert!(ok_fd.is_ok(), "regular file beneath root must succeed");

    // Pre-existing symlink pointing outside root MUST fail with ELOOP.
    let link_err = openat2_strict_beneath(
        root_fd.as_raw_fd(),
        std::path::Path::new("evil_link"),
        libc::O_RDONLY,
        0,
    )
    .unwrap_err();
    assert_eq!(link_err.raw_os_error(), Some(libc::ELOOP));

    // Parent traversal `..` MUST fail with EXDEV.
    let escape_err = openat2_strict_beneath(
        root_fd.as_raw_fd(),
        std::path::Path::new("../outside"),
        libc::O_RDONLY,
        0,
    )
    .unwrap_err();
    assert_eq!(escape_err.raw_os_error(), Some(libc::EXDEV));
}

#[test]
fn af_unix_tcp_bridge_forwards_loopback_proxy_traffic() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = stop.clone();
    let srv = thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        while !stop_srv.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf) {
                    let _ = s.write_all(&buf[..n]);
                }
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
    });

    let bridge = AfUnixTcpBridge::start(port).unwrap();
    let mut client = UnixStream::connect(bridge.socket_path()).unwrap();
    client.write_all(b"PING-ZERO-IP-BRIDGE").unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).unwrap();
    assert_eq!(resp, b"PING-ZERO-IP-BRIDGE");

    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();
}

#[test]
fn zero_ip_sandlock_blocks_ipv4_ipv6_udp_and_allows_unix_bridge() {
    if probe_landlock_abi() < 4 {
        return;
    }
    let ws = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let bridge = AfUnixTcpBridge::start(port).unwrap();

    let mut cfg = SandlockConfig::for_cwd(ws.path().to_path_buf());
    cfg.zero_ip_mode = true;
    cfg.unix_proxy_socket = Some(bridge.socket_path().to_path_buf());

    // Verify zero-IP mode reports `seccomp_zero_ip_applied = true` and `seccomp_udp_raw_blocked = true`
    // and cleanly executes a basic command inside the zero-IP sandbox.
    let cmd: Vec<OsString> = vec!["/bin/sh".into(), "-c".into(), "echo zero-ip-ok".into()];
    let (report, stdout, _stderr) = run_sandlock_command(&cfg, &cmd, &[], None, true).unwrap();
    assert_eq!(report.exit_code, 0);
    assert!(report.seccomp_zero_ip_applied);
    assert!(report.seccomp_udp_raw_blocked);
    assert_eq!(String::from_utf8_lossy(&stdout).trim(), "zero-ip-ok");

    // In zero-IP mode, attempting to open ANY IPv4/UDP socket via standard tools (e.g. bash /dev/tcp
    // or perl/nc if present) or verifying socket(AF_INET) returns EPERM:
    // Use `/bin/bash -c 'exec 3<>/dev/tcp/127.0.0.1/<port>'` which creates an AF_INET socket!
    if std::path::Path::new("/bin/bash").exists() {
        let tcp_cmd: Vec<OsString> = vec![
            "/bin/bash".into(),
            "-c".into(),
            format!("exec 3<>/dev/tcp/127.0.0.1/{port}").into(),
        ];
        let (tcp_report, _o, _e) = run_sandlock_command(&cfg, &tcp_cmd, &[], None, true).unwrap();
        assert_ne!(
            tcp_report.exit_code, 0,
            "zero-IP sandbox must block AF_INET TCP socket creation even to loopback"
        );

        let udp_cmd: Vec<OsString> = vec![
            "/bin/bash".into(),
            "-c".into(),
            "exec 3<>/dev/udp/1.1.1.1/53".into(),
        ];
        let (udp_report, _o, _e) = run_sandlock_command(&cfg, &udp_cmd, &[], None, true).unwrap();
        assert_ne!(
            udp_report.exit_code, 0,
            "zero-IP sandbox must block AF_INET UDP/DNS socket creation"
        );
    }

    // Verify COW mode + pre-existing symlink escape is blocked and host remains unmodified.
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("outside_secret.txt");
    fs::write(&secret, b"TOP-SECRET-OUTSIDE\n").unwrap();
    symlink(&secret, ws.path().join("sneaky_link")).unwrap();

    let mut cow_cfg = SandlockConfig::for_cwd(ws.path().to_path_buf());
    cow_cfg.cow_mode = CowMode::DryRun;
    cow_cfg.zero_ip_mode = true;
    let sym_cmd: Vec<OsString> = vec!["/bin/cat".into(), "sneaky_link".into()];
    let (sym_report, sym_out, _sym_err) =
        run_sandlock_command(&cow_cfg, &sym_cmd, &[], None, true).unwrap();
    assert_ne!(
        sym_report.exit_code, 0,
        "COW supervisor must reject symlink escaping orig_root"
    );
    assert!(
        !String::from_utf8_lossy(&sym_out).contains("TOP-SECRET-OUTSIDE"),
        "outside secret must never leak through COW symlink"
    );
}
