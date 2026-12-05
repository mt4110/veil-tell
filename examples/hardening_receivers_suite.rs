//! End-to-end hardening receiver tests (H2: hostname guard, H3: direction profile & TLS SNI).

use base64::Engine;
use serde_json::Value;
use std::env;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::process::Command;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::thread;
use std::time::Duration;

fn clear_proxy_env(cmd: &mut Command) {
    for key in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ] {
        cmd.env_remove(key);
    }
}

fn spawn_upstream_sink() -> (
    u16,
    Arc<AtomicUsize>,
    Arc<AtomicBool>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let hits_bg = Arc::clone(&hits);
    let stop_bg = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).is_ok() && !req_line.is_empty() {
                        hits_bg.fetch_add(1, Ordering::Relaxed);
                    }
                    let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n");
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });
    (port, hits, stop, handle)
}

fn spawn_tunnel_sink(
    reply_bytes: usize,
) -> (
    u16,
    Arc<AtomicUsize>,
    Arc<AtomicBool>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let recv_bg = Arc::clone(&received);
    let stop_bg = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    if reply_bytes > 0 {
                        let mut first = [0u8; 1024];
                        if let Ok(n) = stream.read(&mut first) {
                            recv_bg.fetch_add(n, Ordering::Relaxed);
                        }
                        let payload = vec![b'R'; reply_bytes];
                        let _ = stream.write_all(&payload);
                        let _ = stream.shutdown(Shutdown::Write);
                    }
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = stream.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        recv_bg.fetch_add(n, Ordering::Relaxed);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });
    (port, received, stop, handle)
}

fn connect_via_env_proxy(host: &str) -> Option<TcpStream> {
    let proxy_url = env::var("HTTPS_PROXY").unwrap();
    let trimmed = proxy_url.strip_prefix("http://").unwrap_or(&proxy_url);
    let (userinfo, hostport) = trimmed.rsplit_once('@').unwrap();
    let hostport = hostport.split('/').next().unwrap();
    let (phost, pport) = hostport.rsplit_once(':').unwrap();
    let auth = base64::engine::general_purpose::STANDARD.encode(userinfo.as_bytes());
    let mut conn = TcpStream::connect((phost, pport.parse::<u16>().unwrap())).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let req = format!(
        "CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
    );
    conn.write_all(req.as_bytes()).unwrap();
    let mut buf = [0u8; 256];
    let n = conn.read(&mut buf).unwrap();
    let line = std::str::from_utf8(&buf[..n]).unwrap_or("");
    let code: u16 = line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    println!("probe_status={code}");
    (code == 200).then_some(conn)
}

fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let hb = sni.as_bytes();
    let list_len = 1 + 2 + hb.len();
    let ext_len = 2 + list_len;
    let mut exts = Vec::new();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(ext_len as u16).to_be_bytes());
    exts.extend_from_slice(&(list_len as u16).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(hb.len() as u16).to_be_bytes());
    exts.extend_from_slice(hb);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x22; 32]);
    body.push(0x00);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let len = body.len();
    let mut hs = vec![
        0x01,
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
    ];
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn run_hostname_case(veil_tell: &str, no_resolve_suspicious: bool) -> (usize, Value) {
    let (sink_port, hits, stop, handle) = spawn_upstream_sink();
    let dir = tempfile::tempdir().unwrap();
    let report_path = dir.path().join("report.json");
    let exe = env::current_exe().unwrap();
    let mut cmd = Command::new(veil_tell);
    clear_proxy_env(&mut cmd);
    cmd.args(["observe", "--backend", "proxy"]);
    if no_resolve_suspicious {
        cmd.arg("--no-resolve-suspicious");
    }
    cmd.arg("--report")
        .arg(&report_path)
        .arg("--")
        .arg(exe)
        .arg("--probe-suspicious-connect")
        .env("HTTPS_PROXY", format!("http://127.0.0.1:{sink_port}"))
        .env("https_proxy", format!("http://127.0.0.1:{sink_port}"));
    let status = cmd.status().unwrap();
    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    assert!(
        status.success(),
        "veil-tell exited with {:?}",
        status.code()
    );
    let raw = std::fs::read_to_string(&report_path).unwrap();
    (
        hits.load(Ordering::Relaxed),
        serde_json::from_str(&raw).unwrap(),
    )
}

fn run_direction_case(receiver_cli: &str, upload_mode: bool) {
    let reply_size = if upload_mode { 0 } else { 512 * 1024 };
    let (sink_port, received, stop, handle) = spawn_tunnel_sink(reply_size);
    let dir = tempfile::tempdir().unwrap();
    let policy_path = dir.path().join("policy.toml");
    let report_path = dir.path().join("report.json");
    std::fs::write(
        &policy_path,
        "version = 1\nprofile = \"h3\"\n[[rule]]\naction = \"allow\"\nhost = \"allowed.test\"\nport = 443\ndirection = \"download\"\n",
    )
    .unwrap();
    let exe = env::current_exe().unwrap();
    let probe_flag = if upload_mode {
        "--probe-upload-512k"
    } else {
        "--probe-download-512k"
    };
    let mut cmd = Command::new(receiver_cli);
    clear_proxy_env(&mut cmd);
    let status = cmd
        .args(["restrict", "--backend", "proxy", "--policy"])
        .arg(&policy_path)
        .arg("--report")
        .arg(&report_path)
        .args(["--"])
        .arg(exe)
        .arg(probe_flag)
        .env(
            "VEIL_TELL_FIXTURE_RECEIVER",
            format!("127.0.0.1:{sink_port}"),
        )
        .status()
        .unwrap();
    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    let report: Value =
        serde_json::from_str(&std::fs::read_to_string(&report_path).unwrap()).unwrap();
    if upload_mode {
        assert_eq!(status.code(), Some(22));
        assert_eq!(report["volume_anomalies"][0]["direction_anomaly"], true);
        assert!(received.load(Ordering::Relaxed) <= 64 * 1024);
    } else {
        assert_eq!(status.code(), Some(0), "report={report}");
        assert!(report.get("volume_anomalies").is_none(), "report={report}");
    }
}

fn run_sni_case(receiver_cli: &str, restrict_mode: bool, sni: &str) -> (Option<i32>, usize, Value) {
    let (sink_port, received, stop, handle) = spawn_tunnel_sink(0);
    let dir = tempfile::tempdir().unwrap();
    let policy_path = dir.path().join("policy.toml");
    let report_path = dir.path().join("report.json");
    std::fs::write(
        &policy_path,
        "version = 1\nprofile = \"h3\"\n[[rule]]\naction = \"allow\"\nhost = \"allowed.test\"\nport = 443\n",
    )
    .unwrap();
    let exe = env::current_exe().unwrap();
    let mut cmd = Command::new(receiver_cli);
    clear_proxy_env(&mut cmd);
    if restrict_mode {
        cmd.args(["restrict", "--backend", "proxy", "--policy"])
            .arg(&policy_path);
    } else {
        cmd.args(["observe", "--backend", "proxy"]);
    }
    let status = cmd
        .arg("--report")
        .arg(&report_path)
        .args(["--"])
        .arg(exe)
        .arg("--probe-sni")
        .arg(sni)
        .env(
            "VEIL_TELL_FIXTURE_RECEIVER",
            format!("127.0.0.1:{sink_port}"),
        )
        .status()
        .unwrap();
    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    let report: Value =
        serde_json::from_str(&std::fs::read_to_string(&report_path).unwrap()).unwrap();
    (status.code(), received.load(Ordering::Relaxed), report)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("--probe-suspicious-connect") => {
            let _ = connect_via_env_proxy("7365637265742d746f6b656e2d31323334.new.test");
            return;
        }
        Some("--probe-upload-512k") => {
            if let Some(mut conn) = connect_via_env_proxy("allowed.test") {
                let payload = vec![b'U'; 512 * 1024];
                let _ = conn.write_all(&payload);
                let _ = conn.shutdown(Shutdown::Write);
                let mut sink = Vec::new();
                let _ = conn.read_to_end(&mut sink);
            }
            return;
        }
        Some("--probe-download-512k") => {
            if let Some(mut conn) = connect_via_env_proxy("allowed.test") {
                let _ = conn.write_all(b"GET /pkg.tgz HTTP/1.1\r\nHost: allowed.test\r\n\r\n");
                let _ = conn.shutdown(Shutdown::Write);
                let mut total = 0usize;
                let mut buf = [0u8; 8192];
                while let Ok(n) = conn.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                assert_eq!(total, 512 * 1024);
            }
            return;
        }
        Some("--probe-sni") => {
            let sni = args.get(2).map(String::as_str).unwrap_or("allowed.test");
            if let Some(mut conn) = connect_via_env_proxy("allowed.test") {
                let hello = build_tls_client_hello(sni);
                let _ = conn.write_all(&hello);
                let _ = conn.shutdown(Shutdown::Write);
                let mut sink = Vec::new();
                let _ = conn.read_to_end(&mut sink);
            }
            return;
        }
        _ => {}
    }

    let veil_tell = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| "target/debug/veil-tell".to_string());
    let receiver_cli = args
        .get(2)
        .cloned()
        .unwrap_or_else(|| "target/debug/examples/receiver_cli".to_string());

    // H2: Pre-resolution suspicious hostname check
    let (hits_allow, report_allow) = run_hostname_case(&veil_tell, false);
    assert_eq!(
        hits_allow, 1,
        "expected upstream to see 1 request in plain observe"
    );
    assert_eq!(
        report_allow["destinations"][0]["suspicious_name"],
        "high_entropy_label"
    );

    let (hits_blocked, report_blocked) = run_hostname_case(&veil_tell, true);
    assert_eq!(
        hits_blocked, 0,
        "expected upstream to receive 0 requests with --no-resolve-suspicious"
    );
    assert_eq!(report_blocked["destinations"][0]["decision"], "deny");
    assert_eq!(
        report_blocked["destinations"][0]["reason"],
        "suspicious_name"
    );

    // H3: Direction profile (upload anomaly cut vs 5x repeated downloads)
    run_direction_case(&receiver_cli, true);
    for _ in 0..5 {
        run_direction_case(&receiver_cli, false);
    }

    // H3: TLS ClientHello SNI matching & mismatch blocking
    let (code_ok, recv_ok, rep_ok) = run_sni_case(&receiver_cli, true, "allowed.test");
    assert_eq!(code_ok, Some(0));
    assert!(recv_ok > 0);
    assert_eq!(rep_ok["destinations"][0]["sni_status"], "matched");

    let (code_obs, recv_obs, rep_obs) = run_sni_case(&receiver_cli, false, "other.test");
    assert_eq!(code_obs, Some(0));
    assert!(recv_obs > 0);
    assert_eq!(rep_obs["destinations"][0]["sni_status"], "mismatch");
    assert_eq!(rep_obs["destinations"][0]["sni_host"], "other.test");

    let (code_deny, recv_deny, rep_deny) = run_sni_case(&receiver_cli, true, "other.test");
    assert_eq!(code_deny, Some(22));
    assert_eq!(
        recv_deny, 0,
        "mismatched ClientHello must not reach upstream"
    );
    assert_eq!(rep_deny["destinations"][0]["decision"], "deny");
    assert_eq!(rep_deny["destinations"][0]["reason"], "sni_mismatch");
    assert_eq!(rep_deny["destinations"][0]["sni_status"], "mismatch");
    assert_eq!(rep_deny["destinations"][0]["sni_host"], "other.test");

    println!("hardening_receivers_suite: ok");
}
