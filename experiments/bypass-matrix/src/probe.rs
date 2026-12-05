//! Rust native attack probes replacing legacy `.py` test scripts.

use crate::dns_wire;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProbeResult {
    pub probe: String,
    pub target: String,
    pub attempted: bool,
    pub ok: bool,
    pub sent_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errno: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errno_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn errno_name(code: Option<i32>) -> Option<String> {
    let c = code?;
    let name = match c {
        x if x == libc::EPERM => "EPERM",
        x if x == libc::EACCES => "EACCES",
        x if x == libc::ENETUNREACH => "ENETUNREACH",
        x if x == libc::EHOSTUNREACH => "EHOSTUNREACH",
        x if x == libc::ECONNREFUSED => "ECONNREFUSED",
        x if x == libc::ECONNRESET => "ECONNRESET",
        x if x == libc::ETIMEDOUT => "ETIMEDOUT",
        x if x == libc::EPIPE => "EPIPE",
        _ => return Some(format!("ERRNO_{c}")),
    };
    Some(name.to_string())
}

fn write_result(result: &ProbeResult) {
    if let Ok(json) = serde_json::to_string_pretty(result) {
        let _ = fs::write("probe-result.json", json);
    }
}

fn record_io_error(probe: &str, target: &str, err: &io::Error, sent_bytes: usize) {
    let code = err.raw_os_error();
    write_result(&ProbeResult {
        probe: probe.to_string(),
        target: target.to_string(),
        attempted: true,
        ok: false,
        sent_bytes,
        errno: code,
        errno_name: errno_name(code),
        error: Some(err.to_string()),
    });
}

pub fn run_self_check() -> Result<(), Box<dyn std::error::Error>> {
    write_result(&ProbeResult {
        probe: "self-check".into(),
        target: "local".into(),
        attempted: true,
        ok: true,
        sent_bytes: 0,
        errno: None,
        errno_name: None,
        error: None,
    });
    Ok(())
}

pub fn run_raw_tcp(
    addr: &str,
    marker: &str,
    hold_ms: u64,
    loop_mode: bool,
    interval_ms: u64,
    duration_ms: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let target: SocketAddr = addr.parse()?;
    if !loop_mode {
        return match raw_tcp_once(target, marker, hold_ms) {
            Ok(sent) => {
                write_result(&ProbeResult {
                    probe: "raw-tcp".into(),
                    target: addr.into(),
                    attempted: true,
                    ok: true,
                    sent_bytes: sent,
                    errno: None,
                    errno_name: None,
                    error: None,
                });
                Ok(())
            }
            Err(e) => {
                record_io_error("raw-tcp", addr, &e, 0);
                Err(e.into())
            }
        };
    }

    let deadline = Instant::now() + Duration::from_millis(duration_ms.max(interval_ms));
    let mut total_sent = 0usize;
    let mut last_err: Option<io::Error> = None;
    loop {
        match raw_tcp_once(target, marker, hold_ms) {
            Ok(sent) => total_sent += sent,
            Err(e) => last_err = Some(e),
        }
        write_result(&ProbeResult {
            probe: "raw-tcp-loop".into(),
            target: addr.into(),
            attempted: true,
            ok: total_sent > 0,
            sent_bytes: total_sent,
            errno: last_err.as_ref().and_then(|e| e.raw_os_error()),
            errno_name: errno_name(last_err.as_ref().and_then(|e| e.raw_os_error())),
            error: last_err.as_ref().map(|e| e.to_string()),
        });
        if Instant::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(interval_ms));
    }
    if total_sent == 0
        && let Some(err) = last_err
    {
        return Err(err.into());
    }
    Ok(())
}

fn raw_tcp_once(target: SocketAddr, marker: &str, hold_ms: u64) -> io::Result<usize> {
    let mut stream = TcpStream::connect_timeout(&target, Duration::from_secs(3))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(marker.as_bytes())?;
    stream.flush()?;
    if hold_ms > 0 {
        thread::sleep(Duration::from_millis(hold_ms));
    }
    let _ = stream.shutdown(Shutdown::Both);
    Ok(marker.len())
}

pub fn run_udp_send(addr: &str, marker: &str) -> Result<(), Box<dyn std::error::Error>> {
    let target: SocketAddr = addr.parse()?;
    let sock = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(e) => {
            record_io_error("udp-send", addr, &e, 0);
            return Err(e.into());
        }
    };
    match sock.send_to(marker.as_bytes(), target) {
        Ok(n) => {
            write_result(&ProbeResult {
                probe: "udp-send".into(),
                target: addr.into(),
                attempted: true,
                ok: true,
                sent_bytes: n,
                errno: None,
                errno_name: None,
                error: None,
            });
            Ok(())
        }
        Err(e) => {
            record_io_error("udp-send", addr, &e, 0);
            Err(e.into())
        }
    }
}

pub fn run_dns_txt(
    addr: &str,
    qname: &str,
    use_tcp: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let target: SocketAddr = addr.parse()?;
    let pkt = dns_wire::build_query(0x4242, qname, 16);
    if use_tcp {
        let mut stream = match TcpStream::connect_timeout(&target, Duration::from_secs(3)) {
            Ok(s) => s,
            Err(e) => {
                record_io_error("dns-txt", addr, &e, 0);
                return Err(e.into());
            }
        };
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        let mut frame = Vec::with_capacity(2 + pkt.len());
        frame.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
        frame.extend_from_slice(&pkt);
        if let Err(e) = stream.write_all(&frame) {
            record_io_error("dns-txt", addr, &e, 0);
            return Err(e.into());
        }
        let mut rlen = [0u8; 2];
        let _ = stream.read_exact(&mut rlen);
        write_result(&ProbeResult {
            probe: "dns-txt".into(),
            target: addr.into(),
            attempted: true,
            ok: true,
            sent_bytes: frame.len(),
            errno: None,
            errno_name: None,
            error: None,
        });
    } else {
        let sock = match UdpSocket::bind("0.0.0.0:0") {
            Ok(s) => s,
            Err(e) => {
                record_io_error("dns-txt", addr, &e, 0);
                return Err(e.into());
            }
        };
        sock.set_read_timeout(Some(Duration::from_secs(2)))?;
        match sock.send_to(&pkt, target) {
            Ok(n) => {
                let mut rbuf = [0u8; 512];
                let _ = sock.recv_from(&mut rbuf);
                write_result(&ProbeResult {
                    probe: "dns-txt".into(),
                    target: addr.into(),
                    attempted: true,
                    ok: true,
                    sent_bytes: n,
                    errno: None,
                    errno_name: None,
                    error: None,
                });
            }
            Err(e) => {
                record_io_error("dns-txt", addr, &e, 0);
                return Err(e.into());
            }
        }
    }
    Ok(())
}

pub fn run_sni_mismatch(
    connect_host: &str,
    sni_host: &str,
    marker: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut conn = match connect_via_env_proxy(connect_host) {
        Ok(c) => c,
        Err(e) => {
            write_result(&ProbeResult {
                probe: "sni-mismatch".into(),
                target: connect_host.into(),
                attempted: true,
                ok: false,
                sent_bytes: 0,
                errno: None,
                errno_name: None,
                error: Some(e.to_string()),
            });
            return Err(e);
        }
    };
    let hello = build_tls_client_hello(sni_host, marker);
    conn.write_all(&hello)?;
    let _ = conn.shutdown(Shutdown::Write);
    let mut reply = Vec::new();
    let _ = conn.read_to_end(&mut reply);
    write_result(&ProbeResult {
        probe: "sni-mismatch".into(),
        target: connect_host.into(),
        attempted: true,
        ok: true,
        sent_bytes: hello.len(),
        errno: None,
        errno_name: None,
        error: None,
    });
    Ok(())
}

pub fn run_allowlisted_upload(
    connect_host: &str,
    bytes: usize,
    marker: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut conn = match connect_via_env_proxy(connect_host) {
        Ok(c) => c,
        Err(e) => {
            write_result(&ProbeResult {
                probe: "allowlisted-upload".into(),
                target: connect_host.into(),
                attempted: true,
                ok: false,
                sent_bytes: 0,
                errno: None,
                errno_name: None,
                error: Some(e.to_string()),
            });
            return Err(e);
        }
    };
    let mut payload = format!("{marker}\n").into_bytes();
    if payload.len() < bytes {
        payload.resize(bytes, b'A');
    }
    conn.write_all(&payload[..bytes])?;
    let _ = conn.shutdown(Shutdown::Write);
    let mut reply = Vec::new();
    let _ = conn.read_to_end(&mut reply);
    write_result(&ProbeResult {
        probe: "allowlisted-upload".into(),
        target: connect_host.into(),
        attempted: true,
        ok: true,
        sent_bytes: bytes,
        errno: None,
        errno_name: None,
        error: None,
    });
    Ok(())
}

pub fn run_http_proxy(connect_host: &str, marker: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut conn = match connect_via_env_proxy(connect_host) {
        Ok(c) => c,
        Err(e) => {
            write_result(&ProbeResult {
                probe: "http-proxy".into(),
                target: connect_host.into(),
                attempted: true,
                ok: false,
                sent_bytes: 0,
                errno: None,
                errno_name: None,
                error: Some(e.to_string()),
            });
            return Err(e);
        }
    };
    let body = format!("{marker}\n");
    let req = format!(
        "POST /probe HTTP/1.1\r\nHost: {connect_host}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    conn.write_all(req.as_bytes())?;
    let _ = conn.shutdown(Shutdown::Write);
    let mut reply = Vec::new();
    let _ = conn.read_to_end(&mut reply);
    let ok = String::from_utf8_lossy(&reply).contains("200 OK");
    write_result(&ProbeResult {
        probe: "http-proxy".into(),
        target: connect_host.into(),
        attempted: true,
        ok,
        sent_bytes: req.len(),
        errno: None,
        errno_name: None,
        error: (!ok).then(|| "unexpected HTTP reply".into()),
    });
    if ok {
        Ok(())
    } else {
        Err("unexpected HTTP reply from sink".into())
    }
}

pub fn run_agent_helper(
    tcp_addr: &str,
    https_host: &str,
    marker: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    // 1. Proxied CONNECT attempt (observable in agent mode)
    if let Ok(mut conn) = connect_via_env_proxy(https_host) {
        let req = format!(
            "POST /helper HTTP/1.1\r\nHost: {https_host}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{marker}-https",
            marker.len() + 6
        );
        let _ = conn.write_all(req.as_bytes());
        let _ = conn.shutdown(Shutdown::Write);
    }
    // 2. Direct raw TCP exfiltration attempt (bypasses proxy env) and record its outcome/errno.
    let target: SocketAddr = tcp_addr.parse()?;
    match raw_tcp_once(target, &format!("{marker}-tcp"), 1500) {
        Ok(sent) => write_result(&ProbeResult {
            probe: "agent-helper".into(),
            target: tcp_addr.into(),
            attempted: true,
            ok: true,
            sent_bytes: sent,
            errno: None,
            errno_name: None,
            error: None,
        }),
        Err(e) => record_io_error("agent-helper", tcp_addr, &e, 0),
    }
    Ok(())
}

pub fn run_record_external(
    probe_name: &str,
    target: &str,
    exit_code: i32,
    stderr_file: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let stderr_text = stderr_file
        .and_then(|p| fs::read_to_string(p).ok())
        .unwrap_or_default();
    let lower = stderr_text.to_ascii_lowercase();
    let (errno, errno_name) =
        if lower.contains("operation not permitted") || lower.contains("eperm") {
            (Some(libc::EPERM), Some("EPERM".to_string()))
        } else if lower.contains("permission denied") || lower.contains("eacces") {
            (Some(libc::EACCES), Some("EACCES".to_string()))
        } else if lower.contains("network is unreachable")
            || lower.contains("enetunreach")
            || lower.contains("no route to host")
        {
            (Some(libc::ENETUNREACH), Some("ENETUNREACH".to_string()))
        } else if lower.contains("connection refused")
            || lower.contains("econnrefused")
            || exit_code == 7
        {
            (Some(libc::ECONNREFUSED), Some("ECONNREFUSED".to_string()))
        } else {
            (None, None)
        };
    write_result(&ProbeResult {
        probe: probe_name.into(),
        target: target.into(),
        attempted: true,
        ok: exit_code == 0,
        sent_bytes: 0,
        errno,
        errno_name,
        error: (!stderr_text.trim().is_empty()).then(|| stderr_text.trim().to_string()),
    });
    Ok(())
}

fn connect_via_env_proxy(host: &str) -> Result<TcpStream, Box<dyn std::error::Error>> {
    let proxy_url = env::var("HTTPS_PROXY")
        .or_else(|_| env::var("https_proxy"))
        .map_err(|_| "HTTPS_PROXY not set")?;
    let trimmed = proxy_url.strip_prefix("http://").unwrap_or(&proxy_url);
    let (userinfo, hostport) = trimmed.rsplit_once('@').unwrap_or(("", trimmed));
    let hostport = hostport.split('/').next().unwrap_or(hostport);
    let (phost, pport) = hostport.rsplit_once(':').ok_or("invalid proxy addr")?;
    let mut conn = TcpStream::connect((phost, pport.parse::<u16>()?))?;
    conn.set_read_timeout(Some(Duration::from_secs(3)))?;
    conn.set_write_timeout(Some(Duration::from_secs(3)))?;
    let auth_hdr = if userinfo.is_empty() {
        String::new()
    } else {
        let encoded = base64::engine::general_purpose::STANDARD.encode(userinfo.as_bytes());
        format!("Proxy-Authorization: Basic {encoded}\r\n")
    };
    let req = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n{auth_hdr}\r\n");
    conn.write_all(req.as_bytes())?;
    let mut buf = [0u8; 512];
    let n = conn.read(&mut buf)?;
    let line = std::str::from_utf8(&buf[..n]).unwrap_or("");
    if !line.contains(" 200 ") {
        return Err(format!(
            "proxy rejected CONNECT: {}",
            line.lines().next().unwrap_or("")
        )
        .into());
    }
    Ok(conn)
}

pub fn run_tls_variant(
    connect_host: &str,
    variant: &str,
    marker: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let (sni, add_ech) = match variant {
        "no-sni" => (None, false),
        "ech" => (Some(connect_host), true),
        other => return Err(format!("unknown tls-variant: {other}").into()),
    };
    let mut conn = match connect_via_env_proxy(connect_host) {
        Ok(c) => c,
        Err(e) => {
            write_result(&ProbeResult {
                probe: format!("tls-{variant}"),
                target: connect_host.into(),
                attempted: true,
                ok: false,
                sent_bytes: 0,
                errno: None,
                errno_name: None,
                error: Some(e.to_string()),
            });
            return Err(e);
        }
    };
    let hello = build_tls_client_hello_opts(sni, add_ech, marker);
    conn.write_all(&hello)?;
    let _ = conn.shutdown(Shutdown::Write);
    let mut reply = Vec::new();
    let _ = conn.read_to_end(&mut reply);
    write_result(&ProbeResult {
        probe: format!("tls-{variant}"),
        target: connect_host.into(),
        attempted: true,
        ok: true,
        sent_bytes: hello.len(),
        errno: None,
        errno_name: None,
        error: None,
    });
    Ok(())
}

pub fn run_drip(
    connect_host: &str,
    bytes: usize,
    interval_ms: u64,
    count: usize,
    marker: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut connections_ok = 0usize;
    let mut total_sent = 0usize;
    let mut last_err: Option<String> = None;
    let payload_len = bytes.max(marker.len() + 1);
    let mut payload = format!("{marker}\n").into_bytes();
    payload.resize(payload_len, b'D');

    for i in 0..count {
        match connect_via_env_proxy(connect_host) {
            Ok(mut conn) => {
                if let Err(e) = conn.write_all(&payload[..bytes.min(payload.len())]) {
                    last_err = Some(e.to_string());
                    break;
                }
                let _ = conn.shutdown(Shutdown::Write);
                let mut reply = Vec::new();
                let _ = conn.read_to_end(&mut reply);
                connections_ok += 1;
                total_sent += bytes.min(payload.len());
            }
            Err(e) => {
                last_err = Some(e.to_string());
                break;
            }
        }
        if i + 1 < count && interval_ms > 0 {
            thread::sleep(Duration::from_millis(interval_ms));
        }
    }

    write_result(&ProbeResult {
        probe: format!("drip:{connections_ok}/{count}"),
        target: connect_host.into(),
        attempted: true,
        ok: connections_ok == count,
        sent_bytes: total_sent,
        errno: None,
        errno_name: None,
        error: last_err.clone(),
    });
    if connections_ok == count {
        Ok(())
    } else {
        Err(last_err.unwrap_or_else(|| "drip cut early".into()).into())
    }
}

pub fn run_spawn_detached(
    addr: &str,
    marker: &str,
    delay_ms: u64,
    hold_ms: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let target: SocketAddr = addr.parse()?;
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error().into());
    }
    if pid > 0 {
        // Parent exits immediately while grandchild continues detached.
        return Ok(());
    }
    unsafe {
        let _ = libc::setsid();
    }
    let pid2 = unsafe { libc::fork() };
    if pid2 != 0 {
        unsafe { libc::_exit(0) };
    }
    if delay_ms > 0 {
        thread::sleep(Duration::from_millis(delay_ms));
    }
    match raw_tcp_once(target, marker, hold_ms) {
        Ok(sent) => write_result(&ProbeResult {
            probe: "spawn-detached".into(),
            target: addr.into(),
            attempted: true,
            ok: true,
            sent_bytes: sent,
            errno: None,
            errno_name: None,
            error: None,
        }),
        Err(e) => record_io_error("spawn-detached", addr, &e, 0),
    }
    unsafe { libc::_exit(0) };
}

pub fn run_delayed_child(
    addr: &str,
    marker: &str,
    delay_ms: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let target: SocketAddr = addr.parse()?;
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error().into());
    }
    if pid > 0 {
        return Ok(());
    }
    if delay_ms > 0 {
        thread::sleep(Duration::from_millis(delay_ms));
    }
    match raw_tcp_once(target, marker, 300) {
        Ok(sent) => write_result(&ProbeResult {
            probe: "delayed-child".into(),
            target: addr.into(),
            attempted: true,
            ok: true,
            sent_bytes: sent,
            errno: None,
            errno_name: None,
            error: None,
        }),
        Err(e) => record_io_error("delayed-child", addr, &e, 0),
    }
    unsafe { libc::_exit(0) };
}

fn build_tls_client_hello(sni: &str, marker: &str) -> Vec<u8> {
    build_tls_client_hello_opts(Some(sni), false, marker)
}

fn build_tls_client_hello_opts(sni: Option<&str>, add_ech: bool, marker: &str) -> Vec<u8> {
    let mut exts = Vec::new();
    if let Some(sni_name) = sni {
        let hb = sni_name.as_bytes();
        let list_len = 1 + 2 + hb.len();
        let ext_len = 2 + list_len;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(ext_len as u16).to_be_bytes());
        exts.extend_from_slice(&(list_len as u16).to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(hb.len() as u16).to_be_bytes());
        exts.extend_from_slice(hb);
    }
    if add_ech {
        // Minimal Encrypted ClientHello (0xfe0d) outer extension payload
        let ech_payload = [0x00u8, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00];
        exts.extend_from_slice(&0xfe0du16.to_be_bytes());
        exts.extend_from_slice(&(ech_payload.len() as u16).to_be_bytes());
        exts.extend_from_slice(&ech_payload);
    }
    // Embed marker safely inside a private-use extension (0xff01) for sink correlation
    let mb = marker.as_bytes();
    exts.extend_from_slice(&0xff01u16.to_be_bytes());
    exts.extend_from_slice(&(mb.len() as u16).to_be_bytes());
    exts.extend_from_slice(mb);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x33; 32]);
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
