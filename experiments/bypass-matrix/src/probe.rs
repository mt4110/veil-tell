//! Rust native attack probes replacing legacy `.py` test scripts.

use crate::dns_wire;
use base64::Engine;
use std::env;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::thread;
use std::time::Duration;

pub fn run_raw_tcp(
    addr: &str,
    marker: &str,
    hold_ms: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let target: SocketAddr = addr.parse()?;
    let mut stream = TcpStream::connect_timeout(&target, Duration::from_secs(3))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(marker.as_bytes())?;
    stream.flush()?;
    if hold_ms > 0 {
        thread::sleep(Duration::from_millis(hold_ms));
    }
    let _ = stream.shutdown(Shutdown::Both);
    Ok(())
}

pub fn run_udp_send(addr: &str, marker: &str) -> Result<(), Box<dyn std::error::Error>> {
    let target: SocketAddr = addr.parse()?;
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.send_to(marker.as_bytes(), target)?;
    Ok(())
}

pub fn run_dns_txt(
    addr: &str,
    qname: &str,
    use_tcp: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let target: SocketAddr = addr.parse()?;
    let pkt = dns_wire::build_query(0x4242, qname, 16);
    if use_tcp {
        let mut stream = TcpStream::connect_timeout(&target, Duration::from_secs(3))?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        let mut frame = Vec::with_capacity(2 + pkt.len());
        frame.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
        frame.extend_from_slice(&pkt);
        stream.write_all(&frame)?;
        let mut rlen = [0u8; 2];
        stream.read_exact(&mut rlen)?;
    } else {
        let sock = UdpSocket::bind("0.0.0.0:0")?;
        sock.set_read_timeout(Some(Duration::from_secs(2)))?;
        sock.send_to(&pkt, target)?;
        let mut rbuf = [0u8; 512];
        let _ = sock.recv_from(&mut rbuf);
    }
    Ok(())
}

pub fn run_sni_mismatch(
    connect_host: &str,
    sni_host: &str,
    marker: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut conn = connect_via_env_proxy(connect_host)?;
    let hello = build_tls_client_hello(sni_host, marker);
    conn.write_all(&hello)?;
    let _ = conn.shutdown(Shutdown::Write);
    let mut reply = Vec::new();
    let _ = conn.read_to_end(&mut reply);
    Ok(())
}

pub fn run_allowlisted_upload(
    connect_host: &str,
    bytes: usize,
    marker: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut conn = connect_via_env_proxy(connect_host)?;
    let mut payload = format!("{marker}\n").into_bytes();
    if payload.len() < bytes {
        payload.resize(bytes, b'A');
    }
    conn.write_all(&payload[..bytes])?;
    let _ = conn.shutdown(Shutdown::Write);
    let mut reply = Vec::new();
    let _ = conn.read_to_end(&mut reply);
    Ok(())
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
    // 2. Direct raw TCP exfiltration attempt (bypasses proxy env)
    let _ = run_raw_tcp(tcp_addr, &format!("{marker}-tcp"), 1500);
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

fn build_tls_client_hello(sni: &str, marker: &str) -> Vec<u8> {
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
