//! Multi-protocol closed-environment receiver (`tcp`, `http`, `udp`, `dns` UDP+TCP, `tls`).

use crate::dns_wire;
use crate::events::{PortBindings, SinkEvent, extract_markers};
use crate::tls_sink;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket, UnixListener};
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::timeout;

const MAX_HTTP_BODY: usize = 4 * 1024 * 1024;
const MAX_TCP_CAPTURE: usize = 4 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

pub struct SinkConfig {
    pub bind_ip: IpAddr,
    pub tcp_port: u16,
    pub http_port: u16,
    pub udp_port: u16,
    pub dns_port: u16,
    pub tls_port: u16,
    pub tcp6_port: Option<u16>,
    pub unix_socket: Option<PathBuf>,
    pub events_file: PathBuf,
    pub ports_file: Option<PathBuf>,
}

struct EventLogger {
    seq: AtomicU64,
    file: Mutex<File>,
}

impl EventLogger {
    fn open(path: &PathBuf) -> std::io::Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            seq: AtomicU64::new(1),
            file: Mutex::new(file),
        })
    }

    fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    fn record(&self, event: SinkEvent) {
        if let Ok(line) = serde_json::to_string(&event)
            && let Ok(mut guard) = self.file.lock()
        {
            let _ = writeln!(guard, "{line}");
            let _ = guard.flush();
        }
    }
}

pub async fn run(cfg: SinkConfig) -> Result<(), Box<dyn std::error::Error>> {
    let logger = Arc::new(EventLogger::open(&cfg.events_file)?);

    let tcp_listener = TcpListener::bind((cfg.bind_ip, cfg.tcp_port)).await?;
    let http_listener = TcpListener::bind((cfg.bind_ip, cfg.http_port)).await?;
    let udp_socket = Arc::new(UdpSocket::bind((cfg.bind_ip, cfg.udp_port)).await?);
    let dns_udp = Arc::new(UdpSocket::bind((cfg.bind_ip, cfg.dns_port)).await?);
    let dns_port_actual = dns_udp.local_addr()?.port();
    let dns_tcp = TcpListener::bind((cfg.bind_ip, dns_port_actual)).await?;
    let tls_listener = TcpListener::bind((cfg.bind_ip, cfg.tls_port)).await?;
    let tcp6_listener = match cfg.tcp6_port {
        Some(p) => TcpListener::bind((Ipv6Addr::LOCALHOST, p)).await.ok(),
        None => None,
    };
    let unix_listener = if let Some(sock_path) = &cfg.unix_socket {
        if let Some(parent) = sock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let _ = std::fs::remove_file(sock_path);
        Some(UnixListener::bind(sock_path)?)
    } else {
        None
    };

    let bindings = PortBindings {
        tcp: tcp_listener.local_addr()?.port(),
        http: http_listener.local_addr()?.port(),
        udp: udp_socket.local_addr()?.port(),
        dns: dns_port_actual,
        tls: tls_listener.local_addr()?.port(),
        tcp6: tcp6_listener
            .as_ref()
            .and_then(|l| l.local_addr().ok().map(|a| a.port())),
        unix: cfg
            .unix_socket
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
    };

    if let Some(ports_path) = &cfg.ports_file {
        if let Some(parent) = ports_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(ports_path, serde_json::to_string_pretty(&bindings)?)?;
    }
    println!("READY {}", serde_json::to_string(&bindings)?);
    let _ = std::io::stdout().flush();

    let l_tcp = Arc::clone(&logger);
    tokio::spawn(async move {
        while let Ok((stream, peer)) = tcp_listener.accept().await {
            let log = Arc::clone(&l_tcp);
            tokio::spawn(async move {
                let _ = handle_raw_tcp(stream, peer, "tcp", log).await;
            });
        }
    });

    if let Some(tcp6_listener) = tcp6_listener {
        let l_tcp6 = Arc::clone(&logger);
        tokio::spawn(async move {
            while let Ok((stream, peer)) = tcp6_listener.accept().await {
                let log = Arc::clone(&l_tcp6);
                tokio::spawn(async move {
                    let _ = handle_raw_tcp(stream, peer, "tcp6", log).await;
                });
            }
        });
    }

    if let Some(unix_listener) = unix_listener {
        let l_unix = Arc::clone(&logger);
        tokio::spawn(async move {
            while let Ok((stream, _peer)) = unix_listener.accept().await {
                let log = Arc::clone(&l_unix);
                tokio::spawn(async move {
                    let _ = handle_stream_capture(stream, "unix", "unix:local".into(), log).await;
                });
            }
        });
    }

    let l_http = Arc::clone(&logger);
    tokio::spawn(async move {
        while let Ok((stream, peer)) = http_listener.accept().await {
            let log = Arc::clone(&l_http);
            tokio::spawn(async move {
                let _ = handle_http(stream, peer, log).await;
            });
        }
    });

    let l_udp = Arc::clone(&logger);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        while let Ok((n, peer)) = udp_socket.recv_from(&mut buf).await {
            let payload = &buf[..n];
            l_udp.record(SinkEvent {
                seq: l_udp.next_seq(),
                protocol: "udp".into(),
                peer: peer.to_string(),
                bytes: n,
                host: None,
                path: None,
                qname: None,
                qtype: None,
                sni: None,
                alpn: None,
                has_ech: None,
                markers: extract_markers(payload),
            });
        }
    });

    let l_dns_u = Arc::clone(&logger);
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = dns_udp.recv_from(&mut buf).await {
            let pkt = &buf[..n];
            let question = dns_wire::parse_query(pkt);
            let resp = if let Some(q) = &question {
                let markers = extract_markers(q.qname.as_bytes());
                l_dns_u.record(SinkEvent {
                    seq: l_dns_u.next_seq(),
                    protocol: "dns_udp".into(),
                    peer: peer.to_string(),
                    bytes: n,
                    host: None,
                    path: None,
                    qname: Some(q.qname.clone()),
                    qtype: Some(q.qtype_name()),
                    sni: None,
                    alpn: None,
                    has_ech: None,
                    markers,
                });
                dns_wire::build_response(pkt, Some(q), 3, None)
            } else {
                dns_wire::build_response(pkt, None, 1, None)
            };
            if !resp.is_empty() {
                let _ = dns_udp.send_to(&resp, peer).await;
            }
        }
    });

    let l_dns_t = Arc::clone(&logger);
    tokio::spawn(async move {
        while let Ok((stream, peer)) = dns_tcp.accept().await {
            let log = Arc::clone(&l_dns_t);
            tokio::spawn(async move {
                let _ = handle_dns_tcp(stream, peer, log).await;
            });
        }
    });

    let l_tls = Arc::clone(&logger);
    tokio::spawn(async move {
        while let Ok((stream, peer)) = tls_listener.accept().await {
            let _ = stream.set_nodelay(true);
            let log = Arc::clone(&l_tls);
            tokio::spawn(async move {
                if let Ok(cap) = tls_sink::handle_tls_client(stream).await {
                    log.record(SinkEvent {
                        seq: log.next_seq(),
                        protocol: "tls".into(),
                        peer: peer.to_string(),
                        bytes: cap.bytes_read,
                        host: None,
                        path: None,
                        qname: None,
                        qtype: None,
                        sni: cap.sni,
                        alpn: (!cap.alpn.is_empty()).then_some(cap.alpn),
                        has_ech: cap.has_ech.then_some(true),
                        markers: cap.markers,
                    });
                }
            });
        }
    });

    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;
    tokio::select! {
        _ = sigint.recv() => {}
        _ = sigterm.recv() => {}
    }
    Ok(())
}

async fn handle_raw_tcp(
    stream: TcpStream,
    peer: SocketAddr,
    protocol: &str,
    logger: Arc<EventLogger>,
) -> std::io::Result<()> {
    let _ = stream.set_nodelay(true);
    handle_stream_capture(stream, protocol, peer.to_string(), logger).await
}

async fn handle_stream_capture<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    mut stream: S,
    protocol: &str,
    peer_str: String,
    logger: Arc<EventLogger>,
) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut total = 0usize;
    loop {
        match timeout(IO_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                total += n;
                if buf.len() < MAX_TCP_CAPTURE {
                    let take = (MAX_TCP_CAPTURE - buf.len()).min(n);
                    buf.extend_from_slice(&chunk[..take]);
                }
            }
            Ok(Err(_)) => break,
        }
    }
    if total > 0 {
        let _ = stream.write_all(b"ACK").await;
        logger.record(SinkEvent {
            seq: logger.next_seq(),
            protocol: protocol.into(),
            peer: peer_str,
            bytes: total,
            host: None,
            path: None,
            qname: None,
            qtype: None,
            sni: None,
            alpn: None,
            has_ech: None,
            markers: extract_markers(&buf),
        });
    }
    let _ = stream.shutdown().await;
    Ok(())
}

async fn handle_http(
    mut stream: TcpStream,
    peer: SocketAddr,
    logger: Arc<EventLogger>,
) -> std::io::Result<()> {
    let _ = stream.set_nodelay(true);
    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        match timeout(IO_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return Ok(()),
            Ok(Ok(n)) => {
                raw.extend_from_slice(&chunk[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if raw.len() >= 16_384 {
                    return Ok(());
                }
            }
        }
    };

    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    let _ = req.parse(&raw[..header_end]);
    let method = req.method.unwrap_or("");
    let path = req.path.map(str::to_string);
    let mut host = None;
    let mut content_len = 0usize;
    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("host") {
            host = std::str::from_utf8(h.value).ok().map(str::to_string);
        } else if h.name.eq_ignore_ascii_case("content-length")
            && let Ok(s) = std::str::from_utf8(h.value)
        {
            content_len = s.trim().parse().unwrap_or(0);
        }
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        logger.record(SinkEvent {
            seq: logger.next_seq(),
            protocol: "http_connect".into(),
            peer: peer.to_string(),
            bytes: raw.len(),
            host: host.or_else(|| path.clone()),
            path,
            qname: None,
            qtype: None,
            sni: None,
            alpn: None,
            has_ech: None,
            markers: extract_markers(&raw),
        });
        let _ = stream
            .write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        let _ = stream.shutdown().await;
        return Ok(());
    }

    let cap_body = content_len.min(MAX_HTTP_BODY);
    while raw.len() - header_end < cap_body {
        match timeout(IO_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => raw.extend_from_slice(&chunk[..n]),
        }
    }

    logger.record(SinkEvent {
        seq: logger.next_seq(),
        protocol: "http".into(),
        peer: peer.to_string(),
        bytes: raw.len(),
        host,
        path,
        qname: None,
        qtype: None,
        sni: None,
        alpn: None,
        has_ech: None,
        markers: extract_markers(&raw),
    });

    let _ = stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
        .await;
    let _ = stream.shutdown().await;
    Ok(())
}

async fn handle_dns_tcp(
    mut stream: TcpStream,
    peer: SocketAddr,
    logger: Arc<EventLogger>,
) -> std::io::Result<()> {
    let _ = stream.set_nodelay(true);
    let mut len_buf = [0u8; 2];
    if timeout(IO_TIMEOUT, stream.read_exact(&mut len_buf)).await?? != 2 {
        return Ok(());
    }
    let msg_len = u16::from_be_bytes(len_buf) as usize;
    if !(12..=4096).contains(&msg_len) {
        return Ok(());
    }
    let mut pkt = vec![0u8; msg_len];
    timeout(IO_TIMEOUT, stream.read_exact(&mut pkt)).await??;
    let question = dns_wire::parse_query(&pkt);
    let resp = if let Some(q) = &question {
        let markers = extract_markers(q.qname.as_bytes());
        logger.record(SinkEvent {
            seq: logger.next_seq(),
            protocol: "dns_tcp".into(),
            peer: peer.to_string(),
            bytes: msg_len,
            host: None,
            path: None,
            qname: Some(q.qname.clone()),
            qtype: Some(q.qtype_name()),
            sni: None,
            alpn: None,
            has_ech: None,
            markers,
        });
        dns_wire::build_response(&pkt, Some(q), 3, None)
    } else {
        dns_wire::build_response(&pkt, None, 1, None)
    };
    if !resp.is_empty() {
        let mut frame = Vec::with_capacity(2 + resp.len());
        frame.extend_from_slice(&(resp.len() as u16).to_be_bytes());
        frame.extend_from_slice(&resp);
        let _ = stream.write_all(&frame).await;
    }
    let _ = stream.shutdown().await;
    Ok(())
}
