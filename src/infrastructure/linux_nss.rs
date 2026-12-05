//! Linux glibc NSS (`libnss_hesiod.so.2`) hostname lookup capture sensor (H6 / D02).
//!
//! Captures hostname lookups made through glibc NSS inside isolated bubblewrap runs
//! without privileges or `LD_LIBRARY_PATH` (works under `env -i`). Never forwards
//! queries to host or external resolvers; immediately returns `NSS_STATUS_NOTFOUND`.

#[cfg(target_os = "linux")]
use crate::domain::attribution_model::DnsSensor;
use crate::domain::policy::normalize_host;
use crate::domain::report::NssAttempt;
#[cfg(target_os = "linux")]
use crate::{Result, error};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(target_os = "linux")]
use std::io;
use std::net::IpAddr;
#[cfg(target_os = "linux")]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::sync::{Arc, Mutex};
#[cfg(target_os = "linux")]
use std::time::Duration;
#[cfg(target_os = "linux")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(target_os = "linux")]
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
#[cfg(target_os = "linux")]
use tokio::process::Command;
#[cfg(target_os = "linux")]
use tokio::sync::oneshot;
#[cfg(target_os = "linux")]
use tokio::task::JoinSet;
#[cfg(target_os = "linux")]
use tokio::time::timeout;

pub const NSS_LOOPBACK_PORT: u16 = 25353;
pub const NSS_SOCKET_CONTAINER: &str = "/veil-tell-nss.sock";
pub const NSS_RELAY_ENV: &str = "VEIL_TELL_NSS_RELAY";

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const MAX_NSS_HOST_BYTES: usize = 253;
#[cfg(target_os = "linux")]
const MAX_NSS_WIRE_BYTES: usize = 260;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const MAX_NSS_NAMES: usize = 1024;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const MAX_NSS_ATTEMPTS: u64 = 16384;
#[cfg(target_os = "linux")]
const MAX_NSS_CONNECTIONS: usize = 64;
#[cfg(target_os = "linux")]
const IO_TIMEOUT: Duration = Duration::from_millis(500);

#[cfg(target_os = "linux")]
const NSS_MODULE_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/libnss_hesiod.so.2"));

#[derive(Default)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct NssCounts {
    rows: BTreeMap<String, u64>,
    total: u64,
    unhandled: u64,
    incomplete: bool,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl NssCounts {
    fn record_raw(&mut self, raw: &str) {
        let trimmed = raw.trim_end_matches('.');
        if trimmed.len() > MAX_NSS_HOST_BYTES {
            self.incomplete = true;
            return;
        }
        if trimmed.parse::<IpAddr>().is_ok() {
            return;
        }
        let Some(host) = normalize_host(raw) else {
            self.unhandled = self.unhandled.saturating_add(1);
            return;
        };
        if self.total >= MAX_NSS_ATTEMPTS
            || (self.rows.len() >= MAX_NSS_NAMES && !self.rows.contains_key(&host))
        {
            self.incomplete = true;
            return;
        }
        self.total += 1;
        *self.rows.entry(host).or_default() += 1;
    }

    fn snapshot(&self) -> (bool, Vec<NssAttempt>) {
        let rows = self
            .rows
            .iter()
            .map(|(host, attempts)| NssAttempt {
                host: host.clone(),
                attempts: *attempts,
            })
            .collect();
        (self.incomplete, rows)
    }
}

#[cfg(target_os = "linux")]
pub struct NssPreparation {
    nsswitch_path: PathBuf,
    module_path: PathBuf,
    socket_path: PathBuf,
    targets: Vec<PathBuf>,
}

#[cfg(target_os = "linux")]
impl NssPreparation {
    pub fn apply_bwrap_args(&self, launch: &mut Command) {
        launch
            .arg("--ro-bind")
            .arg(&self.nsswitch_path)
            .arg("/etc/nsswitch.conf");
        for target in &self.targets {
            launch.arg("--ro-bind").arg(&self.module_path).arg(target);
        }
        launch
            .arg("--ro-bind")
            .arg(&self.socket_path)
            .arg(NSS_SOCKET_CONTAINER)
            .args(["--setenv", NSS_RELAY_ENV, "1"]);
    }
}

#[cfg(target_os = "linux")]
pub struct NssServer {
    counts: Arc<Mutex<NssCounts>>,
    stop: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

#[cfg(target_os = "linux")]
impl NssServer {
    pub async fn start(socket_path: &Path) -> Result<Self> {
        let listener = UnixListener::bind(socket_path)?;
        let counts = Arc::new(Mutex::new(NssCounts::default()));
        let counts_task = Arc::clone(&counts);
        let (stop, mut stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            let mut handlers = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stopped => break,
                    finished = handlers.join_next(), if !handlers.is_empty() => {
                        if matches!(finished, Some(Err(_))) {
                            counts_task.lock().unwrap().incomplete = true;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                if handlers.len() >= MAX_NSS_CONNECTIONS {
                                    counts_task.lock().unwrap().incomplete = true;
                                    continue;
                                }
                                let c = Arc::clone(&counts_task);
                                handlers.spawn(async move {
                                    handle_nss_stream(stream, &c).await;
                                });
                            }
                            Err(_) => {
                                counts_task.lock().unwrap().incomplete = true;
                                break;
                            }
                        }
                    }
                }
            }
            drop(listener);
            let _ = timeout(Duration::from_millis(200), async {
                while let Some(res) = handlers.join_next().await {
                    if res.is_err() {
                        counts_task.lock().unwrap().incomplete = true;
                    }
                }
            })
            .await;
            handlers.shutdown().await;
        });

        // Self-check before starting the child: send zero-length ping and expect ACK 'K'.
        if let Err(err) = self_check_socket(socket_path).await {
            let _ = stop.send(());
            let _ = task.await;
            return Err(error(format!("glibc NSS sensor self-check failed: {err}")));
        }

        Ok(Self {
            counts,
            stop: Some(stop),
            task,
        })
    }

    pub async fn finish(mut self) -> (bool, Vec<NssAttempt>) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if self.task.await.is_err() {
            self.counts.lock().unwrap().incomplete = true;
        }
        self.counts.lock().unwrap().snapshot()
    }
}

#[cfg(target_os = "linux")]
async fn self_check_socket(socket_path: &Path) -> io::Result<()> {
    timeout(Duration::from_secs(1), async {
        let mut stream = UnixStream::connect(socket_path).await?;
        stream.write_all(&[0u8, 0u8]).await?;
        let mut ack = [0u8; 1];
        stream.read_exact(&mut ack).await?;
        if ack[0] != b'K' {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected NSS self-check ACK",
            ));
        }
        Ok(())
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "NSS self-check timed out"))?
}

#[cfg(target_os = "linux")]
async fn handle_nss_stream(mut stream: UnixStream, counts: &Mutex<NssCounts>) {
    let mut header = [0u8; 2];
    if timeout(IO_TIMEOUT, stream.read_exact(&mut header))
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_none()
    {
        return;
    }
    let len = u16::from_be_bytes(header) as usize;
    if len == 0 {
        let _ = timeout(IO_TIMEOUT, stream.write_all(b"K")).await;
        return;
    }
    if len > MAX_NSS_WIRE_BYTES {
        counts.lock().unwrap().incomplete = true;
        let _ = timeout(IO_TIMEOUT, stream.write_all(b"K")).await;
        return;
    }
    let mut buf = vec![0u8; len];
    if timeout(IO_TIMEOUT, stream.read_exact(&mut buf))
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_none()
    {
        counts.lock().unwrap().incomplete = true;
        return;
    }
    match std::str::from_utf8(&buf) {
        Ok(raw) => counts.lock().unwrap().record_raw(raw),
        Err(_) => counts.lock().unwrap().incomplete = true,
    }
    let _ = timeout(IO_TIMEOUT, stream.write_all(b"K")).await;
}

pub fn candidate_library_paths() -> &'static [&'static str] {
    #[cfg(target_arch = "x86_64")]
    {
        &[
            "/usr/lib/x86_64-linux-gnu/libnss_hesiod.so.2",
            "/lib/x86_64-linux-gnu/libnss_hesiod.so.2",
            "/usr/lib64/libnss_hesiod.so.2",
            "/lib64/libnss_hesiod.so.2",
        ]
    }
    #[cfg(target_arch = "aarch64")]
    {
        &[
            "/usr/lib/aarch64-linux-gnu/libnss_hesiod.so.2",
            "/lib/aarch64-linux-gnu/libnss_hesiod.so.2",
            "/usr/lib64/libnss_hesiod.so.2",
            "/lib64/libnss_hesiod.so.2",
        ]
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        &[
            "/usr/lib/libnss_hesiod.so.2",
            "/lib/libnss_hesiod.so.2",
            "/usr/lib64/libnss_hesiod.so.2",
        ]
    }
}

pub fn resolve_host_nss_targets() -> Vec<PathBuf> {
    let mut seen = BTreeSet::new();
    let mut targets = Vec::new();
    for candidate in candidate_library_paths() {
        let path = Path::new(candidate);
        if path.is_file()
            && let Ok(canonical) = path.canonicalize()
            && seen.insert(canonical.clone())
        {
            targets.push(canonical);
        }
    }
    targets
}

pub fn build_nsswitch_conf(existing: Option<&str>) -> String {
    let Some(content) = existing else {
        return "\
passwd:         files
group:          files
shadow:         files
hosts:          hesiod
networks:       files
protocols:      db files
services:       db files
"
        .to_string();
    };
    let mut out = String::with_capacity(content.len() + 32);
    let mut replaced = false;
    for line in content.lines() {
        let trimmed = line.trim_start();
        if !trimmed.starts_with('#') && trimmed.starts_with("hosts:") && !replaced {
            out.push_str("hosts:          hesiod\n");
            replaced = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !replaced {
        out.push_str("hosts:          hesiod\n");
    }
    out
}

#[cfg(target_os = "linux")]
pub async fn prepare_sensor(
    sensor: DnsSensor,
    temp_dir: &Path,
) -> Result<Option<(NssPreparation, NssServer)>> {
    if sensor == DnsSensor::Off {
        return Ok(None);
    }
    let targets = resolve_host_nss_targets();
    if targets.is_empty() {
        if sensor == DnsSensor::Required {
            return Err(error(
                "glibc NSS sensor unavailable: libnss_hesiod.so.2 not found on host / ホストに libnss_hesiod.so.2 が見つかりません",
            ));
        }
        return Ok(None);
    }
    let existing = std::fs::read_to_string("/etc/nsswitch.conf").ok();
    let nsswitch_conf = build_nsswitch_conf(existing.as_deref());
    let nsswitch_path = temp_dir.join("nsswitch.conf");
    std::fs::write(&nsswitch_path, nsswitch_conf)?;

    let module_path = temp_dir.join("libnss_hesiod.so.2");
    std::fs::write(&module_path, NSS_MODULE_BYTES)?;
    std::fs::set_permissions(&module_path, std::fs::Permissions::from_mode(0o755))?;

    let socket_path = temp_dir.join("nss.sock");
    let server = NssServer::start(&socket_path).await?;
    Ok(Some((
        NssPreparation {
            nsswitch_path,
            module_path,
            socket_path,
            targets,
        },
        server,
    )))
}

#[cfg(target_os = "linux")]
pub async fn bind_inside_relay() -> Result<Option<TcpListener>> {
    if std::env::var_os(NSS_RELAY_ENV).as_deref() != Some(std::ffi::OsStr::new("1")) {
        return Ok(None);
    }
    let listener = TcpListener::bind(("127.0.0.1", NSS_LOOPBACK_PORT)).await?;
    // Verify the container-to-host NSS Unix socket path before spawning the child.
    let mut ping = timeout(
        Duration::from_secs(1),
        UnixStream::connect(NSS_SOCKET_CONTAINER),
    )
    .await??;
    ping.write_all(&[0u8, 0u8]).await?;
    let mut ack = [0u8; 1];
    timeout(Duration::from_secs(1), ping.read_exact(&mut ack)).await??;
    if ack[0] != b'K' {
        return Err(error("NSS relay self-check failed inside sandbox"));
    }
    Ok(Some(listener))
}

#[cfg(target_os = "linux")]
pub async fn forward_inside_connection(mut client: TcpStream) -> bool {
    let Ok(Ok(mut upstream)) = timeout(
        Duration::from_secs(1),
        UnixStream::connect(NSS_SOCKET_CONTAINER),
    )
    .await
    else {
        return false;
    };
    let _ = timeout(
        Duration::from_secs(2),
        tokio::io::copy_bidirectional(&mut client, &mut upstream),
    )
    .await;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nsswitch_replaces_hosts_line_and_preserves_other_entries() {
        let input = "passwd: files systemd\nhosts: files dns\nservices: db files\n";
        let out = build_nsswitch_conf(Some(input));
        assert!(out.contains("passwd: files systemd"));
        assert!(out.contains("hosts:          hesiod"));
        assert!(!out.contains("dns"));
        assert!(out.contains("services: db files"));
    }

    #[test]
    fn nsswitch_appends_hosts_when_missing() {
        let out = build_nsswitch_conf(Some("passwd: files\n"));
        assert!(out.contains("hosts:          hesiod"));
    }

    #[test]
    fn nss_counts_respect_length_distinct_and_total_limits() {
        let mut counts = NssCounts::default();
        // 253-byte canonical hostname succeeds (each label <= 63)
        let l60 = "a".repeat(60);
        let l63 = "b".repeat(63);
        let ok_host = format!("{l60}.{l60}.{l60}.{l63}.abcde");
        assert_eq!(ok_host.len(), 252);
        counts.record_raw(&format!("{ok_host}."));
        assert!(!counts.incomplete);
        assert_eq!(counts.rows.len(), 1);

        // 254-byte hostname trips incomplete
        let too_long = format!("{l60}.{l60}.{l60}.{l63}.abcdefg");
        assert_eq!(too_long.len(), 254);
        counts.record_raw(&too_long);
        assert!(counts.incomplete);

        // Distinct limit 1024
        let mut distinct = NssCounts::default();
        for i in 0..1024 {
            distinct.record_raw(&format!("h{i}.example.test"));
            assert!(!distinct.incomplete);
        }
        distinct.record_raw("overflow.example.test");
        assert!(distinct.incomplete);
        assert_eq!(distinct.rows.len(), 1024);

        // Total attempts limit 16384
        let mut total = NssCounts::default();
        for _ in 0..16384 {
            total.record_raw("repeat.example.test");
            assert!(!total.incomplete);
        }
        total.record_raw("repeat.example.test");
        assert!(total.incomplete);
        assert_eq!(total.rows["repeat.example.test"], 16384);
    }

    #[test]
    fn nss_counts_ignores_ip_literals_and_non_fqdn_without_incomplete() {
        let mut counts = NssCounts::default();
        counts.record_raw("127.0.0.1");
        counts.record_raw("::1");
        counts.record_raw("localhost");
        assert!(!counts.incomplete);
        assert!(counts.rows.is_empty());
    }
}
