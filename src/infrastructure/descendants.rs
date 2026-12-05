//! Execution-scoped descendant process and socket sampler for non-isolated mode.

use crate::report::{DirectAttempt, SampledObservations, SampledProcess, SampledSocket};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[cfg(target_os = "linux")]
#[path = "descendants_linux.rs"]
mod os;
#[cfg(target_os = "macos")]
#[path = "descendants_macos.rs"]
mod os;

const SAMPLE_INTERVAL: Duration = Duration::from_millis(250);
const MAX_PROCESS_ENTRIES: usize = 1024;
const MAX_SOCKET_ENTRIES: usize = 4096;

#[derive(Clone)]
pub struct SamplerConfig {
    pub root_pid: u32,
    pub proxy_port: u16,
    pub expected_proxy_url: String,
    pub ports_dir: Option<PathBuf>,
    pub shim_dirs: Vec<PathBuf>,
    pub shimmed_names: Vec<String>,
}

impl SamplerConfig {
    pub(crate) fn allowed_ports(&self) -> BTreeSet<u16> {
        let mut ports = BTreeSet::new();
        ports.insert(self.proxy_port);
        if let Some(dir) = &self.ports_dir
            && let Ok(entries) = fs::read_dir(dir)
        {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) == Some("port")
                    && let Ok(raw) = fs::read_to_string(&path)
                    && let Ok(port) = raw.trim().parse::<u16>()
                {
                    ports.insert(port);
                }
            }
        }
        ports
    }
}

#[derive(Default)]
pub struct SampleAccumulator {
    missing_env: BTreeSet<(u32, String)>,
    missing_env_streak: BTreeMap<(u32, u64), u32>,
    current_missing: BTreeSet<(u32, u64, String)>,
    current_seen: BTreeSet<(u32, u64)>,
    unshimmed: BTreeSet<(u32, String)>,
    sockets: BTreeMap<(IpAddr, u16, &'static str, u32, String), u64>,
    env_unreadable: bool,
}

impl SampleAccumulator {
    pub(crate) fn begin_sample(&mut self) {
        self.current_missing.clear();
        self.current_seen.clear();
    }

    pub(crate) fn observe_env_status(
        &mut self,
        pid: u32,
        start_time: u64,
        comm: &str,
        has_proxy: bool,
    ) {
        let key = (pid, start_time);
        self.current_seen.insert(key);
        if has_proxy {
            self.missing_env_streak.remove(&key);
        } else {
            self.current_missing
                .insert((pid, start_time, comm.to_string()));
        }
    }

    pub(crate) fn end_sample(&mut self) {
        self.missing_env_streak
            .retain(|key, _| self.current_seen.contains(key));
        let missing = std::mem::take(&mut self.current_missing);
        for (pid, start_time, comm) in missing {
            let streak = self
                .missing_env_streak
                .entry((pid, start_time))
                .or_insert(0);
            *streak = streak.saturating_add(1);
            if *streak >= 2 {
                self.record_missing_env(pid, comm);
            }
        }
    }

    pub fn record_missing_env(&mut self, pid: u32, comm: String) {
        if self.missing_env.len() < MAX_PROCESS_ENTRIES {
            self.missing_env.insert((pid, comm));
        }
    }

    pub fn record_unshimmed(&mut self, pid: u32, comm: String) {
        if self.unshimmed.len() < MAX_PROCESS_ENTRIES {
            self.unshimmed.insert((pid, comm));
        }
    }

    pub fn record_socket(
        &mut self,
        ip: IpAddr,
        port: u16,
        protocol: &'static str,
        pid: u32,
        comm: String,
    ) {
        let key = (ip, port, protocol, pid, comm);
        if self.sockets.len() >= MAX_SOCKET_ENTRIES && !self.sockets.contains_key(&key) {
            return;
        }
        *self.sockets.entry(key).or_insert(0) += 1;
    }

    pub fn mark_env_unreadable(&mut self) {
        self.env_unreadable = true;
    }

    pub fn into_report(self) -> (SampledObservations, Vec<DirectAttempt>) {
        let mut by_endpoint: BTreeMap<(IpAddr, u16), u64> = BTreeMap::new();
        let mut direct_sockets = Vec::with_capacity(self.sockets.len());
        for ((ip, port, protocol, pid, comm), hits) in self.sockets {
            *by_endpoint.entry((ip, port)).or_insert(0) += hits;
            direct_sockets.push(SampledSocket {
                ip,
                port,
                protocol: protocol.to_string(),
                pid,
                comm,
                hits,
            });
        }
        let direct_attempts = by_endpoint
            .into_iter()
            .map(|((ip, port), attempts)| DirectAttempt { ip, port, attempts })
            .collect();
        let observations = SampledObservations {
            proxy_env_missing: self
                .missing_env
                .into_iter()
                .map(|(pid, comm)| SampledProcess { pid, comm })
                .collect(),
            unshimmed_exec: self
                .unshimmed
                .into_iter()
                .map(|(pid, comm)| SampledProcess { pid, comm })
                .collect(),
            direct_sockets,
            env_unreadable: self.env_unreadable,
        };
        (observations, direct_attempts)
    }
}

pub struct SamplerHandle {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<SampleAccumulator>>,
}

pub fn spawn_sampler(config: SamplerConfig) -> SamplerHandle {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let thread = thread::Builder::new()
        .name("veil-sampler".into())
        .spawn(move || {
            let mut acc = SampleAccumulator::default();
            // Sample immediately once, then every 250 ms until the child exits.
            while !stop_bg.load(Ordering::Relaxed) {
                sample_once(&config, &mut acc);
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                thread::sleep(SAMPLE_INTERVAL);
            }
            acc
        })
        .ok();
    SamplerHandle { stop, thread }
}

impl SamplerHandle {
    pub fn finish(mut self) -> (SampledObservations, Vec<DirectAttempt>) {
        self.stop.store(true, Ordering::Relaxed);
        match self.thread.take().and_then(|h| h.join().ok()) {
            Some(acc) => acc.into_report(),
            None => (SampledObservations::default(), Vec::new()),
        }
    }
}

pub(crate) fn is_proxy_loopback(ip: IpAddr, port: u16, allowed_ports: &BTreeSet<u16>) -> bool {
    ip.is_loopback() && allowed_ports.contains(&port)
}

pub(crate) fn is_allowed_proxy_url(url: &str, allowed_ports: &BTreeSet<u16>) -> bool {
    let trimmed = url.trim();
    let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("HTTP://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let (host, port_str) = if let Some(after_bracket) = hostport.strip_prefix('[') {
        let Some((h, p)) = after_bracket.split_once("]:") else {
            return false;
        };
        if !h.eq_ignore_ascii_case("::1") {
            return false;
        }
        ("[::1]", p)
    } else {
        let Some((h, p)) = hostport.rsplit_once(':') else {
            return false;
        };
        if !(h == "127.0.0.1" || h.eq_ignore_ascii_case("localhost")) {
            return false;
        }
        (h, p)
    };
    let _ = host;
    port_str
        .parse::<u16>()
        .ok()
        .is_some_and(|port| allowed_ports.contains(&port))
}

pub(crate) fn env_has_allowed_proxy<I, S>(entries: I, allowed_ports: &BTreeSet<u16>) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    entries.into_iter().any(|entry| {
        let s = entry.as_ref();
        s.strip_prefix("HTTPS_PROXY=")
            .or_else(|| s.strip_prefix("https_proxy="))
            .is_some_and(|val| is_allowed_proxy_url(val, allowed_ports))
    })
}

pub(crate) fn is_self_shim_exe(exe: &Path, self_exe: Option<&Path>) -> bool {
    let Some(self_exe) = self_exe else {
        return false;
    };
    exe.canonicalize().ok().as_deref() == Some(self_exe)
}

pub fn sample_once(config: &SamplerConfig, acc: &mut SampleAccumulator) {
    acc.begin_sample();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    os::sample_once(config, acc);
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = config;
    acc.end_sample();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_proxy_url_accepts_known_ports_and_rejects_foreign_targets() {
        let ports = BTreeSet::from([8080, 9090]);
        assert!(is_allowed_proxy_url(
            "http://veil:secret@127.0.0.1:8080",
            &ports
        ));
        assert!(is_allowed_proxy_url("http://127.0.0.1:9090/", &ports));
        assert!(is_allowed_proxy_url("http://localhost:8080", &ports));
        assert!(is_allowed_proxy_url("http://[::1]:9090", &ports));

        assert!(!is_allowed_proxy_url("http://127.0.0.1:9999", &ports));
        assert!(!is_allowed_proxy_url("http://192.0.2.1:8080", &ports));
        assert!(!is_allowed_proxy_url("https://127.0.0.1:8080", &ports));
        assert!(!is_allowed_proxy_url("127.0.0.1:8080", &ports));
    }

    #[test]
    fn missing_env_requires_two_consecutive_samples() {
        let mut acc = SampleAccumulator::default();
        // First sample misses -> not recorded yet
        acc.begin_sample();
        acc.observe_env_status(100, 1, "worker", false);
        acc.end_sample();
        let (obs1, _) = SampleAccumulator {
            missing_env: acc.missing_env.clone(),
            ..Default::default()
        }
        .into_report();
        assert!(obs1.proxy_env_missing.is_empty());

        // Second sample sees valid proxy -> streak resets
        acc.begin_sample();
        acc.observe_env_status(100, 1, "worker", true);
        acc.end_sample();
        assert!(acc.missing_env.is_empty());

        // Two consecutive misses -> recorded
        acc.begin_sample();
        acc.observe_env_status(200, 2, "stripped", false);
        acc.end_sample();
        assert!(acc.missing_env.is_empty());

        acc.begin_sample();
        acc.observe_env_status(200, 2, "stripped", false);
        acc.end_sample();
        assert_eq!(
            acc.missing_env.iter().collect::<Vec<_>>(),
            vec![&(200, "stripped".to_string())]
        );
    }

    #[test]
    fn allowed_ports_loads_dynamic_port_files_from_ports_dir() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("123.port"), "45678\n").unwrap();
        fs::write(dir.path().join("ignored.txt"), "99999\n").unwrap();
        let cfg = SamplerConfig {
            root_pid: 1,
            proxy_port: 12345,
            expected_proxy_url: "http://127.0.0.1:12345".into(),
            ports_dir: Some(dir.path().to_path_buf()),
            shim_dirs: vec![],
            shimmed_names: vec![],
        };
        assert_eq!(cfg.allowed_ports(), BTreeSet::from([12345, 45678]));
    }
}
