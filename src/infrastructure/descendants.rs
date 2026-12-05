//! Execution-scoped descendant process and socket sampler for non-isolated mode.

use crate::report::{DirectAttempt, SampledObservations, SampledProcess, SampledSocket};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::PathBuf;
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
    pub shim_dirs: Vec<PathBuf>,
    pub shimmed_names: Vec<String>,
}

#[derive(Default)]
pub struct SampleAccumulator {
    missing_env: BTreeSet<(u32, String)>,
    unshimmed: BTreeSet<(u32, String)>,
    sockets: BTreeMap<(IpAddr, u16, &'static str, u32, String), u64>,
    env_unreadable: bool,
}

impl SampleAccumulator {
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

pub(crate) fn is_proxy_loopback(ip: IpAddr, port: u16, proxy_port: u16) -> bool {
    ip.is_loopback() && port == proxy_port
}

pub fn sample_once(config: &SamplerConfig, acc: &mut SampleAccumulator) {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    os::sample_once(config, acc);
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = (config, acc);
}
