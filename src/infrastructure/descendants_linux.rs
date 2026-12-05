//! Linux /proc-based descendant process and socket sampler.

use super::{
    SampleAccumulator, SamplerConfig, env_has_allowed_proxy, is_allowed_proxy_url,
    is_proxy_loopback, is_self_shim_exe,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

struct ProcMeta {
    ppid: u32,
    comm: String,
    starttime: u64,
}

pub fn sample_once(config: &SamplerConfig, acc: &mut SampleAccumulator) {
    let uid = unsafe { libc::geteuid() };
    let mut tree: BTreeMap<u32, ProcMeta> = BTreeMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let path = entry.path();
        if fs::metadata(&path).map(|m| m.uid()).ok() != Some(uid) {
            continue;
        }
        if let Some(meta) = read_stat(&path) {
            tree.insert(pid, meta);
        }
    }

    if !tree.contains_key(&config.root_pid) {
        return;
    }
    let mut children_map: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (&pid, meta) in &tree {
        children_map.entry(meta.ppid).or_default().push(pid);
    }

    let mut descendants = Vec::new();
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::from([config.root_pid]);
    while let Some(pid) = queue.pop_front() {
        if !visited.insert(pid) {
            continue;
        }
        if let Some(meta) = tree.get(&pid) {
            descendants.push((pid, meta));
            if let Some(kids) = children_map.get(&pid) {
                for &kid in kids {
                    if let Some(kid_meta) = tree.get(&kid)
                        && kid_meta.starttime >= meta.starttime
                    {
                        queue.push_back(kid);
                    }
                }
            }
        }
    }

    let allowed_ports = config.allowed_ports();
    let self_exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok());
    let host_net_ns = fs::read_link("/proc/self/ns/net").ok();

    let mut inode_owners: BTreeMap<u64, (u32, String)> = BTreeMap::new();
    for (pid, meta) in &descendants {
        let proc_dir = Path::new("/proc").join(pid.to_string());
        let exe = fs::read_link(proc_dir.join("exe")).ok();
        check_unshimmed_exe(exe.as_deref(), *pid, &meta.comm, config, acc);
        if !is_self_shim_process(&proc_dir, exe.as_deref(), self_exe.as_deref()) {
            let in_isolated_netns = host_net_ns
                .as_ref()
                .zip(fs::read_link(proc_dir.join("ns/net")).ok())
                .is_some_and(|(host, child)| host != &child);
            check_environ(
                &proc_dir,
                *pid,
                meta,
                &allowed_ports,
                in_isolated_netns,
                acc,
            );
        }
        collect_socket_inodes(&proc_dir, *pid, &meta.comm, &mut inode_owners);
    }

    if inode_owners.is_empty() {
        return;
    }

    let net_base = Path::new("/proc")
        .join(config.root_pid.to_string())
        .join("net");
    for (file, proto, is_v6, is_tcp) in [
        ("tcp", "tcp", false, true),
        ("tcp6", "tcp", true, true),
        ("udp", "udp", false, false),
        ("udp6", "udp", true, false),
    ] {
        let Ok(content) = fs::read_to_string(net_base.join(file)) else {
            continue;
        };
        parse_proc_net(
            &content,
            proto,
            is_v6,
            is_tcp,
            &allowed_ports,
            &inode_owners,
            acc,
        );
    }
}

fn read_stat(proc_dir: &Path) -> Option<ProcMeta> {
    let raw = fs::read_to_string(proc_dir.join("stat")).ok()?;
    let open = raw.find('(')?;
    let close = raw.rfind(") ")?;
    if close <= open {
        return None;
    }
    let comm = raw[open + 1..close].to_string();
    let rest: Vec<&str> = raw[close + 2..].split_whitespace().collect();
    let ppid = rest.get(1)?.parse::<u32>().ok()?;
    let starttime = rest.get(19)?.parse::<u64>().ok()?;
    Some(ProcMeta {
        ppid,
        comm,
        starttime,
    })
}

fn is_self_shim_process(proc_dir: &Path, exe: Option<&Path>, self_exe: Option<&Path>) -> bool {
    let Some(exe) = exe else {
        return false;
    };
    if !is_self_shim_exe(exe, self_exe) {
        return false;
    }
    let Ok(cmdline) = fs::read(proc_dir.join("cmdline")) else {
        return false;
    };
    let mut args = cmdline.split(|&b| b == 0).skip(1);
    matches!(
        args.next(),
        Some(b"__veil_tell_shim") | Some(b"__veil_tell_linux_relay")
    )
}

fn check_environ(
    proc_dir: &Path,
    pid: u32,
    meta: &ProcMeta,
    allowed_ports: &BTreeSet<u16>,
    in_isolated_netns: bool,
    acc: &mut SampleAccumulator,
) {
    let Ok(bytes) = fs::read(proc_dir.join("environ")) else {
        return;
    };
    let entries: Vec<String> = bytes
        .split(|&b| b == 0)
        .filter(|e| !e.is_empty())
        .map(|e| String::from_utf8_lossy(e).into_owned())
        .collect();
    let has_proxy = if env_has_allowed_proxy(&entries, allowed_ports) {
        true
    } else if in_isolated_netns {
        // Inside an isolated bwrap netns, the relay listens on an ephemeral 127.0.0.1 port.
        entries.iter().any(|entry| {
            entry
                .strip_prefix("HTTPS_PROXY=")
                .or_else(|| entry.strip_prefix("https_proxy="))
                .is_some_and(|val| {
                    let trimmed = val.trim();
                    let host_ok = trimmed.contains("127.0.0.1:")
                        || trimmed.contains("localhost:")
                        || trimmed.contains("[::1]:");
                    host_ok && !is_allowed_proxy_url(trimmed, &BTreeSet::from([0]))
                })
        })
    } else {
        false
    };
    acc.observe_env_status(pid, meta.starttime, &meta.comm, has_proxy);
}

fn check_unshimmed_exe(
    exe: Option<&Path>,
    pid: u32,
    comm: &str,
    config: &SamplerConfig,
    acc: &mut SampleAccumulator,
) {
    let Some(exe) = exe else {
        return;
    };
    let Some(name) = exe.file_name().and_then(|s| s.to_str()) else {
        return;
    };
    let exe_matches = config.shimmed_names.iter().any(|s| s == name);
    let comm_matches = config.shimmed_names.iter().any(|s| s == comm);
    if (exe_matches || comm_matches) && !config.shim_dirs.iter().any(|dir| exe.starts_with(dir)) {
        acc.record_unshimmed(pid, comm.to_string());
    }
}

fn collect_socket_inodes(
    proc_dir: &Path,
    pid: u32,
    comm: &str,
    out: &mut BTreeMap<u64, (u32, String)>,
) {
    let Ok(fds) = fs::read_dir(proc_dir.join("fd")) else {
        return;
    };
    for entry in fds.flatten() {
        let Ok(target) = fs::read_link(entry.path()) else {
            continue;
        };
        if let Some(s) = target.to_str()
            && let Some(inner) = s.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']'))
            && let Ok(inode) = inner.parse::<u64>()
        {
            out.entry(inode).or_insert_with(|| (pid, comm.to_string()));
        }
    }
}

fn parse_proc_net(
    content: &str,
    proto: &'static str,
    is_v6: bool,
    is_tcp: bool,
    allowed_ports: &BTreeSet<u16>,
    inodes: &BTreeMap<u64, (u32, String)>,
    acc: &mut SampleAccumulator,
) {
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        let Some((pid, comm)) = inodes.get(&inode) else {
            continue;
        };
        let state = cols[3];
        if is_tcp && !matches!(state, "01" | "02") {
            continue;
        }
        let Some((ip, port)) = parse_hex_addr_port(cols[2], is_v6) else {
            continue;
        };
        if port == 0 || ip.is_unspecified() || is_proxy_loopback(ip, port, allowed_ports) {
            continue;
        }
        acc.record_socket(ip, port, proto, *pid, comm.clone());
    }
}

fn parse_hex_addr_port(token: &str, is_v6: bool) -> Option<(IpAddr, u16)> {
    let (addr_hex, port_hex) = token.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !is_v6 {
        let raw = u32::from_str_radix(addr_hex, 16).ok()?;
        let ip = Ipv4Addr::from(raw.to_ne_bytes());
        return Some((IpAddr::V4(ip), port));
    }
    if addr_hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (i, chunk) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let word = u32::from_str_radix(&addr_hex[i * 8..(i + 1) * 8], 16).ok()?;
        *chunk = word.to_ne_bytes();
    }
    let ip = Ipv6Addr::from(bytes);
    Some((ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_ipv4_and_filters_by_inode() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:9999 0100007F:238D 01 00000000:00000000 00:00000000 00000000  1000        0 42424 1 00000000
   1: 0100007F:9998 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 99999 1 00000000
";
        let mut inodes = BTreeMap::new();
        inodes.insert(42424, (1234, "python3".to_string()));
        let mut acc = SampleAccumulator::default();
        parse_proc_net(
            sample,
            "tcp",
            false,
            true,
            &BTreeSet::from([8080]),
            &inodes,
            &mut acc,
        );
        let (obs, attempts) = acc.into_report();
        assert_eq!(attempts.len(), 1);
        assert_eq!(attempts[0].port, 0x238D);
        assert_eq!(obs.direct_sockets[0].comm, "python3");
    }

    #[test]
    fn sleep_and_shim_ports_are_not_false_positives_on_linux() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("0.8")
            .env("HTTPS_PROXY", "http://veil:other@127.0.0.1:45555")
            .spawn()
            .unwrap();
        let cfg = SamplerConfig {
            root_pid: child.id(),
            proxy_port: 44444,
            expected_proxy_url: "http://veil:secret@127.0.0.1:44444".into(),
            ports_dir: None,
            shim_dirs: vec![],
            shimmed_names: vec![],
        };
        let mut dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("shim.port"), "45555\n").unwrap();
        let mut cfg = cfg;
        cfg.ports_dir = Some(dir.path().to_path_buf());

        let mut acc = SampleAccumulator::default();
        super::super::sample_once(&cfg, &mut acc);
        std::thread::sleep(std::time::Duration::from_millis(260));
        super::super::sample_once(&cfg, &mut acc);
        let _ = child.kill();
        let _ = child.wait();
        let (obs, _) = acc.into_report();
        assert!(obs.proxy_env_missing.is_empty());
        drop(dir);
    }

    #[test]
    fn env_stripped_child_is_detected_after_two_samples_on_linux() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("0.8")
            .env_clear()
            .spawn()
            .unwrap();
        let cfg = SamplerConfig {
            root_pid: child.id(),
            proxy_port: 44444,
            expected_proxy_url: "http://veil:secret@127.0.0.1:44444".into(),
            ports_dir: None,
            shim_dirs: vec![],
            shimmed_names: vec![],
        };
        let mut acc = SampleAccumulator::default();
        super::super::sample_once(&cfg, &mut acc);
        std::thread::sleep(std::time::Duration::from_millis(260));
        super::super::sample_once(&cfg, &mut acc);
        let _ = child.kill();
        let _ = child.wait();
        let (obs, _) = acc.into_report();
        assert_eq!(obs.proxy_env_missing.len(), 1);
    }
}
