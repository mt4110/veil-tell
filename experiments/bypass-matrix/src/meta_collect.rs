//! Environment metadata collection and historical run metadata fallback.

use crate::public_matrix::{PlatformMeta, RunMetaFile};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn collect_run_meta(
    repo_root: &Path,
    out_path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let root_cargo = fs::read_to_string(repo_root.join("Cargo.toml"))?;
    let matrix_cargo = fs::read_to_string(repo_root.join("experiments/bypass-matrix/Cargo.toml"))?;
    let veil_tell_version = extract_cargo_version(&root_cargo).unwrap_or_else(|| "unknown".into());
    let harness_version = extract_cargo_version(&matrix_cargo).unwrap_or_else(|| "unknown".into());

    let commit =
        cmd_stdout(repo_root, "git", &["rev-parse", "HEAD"]).unwrap_or_else(|| "0".repeat(40));
    let dirty = cmd_stdout(repo_root, "git", &["status", "--porcelain"])
        .is_some_and(|s| !s.trim().is_empty());

    let generated_utc = cmd_stdout(repo_root, "date", &["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".into());
    let uname_s = cmd_stdout(repo_root, "uname", &["-s"]).unwrap_or_else(|| "unknown".into());
    let kernel = cmd_stdout(repo_root, "uname", &["-r"]).unwrap_or_else(|| "unknown".into());
    let arch = cmd_stdout(repo_root, "uname", &["-m"]).unwrap_or_else(|| "unknown".into());

    let os = if uname_s == "Darwin" {
        let ver = cmd_stdout(repo_root, "sw_vers", &["-productVersion"]).unwrap_or_default();
        if ver.is_empty() {
            "macOS".into()
        } else {
            format!("macOS {ver}")
        }
    } else if uname_s == "Linux" {
        read_os_release_pretty().unwrap_or(uname_s.clone())
    } else {
        uname_s.clone()
    };

    let mut toolchains = BTreeMap::new();
    if let Some(v) = cmd_stdout(repo_root, "rustc", &["--version"]) {
        toolchains.insert("rustc".into(), v);
    }
    if let Some(v) = cmd_stdout(repo_root, "go", &["version"]) {
        toolchains.insert("go".into(), v);
    }
    if let Some(v) = cmd_stdout(repo_root, "node", &["--version"]) {
        toolchains.insert("node".into(), v);
    }

    let bwrap = if uname_s == "Linux" {
        cmd_stdout(repo_root, "bwrap", &["--version"])
    } else {
        None
    };
    let dns_sensor = if uname_s == "Linux" {
        Some("auto (glibc_nss in isolation)".into())
    } else {
        None
    };

    let mut hostnames_to_redact = Vec::new();
    if let Some(hn) = cmd_stdout(repo_root, "hostname", &[]) {
        let full = hn.trim().to_string();
        if !full.is_empty() {
            hostnames_to_redact.push(full.clone());
            if let Some(short) = full.split('.').next()
                && !short.is_empty()
                && short != full
            {
                hostnames_to_redact.push(short.to_string());
            }
        }
    }

    let doc = RunMetaFile {
        veil_tell_version,
        harness_version,
        platform: PlatformMeta {
            generated_utc,
            commit,
            dirty,
            os,
            kernel: format!("{uname_s} {kernel}"),
            arch,
            bwrap,
            dns_sensor,
            toolchains,
        },
        hostnames_to_redact,
    };
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(out_path, serde_json::to_string_pretty(&doc)?)?;
    Ok(())
}

pub fn extract_cargo_version(toml_str: &str) -> Option<String> {
    for line in toml_str.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("version") {
            let rest = rest.trim_start();
            if let Some(val) = rest.strip_prefix('=') {
                return Some(val.trim().trim_matches('"').to_string());
            }
        }
    }
    None
}

fn read_os_release_pretty() -> Option<String> {
    let raw = fs::read_to_string("/etc/os-release").ok()?;
    for line in raw.lines() {
        if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
            return Some(val.trim().trim_matches('"').to_string());
        }
    }
    None
}

fn cmd_stdout(cwd: &Path, bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin)
        .args(args)
        .current_dir(cwd)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

pub fn fallback_meta_from_dir(
    os_key: &str,
    dir: &Path,
    repo_root: &Path,
) -> Result<RunMetaFile, Box<dyn std::error::Error>> {
    let root_cargo = fs::read_to_string(repo_root.join("Cargo.toml"))?;
    let matrix_cargo = fs::read_to_string(repo_root.join("experiments/bypass-matrix/Cargo.toml"))?;
    let mut generated_utc = "unverified-existing-run".to_string();
    let mut os = if os_key == "macos" { "macOS" } else { "Linux" }.to_string();
    let mut kernel = "unknown".to_string();
    if let Ok(env_raw) = fs::read_to_string(dir.join("env.txt")) {
        let mut lines = env_raw.lines();
        while let Some(line) = lines.next() {
            if line.trim() == "=== Timestamp (UTC) ==="
                && let Some(ts) = lines.next()
            {
                generated_utc = ts.trim().to_string();
            }
            if line.starts_with("PRETTY_NAME=") {
                os = line
                    .trim_start_matches("PRETTY_NAME=")
                    .trim_matches('"')
                    .to_string();
            }
            if line.starts_with("Linux ")
                && let Some(k) = line.split_whitespace().nth(2)
            {
                kernel = format!("Linux {k}");
            }
        }
    }
    Ok(RunMetaFile {
        veil_tell_version: extract_cargo_version(&root_cargo).unwrap_or_else(|| "0.6.0".into()),
        harness_version: extract_cargo_version(&matrix_cargo).unwrap_or_else(|| "0.1.0".into()),
        platform: PlatformMeta {
            generated_utc,
            commit: "0".repeat(40),
            dirty: true,
            os,
            kernel,
            arch: if os_key == "macos" { "arm64" } else { "x86_64" }.into(),
            bwrap: None,
            dns_sensor: None,
            toolchains: BTreeMap::new(),
        },
        hostnames_to_redact: Vec::new(),
    })
}

pub fn read_ephemeral_ports(ports_path: &Path) -> Vec<u16> {
    let Ok(raw) = fs::read_to_string(ports_path) else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(obj) = val.as_object() {
        for v in obj.values() {
            if let Some(p) = v.as_u64().and_then(|n| u16::try_from(n).ok()) {
                out.push(p);
            }
        }
    }
    out
}

pub fn extract_hostnames_from_env_txt(env_path: &Path) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(env_path) else {
        return Vec::new();
    };
    let mut hosts = Vec::new();
    for line in raw.lines() {
        if (line.starts_with("Linux ") || line.starts_with("Darwin "))
            && let Some(host) = line.split_whitespace().nth(1)
            && host.len() >= 2
        {
            hosts.push(host.to_string());
        }
    }
    hosts
}

pub fn aggregate_sampling_runs(
    verdict_paths: &[PathBuf],
    out_path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::judge::CaseVerdict;
    use crate::public_matrix::{CellValue, RunsSummary, SamplingCaseResult, map_raw_verdict};
    use std::collections::BTreeMap;

    let mut acc: BTreeMap<String, SamplingCaseResult> = BTreeMap::new();
    for path in verdict_paths {
        let raw = fs::read_to_string(path)?;
        let list: Vec<CaseVerdict> = serde_json::from_str(&raw)?;
        for v in list {
            let entry = acc.entry(v.case_id).or_insert_with(|| SamplingCaseResult {
                runs: RunsSummary::default(),
                verdicts: Vec::new(),
            });
            entry.runs.total += 1;
            match map_raw_verdict(&v.verdict)? {
                CellValue::Blocked => entry.runs.blocked += 1,
                CellValue::Detected => entry.runs.detected += 1,
                CellValue::Bypassed => entry.runs.bypassed += 1,
                CellValue::Fail => entry.runs.failed += 1,
                CellValue::Na | CellValue::NotMeasured => {}
            }
            entry.verdicts.push(v.verdict);
        }
    }
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(out_path, serde_json::to_string_pretty(&acc)?)?;
    Ok(())
}
