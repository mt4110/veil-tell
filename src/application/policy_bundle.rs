//! Signed Policy Bundle v1 consumer (`veil-tell policy-bundle verify`).
//!
//! Verifies an `OsDefensePolicyBundle` against a detached `veil-presign` L4
//! signature envelope and enforces anti-rollback epoch parity and target OS
//! compatibility fail-closed.

use crate::domain::policy_bundle::{MAX_POLICY_BUNDLE_BYTES, OsDefensePolicyBundle};
use crate::{Result, error};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const POLICY_BUNDLE_USAGE: &str = "\
Usage:
  veil-tell policy-bundle verify --bundle PATH --envelope PATH --public-key PATH [--public-key PATH ...] [--min-epoch N] [--presign-bin BIN] [--now-unix TS] [--json]";

#[derive(Debug, Deserialize)]
struct PresignVerifyReport {
    verified: bool,
    monotonic_epoch: u64,
    #[serde(default)]
    signer_key_id: Option<String>,
    #[serde(default)]
    key_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct PolicyBundleVerifyReport {
    pub schema_version: u32,
    pub verified: bool,
    pub bundle_id: String,
    pub monotonic_epoch: u64,
    pub target_os: String,
    pub enforce: bool,
    pub egress_allow_count: usize,
    pub deny_rule_count: usize,
    pub presign_signer_key_id: Option<String>,
}

struct VerifyOptions {
    bundle: PathBuf,
    envelope: PathBuf,
    public_keys: Vec<PathBuf>,
    min_epoch: u64,
    presign_bin: OsString,
    now_unix: Option<u64>,
    json: bool,
}

fn read_bounded_non_symlink(path: &Path, label: &str) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| error(format!("policy-bundle {label} cannot be read: {e}")))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(error(format!(
            "policy-bundle {label} must be a regular non-symlink file"
        )));
    }
    let file = fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(MAX_POLICY_BUNDLE_BYTES as u64 + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_POLICY_BUNDLE_BYTES {
        return Err(error(format!("policy-bundle {label} exceeds 64 KiB limit")));
    }
    Ok(buf)
}

fn parse_verify_args(args: &[OsString]) -> Result<VerifyOptions> {
    let mut bundle: Option<PathBuf> = None;
    let mut envelope: Option<PathBuf> = None;
    let mut public_keys: Vec<PathBuf> = Vec::new();
    let mut min_epoch: u64 = 1;
    let mut presign_bin: OsString = OsString::from("veil-presign");
    let mut now_unix: Option<u64> = None;
    let mut json = false;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].to_str() {
            Some("--bundle") => {
                idx += 1;
                let Some(val) = args.get(idx) else {
                    return Err(error("--bundle requires a file path"));
                };
                bundle = Some(PathBuf::from(val));
            }
            Some("--envelope") => {
                idx += 1;
                let Some(val) = args.get(idx) else {
                    return Err(error("--envelope requires a file path"));
                };
                envelope = Some(PathBuf::from(val));
            }
            Some("--public-key") => {
                idx += 1;
                let Some(val) = args.get(idx) else {
                    return Err(error("--public-key requires a file path"));
                };
                public_keys.push(PathBuf::from(val));
            }
            Some("--min-epoch") => {
                idx += 1;
                let Some(val) = args.get(idx).and_then(|v| v.to_str()) else {
                    return Err(error("--min-epoch requires an integer"));
                };
                min_epoch = val
                    .parse::<u64>()
                    .map_err(|_| error("--min-epoch must be a positive integer"))?;
                if min_epoch < 1 {
                    return Err(error("--min-epoch must be >= 1"));
                }
            }
            Some("--presign-bin") => {
                idx += 1;
                let Some(val) = args.get(idx) else {
                    return Err(error("--presign-bin requires a binary path or name"));
                };
                presign_bin = val.clone();
            }
            Some("--now-unix") => {
                idx += 1;
                let Some(val) = args.get(idx).and_then(|v| v.to_str()) else {
                    return Err(error("--now-unix requires a unix timestamp"));
                };
                now_unix = Some(
                    val.parse::<u64>()
                        .map_err(|_| error("--now-unix must be a non-negative integer"))?,
                );
            }
            Some("--json") => json = true,
            _ => {
                return Err(error(format!(
                    "unexpected policy-bundle verify option: {}",
                    args[idx].to_string_lossy()
                )));
            }
        }
        idx += 1;
    }

    let bundle = bundle.ok_or_else(|| error("policy-bundle verify requires --bundle PATH"))?;
    let envelope =
        envelope.ok_or_else(|| error("policy-bundle verify requires --envelope PATH"))?;
    if public_keys.is_empty() {
        return Err(error(
            "policy-bundle verify requires at least one --public-key PATH",
        ));
    }

    Ok(VerifyOptions {
        bundle,
        envelope,
        public_keys,
        min_epoch,
        presign_bin,
        now_unix,
        json,
    })
}

fn write_private_snapshot(bytes: &[u8]) -> Result<(tempfile::TempDir, PathBuf)> {
    let dir = tempfile::Builder::new()
        .prefix("veil-tell-bundle-")
        .tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    }
    let snapshot_path = dir.path().join("bundle.json");
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&snapshot_path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok((dir, snapshot_path))
}

fn verify_bundle(opts: &VerifyOptions) -> Result<PolicyBundleVerifyReport> {
    let bundle_bytes = read_bounded_non_symlink(&opts.bundle, "--bundle")?;
    let _envelope_bytes = read_bounded_non_symlink(&opts.envelope, "--envelope")?;

    let bundle = OsDefensePolicyBundle::parse_bytes(&bundle_bytes)?;
    let _compiled_policy = bundle.parse_and_compile()?;
    bundle.validate_target_os(std::env::consts::OS)?;
    if bundle.monotonic_epoch < opts.min_epoch {
        return Err(error(format!(
            "policy bundle monotonic_epoch {} is below required --min-epoch {}",
            bundle.monotonic_epoch, opts.min_epoch
        )));
    }

    let (_snapshot_dir, snapshot_path) = write_private_snapshot(&bundle_bytes)?;

    let mut cmd = Command::new(&opts.presign_bin);
    cmd.arg("verify")
        .arg("--envelope")
        .arg(&opts.envelope)
        .arg("--subject")
        .arg(&snapshot_path);
    for key in &opts.public_keys {
        cmd.arg("--public-key").arg(key);
    }
    cmd.arg("--kind")
        .arg("policy")
        .arg("--require-layer")
        .arg("L4")
        .arg("--min-epoch")
        .arg(opts.min_epoch.to_string());
    if let Some(ts) = opts.now_unix {
        cmd.arg("--now-unix").arg(ts.to_string());
    }
    cmd.arg("--json");

    let output = cmd.output().map_err(|e| {
        error(format!(
            "failed to invoke presign verifier `{}`: {e}",
            opts.presign_bin.to_string_lossy()
        ))
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let code = output
            .status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".to_string());
        return if stderr.is_empty() {
            Err(error(format!("presign verifier failed with exit {code}")))
        } else {
            Err(error(format!(
                "presign verifier failed with exit {code}: {stderr}"
            )))
        };
    }

    let presign: PresignVerifyReport = serde_json::from_slice(&output.stdout)
        .map_err(|e| error(format!("invalid presign verifier JSON output: {e}")))?;
    if !presign.verified {
        return Err(error("presign verifier reported verified=false"));
    }
    if presign.monotonic_epoch != bundle.monotonic_epoch {
        return Err(error(format!(
            "policy bundle epoch mismatch: envelope has {}, bundle has {}",
            presign.monotonic_epoch, bundle.monotonic_epoch
        )));
    }

    Ok(PolicyBundleVerifyReport {
        schema_version: 1,
        verified: true,
        bundle_id: bundle.bundle_id,
        monotonic_epoch: bundle.monotonic_epoch,
        target_os: bundle.target_os,
        enforce: bundle.enforce,
        egress_allow_count: bundle.tell_egress_allow.len(),
        deny_rule_count: bundle.deny_rules.len(),
        presign_signer_key_id: presign.signer_key_id.or(presign.key_id),
    })
}

pub fn run(args: &[OsString]) -> Result<u8> {
    if args.is_empty() || args.first().is_some_and(|a| crate::isolation::is_help(a)) {
        println!("{POLICY_BUNDLE_USAGE}");
        return Ok(0);
    }
    match args[0].to_str() {
        Some("verify") => {
            if args.get(1).is_some_and(|a| crate::isolation::is_help(a)) {
                println!("{POLICY_BUNDLE_USAGE}");
                return Ok(0);
            }
            let opts = parse_verify_args(&args[1..])?;
            let report = verify_bundle(&opts)?;
            if opts.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "veil-tell policy-bundle: verified bundle_id={} epoch={} egress_allow={} deny_rules={} signer={}",
                    report.bundle_id,
                    report.monotonic_epoch,
                    report.egress_allow_count,
                    report.deny_rule_count,
                    report.presign_signer_key_id.as_deref().unwrap_or("unknown")
                );
            }
            Ok(0)
        }
        _ => Err(error(POLICY_BUNDLE_USAGE)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::policy_bundle::POLICY_BUNDLE_SCHEMA_V1;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    fn write_mock_verifier(dir: &Path, name: &str, body: &str) -> PathBuf {
        let script = dir.join(name);
        fs::write(&script, format!("#!/bin/sh\n{body}\n")).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        script
    }

    fn write_valid_bundle_files(dir: &Path, epoch: u64) -> (PathBuf, PathBuf, PathBuf) {
        let bundle = dir.join("bundle.json");
        let envelope = dir.join("bundle.sig.json");
        let pubkey = dir.join("key.pub");
        let json = serde_json::json!({
            "schema": POLICY_BUNDLE_SCHEMA_V1,
            "schema_version": 1,
            "bundle_id": "ci-defense-v1",
            "monotonic_epoch": epoch,
            "target_os": "any",
            "enforce": true,
            "deny_rules": [
                { "ip": "169.254.169.254", "port": 80, "protocol": "tcp" }
            ],
            "tell_egress_allow": [
                { "host": "registry.npmjs.org", "port": 443, "direction": "download" }
            ],
            "lsm_hooks": ["socket_sendmsg"]
        });
        fs::write(&bundle, json.to_string()).unwrap();
        fs::write(&envelope, r#"{"schema":"veil-presign-v1"}"#).unwrap();
        fs::write(&pubkey, "mock-pub-key").unwrap();
        (bundle, envelope, pubkey)
    }

    #[test]
    fn verifies_valid_bundle_with_mock_presign_verifier() {
        let dir = tempfile::tempdir().unwrap();
        let (bundle, envelope, pubkey) = write_valid_bundle_files(dir.path(), 5);
        let subject_capture = dir.path().join("subject-path.txt");
        let verifier = write_mock_verifier(
            dir.path(),
            "mock-presign.sh",
            &format!(
                "while [ $# -gt 0 ]; do\n  if [ \"$1\" = \"--subject\" ]; then\n    printf '%s' \"$2\" > '{}'\n    shift 2\n  else\n    shift\n  fi\ndone\nprintf '{{\"verified\":true,\"monotonic_epoch\":5,\"signer_key_id\":\"key-ed25519-01\"}}\\n'",
                subject_capture.display()
            ),
        );
        let original_bundle = bundle.clone();
        let opts = VerifyOptions {
            bundle,
            envelope,
            public_keys: vec![pubkey],
            min_epoch: 5,
            presign_bin: verifier.into_os_string(),
            now_unix: Some(1_700_000_000),
            json: true,
        };
        let report = verify_bundle(&opts).expect("valid signed bundle should verify");
        let verified_subject = fs::read_to_string(&subject_capture).unwrap();
        assert_ne!(
            Path::new(&verified_subject),
            original_bundle.as_path(),
            "presign verifier must verify private snapshot rather than mutable bundle path"
        );
        assert!(report.verified);
        assert_eq!(report.bundle_id, "ci-defense-v1");
        assert_eq!(report.monotonic_epoch, 5);
        assert_eq!(report.egress_allow_count, 1);
        assert_eq!(report.deny_rule_count, 1);
        assert_eq!(
            report.presign_signer_key_id.as_deref(),
            Some("key-ed25519-01")
        );
    }

    #[test]
    fn rejects_epoch_desync_and_failed_presign_verifier() {
        let dir = tempfile::tempdir().unwrap();
        let (bundle, envelope, pubkey) = write_valid_bundle_files(dir.path(), 5);

        let desync = write_mock_verifier(
            dir.path(),
            "desync.sh",
            r#"printf '{"verified":true,"monotonic_epoch":4,"signer_key_id":"key-01"}\n'"#,
        );
        let err = verify_bundle(&VerifyOptions {
            bundle: bundle.clone(),
            envelope: envelope.clone(),
            public_keys: vec![pubkey.clone()],
            min_epoch: 1,
            presign_bin: desync.into_os_string(),
            now_unix: None,
            json: false,
        })
        .expect_err("epoch desync must fail");
        assert!(err.to_string().contains("epoch mismatch"), "{err}");

        let unverified = write_mock_verifier(
            dir.path(),
            "unverified.sh",
            r#"printf '{"verified":false,"monotonic_epoch":5}\n'"#,
        );
        assert!(
            verify_bundle(&VerifyOptions {
                bundle: bundle.clone(),
                envelope: envelope.clone(),
                public_keys: vec![pubkey.clone()],
                min_epoch: 1,
                presign_bin: unverified.into_os_string(),
                now_unix: None,
                json: false,
            })
            .is_err()
        );

        let nonzero = write_mock_verifier(dir.path(), "fail.sh", "echo bad sig >&2; exit 2");
        assert!(
            verify_bundle(&VerifyOptions {
                bundle,
                envelope,
                public_keys: vec![pubkey],
                min_epoch: 1,
                presign_bin: nonzero.into_os_string(),
                now_unix: None,
                json: false,
            })
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_bundle_file() {
        let dir = tempfile::tempdir().unwrap();
        let (bundle, envelope, pubkey) = write_valid_bundle_files(dir.path(), 5);
        let link = dir.path().join("bundle-link.json");
        std::os::unix::fs::symlink(&bundle, &link).unwrap();
        let verifier = write_mock_verifier(
            dir.path(),
            "ok.sh",
            r#"printf '{"verified":true,"monotonic_epoch":5}\n'"#,
        );
        let err = verify_bundle(&VerifyOptions {
            bundle: link,
            envelope,
            public_keys: vec![pubkey],
            min_epoch: 1,
            presign_bin: verifier.into_os_string(),
            now_unix: None,
            json: false,
        })
        .expect_err("symlinked bundle must be rejected");
        assert!(err.to_string().contains("non-symlink"), "{err}");
    }
}
