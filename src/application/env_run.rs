//! Zero-`.env` in-memory secret injection runner (`veil-tell env-run`).
//!
//! Absorbs the zero-plaintext-`.env` workflow directly into `veil-tell`:
//! secrets are loaded into process memory from a transient file (optionally
//! unlinked before child execution), stdin, a Secret Broker FD Protocol v1
//! command (`--from-broker-cmd`), or an inherited non-disk descriptor
//! (`--from-fd`), injected solely into the child process environment,
//! optionally redacted from stdout/stderr, and wiped from parent memory on drop.

use crate::application::env_run_broker::{
    fetch_from_broker_cmd, parse_plain_secrets, read_from_inherited_fd,
};
use crate::domain::secret_broker::{
    DEFAULT_BROKER_TIMEOUT_MS, DEFAULT_MAX_TTL_SECS, MAX_BROKER_PAYLOAD_BYTES,
    validate_broker_timeout_ms, validate_max_ttl_secs, validate_scope, wipe_byte_map, wipe_bytes,
};
use crate::{Result, error};
use serde::Serialize;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const REDACTION_TAG: &str = "[REDACTED:veil-tell]";

pub const ENV_RUN_USAGE: &str = "\
Usage:
  veil-tell env-run [--from-file PATH [--unlink-source] | --from-stdin | --from-broker-cmd PATH [--broker-arg ARG]... --scope POLICY_ID | --from-fd NUM [--scope POLICY_ID]] [--broker-timeout-ms MS] [--max-ttl-secs SECS] [--require-hw-provider] [--now-unix TS] [--clear-env | --strict-clear-env] [--mask-output] [--evidence-out PATH] [--json] -- COMMAND [ARG...]";

struct SecretStore {
    entries: BTreeMap<String, Vec<u8>>,
}

impl SecretStore {
    fn from_entries(entries: BTreeMap<String, Vec<u8>>) -> Self {
        Self { entries }
    }

    fn parse(raw: &[u8]) -> Result<Self> {
        Ok(Self {
            entries: parse_plain_secrets(raw)?,
        })
    }

    fn secret_byte_slices(&self) -> Vec<&[u8]> {
        self.entries
            .values()
            .map(Vec::as_slice)
            .filter(|s| !s.is_empty())
            .collect()
    }
}

impl Drop for SecretStore {
    fn drop(&mut self) {
        wipe_byte_map(&mut self.entries);
    }
}

#[derive(Debug, Serialize)]
pub struct EnvRunEvidence {
    pub schema_version: u32,
    pub tool: &'static str,
    pub mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_kind: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub broker_scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub broker_provider_tier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub broker_ttl_secs: Option<u64>,
    pub injected_key_count: usize,
    pub injected_keys: Vec<String>,
    pub source_unlinked: bool,
    pub plaintext_dotenv_on_disk: bool,
    pub clear_env: bool,
    pub strict_clear_env: bool,
    pub mask_output: bool,
    pub stdout_leaked_bytes_before_mask: Option<usize>,
    pub stdout_leaked_bytes_after_mask: Option<usize>,
    pub stderr_leaked_bytes_before_mask: Option<usize>,
    pub stderr_leaked_bytes_after_mask: Option<usize>,
    pub exit_code: u8,
    pub elapsed_ms: u64,
}

fn choose_redaction_tag(secrets: &[&[u8]]) -> Vec<u8> {
    let mut tag = REDACTION_TAG.as_bytes().to_vec();
    if secrets
        .iter()
        .any(|s| !s.is_empty() && tag.windows(s.len()).any(|w| w == *s))
    {
        tag = b"***".to_vec();
        if secrets
            .iter()
            .any(|s| !s.is_empty() && tag.windows(s.len()).any(|w| w == *s))
        {
            tag = vec![0x1a];
        }
    }
    tag
}

fn stream_mask_pipe<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    secrets: &[&[u8]],
) -> (usize, usize) {
    let tag = choose_redaction_tag(secrets);
    let mut ordered: Vec<&[u8]> = secrets.iter().copied().filter(|s| !s.is_empty()).collect();
    ordered.sort_by_key(|s| std::cmp::Reverse(s.len()));
    let max_secret_len = ordered.first().map(|s| s.len()).unwrap_or(0);
    let keep_tail = max_secret_len.saturating_sub(1);

    let mut pending: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut leaked_before = 0usize;
    let mut leaked_after = 0usize;

    let mut flush_prefix = |buf: &mut Vec<u8>, drain_all: bool| {
        let mut out = Vec::new();
        let mut i = 0usize;
        let limit = if drain_all {
            buf.len()
        } else {
            buf.len().saturating_sub(keep_tail)
        };
        while i < limit {
            if let Some(matched) = ordered.iter().find(|s| buf[i..].starts_with(s)) {
                leaked_before = leaked_before.saturating_add(matched.len());
                out.extend_from_slice(&tag);
                i += matched.len();
            } else {
                out.push(buf[i]);
                i += 1;
            }
        }
        buf.drain(..i);
        if !out.is_empty() {
            for s in &ordered {
                leaked_after = leaked_after.saturating_add(
                    out.windows(s.len())
                        .filter(|w| *w == *s)
                        .count()
                        .saturating_mul(s.len()),
                );
            }
            let _ = writer.write_all(&out);
            let _ = writer.flush();
        }
    };

    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                pending.extend_from_slice(&chunk[..n]);
                flush_prefix(&mut pending, false);
            }
            Err(_) => break,
        }
    }
    flush_prefix(&mut pending, true);
    (leaked_before, leaked_after)
}

#[cfg(test)]
fn mask_bytes(raw: &[u8], secrets: &[&[u8]]) -> (Vec<u8>, usize, usize) {
    let mut out = Vec::new();
    let (before, after) = stream_mask_pipe(raw, &mut out, secrets);
    (out, before, after)
}

fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(error(
            "env-run --from-file must be a regular non-symlink file",
        ));
    }
    let file = fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(MAX_BROKER_PAYLOAD_BYTES as u64 + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_BROKER_PAYLOAD_BYTES {
        wipe_bytes(&mut buf);
        return Err(error("env-run secret source exceeds 256 KiB limit"));
    }
    Ok(buf)
}

struct EnvRunArgs {
    from_file: Option<PathBuf>,
    from_stdin: bool,
    from_broker_cmd: Option<PathBuf>,
    broker_args: Vec<OsString>,
    from_fd: Option<u32>,
    scope: Option<String>,
    broker_timeout_ms: u64,
    max_ttl_secs: u64,
    require_hw_provider: bool,
    now_unix: Option<u64>,
    unlink_source: bool,
    clear_env: bool,
    strict_clear_env: bool,
    mask_output: bool,
    json_stdout: bool,
    evidence_out: Option<PathBuf>,
    command: Vec<OsString>,
}

fn parse_env_run_args(args: &[OsString]) -> Result<EnvRunArgs> {
    let mut opts = EnvRunArgs {
        from_file: None,
        from_stdin: false,
        from_broker_cmd: None,
        broker_args: Vec::new(),
        from_fd: None,
        scope: None,
        broker_timeout_ms: DEFAULT_BROKER_TIMEOUT_MS,
        max_ttl_secs: DEFAULT_MAX_TTL_SECS,
        require_hw_provider: false,
        now_unix: None,
        unlink_source: false,
        clear_env: false,
        strict_clear_env: false,
        mask_output: false,
        json_stdout: false,
        evidence_out: None,
        command: Vec::new(),
    };

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].to_str() {
            Some("--") => {
                opts.command = args[idx + 1..].to_vec();
                break;
            }
            Some("--from-file") => {
                idx += 1;
                let Some(val) = args.get(idx) else {
                    return Err(error("--from-file requires a path"));
                };
                opts.from_file = Some(PathBuf::from(val));
            }
            Some("--from-stdin") => opts.from_stdin = true,
            Some("--from-broker-cmd") => {
                idx += 1;
                let Some(val) = args.get(idx) else {
                    return Err(error("--from-broker-cmd requires a path"));
                };
                opts.from_broker_cmd = Some(PathBuf::from(val));
            }
            Some("--broker-arg") => {
                idx += 1;
                let Some(val) = args.get(idx) else {
                    return Err(error("--broker-arg requires a value"));
                };
                opts.broker_args.push(val.clone());
            }
            Some("--from-fd") => {
                idx += 1;
                let Some(val) = args.get(idx).and_then(|v| v.to_str()) else {
                    return Err(error("--from-fd requires a file descriptor number"));
                };
                opts.from_fd = Some(
                    val.parse::<u32>()
                        .map_err(|_| error("--from-fd must be a non-negative integer"))?,
                );
            }
            Some("--scope") => {
                idx += 1;
                let Some(val) = args.get(idx).and_then(|v| v.to_str()) else {
                    return Err(error("--scope requires a policy scope string"));
                };
                validate_scope(val)?;
                opts.scope = Some(val.to_string());
            }
            Some("--broker-timeout-ms") => {
                idx += 1;
                let Some(val) = args.get(idx).and_then(|v| v.to_str()) else {
                    return Err(error("--broker-timeout-ms requires milliseconds"));
                };
                let parsed = val
                    .parse::<u64>()
                    .map_err(|_| error("--broker-timeout-ms must be an integer"))?;
                opts.broker_timeout_ms = validate_broker_timeout_ms(parsed)?;
            }
            Some("--max-ttl-secs") => {
                idx += 1;
                let Some(val) = args.get(idx).and_then(|v| v.to_str()) else {
                    return Err(error("--max-ttl-secs requires seconds"));
                };
                let parsed = val
                    .parse::<u64>()
                    .map_err(|_| error("--max-ttl-secs must be an integer"))?;
                opts.max_ttl_secs = validate_max_ttl_secs(parsed)?;
            }
            Some("--require-hw-provider") => opts.require_hw_provider = true,
            Some("--now-unix") => {
                idx += 1;
                let Some(val) = args.get(idx).and_then(|v| v.to_str()) else {
                    return Err(error("--now-unix requires a unix timestamp"));
                };
                opts.now_unix = Some(
                    val.parse::<u64>()
                        .map_err(|_| error("--now-unix must be a non-negative integer"))?,
                );
            }
            Some("--unlink-source") => opts.unlink_source = true,
            Some("--clear-env") => opts.clear_env = true,
            Some("--strict-clear-env") => {
                opts.clear_env = true;
                opts.strict_clear_env = true;
            }
            Some("--mask-output") => opts.mask_output = true,
            Some("--json") => opts.json_stdout = true,
            Some("--evidence-out") => {
                idx += 1;
                let Some(val) = args.get(idx) else {
                    return Err(error("--evidence-out requires a path"));
                };
                opts.evidence_out = Some(PathBuf::from(val));
            }
            _ => {
                return Err(error(format!(
                    "unexpected env-run option: {}",
                    args[idx].to_string_lossy()
                )));
            }
        }
        idx += 1;
    }

    if opts.command.is_empty() {
        return Err(error("env-run requires COMMAND after --"));
    }
    let source_count = usize::from(opts.from_file.is_some())
        + usize::from(opts.from_stdin)
        + usize::from(opts.from_broker_cmd.is_some())
        + usize::from(opts.from_fd.is_some());
    if source_count != 1 {
        return Err(error(
            "env-run requires exactly one of --from-file, --from-stdin, --from-broker-cmd, or --from-fd",
        ));
    }
    if opts.unlink_source && opts.from_file.is_none() {
        return Err(error("--unlink-source requires --from-file"));
    }
    if !opts.broker_args.is_empty() && opts.from_broker_cmd.is_none() {
        return Err(error("--broker-arg requires --from-broker-cmd"));
    }
    if opts.from_broker_cmd.is_some() && opts.scope.is_none() {
        return Err(error("--from-broker-cmd requires --scope POLICY_ID"));
    }
    if opts.scope.is_some() && opts.from_broker_cmd.is_none() && opts.from_fd.is_none() {
        return Err(error("--scope requires --from-broker-cmd or --from-fd"));
    }
    if opts.require_hw_provider && opts.from_broker_cmd.is_none() && opts.from_fd.is_none() {
        return Err(error(
            "--require-hw-provider requires --from-broker-cmd or --from-fd",
        ));
    }

    Ok(opts)
}

fn current_unix_secs(override_ts: Option<u64>) -> Result<u64> {
    if let Some(ts) = override_ts {
        return Ok(ts);
    }
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| error("system clock is before UNIX_EPOCH"))?
        .as_secs())
}

pub fn run(args: &[OsString]) -> Result<u8> {
    if args.is_empty() || args.first().is_some_and(|a| crate::isolation::is_help(a)) {
        println!("{ENV_RUN_USAGE}");
        return Ok(0);
    }

    let opts = parse_env_run_args(args)?;
    let started = Instant::now();

    let source_kind: &'static str;
    let mut broker_scope: Option<String> = None;
    let mut broker_provider_tier: Option<String> = None;
    let mut broker_ttl_secs: Option<u64> = None;

    let store = if let Some(path) = &opts.from_file {
        source_kind = "file";
        let mut raw = read_bounded(path)?;
        let parsed = SecretStore::parse(&raw);
        wipe_bytes(&mut raw);
        parsed?
    } else if opts.from_stdin {
        source_kind = "stdin";
        let mut raw = Vec::new();
        io::stdin()
            .take(MAX_BROKER_PAYLOAD_BYTES as u64 + 1)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_BROKER_PAYLOAD_BYTES {
            wipe_bytes(&mut raw);
            return Err(error("env-run stdin secret source exceeds 256 KiB limit"));
        }
        let parsed = SecretStore::parse(&raw);
        wipe_bytes(&mut raw);
        parsed?
    } else if let Some(broker_cmd) = &opts.from_broker_cmd {
        source_kind = "broker_cmd";
        let now_unix = current_unix_secs(opts.now_unix)?;
        let scope = opts.scope.as_deref().unwrap_or_default();
        let mut lease = fetch_from_broker_cmd(
            broker_cmd,
            &opts.broker_args,
            scope,
            opts.max_ttl_secs,
            opts.broker_timeout_ms,
            now_unix,
            opts.require_hw_provider,
        )?;
        broker_scope = Some(lease.scope.clone());
        broker_provider_tier = Some(lease.provider_tier.as_str().to_string());
        broker_ttl_secs = Some(lease.ttl_secs);
        SecretStore::from_entries(lease.take_secrets())
    } else {
        source_kind = "fd";
        let fd_num = opts.from_fd.expect("validated single source");
        let now_unix = current_unix_secs(opts.now_unix)?;
        let mut loaded = read_from_inherited_fd(
            fd_num,
            opts.scope.as_deref(),
            opts.max_ttl_secs,
            now_unix,
            opts.require_hw_provider,
        )?;
        broker_scope = loaded.broker_scope.clone();
        broker_provider_tier = loaded
            .broker_provider_tier
            .map(|tier| tier.as_str().to_string());
        broker_ttl_secs = loaded.broker_ttl_secs;
        SecretStore::from_entries(loaded.take_entries())
    };

    let mut source_unlinked = false;
    if opts.unlink_source
        && let Some(path) = &opts.from_file
    {
        fs::remove_file(path)?;
        source_unlinked = !path.exists();
        if !source_unlinked {
            return Err(error("env-run failed to unlink transient secret file"));
        }
    }

    let plaintext_dotenv_on_disk = opts.from_file.as_ref().is_some_and(|p| p.exists());

    let mut cmd = Command::new(&opts.command[0]);
    cmd.args(&opts.command[1..]);
    if opts.clear_env {
        cmd.env_clear();
        if !opts.strict_clear_env {
            for keep in ["PATH", "HOME", "LANG", "TMPDIR"] {
                if let Some(v) = std::env::var_os(keep) {
                    cmd.env(keep, v);
                }
            }
        }
    }
    for (k, v) in &store.entries {
        if let Ok(val) = std::str::from_utf8(v) {
            cmd.env(k, val);
        }
    }

    if opts.from_stdin {
        cmd.stdin(Stdio::null());
    } else {
        cmd.stdin(Stdio::inherit());
    }

    let (exit_code, stdout_before, stdout_after, stderr_before, stderr_after) = if opts.mask_output
    {
        let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        let child_stdout = child.stdout.take();
        let child_stderr = child.stderr.take();
        let secret_slices = store.secret_byte_slices();
        let ((out_b, out_a), (err_b, err_a), status) = std::thread::scope(|s| {
            let out_handle = s.spawn(|| {
                let Some(reader) = child_stdout else {
                    return (0, 0);
                };
                if opts.json_stdout {
                    stream_mask_pipe(reader, io::stderr(), &secret_slices)
                } else {
                    stream_mask_pipe(reader, io::stdout(), &secret_slices)
                }
            });
            let err_handle = s.spawn(|| {
                let Some(reader) = child_stderr else {
                    return (0, 0);
                };
                stream_mask_pipe(reader, io::stderr(), &secret_slices)
            });
            let status = child.wait();
            let out_res = out_handle.join().unwrap_or((0, 0));
            let err_res = err_handle.join().unwrap_or((0, 0));
            (out_res, err_res, status)
        });
        let status = status?;
        let code = status.code().unwrap_or(1).clamp(0, 255) as u8;
        (code, Some(out_b), Some(out_a), Some(err_b), Some(err_a))
    } else if opts.json_stdout {
        let out = cmd
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .output()?;
        if !out.stdout.is_empty() {
            let _ = io::stderr().write_all(&out.stdout);
        }
        let code = out.status.code().unwrap_or(1).clamp(0, 255) as u8;
        (code, None, None, None, None)
    } else {
        let status = cmd.status()?;
        let code = status.code().unwrap_or(1).clamp(0, 255) as u8;
        (code, None, None, None, None)
    };

    let evidence = EnvRunEvidence {
        schema_version: 1,
        tool: "veil-tell",
        mode: "env-run",
        source_kind: Some(source_kind),
        broker_scope,
        broker_provider_tier,
        broker_ttl_secs,
        injected_key_count: store.entries.len(),
        injected_keys: store.entries.keys().cloned().collect(),
        source_unlinked,
        plaintext_dotenv_on_disk,
        clear_env: opts.clear_env,
        strict_clear_env: opts.strict_clear_env,
        mask_output: opts.mask_output,
        stdout_leaked_bytes_before_mask: stdout_before,
        stdout_leaked_bytes_after_mask: stdout_after,
        stderr_leaked_bytes_before_mask: stderr_before,
        stderr_leaked_bytes_after_mask: stderr_after,
        exit_code,
        elapsed_ms: started.elapsed().as_millis() as u64,
    };

    let json = serde_json::to_string_pretty(&evidence)?;
    if let Some(out_path) = opts.evidence_out {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(&out_path, format!("{json}\n"))?;
    }
    if opts.json_stdout {
        println!("{json}");
    }
    Ok(exit_code)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn parses_dotenv_and_json_and_masks_leaks() {
        let store =
            SecretStore::parse(b"# comment\nexport API_TOKEN=\"veil_secret_987654\"\n").unwrap();
        assert_eq!(store.entries.len(), 1);
        let secrets = store.secret_byte_slices();
        let (masked, before, after) = mask_bytes(b"leak=veil_secret_987654\n\xff", &secrets);
        assert_eq!(before, "veil_secret_987654".len());
        assert_eq!(after, 0);
        assert!(!masked.windows(18).any(|w| w == b"veil_secret_987654"));
        assert!(masked.ends_with(&[b'\n', 0xff]));
    }

    #[test]
    fn env_run_unlinks_source_before_child_and_redacts_stdout() {
        let dir = tempfile::tempdir().unwrap();
        let secret_file = dir.path().join("transient.env");
        let evidence_file = dir.path().join("evidence.json");
        let secret_val = "ghp_ZeroDotEnvInjectedSecret987654321";
        fs::write(&secret_file, format!("SYNTH_SECRET={secret_val}\n")).unwrap();

        let args: Vec<OsString> = vec![
            "--from-file".into(),
            secret_file.as_os_str().to_os_string(),
            "--unlink-source".into(),
            "--clear-env".into(),
            "--mask-output".into(),
            "--evidence-out".into(),
            evidence_file.as_os_str().to_os_string(),
            "--".into(),
            "/bin/sh".into(),
            "-c".into(),
            format!(
                "test ! -e '{}' && printf '%s' \"$SYNTH_SECRET\"",
                secret_file.display()
            )
            .into(),
        ];

        let code = run(&args).expect("env-run should succeed");
        assert_eq!(code, 0);
        assert!(!secret_file.exists(), "transient env file must be unlinked");
        let ev: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&evidence_file).unwrap()).unwrap();
        assert_eq!(ev["source_kind"], "file");
        assert_eq!(ev["source_unlinked"], true);
        assert_eq!(ev["plaintext_dotenv_on_disk"], false);
        assert_eq!(ev["injected_key_count"], 1);
        assert_eq!(ev["stdout_leaked_bytes_before_mask"], secret_val.len());
        assert_eq!(ev["stdout_leaked_bytes_after_mask"], 0);
    }

    #[cfg(unix)]
    #[test]
    fn env_run_broker_cmd_injects_and_masks_with_zero_disk_dotenv() {
        let dir = tempfile::tempdir().unwrap();
        let broker = dir.path().join("mock-broker.sh");
        let evidence_file = dir.path().join("broker-evidence.json");
        let secret_val = "veil_broker_ephemeral_token_778899";

        fs::write(
            &broker,
            format!(
                "#!/bin/sh\nread _req\nprintf '{{\"schema\":\"veil-secret-broker-res-v1\",\"scope\":\"ci/deploy\",\"issued_at_unix\":1700000000,\"expires_at_unix\":1700000120,\"ttl_secs\":120,\"provider_tier\":\"hw_keychain\",\"secrets\":{{\"BROKER_SECRET\":\"{secret_val}\"}}}}\\n'\n"
            ),
        )
        .unwrap();
        fs::set_permissions(&broker, fs::Permissions::from_mode(0o755)).unwrap();

        let args: Vec<OsString> = vec![
            "--from-broker-cmd".into(),
            broker.as_os_str().to_os_string(),
            "--scope".into(),
            "ci/deploy".into(),
            "--require-hw-provider".into(),
            "--now-unix".into(),
            "1700000010".into(),
            "--clear-env".into(),
            "--mask-output".into(),
            "--evidence-out".into(),
            evidence_file.as_os_str().to_os_string(),
            "--".into(),
            "/bin/sh".into(),
            "-c".into(),
            "printf '%s' \"$BROKER_SECRET\"".into(),
        ];

        let code = run(&args).expect("env-run --from-broker-cmd should succeed");
        assert_eq!(code, 0);
        let ev: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&evidence_file).unwrap()).unwrap();
        assert_eq!(ev["source_kind"], "broker_cmd");
        assert_eq!(ev["broker_scope"], "ci/deploy");
        assert_eq!(ev["broker_provider_tier"], "hw_keychain");
        assert_eq!(ev["broker_ttl_secs"], 120);
        assert_eq!(ev["plaintext_dotenv_on_disk"], false);
        assert_eq!(ev["injected_key_count"], 1);
        assert_eq!(ev["stdout_leaked_bytes_before_mask"], secret_val.len());
        assert_eq!(ev["stdout_leaked_bytes_after_mask"], 0);
    }
}
