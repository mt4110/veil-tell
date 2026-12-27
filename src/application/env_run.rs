//! Zero-`.env` in-memory secret injection runner (`veil-tell env-run`).
//!
//! Absorbs the zero-plaintext-`.env` workflow directly into `veil-tell`:
//! secrets are loaded into process memory from a transient file (optionally
//! unlinked before child execution) or stdin, injected solely into the child
//! process environment, optionally redacted from stdout/stderr, and wiped from
//! parent memory on drop.

use crate::{Result, error};
use serde::Serialize;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

const MAX_ENV_SOURCE_BYTES: usize = 256 * 1024;
const REDACTION_TAG: &str = "[REDACTED:veil-tell]";

pub const ENV_RUN_USAGE: &str = "\
Usage:
  veil-tell env-run [--from-file PATH [--unlink-source] | --from-stdin] [--clear-env | --strict-clear-env] [--mask-output] [--evidence-out PATH] [--json] -- COMMAND [ARG...]";

struct SecretStore {
    entries: BTreeMap<String, Vec<u8>>,
}

impl SecretStore {
    fn parse(raw: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(raw)
            .map_err(|_| error("env-run secret source must be valid UTF-8"))?;
        let trimmed = text.trim();
        let mut entries = BTreeMap::new();
        if trimmed.is_empty() {
            return Err(error("env-run secret source is empty"));
        }
        if trimmed.starts_with('{') {
            let map: BTreeMap<String, String> = serde_json::from_str(trimmed)
                .map_err(|e| error(format!("env-run JSON parse failed: {e}")))?;
            if map.is_empty() {
                return Err(error("env-run JSON object contains no secrets"));
            }
            for (k, v) in map {
                validate_env_key(&k)?;
                entries.insert(k, v.into_bytes());
            }
            return Ok(Self { entries });
        }
        for (idx, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let line = line.strip_prefix("export ").unwrap_or(line).trim();
            let Some((k, v)) = line.split_once('=') else {
                return Err(error(format!(
                    "env-run invalid KEY=VALUE entry at line {}",
                    idx + 1
                )));
            };
            let key = k.trim();
            validate_env_key(key)?;
            let val = unquote(v.trim());
            entries.insert(key.to_string(), val.into_bytes());
        }
        if entries.is_empty() {
            return Err(error("env-run secret source produced zero variables"));
        }
        Ok(Self { entries })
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
        for buf in self.entries.values_mut() {
            buf.fill(0);
            std::hint::black_box(&buf);
        }
        self.entries.clear();
    }
}

fn validate_env_key(key: &str) -> Result<()> {
    if key.is_empty()
        || key.len() > 128
        || !key
            .bytes()
            .enumerate()
            .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()))
    {
        return Err(error(format!("env-run invalid environment key: {key}")));
    }
    Ok(())
}

fn unquote(raw: &str) -> String {
    if raw.len() >= 2
        && ((raw.starts_with('"') && raw.ends_with('"'))
            || (raw.starts_with('\'') && raw.ends_with('\'')))
    {
        raw[1..raw.len() - 1].to_string()
    } else {
        raw.to_string()
    }
}

#[derive(Debug, Serialize)]
pub struct EnvRunEvidence {
    pub schema_version: u32,
    pub tool: &'static str,
    pub mode: &'static str,
    pub injected_key_count: usize,
    pub injected_keys: Vec<String>,
    pub source_unlinked: bool,
    pub plaintext_dotenv_on_disk: bool,
    pub clear_env: bool,
    pub strict_clear_env: bool,
    pub mask_output: bool,
    pub stdout_leaked_bytes_before_mask: usize,
    pub stdout_leaked_bytes_after_mask: usize,
    pub stderr_leaked_bytes_before_mask: usize,
    pub stderr_leaked_bytes_after_mask: usize,
    pub exit_code: u8,
    pub elapsed_ms: u64,
}

fn choose_redaction_tag(secrets: &[Vec<u8>]) -> Vec<u8> {
    let mut tag = REDACTION_TAG.as_bytes().to_vec();
    if secrets
        .iter()
        .any(|s| !s.is_empty() && tag.windows(s.len()).any(|w| w == s.as_slice()))
    {
        tag = b"***".to_vec();
        if secrets
            .iter()
            .any(|s| !s.is_empty() && tag.windows(s.len()).any(|w| w == s.as_slice()))
        {
            tag = vec![0x1a];
        }
    }
    tag
}

fn stream_mask_pipe<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    secrets: &[Vec<u8>],
) -> (usize, usize) {
    let tag = choose_redaction_tag(secrets);
    let mut ordered: Vec<&[u8]> = secrets
        .iter()
        .map(Vec::as_slice)
        .filter(|s| !s.is_empty())
        .collect();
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
    let owned: Vec<Vec<u8>> = secrets.iter().map(|s| s.to_vec()).collect();
    let mut out = Vec::new();
    let (before, after) = stream_mask_pipe(raw, &mut out, &owned);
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
    file.take(MAX_ENV_SOURCE_BYTES as u64 + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_ENV_SOURCE_BYTES {
        buf.fill(0);
        return Err(error("env-run secret source exceeds 256 KiB limit"));
    }
    Ok(buf)
}

pub fn run(args: &[OsString]) -> Result<u8> {
    if args.is_empty() || args.first().is_some_and(|a| crate::isolation::is_help(a)) {
        println!("{ENV_RUN_USAGE}");
        return Ok(0);
    }

    let mut from_file: Option<PathBuf> = None;
    let mut from_stdin = false;
    let mut unlink_source = false;
    let mut clear_env = false;
    let mut strict_clear_env = false;
    let mut mask_output = false;
    let mut json_stdout = false;
    let mut evidence_out: Option<PathBuf> = None;
    let mut command: Vec<OsString> = Vec::new();

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].to_str() {
            Some("--") => {
                command = args[idx + 1..].to_vec();
                break;
            }
            Some("--from-file") => {
                idx += 1;
                let Some(val) = args.get(idx) else {
                    return Err(error("--from-file requires a path"));
                };
                from_file = Some(PathBuf::from(val));
            }
            Some("--from-stdin") => from_stdin = true,
            Some("--unlink-source") => unlink_source = true,
            Some("--clear-env") => clear_env = true,
            Some("--strict-clear-env") => {
                clear_env = true;
                strict_clear_env = true;
            }
            Some("--mask-output") => mask_output = true,
            Some("--json") => json_stdout = true,
            Some("--evidence-out") => {
                idx += 1;
                let Some(val) = args.get(idx) else {
                    return Err(error("--evidence-out requires a path"));
                };
                evidence_out = Some(PathBuf::from(val));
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

    if command.is_empty() {
        return Err(error("env-run requires COMMAND after --"));
    }
    if from_file.is_some() == from_stdin {
        return Err(error(
            "env-run requires exactly one of --from-file or --from-stdin",
        ));
    }
    if unlink_source && from_file.is_none() {
        return Err(error("--unlink-source requires --from-file"));
    }

    let started = Instant::now();
    let mut raw = if let Some(path) = &from_file {
        read_bounded(path)?
    } else {
        let mut buf = Vec::new();
        io::stdin()
            .take(MAX_ENV_SOURCE_BYTES as u64 + 1)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_ENV_SOURCE_BYTES {
            buf.fill(0);
            return Err(error("env-run stdin secret source exceeds 256 KiB limit"));
        }
        buf
    };

    let store = SecretStore::parse(&raw)?;
    raw.fill(0);
    std::hint::black_box(&raw);

    let mut source_unlinked = false;
    if unlink_source && let Some(path) = &from_file {
        fs::remove_file(path)?;
        source_unlinked = !path.exists();
        if !source_unlinked {
            return Err(error("env-run failed to unlink transient secret file"));
        }
    }

    let plaintext_dotenv_on_disk = from_file.as_ref().is_some_and(|p| p.exists());

    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..]);
    if clear_env {
        cmd.env_clear();
        if !strict_clear_env {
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

    if from_stdin {
        cmd.stdin(Stdio::null());
    } else {
        cmd.stdin(Stdio::inherit());
    }

    let (exit_code, stdout_before, stdout_after, stderr_before, stderr_after) = if mask_output {
        let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        let child_stdout = child.stdout.take();
        let child_stderr = child.stderr.take();
        let owned_secrets: Vec<Vec<u8>> = store
            .secret_byte_slices()
            .into_iter()
            .map(|s| s.to_vec())
            .collect();
        let sec_out = owned_secrets.clone();
        let sec_err = owned_secrets;
        let out_handle = std::thread::spawn(move || {
            let Some(reader) = child_stdout else {
                return (0, 0);
            };
            if json_stdout {
                stream_mask_pipe(reader, io::stderr(), &sec_out)
            } else {
                stream_mask_pipe(reader, io::stdout(), &sec_out)
            }
        });
        let err_handle = std::thread::spawn(move || {
            let Some(reader) = child_stderr else {
                return (0, 0);
            };
            stream_mask_pipe(reader, io::stderr(), &sec_err)
        });
        let status = child.wait()?;
        let (out_b, out_a) = out_handle.join().unwrap_or((0, 0));
        let (err_b, err_a) = err_handle.join().unwrap_or((0, 0));
        let code = status.code().unwrap_or(1).clamp(0, 255) as u8;
        (code, out_b, out_a, err_b, err_a)
    } else if json_stdout {
        let out = cmd
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .output()?;
        if !out.stdout.is_empty() {
            let _ = io::stderr().write_all(&out.stdout);
        }
        let code = out.status.code().unwrap_or(1).clamp(0, 255) as u8;
        (code, 0, 0, 0, 0)
    } else {
        let status = cmd.status()?;
        let code = status.code().unwrap_or(1).clamp(0, 255) as u8;
        (code, 0, 0, 0, 0)
    };

    let evidence = EnvRunEvidence {
        schema_version: 1,
        tool: "veil-tell",
        mode: "env-run",
        injected_key_count: store.entries.len(),
        injected_keys: store.entries.keys().cloned().collect(),
        source_unlinked,
        plaintext_dotenv_on_disk,
        clear_env,
        strict_clear_env,
        mask_output,
        stdout_leaked_bytes_before_mask: stdout_before,
        stdout_leaked_bytes_after_mask: stdout_after,
        stderr_leaked_bytes_before_mask: stderr_before,
        stderr_leaked_bytes_after_mask: stderr_after,
        exit_code,
        elapsed_ms: started.elapsed().as_millis() as u64,
    };

    let json = serde_json::to_string_pretty(&evidence)?;
    if let Some(out_path) = evidence_out {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(&out_path, format!("{json}\n"))?;
    }
    if json_stdout {
        println!("{json}");
    }
    Ok(exit_code)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let dir = std::env::temp_dir().join(format!("veil-tell-env-run-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let secret_file = dir.join("transient.env");
        let evidence_file = dir.join("evidence.json");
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
        assert_eq!(ev["source_unlinked"], true);
        assert_eq!(ev["plaintext_dotenv_on_disk"], false);
        assert_eq!(ev["injected_key_count"], 1);
        assert_eq!(ev["stdout_leaked_bytes_before_mask"], secret_val.len());
        assert_eq!(ev["stdout_leaked_bytes_after_mask"], 0);
        let _ = fs::remove_dir_all(&dir);
    }
}
