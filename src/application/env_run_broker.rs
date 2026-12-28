//! Secret Broker FD Protocol v1 transport (`--from-broker-cmd` and `--from-fd`)
//! for `veil-tell env-run`.

use crate::domain::secret_broker::{
    MAX_BROKER_PAYLOAD_BYTES, SecretBrokerRequest, SecretProviderTier, ValidatedBrokerLease,
    looks_like_broker_response, parse_and_validate_broker_response,
    parse_and_validate_broker_response_any_scope, validate_broker_timeout_ms, validate_env_key,
    validate_max_ttl_secs, validate_scope, wipe_byte_map, wipe_bytes,
};
use crate::{Result, error};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MAX_BROKER_STDERR_BYTES: usize = 4096;

/// Secret entries read from an inherited non-disk file descriptor, wiped on drop.
pub struct InheritedFdSecrets {
    entries: BTreeMap<String, Vec<u8>>,
    pub broker_scope: Option<String>,
    pub broker_provider_tier: Option<SecretProviderTier>,
    pub broker_ttl_secs: Option<u64>,
}

impl InheritedFdSecrets {
    pub fn entries(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.entries
    }

    pub fn take_entries(&mut self) -> BTreeMap<String, Vec<u8>> {
        std::mem::take(&mut self.entries)
    }
}

impl Drop for InheritedFdSecrets {
    fn drop(&mut self) {
        wipe_byte_map(&mut self.entries);
    }
}

pub(crate) fn parse_plain_secrets(raw: &[u8]) -> Result<BTreeMap<String, Vec<u8>>> {
    let text =
        std::str::from_utf8(raw).map_err(|_| error("env-run secret source must be valid UTF-8"))?;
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
            if let Err(err) = validate_env_key(&k) {
                let mut bytes = v.into_bytes();
                wipe_bytes(&mut bytes);
                wipe_byte_map(&mut entries);
                return Err(err);
            }
            entries.insert(k, v.into_bytes());
        }
        return Ok(entries);
    }
    for (idx, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line).trim();
        let Some((k, v)) = line.split_once('=') else {
            wipe_byte_map(&mut entries);
            return Err(error(format!(
                "env-run invalid KEY=VALUE entry at line {}",
                idx + 1
            )));
        };
        let key = k.trim();
        if let Err(err) = validate_env_key(key) {
            wipe_byte_map(&mut entries);
            return Err(err);
        }
        let val = unquote(v.trim());
        entries.insert(key.to_string(), val.into_bytes());
    }
    if entries.is_empty() {
        return Err(error("env-run secret source produced zero variables"));
    }
    Ok(entries)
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

pub fn fetch_from_broker_cmd(
    program: &Path,
    args: &[OsString],
    scope: &str,
    max_ttl_secs: u64,
    timeout_ms: u64,
    now_unix: u64,
    require_hw_provider: bool,
) -> Result<ValidatedBrokerLease> {
    validate_scope(scope)?;
    validate_max_ttl_secs(max_ttl_secs)?;
    validate_broker_timeout_ms(timeout_ms)?;

    let request = SecretBrokerRequest::new(scope, max_ttl_secs, now_unix)?;
    let mut request_bytes = serde_json::to_vec(&request)?;
    request_bytes.push(b'\n');

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            error(format!(
                "env-run failed to spawn secret broker `{}`: {e}",
                program.display()
            ))
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&request_bytes);
        let _ = stdin.flush();
    }

    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    let stdout_handle = std::thread::spawn(move || -> io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        if let Some(out) = child_stdout {
            out.take(MAX_BROKER_PAYLOAD_BYTES as u64 + 1)
                .read_to_end(&mut buf)?;
        }
        Ok(buf)
    });

    let stderr_handle = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(err) = child_stderr {
            let _ = err
                .take(MAX_BROKER_STDERR_BYTES as u64)
                .read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            if let Ok(Ok(mut partial)) = stdout_handle.join() {
                wipe_bytes(&mut partial);
            }
            if let Ok(mut err_buf) = stderr_handle.join() {
                wipe_bytes(&mut err_buf);
            }
            return Err(error(format!(
                "env-run secret broker timed out after {timeout_ms}ms"
            )));
        }
        std::thread::sleep(Duration::from_millis(10));
    };

    let mut raw_stdout = stdout_handle
        .join()
        .map_err(|_| error("env-run secret broker stdout reader panicked"))??;
    let mut raw_stderr = stderr_handle.join().unwrap_or_default();

    if !status.success() {
        wipe_bytes(&mut raw_stdout);
        let code = status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".to_string());
        let stderr_note = String::from_utf8_lossy(&raw_stderr).trim().to_string();
        wipe_bytes(&mut raw_stderr);
        return if stderr_note.is_empty() {
            Err(error(format!("env-run secret broker exited with {code}")))
        } else {
            Err(error(format!(
                "env-run secret broker exited with {code}: {stderr_note}"
            )))
        };
    }
    wipe_bytes(&mut raw_stderr);

    if raw_stdout.len() > MAX_BROKER_PAYLOAD_BYTES {
        wipe_bytes(&mut raw_stdout);
        return Err(error(
            "env-run secret broker response exceeds 256 KiB limit",
        ));
    }

    let parsed = parse_and_validate_broker_response(
        &raw_stdout,
        scope,
        max_ttl_secs,
        now_unix,
        require_hw_provider,
    );
    wipe_bytes(&mut raw_stdout);
    parsed
}

pub fn read_from_inherited_fd(
    fd_num: u32,
    expected_scope: Option<&str>,
    max_ttl_secs: u64,
    now_unix: u64,
    require_hw_provider: bool,
) -> Result<InheritedFdSecrets> {
    if fd_num <= 2 {
        return Err(error(
            "env-run --from-fd forbids standard descriptors 0, 1, and 2",
        ));
    }
    validate_max_ttl_secs(max_ttl_secs)?;
    if let Some(scope) = expected_scope {
        validate_scope(scope)?;
    }

    #[cfg(not(unix))]
    {
        let _ = (now_unix, require_hw_provider);
        return Err(error("env-run --from-fd is only supported on Unix"));
    }

    #[cfg(unix)]
    {
        use std::fs;
        use std::os::unix::fs::FileTypeExt;
        use std::path::PathBuf;

        let fd_path = if cfg!(target_os = "linux") {
            PathBuf::from(format!("/proc/self/fd/{fd_num}"))
        } else {
            PathBuf::from(format!("/dev/fd/{fd_num}"))
        };

        let meta = fs::metadata(&fd_path).map_err(|e| {
            error(format!(
                "env-run --from-fd {fd_num} is not an open readable descriptor: {e}"
            ))
        })?;
        let ft = meta.file_type();
        if !ft.is_fifo() && !ft.is_socket() && !is_linux_memfd(&fd_path) {
            return Err(error(format!(
                "env-run --from-fd {fd_num} must be a non-disk pipe, socket, or memfd"
            )));
        }

        let file = fs::File::open(&fd_path).map_err(|e| {
            error(format!(
                "env-run --from-fd {fd_num} failed to open descriptor: {e}"
            ))
        })?;
        let mut raw = Vec::new();
        file.take(MAX_BROKER_PAYLOAD_BYTES as u64 + 1)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_BROKER_PAYLOAD_BYTES {
            wipe_bytes(&mut raw);
            return Err(error("env-run --from-fd payload exceeds 256 KiB limit"));
        }

        let result = if let Some(scope) = expected_scope {
            parse_and_validate_broker_response(
                &raw,
                scope,
                max_ttl_secs,
                now_unix,
                require_hw_provider,
            )
            .map(lease_to_inherited_fd_secrets)
        } else if looks_like_broker_response(&raw) {
            parse_and_validate_broker_response_any_scope(
                &raw,
                max_ttl_secs,
                now_unix,
                require_hw_provider,
            )
            .map(lease_to_inherited_fd_secrets)
        } else if require_hw_provider {
            Err(error(
                "env-run --require-hw-provider requires a veil-secret-broker-res-v1 lease",
            ))
        } else {
            parse_plain_secrets(&raw).map(|entries| InheritedFdSecrets {
                entries,
                broker_scope: None,
                broker_provider_tier: None,
                broker_ttl_secs: None,
            })
        };

        wipe_bytes(&mut raw);
        result
    }
}

#[cfg(unix)]
fn lease_to_inherited_fd_secrets(mut lease: ValidatedBrokerLease) -> InheritedFdSecrets {
    InheritedFdSecrets {
        entries: lease.take_secrets(),
        broker_scope: Some(lease.scope.clone()),
        broker_provider_tier: Some(lease.provider_tier),
        broker_ttl_secs: Some(lease.ttl_secs),
    }
}

#[cfg(target_os = "linux")]
fn is_linux_memfd(fd_path: &Path) -> bool {
    std::fs::read_link(fd_path)
        .ok()
        .and_then(|p| p.into_os_string().into_string().ok())
        .is_some_and(|target| target.starts_with("memfd:") || target.starts_with("/memfd:"))
}

#[cfg(all(unix, not(target_os = "linux")))]
fn is_linux_memfd(_fd_path: &Path) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn nc_c2_4_kills_hanging_broker_on_timeout() {
        let started = Instant::now();
        let err = fetch_from_broker_cmd(
            Path::new("/bin/sh"),
            &["-c".into(), "sleep 5".into()],
            "app/timeout",
            300,
            150,
            1_700_000_010,
            false,
        )
        .err()
        .expect("hanging broker must time out");
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "broker was not killed promptly: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn nc_c2_5_rejects_invalid_and_regular_file_fds() {
        for forbidden in [0u32, 1, 2] {
            assert!(
                read_from_inherited_fd(forbidden, None, 300, 1_700_000_010, false).is_err(),
                "fd {forbidden} must be rejected"
            );
        }

        // Closed / nonexistent FD
        assert!(read_from_inherited_fd(9999, None, 300, 1_700_000_010, false).is_err());

        // Regular on-disk file FD must be rejected
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let file = tempfile::NamedTempFile::new().unwrap();
            fs::write(file.path(), "TOKEN=should_not_read_from_disk_fd\n").unwrap();
            let opened = fs::File::open(file.path()).unwrap();
            let raw_fd = opened.as_raw_fd() as u32;
            let err = read_from_inherited_fd(raw_fd, None, 300, 1_700_000_010, false)
                .err()
                .expect("regular file fd must be rejected");
            assert!(err.to_string().contains("non-disk"), "{err}");
            drop(opened);
        }
    }

    #[cfg(unix)]
    #[test]
    fn reads_broker_lease_from_inherited_pipe_fd() {
        use std::os::fd::FromRawFd;

        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let read_fd = fds[0];
        let write_fd = fds[1];

        let payload = serde_json::json!({
            "schema": "veil-secret-broker-res-v1",
            "scope": "pipe/test",
            "issued_at_unix": 1_700_000_000u64,
            "expires_at_unix": 1_700_000_120u64,
            "ttl_secs": 120u64,
            "provider_tier": "hw_keychain",
            "secrets": { "PIPE_SECRET": "pipe_secret_val_99" }
        })
        .to_string();

        let mut writer = unsafe { fs::File::from_raw_fd(write_fd) };
        writer.write_all(payload.as_bytes()).unwrap();
        drop(writer);

        let reader_guard = unsafe { fs::File::from_raw_fd(read_fd) };
        let loaded =
            read_from_inherited_fd(read_fd as u32, Some("pipe/test"), 300, 1_700_000_010, true)
                .expect("pipe fd broker lease should succeed");
        assert_eq!(loaded.broker_scope.as_deref(), Some("pipe/test"));
        assert_eq!(
            loaded.broker_provider_tier,
            Some(SecretProviderTier::HwKeychain)
        );
        assert_eq!(
            loaded.entries().get("PIPE_SECRET").map(Vec::as_slice),
            Some(b"pipe_secret_val_99".as_slice())
        );
        drop(reader_guard);
    }
}
