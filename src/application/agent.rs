use crate::domain::attribution_model::DnsSensor;
use crate::{
    Backend, Coverage, FixtureResolver, Mode, Report, Result, RunSignals, RunStatus, SETUP_FAILURE,
    credential, error, isolation, proxy, session, upstream::Upstream,
};
use base64::Engine;
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    sync::{Arc, atomic::Ordering},
};
use tokio::{net::TcpListener, process::Command, sync::oneshot};

const LOCAL_PROXY: &str = "VEIL_TELL_AGENT_LOCAL_PROXY";
const UPSTREAM: &str = "VEIL_TELL_AGENT_UPSTREAM";
pub(crate) const AGENT_PORTS_DIR: &str = "VEIL_TELL_AGENT_PORTS_DIR";

fn https_proxy() -> Option<OsString> {
    std::env::var_os("HTTPS_PROXY").or_else(|| std::env::var_os("https_proxy"))
}

// A shim starts its own collector and applies its ordinary install policy. Chain
// that collector to the original upstream so its traffic is counted only once.
pub(super) fn restore_upstream(command: &mut std::process::Command) {
    if let Some(local) = std::env::var_os(LOCAL_PROXY)
        && https_proxy().as_ref() == Some(&local)
    {
        for key in ["HTTPS_PROXY", "https_proxy"] {
            if let Some(original) = std::env::var_os(UPSTREAM) {
                command.env(key, original);
            } else {
                command.env_remove(key);
            }
        }
    }
    command.env_remove(UPSTREAM).env_remove(LOCAL_PROXY);
}

struct AgentCli<'a> {
    isolated: bool,
    profile: Option<String>,
    policy: Option<PathBuf>,
    emit_policy: Option<PathBuf>,
    strict_coverage: bool,
    no_resolve_suspicious: bool,
    deny_sni_mismatch: bool,
    shim_runtimes: bool,
    dns_sensor: DnsSensor,
    program: &'a OsString,
    rest: &'a [OsString],
}

fn parse_args(args: &[OsString]) -> Result<AgentCli<'_>> {
    let mut isolated = false;
    let mut profile = None;
    let mut policy = None;
    let mut emit_policy = None;
    let mut strict_coverage = false;
    let mut no_resolve_suspicious = false;
    let mut deny_sni_mismatch = false;
    let mut shim_runtimes = false;
    let mut dns_sensor = None;
    let mut i = 0;
    while let Some(arg) = args.get(i).and_then(|s| s.to_str()) {
        match arg {
            "--isolated" if !isolated => {
                isolated = true;
                i += 1;
            }
            "--agent-profile" if profile.is_none() => {
                let val = args
                    .get(i + 1)
                    .and_then(|s| s.to_str())
                    .ok_or_else(|| error("missing --agent-profile NAME"))?;
                profile = Some(val.to_string());
                i += 2;
            }
            "--policy" if policy.is_none() => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| error("missing --policy FILE"))?;
                policy = Some(PathBuf::from(val));
                i += 2;
            }
            "--emit-policy" if emit_policy.is_none() => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| error("missing --emit-policy FILE"))?;
                emit_policy = Some(PathBuf::from(val));
                i += 2;
            }
            "--strict-coverage" if !strict_coverage => {
                strict_coverage = true;
                i += 1;
            }
            "--no-resolve-suspicious" if !no_resolve_suspicious => {
                no_resolve_suspicious = true;
                i += 1;
            }
            "--deny-sni-mismatch" if !deny_sni_mismatch => {
                deny_sni_mismatch = true;
                i += 1;
            }
            "--shim-runtimes" if !shim_runtimes => {
                shim_runtimes = true;
                i += 1;
            }
            "--dns-sensor" if dns_sensor.is_none() => {
                let val = args.get(i + 1).and_then(|s| s.to_str());
                dns_sensor = Some(DnsSensor::parse_flag(val)?);
                i += 2;
            }
            "--" => {
                let Some(program) = args.get(i + 1) else {
                    break;
                };
                if !program.is_empty() {
                    if !isolated && (profile.is_some() || policy.is_some() || emit_policy.is_some())
                    {
                        return Err(error(
                            "--agent-profile, --policy, and --emit-policy require --isolated",
                        ));
                    }
                    return Ok(AgentCli {
                        isolated,
                        profile,
                        policy,
                        emit_policy,
                        strict_coverage,
                        no_resolve_suspicious,
                        deny_sni_mismatch,
                        shim_runtimes,
                        dns_sensor: dns_sensor.unwrap_or(DnsSensor::Auto),
                        program,
                        rest: &args[i + 2..],
                    });
                }
                break;
            }
            _ => break,
        }
    }
    Err(error(
        "usage: veil-tell agent [--isolated] [--agent-profile NAME] [--policy FILE | --emit-policy FILE] [--strict-coverage] [--dns-sensor off|auto|required] [--no-resolve-suspicious] [--deny-sni-mismatch] [--shim-runtimes] -- COMMAND [ARG...]",
    ))
}

pub(crate) async fn run(args: &[OsString], fixture: Option<FixtureResolver>) -> Result<u8> {
    let parsed = parse_args(args)?;
    if parsed.isolated {
        if parsed.strict_coverage && !cfg!(target_os = "linux") {
            return Err(error(
                "strict direct-attempt coverage in isolated agent mode requires Linux seccomp notify",
            ));
        }
        return crate::application::agent_isolated::run(
            parsed.program,
            parsed.rest,
            fixture,
            crate::application::agent_isolated::IsolatedAgentConfig {
                profile: parsed.profile,
                policy: parsed.policy,
                emit_policy: parsed.emit_policy,
                no_resolve_suspicious: parsed.no_resolve_suspicious,
                deny_sni_mismatch: parsed.deny_sni_mismatch,
                shim_runtimes: parsed.shim_runtimes,
                dns_sensor: parsed.dns_sensor,
            },
        )
        .await;
    }
    let cwd = std::env::current_dir()?;
    let name = Path::new(parsed.program)
        .file_name()
        .unwrap_or(parsed.program)
        .to_owned();
    if parsed.strict_coverage || parsed.dns_sensor == DnsSensor::Required {
        let reason = if parsed.strict_coverage {
            eprintln!(
                "veil-tell: strict coverage unmet in non-isolated agent mode (direct_attempt_destinations=not_observed) / 非隔離 agent モードでは直接通信が未観測のため --strict-coverage により終了します"
            );
            "strict_coverage_unmet"
        } else {
            eprintln!(
                "veil-tell: --dns-sensor required requires --isolated on Linux / 非隔離 agent モードでは glibc NSS センサーが使えないため終了します"
            );
            "dns_sensor_unavailable"
        };
        let report = Report {
            schema_version: 1,
            backend: Backend::Proxy,
            backend_fallback: None,
            mode: Mode::Observe,
            isolation: "not_requested",
            coverage: Coverage {
                proxy: "http_connect_requests",
                direct_attempt_destinations: "not_observed",
                dns_attempts: "not_observed",
                proxy_capture: "not_started",
            },
            child_status: None,
            run_status: RunStatus {
                exit_code: SETUP_FAILURE,
                reason,
            },
            destinations: Vec::new(),
            direct_attempts: None,
            sampled_observations: None,
            volume_anomalies: Vec::new(),
            attempted: None,
            nss_attempts: None,
            comparison: None,
        };
        if let Err(e) = session::append(&cwd, &[name], Some(&report), true) {
            eprintln!("veil-tell: session log: {e}");
        }
        return Ok(SETUP_FAILURE);
    }
    let result = observe(
        parsed.program,
        parsed.rest,
        fixture,
        parsed.no_resolve_suspicious,
        parsed.deny_sni_mismatch,
        parsed.shim_runtimes,
    )
    .await;
    // Free-form arguments can contain prompts, credentials or tool payloads.
    if let Err(e) = session::append(&cwd, &[name], result.as_ref().ok(), true) {
        eprintln!("veil-tell: session log: {e}");
    }
    let report = result?;
    eprintln!(
        "veil-tell: ⚠ unobserved / 未観測: direct_attempt_destinations={}, dns_attempts={}",
        report.coverage.direct_attempt_destinations, report.coverage.dns_attempts
    );
    Ok(report.run_status.exit_code)
}

async fn observe(
    program: &OsString,
    args: &[OsString],
    fixture: Option<FixtureResolver>,
    no_resolve_suspicious: bool,
    deny_sni_mismatch: bool,
    shim_runtimes: bool,
) -> Result<Report> {
    let shims = if shim_runtimes {
        session::install_runtime_shims()?
    } else {
        session::install_shims()?
    };
    let path = std::env::var_os("PATH").unwrap_or_default();
    let path = std::env::join_paths(
        std::iter::once(shims.clone()).chain(std::env::split_paths(&path).filter(|p| p != &shims)),
    )?;
    let original = https_proxy()
        .or_else(|| std::env::var_os("ALL_PROXY"))
        .or_else(|| std::env::var_os("all_proxy"))
        .filter(|s| !s.is_empty());
    let upstream = match &original {
        Some(url) => Some(
            Upstream::from_url(
                url.to_str()
                    .ok_or_else(|| error("invalid upstream proxy URL"))?,
            )?
            .ok_or_else(|| error("agent observation supports an http:// CONNECT upstream proxy"))?,
        ),
        None => None,
    };
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_port = listener.local_addr()?.port();
    let secret = credential()?;
    let url = format!("http://veil:{secret}@{}", listener.local_addr()?);
    let proxy = Arc::new(proxy::Proxy {
        mode: Mode::Observe,
        shared_read_idle: Some(std::time::Duration::from_secs(300)),
        policy: Default::default(),
        ci_hosts: None,
        auth: format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("veil:{secret}"))
        ),
        attribute_npm: false,
        compare_unauthenticated: false,
        records: Default::default(),
        budgets: Default::default(),
        dns_attempts: None,
        incomplete: Default::default(),
        allow_fake_ip: std::env::var_os("VEIL_TELL_ALLOW_FAKE_IP").is_some_and(|s| s == "1"),
        no_resolve_suspicious,
        deny_sni_mismatch,
        hostname_guard: Default::default(),
        upstream,
        interfaces: proxy::host_interfaces()?,
        fixture,
    });
    let ports_dir = tempfile::tempdir().ok();
    let mut command = Command::new(program);
    command
        .args(args)
        .env("PATH", path)
        .env("HTTPS_PROXY", &url)
        .env("https_proxy", &url)
        .env(LOCAL_PROXY, &url)
        .env_remove(UPSTREAM)
        .env("NODE_USE_ENV_PROXY", "1")
        .kill_on_drop(true);
    if let Some(dir) = &ports_dir {
        command.env(AGENT_PORTS_DIR, dir.path());
    }
    if let Some(original) = original {
        command.env(UPSTREAM, original);
    }
    // Inherit all three terminal descriptors and the foreground process group.
    // TUIs manage terminal modes themselves and receive normal terminal signals.
    let mut signals = RunSignals::new()?;
    let mut child = command.spawn()?;
    let sampler = child.id().map(|root_pid| {
        crate::infrastructure::descendants::spawn_sampler(
            crate::infrastructure::descendants::SamplerConfig {
                root_pid,
                proxy_port,
                expected_proxy_url: url.clone(),
                ports_dir: ports_dir.as_ref().map(|d| d.path().to_path_buf()),
                shim_dirs: vec![shims.clone()],
                shimmed_names: session::shimmed_command_names(true),
            },
        )
    });
    let (stop, stopped) = oneshot::channel();
    let mut server = tokio::spawn(proxy::serve(
        proxy::Listener::Tcp(listener),
        Arc::clone(&proxy),
        stopped,
    ));
    let (status, proxy_ok) = loop {
        tokio::select! {
            result = child.wait() => {
                let _ = stop.send(());
                break (result?, matches!(server.await, Ok(Ok(()))));
            }
            _ = &mut server => {
                child.start_kill()?;
                break (child.wait().await?, false);
            }
            signal = signals.interrupted() => {
                let signal = i32::from(signal) - 128;
                // The terminal delivers Ctrl-C to every foreground group member.
                // A second SIGINT could turn a cancelled prompt into an agent exit.
                let terminal_interrupt = signal == libc::SIGINT
                    && unsafe { libc::tcgetpgrp(libc::STDIN_FILENO) == libc::getpgrp() };
                if !terminal_interrupt && let Some(pid) = child.id() {
                    unsafe { libc::kill(pid as i32, signal) };
                }
            }
        }
    };
    let sampled = sampler.map(|s| s.finish());
    let code = isolation::shell_exit(status);
    let (exit_code, reason) = if !proxy_ok {
        (SETUP_FAILURE, "proxy_stopped")
    } else if proxy.incomplete.load(Ordering::Relaxed) {
        (SETUP_FAILURE, "incomplete_capture")
    } else if status.success() {
        (0, "completed")
    } else {
        (code, "child_failed")
    };
    let direct_attempt_destinations = if sampled.is_some() {
        "sampled"
    } else {
        "not_observed"
    };
    let (direct_attempts, sampled_observations) = match sampled {
        Some((obs, da)) => {
            let has_obs = !obs.proxy_env_missing.is_empty()
                || !obs.unshimmed_exec.is_empty()
                || !obs.direct_sockets.is_empty()
                || obs.env_unreadable;
            (Some(da), has_obs.then_some(obs))
        }
        None => (None, None),
    };
    Ok(Report {
        schema_version: 1,
        backend: Backend::Proxy,
        backend_fallback: None,
        mode: Mode::Observe,
        isolation: "not_requested",
        coverage: Coverage {
            proxy: "http_connect_requests",
            direct_attempt_destinations,
            dns_attempts: "not_observed",
            proxy_capture: match reason {
                "proxy_stopped" => "until_proxy_stopped",
                "incomplete_capture" => "incomplete",
                _ => "while_running",
            },
        },
        child_status: Some(status.into()),
        run_status: RunStatus { exit_code, reason },
        destinations: proxy.records.snapshot(),
        direct_attempts,
        sampled_observations,
        volume_anomalies: Vec::new(),
        attempted: None,
        nss_attempts: None,
        comparison: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_accepts_strict_coverage_before_separator() {
        let args: Vec<OsString> = ["--strict-coverage", "--", "echo", "hi"]
            .into_iter()
            .map(OsString::from)
            .collect();
        let parsed = parse_args(&args).unwrap();
        assert!(parsed.strict_coverage);
        assert!(!parsed.isolated);
        assert!(!parsed.no_resolve_suspicious);
        assert!(!parsed.deny_sni_mismatch);
        assert!(!parsed.shim_runtimes);
        assert_eq!(parsed.program, "echo");
        assert_eq!(parsed.rest, &[OsString::from("hi")]);
    }

    #[test]
    fn parse_args_requires_isolated_for_profile_or_policy() {
        let args: Vec<OsString> = ["--agent-profile", "codex", "--", "echo"]
            .into_iter()
            .map(OsString::from)
            .collect();
        assert!(parse_args(&args).is_err());

        let ok_args: Vec<OsString> = [
            "--isolated",
            "--agent-profile",
            "codex",
            "--emit-policy",
            "../state/p.toml",
            "--",
            "echo",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        let parsed = parse_args(&ok_args).unwrap();
        assert!(parsed.isolated);
        assert_eq!(parsed.profile.as_deref(), Some("codex"));
    }

    #[tokio::test]
    async fn agent_strict_coverage_exits_125_without_spawning_child() {
        let args: Vec<OsString> = ["--strict-coverage", "--", "/bin/echo", "should-not-run"]
            .into_iter()
            .map(OsString::from)
            .collect();
        let code = run(&args, None).await.unwrap();
        assert_eq!(code, SETUP_FAILURE);
    }

    #[tokio::test]
    async fn agent_dns_sensor_required_exits_125_without_isolation() {
        let args: Vec<OsString> = [
            "--dns-sensor",
            "required",
            "--",
            "/bin/echo",
            "should-not-run",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        let code = run(&args, None).await.unwrap();
        assert_eq!(code, SETUP_FAILURE);
    }

    #[test]
    fn parse_args_accepts_dns_sensor_flag() {
        let args: Vec<OsString> = ["--isolated", "--dns-sensor", "off", "--", "echo", "ok"]
            .into_iter()
            .map(OsString::from)
            .collect();
        let parsed = parse_args(&args).unwrap();
        assert!(parsed.isolated);
        assert_eq!(parsed.dns_sensor, DnsSensor::Off);
    }
}
