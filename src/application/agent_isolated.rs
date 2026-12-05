//! Isolated AI agent execution (`veil-tell agent --isolated`).

use crate::application::{agent_profile::AgentProfile, session};
use crate::domain::attribution_model::DnsSensor;
use crate::infrastructure::pty_bridge;
use crate::{
    Backend, Coverage, FixtureResolver, Mode, Result, RunSignals, RunStatus, SETUP_FAILURE,
    credential, error, isolation, policy, proxy, report, upstream::Upstream, volume,
};
use base64::Engine;
use std::ffi::OsString;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use tokio::sync::oneshot;

pub struct IsolatedAgentConfig {
    pub profile: Option<String>,
    pub policy: Option<PathBuf>,
    pub emit_policy: Option<PathBuf>,
    pub no_resolve_suspicious: bool,
    pub deny_sni_mismatch: bool,
    pub shim_runtimes: bool,
    pub dns_sensor: DnsSensor,
}

pub async fn run(
    program: &OsString,
    args: &[OsString],
    fixture: Option<FixtureResolver>,
    cfg: IsolatedAgentConfig,
) -> Result<u8> {
    let cwd = std::env::current_dir()?.canonicalize()?;
    let result = execute(&cwd, program, args, fixture, &cfg).await;
    let name = Path::new(program).file_name().unwrap_or(program).to_owned();
    if let Err(e) = session::append(&cwd, &[name], result.as_ref().ok(), true) {
        eprintln!("veil-tell: session log: {e}");
    }
    let report = result?;
    Ok(report.run_status.exit_code)
}

async fn execute(
    cwd: &Path,
    program: &OsString,
    args: &[OsString],
    fixture: Option<FixtureResolver>,
    cfg: &IsolatedAgentConfig,
) -> Result<report::Report> {
    if cfg.policy.is_some() && cfg.emit_policy.is_some() {
        return Err(error("--policy and --emit-policy cannot be used together"));
    }
    if cfg.dns_sensor == DnsSensor::Required && !cfg!(target_os = "linux") {
        return Err(error(
            "--dns-sensor required requires Linux isolation / --dns-sensor required には Linux 隔離が必要です",
        ));
    }
    let profile = AgentProfile::load(cfg.profile.as_deref())?;
    let policy_output = cfg
        .emit_policy
        .as_deref()
        .map(|p| report::OutputFile::prepare(p, "policy output"))
        .transpose()?;
    let mut outputs = Vec::new();
    if let Some(out) = &policy_output {
        outputs.push(out.path());
    }
    isolation::check_isolated_paths(cwd, cfg.policy.as_deref(), &outputs)?;

    let (mode, pol) = if let Some(path) = cfg.policy.as_deref() {
        (Mode::Restrict, policy::Policy::read(path)?)
    } else {
        (Mode::Observe, policy::Policy::default())
    };
    let enforce = mode == Mode::Restrict;
    let budgets = volume::build_budgets(Default::default(), &pol, enforce);

    let shims = if cfg.shim_runtimes {
        session::install_runtime_shims()?
    } else {
        session::install_shims()?
    };
    let session_state = session::state()?;
    let protected_dirs = [session_state.as_path()];

    let host_home = std::env::var_os("HOME").map(PathBuf::from);
    let resolved = profile.resolve_mounts_and_env(host_home.as_deref());

    let pty_bridge = pty_bridge::PtyBridge::prepare_if_tty()?;
    let interactive_tty = pty_bridge.is_some();
    let non_tty_stdin = (!interactive_tty)
        .then(|| std::io::stdin().as_fd().try_clone_to_owned())
        .transpose()?;

    let mut command = Vec::with_capacity(1 + args.len());
    command.push(program.clone());
    command.extend_from_slice(args);

    let secret = credential()?;
    let mut launch = isolation::prepare(
        Backend::Isolated,
        &command,
        cwd,
        &outputs,
        &protected_dirs,
        &secret,
        isolation::LaunchConfig {
            stdin: non_tty_stdin.as_ref(),
            extra_ro_binds: &resolved.ro_binds,
            extra_home_copies: &resolved.home_copies,
            passthrough_env: &resolved.passthrough_env,
            interactive_tty,
            pty_slave: pty_bridge.as_ref().map(|b| b.slave_fd()),
            shim_dir: Some(&shims),
            dns_sensor: cfg.dns_sensor,
            ..Default::default()
        },
    )
    .await?;

    let proxy = Arc::new(proxy::Proxy {
        mode,
        shared_read_idle: Some(Duration::from_secs(300)),
        policy: pol,
        ci_hosts: None,
        auth: format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("veil:{secret}"))
        ),
        attribute_npm: false,
        compare_unauthenticated: false,
        records: Default::default(),
        budgets,
        dns_attempts: Some(Default::default()),
        incomplete: AtomicBool::new(false),
        allow_fake_ip: std::env::var_os("VEIL_TELL_ALLOW_FAKE_IP").is_some_and(|s| s == "1"),
        no_resolve_suspicious: cfg.no_resolve_suspicious,
        deny_sni_mismatch: cfg.deny_sni_mismatch || mode == Mode::Restrict,
        hostname_guard: Default::default(),
        upstream: Upstream::from_env()?,
        interfaces: proxy::host_interfaces()?,
        fixture,
    });

    let (stop, stopped) = oneshot::channel();
    let mut server = tokio::spawn(proxy::serve(launch.listener, Arc::clone(&proxy), stopped));
    let mut signals = RunSignals::new()?;
    let mut child = launch.command.spawn()?;
    let pid = child.id();
    let relay = pty_bridge.map(|b| b.start_relay()).transpose()?;

    let mut io_tasks = Vec::new();
    if !interactive_tty {
        if let Some(mut stdout) = child.stdout.take() {
            io_tasks.push(tokio::spawn(async move {
                let _ = tokio::io::copy(&mut stdout, &mut tokio::io::stdout()).await;
            }));
        }
        if let Some(mut stderr) = child.stderr.take() {
            io_tasks.push(tokio::spawn(async move {
                let _ = tokio::io::copy(&mut stderr, &mut tokio::io::stderr()).await;
            }));
        }
    }

    let mut infrastructure_failure = None;
    let mut proxy_ended = false;
    let status = tokio::select! {
        biased;
        _ = &mut server => {
            proxy_ended = true;
            infrastructure_failure = Some((SETUP_FAILURE, "proxy_stopped"));
            None
        }
        code = signals.interrupted() => {
            infrastructure_failure = Some((code, "interrupted"));
            None
        }
        status = child.wait() => Some(status?),
    };
    if status.is_none() {
        isolation::terminate_group(pid);
    }
    let status = match status {
        Some(s) => Some(s),
        None => child.wait().await.ok(),
    };
    if let Some(relay) = relay {
        relay.finish();
    }
    let _ = stop.send(());
    if !proxy_ended && !matches!(server.await, Ok(Ok(()))) {
        infrastructure_failure = Some((SETUP_FAILURE, "proxy_stopped"));
    }
    for task in io_tasks {
        let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
    }

    #[cfg(target_os = "linux")]
    let direct: Option<(bool, Vec<report::DirectAttempt>)> = launch.capture.and_then(|socket| {
        let mut buffer = vec![0; 128 * 1024];
        socket
            .recv(&mut buffer)
            .ok()
            .and_then(|n| serde_json::from_slice(&buffer[..n]).ok())
    });
    #[cfg(not(target_os = "linux"))]
    let direct: Option<(bool, Vec<report::DirectAttempt>)> = None;

    #[cfg(target_os = "linux")]
    let nss_result = if let Some(nss) = launch.nss {
        Some(nss.finish().await)
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    let nss_result: Option<(bool, Vec<report::NssAttempt>)> = None;

    if let Some((nss_incomplete, _)) = &nss_result
        && *nss_incomplete
    {
        proxy.incomplete.store(true, Ordering::Relaxed);
    }

    if let Some((incomplete, _)) = &direct
        && *incomplete
    {
        proxy.incomplete.store(true, Ordering::Relaxed);
    }

    let destinations = proxy.records.snapshot();
    let attempted: Option<Vec<_>> = proxy
        .dns_attempts
        .as_ref()
        .map(|records| records.lock().unwrap().names.values().cloned().collect());
    let nss_active = nss_result.is_some();
    let nss_attempts = nss_result.map(|(_, rows)| rows);
    let volume_anomalies = volume::anomalies(&destinations, &proxy.budgets);
    let volume_blocked = volume_anomalies.iter().any(|item| item.blocked);
    let sni_blocked = destinations
        .iter()
        .any(|d| d.reason == "sni_mismatch" && d.decision == "deny");

    let (mut exit_code, mut reason) = if let Some(failure) = infrastructure_failure {
        failure
    } else if proxy.incomplete.load(Ordering::Relaxed) {
        (SETUP_FAILURE, "incomplete_capture")
    } else if volume_blocked {
        (volume::LIMIT_EXCEEDED, "volume_limit_exceeded")
    } else if sni_blocked {
        (volume::LIMIT_EXCEEDED, "sni_mismatch")
    } else {
        let code = status.map(isolation::shell_exit).unwrap_or(SETUP_FAILURE);
        (
            code,
            if code == 0 {
                "completed"
            } else {
                "child_failed"
            },
        )
    };

    if let Some(file) = policy_output
        && exit_code == 0
        && let Err(e) = file.save(|output| {
            use std::io::Write;
            output.write_all(profile.emit_policy_draft(&destinations)?.as_bytes())?;
            Ok(())
        })
    {
        eprintln!("veil-tell: could not write policy draft: {e}");
        (exit_code, reason) = (SETUP_FAILURE, "policy_output_failed");
    }

    let isolation_label = if status.is_some_and(|s| s.success()) || !destinations.is_empty() {
        "applied"
    } else {
        "unconfirmed"
    };

    Ok(report::Report {
        schema_version: 1,
        backend: Backend::Isolated,
        backend_fallback: None,
        mode,
        isolation: isolation_label,
        coverage: Coverage {
            proxy: "http_connect_requests",
            direct_attempt_destinations: match &direct {
                Some((false, _)) => "ip_port",
                Some((true, _)) => "incomplete",
                None => "not_observed",
            },
            dns_attempts: Coverage::dns_value(nss_active, attempted.is_some(), reason),
            proxy_capture: match reason {
                "proxy_stopped" => "until_proxy_stopped",
                "incomplete_capture" => "incomplete",
                _ => "while_running",
            },
        },
        direct_attempts: direct.map(|(_, rows)| rows),
        sampled_observations: None,
        child_status: status.map(Into::into),
        run_status: RunStatus { exit_code, reason },
        destinations,
        volume_anomalies,
        attempted,
        nss_attempts,
        comparison: None,
    })
}
