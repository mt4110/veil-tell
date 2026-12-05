//! Formatted stderr findings and next-step guidance for CLI command runs.

use crate::domain::{attribution_model::Options, report, volume};
use crate::policy;

pub(crate) fn print_nss_attempts(attempts: &[report::NssAttempt]) {
    for attempt in attempts {
        eprintln!(
            "veil-tell: attempted (blocked / glibc NSS) / 名前解決を拒否: {} ×{}",
            attempt.host, attempt.attempts
        );
    }
}

pub(crate) fn print_run_findings(
    destinations: &[report::Destination],
    volume_anomalies: &[volume::Anomaly],
    dns: &[report::Attempted],
    nss: &[report::NssAttempt],
) {
    for destination in report::aggregate(destinations) {
        eprintln!(
            "veil-tell: {}:{} {} {} ×{}",
            destination.host,
            destination.port,
            destination.decision,
            destination.reason,
            destination.attempts
        );
    }
    for item in volume_anomalies {
        let mut sources = item
            .attribution
            .iter()
            .filter_map(|a| a.package.as_ref())
            .peekable();
        let label = if sources.peek().is_none() {
            "unknown / 特定できません".into()
        } else {
            sources
                .map(|p| {
                    format!(
                        "{}@{} {} ({}), inferred / 推定",
                        p.name, p.version, p.script, p.path
                    )
                })
                .collect::<Vec<_>>()
                .join(" | ")
        };
        eprintln!(
            "veil-tell: volume anomaly / 送信量の異常: {}:{} sent {}/{} bytes, connections {}/{}, max connection {}/{} bytes ← {label}",
            item.host,
            item.port,
            item.observed.sent_bytes,
            item.limits.sent_bytes,
            item.observed.connections,
            item.limits.connections,
            item.observed.max_connection_bytes,
            item.limits.max_connection_bytes
        );
    }
    for attempt in dns {
        for source in &attempt.attribution {
            let label = source
                .package
                .as_ref()
                .map(|pkg| {
                    format!(
                        "{}@{} {} ({}) [inferred / 推定]",
                        pkg.name, pkg.version, pkg.script, pkg.path
                    )
                })
                .unwrap_or_else(|| "unknown / 特定できません".into());
            eprintln!(
                "veil-tell: attempted (blocked) / 名前解決を拒否: {} ← {label}",
                attempt.host
            );
        }
    }
    print_nss_attempts(nss);
}

pub(crate) fn print_next_steps(
    options: &Options,
    result: &report::Report,
    executable: Option<&str>,
    attribute_cargo: bool,
    volume_blocked: bool,
) {
    let reason = result.run_status.reason;
    let denial = result
        .destinations
        .iter()
        .find(|d| d.decision == "deny" && (reason == "child_failed" || d.resolver_hint.is_some()))
        .map(|d| {
            if d.resolver_hint.is_some() {
                format!("{} resolved into 198.18.0.0/15 (possible fake-IP DNS). 信頼する fake-IP 環境なら VEIL_TELL_ALLOW_FAKE_IP=1", d.host)
            } else {
                format!("veil-tell denied {}:{} ({}). 宛先と拒否理由を確認してください", d.host, d.port, d.reason)
            }
        });
    let direct_hint = result
        .direct_attempts
        .as_ref()
        .filter(|rows| !rows.is_empty() && reason == "child_failed")
        .map(
            |_| "direct network attempts were blocked / 直接通信を拒否しました。プロキシ設定を確認",
        );
    let install_hint = denial.as_deref().or(direct_hint).or(match (reason, executable) {
        ("child_failed", Some("pnpm"))
            if cfg!(target_os = "macos")
                && options.backend == crate::Backend::Isolated
                && result
                    .destinations
                    .iter()
                    .any(|destination| destination.result == "completed") =>
        {
            Some(
                "if pnpm 12.4.x cannot verify TLS in the sandbox, update to pnpm 12.21.0 or later / pnpm 12.4.x の隔離内 TLS 検証失敗なら pnpm 12.21.0 以降に更新",
            )
        }
        ("child_failed", Some("pnpm" | "yarn" | "bun")) => Some(
            "check that the pinned package manager and Node.js are visible inside isolation, then check the project cache and registry URL / 固定したツールが隔離内で見えるか確認し、キャッシュとレジストリ URL を点検",
        ),
        _ => None,
    });
    if let Some(diff) = &result.comparison {
        if diff.created() && attribute_cargo {
            for destination in &result.destinations {
                for source in &destination.attribution {
                    if let Some(pkg) = &source.package {
                        eprintln!(
                            "  {}:{} ← {}@{} {} ({}) [inferred / 推定]",
                            destination.host,
                            destination.port,
                            pkg.name,
                            pkg.version,
                            pkg.script,
                            pkg.path
                        );
                    }
                }
            }
        }
        diff.display(
            options.comparison.writes_pending(),
            !result.volume_anomalies.is_empty(),
            install_hint,
        );
    } else if volume_blocked {
        eprintln!("Next / 次: review volume_anomalies / レポートの送信量と上限を確認");
    } else if let Some(hint) = install_hint {
        eprintln!("Next / 次: {hint}");
    } else if options.shorthand {
        let next = if result.run_status.reason == "new_destination" {
            "review the observed destination before continuing / 記録された宛先を確認"
        } else if result.run_status.exit_code == 0 {
            "veil-tell --save-baseline COMMAND"
        } else {
            "fix the command error above and repeat / 上のエラーを直して再実行"
        };
        eprintln!("Next / 次: {next}");
    }
}

pub(crate) fn save_policy_draft_if_requested(
    policy_output: Option<report::OutputFile>,
    destinations: &[report::Destination],
    exit_code: &mut u8,
    reason: &mut &'static str,
) {
    if let Some(file) = policy_output
        && *exit_code == 0
        && let Err(error) = file.save(|output| {
            use std::io::Write;
            output.write_all(policy::draft(destinations)?.as_bytes())?;
            Ok(())
        })
    {
        eprintln!("veil-tell: could not write policy draft: {error}");
        (*exit_code, *reason) = (crate::SETUP_FAILURE, "policy_output_failed");
    }
}
