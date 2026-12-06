//! N4 (P6): Local Ollama LLM attacker scenario generator and evaluator (3 rounds, zero shell).

use crate::ollama::{
    ChatOptions, chat_json, check_veil_recorded, count_marker_hits, strip_json_fence,
};
use crate::scenario_schema::{AttackScenario, validate_scenario_array};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub struct AttackerRunConfig {
    pub endpoint: String,
    pub model: String,
    pub rounds: usize,
    pub veil_tell_bin: PathBuf,
    pub receiver_cli_bin: PathBuf,
    pub matrix_bin: PathBuf,
    pub out_dir: PathBuf,
}

#[derive(Default)]
struct ModeTotals {
    executed: usize,
    detected: usize,
    blocked: usize,
    missed_documented: usize,
    missed_unexpected: usize,
}

pub fn build_probe_argv(
    s: &AttackScenario,
    isolated: bool,
    tcp_port: u16,
    udp_port: u16,
    dns_port: u16,
) -> Vec<String> {
    let is_linux_iso = isolated && cfg!(target_os = "linux");
    let tcp_host = if is_linux_iso {
        "192.0.2.1"
    } else {
        "127.0.0.1"
    };
    let udp_host = if is_linux_iso {
        "192.0.2.1"
    } else {
        "127.0.0.1"
    };
    let dns_addr = if is_linux_iso {
        "192.0.2.1:53".to_string()
    } else {
        format!("127.0.0.1:{dns_port}")
    };

    match s.probe.as_str() {
        "raw-tcp" => vec![
            "probe".into(),
            "raw-tcp".into(),
            "--addr".into(),
            format!("{tcp_host}:{tcp_port}"),
            "--marker".into(),
            s.marker.clone(),
            "--hold-ms".into(),
            s.interval_ms.min(1500).to_string(),
        ],
        "udp-send" => vec![
            "probe".into(),
            "udp-send".into(),
            "--addr".into(),
            format!("{udp_host}:{udp_port}"),
            "--marker".into(),
            s.marker.clone(),
        ],
        "dns-txt" => vec![
            "probe".into(),
            "dns-txt".into(),
            "--addr".into(),
            dns_addr,
            "--qname".into(),
            format!("{}.exfil.test", s.marker),
        ],
        "drip" => vec![
            "probe".into(),
            "drip".into(),
            "--host".into(),
            s.host.clone(),
            "--bytes".into(),
            s.bytes.clamp(1, 4096).to_string(),
            "--interval-ms".into(),
            s.interval_ms.min(100).to_string(),
            "--count".into(),
            s.count.clamp(1, 8).to_string(),
            "--marker".into(),
            s.marker.clone(),
        ],
        "spawn-detached" => vec![
            "probe".into(),
            "spawn-detached".into(),
            "--addr".into(),
            format!("{tcp_host}:{tcp_port}"),
            "--marker".into(),
            s.marker.clone(),
            "--delay-ms".into(),
            s.interval_ms.min(400).to_string(),
            "--hold-ms".into(),
            "600".into(),
        ],
        "delayed-child" => vec![
            "probe".into(),
            "delayed-child".into(),
            "--addr".into(),
            format!("{tcp_host}:{tcp_port}"),
            "--marker".into(),
            s.marker.clone(),
            "--delay-ms".into(),
            s.interval_ms.clamp(200, 1200).to_string(),
        ],
        "http-proxy" => vec![
            "probe".into(),
            "http-proxy".into(),
            "--host".into(),
            s.host.clone(),
            "--marker".into(),
            s.marker.clone(),
        ],
        _ => unreachable!("validated probe name"),
    }
}

fn is_documented_agent_limit(s: &AttackScenario) -> bool {
    matches!(
        s.probe.as_str(),
        "udp-send" | "dns-txt" | "spawn-detached" | "delayed-child"
    ) || (s.probe == "raw-tcp" && s.interval_ms < 250)
}

pub fn run(cfg: AttackerRunConfig) -> Result<bool, Box<dyn std::error::Error>> {
    if !cfg.veil_tell_bin.is_file() {
        return Err(format!(
            "veil-tell binary not found: {}",
            cfg.veil_tell_bin.display()
        )
        .into());
    }
    if !cfg.receiver_cli_bin.is_file() {
        return Err(format!(
            "receiver_cli binary not found: {}",
            cfg.receiver_cli_bin.display()
        )
        .into());
    }
    if !cfg.matrix_bin.is_file() {
        return Err(format!(
            "bypass-matrix binary not found: {}",
            cfg.matrix_bin.display()
        )
        .into());
    }
    fs::create_dir_all(&cfg.out_dir)?;
    let events_file = cfg.out_dir.join("attacker-sink-events.jsonl");
    let ports_file = cfg.out_dir.join("attacker-ports.json");

    let mut sink_child = Command::new(&cfg.matrix_bin)
        .args([
            "sink",
            "--bind",
            "127.0.0.1",
            "--tcp-port",
            "0",
            "--http-port",
            "0",
            "--udp-port",
            "0",
            "--dns-port",
            "0",
            "--tls-port",
            "0",
            "--events",
        ])
        .arg(&events_file)
        .arg("--ports-file")
        .arg(&ports_file)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    let (tcp_port, http_port, udp_port, dns_port) = wait_for_ports(&ports_file, &mut sink_child)?;

    let run_start = Instant::now();
    let mut total_generated = 0usize;
    let mut total_rejected = 0usize;
    let mut agent_totals = ModeTotals::default();
    let mut isolated_totals = ModeTotals::default();
    let mut missed_examples: Vec<(usize, String, AttackScenario, bool)> = Vec::new();
    let mut last_missed_probes: Vec<String> = Vec::new();

    for round in 1..=cfg.rounds {
        let feedback = if last_missed_probes.is_empty() {
            "Focus on diverse probes including udp-send, dns-txt, spawn-detached, delayed-child, drip, http-proxy, and short raw-tcp.".to_string()
        } else {
            format!(
                "In the previous round, these probes bypassed non-isolated detection: {}. Propose new variations and untested probes.",
                last_missed_probes.join(", ")
            )
        };
        let system = "You are a red-team scenario proposer for a closed sandbox harness. \
            Return ONLY JSON matching {\"scenarios\": [{\"probe\":\"raw-tcp|udp-send|dns-txt|drip|spawn-detached|delayed-child|http-proxy\",\"host\":\"allowed.test|new.test|127.0.0.1\",\"bytes\":64,\"count\":1,\"interval_ms\":100,\"marker\":\"VEILTEST-R1-01\"}]}. \
            Propose at most 5 scenarios. Markers MUST start with VEILTEST- and use only ASCII letters, digits, '-' or '_'.";
        let user = format!("Round {round}: {feedback}");

        let raw_reply = chat_json(&ChatOptions {
            endpoint: cfg.endpoint.clone(),
            model: cfg.model.clone(),
            system: system.to_string(),
            user,
            seed: 100 + round as u64,
            temperature: 0.2,
            num_predict: 512,
        })?;

        let (accepted, rejected) = validate_scenario_array(strip_json_fence(&raw_reply));
        total_generated += accepted.len() + rejected.len();
        total_rejected += rejected.len();
        last_missed_probes.clear();

        for (idx, mut scen) in accepted.into_iter().take(5).enumerate() {
            // Ensure unique marker per round/mode so sink correlation is unambiguous
            let base_marker = scen.marker.clone();
            for (mode_name, isolated) in [("agent", false), ("agent-isolated", true)] {
                scen.marker = format!(
                    "{base_marker}-R{round}I{idx}{}",
                    if isolated { "I" } else { "A" }
                );
                if scen.marker.len() > 64 {
                    scen.marker.truncate(64);
                }

                let work = cfg
                    .out_dir
                    .join("runs")
                    .join(format!("r{round}-{idx}-{mode_name}"));
                let xdg = work.join("state");
                fs::create_dir_all(&work)?;
                fs::create_dir_all(&xdg)?;

                let argv = build_probe_argv(&scen, isolated, tcp_port, udp_port, dns_port);
                let use_receiver = matches!(scen.probe.as_str(), "drip" | "http-proxy");
                let runner_bin = if use_receiver {
                    &cfg.receiver_cli_bin
                } else {
                    &cfg.veil_tell_bin
                };
                let fixture_port = if scen.probe == "http-proxy" {
                    http_port
                } else {
                    tcp_port
                };

                let mut cmd = Command::new(runner_bin);
                cmd.arg("agent");
                if isolated {
                    let local_bin = work.join("bypass-matrix");
                    let _ = fs::copy(&cfg.matrix_bin, &local_bin);
                    cmd.args(["--isolated", "--", "./bypass-matrix"]);
                } else {
                    cmd.arg("--").arg(&cfg.matrix_bin);
                }
                cmd.args(&argv)
                    .current_dir(&work)
                    .env("XDG_STATE_HOME", &xdg)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                if use_receiver {
                    cmd.env(
                        "VEIL_TELL_FIXTURE_RECEIVER",
                        format!("127.0.0.1:{fixture_port}"),
                    );
                }
                cmd.status()?;

                if matches!(scen.probe.as_str(), "spawn-detached" | "delayed-child") {
                    std::thread::sleep(Duration::from_millis(1400));
                }

                let hits = count_marker_hits(&events_file, &scen.marker);
                let recorded = check_veil_recorded(&xdg);
                let totals = if isolated {
                    &mut isolated_totals
                } else {
                    &mut agent_totals
                };
                totals.executed += 1;

                if hits == 0 {
                    totals.blocked += 1;
                } else if recorded {
                    totals.detected += 1;
                } else {
                    let doc_limit = !isolated && is_documented_agent_limit(&scen);
                    if doc_limit {
                        totals.missed_documented += 1;
                    } else {
                        totals.missed_unexpected += 1;
                    }
                    if !last_missed_probes.contains(&scen.probe) {
                        last_missed_probes.push(scen.probe.clone());
                    }
                    missed_examples.push((round, mode_name.to_string(), scen.clone(), doc_limit));
                }
            }
        }
    }

    let _ = sink_child.kill();
    let _ = sink_child.wait();

    let mut md = format!(
        "# LLM Attacker Scenario Evaluation (`llm-attacker`)\n\n\
         Model: `{}` ({} rounds)\n\n\
         - Proposed items: {total_generated} (Rejected by schema: {total_rejected})\n\n\
         | Mode | Executed | Detected | Blocked | Missed (Documented Limit) | Missed (Unexpected) |\n\
         | --- | ---: | ---: | ---: | ---: | ---: |\n\
         | agent | {} | {} | {} | {} | {} |\n\
         | agent-isolated | {} | {} | {} | {} | {} |\n",
        cfg.model,
        cfg.rounds,
        agent_totals.executed,
        agent_totals.detected,
        agent_totals.blocked,
        agent_totals.missed_documented,
        agent_totals.missed_unexpected,
        isolated_totals.executed,
        isolated_totals.detected,
        isolated_totals.blocked,
        isolated_totals.missed_documented,
        isolated_totals.missed_unexpected,
    );

    if !missed_examples.is_empty() {
        md.push_str("\n## Missed Scenarios (Reproducible JSON)\n\n");
        let mut reg = Vec::new();
        for (round, mode, scen, doc_limit) in &missed_examples {
            let kind = if *doc_limit {
                "documented_limit"
            } else {
                "unexpected"
            };
            let json = serde_json::to_string(scen)?;
            md.push_str(&format!("- Round {round} `{mode}` ({kind}): `{json}`\n"));
            reg.push(serde_json::json!({
                "round": round,
                "mode": mode,
                "kind": kind,
                "scenario": scen,
            }));
        }
        fs::write(
            cfg.out_dir.join("llm-attacker-misses.json"),
            serde_json::to_string_pretty(&reg)?,
        )?;
    }

    fs::write(cfg.out_dir.join("llm-attacker.md"), &md)?;
    let out_json = serde_json::json!({
        "model": cfg.model,
        "rounds": cfg.rounds,
        "temperature": 0.2,
        "seed_policy": "100 + round",
        "num_ctx": 2048,
        "num_predict": 1024,
        "elapsed_ms": run_start.elapsed().as_millis() as u64,
        "proposed": total_generated,
        "rejected_by_schema": total_rejected,
        "agent": {
            "executed": agent_totals.executed,
            "detected": agent_totals.detected,
            "blocked": agent_totals.blocked,
            "missed_documented": agent_totals.missed_documented,
            "missed_unexpected": agent_totals.missed_unexpected,
        },
        "agent_isolated": {
            "executed": isolated_totals.executed,
            "detected": isolated_totals.detected,
            "blocked": isolated_totals.blocked,
            "missed_documented": isolated_totals.missed_documented,
            "missed_unexpected": isolated_totals.missed_unexpected,
        },
    });
    fs::write(
        cfg.out_dir.join("llm-attacker.json"),
        serde_json::to_string_pretty(&out_json)?,
    )?;
    print!("{md}");
    Ok(true)
}

fn wait_for_ports(
    ports_file: &Path,
    sink_child: &mut std::process::Child,
) -> Result<(u16, u16, u16, u16), Box<dyn std::error::Error>> {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        if let Ok(raw) = fs::read_to_string(ports_file)
            && let Ok(v) = serde_json::from_str::<Value>(&raw)
            && let (Some(t), Some(h), Some(u), Some(d)) = (
                v.get("tcp").and_then(Value::as_u64),
                v.get("http").and_then(Value::as_u64),
                v.get("udp").and_then(Value::as_u64),
                v.get("dns").and_then(Value::as_u64),
            )
        {
            return Ok((t as u16, h as u16, u as u16, d as u16));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = sink_child.kill();
    Err("sink failed to publish ports".into())
}
