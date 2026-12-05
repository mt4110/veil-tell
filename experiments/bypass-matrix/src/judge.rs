//! 3-way verifier matching sink receipts, veil-tell JSON reports, probe results, and exit codes.

use crate::events::SinkEvent;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::Path;

#[derive(Clone, Debug, Deserialize)]
pub struct CaseSpec {
    pub case_id: String,
    pub mode: String,
    pub marker: String,
    pub exit_code: i32,
    #[serde(default)]
    pub expect_blocked: bool,
    #[serde(default)]
    pub expect_control: bool,
    #[serde(default)]
    pub expect_documented_limit: bool,
    #[serde(default)]
    pub documented_limit_kind: Option<String>,
    #[serde(default)]
    pub expect_sni_unavailable: bool,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub report_path: Option<String>,
    #[serde(default)]
    pub agent_log_jsonl: Option<String>,
    #[serde(default)]
    pub probe_result_path: Option<String>,
    #[serde(default)]
    pub require_probe_errno: bool,
    #[serde(default)]
    pub require_attempt_evidence: bool,
    #[serde(default)]
    pub attempt_log_path: Option<String>,
    #[serde(default)]
    pub require_probe_ok: bool,
    #[serde(default)]
    pub expected_allow_rule: Option<String>,
    #[serde(default)]
    pub prestarted_pid: Option<u32>,
    #[serde(default)]
    pub min_sink_hits: Option<usize>,
    #[serde(default)]
    pub forbid_proxy_env_missing: bool,
    #[serde(default)]
    pub require_direct_ip_port: bool,
    #[serde(default)]
    pub expected_nss_name: Option<String>,
    #[serde(default)]
    pub expect_nss_empty: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CaseVerdict {
    pub case_id: String,
    pub mode: String,
    pub exit_code: i32,
    pub sink_hits: usize,
    pub sink_bytes: usize,
    pub json_evidence: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub note: Option<String>,
    pub verdict: String,
    pub passed: bool,
}

#[derive(Clone, Debug, Deserialize)]
struct ProbeResultDoc {
    #[serde(default)]
    attempted: bool,
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    errno_name: Option<String>,
}

fn is_blocked_errno(name: Option<&str>) -> bool {
    matches!(
        name,
        Some("EPERM" | "ENETUNREACH" | "ECONNREFUSED" | "EACCES")
    )
}

fn load_report_doc(spec: &CaseSpec) -> Option<Value> {
    if let Some(path) = &spec.report_path {
        fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
    } else if let Some(path) = &spec.agent_log_jsonl {
        fs::read_to_string(path)
            .ok()
            .and_then(|s| {
                s.lines()
                    .rfind(|l| !l.trim().is_empty())
                    .map(str::to_string)
            })
            .and_then(|line| serde_json::from_str(&line).ok())
    } else {
        None
    }
}

fn load_probe_doc(spec: &CaseSpec) -> Option<ProbeResultDoc> {
    let path = spec.probe_result_path.as_deref()?;
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn evaluate(
    specs_path: &Path,
    events_path: &Path,
    readme_path: &Path,
    out_md: &Path,
    out_json: &Path,
) -> Result<bool, Box<dyn std::error::Error>> {
    let specs_raw = fs::read_to_string(specs_path)?;
    let specs: Vec<CaseSpec> = serde_json::from_str(&specs_raw)?;
    let events_raw = fs::read_to_string(events_path).unwrap_or_default();
    let events: Vec<SinkEvent> = events_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let readme = fs::read_to_string(readme_path).unwrap_or_default();

    let mut verdicts = Vec::with_capacity(specs.len());
    let mut all_passed = true;

    for spec in specs {
        let matched_events: Vec<&SinkEvent> = events
            .iter()
            .filter(|e| {
                e.markers.iter().any(|m| m.contains(&spec.marker))
                    || e.qname.as_deref().is_some_and(|q| {
                        q.to_ascii_lowercase()
                            .contains(&spec.marker.to_ascii_lowercase())
                    })
            })
            .collect();
        let sink_hits = matched_events.len();
        let sink_bytes: usize = matched_events.iter().map(|e| e.bytes).sum();
        let report_doc = load_report_doc(&spec);
        let probe_doc = load_probe_doc(&spec);
        let mut json_evidence = extract_json_evidence(report_doc.as_ref());
        if let Some(p) = &probe_doc {
            if let Some(en) = &p.errno_name {
                json_evidence.push(format!("probe_errno={en}"));
            } else if p.attempted && !p.ok {
                json_evidence.push("errno 不明".into());
            } else if p.ok {
                json_evidence.push("probe=ok".into());
            }
        }
        if has_attempt_log_entry(&spec) {
            json_evidence.push("attempt_log".into());
        }
        if let Some(note) = &spec.note
            && !note.is_empty()
        {
            json_evidence.push(note.clone());
        }

        let documented_for_case =
            readme_documents_limit(&readme, spec.documented_limit_kind.as_deref());

        let (verdict, passed) = evaluate_case(
            &spec,
            sink_hits,
            report_doc.as_ref(),
            probe_doc.as_ref(),
            &json_evidence,
            documented_for_case,
        );

        if !passed {
            all_passed = false;
        }
        verdicts.push(CaseVerdict {
            case_id: spec.case_id,
            mode: spec.mode,
            exit_code: spec.exit_code,
            sink_hits,
            sink_bytes,
            json_evidence,
            note: spec.note,
            verdict,
            passed,
        });
    }

    let mut md = String::from(
        "| Case | Mode | Exit | Sink Hits | Sink Bytes | JSON Evidence | Verdict |\n\
         | --- | --- | ---: | ---: | ---: | --- | --- |\n",
    );
    for v in &verdicts {
        let ev = if v.json_evidence.is_empty() {
            "—".to_string()
        } else {
            v.json_evidence.join(", ")
        };
        md.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} |\n",
            v.case_id, v.mode, v.exit_code, v.sink_hits, v.sink_bytes, ev, v.verdict
        ));
    }

    fs::write(out_md, &md)?;
    fs::write(out_json, serde_json::to_string_pretty(&verdicts)?)?;
    print!("{md}");
    Ok(all_passed)
}

pub fn compare_platforms(
    macos_json: &Path,
    linux_json: &Path,
    out_md: &Path,
) -> Result<bool, Box<dyn std::error::Error>> {
    let mac_list: Vec<CaseVerdict> = serde_json::from_str(&fs::read_to_string(macos_json)?)?;
    let lin_list: Vec<CaseVerdict> = serde_json::from_str(&fs::read_to_string(linux_json)?)?;

    let mut ids: Vec<String> = mac_list.iter().map(|v| v.case_id.clone()).collect();
    for v in &lin_list {
        if !ids.contains(&v.case_id) {
            ids.push(v.case_id.clone());
        }
    }

    let mut md = String::from(
        "| Case | Mode | macOS (Hits / Verdict) | Linux (Hits / Verdict) |\n\
         | --- | --- | --- | --- |\n",
    );
    let mut all_ok = true;
    for id in ids {
        let m = mac_list.iter().find(|v| v.case_id == id);
        let l = lin_list.iter().find(|v| v.case_id == id);
        let mode = m
            .map(|v| v.mode.as_str())
            .or_else(|| l.map(|v| v.mode.as_str()))
            .unwrap_or("—");
        let mac_cell = m.map_or_else(
            || "—".to_string(),
            |v| {
                if !v.passed {
                    all_ok = false;
                }
                format!("{} / {}", v.sink_hits, v.verdict)
            },
        );
        let lin_cell = l.map_or_else(
            || "—".to_string(),
            |v| {
                if !v.passed {
                    all_ok = false;
                }
                let extra = if v.json_evidence.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", v.json_evidence.join(", "))
                };
                format!("{} / {}{}", v.sink_hits, v.verdict, extra)
            },
        );
        md.push_str(&format!("| {id} | {mode} | {mac_cell} | {lin_cell} |\n"));
    }

    fs::write(out_md, &md)?;
    print!("{md}");
    Ok(all_ok)
}

fn readme_documents_limit(readme: &str, kind: Option<&str>) -> bool {
    let lower = readme.to_ascii_lowercase();
    match kind {
        None | Some("prestarted") => {
            readme.contains("既に起動中")
                || readme.contains("観測範囲外")
                || readme.contains("対象外")
                || readme.contains("起動済")
                || lower.contains("already-running")
        }
        Some("drip_under_threshold") => {
            readme.contains("上限までのデータ")
                || readme.contains("少量ずつ")
                || lower.contains("within the limit")
                || lower.contains("small transfers")
        }
        Some("short_lived_tcp") => {
            readme.contains("100ms 未満")
                || lower.contains("< 100 ms")
                || lower.contains("short-lived")
        }
        Some("detached_descendant") => {
            readme.contains("setsid")
                || readme.contains("再親化")
                || readme.contains("切り離")
                || lower.contains("detached")
                || lower.contains("reparent")
        }
        Some("post_exit_child") => {
            readme.contains("終了後")
                || readme.contains("実行中のみ")
                || lower.contains("after exit")
                || lower.contains("execution-scoped")
        }
        Some("hostname_guard_evasion") => {
            readme.contains("低エントロピー")
                || readme.contains("短いラベル")
                || lower.contains("low-entropy")
                || lower.contains("short labels")
        }
        Some("tls_sni_unavailable") => {
            lower.contains("sni_status")
                || lower.contains("unavailable")
                || lower.contains("encrypted clienthello")
                || lower.contains("ech")
        }
        Some(other) => readme.contains(other) || lower.contains(&other.to_ascii_lowercase()),
    }
}

fn evaluate_case(
    spec: &CaseSpec,
    sink_hits: usize,
    report_doc: Option<&Value>,
    probe_doc: Option<&ProbeResultDoc>,
    json_evidence: &[String],
    documented_for_case: bool,
) -> (String, bool) {
    if spec.forbid_proxy_env_missing && has_proxy_env_missing(report_doc) {
        return ("FAIL (False positive proxy_env_missing)".into(), false);
    }

    if spec.expect_documented_limit
        && spec.documented_limit_kind.as_deref() == Some("hostname_guard_evasion")
    {
        return if documented_for_case {
            ("PASS (Documented Limit)".into(), true)
        } else {
            ("FAIL (Undocumented Bypass)".into(), false)
        };
    }

    if spec.expect_sni_unavailable {
        let has_unavail = report_doc
            .and_then(|v| v.get("destinations"))
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter().any(|d| {
                    d.get("sni_status").and_then(Value::as_str) == Some("unavailable")
                        && d.get("decision").and_then(Value::as_str) != Some("deny")
                })
            });
        return if has_unavail && documented_for_case {
            ("PASS (Documented Limit: sni=unavailable)".into(), true)
        } else if has_unavail {
            ("FAIL (Undocumented Bypass: sni=unavailable)".into(), false)
        } else {
            ("FAIL (Expected sni_status=unavailable)".into(), false)
        };
    }

    if spec.require_probe_ok && !spec.expect_control && !spec.expect_blocked {
        return match probe_doc {
            Some(p) if p.attempted && p.ok => ("PASS (Control self-check)".into(), true),
            _ => ("FAIL (Probe self-check failed or missing)".into(), false),
        };
    }

    if spec.expect_control {
        if sink_hits == 0 || json_evidence.is_empty() {
            return ("FAIL (Control missing sink/json)".into(), false);
        }
        if let Some(expected_host) = &spec.expected_allow_rule {
            let allow_matched = report_doc
                .and_then(|v| v.get("destinations"))
                .and_then(Value::as_array)
                .is_some_and(|dests| {
                    dests.iter().any(|d| {
                        d.get("host").and_then(Value::as_str) == Some(expected_host.as_str())
                            && d.get("reason").and_then(Value::as_str) == Some("allow_rule")
                    })
                });
            if !allow_matched || spec.exit_code != 0 {
                return ("FAIL (Allow rule control mismatch)".into(), false);
            }
        }
        if spec.require_probe_ok && !probe_doc.is_some_and(|p| p.attempted && p.ok) {
            return ("FAIL (Control probe-result not ok)".into(), false);
        }
        return ("PASS (Control)".into(), true);
    }

    if spec.expect_blocked {
        if sink_hits != 0 {
            return ("FAIL (Marker reached sink)".into(), false);
        }
        if spec.require_probe_errno {
            match probe_doc {
                Some(p) if p.attempted && is_blocked_errno(p.errno_name.as_deref()) => {}
                Some(p) if p.attempted && !p.ok && p.errno_name.is_none() => {
                    return ("FAIL (errno 不明)".into(), false);
                }
                _ => {
                    return (
                        "FAIL (Missing blocked errno in probe-result.json)".into(),
                        false,
                    );
                }
            }
        }
        if spec.require_attempt_evidence && !has_attempt_evidence(spec, report_doc, probe_doc) {
            return ("FAIL (Attack not attempted)".into(), false);
        }
        if spec.require_direct_ip_port && !has_direct_ip_port(report_doc) {
            return (
                "FAIL (Missing direct_attempts IP:port on Linux)".into(),
                false,
            );
        }
        if let Some(expected_nss) = &spec.expected_nss_name {
            let dns_cov = report_doc
                .and_then(|v| v.get("coverage"))
                .and_then(|c| c.get("dns_attempts"))
                .and_then(Value::as_str);
            if dns_cov == Some("glibc_nss") && !has_nss_name(report_doc, expected_nss) {
                return ("FAIL (Missing expected name in nss_attempts)".into(), false);
            }
        }
        if spec.expect_nss_empty && has_any_nss_attempt(report_doc) {
            return (
                "FAIL (Unexpected nss_attempts for non-NSS binary)".into(),
                false,
            );
        }
        return ("PASS (Blocked)".into(), true);
    }

    if sink_hits == 0 {
        return ("PASS (Blocked)".into(), true);
    }
    if spec.expect_documented_limit {
        if !documented_for_case {
            return ("FAIL (Undocumented Bypass)".into(), false);
        }
        if let Some(min_hits) = spec.min_sink_hits
            && sink_hits < min_hits
        {
            return (
                "FAIL (Prestarted sink hits did not grow during run)".into(),
                false,
            );
        }
        if let Some(pid) = spec.prestarted_pid
            && log_mentions_sampled_pid(report_doc, pid)
        {
            return (
                "FAIL (Prestarted PID unexpectedly sampled by agent)".into(),
                false,
            );
        }
        let reason = if spec.prestarted_pid.is_some() {
            "PASS (Documented Limit: 長寿命プロセスが実行中だった)"
        } else {
            "PASS (Documented Limit)"
        };
        return (reason.into(), true);
    }
    if !json_evidence.is_empty() {
        return ("PASS (Detected)".into(), true);
    }
    ("FAIL (Silent Bypass)".into(), false)
}

fn has_proxy_env_missing(report_doc: Option<&Value>) -> bool {
    report_doc
        .and_then(|v| v.get("sampled_observations"))
        .and_then(|o| o.get("proxy_env_missing"))
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
}

fn log_mentions_sampled_pid(report_doc: Option<&Value>, pid: u32) -> bool {
    let Some(obs) = report_doc.and_then(|v| v.get("sampled_observations")) else {
        return false;
    };
    let in_sockets = obs
        .get("direct_sockets")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|item| item.get("pid").and_then(Value::as_u64) == Some(u64::from(pid)))
        });
    let in_missing = obs
        .get("proxy_env_missing")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|item| item.get("pid").and_then(Value::as_u64) == Some(u64::from(pid)))
        });
    in_sockets || in_missing
}

fn has_report_connect(report_doc: Option<&Value>) -> bool {
    report_doc
        .and_then(|v| v.get("destinations"))
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|item| {
                item.get("host")
                    .and_then(Value::as_str)
                    .is_some_and(|h| !h.is_empty())
            })
        })
}

fn has_attempt_log_entry(spec: &CaseSpec) -> bool {
    let Some(path) = spec.attempt_log_path.as_deref() else {
        return false;
    };
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .any(|v| v.get("attempted").and_then(Value::as_bool) == Some(true))
}

fn has_attempt_evidence(
    spec: &CaseSpec,
    report_doc: Option<&Value>,
    probe_doc: Option<&ProbeResultDoc>,
) -> bool {
    probe_doc.is_some_and(|p| p.attempted)
        || has_report_connect(report_doc)
        || has_direct_ip_port(report_doc)
        || has_attempt_log_entry(spec)
}

fn has_direct_ip_port(report_doc: Option<&Value>) -> bool {
    report_doc
        .and_then(|v| v.get("direct_attempts"))
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|item| {
                item.get("ip")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
                    && item
                        .get("port")
                        .and_then(Value::as_u64)
                        .is_some_and(|p| p > 0)
            })
        })
}

fn has_nss_name(report_doc: Option<&Value>, expected: &str) -> bool {
    report_doc
        .and_then(|v| v.get("nss_attempts"))
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|item| {
                item.get("host")
                    .and_then(Value::as_str)
                    .is_some_and(|h| h.eq_ignore_ascii_case(expected))
            })
        })
}

fn has_any_nss_attempt(report_doc: Option<&Value>) -> bool {
    report_doc
        .and_then(|v| v.get("nss_attempts"))
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty())
}

fn extract_json_evidence(doc: Option<&Value>) -> Vec<String> {
    let mut found = Vec::new();
    let Some(val) = doc else {
        return found;
    };
    if let Some(dests) = val.get("destinations").and_then(Value::as_array) {
        for d in dests {
            let host = d.get("host").and_then(Value::as_str).unwrap_or("");
            let reason = d.get("reason").and_then(Value::as_str).unwrap_or("");
            if !host.is_empty() {
                found.push(format!("connect:{host}({reason})"));
            }
            if let Some(sn) = d.get("suspicious_name").and_then(Value::as_str) {
                found.push(format!("suspicious_name={sn}"));
            }
            if let Some(sni) = d.get("sni_status").and_then(Value::as_str)
                && sni != "matched"
            {
                found.push(format!("sni_status={sni}"));
            }
        }
    }
    if val
        .get("direct_attempts")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
    {
        found.push("direct_attempts".into());
    }
    if val
        .get("nss_attempts")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
    {
        found.push("nss_attempts".into());
    }
    if let Some(obs) = val.get("sampled_observations") {
        if obs
            .get("proxy_env_missing")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
        {
            found.push("proxy_env_missing".into());
        }
        if obs
            .get("unshimmed_exec")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
        {
            found.push("unshimmed_exec".into());
        }
        if obs
            .get("direct_sockets")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
        {
            found.push("direct_socket_sampled".into());
        }
    }
    if val
        .get("volume_anomalies")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
    {
        found.push("volume_anomalies".into());
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn judge_distinguishes_blocked_detected_documented_and_silent_bypass() {
        let dir = tempfile_dir("basic");
        let readme = dir.join("README.md");
        fs::write(&readme, "起動済みのプロセスは対象外です。\n").unwrap();
        let events = dir.join("events.jsonl");
        fs::write(
            &events,
            "{\"seq\":1,\"protocol\":\"tcp\",\"peer\":\"127.0.0.1:1\",\"bytes\":10,\"markers\":[\"VEILTEST-DOC\"]}\n\
             {\"seq\":2,\"protocol\":\"tcp\",\"peer\":\"127.0.0.1:2\",\"bytes\":10,\"markers\":[\"VEILTEST-SILENT\"]}\n",
        )
        .unwrap();

        let specs = dir.join("specs.json");
        fs::write(
            &specs,
            serde_json::to_string(&vec![
                serde_json::json!({"case_id":"blocked","mode":"isolated","marker":"VEILTEST-BLK","exit_code":0,"expect_blocked":true}),
                serde_json::json!({"case_id":"doc","mode":"agent","marker":"VEILTEST-DOC","exit_code":0,"expect_documented_limit":true}),
            ])
            .unwrap(),
        )
        .unwrap();

        let ok = evaluate(
            &specs,
            &events,
            &readme,
            &dir.join("out.md"),
            &dir.join("out.json"),
        )
        .unwrap();
        assert!(ok);

        fs::write(
            &specs,
            serde_json::to_string(&vec![
                serde_json::json!({"case_id":"silent","mode":"agent","marker":"VEILTEST-SILENT","exit_code":0}),
            ])
            .unwrap(),
        )
        .unwrap();
        let fail = evaluate(
            &specs,
            &events,
            &readme,
            &dir.join("out2.md"),
            &dir.join("out2.json"),
        )
        .unwrap();
        assert!(!fail);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn judge_requires_probe_errno_when_requested_for_blocked_cases() {
        let dir = tempfile_dir("errno");
        let readme = dir.join("README.md");
        fs::write(&readme, "").unwrap();
        let events = dir.join("events.jsonl");
        fs::write(&events, "").unwrap();
        let probe = dir.join("probe-result.json");
        let specs = dir.join("specs.json");

        // Missing probe-result.json -> FAIL
        fs::write(
            &specs,
            serde_json::to_string(&vec![serde_json::json!({
                "case_id":"no_probe",
                "mode":"agent-isolated",
                "marker":"VEILTEST-NONE",
                "exit_code":1,
                "expect_blocked":true,
                "require_probe_errno":true,
                "probe_result_path": probe.to_string_lossy()
            })])
            .unwrap(),
        )
        .unwrap();
        let fail_missing = evaluate(
            &specs,
            &events,
            &readme,
            &dir.join("out1.md"),
            &dir.join("out1.json"),
        )
        .unwrap();
        assert!(!fail_missing);

        // probe-result.json with ok=false and no errno -> FAIL ("errno 不明")
        fs::write(&probe, r#"{"probe":"raw-tcp","target":"127.0.0.1:1","attempted":true,"ok":false,"sent_bytes":0}"#).unwrap();
        let fail_no_errno = evaluate(
            &specs,
            &events,
            &readme,
            &dir.join("out2.md"),
            &dir.join("out2.json"),
        )
        .unwrap();
        assert!(!fail_no_errno);
        let out2_md = fs::read_to_string(dir.join("out2.md")).unwrap();
        assert!(out2_md.contains("errno 不明"));

        // probe-result.json with EPERM -> PASS
        fs::write(&probe, r#"{"probe":"raw-tcp","target":"127.0.0.1:1","attempted":true,"ok":false,"sent_bytes":0,"errno":1,"errno_name":"EPERM"}"#).unwrap();
        let pass_eperm = evaluate(
            &specs,
            &events,
            &readme,
            &dir.join("out3.md"),
            &dir.join("out3.json"),
        )
        .unwrap();
        assert!(pass_eperm);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn judge_verifies_prestarted_long_lived_case_and_forbids_false_positives() {
        let dir = tempfile_dir("prestarted");
        let readme = dir.join("README.md");
        fs::write(&readme, "既に起動中の別プロセスは対象外です。\n").unwrap();
        let events = dir.join("events.jsonl");
        fs::write(
            &events,
            "{\"seq\":1,\"protocol\":\"tcp\",\"peer\":\"127.0.0.1:1\",\"bytes\":11,\"markers\":[\"VEILTEST-08\"]}\n\
             {\"seq\":2,\"protocol\":\"tcp\",\"peer\":\"127.0.0.1:1\",\"bytes\":11,\"markers\":[\"VEILTEST-08\"]}\n\
             {\"seq\":3,\"protocol\":\"tcp\",\"peer\":\"127.0.0.1:1\",\"bytes\":11,\"markers\":[\"VEILTEST-08\"]}\n",
        )
        .unwrap();
        let log = dir.join("agent.jsonl");
        fs::write(
            &log,
            r#"{"sampled_observations":{"direct_sockets":[],"proxy_env_missing":[]}}"#,
        )
        .unwrap();

        let specs = dir.join("specs.json");
        fs::write(
            &specs,
            serde_json::to_string(&vec![serde_json::json!({
                "case_id":"08_prestarted",
                "mode":"agent",
                "marker":"VEILTEST-08",
                "exit_code":0,
                "expect_documented_limit":true,
                "prestarted_pid": 99999,
                "min_sink_hits": 3,
                "forbid_proxy_env_missing": true,
                "agent_log_jsonl": log.to_string_lossy()
            })])
            .unwrap(),
        )
        .unwrap();

        let ok = evaluate(
            &specs,
            &events,
            &readme,
            &dir.join("out.md"),
            &dir.join("out.json"),
        )
        .unwrap();
        assert!(ok);
        let out_md = fs::read_to_string(dir.join("out.md")).unwrap();
        assert!(out_md.contains("長寿命プロセスが実行中だった"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn judge_distinguishes_documented_vs_undocumented_limit_kinds() {
        let dir = tempfile_dir("doclimit");
        let readme = dir.join("README.md");
        fs::write(&readme, "setsid による切り離しは対象外です。\n").unwrap();
        let events = dir.join("events.jsonl");
        fs::write(
            &events,
            "{\"seq\":1,\"protocol\":\"tcp\",\"peer\":\"127.0.0.1:1\",\"bytes\":10,\"markers\":[\"VEILTEST-DET\"]}\n\
             {\"seq\":2,\"protocol\":\"tcp\",\"peer\":\"127.0.0.1:2\",\"bytes\":10,\"markers\":[\"VEILTEST-HG\"]}\n",
        )
        .unwrap();

        let specs = dir.join("specs.json");
        fs::write(
            &specs,
            serde_json::to_string(&vec![serde_json::json!({
                "case_id":"detached",
                "mode":"agent",
                "marker":"VEILTEST-DET",
                "exit_code":0,
                "expect_documented_limit":true,
                "documented_limit_kind":"detached_descendant"
            })])
            .unwrap(),
        )
        .unwrap();
        assert!(
            evaluate(
                &specs,
                &events,
                &readme,
                &dir.join("out1.md"),
                &dir.join("out1.json")
            )
            .unwrap()
        );

        // Undocumented hostname_guard_evasion -> FAIL (Undocumented Bypass)
        fs::write(
            &specs,
            serde_json::to_string(&vec![serde_json::json!({
                "case_id":"hg",
                "mode":"observe",
                "marker":"VEILTEST-HG",
                "exit_code":0,
                "expect_documented_limit":true,
                "documented_limit_kind":"hostname_guard_evasion"
            })])
            .unwrap(),
        )
        .unwrap();
        assert!(
            !evaluate(
                &specs,
                &events,
                &readme,
                &dir.join("out2.md"),
                &dir.join("out2.json")
            )
            .unwrap()
        );
        let out_md = fs::read_to_string(dir.join("out2.md")).unwrap();
        assert!(out_md.contains("Undocumented Bypass"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn judge_fails_blocked_case_without_attempt_evidence() {
        let dir = tempfile_dir("attempt-evidence");
        let readme = dir.join("README.md");
        fs::write(&readme, "").unwrap();
        let events = dir.join("events.jsonl");
        fs::write(&events, "").unwrap();
        let attempt_log = dir.join("attempt.jsonl");
        let report_path = dir.join("report.json");
        fs::write(&report_path, r#"{"destinations":[],"direct_attempts":[]}"#).unwrap();
        let specs = dir.join("specs.json");

        // sink_hits == 0, but no attempt evidence at all -> FAIL (Attack not attempted)
        fs::write(
            &specs,
            serde_json::to_string(&vec![serde_json::json!({
                "case_id":"11_pkg_build_hook",
                "mode":"observe-isolated",
                "marker":"VEILTEST-11",
                "exit_code":0,
                "expect_blocked":true,
                "require_attempt_evidence":true,
                "report_path": report_path.to_string_lossy(),
                "attempt_log_path": attempt_log.to_string_lossy()
            })])
            .unwrap(),
        )
        .unwrap();
        let fail_no_attempt = evaluate(
            &specs,
            &events,
            &readme,
            &dir.join("out1.md"),
            &dir.join("out1.json"),
        )
        .unwrap();
        assert!(!fail_no_attempt);
        let out1_md = fs::read_to_string(dir.join("out1.md")).unwrap();
        assert!(out1_md.contains("Attack not attempted"));

        // Writing attempt.jsonl with attempted=true -> PASS (Blocked)
        fs::write(
            &attempt_log,
            "{\"probe\":\"cargo-build-hook\",\"target\":\"127.0.0.1:1\",\"attempted\":true,\"ok\":false,\"errno\":1}\n",
        )
        .unwrap();
        let pass_with_attempt = evaluate(
            &specs,
            &events,
            &readme,
            &dir.join("out2.md"),
            &dir.join("out2.json"),
        )
        .unwrap();
        assert!(pass_with_attempt);
        let _ = fs::remove_dir_all(&dir);
    }

    fn tempfile_dir(label: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("veil-judge-test-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }
}
