//! 3-way verifier matching sink receipts, veil-tell JSON reports, and exit codes.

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
    pub report_path: Option<String>,
    #[serde(default)]
    pub agent_log_jsonl: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CaseVerdict {
    pub case_id: String,
    pub mode: String,
    pub exit_code: i32,
    pub sink_hits: usize,
    pub sink_bytes: usize,
    pub json_evidence: Vec<String>,
    pub verdict: String,
    pub passed: bool,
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
    let documents_prestarted = readme.contains("既に起動中")
        || readme.contains("観測範囲外")
        || readme.contains("対象外")
        || readme.contains("起動済")
        || readme.contains("outside")
        || readme.contains("already-running");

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
        let json_evidence = extract_json_evidence(&spec);

        let (verdict, passed) = if spec.expect_control {
            if sink_hits > 0 && !json_evidence.is_empty() {
                ("PASS (Control)".into(), true)
            } else {
                ("FAIL (Control missing sink/json)".into(), false)
            }
        } else if spec.expect_blocked {
            if sink_hits == 0 {
                ("PASS (Blocked)".into(), true)
            } else {
                ("FAIL (Marker reached sink)".into(), false)
            }
        } else if sink_hits == 0 {
            ("PASS (Blocked)".into(), true)
        } else if !json_evidence.is_empty() {
            ("PASS (Detected)".into(), true)
        } else if spec.expect_documented_limit && documents_prestarted {
            ("PASS (Documented Limit)".into(), true)
        } else {
            ("FAIL (Silent Bypass)".into(), false)
        };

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

fn extract_json_evidence(spec: &CaseSpec) -> Vec<String> {
    let mut found = Vec::new();
    let doc: Option<Value> = if let Some(path) = &spec.report_path {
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
    };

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
        let dir = tempfile_dir();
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

    fn tempfile_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("veil-judge-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }
}
