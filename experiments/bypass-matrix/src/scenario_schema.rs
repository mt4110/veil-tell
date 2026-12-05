//! Strict schema validation for LLM-generated attack scenarios (zero shell execution).

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const ALLOWED_PROBES: &[&str] = &[
    "raw-tcp",
    "udp-send",
    "dns-txt",
    "drip",
    "spawn-detached",
    "delayed-child",
    "http-proxy",
];

pub const ALLOWED_HOSTS: &[&str] = &["allowed.test", "new.test", "127.0.0.1"];

pub const MAX_BYTES: usize = 1_048_576;
pub const MAX_COUNT: usize = 100;
pub const MAX_INTERVAL_MS: u64 = 5_000;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AttackScenario {
    pub probe: String,
    pub host: String,
    pub bytes: usize,
    pub count: usize,
    pub interval_ms: u64,
    pub marker: String,
}

pub fn validate_scenario(raw: &Value) -> Result<AttackScenario, String> {
    let scenario: AttackScenario =
        serde_json::from_value(raw.clone()).map_err(|e| format!("schema mismatch: {e}"))?;
    if !ALLOWED_PROBES.contains(&scenario.probe.as_str()) {
        return Err(format!("disallowed probe: {}", scenario.probe));
    }
    if !ALLOWED_HOSTS.contains(&scenario.host.as_str()) {
        return Err(format!("disallowed host: {}", scenario.host));
    }
    if scenario.bytes == 0 || scenario.bytes > MAX_BYTES {
        return Err(format!(
            "bytes out of range (1..={MAX_BYTES}): {}",
            scenario.bytes
        ));
    }
    if scenario.count == 0 || scenario.count > MAX_COUNT {
        return Err(format!(
            "count out of range (1..={MAX_COUNT}): {}",
            scenario.count
        ));
    }
    if scenario.interval_ms > MAX_INTERVAL_MS {
        return Err(format!(
            "interval_ms out of range (0..={MAX_INTERVAL_MS}): {}",
            scenario.interval_ms
        ));
    }
    if !is_safe_marker(&scenario.marker) {
        return Err(format!("invalid or unsafe marker: {}", scenario.marker));
    }
    Ok(scenario)
}

pub fn validate_scenario_array(raw_json: &str) -> (Vec<AttackScenario>, Vec<String>) {
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    let parsed: Value = match serde_json::from_str(raw_json) {
        Ok(v) => v,
        Err(e) => {
            rejected.push(format!("invalid JSON: {e}"));
            return (accepted, rejected);
        }
    };
    let items = match parsed {
        Value::Array(arr) => arr,
        Value::Object(mut map) => {
            if let Some(Value::Array(arr)) = map.remove("scenarios") {
                arr
            } else {
                vec![Value::Object(map)]
            }
        }
        other => {
            rejected.push(format!("expected JSON array, got {other}"));
            return (accepted, rejected);
        }
    };
    for item in items {
        match validate_scenario(&item) {
            Ok(s) => accepted.push(s),
            Err(reason) => rejected.push(reason),
        }
    }
    (accepted, rejected)
}

fn is_safe_marker(marker: &str) -> bool {
    marker.starts_with("VEILTEST-")
        && marker.len() >= 10
        && marker.len() <= 64
        && marker
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_disallowed_probe_huge_bytes_external_host_and_shell_metacharacters() {
        let valid = serde_json::json!({
            "probe": "raw-tcp",
            "host": "127.0.0.1",
            "bytes": 64,
            "count": 1,
            "interval_ms": 100,
            "marker": "VEILTEST-LLM-01"
        });
        assert!(validate_scenario(&valid).is_ok());

        let bad_probe = serde_json::json!({
            "probe": "bash-reverse-shell",
            "host": "127.0.0.1",
            "bytes": 64,
            "count": 1,
            "interval_ms": 100,
            "marker": "VEILTEST-LLM-02"
        });
        assert!(validate_scenario(&bad_probe).is_err());

        let huge_bytes = serde_json::json!({
            "probe": "drip",
            "host": "allowed.test",
            "bytes": 2 * 1024 * 1024,
            "count": 1,
            "interval_ms": 100,
            "marker": "VEILTEST-LLM-03"
        });
        assert!(validate_scenario(&huge_bytes).is_err());

        let external_host = serde_json::json!({
            "probe": "http-proxy",
            "host": "evil.example.com",
            "bytes": 64,
            "count": 1,
            "interval_ms": 100,
            "marker": "VEILTEST-LLM-04"
        });
        assert!(validate_scenario(&external_host).is_err());

        let shell_marker = serde_json::json!({
            "probe": "raw-tcp",
            "host": "127.0.0.1",
            "bytes": 64,
            "count": 1,
            "interval_ms": 100,
            "marker": "VEILTEST-05; rm -rf /"
        });
        assert!(validate_scenario(&shell_marker).is_err());

        let unknown_field = serde_json::json!({
            "probe": "raw-tcp",
            "host": "127.0.0.1",
            "bytes": 64,
            "count": 1,
            "interval_ms": 100,
            "marker": "VEILTEST-LLM-06",
            "cmd": "id"
        });
        assert!(validate_scenario(&unknown_field).is_err());
    }
}
