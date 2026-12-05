//! Helpers for surfacing unobserved or fallback coverage in CI summaries.

use serde_json::Value;

pub fn collect_notices(report: &Value) -> Vec<String> {
    let mut notices = Vec::new();
    if let Some(fb) = report.get("backend_fallback").and_then(Value::as_str) {
        notices.push(format!(
            "Isolation unavailable; fell back to `backend={fb}(fallback)` / 隔離が使えずプロキシ方式にフォールバックしました。"
        ));
    }
    if let Some(cov) = report.get("coverage").and_then(Value::as_object) {
        let mut missing = Vec::new();
        for (key, label) in [
            ("direct_attempt_destinations", "direct_attempt_destinations"),
            ("dns_attempts", "dns_attempts"),
        ] {
            if let Some(val @ ("not_observed" | "sampled")) = cov.get(key).and_then(Value::as_str) {
                missing.push(format!("{label}={val}"));
            }
        }
        if !missing.is_empty() {
            notices.push(format!("⚠ Unobserved / 未観測: {}", missing.join(", ")));
        }
    }
    notices
}
