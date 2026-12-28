//! Signed Policy Bundle v1 (`veil-os-defense-policy-v1`) domain schema and
//! fail-closed compiler into [`crate::domain::policy::Policy`].

use crate::domain::policy::{Direction, Policy};
use crate::{Result, error};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::IpAddr;

pub const POLICY_BUNDLE_SCHEMA_V1: &str = "veil-os-defense-policy-v1";
pub const MAX_POLICY_BUNDLE_BYTES: usize = 64 * 1024;
pub const MAX_KERNEL_DENY_RULES: usize = 16;

const ALLOWED_LSM_HOOKS: [&str; 3] = [
    "socket_sendmsg",
    "ptrace_access_check",
    "bprm_check_security",
];

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KernelDenyRule {
    pub ip: String,
    pub port: u16,
    pub protocol: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TellEgressAllowRule {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub direction: Option<Direction>,
    #[serde(default)]
    pub max_sent_bytes: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OsDefensePolicyBundle {
    pub schema: String,
    pub schema_version: u32,
    pub bundle_id: String,
    pub monotonic_epoch: u64,
    pub target_os: String,
    pub enforce: bool,
    #[serde(default)]
    pub cgroup_scope: Option<String>,
    #[serde(default)]
    pub deny_rules: Vec<KernelDenyRule>,
    #[serde(default)]
    pub tell_egress_allow: Vec<TellEgressAllowRule>,
    #[serde(default)]
    pub lsm_hooks: Vec<String>,
}

impl OsDefensePolicyBundle {
    pub fn parse_bytes(raw: &[u8]) -> Result<Self> {
        if raw.len() > MAX_POLICY_BUNDLE_BYTES {
            return Err(error("policy bundle exceeds 64 KiB limit"));
        }
        let text =
            std::str::from_utf8(raw).map_err(|_| error("policy bundle must be valid UTF-8"))?;
        serde_json::from_str(text.trim())
            .map_err(|e| error(format!("policy bundle JSON parse failed: {e}")))
    }

    pub fn validate_target_os(&self, current_os: &str) -> Result<()> {
        if self.target_os == "any" || self.target_os == current_os {
            return Ok(());
        }
        Err(error(format!(
            "policy bundle target_os `{}` does not match current OS `{current_os}`",
            self.target_os
        )))
    }

    pub fn parse_and_compile(&self) -> Result<Policy> {
        if self.schema != POLICY_BUNDLE_SCHEMA_V1 {
            return Err(error(format!(
                "unexpected policy bundle schema: {}",
                self.schema
            )));
        }
        if self.schema_version != 1 {
            return Err(error(format!(
                "unsupported policy bundle schema_version: {}",
                self.schema_version
            )));
        }
        validate_bundle_id(&self.bundle_id)?;
        if self.monotonic_epoch < 1 {
            return Err(error("policy bundle monotonic_epoch must be >= 1"));
        }
        if !matches!(self.target_os.as_str(), "linux" | "macos" | "any") {
            return Err(error(format!(
                "policy bundle target_os must be linux, macos, or any; got `{}`",
                self.target_os
            )));
        }
        if let Some(scope) = &self.cgroup_scope
            && (scope.is_empty()
                || scope.len() > 256
                || scope.bytes().any(|b| b.is_ascii_control()))
        {
            return Err(error("policy bundle cgroup_scope is invalid"));
        }
        if self.deny_rules.len() > MAX_KERNEL_DENY_RULES {
            return Err(error(format!(
                "policy bundle deny_rules exceeds maximum of {MAX_KERNEL_DENY_RULES}"
            )));
        }
        for rule in &self.deny_rules {
            if rule.ip.parse::<IpAddr>().is_err() {
                return Err(error(format!(
                    "policy bundle deny_rule has invalid IP address: {}",
                    rule.ip
                )));
            }
            if rule.port < 1 {
                return Err(error("policy bundle deny_rule port must be >= 1"));
            }
            if !matches!(rule.protocol.as_str(), "tcp" | "udp") {
                return Err(error(format!(
                    "policy bundle deny_rule protocol must be tcp or udp; got `{}`",
                    rule.protocol
                )));
            }
        }
        let mut seen_hooks = BTreeSet::new();
        for hook in &self.lsm_hooks {
            if !ALLOWED_LSM_HOOKS.contains(&hook.as_str()) {
                return Err(error(format!(
                    "policy bundle contains unsupported lsm_hook: `{hook}`"
                )));
            }
            if !seen_hooks.insert(hook.as_str()) {
                return Err(error(format!(
                    "policy bundle contains duplicate lsm_hook: `{hook}`"
                )));
            }
        }

        let mut policy = Policy::default();
        for allow in &self.tell_egress_allow {
            policy.add_allow_rule(
                &allow.host,
                allow.port,
                allow.max_sent_bytes,
                allow.direction,
            )?;
        }
        Ok(policy)
    }
}

fn validate_bundle_id(bundle_id: &str) -> Result<()> {
    if bundle_id.is_empty()
        || bundle_id.len() > 128
        || !bundle_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(error(format!(
            "policy bundle has invalid bundle_id: {bundle_id}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::attribution_model::Mode;

    fn sample_bundle_json() -> serde_json::Value {
        serde_json::json!({
            "schema": POLICY_BUNDLE_SCHEMA_V1,
            "schema_version": 1,
            "bundle_id": "prod:defense-v1.0",
            "monotonic_epoch": 7,
            "target_os": "any",
            "enforce": true,
            "cgroup_scope": "/sys/fs/cgroup/veil",
            "deny_rules": [
                { "ip": "169.254.169.254", "port": 80, "protocol": "tcp" }
            ],
            "tell_egress_allow": [
                {
                    "host": "API.GITHUB.COM.",
                    "port": 443,
                    "direction": "bidirectional",
                    "max_sent_bytes": 1048576
                }
            ],
            "lsm_hooks": ["socket_sendmsg", "ptrace_access_check"]
        })
    }

    #[test]
    fn compiles_valid_policy_bundle() {
        let raw = sample_bundle_json().to_string().into_bytes();
        let bundle = OsDefensePolicyBundle::parse_bytes(&raw).unwrap();
        let policy = bundle.parse_and_compile().unwrap();
        assert_eq!(
            policy.decision(Mode::Restrict, "api.github.com"),
            (true, "allow_rule")
        );
        assert_eq!(
            policy.decision(Mode::Restrict, "evil.example"),
            (false, "unknown_destination")
        );
        assert_eq!(policy.limits().get("api.github.com"), Some(&1_048_576));
        assert_eq!(
            policy.directions().get("api.github.com"),
            Some(&Direction::Bidirectional)
        );
    }

    #[test]
    fn rejects_unknown_field_bad_schema_port_and_duplicate_host() {
        let mut unknown = sample_bundle_json();
        unknown["extra"] = serde_json::json!("bad");
        assert!(OsDefensePolicyBundle::parse_bytes(unknown.to_string().as_bytes()).is_err());

        let mut bad_schema = sample_bundle_json();
        bad_schema["schema"] = serde_json::json!("wrong-schema");
        let b = OsDefensePolicyBundle::parse_bytes(bad_schema.to_string().as_bytes()).unwrap();
        assert!(b.parse_and_compile().is_err());

        let mut bad_port = sample_bundle_json();
        bad_port["tell_egress_allow"][0]["port"] = serde_json::json!(80);
        let b = OsDefensePolicyBundle::parse_bytes(bad_port.to_string().as_bytes()).unwrap();
        assert!(b.parse_and_compile().is_err());

        let mut dup_host = sample_bundle_json();
        dup_host["tell_egress_allow"] = serde_json::json!([
            { "host": "api.github.com", "port": 443 },
            { "host": "API.GITHUB.COM.", "port": 443 }
        ]);
        let b = OsDefensePolicyBundle::parse_bytes(dup_host.to_string().as_bytes()).unwrap();
        assert!(b.parse_and_compile().is_err());
    }
}
