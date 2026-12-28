use crate::{Result, cli::Mode, error, report::Destination};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::net::IpAddr;
use std::path::Path;

const MAX_POLICY_BYTES: usize = 1_048_576;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Action {
    Allow,
    Deny,
}

pub(crate) fn decide_rule_action(observe: bool, rule: Option<Action>) -> (bool, &'static str) {
    if observe {
        return (true, "observe");
    }
    match rule {
        Some(Action::Allow) => (true, "allow_rule"),
        Some(Action::Deny) => (false, "explicit_deny"),
        None => (false, "unknown_destination"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Download,
    Upload,
    Bidirectional,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    action: Action,
    host: String,
    port: u16,
    max_sent_bytes: Option<u64>,
    #[serde(default)]
    direction: Option<Direction>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    version: u32,
    profile: String,
    #[serde(default)]
    rule: Vec<Rule>,
}

#[derive(Clone, Default)]
pub struct Policy {
    rules: BTreeMap<String, Action>,
    limits: BTreeMap<String, u64>,
    directions: BTreeMap<String, Direction>,
}

impl Policy {
    pub fn read(path: &Path) -> Result<Self> {
        use std::io::Read;
        let mut content = String::new();
        std::fs::File::open(path)?
            .take(MAX_POLICY_BYTES as u64 + 1)
            .read_to_string(&mut content)?;
        if content.len() > MAX_POLICY_BYTES {
            return Err(error("policy exceeds 1 MiB"));
        }
        let file: PolicyFile = toml::from_str(&content)?;
        if file.version != 1 || file.profile.trim().is_empty() {
            return Err(error("expected policy version 1 and a nonempty profile"));
        }
        let mut policy = Self::default();
        for rule in file.rule {
            let host =
                normalize_host(&rule.host).ok_or_else(|| error("invalid policy hostname"))?;
            if rule.port != 443 {
                return Err(error("only policy port 443 is supported"));
            }
            if policy.rules.insert(host.clone(), rule.action).is_some() {
                return Err(error(format!("duplicate policy destination: {host}:443")));
            }
            if let Some(limit) = rule.max_sent_bytes {
                if !matches!(rule.action, Action::Allow) {
                    return Err(error("max_sent_bytes requires an allow rule"));
                }
                policy.limits.insert(host.clone(), limit);
            }
            if let Some(direction) = rule.direction {
                if !matches!(rule.action, Action::Allow) {
                    return Err(error("direction requires an allow rule"));
                }
                policy.directions.insert(host, direction);
            }
        }
        Ok(policy)
    }

    pub fn add_allow_rule(
        &mut self,
        host: &str,
        port: u16,
        max_sent_bytes: Option<u64>,
        direction: Option<Direction>,
    ) -> Result<()> {
        let host = normalize_host(host).ok_or_else(|| error("invalid policy hostname"))?;
        if port != 443 {
            return Err(error("only policy port 443 is supported"));
        }
        if self.rules.insert(host.clone(), Action::Allow).is_some() {
            return Err(error(format!("duplicate policy destination: {host}:443")));
        }
        if let Some(limit) = max_sent_bytes {
            self.limits.insert(host.clone(), limit);
        }
        if let Some(direction) = direction {
            self.directions.insert(host, direction);
        }
        Ok(())
    }

    pub fn denying(&self, host: &str) -> Result<Self> {
        if !matches!(self.rules.get(host), Some(Action::Allow)) {
            return Err(error(format!(
                "{host}:443 must have an explicit allow rule"
            )));
        }
        let mut policy = self.clone();
        policy.rules.insert(host.to_owned(), Action::Deny);
        policy.limits.remove(host);
        policy.directions.remove(host);
        Ok(policy)
    }

    pub fn limits(&self) -> &BTreeMap<String, u64> {
        &self.limits
    }

    pub fn directions(&self) -> &BTreeMap<String, Direction> {
        &self.directions
    }

    pub fn decision(&self, mode: Mode, host: &str) -> (bool, &'static str) {
        decide_rule_action(mode == Mode::Observe, self.rules.get(host).copied())
    }
}

pub fn draft(destinations: &[Destination]) -> Result<String> {
    // The proxy records canonical DNS hostnames from accepted CONNECT requests.
    let candidates: BTreeSet<_> = destinations
        .iter()
        .map(|destination| (&destination.host, destination.port))
        .collect();
    let mut content = String::from(
        "# Pending review. Uncomment a candidate only after reviewing it.\n\
         # Uncommenting an entire block allows that exact host and port.\n\
         version = 1\nprofile = \"observed\"\n",
    );
    for (host, port) in candidates {
        write!(
            content,
            "\n# [[rule]]\n# action = \"allow\"\n# host = \"{host}\"\n# port = {port}\n"
        )?;
    }
    if content.len() > MAX_POLICY_BYTES {
        return Err(error("policy draft exceeds 1 MiB"));
    }
    Ok(content)
}

/// Pure single-pass validation of a lowercase, trailing-dot-stripped DNS hostname.
/// Rejects empty inputs, inputs > 253 bytes, control/whitespace characters, single-label
/// names, empty/oversized/hyphen-bounded labels, and all-numeric TLDs (IPv4 confusion).
pub fn is_valid_hostname_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > 253 {
        return false;
    }
    let mut dot_count = 0usize;
    let mut label_len = 0usize;
    let mut label_start = 0usize;
    let mut last_label_has_alpha = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'.' {
            if label_len == 0
                || label_len > 63
                || bytes[label_start] == b'-'
                || bytes[i - 1] == b'-'
            {
                return false;
            }
            dot_count += 1;
            label_len = 0;
            label_start = i + 1;
            last_label_has_alpha = false;
        } else if b.is_ascii_alphanumeric() || b == b'-' {
            if b.is_ascii_alphabetic() {
                last_label_has_alpha = true;
            }
            label_len += 1;
            if label_len > 63 {
                return false;
            }
        } else {
            return false;
        }
        i += 1;
    }
    dot_count > 0
        && label_len > 0
        && label_len <= 63
        && bytes[label_start] != b'-'
        && bytes[bytes.len() - 1] != b'-'
        && last_label_has_alpha
}

pub fn normalize_host(input: &str) -> Option<String> {
    let name = input
        .strip_suffix('.')
        .unwrap_or(input)
        .to_ascii_lowercase();
    if !is_valid_hostname_bytes(name.as_bytes()) || name.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_matches_normalized_exact_names_and_distinguishes_denials() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            file.path(),
            r#"
version = 1
profile = "test"
[[rule]]
action = "deny"
host = "EXAMPLE.test."
port = 443
"#,
        )
        .unwrap();
        let policy = Policy::read(file.path()).unwrap();
        let host = normalize_host("Example.test.").unwrap();
        assert_eq!(
            policy.decision(Mode::Restrict, &host),
            (false, "explicit_deny")
        );
        assert_eq!(
            policy.decision(Mode::Restrict, "sub.example.test"),
            (false, "unknown_destination")
        );
        assert_eq!(policy.decision(Mode::Observe, &host), (true, "observe"));
        for host in [
            "127.0.0.1",
            "127.1",
            "[::1]",
            "*.example.test",
            "evil.test/anything",
            "host",
        ] {
            assert!(normalize_host(host).is_none(), "{host}");
        }
    }

    #[test]
    fn policy_parses_direction_and_rejects_on_deny() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            file.path(),
            r#"
version = 1
profile = "test"
[[rule]]
action = "allow"
host = "registry.npmjs.org"
port = 443
direction = "download"
"#,
        )
        .unwrap();
        let policy = Policy::read(file.path()).unwrap();
        assert_eq!(
            policy.directions().get("registry.npmjs.org"),
            Some(&Direction::Download)
        );

        let deny_dir = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            deny_dir.path(),
            r#"
version = 1
profile = "test"
[[rule]]
action = "deny"
host = "evil.test"
port = 443
direction = "download"
"#,
        )
        .unwrap();
        assert!(Policy::read(deny_dir.path()).is_err());
    }
}
