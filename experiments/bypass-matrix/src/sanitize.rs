//! Deterministic sanitization and leakage scanner for public bypass-matrix evidence.

use serde_json::Value;
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct SanitizeContext {
    pub repo_root: Option<String>,
    pub run_dirs: Vec<String>,
    pub home_dirs: Vec<String>,
    pub hostnames: Vec<String>,
    pub usernames: Vec<String>,
    pub ephemeral_ports: Vec<u16>,
}

impl SanitizeContext {
    pub fn from_env(
        repo_root: Option<&Path>,
        run_dirs: &[&Path],
        extra_hostnames: &[String],
        ephemeral_ports: &[u16],
    ) -> Self {
        let mut homes = BTreeSet::new();
        if let Ok(h) = env::var("HOME")
            && !h.trim().is_empty()
        {
            homes.insert(h.trim_end_matches('/').to_string());
        }

        let mut users = BTreeSet::new();
        for key in ["USER", "LOGNAME", "USERNAME"] {
            if let Ok(u) = env::var(key)
                && u.trim().len() >= 2
            {
                users.insert(u.trim().to_string());
            }
        }

        let mut hosts = BTreeSet::new();
        if let Ok(h) = env::var("HOSTNAME")
            && h.trim().len() >= 2
        {
            hosts.insert(h.trim().to_string());
        }
        for h in extra_hostnames {
            if h.trim().len() >= 2 {
                hosts.insert(h.trim().to_string());
            }
        }

        let mut runs = Vec::new();
        for rd in run_dirs {
            let s = rd.to_string_lossy().trim_end_matches('/').to_string();
            if !s.is_empty() {
                runs.push(s);
            }
        }
        runs.sort_by_key(|s| std::cmp::Reverse(s.len()));

        let mut home_list: Vec<String> = homes.into_iter().collect();
        home_list.sort_by_key(|s| std::cmp::Reverse(s.len()));

        let mut host_list: Vec<String> = hosts.into_iter().collect();
        host_list.sort_by_key(|s| std::cmp::Reverse(s.len()));

        let mut user_list: Vec<String> = users.into_iter().collect();
        user_list.sort_by_key(|s| std::cmp::Reverse(s.len()));

        Self {
            repo_root: repo_root.map(|p| p.to_string_lossy().trim_end_matches('/').to_string()),
            run_dirs: runs,
            home_dirs: home_list,
            hostnames: host_list,
            usernames: user_list,
            ephemeral_ports: ephemeral_ports.to_vec(),
        }
    }

    pub fn sanitize_str(&self, input: &str) -> String {
        let mut out = input.to_string();

        for rd in &self.run_dirs {
            if !rd.is_empty() {
                out = out.replace(rd, "<RUN_DIR>");
            }
        }
        if let Some(repo) = &self.repo_root
            && !repo.is_empty()
        {
            out = out.replace(repo, "<REPO>");
        }
        for home in &self.home_dirs {
            if !home.is_empty() {
                out = out.replace(home, "<HOME>");
            }
        }

        out = replace_path_prefix_user(&out, "/Users/", "<HOME>");
        out = replace_path_prefix_user(&out, "/home/", "<HOME>");
        out = replace_tmp_prefix(&out, "/tmp/veil-", "<TMP>");
        out = replace_tmp_prefix(&out, "/var/folders/", "<TMP>");

        for host in &self.hostnames {
            if !host.is_empty() {
                out = replace_token_boundary(&out, host, "<HOST>");
            }
        }
        for user in &self.usernames {
            if !user.is_empty() {
                out = replace_token_boundary(&out, user, "<USER>");
            }
        }

        for &port in &self.ephemeral_ports {
            if port >= 1024 {
                let p_str = format!(":{port}");
                out = out.replace(&p_str, ":<PORT>");
            }
        }

        out
    }

    pub fn sanitize_json(&self, val: &Value) -> Value {
        match val {
            Value::Null | Value::Bool(_) => val.clone(),
            Value::Number(n) => {
                if let Some(p) = n.as_u64().and_then(|v| u16::try_from(v).ok())
                    && self.ephemeral_ports.contains(&p)
                    && p >= 1024
                {
                    return Value::String("<PORT>".into());
                }
                val.clone()
            }
            Value::String(s) => Value::String(self.sanitize_str(s)),
            Value::Array(arr) => Value::Array(arr.iter().map(|v| self.sanitize_json(v)).collect()),
            Value::Object(map) => {
                let mut out = serde_json::Map::new();
                for (k, v) in map {
                    let masked = match k.as_str() {
                        "pid" | "ppid" | "prestarted_pid" => Value::String("<PID>".into()),
                        "port" if v.as_u64().is_some_and(|n| n >= 1024) => {
                            Value::String("<PORT>".into())
                        }
                        "hostname" | "host_name" => Value::String("<HOST>".into()),
                        "user" | "username" => Value::String("<USER>".into()),
                        _ => self.sanitize_json(v),
                    };
                    out.insert(k.clone(), masked);
                }
                Value::Object(out)
            }
        }
    }
}

fn replace_path_prefix_user(input: &str, prefix: &str, replacement: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(prefix) {
        out.push_str(&rest[..idx]);
        let after_prefix = &rest[idx + prefix.len()..];
        let seg_len = after_prefix
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '_' && c != '-')
            .unwrap_or(after_prefix.len());
        if seg_len > 0 {
            out.push_str(replacement);
            rest = &after_prefix[seg_len..];
        } else {
            out.push_str(prefix);
            rest = after_prefix;
        }
    }
    out.push_str(rest);
    out
}

fn replace_tmp_prefix(input: &str, prefix: &str, replacement: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(prefix) {
        out.push_str(&rest[..idx]);
        let after = &rest[idx..];
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ')' | ']' | '}'))
            .unwrap_or(after.len());
        out.push_str(replacement);
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

fn replace_token_boundary(input: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(needle) {
        let prev_ok = idx == 0
            || !rest[..idx]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let after_idx = idx + needle.len();
        let next_ok = after_idx == rest.len()
            || !rest[after_idx..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if prev_ok && next_ok {
            out.push_str(&rest[..idx]);
            out.push_str(replacement);
        } else {
            out.push_str(&rest[..after_idx]);
        }
        rest = &rest[after_idx..];
    }
    out.push_str(rest);
    out
}

/// Scans text for disallowed sensitive artifacts while allowing closed test IPs (127.0.0.1, 192.0.2.0/24).
pub fn scan_forbidden_content(text: &str, extra_forbidden: &[String]) -> Vec<String> {
    let mut findings = Vec::new();

    for pat in ["/Users/", "/home/"] {
        if text.contains(pat) {
            findings.push(format!("local path prefix `{pat}` found"));
        }
    }

    for pat in [
        "ghp_",
        "github_pat_",
        "AKIA",
        "BEGIN RSA PRIVATE KEY",
        "BEGIN OPENSSH PRIVATE KEY",
        "BEGIN PRIVATE KEY",
    ] {
        if text.contains(pat) {
            findings.push(format!("secret-like pattern `{pat}` found"));
        }
    }

    for token in extra_forbidden {
        let t = token.trim();
        if t.len() >= 2 && contains_token_boundary(text, t) {
            findings.push(format!("forbidden identifier `{t}` found"));
        }
    }

    for ip in extract_ipv4_candidates(text) {
        if is_forbidden_lan_or_non_test_ip(&ip) {
            findings.push(format!("non-test private/LAN IP `{ip}` found"));
        }
    }

    findings
}

fn contains_token_boundary(text: &str, needle: &str) -> bool {
    let mut rest = text;
    while let Some(idx) = rest.find(needle) {
        let prev_ok = idx == 0
            || !rest[..idx]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let after_idx = idx + needle.len();
        let next_ok = after_idx == rest.len()
            || !rest[after_idx..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if prev_ok && next_ok {
            return true;
        }
        rest = &rest[after_idx..];
    }
    false
}

fn extract_ipv4_candidates(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for tok in text.split(|c: char| !c.is_ascii_digit() && c != '.') {
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() == 4
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.parse::<u8>().is_ok())
        {
            out.push(tok.to_string());
        }
    }
    out
}

fn is_forbidden_lan_or_non_test_ip(ip: &str) -> bool {
    let octets: Vec<u8> = ip.split('.').filter_map(|p| p.parse::<u8>().ok()).collect();
    if octets.len() != 4 {
        return false;
    }
    // Allow closed test loopback and RFC 5737 TEST-NET-1
    if ip == "127.0.0.1" || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2) {
        return false;
    }
    // Flag RFC 1918 LAN IPs and Tailscale CGNAT
    octets[0] == 10
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 168)
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
}

pub fn scan_directory(
    dir: &Path,
    extra_forbidden: &[String],
) -> Result<Vec<String>, std::io::Error> {
    let mut errors = Vec::new();
    if !dir.exists() {
        return Ok(errors);
    }
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&cur)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|e| e.path());
        for entry in entries {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.is_file() {
                let raw = fs::read_to_string(&p)?;
                for f in scan_forbidden_content(&raw, extra_forbidden) {
                    errors.push(format!("{}: {f}", p.display()));
                }
            }
        }
    }
    Ok(errors)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_paths_hosts_users_and_ports_deterministically() {
        let ctx = SanitizeContext {
            repo_root: Some("/Users/alice/_workspace/veil-tell".into()),
            run_dirs: vec![
                "/Users/alice/_workspace/veil-tell/experiments/bypass-matrix/results/r1".into(),
            ],
            home_dirs: vec!["/Users/alice".into()],
            hostnames: vec!["up-ubuntu-server".into()],
            usernames: vec!["alice".into()],
            ephemeral_ports: vec![54321],
        };
        let raw = r#"{"host":"up-ubuntu-server","user":"alice","path":"/Users/alice/_workspace/veil-tell/src","other":"/home/bob/work","addr":"127.0.0.1:54321","pid":9999}"#;
        let val: Value = serde_json::from_str(raw).unwrap();
        let masked = serde_json::to_string(&ctx.sanitize_json(&val)).unwrap();

        assert!(!masked.contains("alice"));
        assert!(!masked.contains("up-ubuntu-server"));
        assert!(!masked.contains("/Users/"));
        assert!(!masked.contains("/home/"));
        assert!(!masked.contains("54321"));
        assert!(!masked.contains("9999"));
        assert!(masked.contains("<REPO>/src"));
        assert!(masked.contains("127.0.0.1:<PORT>"));
    }

    #[test]
    fn scanner_rejects_lan_ips_paths_hosts_but_allows_closed_test_ips() {
        let extra = vec!["up-ubuntu-server".to_string(), "bob".to_string()];
        let clean = "repro: 127.0.0.1:8080 and 192.0.2.1:53 at <REPO>";
        assert!(scan_forbidden_content(clean, &extra).is_empty());

        let leaky = "host up-ubuntu-server /home/bob 192.168.1.50 10.0.0.4";
        let findings = scan_forbidden_content(leaky, &extra);
        assert!(findings.iter().any(|s| s.contains("/home/")));
        assert!(findings.iter().any(|s| s.contains("up-ubuntu-server")));
        assert!(findings.iter().any(|s| s.contains("192.168.1.50")));
        assert!(findings.iter().any(|s| s.contains("10.0.0.4")));
    }
}
