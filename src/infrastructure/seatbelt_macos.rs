//! Strict macOS Apple Silicon Seatbelt (SBPL) profile generator & runner (Lv 11).
//!
//! Hardens macOS `sandbox-exec` isolation beyond network-only denial by explicitly
//! blocking read/write access to sensitive credential stores (`~/.ssh`, `~/.aws`,
//! `~/.gnupg`, `~/.config/gcloud`, `~/Library/Keychains`, `~/.kube`, etc.) and
//! protected workspace paths while preserving loopback proxy connectivity.

use crate::{Result, error};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Standard macOS developer credential directories/files denied by default under strict SBPL.
pub const DEFAULT_SENSITIVE_HOME_RELPATHS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".config/gcloud",
    "Library/Keychains",
    ".kube",
    ".netrc",
    ".npmrc",
    ".cargo/credentials.toml",
    ".git-credentials",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SeatbeltPolicy {
    pub proxy_port: u16,
    pub deny_read_write_paths: Vec<PathBuf>,
    pub deny_write_paths: Vec<PathBuf>,
    pub deny_mach_ipc: bool,
}

/// Resolve the caller's real `$HOME`-relative sensitive paths that exist or should be denied.
pub fn default_sensitive_paths_for_home(home: &Path) -> Vec<PathBuf> {
    DEFAULT_SENSITIVE_HOME_RELPATHS
        .iter()
        .map(|rel| home.join(rel))
        .collect()
}

/// Render SBPL deny rules for the caller's real `$HOME` sensitive stores (used by `Backend::Isolated`).
pub fn default_sensitive_deny_rules() -> String {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return String::new();
    };
    let mut rules = String::new();
    for path in default_sensitive_paths_for_home(&home) {
        if let Some(s) = path.to_str()
            && let Ok(quoted) = serde_json::to_string(s)
        {
            rules.push_str(&format!(
                "(deny file-read* file-write* (subpath {quoted}))\n"
            ));
        }
    }
    rules
}

/// Render a deterministic strict macOS Seatbelt SBPL profile.
pub fn render_strict_sbpl_profile(policy: &SeatbeltPolicy) -> Result<String> {
    let mut profile = format!(
        "(version 1)\n\
         (allow default)\n\
         (deny network*)\n\
         (allow network-outbound (remote tcp4 \"localhost:{}\"))\n",
        policy.proxy_port
    );
    if policy.deny_mach_ipc {
        profile.push_str("(deny mach-lookup mach-register)\n");
    }
    for p in &policy.deny_read_write_paths {
        let s = p
            .to_str()
            .ok_or_else(|| error("seatbelt path must be valid UTF-8"))?;
        let quoted = serde_json::to_string(s)?;
        profile.push_str(&format!(
            "(deny file-read* file-write* (subpath {quoted}))\n"
        ));
    }
    for p in &policy.deny_write_paths {
        let s = p
            .to_str()
            .ok_or_else(|| error("seatbelt path must be valid UTF-8"))?;
        let quoted = serde_json::to_string(s)?;
        profile.push_str(&format!("(deny file-write* (subpath {quoted}))\n"));
    }
    Ok(profile)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_sbpl_renders_network_mach_sensitive_read_and_write_denials() {
        let policy = SeatbeltPolicy {
            proxy_port: 18080,
            deny_read_write_paths: vec![
                PathBuf::from("/Users/test/.ssh"),
                PathBuf::from("/Users/test/Library/Keychains"),
            ],
            deny_write_paths: vec![PathBuf::from("/tmp/ws/.git/hooks")],
            deny_mach_ipc: true,
        };
        let sbpl = render_strict_sbpl_profile(&policy).unwrap();
        assert!(sbpl.contains("(deny network*)"));
        assert!(sbpl.contains("(deny mach-lookup mach-register)"));
        assert!(sbpl.contains("localhost:18080"));
        assert!(sbpl.contains("(deny file-read* file-write* (subpath \"/Users/test/.ssh\"))"));
        assert!(
            sbpl.contains(
                "(deny file-read* file-write* (subpath \"/Users/test/Library/Keychains\"))"
            )
        );
        assert!(sbpl.contains("(deny file-write* (subpath \"/tmp/ws/.git/hooks\"))"));
    }
}
