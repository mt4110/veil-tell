//! Strict macOS Apple Silicon Seatbelt (SBPL) profile generator (Lv 11 -> Lv 13.5).
//!
//! Uses a default-deny whitelist (`(deny default)`) so arbitrary unlisted credential
//! stores (`~/.env`, `~/.zsh_history`, `~/.docker/config.json`, `~/.config/gh/hosts.yml`,
//! browser profiles, etc.) are structurally unreadable without relying on a denylist.

use crate::{Result, error};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Standard macOS developer credential directories/files retained as explicit
/// defense-in-depth denials (in case a parent path is ever added to an allowlist).
pub const DEFAULT_SENSITIVE_HOME_RELPATHS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".config/gcloud",
    ".config/gh",
    ".docker",
    ".env",
    ".zsh_history",
    ".bash_history",
    ".pgpass",
    "Library/Keychains",
    "Library/Application Support",
    ".kube",
    ".netrc",
    ".npmrc",
    ".cargo/credentials.toml",
    ".git-credentials",
];

/// Minimal OS/runtime read-only subpaths required for POSIX/Rust/toolchain execution
/// under `(deny default)` on macOS.
pub const MACOS_SYSTEM_READ_SUBPATHS: &[&str] = &[
    "/usr/lib",
    "/usr/share",
    "/usr/bin",
    "/usr/local",
    "/bin",
    "/sbin",
    "/System/Library",
    "/Library/Apple",
    "/Library/Developer",
    "/opt/homebrew",
    "/private/var/db/dyld",
    "/private/etc",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SeatbeltPolicy {
    pub proxy_port: u16,
    #[serde(default)]
    pub allow_read_paths: Vec<PathBuf>,
    #[serde(default)]
    pub allow_rw_paths: Vec<PathBuf>,
    #[serde(default)]
    pub deny_read_write_paths: Vec<PathBuf>,
    #[serde(default)]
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

/// Render defense-in-depth SBPL deny rules for the caller's real `$HOME` sensitive stores.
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

fn quote_sbpl_path(p: &Path) -> Result<String> {
    let s = p
        .to_str()
        .ok_or_else(|| error("seatbelt path must be valid UTF-8"))?;
    Ok(serde_json::to_string(s)?)
}

/// Render a deterministic default-deny (`(deny default)`) macOS Seatbelt SBPL profile.
pub fn render_strict_sbpl_profile(policy: &SeatbeltPolicy) -> Result<String> {
    let mut profile = String::from(
        "(version 1)\n\
         (deny default)\n\
         (import \"system.sb\")\n\
         (allow process-exec)\n\
         (allow process-fork)\n\
         (allow process-info* (target self))\n\
         (allow signal (target self))\n\
         (allow sysctl-read)\n\
         (allow file-map-executable)\n\
         (allow file-read-metadata)\n\
         (allow file-read*\n\
           (literal \"/etc\")\n\
           (literal \"/dev/null\")\n\
           (literal \"/dev/zero\")\n\
           (literal \"/dev/urandom\")\n\
           (literal \"/dev/random\")\n\
           (literal \"/dev/dtracehelper\")\n",
    );
    for sys_path in MACOS_SYSTEM_READ_SUBPATHS {
        let quoted = serde_json::to_string(sys_path)?;
        profile.push_str(&format!("  (subpath {quoted})\n"));
    }
    profile.push_str(
        ")\n\
         (allow file-write*\n\
           (literal \"/dev/null\")\n\
           (literal \"/dev/zero\")\n\
           (literal \"/dev/dtracehelper\")\n\
         )\n",
    );

    for p in &policy.allow_read_paths {
        let quoted = quote_sbpl_path(p)?;
        profile.push_str(&format!("(allow file-read* (subpath {quoted}))\n"));
    }
    for p in &policy.allow_rw_paths {
        let quoted = quote_sbpl_path(p)?;
        profile.push_str(&format!(
            "(allow file-read* file-write* (subpath {quoted}))\n"
        ));
    }

    profile.push_str(&format!(
        "(deny network*)\n\
         (allow network-outbound (remote tcp4 \"localhost:{}\"))\n",
        policy.proxy_port
    ));
    if policy.deny_mach_ipc {
        profile.push_str("(deny mach-lookup mach-register)\n");
    }

    // Explicit defense-in-depth denials placed last (SBPL last-match-wins) so protected
    // subpaths (e.g. `.git/hooks`) override parent workspace allow rules.
    for p in &policy.deny_read_write_paths {
        let quoted = quote_sbpl_path(p)?;
        profile.push_str(&format!(
            "(deny file-read* file-write* (subpath {quoted}))\n"
        ));
    }
    for p in &policy.deny_write_paths {
        let quoted = quote_sbpl_path(p)?;
        profile.push_str(&format!("(deny file-write* (subpath {quoted}))\n"));
    }
    Ok(profile)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_sbpl_uses_deny_default_whitelist_and_overrides_protected_subpaths() {
        let policy = SeatbeltPolicy {
            proxy_port: 18080,
            allow_read_paths: vec![PathBuf::from("/opt/tools")],
            allow_rw_paths: vec![PathBuf::from("/tmp/ws")],
            deny_read_write_paths: vec![
                PathBuf::from("/Users/test/.ssh"),
                PathBuf::from("/Users/test/Library/Keychains"),
            ],
            deny_write_paths: vec![PathBuf::from("/tmp/ws/.git/hooks")],
            deny_mach_ipc: true,
        };
        let sbpl = render_strict_sbpl_profile(&policy).unwrap();
        assert!(sbpl.contains("(deny default)"));
        assert!(!sbpl.contains("(allow default)"));
        assert!(sbpl.contains("(deny network*)"));
        assert!(sbpl.contains("(deny mach-lookup mach-register)"));
        assert!(sbpl.contains("localhost:18080"));
        assert!(sbpl.contains("(allow file-read* (subpath \"/opt/tools\"))"));
        assert!(sbpl.contains("(allow file-read* file-write* (subpath \"/tmp/ws\"))"));
        assert!(sbpl.contains("(deny file-read* file-write* (subpath \"/Users/test/.ssh\"))"));
        assert!(
            sbpl.contains(
                "(deny file-read* file-write* (subpath \"/Users/test/Library/Keychains\"))"
            )
        );
        // Protected hook write denial must appear AFTER workspace rw allow.
        let allow_ws_idx = sbpl
            .find("(allow file-read* file-write* (subpath \"/tmp/ws\"))")
            .unwrap();
        let deny_hook_idx = sbpl
            .find("(deny file-write* (subpath \"/tmp/ws/.git/hooks\"))")
            .unwrap();
        assert!(deny_hook_idx > allow_ws_idx);
    }
}
