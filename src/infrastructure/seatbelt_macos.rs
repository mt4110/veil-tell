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
    /// Explicitly deny common macOS sandbox-escape/exfil binaries (`pbcopy`, `pbpaste`,
    /// `open`, `osascript`) and Pasteboard / LaunchServices Mach services.
    #[serde(default = "default_true")]
    pub deny_escape_binaries: bool,
}

fn default_true() -> bool {
    true
}

/// Environment variables that must be stripped before spawning an isolated macOS process
/// to prevent dynamic linker library injection (`DYLD_*`).
pub const MACOS_FORBIDDEN_DYLD_ENV_PREFIX: &str = "DYLD_";

/// Return all forbidden `DYLD_*` environment variable names found in `vars`
/// (case-insensitive check for defense in depth).
pub fn detect_forbidden_dyld_env_keys<'a, I>(vars: I) -> Vec<String>
where
    I: IntoIterator<Item = &'a str>,
{
    vars.into_iter()
        .filter(|k| {
            k.to_ascii_uppercase()
                .starts_with(MACOS_FORBIDDEN_DYLD_ENV_PREFIX)
        })
        .map(ToOwned::to_owned)
        .collect()
}

/// Strip every `DYLD_*` environment variable from `cmd` (both inherited process env and
/// any explicitly configured `cmd.env(...)` entries, case-insensitively) so injected
/// libraries cannot load.
pub fn sanitize_command_dyld_env(cmd: &mut std::process::Command) -> Vec<String> {
    let mut keys: Vec<String> = std::env::vars_os()
        .filter_map(|(k, _)| {
            let s = k.to_string_lossy();
            if s.to_ascii_uppercase()
                .starts_with(MACOS_FORBIDDEN_DYLD_ENV_PREFIX)
            {
                Some(s.into_owned())
            } else {
                None
            }
        })
        .collect();
    for (k, _) in cmd.get_envs() {
        let s = k.to_string_lossy();
        if s.to_ascii_uppercase()
            .starts_with(MACOS_FORBIDDEN_DYLD_ENV_PREFIX)
        {
            let owned = s.into_owned();
            if !keys.contains(&owned) {
                keys.push(owned);
            }
        }
    }
    for key in &keys {
        cmd.env_remove(key);
    }
    for static_key in [
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
        "DYLD_FALLBACK_LIBRARY_PATH",
        "DYLD_FALLBACK_FRAMEWORK_PATH",
        "DYLD_VERSIONED_LIBRARY_PATH",
        "DYLD_VERSIONED_FRAMEWORK_PATH",
        "DYLD_ROOT_PATH",
        "DYLD_PRINT_ENV",
        "DYLD_IMAGE_SUFFIX",
        "DYLD_FORCE_FLAT_NAMESPACE",
    ] {
        cmd.env_remove(static_key);
    }
    keys
}

/// Expand macOS firmlink / symlink aliases (`/tmp` <-> `/private/tmp`, `/var` <-> `/private/var`,
/// `/etc` <-> `/private/etc`) and canonical target so SBPL deny rules cover both spellings.
pub fn expand_macos_path_aliases(path: &Path) -> Vec<PathBuf> {
    let mut out = vec![path.to_path_buf()];
    if let Ok(canon) = std::fs::canonicalize(path)
        && !out.contains(&canon)
    {
        out.push(canon);
    }
    let snapshot = out.clone();
    for p in snapshot {
        if let Some(s) = p.to_str() {
            for (short, long) in [
                ("/tmp", "/private/tmp"),
                ("/var", "/private/var"),
                ("/etc", "/private/etc"),
            ] {
                if let Some(rest) = s.strip_prefix(short)
                    && (rest.is_empty() || rest.starts_with('/'))
                {
                    let candidate = PathBuf::from(format!("{long}{rest}"));
                    if !out.contains(&candidate) {
                        out.push(candidate);
                    }
                } else if let Some(rest) = s.strip_prefix(long)
                    && (rest.is_empty() || rest.starts_with('/'))
                {
                    let candidate = PathBuf::from(format!("{short}{rest}"));
                    if !out.contains(&candidate) {
                        out.push(candidate);
                    }
                }
            }
        }
    }
    out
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
        profile.push_str(
            "(deny mach-lookup mach-register)\n\
             (deny mach-lookup (global-name \"com.apple.pasteboard.1\"))\n\
             (deny mach-lookup (global-name-prefix \"com.apple.pasteboard\"))\n\
             (deny mach-lookup (global-name \"com.apple.lsd.mapdb\"))\n\
             (deny mach-lookup (global-name-prefix \"com.apple.coreservices.launchservicesd\"))\n",
        );
    }
    if policy.deny_escape_binaries {
        profile.push_str(
            "(deny process-exec\n\
               (literal \"/usr/bin/pbcopy\")\n\
               (literal \"/usr/bin/pbpaste\")\n\
               (literal \"/usr/bin/open\")\n\
               (literal \"/usr/bin/osascript\")\n\
               (literal \"/usr/bin/security\")\n\
               (literal \"/bin/launchctl\")\n\
               (literal \"/sbin/pfctl\")\n\
             )\n",
        );
    }

    // Explicit defense-in-depth denials placed last (SBPL last-match-wins) with macOS
    // `/tmp` <-> `/private/tmp` and canonical alias expansion so protected subpaths
    // (e.g. `.git/hooks`, credentials) override parent workspace allow rules.
    for p in &policy.deny_read_write_paths {
        for alias in expand_macos_path_aliases(p) {
            let quoted = quote_sbpl_path(&alias)?;
            profile.push_str(&format!(
                "(deny file-read* file-write* (subpath {quoted}))\n"
            ));
        }
    }
    for p in &policy.deny_write_paths {
        for alias in expand_macos_path_aliases(p) {
            let quoted = quote_sbpl_path(&alias)?;
            profile.push_str(&format!("(deny file-write* (subpath {quoted}))\n"));
        }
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
            deny_escape_binaries: true,
        };
        let sbpl = render_strict_sbpl_profile(&policy).unwrap();
        assert!(sbpl.contains("(deny default)"));
        assert!(!sbpl.contains("(allow default)"));
        assert!(sbpl.contains("(deny network*)"));
        assert!(sbpl.contains("(deny mach-lookup mach-register)"));
        assert!(sbpl.contains("com.apple.pasteboard.1"));
        assert!(sbpl.contains("/usr/bin/pbcopy"));
        assert!(sbpl.contains("/usr/bin/osascript"));
        assert!(sbpl.contains("/usr/bin/security"));
        assert!(sbpl.contains("/bin/launchctl"));
        assert!(sbpl.contains("/private/tmp/ws/.git/hooks"));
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

    #[test]
    fn sanitize_command_dyld_env_strips_cmd_configured_and_lowercase_dyld_vars() {
        let mut cmd = std::process::Command::new("/usr/bin/true");
        cmd.env("DYLD_ROOT_PATH", "/tmp/evil")
            .env("DYLD_VERSIONED_LIBRARY_PATH", "/tmp/evil2")
            .env("dyld_insert_libraries", "/tmp/evil.dylib")
            .env("SAFE_VAR", "1");
        let removed = sanitize_command_dyld_env(&mut cmd);
        assert!(removed.iter().any(|k| k == "DYLD_ROOT_PATH"));
        assert!(removed.iter().any(|k| k == "dyld_insert_libraries"));
        for (k, v) in cmd.get_envs() {
            if k.to_string_lossy()
                .to_ascii_uppercase()
                .starts_with("DYLD_")
            {
                assert!(v.is_none(), "DYLD var {:?} was not stripped", k);
            }
        }
    }
}
