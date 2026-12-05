//! Built-in and user-configured isolated AI agent profiles (never loaded from workspace).

use crate::{Result, error, policy, report::Destination};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

const MAX_PROFILE_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvedMountsAndEnv {
    pub ro_binds: Vec<(PathBuf, PathBuf)>,
    pub home_copies: Vec<(PathBuf, PathBuf)>,
    pub passthrough_env: Vec<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentProfile {
    pub name: String,
    pub ro_home_paths: Vec<PathBuf>,
    pub copy_home_paths: Vec<PathBuf>,
    pub env_vars: Vec<String>,
    pub pending_hosts: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileFile {
    version: u32,
    #[serde(default)]
    ro_home_paths: Vec<String>,
    #[serde(default)]
    copy_home_paths: Vec<String>,
    #[serde(default)]
    env_vars: Vec<String>,
    #[serde(default)]
    pending_hosts: Vec<String>,
}

impl AgentProfile {
    pub fn load(name: Option<&str>) -> Result<Self> {
        let Some(name) = name else {
            return Ok(Self {
                name: "default".into(),
                ro_home_paths: Vec::new(),
                copy_home_paths: Vec::new(),
                env_vars: Vec::new(),
                pending_hosts: Vec::new(),
            });
        };
        validate_profile_name(name)?;
        if let Some(custom) = load_from_user_config(name)? {
            return Ok(custom);
        }
        builtin_profile(name).ok_or_else(|| {
            error(format!(
                "unknown agent profile `{name}`; expected codex, claude, cursor, antigravity, or a user profile under XDG_CONFIG_HOME/veil-tell/agent-profiles/"
            ))
        })
    }

    pub fn resolve_mounts_and_env(&self, host_home: Option<&Path>) -> ResolvedMountsAndEnv {
        let mut ro_binds = Vec::new();
        let mut home_copies = Vec::new();
        if let Some(home) = host_home {
            for rel in &self.ro_home_paths {
                let src = home.join(rel);
                if src.exists() {
                    ro_binds.push((src, rel.clone()));
                }
            }
            for rel in &self.copy_home_paths {
                let src = home.join(rel);
                if src.exists() {
                    home_copies.push((src, rel.clone()));
                }
            }
        }
        let mut passthrough_env = Vec::new();
        for key in &self.env_vars {
            if let Some(val) = std::env::var(key).ok().filter(|v| !v.is_empty()) {
                passthrough_env.push((key.clone(), val));
            }
        }
        ResolvedMountsAndEnv {
            ro_binds,
            home_copies,
            passthrough_env,
        }
    }

    pub fn emit_policy_draft(&self, destinations: &[Destination]) -> Result<String> {
        let mut content = policy::draft(destinations)?;
        let existing: BTreeSet<(&str, u16)> = destinations
            .iter()
            .map(|d| (d.host.as_str(), d.port))
            .collect();
        let mut extras = Vec::new();
        for host in &self.pending_hosts {
            if !existing.contains(&(host.as_str(), 443)) {
                extras.push(host.as_str());
            }
        }
        if !extras.is_empty() {
            writeln!(
                content,
                "\n# Profile `{}` pending review candidates (uncomment only after reviewing):",
                self.name
            )?;
            for host in extras {
                write!(
                    content,
                    "\n# [[rule]]\n# action = \"allow\"\n# host = \"{host}\"\n# port = 443\n"
                )?;
            }
        }
        Ok(content)
    }
}

fn validate_profile_name(name: &str) -> Result<()> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(error("invalid agent profile name"));
    }
    Ok(())
}

fn validate_relative_home_path(raw: &str) -> Result<PathBuf> {
    let p = Path::new(raw);
    if p.is_absolute() || raw.is_empty() {
        return Err(error(format!(
            "profile path must be relative to HOME: {raw}"
        )));
    }
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) if seg != ".git" => clean.push(seg),
            Component::CurDir => {}
            _ => {
                return Err(error(format!(
                    "unsafe component in agent profile path: {raw}"
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(error("empty agent profile path"));
    }
    Ok(clean)
}

fn builtin_profile(name: &str) -> Option<AgentProfile> {
    match name {
        "codex" => Some(AgentProfile {
            name: "codex".into(),
            ro_home_paths: vec![],
            copy_home_paths: vec![PathBuf::from(".codex")],
            env_vars: vec![
                "OPENAI_API_KEY".into(),
                "OPENAI_BASE_URL".into(),
                "CODEX_HOME".into(),
            ],
            pending_hosts: vec!["api.openai.com".into(), "chatgpt.com".into()],
        }),
        "claude" => Some(AgentProfile {
            name: "claude".into(),
            ro_home_paths: vec![],
            copy_home_paths: vec![PathBuf::from(".claude"), PathBuf::from(".claude.json")],
            env_vars: vec![
                "ANTHROPIC_API_KEY".into(),
                "ANTHROPIC_BASE_URL".into(),
                "CLAUDE_CODE_USE_BEDROCK".into(),
                "CLAUDE_CODE_USE_VERTEX".into(),
            ],
            pending_hosts: vec!["api.anthropic.com".into()],
        }),
        "cursor" => Some(AgentProfile {
            name: "cursor".into(),
            ro_home_paths: vec![],
            copy_home_paths: vec![PathBuf::from(".cursor")],
            env_vars: vec!["CURSOR_API_KEY".into()],
            pending_hosts: vec!["api2.cursor.sh".into()],
        }),
        "antigravity" => Some(AgentProfile {
            name: "antigravity".into(),
            ro_home_paths: vec![],
            copy_home_paths: vec![PathBuf::from(".gemini")],
            env_vars: vec!["GEMINI_API_KEY".into(), "GOOGLE_API_KEY".into()],
            pending_hosts: vec!["generativelanguage.googleapis.com".into()],
        }),
        _ => None,
    }
}

fn user_config_profile_path(name: &str) -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .map(|h| h.join(".config"))
        })?;
    Some(
        base.join("veil-tell")
            .join("agent-profiles")
            .join(format!("{name}.toml")),
    )
}

fn load_from_user_config(name: &str) -> Result<Option<AgentProfile>> {
    let Some(path) = user_config_profile_path(name) else {
        return Ok(None);
    };
    load_profile_from_path(name, &path)
}

pub(crate) fn load_profile_from_path(name: &str, path: &Path) -> Result<Option<AgentProfile>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
        return Err(error(
            "user agent profile must be a regular private file owned by the current user",
        ));
    }
    let raw = fs::read_to_string(path)?;
    if raw.len() > MAX_PROFILE_BYTES {
        return Err(error("agent profile exceeds 64 KiB"));
    }
    let parsed: ProfileFile = toml::from_str(&raw)?;
    if parsed.version != 1 {
        return Err(error("unsupported agent profile version"));
    }
    let ro_home_paths = parsed
        .ro_home_paths
        .iter()
        .map(|s| validate_relative_home_path(s))
        .collect::<Result<Vec<_>>>()?;
    let copy_home_paths = parsed
        .copy_home_paths
        .iter()
        .map(|s| validate_relative_home_path(s))
        .collect::<Result<Vec<_>>>()?;
    for var in &parsed.env_vars {
        if var.is_empty() || !var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(error(format!("invalid env var name in profile: {var}")));
        }
    }
    let mut pending_hosts = Vec::new();
    for host in &parsed.pending_hosts {
        let norm = policy::normalize_host(host)
            .ok_or_else(|| error(format!("invalid host in agent profile: {host}")))?;
        pending_hosts.push(norm);
    }
    Ok(Some(AgentProfile {
        name: name.to_string(),
        ro_home_paths,
        copy_home_paths,
        env_vars: parsed.env_vars,
        pending_hosts,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn builtin_codex_profile_emits_pending_review_hosts() {
        let profile = AgentProfile::load(Some("codex")).unwrap();
        let draft = profile.emit_policy_draft(&[]).unwrap();
        assert!(draft.contains("# host = \"api.openai.com\""));
        assert!(draft.contains("# [[rule]]"));
    }

    #[test]
    fn rejects_world_writable_or_traversal_user_profile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("custom.toml");
        fs::write(&path, "version = 1\ncopy_home_paths = [\"../secret\"]\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_profile_from_path("custom", &path).is_err());

        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(load_profile_from_path("custom", &path).is_err());
    }
}
