//! Pure domain types for the unprivileged Linux Sandlock backend (`L-01`, `L-02`).

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Copy-on-Write workspace disposition upon sandbox session exit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CowMode {
    /// No COW interception; `cwd` receives direct Landlock access according to policy.
    #[default]
    Off,
    /// Capture all writes in staging, compute exact diff, discard staging without touching `cwd`.
    DryRun,
    /// Capture all writes in staging and apply verified diff to `cwd` only on clean exit.
    Commit,
    /// Capture all writes in staging and unconditionally discard without touching `cwd`.
    Abort,
}

impl CowMode {
    pub fn parse_flag(value: &str) -> Result<Self, String> {
        match value {
            "off" => Ok(Self::Off),
            "dry-run" => Ok(Self::DryRun),
            "commit" => Ok(Self::Commit),
            "abort" => Ok(Self::Abort),
            other => Err(format!(
                "invalid --cow-mode `{other}` (expected off|dry-run|commit|abort)"
            )),
        }
    }

    pub fn is_active(self) -> bool {
        !matches!(self, Self::Off)
    }
}

/// Configuration for running a command under the unprivileged Sandlock backend.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SandlockConfig {
    pub cwd: PathBuf,
    pub cow_mode: CowMode,
    /// Optional explicit directory for COW staging (e.g. a `veil-amnesia` FUSE mount).
    pub cow_backing_dir: Option<PathBuf>,
    /// TCP ports permitted for outbound `connect()` via Landlock ABI v4+.
    pub allow_tcp_ports: Vec<u16>,
    /// Additional read-only paths exposed through Landlock.
    pub extra_ro_paths: Vec<PathBuf>,
    /// Additional read-write paths exposed through Landlock (outside COW root).
    pub extra_rw_paths: Vec<PathBuf>,
    /// Sensitive paths explicitly excluded from Landlock grants (audit metadata).
    pub denied_read_paths: Vec<PathBuf>,
    /// Require Landlock ABI >= 4 (network restriction) and fail-closed otherwise.
    pub require_net_restriction: bool,
    /// Require Landlock ABI >= 6 (IPC/signal scoping) when supported.
    pub enable_ipc_scope: bool,
    /// Zero-IP mode (`C-2`): seccomp blocks ALL non-`AF_UNIX` sockets (`AF_INET`/`AF_INET6`/
    /// UDP/QUIC/IMDS/raw) so the sandboxed process can only talk to the proxy via `AF_UNIX`.
    #[serde(default)]
    pub zero_ip_mode: bool,
    /// Optional local `AF_UNIX` proxy bridge socket exposed in Landlock RW under `zero_ip_mode`.
    #[serde(default)]
    pub unix_proxy_socket: Option<PathBuf>,
    /// Optional wall-clock timeout in seconds.
    pub timeout_secs: Option<u64>,
}

impl SandlockConfig {
    pub fn for_cwd(cwd: PathBuf) -> Self {
        Self {
            cwd,
            cow_mode: CowMode::Off,
            cow_backing_dir: None,
            allow_tcp_ports: Vec::new(),
            extra_ro_paths: Vec::new(),
            extra_rw_paths: Vec::new(),
            denied_read_paths: Vec::new(),
            require_net_restriction: true,
            enable_ipc_scope: true,
            zero_ip_mode: false,
            unix_proxy_socket: None,
            timeout_secs: Some(30),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CowChangeKind {
    Created,
    Modified,
    Deleted,
    DirCreated,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CowChangeEntry {
    pub rel_path: String,
    pub kind: CowChangeKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CowSessionSummary {
    pub mode: CowMode,
    pub active: bool,
    pub intercepted_syscalls: u64,
    pub addfd_injections: u64,
    pub changes: Vec<CowChangeEntry>,
    pub committed: bool,
    pub aborted: bool,
    pub staging_cleaned: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SandlockRunReport {
    pub schema_version: String,
    pub os: String,
    pub arch: String,
    pub uid: u32,
    pub unprivileged: bool,
    pub used_bwrap: bool,
    pub used_userns: bool,
    pub landlock_abi: i32,
    pub landlock_fs_applied: bool,
    pub landlock_net_applied: bool,
    pub landlock_scope_applied: bool,
    pub seccomp_static_blocked_count: usize,
    #[serde(default)]
    pub seccomp_zero_ip_applied: bool,
    #[serde(default)]
    pub seccomp_udp_raw_blocked: bool,
    pub startup_overhead_us: u64,
    pub exit_code: i32,
    pub killed_by_policy: bool,
    pub cow: CowSessionSummary,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProbeOutcome {
    pub name: String,
    pub allowed: bool,
    pub errno: Option<i32>,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct L01IsolationReport {
    pub apparmor_restrict_unprivileged_userns: Option<i32>,
    pub bwrap_unshare_user_blocked: Option<bool>,
    pub landlock_abi: i32,
    pub uid: u32,
    pub used_bwrap: bool,
    pub used_userns: bool,
    pub startup_samples_us: Vec<u64>,
    pub startup_median_ms: f64,
    pub before_probes: Vec<ProbeOutcome>,
    pub after_probes: Vec<ProbeOutcome>,
    pub allowed_proxy_tcp_ok: bool,
    pub normal_workspace_read_ok: bool,
    pub all_attacks_blocked_after: bool,
    pub false_positive_count: usize,
    pub passed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct L02CowReport {
    pub before_direct_mutation_damaged_host: bool,
    pub dry_run_changes: Vec<CowChangeEntry>,
    pub dry_run_host_unchanged: bool,
    pub abort_host_unchanged: bool,
    pub killswitch_abort_host_unchanged: bool,
    pub commit_applied_expected_diff: bool,
    pub staging_residuals: usize,
    pub passed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Lv10M1BenchReport {
    pub schema_version: String,
    pub os: String,
    pub arch: String,
    pub kernel_release: String,
    pub l01_sandlock_isolation: L01IsolationReport,
    pub l02_cow_workspace: L02CowReport,
    pub all_passed: bool,
}
