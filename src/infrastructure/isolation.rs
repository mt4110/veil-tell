use crate::{Result, cli::Backend, error, proxy::Listener};
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use tokio::net::TcpListener;
use tokio::process::Command;

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
pub mod linux;

pub struct Launch {
    pub listener: Listener,
    pub command: Command,
    // Retain the private home or Unix socket directory until the session ends.
    pub temporary: Option<tempfile::TempDir>,
    #[cfg(target_os = "linux")]
    pub file_stdin: Option<linux::stdin::FileInput>,
    #[cfg(target_os = "linux")]
    pub capture: Option<std::os::unix::net::UnixDatagram>,
    #[cfg(target_os = "linux")]
    pub nss: Option<crate::infrastructure::linux_nss::NssServer>,
    pub npm_wrapper: Option<tempfile::TempDir>,
}

#[derive(Default)]
pub struct LaunchConfig<'a> {
    pub stdin: Option<&'a OwnedFd>,
    #[cfg(target_os = "linux")]
    pub confirm_exec: bool,
    pub dns_sensor: crate::domain::attribution_model::DnsSensor,
    pub cache: Option<&'a Path>,
    pub npm: bool,
    pub cargo: bool,
    pub node_manager: Option<&'a str>,
    pub node_attribution: bool,
    pub project_home: Option<&'a Path>,
    pub pnpm_runtime: Option<&'a crate::pnpm::Runtime>,
    pub cargo_runtime: Option<&'a crate::cargo_attribution::Toolchain>,
    pub interactive_tty: bool,
    pub pty_slave: Option<&'a OwnedFd>,
    pub extra_home_copies: &'a [(PathBuf, PathBuf)],
    pub extra_ro_binds: &'a [(PathBuf, PathBuf)],
    pub passthrough_env: &'a [(String, String)],
    pub shim_dir: Option<&'a Path>,
}

pub async fn prepare(
    backend: Backend,
    command: &[OsString],
    cwd: &Path,
    #[cfg_attr(not(target_os = "macos"), allow(unused_variables))] outputs: &[&Path],
    protected_dirs: &[&Path],
    secret: &str,
    config: LaunchConfig<'_>,
) -> Result<Launch> {
    let LaunchConfig {
        npm: attribute_npm,
        cargo: attribute_cargo,
        node_manager,
        node_attribution,
        ..
    } = config;
    #[cfg(target_os = "linux")]
    if backend == Backend::Isolated {
        return linux::prepare(command, cwd, secret, protected_dirs, config).await;
    }

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let node_command = crate::manager::executable(command) == Some("node");
    let wrapper = (node_command
        || attribute_npm
        || attribute_cargo
        || node_manager.is_some()
        || backend == Backend::Isolated)
        .then(tempfile::tempdir)
        .transpose()?;
    let shell = wrapper
        .as_ref()
        .filter(|_| attribute_npm)
        .map(|dir| dir.path().join("npm-shell"));
    if let Some(path) = &shell {
        crate::attribution::create_shell(path, &std::env::current_exe()?)?;
    }
    let rustc = wrapper
        .as_ref()
        .filter(|_| attribute_cargo)
        .map(|dir| dir.path().join("rustc-wrapper"));
    if let Some(path) = &rustc {
        crate::attribution::create_wrapper(
            path,
            &std::env::current_exe()?,
            crate::cargo_attribution::RUSTC_MODE,
        )?;
    }
    let node_hook = wrapper
        .as_ref()
        .filter(|_| node_command || node_attribution || backend == Backend::Isolated)
        .map(|dir| dir.path().join("node-dns.cjs"));
    if let Some(hook) = &node_hook {
        std::fs::write(hook, NODE_DNS_HOOK)?;
    }
    let (mut launch, temporary) = if backend == Backend::Isolated {
        #[cfg(target_os = "macos")]
        {
            let home = config
                .project_home
                .is_none()
                .then(tempfile::tempdir)
                .transpose()?;
            let home_path = config
                .project_home
                .or_else(|| home.as_ref().map(|dir| dir.path()))
                .unwrap();
            let home_canon = home_path
                .canonicalize()
                .unwrap_or_else(|_| home_path.to_path_buf());
            let private_tmp = home_canon.join("tmp");
            let mut tmp_builder = std::fs::DirBuilder::new();
            tmp_builder.recursive(true).mode(0o700);
            tmp_builder.create(&private_tmp)?;
            let cwd_canon = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
            let mut allow_rw = vec![home_canon.clone(), cwd_canon.clone()];
            if let Some(cache) = config.cache {
                let cache_canon = cache.canonicalize().unwrap_or_else(|_| cache.to_path_buf());
                if !allow_rw.contains(&cache_canon) {
                    allow_rw.push(cache_canon);
                }
            }
            let mut allow_ro = Vec::new();
            let real_home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .and_then(|h| h.canonicalize().ok());
            // Allow read-only access to explicit absolute paths passed on the command line (e.g.
            // `--cafile=/path/to/ca.pem`) or in passthrough TLS/cache env vars, excluding `$HOME`
            // and never escalating a file argument to its entire parent directory.
            for arg in command.iter().skip(1) {
                if let Some(s) = arg.to_str() {
                    let candidate = s.split_once('=').map_or(s, |(_, rhs)| rhs);
                    let p = Path::new(candidate);
                    if p.is_absolute()
                        && p.exists()
                        && let Ok(canon) = p.canonicalize()
                        && canon != Path::new("/")
                        && real_home.as_deref() != Some(canon.as_path())
                        && !allow_ro.contains(&canon)
                    {
                        allow_ro.push(canon);
                    }
                }
            }
            for (k, v) in config.passthrough_env {
                if matches!(
                    k.as_str(),
                    "XDG_CACHE_HOME"
                        | "NPM_CONFIG_CACHE"
                        | "CARGO_HOME"
                        | "RUSTUP_HOME"
                        | "NODE_EXTRA_CA_CERTS"
                        | "SSL_CERT_FILE"
                ) {
                    let p = Path::new(v);
                    if p.is_absolute()
                        && p.exists()
                        && let Ok(canon) = p.canonicalize()
                        && canon != Path::new("/")
                        && real_home.as_deref() != Some(canon.as_path())
                    {
                        if matches!(
                            k.as_str(),
                            "XDG_CACHE_HOME" | "NPM_CONFIG_CACHE" | "CARGO_HOME"
                        ) {
                            if !canon.is_file() && !allow_rw.contains(&canon) {
                                allow_rw.push(canon);
                            }
                        } else if !allow_ro.contains(&canon) {
                            allow_ro.push(canon);
                        }
                    }
                }
            }
            if let Ok(exe) = std::env::current_exe()
                && let Some(parent) = exe.parent()
            {
                allow_ro.push(
                    parent
                        .canonicalize()
                        .unwrap_or_else(|_| parent.to_path_buf()),
                );
            }
            if let Some(dir) = wrapper.as_ref().map(|d| d.path()) {
                allow_ro.push(dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf()));
            }
            if let Some(shim_dir) = config.shim_dir {
                allow_ro.push(
                    shim_dir
                        .canonicalize()
                        .unwrap_or_else(|_| shim_dir.to_path_buf()),
                );
            }
            if let Some(toolchain) = config.cargo_runtime {
                allow_ro.push(
                    toolchain
                        .bind_root
                        .canonicalize()
                        .unwrap_or_else(|_| toolchain.bind_root.clone()),
                );
            }
            // Allow installed Xcode.app bundles and system Xcode license plist read-only
            // for `cc`/`xcrun`/`xcodebuild` linking under `(deny default)` (no user secrets).
            for xcode_meta in [
                Path::new("/Library/Preferences/com.apple.dt.Xcode.plist"),
                Path::new("/private/var/db/xcode_select_link"),
            ] {
                if xcode_meta.exists() {
                    let p = xcode_meta.to_path_buf();
                    if !allow_ro.contains(&p) {
                        allow_ro.push(p);
                    }
                }
            }
            if let Ok(entries) = std::fs::read_dir("/Applications") {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    if let Some(s) = name.to_str()
                        && s.starts_with("Xcode")
                        && s.ends_with(".app")
                    {
                        let app_dir = entry.path();
                        if app_dir.is_dir() && !allow_ro.contains(&app_dir) {
                            allow_ro.push(app_dir);
                        }
                    }
                }
            }
            if let Some(runtime) = config.pnpm_runtime {
                if let Some(cache) = runtime.corepack_cache.as_deref() {
                    allow_ro.push(cache.canonicalize().unwrap_or_else(|_| cache.to_path_buf()));
                }
                for support in runtime.support_files() {
                    let canon = support.canonicalize().unwrap_or(support);
                    if canon != Path::new("/")
                        && real_home.as_deref() != Some(canon.as_path())
                        && !allow_ro.contains(&canon)
                    {
                        allow_ro.push(canon);
                    }
                }
                // Standalone pnpm v12+ opens a UID-scoped store operation lock under `/tmp`
                // regardless of `TMPDIR`. Scope rw access strictly to that single subdir
                // rather than exposing host `/private/tmp`.
                let uid = unsafe { libc::geteuid() };
                let pnpm_lock_dir =
                    PathBuf::from(format!("/private/tmp/pnpm-store-operation-locks-{uid}"));
                if !allow_rw.contains(&pnpm_lock_dir) {
                    allow_rw.push(pnpm_lock_dir);
                }
            }
            // Allow resolved executable, pnpm launcher, and Node runtime prefixes (e.g.,
            // hostedtoolcache/node/.../bin or ~/.nvm/versions/node/...) independently of
            // attribution flags, without ever exposing `$HOME` itself.
            let push_prefix = |exe: &Path, allow_ro: &mut Vec<PathBuf>| {
                if let Some(raw_parent) = exe.parent() {
                    let parent = raw_parent
                        .canonicalize()
                        .unwrap_or_else(|_| raw_parent.to_path_buf());
                    let root = if parent.file_name().and_then(|n| n.to_str()) == Some("bin")
                        && let Some(gp) = parent.parent()
                        && gp != Path::new("/")
                        && real_home.as_deref() != Some(gp)
                    {
                        gp.to_path_buf()
                    } else {
                        parent
                    };
                    if root != Path::new("/")
                        && real_home.as_deref() != Some(root.as_path())
                        && !allow_ro.contains(&root)
                    {
                        allow_ro.push(root);
                    }
                }
            };
            let mut probe_bins: Vec<OsString> = Vec::new();
            if let Some(cmd0) = command.first() {
                probe_bins.push(cmd0.clone());
            }
            if let Some(runtime) = config.pnpm_runtime {
                probe_bins.push(runtime.path_entry.clone().into_os_string());
            }
            probe_bins.push(OsString::from("node"));
            let path_dirs: Vec<PathBuf> = std::env::var_os("PATH")
                .map(|p| std::env::split_paths(&p).collect())
                .unwrap_or_default();
            for bin in probe_bins {
                let candidate = PathBuf::from(&bin);
                let found = if candidate.is_absolute() || candidate.components().count() > 1 {
                    candidate.exists().then_some(candidate)
                } else {
                    path_dirs
                        .iter()
                        .map(|d| d.join(&candidate))
                        .find(|p| p.is_file())
                };
                if let Some(entry_path) = found {
                    push_prefix(&entry_path, &mut allow_ro);
                    if let Ok(canon) = entry_path.canonicalize() {
                        push_prefix(&canon, &mut allow_ro);
                    }
                }
            }
            let mut deny_write: Vec<PathBuf> = outputs
                .iter()
                .filter_map(|output| output.parent())
                .chain(protected_dirs.iter().copied())
                .chain(wrapper.as_ref().map(|dir| dir.path()))
                .chain(
                    config
                        .pnpm_runtime
                        .and_then(|runtime| runtime.corepack_cache.as_deref()),
                )
                .map(|d| d.canonicalize().unwrap_or_else(|_| d.to_path_buf()))
                .collect();
            for git_sub in [".git/hooks", ".git/config", ".git/modules"] {
                let p = cwd_canon.join(git_sub);
                if !deny_write.contains(&p) {
                    deny_write.push(p);
                }
            }
            let deny_read_write = std::env::var_os("HOME")
                .map(PathBuf::from)
                .map(|h| {
                    crate::infrastructure::seatbelt_macos::default_sensitive_paths_for_home(&h)
                })
                .unwrap_or_default();
            // Default-deny (`(deny default)`) Seatbelt whitelist with explicit Mach/network/sensitive denials.
            let profile = crate::infrastructure::seatbelt_macos::render_strict_sbpl_profile(
                &crate::infrastructure::seatbelt_macos::SeatbeltPolicy {
                    proxy_port: port,
                    allow_read_paths: allow_ro,
                    allow_rw_paths: allow_rw,
                    deny_read_write_paths: deny_read_write,
                    deny_write_paths: deny_write,
                    deny_mach_ipc: true,
                    deny_escape_binaries: true,
                },
            )?;
            let mut launch = Command::new("/usr/bin/sandbox-exec");
            launch.args(["-p", &profile]).args(command);
            copy_home_entries(config.extra_home_copies, home_path)?;
            restricted_env(&mut launch, home_path);
            launch.env("TMPDIR", &private_tmp);
            launch.env("VEIL_TELL_ISOLATED", "1");
            for (k, v) in config.passthrough_env {
                let upper = k.to_ascii_uppercase();
                if upper != "TMPDIR"
                    && !upper.starts_with(
                        crate::infrastructure::seatbelt_macos::MACOS_FORBIDDEN_DYLD_ENV_PREFIX,
                    )
                {
                    launch.env(k, v);
                }
            }
            crate::infrastructure::seatbelt_macos::sanitize_command_dyld_env(launch.as_std_mut());
            if let Some(shim_dir) = config.shim_dir {
                launch.env("PATH", prepended_path(shim_dir));
            }
            if let Some(toolchain) = config.cargo_runtime {
                launch.env("PATH", prepended_path(&toolchain.bin_dir));
            }
            if let Some(runtime) = config.pnpm_runtime.filter(|runtime| runtime.corepack) {
                crate::pnpm::configure_corepack(&mut launch, runtime.corepack_cache.as_deref());
            }
            (launch, home)
        }
        #[cfg(not(target_os = "macos"))]
        return Err(error("the isolated backend is unavailable on this OS"));
    } else if backend == Backend::Sandlock {
        #[cfg(target_os = "linux")]
        {
            let home = tempfile::tempdir()?;
            let mut launch = Command::new(&command[0]);
            launch.args(&command[1..]);
            restricted_env(&mut launch, home.path());
            launch.env("VEIL_TELL_ISOLATED", "1");
            launch.env("VEIL_TELL_SANDLOCK", "1");
            let mut extra_rw = vec![home.path().to_path_buf()];
            if let Some(cache) = config.cache {
                extra_rw.push(cache.to_path_buf());
            }
            let mut extra_ro = Vec::new();
            if let Some(w) = &wrapper {
                extra_ro.push(w.path().to_path_buf());
            }
            crate::infrastructure::sandlock_linux::apply_proxy_sandlock_pre_exec(
                &mut launch,
                cwd,
                port,
                extra_rw,
                extra_ro,
            )?;
            (launch, Some(home))
        }
        #[cfg(not(target_os = "linux"))]
        return Err(error("the sandlock backend requires Linux"));
    } else {
        let mut launch = Command::new(&command[0]);
        launch.args(&command[1..]);
        (launch, None)
    };
    launch.current_dir(cwd);
    set_proxy(&mut launch, port, secret);
    if let Some(cache) = config.cache
        && let Some(manager) = crate::manager::executable(command)
    {
        crate::manager_files::configure(&mut launch, manager, cache);
    }
    if let Some(hook) = &node_hook {
        configure_node_dns(
            &mut launch,
            hook,
            port,
            secret,
            backend == Backend::Isolated,
        )?;
    }
    if let Some(manager) = node_manager {
        configure_manager(&mut launch, cwd, manager, port, secret, node_attribution);
    }
    if let Some(shell) = &shell {
        crate::attribution::configure(&mut launch, shell, cwd);
    }
    if let Some(rustc) = &rustc {
        crate::cargo_attribution::configure(&mut launch, rustc, cwd);
    }
    if config.interactive_tty {
        if let Some(slave) = config.pty_slave {
            super::pty_bridge::attach_pty_slave(&mut launch, slave)?;
            unsafe {
                launch.pre_exec(|| super::pty_bridge::make_controlling_tty());
            }
        } else {
            launch
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit());
        }
        launch.kill_on_drop(true);
    } else {
        supervise_stdio(&mut launch);
        if let Some(input) = config.stdin {
            launch.stdin(input.try_clone()?);
        }
    }
    Ok(Launch {
        listener: Listener::Tcp(listener),
        command: launch,
        temporary,
        #[cfg(target_os = "linux")]
        capture: None,
        #[cfg(target_os = "linux")]
        file_stdin: None,
        #[cfg(target_os = "linux")]
        nss: None,
        npm_wrapper: wrapper,
    })
}

pub const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

pub async fn probe(cwd: &Path) -> Result<()> {
    let mut launch = prepare(
        Backend::Isolated,
        &["/usr/bin/true".into()],
        cwd,
        &[],
        &[],
        &crate::credential()?,
        LaunchConfig {
            dns_sensor: crate::domain::attribution_model::DnsSensor::Off,
            ..Default::default()
        },
    )
    .await?;
    let output = tokio::time::timeout(PROBE_TIMEOUT, launch.command.output()).await??;
    if output.status.success() {
        return Ok(());
    }
    let reason = String::from_utf8_lossy(&output.stderr);
    Err(error(
        reason
            .lines()
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("sandbox probe failed"),
    ))
}

pub fn project_home(cwd: &Path, protected: &[&Path]) -> Result<Option<PathBuf>> {
    let Some(relative) = std::env::var_os("VEIL_TELL_PROJECT_HOME") else {
        return Ok(None);
    };
    let invalid = || {
        error(
            "VEIL_TELL_PROJECT_HOME must name a real relative directory inside the workspace, for example .veil-home",
        )
    };
    let mut path = cwd.to_path_buf();
    for part in Path::new(&relative).components() {
        match part {
            Component::CurDir => {}
            Component::Normal(name) if name != ".git" && name != ".veil-tell" => path.push(name),
            _ => return Err(invalid()),
        }
    }
    if path == cwd
        || protected
            .iter()
            .any(|dir| path.starts_with(dir) || dir.starts_with(&path))
    {
        return Err(invalid());
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700);
    let mut directory = cwd.to_path_buf();
    for part in path.strip_prefix(cwd)?.components() {
        directory.push(part);
        match builder.create(&directory) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err.into()),
        }
        if !directory.symlink_metadata()?.is_dir() {
            return Err(invalid());
        }
    }
    Ok(Some(path))
}

pub fn restricted_env(command: &mut Command, home: &Path) {
    command.env_clear().env("HOME", home);
    for (key, value) in std::env::vars_os() {
        if matches!(key.to_str(), Some("PATH" | "LANG" | "TERM"))
            || key.to_str().is_some_and(|key| key.starts_with("LC_"))
        {
            command.env(key, value);
        }
    }
    if std::env::var_os("PATH").is_none() {
        command.env("PATH", "/usr/local/bin:/usr/bin:/bin");
    }
}

pub fn prepended_path(dir: &Path) -> OsString {
    let current = std::env::var_os("PATH").unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".into());
    std::env::join_paths(std::iter::once(dir.to_path_buf()).chain(std::env::split_paths(&current)))
        .unwrap_or(current)
}

pub const NODE_DNS_HOOK: &str = include_str!("node_dns.cjs");

pub fn configure_node_dns(
    command: &mut Command,
    hook: &Path,
    port: u16,
    secret: &str,
    dns: bool,
) -> Result<()> {
    let hook = hook
        .to_str()
        .ok_or_else(|| error("the DNS hook path must be UTF-8"))?;
    let mut node_options = if dns {
        OsString::new()
    } else {
        std::env::var_os("NODE_OPTIONS").unwrap_or_default()
    };
    node_options.push(format!(" --require {}", serde_json::to_string(hook)?));
    command.env("NODE_OPTIONS", node_options);
    if dns {
        command.env(
            "VEIL_TELL_DNS_RELAY",
            format!("http://veil:{secret}@127.0.0.1:{port}"),
        );
    } else {
        command.env_remove("VEIL_TELL_DNS_RELAY");
    }
    Ok(())
}

pub fn configure_manager(
    command: &mut Command,
    cwd: &Path,
    manager: &str,
    port: u16,
    secret: &str,
    attribute: bool,
) {
    if attribute {
        command
            .env("VEIL_TELL_NODE_ROOT", cwd)
            .env("VEIL_TELL_NODE_MANAGER", manager);
    } else {
        command
            .env_remove("VEIL_TELL_NODE_ROOT")
            .env_remove("VEIL_TELL_NODE_MANAGER");
    }
    if manager == "npm" && attribute {
        let url = format!("http://veil:{secret}~manager-npm@127.0.0.1:{port}");
        for key in PROXY_VARS {
            command.env(key, &url);
        }
    }
    if manager == "pnpm" {
        command.env("npm_config_update_notifier", "false");
    }
    if manager == "yarn" {
        let proxy = format!("http://veil:{secret}@127.0.0.1:{port}");
        command
            .env("YARN_HTTP_PROXY", &proxy)
            .env("YARN_HTTPS_PROXY", proxy);
    }
}

pub const PROXY_VARS: [&str; 8] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "http_proxy",
    "https_proxy",
    "npm_config_proxy",
    "npm_config_https_proxy",
    "NPM_CONFIG_PROXY",
    "NPM_CONFIG_HTTPS_PROXY",
];

pub fn set_proxy(command: &mut Command, port: u16, secret: &str) {
    let url = format!("http://veil:{secret}@127.0.0.1:{port}");
    for key in PROXY_VARS {
        command.env(key, &url);
    }
    for key in [
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
        "npm_config_noproxy",
        "NPM_CONFIG_NOPROXY",
    ] {
        command.env_remove(key);
    }
    command
        .env("npm_config_noproxy", "")
        .env("NODE_USE_ENV_PROXY", "1");
}

pub fn supervise_stdio(command: &mut Command) {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
}

pub fn mark_inherited_fds() -> Result<()> {
    // Run before creating threads. The standard library and Tokio open new FDs with CLOEXEC.
    let fds = std::fs::read_dir("/dev/fd")?.collect::<io::Result<Vec<_>>>()?;
    for fd in fds {
        if let Some(fd) = fd
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<libc::c_int>().ok())
            && fd > 2
        {
            // The directory descriptor itself may already be closed.
            if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::EBADF) {
                    return Err(error.into());
                }
            }
        }
    }
    Ok(())
}

pub fn check_isolated_paths(cwd: &Path, policy: Option<&Path>, outputs: &[&Path]) -> Result<()> {
    if let Some(policy) = policy
        && policy.canonicalize()?.starts_with(cwd)
    {
        return Err(error(
            "the policy is inside the isolated working directory; move it to a sibling directory, for example ../state/policy.toml",
        ));
    }
    if outputs
        .iter()
        .any(|output| output.starts_with(cwd) || cwd.starts_with(output.parent().unwrap()))
    {
        return Err(error(
            "isolated output directory cannot be the working directory, its descendant, or its ancestor; create a sibling directory, for example mkdir -p ../state, then use ../state/report.json / 出力先には作業ディレクトリとその親・配下を指定できません。兄弟ディレクトリの ../state/report.json を使ってください",
        ));
    }
    Ok(())
}

pub fn shell_exit(status: std::process::ExitStatus) -> u8 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .map(|code| code as u8)
        .unwrap_or_else(|| 128_u8.saturating_add(status.signal().unwrap_or(1) as u8))
}

pub fn terminate_group(pid: Option<u32>) {
    if let Some(pid) = pid.and_then(|pid| i32::try_from(pid).ok()) {
        // Each supervised command starts its own process group.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
}

pub fn is_help(arg: &OsStr) -> bool {
    arg == "--help" || arg == "-h"
}

const MAX_HOME_COPY_BYTES: usize = 16 * 1024 * 1024;

pub(crate) fn copy_home_entries(entries: &[(PathBuf, PathBuf)], home_root: &Path) -> Result<()> {
    let mut budget = MAX_HOME_COPY_BYTES;
    for (src, rel) in entries {
        copy_entry_safe(src, &home_root.join(rel), &mut budget)?;
    }
    Ok(())
}

fn copy_entry_safe(src: &Path, dst: &Path, budget: &mut usize) -> Result<()> {
    let meta = match std::fs::symlink_metadata(src) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if meta.is_symlink() {
        return Ok(());
    }
    if meta.is_dir() {
        std::fs::create_dir_all(dst)?;
        for entry in std::fs::read_dir(src)? {
            let entry = entry?;
            copy_entry_safe(&entry.path(), &dst.join(entry.file_name()), budget)?;
        }
    } else if meta.is_file() {
        let len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
        if len > *budget {
            return Err(error("agent profile copy exceeds 16 MiB budget"));
        }
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(src, dst)?;
        *budget -= len;
    }
    Ok(())
}
