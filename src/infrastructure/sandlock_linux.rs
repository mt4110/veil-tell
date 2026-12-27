//! Unprivileged Linux Sandlock enforcement engine (`arXiv:2605.26298`, `L-01`, `L-02`).
//!
//! Combines three unprivileged Linux primitives (zero root, zero `bwrap`, zero `userns`):
//! 1. **Landlock LSM (ABI v4–v7)**: In-kernel default-deny filesystem, TCP port allowlist,
//!    and domain IPC/signal scoping (`LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | SIGNAL`).
//! 2. **Static seccomp-BPF**: Architecture-checked `SECCOMP_RET_ERRNO | EPERM` blocking of
//!    bypass primitives (`io_uring_*`, `memfd_create`, `ptrace`, `process_vm_*`,
//!    `userfaultfd`, `unshare`, `mount`, `setns`, `bpf`).
//! 3. **`seccomp-unotify` COW Supervisor**: Optional Copy-on-Write workspace virtualization
//!    while keeping the real workspace strictly read-only in Landlock.

use crate::domain::sandlock_policy::{
    CowMode, CowSessionSummary, SandlockConfig, SandlockRunReport,
};
use crate::{Result, error};
use std::ffi::OsString;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use crate::infrastructure::sandlock_cow::{
        finalize_cow_session,
        linux_supervisor::{CowState, run_cow_loop},
    };
    use crate::infrastructure::sandlock_net_linux::append_socket_and_openat2_rules;
    use std::ffi::CString;
    use std::io;
    use std::mem;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::Mutex;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    // Linux generic syscall numbers (identical on x86_64 and aarch64).
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    const LANDLOCK_RULE_NET_PORT: u32 = 2;

    const LL_FS_EXECUTE: u64 = 1 << 0;
    const LL_FS_WRITE_FILE: u64 = 1 << 1;
    const LL_FS_READ_FILE: u64 = 1 << 2;
    const LL_FS_READ_DIR: u64 = 1 << 3;
    const LL_FS_REMOVE_DIR: u64 = 1 << 4;
    const LL_FS_REMOVE_FILE: u64 = 1 << 5;
    const LL_FS_MAKE_CHAR: u64 = 1 << 6;
    const LL_FS_MAKE_DIR: u64 = 1 << 7;
    const LL_FS_MAKE_REG: u64 = 1 << 8;
    const LL_FS_MAKE_SOCK: u64 = 1 << 9;
    const LL_FS_MAKE_FIFO: u64 = 1 << 10;
    const LL_FS_MAKE_BLOCK: u64 = 1 << 11;
    const LL_FS_MAKE_SYM: u64 = 1 << 12;
    const LL_FS_REFER: u64 = 1 << 13;
    const LL_FS_TRUNCATE: u64 = 1 << 14;
    const LL_FS_IOCTL_DEV: u64 = 1 << 15;

    const LL_NET_BIND_TCP: u64 = 1 << 0;
    const LL_NET_CONNECT_TCP: u64 = 1 << 1;

    const LL_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
    const LL_SCOPE_SIGNAL: u64 = 1 << 1;

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
        scoped: u64,
    }

    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    #[repr(C)]
    struct LandlockNetPortAttr {
        allowed_access: u64,
        port: u64,
    }

    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH_CURRENT: u32 = 0xC000_003E;
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH_CURRENT: u32 = 0xC000_00B7;

    /// Dangerous bypass/escape syscalls statically blocked with `EPERM`.
    pub fn static_blocked_syscalls() -> &'static [(&'static str, u32)] {
        #[cfg(target_arch = "x86_64")]
        {
            &[
                ("ptrace", libc::SYS_ptrace as u32),
                ("process_vm_readv", libc::SYS_process_vm_readv as u32),
                ("process_vm_writev", libc::SYS_process_vm_writev as u32),
                ("memfd_create", libc::SYS_memfd_create as u32),
                ("userfaultfd", libc::SYS_userfaultfd as u32),
                ("io_uring_setup", 425),
                ("io_uring_enter", 426),
                ("io_uring_register", 427),
                ("unshare", libc::SYS_unshare as u32),
                ("mount", libc::SYS_mount as u32),
                ("setns", libc::SYS_setns as u32),
                ("bpf", libc::SYS_bpf as u32),
            ]
        }
        #[cfg(target_arch = "aarch64")]
        {
            &[
                ("ptrace", libc::SYS_ptrace as u32),
                ("process_vm_readv", libc::SYS_process_vm_readv as u32),
                ("process_vm_writev", libc::SYS_process_vm_writev as u32),
                ("memfd_create", libc::SYS_memfd_create as u32),
                ("userfaultfd", libc::SYS_userfaultfd as u32),
                ("io_uring_setup", 425),
                ("io_uring_enter", 426),
                ("io_uring_register", 427),
                ("unshare", libc::SYS_unshare as u32),
                ("mount", libc::SYS_mount as u32),
                ("setns", libc::SYS_setns as u32),
                ("bpf", libc::SYS_bpf as u32),
            ]
        }
    }

    fn cow_notify_syscalls() -> Vec<u32> {
        let mut v = vec![
            libc::SYS_openat as u32,
            libc::SYS_unlinkat as u32,
            libc::SYS_mkdirat as u32,
            libc::SYS_renameat as u32,
            libc::SYS_renameat2 as u32,
            libc::SYS_newfstatat as u32,
            libc::SYS_statx as u32,
        ];
        #[cfg(target_arch = "x86_64")]
        {
            v.extend([
                libc::SYS_open as u32,
                libc::SYS_creat as u32,
                libc::SYS_unlink as u32,
                libc::SYS_mkdir as u32,
                libc::SYS_rename as u32,
                libc::SYS_stat as u32,
                libc::SYS_lstat as u32,
            ]);
        }
        v
    }

    /// Query runtime Linux Landlock ABI version (returns `< 0` if unsupported).
    pub fn probe_landlock_abi() -> i32 {
        unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<libc::c_void>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            ) as i32
        }
    }

    fn fs_handled_mask(abi: i32) -> u64 {
        let mut mask = LL_FS_EXECUTE
            | LL_FS_WRITE_FILE
            | LL_FS_READ_FILE
            | LL_FS_READ_DIR
            | LL_FS_REMOVE_DIR
            | LL_FS_REMOVE_FILE
            | LL_FS_MAKE_CHAR
            | LL_FS_MAKE_DIR
            | LL_FS_MAKE_REG
            | LL_FS_MAKE_SOCK
            | LL_FS_MAKE_FIFO
            | LL_FS_MAKE_BLOCK
            | LL_FS_MAKE_SYM;
        if abi >= 2 {
            mask |= LL_FS_REFER;
        }
        if abi >= 3 {
            mask |= LL_FS_TRUNCATE;
        }
        if abi >= 5 {
            mask |= LL_FS_IOCTL_DEV;
        }
        mask
    }

    fn add_path_rule(ruleset_fd: i32, path: &Path, access: u64) -> io::Result<()> {
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return Ok(());
        };
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            return Ok(()); // Non-existent optional system path is simply omitted.
        }
        let mut st: libc::stat = unsafe { mem::zeroed() };
        let is_dir = unsafe { libc::fstat(fd, &mut st) } == 0
            && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        // Landlock rejects directory-only rights on regular files/devices.
        let file_only_mask =
            LL_FS_EXECUTE | LL_FS_WRITE_FILE | LL_FS_READ_FILE | LL_FS_TRUNCATE | LL_FS_IOCTL_DEV;
        let effective = if is_dir {
            access
        } else {
            access & file_only_mask
        };
        if effective == 0 {
            unsafe { libc::close(fd) };
            return Ok(());
        }
        let attr = LandlockPathBeneathAttr {
            allowed_access: effective,
            parent_fd: fd,
        };
        let rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &attr as *const LandlockPathBeneathAttr,
                0u32,
            )
        };
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        if rc < 0 { Err(err) } else { Ok(()) }
    }

    fn add_net_port_rule(ruleset_fd: i32, port: u16, access: u64) -> io::Result<()> {
        let attr = LandlockNetPortAttr {
            allowed_access: access,
            port: u64::from(port),
        };
        let rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_NET_PORT,
                &attr as *const LandlockNetPortAttr,
                0u32,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn apply_landlock(
        abi: i32,
        config: &SandlockConfig,
        ro_paths: &[PathBuf],
        rw_paths: &[PathBuf],
    ) -> io::Result<(bool, bool, bool)> {
        if abi < 1 {
            return Err(io::Error::other(
                "Landlock LSM is unavailable on this kernel",
            ));
        }
        if config.require_net_restriction && abi < 4 {
            return Err(io::Error::other(format!(
                "Landlock ABI v{abi} < 4: TCP network restriction unavailable (fail-closed)"
            )));
        }
        let handled_fs = fs_handled_mask(abi);
        let handled_net = if abi >= 4 {
            LL_NET_BIND_TCP | LL_NET_CONNECT_TCP
        } else {
            0
        };
        let scoped = if config.enable_ipc_scope && abi >= 6 {
            LL_SCOPE_ABSTRACT_UNIX_SOCKET | LL_SCOPE_SIGNAL
        } else {
            0
        };
        let attr = LandlockRulesetAttr {
            handled_access_fs: handled_fs,
            handled_access_net: handled_net,
            scoped,
        };
        let attr_size = if abi >= 6 {
            mem::size_of::<LandlockRulesetAttr>()
        } else if abi >= 4 {
            16
        } else {
            8
        };
        let ruleset_fd = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const LandlockRulesetAttr,
                attr_size,
                0u32,
            )
        };
        if ruleset_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let ruleset_fd = ruleset_fd as i32;
        let ro_access = (LL_FS_READ_FILE | LL_FS_READ_DIR | LL_FS_EXECUTE) & handled_fs;
        let rw_access = handled_fs & !(LL_FS_MAKE_CHAR | LL_FS_MAKE_BLOCK);

        for p in ro_paths {
            add_path_rule(ruleset_fd, p, ro_access)?;
        }
        for p in rw_paths {
            add_path_rule(ruleset_fd, p, rw_access)?;
        }
        if handled_net != 0 {
            for &port in &config.allow_tcp_ports {
                add_net_port_rule(ruleset_fd, port, LL_NET_CONNECT_TCP)?;
            }
        }
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(ruleset_fd) };
            return Err(err);
        }
        let rc = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
        let err = io::Error::last_os_error();
        unsafe { libc::close(ruleset_fd) };
        if rc < 0 {
            return Err(err);
        }
        Ok((true, handled_net != 0, scoped != 0))
    }

    fn bpf_inst(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
        libc::sock_filter { code, jt, jf, k }
    }

    fn build_seccomp_prog(enable_cow_notify: bool, zero_ip_mode: bool) -> Vec<libc::sock_filter> {
        let blocked = static_blocked_syscalls();
        let notify = if enable_cow_notify {
            cow_notify_syscalls()
        } else {
            Vec::new()
        };
        let mut prog = Vec::with_capacity(blocked.len() * 2 + notify.len() * 2 + 28);
        // 0: load seccomp_data.arch (offset 4)
        prog.push(bpf_inst(
            (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
            0,
            0,
            4,
        ));
        // 1: if arch == CURRENT jump +1, else deny EPERM
        prog.push(bpf_inst(
            (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
            1,
            0,
            AUDIT_ARCH_CURRENT,
        ));
        // 2: wrong arch -> deny
        prog.push(bpf_inst(
            (libc::BPF_RET | libc::BPF_K) as u16,
            0,
            0,
            libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32),
        ));
        // 3: load seccomp_data.nr (offset 0)
        prog.push(bpf_inst(
            (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
            0,
            0,
            0,
        ));
        // Harden sockets (zero-IP or UDP/RAW/AF_PACKET denial) and trap openat2 -> ENOSYS.
        append_socket_and_openat2_rules(&mut prog, zero_ip_mode, enable_cow_notify);
        for &(_, nr) in blocked {
            prog.push(bpf_inst(
                (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
                0,
                1,
                nr,
            ));
            prog.push(bpf_inst(
                (libc::BPF_RET | libc::BPF_K) as u16,
                0,
                0,
                libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32),
            ));
        }
        for nr in notify {
            prog.push(bpf_inst(
                (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
                0,
                1,
                nr,
            ));
            prog.push(bpf_inst(
                (libc::BPF_RET | libc::BPF_K) as u16,
                0,
                0,
                libc::SECCOMP_RET_USER_NOTIF,
            ));
        }
        prog.push(bpf_inst(
            (libc::BPF_RET | libc::BPF_K) as u16,
            0,
            0,
            libc::SECCOMP_RET_ALLOW,
        ));
        prog
    }

    fn install_seccomp(enable_cow_notify: bool, zero_ip_mode: bool) -> io::Result<Option<OwnedFd>> {
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut prog = build_seccomp_prog(enable_cow_notify, zero_ip_mode);
        let fprog = libc::sock_fprog {
            len: prog.len() as u16,
            filter: prog.as_mut_ptr(),
        };
        let flags = if enable_cow_notify {
            libc::SECCOMP_FILTER_FLAG_NEW_LISTENER
        } else {
            0
        };
        let rc = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                flags,
                &fprog as *const libc::sock_fprog,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        if enable_cow_notify {
            Ok(Some(unsafe { OwnedFd::from_raw_fd(rc as i32) }))
        } else {
            Ok(None)
        }
    }

    fn send_fd_over_socket(sock_fd: i32, fd_to_send: i32) -> io::Result<()> {
        let mut data = [0x53u8; 1];
        let mut iov = libc::iovec {
            iov_base: data.as_mut_ptr().cast(),
            iov_len: 1,
        };
        let mut cmsg_space = [0u8; 64];
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_space.as_mut_ptr().cast();
        msg.msg_controllen = unsafe { libc::CMSG_SPACE(mem::size_of::<i32>() as u32) as _ };
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<i32>() as u32) as _;
            std::ptr::copy_nonoverlapping(
                &fd_to_send as *const i32 as *const u8,
                libc::CMSG_DATA(cmsg),
                mem::size_of::<i32>(),
            );
            if libc::sendmsg(sock_fd, &msg, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    fn recv_fd_over_socket(sock_fd: i32) -> io::Result<OwnedFd> {
        let mut data = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: data.as_mut_ptr().cast(),
            iov_len: 1,
        };
        let mut cmsg_space = [0u8; 64];
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_space.as_mut_ptr().cast();
        msg.msg_controllen = unsafe { libc::CMSG_SPACE(mem::size_of::<i32>() as u32) as _ };
        let rc = unsafe { libc::recvmsg(sock_fd, &mut msg, 0) };
        if rc <= 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if cmsg.is_null()
                || (*cmsg).cmsg_level != libc::SOL_SOCKET
                || (*cmsg).cmsg_type != libc::SCM_RIGHTS
            {
                return Err(io::Error::other("missing SCM_RIGHTS seccomp listener fd"));
            }
            let mut fd = -1i32;
            std::ptr::copy_nonoverlapping(
                libc::CMSG_DATA(cmsg),
                &mut fd as *mut i32 as *mut u8,
                mem::size_of::<i32>(),
            );
            if fd < 0 {
                return Err(io::Error::other("invalid received listener fd"));
            }
            Ok(OwnedFd::from_raw_fd(fd))
        }
    }

    fn build_landlock_paths(config: &SandlockConfig) -> (Vec<PathBuf>, Vec<PathBuf>) {
        let mut ro: Vec<PathBuf> = [
            "/usr",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/nix/store",
            "/etc/ld.so.cache",
            "/etc/ld.so.conf",
            "/etc/ld.so.conf.d",
            "/etc/alternatives",
            "/etc/ssl",
            "/etc/pki",
            "/etc/passwd",
            "/etc/group",
            "/etc/nsswitch.conf",
            "/etc/hosts",
            "/dev/null",
            "/dev/zero",
            "/dev/urandom",
            "/dev/random",
            "/proc/self",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect();
        ro.extend(config.extra_ro_paths.iter().cloned());

        let mut rw = Vec::new();
        // When COW is active, keep `cwd` strictly read-only in Landlock so even a TOCTOU race
        // cannot directly mutate the real workspace!
        if config.cow_mode.is_active() {
            ro.push(config.cwd.clone());
        } else {
            rw.push(config.cwd.clone());
        }
        rw.extend(config.extra_rw_paths.iter().cloned());
        if let Some(uds) = &config.unix_proxy_socket {
            rw.push(uds.clone());
            if let Some(parent) = uds.parent() {
                ro.push(parent.to_path_buf());
            }
        }
        rw.push(PathBuf::from("/dev/null"));
        (ro, rw)
    }

    /// Execute `command` inside the unprivileged Sandlock sandbox.
    pub fn run_sandlock_command(
        config: &SandlockConfig,
        command: &[OsString],
        extra_env: &[(String, String)],
        kill_flag: Option<Arc<AtomicBool>>,
        capture_stdio: bool,
    ) -> Result<(SandlockRunReport, Vec<u8>, Vec<u8>)> {
        if command.is_empty() {
            return Err(error("sandlock requires a command"));
        }
        let abi = probe_landlock_abi();
        if abi < 1 {
            return Err(error("Landlock LSM unavailable on this Linux kernel"));
        }
        let cwd = config.cwd.canonicalize()?;
        let mut effective_cfg = config.clone();
        effective_cfg.cwd = cwd.clone();
        let (ro_paths, rw_paths) = build_landlock_paths(&effective_cfg);

        // Prepare staging directory if COW is active.
        let cow_active = effective_cfg.cow_mode.is_active();
        let temp_staging_guard;
        let staging_root = if cow_active {
            if let Some(backing) = &effective_cfg.cow_backing_dir {
                let dir = backing.join(format!("veil-sandlock-cow-{}", std::process::id()));
                std::fs::create_dir_all(&dir)?;
                temp_staging_guard = None;
                Some(dir)
            } else {
                let td = tempfile::Builder::new()
                    .prefix("veil-sandlock-cow-")
                    .tempdir()?;
                let p = td.path().to_path_buf();
                temp_staging_guard = Some(td);
                Some(p)
            }
        } else {
            temp_staging_guard = None;
            None
        };

        let (parent_sock, child_sock) = if cow_active {
            let mut sv = [-1i32; 2];
            if unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                    0,
                    sv.as_mut_ptr(),
                )
            } != 0
            {
                return Err(io::Error::last_os_error().into());
            }
            (
                Some(unsafe { OwnedFd::from_raw_fd(sv[0]) }),
                Some(unsafe { OwnedFd::from_raw_fd(sv[1]) }),
            )
        } else {
            (None, None)
        };

        let child_sock_raw = child_sock.as_ref().map(|f| f.as_raw_fd());
        let cfg_for_child = effective_cfg.clone();
        let ro_for_child = ro_paths.clone();
        let rw_for_child = rw_paths.clone();

        let cow_state = Arc::new(Mutex::new(CowState::default()));
        let cow_done = Arc::new(AtomicBool::new(false));
        // Spawn the COW supervisor BEFORE `cmd.spawn()` because `Command::spawn()` waits for
        // `pre_exec` + `execve` to finish before returning in the parent.
        let supervisor_handle = if let (Some(psock), Some(sroot)) = (parent_sock, &staging_root) {
            let state_clone = cow_state.clone();
            let done_clone = cow_done.clone();
            let orig_clone = cwd.clone();
            let stage_clone = sroot.clone();
            Some(std::thread::spawn(move || {
                if let Ok(notif_fd) = recv_fd_over_socket(psock.as_raw_fd()) {
                    let ack = [1u8; 1];
                    unsafe {
                        let _ = libc::write(psock.as_raw_fd(), ack.as_ptr().cast(), 1);
                    }
                    drop(psock);
                    run_cow_loop(notif_fd, orig_clone, stage_clone, state_clone, done_clone);
                }
            }))
        } else {
            None
        };

        let start = Instant::now();
        let mut cmd = Command::new(&command[0]);
        cmd.args(&command[1..]).current_dir(&cwd);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        if capture_stdio {
            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        }
        unsafe {
            cmd.pre_exec(move || {
                // Isolate child into its own process group so kill-switch terminates descendants cleanly.
                let _ = libc::setpgid(0, 0);
                let _ = apply_landlock(abi, &cfg_for_child, &ro_for_child, &rw_for_child)?;
                let maybe_notif = install_seccomp(cow_active, cfg_for_child.zero_ip_mode)?;
                if let (Some(notif_fd), Some(sock)) = (maybe_notif, child_sock_raw) {
                    send_fd_over_socket(sock, notif_fd.as_raw_fd())?;
                    // Wait for supervisor thread ack so loop is active before execve runs.
                    let mut ack = [0u8; 1];
                    let _ = libc::read(sock, ack.as_mut_ptr().cast(), 1);
                }
                Ok(())
            });
        }

        let spawn_res = cmd.spawn();
        drop(child_sock);
        let mut child = match spawn_res {
            Ok(c) => c,
            Err(e) => {
                cow_done.store(true, Ordering::SeqCst);
                if let Some(handle) = supervisor_handle {
                    let _ = handle.join();
                }
                return Err(e.into());
            }
        };
        let startup_overhead_us = start.elapsed().as_micros() as u64;

        // Wait with optional timeout or external Kill-Switch flag.
        let child_pid = child.id() as i32;
        let deadline = effective_cfg
            .timeout_secs
            .map(|s| Instant::now() + Duration::from_secs(s));
        let mut killed_by_policy = false;
        let status = loop {
            if let Some(flag) = &kill_flag
                && flag.load(Ordering::SeqCst)
            {
                killed_by_policy = true;
                unsafe {
                    let _ = libc::kill(-child_pid, libc::SIGKILL);
                }
                break child.wait()?;
            }
            if let Some(dl) = deadline
                && Instant::now() >= dl
            {
                killed_by_policy = true;
                unsafe {
                    let _ = libc::kill(-child_pid, libc::SIGKILL);
                }
                break child.wait()?;
            }
            if let Some(st) = child.try_wait()? {
                break st;
            }
            std::thread::sleep(Duration::from_millis(2));
        };

        let mut stdout_bytes = Vec::new();
        let mut stderr_bytes = Vec::new();
        if let Some(mut out) = child.stdout.take() {
            let _ = io::Read::read_to_end(&mut out, &mut stdout_bytes);
        }
        if let Some(mut err) = child.stderr.take() {
            let _ = io::Read::read_to_end(&mut err, &mut stderr_bytes);
        }
        cow_done.store(true, Ordering::SeqCst);
        if let Some(handle) = supervisor_handle {
            let _ = handle.join();
        }

        let exit_code = status.code().unwrap_or(128);
        let cow_summary = if let Some(sroot) = &staging_root {
            let guard = cow_state.lock().unwrap();
            let allow_commit = !killed_by_policy && status.success();
            let summary = finalize_cow_session(
                effective_cfg.cow_mode,
                &cwd,
                sroot,
                &guard.whiteouts,
                &guard.created_dirs,
                guard.intercepted_syscalls,
                guard.addfd_injections,
                allow_commit,
            )?;
            drop(temp_staging_guard);
            summary
        } else {
            CowSessionSummary {
                mode: CowMode::Off,
                active: false,
                staging_cleaned: true,
                ..Default::default()
            }
        };

        let uid = unsafe { libc::geteuid() };
        let report = SandlockRunReport {
            schema_version: "veil-tell-sandlock-v1".into(),
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            uid,
            unprivileged: uid != 0,
            used_bwrap: false,
            used_userns: false,
            landlock_abi: abi,
            landlock_fs_applied: abi >= 1,
            landlock_net_applied: abi >= 4,
            landlock_scope_applied: effective_cfg.enable_ipc_scope && abi >= 6,
            seccomp_static_blocked_count: static_blocked_syscalls().len(),
            seccomp_zero_ip_applied: effective_cfg.zero_ip_mode,
            seccomp_udp_raw_blocked: true,
            startup_overhead_us,
            exit_code,
            killed_by_policy,
            cow: cow_summary,
        };
        Ok((report, stdout_bytes, stderr_bytes))
    }

    /// Build a `tokio::process::Command` with Sandlock Landlock + static seccomp pre_exec
    /// for seamless integration into `veil-tell observe/restrict --backend sandlock`.
    pub fn apply_proxy_sandlock_pre_exec(
        cmd: &mut tokio::process::Command,
        cwd: &Path,
        proxy_port: u16,
        extra_rw: Vec<PathBuf>,
        extra_ro: Vec<PathBuf>,
    ) -> Result<()> {
        let abi = probe_landlock_abi();
        if abi < 4 {
            return Err(error(format!(
                "--backend sandlock requires Linux Landlock ABI >= 4 (detected v{abi})"
            )));
        }
        let mut cfg = SandlockConfig::for_cwd(cwd.canonicalize()?);
        cfg.allow_tcp_ports = vec![proxy_port];
        cfg.extra_ro_paths = extra_ro;
        cfg.extra_rw_paths = extra_rw;
        let (ro_paths, rw_paths) = build_landlock_paths(&cfg);
        unsafe {
            cmd.pre_exec(move || {
                let _ = apply_landlock(abi, &cfg, &ro_paths, &rw_paths)?;
                let _ = install_seccomp(false, cfg.zero_ip_mode)?;
                Ok(())
            });
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub use imp::{
    apply_proxy_sandlock_pre_exec, probe_landlock_abi, run_sandlock_command,
    static_blocked_syscalls,
};

#[cfg(not(target_os = "linux"))]
pub fn probe_landlock_abi() -> i32 {
    -1
}

#[cfg(not(target_os = "linux"))]
pub fn run_sandlock_command(
    _config: &SandlockConfig,
    _command: &[OsString],
    _extra_env: &[(String, String)],
    _kill_flag: Option<Arc<AtomicBool>>,
    _capture_stdio: bool,
) -> Result<(SandlockRunReport, Vec<u8>, Vec<u8>)> {
    let _ = (CowMode::Off, CowSessionSummary::default());
    Err(error(
        "sandlock backend requires Linux (Landlock + seccomp-unotify)",
    ))
}
