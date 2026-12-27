//! Linux zero-IP sandbox primitives (`C-2`, `H-2`):
//! 1. Static seccomp-BPF socket filter blocking `AF_PACKET`, `SOCK_RAW`, IP `SOCK_DGRAM`
//!    (UDP/DNS:53/QUIC:443), and in `zero_ip_mode` blocking ALL non-`AF_UNIX` sockets
//!    (`AF_INET`/`AF_INET6`/IMDS/direct remote IP).
//! 2. Static `openat2` -> `ENOSYS` trap so glibc/Rust fall back to `openat` under COW.
//! 3. `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` pinned dirfd helper for the COW
//!    supervisor so pre-existing symlinks in `orig_root` can never escape Landlock.
//! 4. Local `AfUnixTcpBridge` forwarding an `AF_UNIX` stream socket (mode `0600`) strictly
//!    to `127.0.0.1:<proxy_port>`.

#[cfg(target_os = "linux")]
mod imp {
    use std::ffi::CString;
    use std::io;
    use std::mem;
    use std::net::{SocketAddr, TcpStream};
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    /// Linux generic `SYS_openat2` (identical on x86_64 and aarch64).
    pub const SYS_OPENAT2: u32 = 437;
    /// `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` (Linux UAPI `linux/openat2.h`).
    pub const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    pub const RESOLVE_BENEATH: u64 = 0x08;
    pub const RESOLVE_STRICT_CONTAINMENT: u64 = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS;

    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }

    fn bpf_inst(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
        libc::sock_filter { code, jt, jf, k }
    }

    /// Appends seccomp-BPF instructions assuming accumulator `A` currently holds
    /// `seccomp_data.nr` (offset 0), and restores `seccomp_data.nr` into `A` on fallthrough.
    ///
    /// - Always blocks `SYS_openat2` with `ENOSYS` so libc falls back to COW-intercepted `openat`.
    /// - When `zero_ip_mode` is `true`, blocks `SYS_socket` whenever `domain != AF_UNIX`
    ///   (eliminating direct IP bypass, IMDS `169.254.169.254`/`fd00:ec2::254`, UDP/DNS/QUIC,
    ///   `SOCK_RAW`, and `AF_PACKET`).
    /// - When `zero_ip_mode` is `false`, still blocks `AF_PACKET`, `SOCK_RAW`, and IP
    ///   (`AF_INET`/`AF_INET6`) `SOCK_DGRAM` (UDP/DNS/QUIC) while preserving Landlock-filtered TCP.
    pub fn append_socket_and_openat2_rules(
        prog: &mut Vec<libc::sock_filter>,
        zero_ip_mode: bool,
        block_openat2: bool,
    ) {
        let ld_w = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
        let jeq = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
        let and_k = (libc::BPF_ALU | libc::BPF_AND | libc::BPF_K) as u16;
        let ret_k = (libc::BPF_RET | libc::BPF_K) as u16;
        let ret_eperm = libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32);
        let ret_enosys = libc::SECCOMP_RET_ERRNO | (libc::ENOSYS as u32);

        if block_openat2 {
            // If nr == SYS_openat2 -> return ENOSYS (triggers safe openat fallback).
            prog.push(bpf_inst(jeq, 0, 1, SYS_OPENAT2));
            prog.push(bpf_inst(ret_k, 0, 0, ret_enosys));
        }

        if zero_ip_mode {
            // Check if nr == SYS_socket (skip 6 instructions if not).
            prog.push(bpf_inst(jeq, 0, 6, libc::SYS_socket as u32));
            // Load args[0] high 32 bits (offset 20 on little-endian); must be 0 -> else EPERM (pc+2).
            prog.push(bpf_inst(ld_w, 0, 0, 20));
            prog.push(bpf_inst(jeq, 0, 2, 0));
            // Load args[0] low 32 bits (domain, offset 16); allow ONLY AF_UNIX.
            prog.push(bpf_inst(ld_w, 0, 0, 16));
            prog.push(bpf_inst(jeq, 1, 0, libc::AF_UNIX as u32));
            // Deny non-AF_UNIX socket creation with EPERM.
            prog.push(bpf_inst(ret_k, 0, 0, ret_eperm));
            // Restore seccomp_data.nr into accumulator A before continuing filter chain.
            prog.push(bpf_inst(ld_w, 0, 0, 0));
        } else {
            // Non-zero-IP mode: still block AF_PACKET, SOCK_RAW, and IP SOCK_DGRAM (UDP/DNS/QUIC).
            // If nr != SYS_socket, skip 13 instructions.
            prog.push(bpf_inst(jeq, 0, 13, libc::SYS_socket as u32));
            // Load domain (args[0] low 32 bits, offset 16).
            prog.push(bpf_inst(ld_w, 0, 0, 16));
            // If domain == AF_PACKET -> EPERM.
            prog.push(bpf_inst(jeq, 0, 1, libc::AF_PACKET as u32));
            prog.push(bpf_inst(ret_k, 0, 0, ret_eperm));
            // Load socket type (args[1] low 32 bits, offset 24) & mask out SOCK_NONBLOCK/CLOEXEC.
            prog.push(bpf_inst(ld_w, 0, 0, 24));
            prog.push(bpf_inst(and_k, 0, 0, 0x0f));
            // If (type & 0xf) == SOCK_RAW -> EPERM.
            prog.push(bpf_inst(jeq, 0, 1, libc::SOCK_RAW as u32));
            prog.push(bpf_inst(ret_k, 0, 0, ret_eperm));
            // If (type & 0xf) != SOCK_DGRAM -> restore nr (skip 4).
            prog.push(bpf_inst(jeq, 0, 4, libc::SOCK_DGRAM as u32));
            // Re-load domain; block AF_INET and AF_INET6 datagrams (UDP/DNS/QUIC).
            prog.push(bpf_inst(ld_w, 0, 0, 16));
            prog.push(bpf_inst(jeq, 1, 0, libc::AF_INET as u32));
            prog.push(bpf_inst(jeq, 0, 1, libc::AF_INET6 as u32));
            prog.push(bpf_inst(ret_k, 0, 0, ret_eperm));
            // Restore seccomp_data.nr into accumulator A.
            prog.push(bpf_inst(ld_w, 0, 0, 0));
        }
    }

    /// Open `dir` as a pinned `O_PATH | O_DIRECTORY | O_CLOEXEC` file descriptor.
    pub fn open_pinned_dir(dir: &Path) -> io::Result<OwnedFd> {
        let c_path = CString::new(dir.as_os_str().as_bytes())
            .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(unsafe { OwnedFd::from_raw_fd(fd) })
        }
    }

    /// Strictly open `rel` beneath pinned `root_fd` using `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`.
    /// Any symlink component or `..` escape fails with `ELOOP` / `EXDEV` in the kernel.
    pub fn openat2_strict_beneath(
        root_fd: i32,
        rel: &Path,
        flags: i32,
        mode: u32,
    ) -> io::Result<OwnedFd> {
        if rel.is_absolute() || rel.as_os_str().is_empty() {
            return Err(io::Error::from_raw_os_error(libc::EXDEV));
        }
        let c_rel = CString::new(rel.as_os_str().as_bytes())
            .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let effective_flags = (flags | libc::O_CLOEXEC) as u64;
        let needs_mode =
            (flags & libc::O_CREAT) != 0 || (flags & libc::O_TMPFILE) == libc::O_TMPFILE;
        let effective_mode = if needs_mode {
            u64::from(if mode == 0 { 0o644 } else { mode & 0o777 })
        } else {
            0
        };
        let how = OpenHow {
            flags: effective_flags,
            mode: effective_mode,
            resolve: RESOLVE_STRICT_CONTAINMENT,
        };
        let fd = unsafe {
            libc::syscall(
                libc::c_long::from(SYS_OPENAT2),
                root_fd,
                c_rel.as_ptr(),
                &how as *const OpenHow,
                mem::size_of::<OpenHow>(),
            )
        };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
        }
    }

    /// Returns true if `rel` targets `.git/hooks` (protected against write/modify/rename).
    pub fn is_protected_git_hooks_rel(rel: &Path) -> bool {
        let mut comps = rel.components().filter_map(|c| match c {
            std::path::Component::Normal(s) => s.to_str(),
            _ => None,
        });
        matches!((comps.next(), comps.next()), (Some(".git"), Some("hooks")))
    }

    /// Local `AF_UNIX` -> `127.0.0.1:<proxy_port>` stream bridge for zero-IP Sandlock children.
    pub struct AfUnixTcpBridge {
        socket_path: PathBuf,
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
        _dir_guard: Option<tempfile::TempDir>,
    }

    impl AfUnixTcpBridge {
        pub fn start(target_loopback_port: u16) -> io::Result<Self> {
            let dir = tempfile::Builder::new()
                .prefix("veil-sandlock-uds-")
                .tempdir()?;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
            let socket_path = dir.path().join("proxy.sock");
            let listener = UnixListener::bind(&socket_path)?;
            std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;
            listener.set_nonblocking(true)?;

            let stop = Arc::new(AtomicBool::new(false));
            let stop_clone = stop.clone();
            let target = SocketAddr::from(([127, 0, 0, 1], target_loopback_port));

            let handle = thread::spawn(move || {
                while !stop_clone.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((unix_stream, _)) => {
                            thread::spawn(move || {
                                let _ = forward_unix_to_tcp(unix_stream, target);
                            });
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            });

            Ok(Self {
                socket_path,
                stop,
                handle: Some(handle),
                _dir_guard: Some(dir),
            })
        }

        pub fn socket_path(&self) -> &Path {
            &self.socket_path
        }
    }

    impl Drop for AfUnixTcpBridge {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    fn forward_unix_to_tcp(mut unix_stream: UnixStream, target: SocketAddr) -> io::Result<()> {
        let mut tcp_stream = TcpStream::connect_timeout(&target, Duration::from_secs(5))?;
        let mut unix_reader = unix_stream.try_clone()?;
        let mut tcp_writer = tcp_stream.try_clone()?;
        let t = thread::spawn(move || {
            let _ = io::copy(&mut unix_reader, &mut tcp_writer);
            let _ = tcp_writer.shutdown(std::net::Shutdown::Write);
        });
        let _ = io::copy(&mut tcp_stream, &mut unix_stream);
        let _ = unix_stream.shutdown(std::net::Shutdown::Write);
        let _ = t.join();
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub use imp::{
    AfUnixTcpBridge, RESOLVE_BENEATH, RESOLVE_NO_SYMLINKS, RESOLVE_STRICT_CONTAINMENT, SYS_OPENAT2,
    append_socket_and_openat2_rules, is_protected_git_hooks_rel, open_pinned_dir,
    openat2_strict_beneath,
};
