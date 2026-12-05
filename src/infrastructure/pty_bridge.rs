//! PTY bridge allowing isolated TUI agents to use a private controlling TTY
//! while preventing TIOCSTI injection against the host terminal.

use crate::Result;
use std::fs::File;
use std::io::{self, IsTerminal};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};
use tokio::signal::unix::{SignalKind, signal};
use tokio::task::JoinHandle as TokioHandle;

struct RawTermiosGuard {
    fd: RawFd,
    saved: libc::termios,
}

impl RawTermiosGuard {
    fn enter(fd: RawFd) -> io::Result<Self> {
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut saved) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut raw = saved;
        unsafe { libc::cfmakeraw(&mut raw) };
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd, saved })
    }
}

impl Drop for RawTermiosGuard {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.saved);
        }
    }
}

pub struct PtyBridge {
    master: File,
    slave: OwnedFd,
    guard: RawTermiosGuard,
}

pub struct PtyRelayHandle {
    stop: Arc<AtomicBool>,
    in_thread: Option<JoinHandle<()>>,
    out_thread: Option<JoinHandle<()>>,
    winch_task: TokioHandle<()>,
    _guard: RawTermiosGuard,
    _master_keepalive: File,
}

impl PtyBridge {
    /// Creates a new PTY bridge only if stdin is attached to a real terminal.
    pub fn prepare_if_tty() -> Result<Option<Self>> {
        if !std::io::stdin().is_terminal() {
            return Ok(None);
        }
        let host_fd = libc::STDIN_FILENO;
        let guard = RawTermiosGuard::enter(host_fd)?;
        let (master, slave) = open_pty_pair()?;
        sync_winsize(host_fd, master.as_raw_fd());
        Ok(Some(Self {
            master,
            slave,
            guard,
        }))
    }

    pub fn slave_fd(&self) -> &OwnedFd {
        &self.slave
    }

    pub fn start_relay(self) -> io::Result<PtyRelayHandle> {
        let stop = Arc::new(AtomicBool::new(false));
        let master_keepalive = self.master.try_clone()?;
        let master_in = self.master.try_clone()?;
        let master_out = self.master.try_clone()?;
        let master_winch = self.master.as_raw_fd();
        drop(self.slave);

        let stop_in = Arc::clone(&stop);
        let in_thread = thread::Builder::new()
            .name("veil-pty-in".into())
            .spawn(move || relay_stdin_to_master(master_in, stop_in))?;

        let stop_out = Arc::clone(&stop);
        let out_thread = thread::Builder::new()
            .name("veil-pty-out".into())
            .spawn(move || relay_master_to_stdout(master_out, stop_out))?;

        let stop_winch = Arc::clone(&stop);
        let winch_task = tokio::spawn(async move {
            let Ok(mut sig) = signal(SignalKind::window_change()) else {
                return;
            };
            while !stop_winch.load(Ordering::Relaxed) && sig.recv().await.is_some() {
                sync_winsize(libc::STDIN_FILENO, master_winch);
            }
        });

        Ok(PtyRelayHandle {
            stop,
            in_thread: Some(in_thread),
            out_thread: Some(out_thread),
            winch_task,
            _guard: self.guard,
            _master_keepalive: master_keepalive,
        })
    }
}

impl PtyRelayHandle {
    pub fn finish(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.winch_task.abort();
        if let Some(h) = self.in_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.out_thread.take() {
            let _ = h.join();
        }
    }
}

fn open_pty_pair() -> io::Result<(File, OwnedFd)> {
    unsafe {
        let master_fd = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        if master_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let master = File::from_raw_fd(master_fd);
        if libc::grantpt(master_fd) != 0 || libc::unlockpt(master_fd) != 0 {
            return Err(io::Error::last_os_error());
        }
        let name_ptr = libc::ptsname(master_fd);
        if name_ptr.is_null() {
            return Err(io::Error::last_os_error());
        }
        let slave_fd = libc::open(name_ptr, libc::O_RDWR | libc::O_NOCTTY);
        if slave_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let _ = libc::fcntl(master_fd, libc::F_SETFD, libc::FD_CLOEXEC);
        let _ = libc::fcntl(slave_fd, libc::F_SETFD, libc::FD_CLOEXEC);
        Ok((master, OwnedFd::from_raw_fd(slave_fd)))
    }
}

fn sync_winsize(from_fd: RawFd, to_fd: RawFd) {
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        if libc::ioctl(from_fd, libc::TIOCGWINSZ, &mut ws) == 0 {
            libc::ioctl(to_fd, libc::TIOCSWINSZ, &ws);
        }
    }
}

fn relay_stdin_to_master(mut master: File, stop: Arc<AtomicBool>) {
    use std::io::Write;
    let mut buf = [0u8; 4096];
    let mut pfd = libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: libc::POLLIN,
        revents: 0,
    };
    while !stop.load(Ordering::Relaxed) {
        let ready = unsafe { libc::poll(&mut pfd, 1, 50) };
        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if ready == 0 {
            continue;
        }
        let n = unsafe { libc::read(libc::STDIN_FILENO, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            break;
        }
        if master.write_all(&buf[..n as usize]).is_err() {
            break;
        }
    }
}

fn relay_master_to_stdout(mut master: File, stop: Arc<AtomicBool>) {
    use std::io::Read;
    let mut buf = [0u8; 4096];
    let mut pfd = libc::pollfd {
        fd: master.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    while !stop.load(Ordering::Relaxed) {
        let ready = unsafe { libc::poll(&mut pfd, 1, 50) };
        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if ready == 0 {
            continue;
        }
        match master.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let mut written = 0;
                while written < n {
                    let w = unsafe {
                        libc::write(
                            libc::STDOUT_FILENO,
                            buf[written..n].as_ptr().cast(),
                            n - written,
                        )
                    };
                    if w <= 0 {
                        return;
                    }
                    written += w as usize;
                }
            }
        }
    }
}

/// Configures stdin/stdout/stderr of a spawned child to use the given PTY slave FD.
pub fn attach_pty_slave(command: &mut tokio::process::Command, slave: &OwnedFd) -> io::Result<()> {
    use std::process::Stdio;
    let in_fd = slave.try_clone()?;
    let out_fd = slave.try_clone()?;
    let err_fd = slave.try_clone()?;
    command
        .stdin(Stdio::from(in_fd))
        .stdout(Stdio::from(out_fd))
        .stderr(Stdio::from(err_fd));
    Ok(())
}

/// Starts a new session and acquires FD 0 (the PTY slave) as controlling TTY.
///
/// # Safety
/// Must only be invoked inside a `Command::pre_exec` hook between `fork` and `exec`,
/// where FD 0 refers to an open PTY slave descriptor.
pub unsafe fn make_controlling_tty() -> io::Result<()> {
    unsafe {
        if libc::setsid() < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY as _, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
