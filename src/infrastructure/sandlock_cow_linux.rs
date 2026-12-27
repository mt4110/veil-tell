//! Linux `seccomp-unotify` + `SECCOMP_IOCTL_NOTIF_ADDFD` COW supervisor loop.

use super::*;
use crate::infrastructure::sandlock_net_linux::{
    is_protected_git_hooks_rel, open_pinned_dir, openat2_strict_beneath,
};
use std::ffi::CString;
use std::io::{Read, Write};
use std::mem;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::sync::{Arc, Mutex};

/// Linux UAPI `struct seccomp_notif_addfd` (kernel >= 5.9, SEND flag >= 5.14).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct SeccompNotifAddfd {
    id: u64,
    flags: u32,
    srcfd: u32,
    newfd: u32,
    newfd_flags: u32,
}

const SECCOMP_ADDFD_FLAG_SEND: u32 = 1 << 1;
// _IOW('!', 3, struct seccomp_notif_addfd) == (1<<30) | (24<<16) | ('!'<<8) | 3
const SECCOMP_IOCTL_NOTIF_ADDFD: libc::Ioctl = 0x4018_2103u32 as libc::Ioctl;

#[derive(Default)]
pub struct CowState {
    pub whiteouts: BTreeSet<PathBuf>,
    pub created_dirs: BTreeSet<PathBuf>,
    pub intercepted_syscalls: u64,
    pub addfd_injections: u64,
}

pub type SharedCowState = Arc<Mutex<CowState>>;

fn read_remote_cstr(pid: u32, addr: u64) -> io::Result<PathBuf> {
    if addr == 0 {
        return Err(io::Error::from_raw_os_error(libc::EFAULT));
    }
    let mut buf = vec![0u8; 4096];
    let mut collected = Vec::new();
    let mut offset = 0usize;
    while offset < 4096 {
        let chunk = (4096 - offset).min(256);
        let local = libc::iovec {
            iov_base: buf[offset..offset + chunk].as_mut_ptr().cast(),
            iov_len: chunk,
        };
        let remote = libc::iovec {
            iov_base: (addr as usize + offset) as *mut libc::c_void,
            iov_len: chunk,
        };
        let n = unsafe { libc::process_vm_readv(pid as i32, &local, 1, &remote, 1, 0) };
        if n <= 0 {
            if collected.is_empty() {
                return Err(io::Error::last_os_error());
            }
            break;
        }
        let slice = &buf[offset..offset + n as usize];
        if let Some(pos) = slice.iter().position(|&b| b == 0) {
            collected.extend_from_slice(&slice[..pos]);
            return Ok(PathBuf::from(std::ffi::OsStr::from_bytes(&collected)));
        }
        collected.extend_from_slice(slice);
        offset += n as usize;
    }
    Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG))
}

fn resolve_dirfd(pid: u32, dirfd: i32, raw_path: &Path) -> io::Result<PathBuf> {
    if raw_path.is_absolute() {
        return Ok(normalize_lexical(raw_path));
    }
    let base = if dirfd == libc::AT_FDCWD {
        fs::read_link(format!("/proc/{pid}/cwd"))?
    } else {
        fs::read_link(format!("/proc/{pid}/fd/{dirfd}"))?
    };
    Ok(normalize_lexical(&base.join(raw_path)))
}

fn strip_within_root(resolved: &Path, root: &Path) -> Option<PathBuf> {
    if resolved == root {
        return Some(PathBuf::new());
    }
    resolved.strip_prefix(root).ok().map(Path::to_path_buf)
}

fn copy_orig_to_staging_strict(
    orig_fd: i32,
    staging_fd: i32,
    staging_root: &Path,
    rel: &Path,
) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let staged = staging_root.join(rel);
    if let Some(parent) = staged.parent() {
        fs::create_dir_all(parent)?;
    }
    // Open source nonblocking + RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS so neither pre-existing
    // symlinks nor special files (FIFOs) can escape Landlock or block the supervisor thread.
    let src_fd = openat2_strict_beneath(orig_fd, rel, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
    let mut src_file = std::fs::File::from(src_fd);
    let src_meta = src_file.metadata()?;
    if !src_meta.is_file() {
        return Err(io::Error::from_raw_os_error(libc::EPERM));
    }
    let src_mode = src_meta.mode() & 0o777;
    let dst_fd = openat2_strict_beneath(
        staging_fd,
        rel,
        libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
        src_mode,
    )?;
    let mut dst_file = std::fs::File::from(dst_fd);
    let _ = dst_file.set_permissions(fs::Permissions::from_mode(src_mode));
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = src_file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        dst_file.write_all(&buf[..n])?;
    }
    Ok(())
}

fn ensure_cow_copied(
    orig_fd: i32,
    staging_fd: i32,
    orig_root: &Path,
    staging_root: &Path,
    rel: &Path,
) -> io::Result<PathBuf> {
    let staged = staging_root.join(rel);
    if !staged.exists() && orig_root.join(rel).exists() {
        copy_orig_to_staging_strict(orig_fd, staging_fd, staging_root, rel)?;
    }
    Ok(staged)
}

fn send_resp(fd: i32, id: u64, val: i64, error: i32, cont: bool) {
    let mut resp = libc::seccomp_notif_resp {
        id,
        val,
        error,
        flags: if cont {
            libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32
        } else {
            0
        },
    };
    unsafe {
        let _ = libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_SEND, &mut resp);
    }
}

fn send_addfd(fd: i32, id: u64, local_fd: i32, cloexec: bool) -> bool {
    let mut req = SeccompNotifAddfd {
        id,
        flags: SECCOMP_ADDFD_FLAG_SEND,
        srcfd: local_fd as u32,
        newfd: 0,
        newfd_flags: if cloexec { libc::O_CLOEXEC as u32 } else { 0 },
    };
    let rc = unsafe { libc::ioctl(fd, SECCOMP_IOCTL_NOTIF_ADDFD, &mut req) };
    rc >= 0
}

#[allow(clippy::too_many_arguments)]
fn handle_openat(
    notify_fd: i32,
    notif: &libc::seccomp_notif,
    dirfd: i32,
    path_ptr: u64,
    flags: i32,
    mode: u32,
    orig_fd: i32,
    staging_fd: i32,
    orig_root: &Path,
    staging_root: &Path,
    state: &SharedCowState,
) {
    let Ok(raw_path) = read_remote_cstr(notif.pid, path_ptr) else {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    };
    let Ok(resolved) = resolve_dirfd(notif.pid, dirfd, &raw_path) else {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    };
    let Some(rel) = strip_within_root(&resolved, orig_root) else {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    };
    if rel.as_os_str().is_empty() {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    }

    let accmode = flags & libc::O_ACCMODE;
    let wants_write = accmode == libc::O_WRONLY
        || accmode == libc::O_RDWR
        || (flags & (libc::O_CREAT | libc::O_TRUNC | libc::O_APPEND)) != 0;

    let mut guard = state.lock().unwrap();
    guard.intercepted_syscalls += 1;

    if wants_write && is_protected_git_hooks_rel(&rel) {
        drop(guard);
        send_resp(notify_fd, notif.id, 0, -libc::EACCES, false);
        return;
    }

    if !wants_write {
        if guard.whiteouts.contains(&rel) {
            drop(guard);
            send_resp(notify_fd, notif.id, 0, -libc::ENOENT, false);
            return;
        }
        let staged = staging_root.join(&rel);
        if !staged.exists() {
            // Check orig_root strictly with RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS so a
            // symlink pointing outside `orig_root` is rejected instead of falling through.
            drop(guard);
            if let Err(err) = openat2_strict_beneath(orig_fd, &rel, libc::O_PATH, 0) {
                let code = err.raw_os_error().unwrap_or(libc::ELOOP);
                if matches!(code, libc::ELOOP | libc::EXDEV) {
                    send_resp(notify_fd, notif.id, 0, -code, false);
                    return;
                }
            }
            send_resp(notify_fd, notif.id, 0, 0, true);
            return;
        }
        drop(guard);
        open_and_inject_strict(notify_fd, notif.id, staging_fd, &rel, flags, mode, state);
        return;
    }

    let was_deleted = guard.whiteouts.remove(&rel);
    let staged = staging_root.join(&rel);
    if let Some(parent) = staged.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if !staged.exists() && !was_deleted && (flags & libc::O_TRUNC) == 0 {
        let orig = orig_root.join(&rel);
        if orig.symlink_metadata().is_ok()
            && let Err(err) = copy_orig_to_staging_strict(orig_fd, staging_fd, staging_root, &rel)
        {
            drop(guard);
            let code = err.raw_os_error().unwrap_or(libc::ELOOP);
            send_resp(notify_fd, notif.id, 0, -code, false);
            return;
        }
    }
    drop(guard);
    open_and_inject_strict(notify_fd, notif.id, staging_fd, &rel, flags, mode, state);
}

fn open_and_inject_strict(
    notify_fd: i32,
    notif_id: u64,
    staging_fd: i32,
    rel: &Path,
    flags: i32,
    mode: u32,
    state: &SharedCowState,
) {
    let local_fd = match openat2_strict_beneath(staging_fd, rel, flags, mode) {
        Ok(fd) => fd,
        Err(err) => {
            let code = err.raw_os_error().unwrap_or(libc::EIO);
            send_resp(notify_fd, notif_id, 0, -code, false);
            return;
        }
    };
    let cloexec = (flags & libc::O_CLOEXEC) != 0;
    let injected = send_addfd(notify_fd, notif_id, local_fd.as_raw_fd(), cloexec);
    drop(local_fd);
    if injected {
        state.lock().unwrap().addfd_injections += 1;
    } else {
        send_resp(notify_fd, notif_id, 0, -libc::EIO, false);
    }
}

fn handle_unlinkat(
    notify_fd: i32,
    notif: &libc::seccomp_notif,
    dirfd: i32,
    path_ptr: u64,
    orig_root: &Path,
    staging_root: &Path,
    state: &SharedCowState,
) {
    let Ok(raw_path) = read_remote_cstr(notif.pid, path_ptr) else {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    };
    let Ok(resolved) = resolve_dirfd(notif.pid, dirfd, &raw_path) else {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    };
    let Some(rel) = strip_within_root(&resolved, orig_root) else {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    };
    let mut guard = state.lock().unwrap();
    guard.intercepted_syscalls += 1;
    let staged = staging_root.join(&rel);
    let existed_staged = staged.exists();
    let existed_orig = orig_root.join(&rel).exists() && !guard.whiteouts.contains(&rel);
    if !existed_staged && !existed_orig {
        drop(guard);
        send_resp(notify_fd, notif.id, 0, -libc::ENOENT, false);
        return;
    }
    if existed_staged {
        if staged.is_dir() {
            let _ = fs::remove_dir_all(&staged);
        } else {
            let _ = fs::remove_file(&staged);
        }
    }
    if orig_root.join(&rel).exists() {
        guard.whiteouts.insert(rel.clone());
    }
    guard.created_dirs.remove(&rel);
    drop(guard);
    send_resp(notify_fd, notif.id, 0, 0, false);
}

fn handle_mkdirat(
    notify_fd: i32,
    notif: &libc::seccomp_notif,
    dirfd: i32,
    path_ptr: u64,
    orig_root: &Path,
    staging_root: &Path,
    state: &SharedCowState,
) {
    let Ok(raw_path) = read_remote_cstr(notif.pid, path_ptr) else {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    };
    let Ok(resolved) = resolve_dirfd(notif.pid, dirfd, &raw_path) else {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    };
    let Some(rel) = strip_within_root(&resolved, orig_root) else {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    };
    let mut guard = state.lock().unwrap();
    guard.intercepted_syscalls += 1;
    let staged = staging_root.join(&rel);
    if let Err(err) = fs::create_dir_all(&staged) {
        drop(guard);
        send_resp(
            notify_fd,
            notif.id,
            0,
            -err.raw_os_error().unwrap_or(libc::EIO),
            false,
        );
        return;
    }
    guard.whiteouts.remove(&rel);
    guard.created_dirs.insert(rel);
    drop(guard);
    send_resp(notify_fd, notif.id, 0, 0, false);
}

#[allow(clippy::too_many_arguments)]
fn handle_renameat(
    notify_fd: i32,
    notif: &libc::seccomp_notif,
    old_dirfd: i32,
    old_ptr: u64,
    new_dirfd: i32,
    new_ptr: u64,
    orig_fd: i32,
    staging_fd: i32,
    orig_root: &Path,
    staging_root: &Path,
    state: &SharedCowState,
) {
    let (Ok(old_raw), Ok(new_raw)) = (
        read_remote_cstr(notif.pid, old_ptr),
        read_remote_cstr(notif.pid, new_ptr),
    ) else {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    };
    let (Ok(old_res), Ok(new_res)) = (
        resolve_dirfd(notif.pid, old_dirfd, &old_raw),
        resolve_dirfd(notif.pid, new_dirfd, &new_raw),
    ) else {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    };
    let old_rel = strip_within_root(&old_res, orig_root);
    let new_rel = strip_within_root(&new_res, orig_root);
    let (Some(old_rel), Some(new_rel)) = (old_rel, new_rel) else {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    };
    if is_protected_git_hooks_rel(&old_rel) || is_protected_git_hooks_rel(&new_rel) {
        send_resp(notify_fd, notif.id, 0, -libc::EACCES, false);
        return;
    }
    let mut guard = state.lock().unwrap();
    guard.intercepted_syscalls += 1;
    let Ok(src_staged) = ensure_cow_copied(orig_fd, staging_fd, orig_root, staging_root, &old_rel)
    else {
        drop(guard);
        send_resp(notify_fd, notif.id, 0, -libc::ELOOP, false);
        return;
    };
    if !src_staged.exists() {
        drop(guard);
        send_resp(notify_fd, notif.id, 0, -libc::ENOENT, false);
        return;
    }
    let dst_staged = staging_root.join(&new_rel);
    if let Some(parent) = dst_staged.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Err(err) = fs::rename(&src_staged, &dst_staged) {
        drop(guard);
        send_resp(
            notify_fd,
            notif.id,
            0,
            -err.raw_os_error().unwrap_or(libc::EIO),
            false,
        );
        return;
    }
    if orig_root.join(&old_rel).exists() {
        guard.whiteouts.insert(old_rel);
    }
    guard.whiteouts.remove(&new_rel);
    drop(guard);
    send_resp(notify_fd, notif.id, 0, 0, false);
}

fn write_remote_bytes(pid: u32, addr: u64, bytes: &[u8]) -> io::Result<()> {
    if addr == 0 {
        return Err(io::Error::from_raw_os_error(libc::EFAULT));
    }
    let local = libc::iovec {
        iov_base: bytes.as_ptr() as *mut libc::c_void,
        iov_len: bytes.len(),
    };
    let remote = libc::iovec {
        iov_base: addr as usize as *mut libc::c_void,
        iov_len: bytes.len(),
    };
    let n = unsafe { libc::process_vm_writev(pid as i32, &local, 1, &remote, 1, 0) };
    if n == bytes.len() as isize {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_fstatat(
    notify_fd: i32,
    notif: &libc::seccomp_notif,
    dirfd: i32,
    path_ptr: u64,
    statbuf_ptr: u64,
    flags: i32,
    orig_root: &Path,
    staging_root: &Path,
    state: &SharedCowState,
) {
    let Ok(raw_path) = read_remote_cstr(notif.pid, path_ptr) else {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    };
    if raw_path.as_os_str().is_empty() {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    }
    let Ok(resolved) = resolve_dirfd(notif.pid, dirfd, &raw_path) else {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    };
    let Some(rel) = strip_within_root(&resolved, orig_root) else {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    };
    if rel.as_os_str().is_empty() {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    }
    let guard = state.lock().unwrap();
    if guard.whiteouts.contains(&rel) {
        drop(guard);
        send_resp(notify_fd, notif.id, 0, -libc::ENOENT, false);
        return;
    }
    drop(guard);
    let staged = staging_root.join(&rel);
    if !staged.exists() {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    }
    let Ok(c_path) = CString::new(staged.as_os_str().as_bytes()) else {
        send_resp(notify_fd, notif.id, 0, -libc::EINVAL, false);
        return;
    };
    let mut st: libc::stat = unsafe { mem::zeroed() };
    let rc = unsafe { libc::fstatat(libc::AT_FDCWD, c_path.as_ptr(), &mut st, flags) };
    if rc < 0 {
        let err = io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::ENOENT);
        send_resp(notify_fd, notif.id, 0, -err, false);
        return;
    }
    let bytes = unsafe {
        std::slice::from_raw_parts(
            (&st as *const libc::stat).cast::<u8>(),
            mem::size_of::<libc::stat>(),
        )
    };
    if write_remote_bytes(notif.pid, statbuf_ptr, bytes).is_ok() {
        send_resp(notify_fd, notif.id, 0, 0, false);
    } else {
        send_resp(notify_fd, notif.id, 0, -libc::EFAULT, false);
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_statx(
    notify_fd: i32,
    notif: &libc::seccomp_notif,
    dirfd: i32,
    path_ptr: u64,
    flags: i32,
    mask: u32,
    statxbuf_ptr: u64,
    orig_root: &Path,
    staging_root: &Path,
    state: &SharedCowState,
) {
    let Ok(raw_path) = read_remote_cstr(notif.pid, path_ptr) else {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    };
    if raw_path.as_os_str().is_empty() {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    }
    let Ok(resolved) = resolve_dirfd(notif.pid, dirfd, &raw_path) else {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    };
    let Some(rel) = strip_within_root(&resolved, orig_root) else {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    };
    if rel.as_os_str().is_empty() {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    }
    let guard = state.lock().unwrap();
    if guard.whiteouts.contains(&rel) {
        drop(guard);
        send_resp(notify_fd, notif.id, 0, -libc::ENOENT, false);
        return;
    }
    drop(guard);
    let staged = staging_root.join(&rel);
    if !staged.exists() {
        send_resp(notify_fd, notif.id, 0, 0, true);
        return;
    }
    let Ok(c_path) = CString::new(staged.as_os_str().as_bytes()) else {
        send_resp(notify_fd, notif.id, 0, -libc::EINVAL, false);
        return;
    };
    let mut stx: libc::statx = unsafe { mem::zeroed() };
    let rc = unsafe { libc::statx(libc::AT_FDCWD, c_path.as_ptr(), flags, mask, &mut stx) };
    if rc < 0 {
        let err = io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::ENOENT);
        send_resp(notify_fd, notif.id, 0, -err, false);
        return;
    }
    let bytes = unsafe {
        std::slice::from_raw_parts(
            (&stx as *const libc::statx).cast::<u8>(),
            mem::size_of::<libc::statx>(),
        )
    };
    if write_remote_bytes(notif.pid, statxbuf_ptr, bytes).is_ok() {
        send_resp(notify_fd, notif.id, 0, 0, false);
    } else {
        send_resp(notify_fd, notif.id, 0, -libc::EFAULT, false);
    }
}

/// Run the `seccomp-unotify` event loop until the child exits and closes its filter fd.
pub fn run_cow_loop(
    notify_fd: OwnedFd,
    orig_root: PathBuf,
    staging_root: PathBuf,
    state: SharedCowState,
    done_flag: Arc<std::sync::atomic::AtomicBool>,
) {
    let Ok(orig_dir_fd) = open_pinned_dir(&orig_root) else {
        return;
    };
    let Ok(staging_dir_fd) = open_pinned_dir(&staging_root) else {
        return;
    };
    let orig_fd = orig_dir_fd.as_raw_fd();
    let staging_fd = staging_dir_fd.as_raw_fd();
    let fd = notify_fd.as_raw_fd();
    loop {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let prc = unsafe { libc::poll(&mut pfd, 1, 50) };
        if prc == 0 {
            if done_flag.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            continue;
        }
        if prc < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        if (pfd.revents & libc::POLLIN) == 0 {
            if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
                || done_flag.load(std::sync::atomic::Ordering::SeqCst)
            {
                break;
            }
            continue;
        }
        let mut notif: libc::seccomp_notif = unsafe { mem::zeroed() };
        let rc = unsafe { libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_RECV, &mut notif) };
        if rc < 0 {
            let err = io::Error::last_os_error().raw_os_error();
            if matches!(err, Some(libc::EINTR | libc::ENOENT)) {
                continue;
            }
            break;
        }
        if unsafe { libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_ID_VALID, &notif.id) } < 0 {
            continue;
        }
        let nr = notif.data.nr as libc::c_long;
        let args = notif.data.args;
        if nr == libc::SYS_openat {
            handle_openat(
                fd,
                &notif,
                args[0] as i32,
                args[1],
                args[2] as i32,
                args[3] as u32,
                orig_fd,
                staging_fd,
                &orig_root,
                &staging_root,
                &state,
            );
        } else if nr == libc::SYS_unlinkat {
            handle_unlinkat(
                fd,
                &notif,
                args[0] as i32,
                args[1],
                &orig_root,
                &staging_root,
                &state,
            );
        } else if nr == libc::SYS_mkdirat {
            handle_mkdirat(
                fd,
                &notif,
                args[0] as i32,
                args[1],
                &orig_root,
                &staging_root,
                &state,
            );
        } else if nr == libc::SYS_renameat2 || nr == libc::SYS_renameat {
            handle_renameat(
                fd,
                &notif,
                args[0] as i32,
                args[1],
                args[2] as i32,
                args[3],
                orig_fd,
                staging_fd,
                &orig_root,
                &staging_root,
                &state,
            );
        } else if nr == libc::SYS_newfstatat {
            handle_fstatat(
                fd,
                &notif,
                args[0] as i32,
                args[1],
                args[2],
                args[3] as i32,
                &orig_root,
                &staging_root,
                &state,
            );
        } else if nr == libc::SYS_statx {
            handle_statx(
                fd,
                &notif,
                args[0] as i32,
                args[1],
                args[2] as i32,
                args[3] as u32,
                args[4],
                &orig_root,
                &staging_root,
                &state,
            );
        } else {
            #[cfg(target_arch = "x86_64")]
            {
                if nr == libc::SYS_open {
                    handle_openat(
                        fd,
                        &notif,
                        libc::AT_FDCWD,
                        args[0],
                        args[1] as i32,
                        args[2] as u32,
                        orig_fd,
                        staging_fd,
                        &orig_root,
                        &staging_root,
                        &state,
                    );
                    continue;
                } else if nr == libc::SYS_creat {
                    handle_openat(
                        fd,
                        &notif,
                        libc::AT_FDCWD,
                        args[0],
                        libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC,
                        args[1] as u32,
                        orig_fd,
                        staging_fd,
                        &orig_root,
                        &staging_root,
                        &state,
                    );
                    continue;
                } else if nr == libc::SYS_unlink {
                    handle_unlinkat(
                        fd,
                        &notif,
                        libc::AT_FDCWD,
                        args[0],
                        &orig_root,
                        &staging_root,
                        &state,
                    );
                    continue;
                } else if nr == libc::SYS_mkdir {
                    handle_mkdirat(
                        fd,
                        &notif,
                        libc::AT_FDCWD,
                        args[0],
                        &orig_root,
                        &staging_root,
                        &state,
                    );
                    continue;
                } else if nr == libc::SYS_rename {
                    handle_renameat(
                        fd,
                        &notif,
                        libc::AT_FDCWD,
                        args[0],
                        libc::AT_FDCWD,
                        args[1],
                        orig_fd,
                        staging_fd,
                        &orig_root,
                        &staging_root,
                        &state,
                    );
                    continue;
                } else if nr == libc::SYS_stat || nr == libc::SYS_lstat {
                    let f = if nr == libc::SYS_lstat {
                        libc::AT_SYMLINK_NOFOLLOW
                    } else {
                        0
                    };
                    handle_fstatat(
                        fd,
                        &notif,
                        libc::AT_FDCWD,
                        args[0],
                        args[1],
                        f,
                        &orig_root,
                        &staging_root,
                        &state,
                    );
                    continue;
                }
            }
            send_resp(fd, notif.id, 0, 0, true);
        }
    }
}
