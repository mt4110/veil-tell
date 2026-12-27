//! Linux `seccomp-unotify` + `SECCOMP_IOCTL_NOTIF_ADDFD` Copy-on-Write workspace supervisor
//! (`L-02`, `INV-10.2`).
//!
//! Hard read/network/IPC/syscall security boundaries are enforced in-kernel by Landlock +
//! static seccomp-BPF (`cwd` is mounted read-only in Landlock while COW is active).
//! This supervisor transparently redirects workspace mutations into an isolated staging tree
//! without requiring root, `bwrap`, or unprivileged user/mount namespaces.

use crate::domain::sandlock_policy::{CowChangeEntry, CowChangeKind, CowMode, CowSessionSummary};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

/// Pure helper: compute deterministic SHA-256 hex digest of a file.
pub fn sha256_file_hex(path: &Path) -> io::Result<String> {
    let bytes = fs::read(path)?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

/// Pure helper: snapshot every regular file under `root` as `rel_path -> sha256_hex`.
pub fn snapshot_tree_sha256(root: &Path) -> io::Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    collect_hashes(root, root, &mut out)?;
    Ok(out)
}

fn collect_hashes(
    base: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, String>,
) -> io::Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            collect_hashes(base, &path, out)?;
        } else if ft.is_file() {
            let rel = path
                .strip_prefix(base)
                .map_err(io::Error::other)?
                .to_string_lossy()
                .into_owned();
            out.insert(rel, sha256_file_hex(&path)?);
        }
    }
    Ok(())
}

/// Normalize a path lexically without requiring the final component to exist on disk.
pub fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

/// Compute the deterministic COW change list comparing `orig_root`, `staging_root`, and `whiteouts`.
pub fn compute_cow_changes(
    orig_root: &Path,
    staging_root: &Path,
    whiteouts: &BTreeSet<PathBuf>,
    created_dirs: &BTreeSet<PathBuf>,
) -> io::Result<Vec<CowChangeEntry>> {
    let mut entries = Vec::new();
    let mut staged_files = Vec::new();
    collect_staged_files(staging_root, staging_root, &mut staged_files)?;
    staged_files.sort();

    for rel in staged_files {
        let staged = staging_root.join(&rel);
        let orig = orig_root.join(&rel);
        let kind = if orig.exists() {
            CowChangeKind::Modified
        } else {
            CowChangeKind::Created
        };
        entries.push(CowChangeEntry {
            rel_path: rel.to_string_lossy().into_owned(),
            kind,
            sha256: Some(sha256_file_hex(&staged)?),
        });
    }

    for rel in created_dirs {
        let orig = orig_root.join(rel);
        if !orig.exists() && !whiteouts.contains(rel) {
            entries.push(CowChangeEntry {
                rel_path: rel.to_string_lossy().into_owned(),
                kind: CowChangeKind::DirCreated,
                sha256: None,
            });
        }
    }

    for rel in whiteouts {
        if orig_root.join(rel).exists() && !staging_root.join(rel).exists() {
            entries.push(CowChangeEntry {
                rel_path: rel.to_string_lossy().into_owned(),
                kind: CowChangeKind::Deleted,
                sha256: None,
            });
        }
    }

    entries.sort();
    Ok(entries)
}

fn collect_staged_files(base: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            collect_staged_files(base, &path, out)?;
        } else if ft.is_file() {
            let rel = path.strip_prefix(base).map_err(io::Error::other)?;
            out.push(rel.to_path_buf());
        }
    }
    Ok(())
}

/// Apply staged COW changes to `orig_root` when `CowMode::Commit` is selected and exit is clean.
pub fn commit_cow_changes(
    orig_root: &Path,
    staging_root: &Path,
    whiteouts: &BTreeSet<PathBuf>,
    created_dirs: &BTreeSet<PathBuf>,
) -> io::Result<()> {
    for rel in created_dirs {
        if !whiteouts.contains(rel) {
            fs::create_dir_all(orig_root.join(rel))?;
        }
    }
    let mut staged_files = Vec::new();
    collect_staged_files(staging_root, staging_root, &mut staged_files)?;
    staged_files.sort();
    for rel in staged_files {
        let src = staging_root.join(&rel);
        let dst = orig_root.join(&rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = dst.with_extension("veil_cow_tmp");
        fs::copy(&src, &tmp)?;
        fs::rename(&tmp, &dst)?;
    }
    for rel in whiteouts {
        let target = orig_root.join(rel);
        if !staging_root.join(rel).exists() && target.exists() {
            if target.is_dir() {
                let _ = fs::remove_dir_all(&target);
            } else {
                fs::remove_file(&target)?;
            }
        }
    }
    Ok(())
}

/// Finalize a COW session according to `mode` and whether the run was aborted/killed.
#[allow(clippy::too_many_arguments)]
pub fn finalize_cow_session(
    mode: CowMode,
    orig_root: &Path,
    staging_root: &Path,
    whiteouts: &BTreeSet<PathBuf>,
    created_dirs: &BTreeSet<PathBuf>,
    intercepted_syscalls: u64,
    addfd_injections: u64,
    allow_commit: bool,
) -> io::Result<CowSessionSummary> {
    let changes = compute_cow_changes(orig_root, staging_root, whiteouts, created_dirs)?;
    let (committed, aborted) = match mode {
        CowMode::Commit if allow_commit => {
            commit_cow_changes(orig_root, staging_root, whiteouts, created_dirs)?;
            (true, false)
        }
        CowMode::DryRun => (false, false),
        CowMode::Abort | CowMode::Commit => (false, true),
        CowMode::Off => (false, false),
    };
    let staging_cleaned = if staging_root.exists() {
        fs::remove_dir_all(staging_root).is_ok()
    } else {
        true
    };
    Ok(CowSessionSummary {
        mode,
        active: mode.is_active(),
        intercepted_syscalls,
        addfd_injections,
        changes,
        committed,
        aborted,
        staging_cleaned,
    })
}


#[cfg(target_os = "linux")]
#[path = "sandlock_cow_linux.rs"]
pub mod linux_supervisor;


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cow_dry_run_abort_and_commit_semantics() {
        let root = tempfile::tempdir().unwrap();
        let staging = tempfile::tempdir().unwrap();
        fs::write(root.path().join("keep.txt"), b"original-keep").unwrap();
        fs::write(root.path().join("edit.txt"), b"v1").unwrap();
        fs::write(root.path().join("drop.txt"), b"bye").unwrap();
        let before = snapshot_tree_sha256(root.path()).unwrap();

        fs::write(staging.path().join("edit.txt"), b"v2").unwrap();
        fs::write(staging.path().join("new.txt"), b"added").unwrap();
        let mut whiteouts = BTreeSet::new();
        whiteouts.insert(PathBuf::from("drop.txt"));
        let created_dirs = BTreeSet::new();

        let changes =
            compute_cow_changes(root.path(), staging.path(), &whiteouts, &created_dirs).unwrap();
        assert_eq!(changes.len(), 3);
        assert_eq!(changes[0].kind, CowChangeKind::Deleted);
        assert_eq!(changes[1].kind, CowChangeKind::Modified);
        assert_eq!(changes[2].kind, CowChangeKind::Created);

        // Abort leaves root untouched.
        let abort_staging = tempfile::tempdir().unwrap();
        fs::write(abort_staging.path().join("edit.txt"), b"malicious").unwrap();
        let summary = finalize_cow_session(
            CowMode::Abort,
            root.path(),
            abort_staging.path(),
            &whiteouts,
            &created_dirs,
            3,
            1,
            true,
        )
        .unwrap();
        assert!(summary.aborted && !summary.committed && summary.staging_cleaned);
        assert_eq!(snapshot_tree_sha256(root.path()).unwrap(), before);

        // Commit applies staged diff.
        let commit_summary = finalize_cow_session(
            CowMode::Commit,
            root.path(),
            staging.path(),
            &whiteouts,
            &created_dirs,
            3,
            2,
            true,
        )
        .unwrap();
        assert!(commit_summary.committed && !commit_summary.aborted);
        assert_eq!(fs::read(root.path().join("edit.txt")).unwrap(), b"v2");
        assert_eq!(fs::read(root.path().join("new.txt")).unwrap(), b"added");
        assert!(!root.path().join("drop.txt").exists());
        assert_eq!(
            fs::read(root.path().join("keep.txt")).unwrap(),
            b"original-keep"
        );
    }
}
