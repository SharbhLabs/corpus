//! Hardened `git` command builder, `SRX_ROOM_A_DIR` validation, lockfile, and symlink-safe checkout/close.

use crate::AppError;
use crate::manifest::ManifestEntry;
use std::env;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(windows)]
pub const NULL_DEV: &str = "NUL";
#[cfg(not(windows))]
pub const NULL_DEV: &str = "/dev/null";

pub fn validate_room_a_dir(raw: Option<&str>) -> Result<PathBuf, AppError> {
    let val = raw
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| AppError::policy("SRX_ROOM_A_DIR must be set to an absolute path."))?;
    let path = PathBuf::from(val);
    if !path.is_absolute() {
        return Err(AppError::policy(format!(
            "SRX_ROOM_A_DIR '{val}' must be an absolute path."
        )));
    }
    let meta = fs::symlink_metadata(&path).map_err(|e| {
        AppError::policy(format!(
            "SRX_ROOM_A_DIR '{}' does not exist or cannot be inspected: {e}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(AppError::policy(format!(
            "SRX_ROOM_A_DIR '{}' must be a regular non-symlink directory.",
            path.display()
        )));
    }
    let norm = path.to_string_lossy().replace('\\', "/");
    if norm.contains("/sharbh/") || norm.ends_with("/sharbh") || norm.contains("/worktrees/sharbh-")
    {
        return Err(AppError::policy(format!(
            "SRX_ROOM_A_DIR '{}' must not be inside a sharbh checkout or worktree.",
            path.display()
        )));
    }
    let mut cur: Option<&Path> = Some(path.as_path());
    while let Some(dir) = cur {
        if dir.join(".git").exists()
            && let Ok(cargo) = fs::read_to_string(dir.join("Cargo.toml"))
            && (cargo.contains("Tantrh/sharbh") || cargo.contains("crates/srx-proto"))
        {
            return Err(AppError::policy(format!(
                "SRX_ROOM_A_DIR '{}' is nested inside Tantrh/sharbh at '{}'.",
                path.display(),
                dir.display()
            )));
        }
        cur = dir.parent();
    }
    Ok(path)
}

pub fn resolve_room_a_dir() -> Result<PathBuf, AppError> {
    let val = env::var("SRX_ROOM_A_DIR").ok();
    validate_room_a_dir(val.as_deref())
}

pub struct RoomALock {
    path: PathBuf,
}

impl RoomALock {
    pub fn acquire(room_a_dir: &Path) -> Result<Self, AppError> {
        let path = room_a_dir.join(".labs-sync.lock");
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        let mut file = opts.open(&path).map_err(|e| {
            AppError::runtime(format!(
                "Cannot acquire lock '{}': {e} (another labs-sync may be running).",
                path.display()
            ))
        })?;
        use std::io::Write;
        let _ = writeln!(file, "pid={}", std::process::id());
        Ok(Self { path })
    }
}

impl Drop for RoomALock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub fn hardened_git_cmd() -> Command {
    let mut cmd = Command::new("git");
    cmd.args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        &format!("core.hooksPath={NULL_DEV}"),
        "-c",
        "core.symlinks=false",
        "-c",
        "submodule.recurse=false",
        "-c",
        "credential.helper=",
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.https.allow=always",
        "-c",
        "protocol.ext.allow=never",
    ]);
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", NULL_DEV)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_LFS_SKIP_SMUDGE", "1")
        .stdin(Stdio::null());
    cmd
}

pub fn checkout_path(room_a_dir: &Path, entry: &ManifestEntry) -> PathBuf {
    room_a_dir
        .join("repos")
        .join(entry.license_tier.as_str())
        .join(&entry.slug)
}

pub fn open_repo(room_a_dir: &Path, entry: &ManifestEntry) -> Result<PathBuf, AppError> {
    if entry.status != crate::manifest::EntryStatus::Active {
        return Err(AppError::policy(format!(
            "Cannot open '{}': status is '{}' (expected 'active').",
            entry.slug,
            entry.status.as_str()
        )));
    }
    if entry.pinned_sha == crate::manifest::ZERO_SHA40 {
        return Err(AppError::policy(format!(
            "Cannot open '{}': pinned_sha is uninitialized (run labs-sync sync first).",
            entry.slug
        )));
    }
    let target = checkout_path(room_a_dir, entry);
    if target.exists() {
        return Err(AppError::policy(format!(
            "Checkout '{}' already exists; run `labs-sync close {}` first.",
            target.display(),
            entry.slug
        )));
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| AppError::runtime(format!("Cannot create '{}': {e}", parent.display())))?;
    }
    fs::create_dir(&target)
        .map_err(|e| AppError::runtime(format!("Cannot create '{}': {e}", target.display())))?;

    let init_res = run_git(&target, &["init", "--quiet"]);
    if let Err(e) = init_res {
        let _ = remove_tree_safe(&target);
        return Err(e);
    }
    let fork_url = entry.fork_url();
    if let Err(e) = run_git(&target, &["remote", "add", "origin", &fork_url])
        .and_then(|_| {
            run_git(
                &target,
                &[
                    "fetch",
                    "--depth",
                    "1",
                    "--no-tags",
                    "--no-recurse-submodules",
                    "origin",
                    &entry.pinned_sha,
                ],
            )
        })
        .and_then(|_| run_git(&target, &["checkout", "--quiet", "--detach", "FETCH_HEAD"]))
        .and_then(|_| run_git(&target, &["config", "remote.origin.pushurl", "no_push"]))
    {
        let _ = remove_tree_safe(&target);
        return Err(e);
    }

    set_tree_readonly(&target, true)?;
    Ok(target)
}

pub fn close_repo(room_a_dir: &Path, entry: &ManifestEntry) -> Result<bool, AppError> {
    let target = checkout_path(room_a_dir, entry);
    let meta = match fs::symlink_metadata(&target) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(AppError::runtime(format!(
                "Cannot inspect '{}': {e}",
                target.display()
            )));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(AppError::policy(format!(
            "Refusing to remove symlinked checkout '{}'.",
            target.display()
        )));
    }
    remove_tree_safe(&target)?;
    Ok(true)
}

pub fn read_head_sha(repo_dir: &Path) -> Result<String, AppError> {
    let out = hardened_git_cmd()
        .current_dir(repo_dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|e| AppError::runtime(format!("Failed to run git rev-parse: {e}")))?;
    if !out.status.success() {
        return Err(AppError::runtime(format!(
            "git rev-parse HEAD failed in '{}': {}",
            repo_dir.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .trim()
        .to_ascii_lowercase())
}

fn run_git(cwd: &Path, args: &[&str]) -> Result<(), AppError> {
    let out = hardened_git_cmd()
        .current_dir(cwd)
        .args(args)
        .output()
        .map_err(|e| AppError::runtime(format!("Failed to invoke git {:?}: {e}", args)))?;
    if !out.status.success() {
        return Err(AppError::runtime(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

pub fn set_tree_readonly(root: &Path, readonly: bool) -> Result<(), AppError> {
    let meta = fs::symlink_metadata(root)
        .map_err(|e| AppError::runtime(format!("Cannot stat '{}': {e}", root.display())))?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_dir() {
        if !readonly {
            set_mode_readonly(root, &meta, false)?;
        }
        let entries = fs::read_dir(root)
            .map_err(|e| AppError::runtime(format!("Cannot read dir '{}': {e}", root.display())))?;
        for entry in entries.flatten() {
            set_tree_readonly(&entry.path(), readonly)?;
        }
        if readonly {
            set_mode_readonly(root, &meta, true)?;
        }
    } else if meta.is_file() {
        set_mode_readonly(root, &meta, readonly)?;
    }
    Ok(())
}

fn set_mode_readonly(path: &Path, meta: &fs::Metadata, readonly: bool) -> Result<(), AppError> {
    let mut perms = meta.permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = perms.mode();
        let next = if readonly {
            mode & !0o222
        } else {
            mode | if meta.is_dir() { 0o700 } else { 0o600 }
        };
        if next != mode {
            perms.set_mode(next);
            fs::set_permissions(path, perms).map_err(|e| {
                AppError::runtime(format!("Cannot chmod '{}': {e}", path.display()))
            })?;
        }
    }
    #[cfg(not(unix))]
    {
        perms.set_readonly(readonly);
        fs::set_permissions(path, perms).map_err(|e| {
            AppError::runtime(format!(
                "Cannot set permissions on '{}': {e}",
                path.display()
            ))
        })?;
    }
    Ok(())
}

pub fn remove_tree_safe(root: &Path) -> Result<(), AppError> {
    set_tree_readonly(root, false)?;
    remove_tree_inner(root)
}

fn remove_tree_inner(path: &Path) -> Result<(), AppError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| AppError::runtime(format!("Cannot stat '{}': {e}", path.display())))?;
    if meta.file_type().is_symlink() || meta.is_file() {
        fs::remove_file(path).map_err(|e| {
            AppError::runtime(format!("Cannot remove file '{}': {e}", path.display()))
        })?;
    } else if meta.is_dir() {
        let entries = fs::read_dir(path)
            .map_err(|e| AppError::runtime(format!("Cannot read dir '{}': {e}", path.display())))?;
        for entry in entries.flatten() {
            remove_tree_inner(&entry.path())?;
        }
        fs::remove_dir(path).map_err(|e| {
            AppError::runtime(format!("Cannot remove dir '{}': {e}", path.display()))
        })?;
    }
    Ok(())
}
