//! Hardened `git` command builder, `SRX_ROOM_A_DIR` validation, lockfile, and symlink-safe checkout/close.

use crate::AppError;
use crate::json;
use crate::manifest::{EntryStatus, ManifestEntry, ZERO_SHA40};
use crate::sha256::sha256_file;
use std::env;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(windows)]
pub const NULL_DEV: &str = "NUL";
#[cfg(not(windows))]
pub const NULL_DEV: &str = "/dev/null";

pub(crate) fn validate_outside_sharbh(path: &Path, label: &str) -> Result<(), AppError> {
    let norm = path.to_string_lossy().replace('\\', "/");
    if norm.contains("/sharbh/") || norm.ends_with("/sharbh") || norm.contains("/worktrees/sharbh-")
    {
        return Err(AppError::policy(format!(
            "{label} '{}' must not be inside a sharbh checkout or worktree.",
            path.display()
        )));
    }
    let mut cur: Option<&Path> = Some(path);
    while let Some(dir) = cur {
        if dir.join(".git").exists()
            && let Ok(cargo) = fs::read_to_string(dir.join("Cargo.toml"))
            && (cargo.contains("Tantrh/sharbh") || cargo.contains("crates/srx-proto"))
        {
            return Err(AppError::policy(format!(
                "{label} '{}' is nested inside Tantrh/sharbh at '{}'.",
                path.display(),
                dir.display()
            )));
        }
        cur = dir.parent();
    }
    Ok(())
}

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
    validate_outside_sharbh(&path, "SRX_ROOM_A_DIR")?;
    Ok(path)
}

pub fn validate_bundle_out_dir(path: &Path) -> Result<PathBuf, AppError> {
    if !path.is_absolute() {
        return Err(AppError::policy(format!(
            "Bundle --out-dir '{}' must be an absolute path.",
            path.display()
        )));
    }
    validate_outside_sharbh(path, "Bundle --out-dir")?;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(AppError::policy(format!(
                    "Bundle --out-dir '{}' must be a regular non-symlink directory.",
                    path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(path).map_err(|ce| {
                AppError::runtime(format!(
                    "Cannot create bundle output directory '{}': {ce}",
                    path.display()
                ))
            })?;
        }
        Err(e) => {
            return Err(AppError::runtime(format!(
                "Cannot inspect bundle output directory '{}': {e}",
                path.display()
            )));
        }
    }
    Ok(path.to_path_buf())
}

pub fn resolve_room_a_dir() -> Result<PathBuf, AppError> {
    let val = env::var("SRX_ROOM_A_DIR").ok();
    validate_room_a_dir(val.as_deref())
}

pub struct RoomALock {
    _file: File,
}

impl RoomALock {
    pub fn acquire(room_a_dir: &Path) -> Result<Self, AppError> {
        let path = room_a_dir.join(".labs-sync.lock");
        if let Ok(meta) = fs::symlink_metadata(&path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err(AppError::policy(format!(
                "Lock path '{}' must be a regular non-symlink file.",
                path.display()
            )));
        }
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&path).map_err(|e| {
            AppError::runtime(format!("Cannot open lock '{}': {e}.", path.display()))
        })?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(TryLockError::WouldBlock) => Err(AppError::runtime(
                "Another labs-sync process holds .labs-sync.lock.".to_owned(),
            )),
            Err(e) => Err(AppError::runtime(format!(
                "Cannot lock '{}': {e}.",
                path.display()
            ))),
        }
    }
}

impl Drop for RoomALock {
    fn drop(&mut self) {
        // Keep the inode in place so advisory try_lock() probes never race unlink.
    }
}

fn hardened_git_cmd_inner(allow_local_file: bool) -> Command {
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
    if allow_local_file {
        cmd.args(["-c", "protocol.file.allow=always"]);
    }
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", NULL_DEV)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_LFS_SKIP_SMUDGE", "1")
        .stdin(Stdio::null());
    cmd
}

pub fn hardened_git_cmd() -> Command {
    hardened_git_cmd_inner(false)
}

pub fn checkout_path(room_a_dir: &Path, entry: &ManifestEntry) -> PathBuf {
    room_a_dir
        .join("repos")
        .join(entry.license_tier.as_str())
        .join(&entry.slug)
}

pub fn open_detached_from_url(
    target: &Path,
    remote_url: &str,
    pinned_sha: &str,
    allow_local_file: bool,
) -> Result<(), AppError> {
    if target.exists() || fs::symlink_metadata(target).is_ok() {
        return Err(AppError::policy(format!(
            "Checkout '{}' already exists; run `labs-sync close` first.",
            target.display()
        )));
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| AppError::runtime(format!("Cannot create '{}': {e}", parent.display())))?;
    }
    fs::create_dir(target)
        .map_err(|e| AppError::runtime(format!("Cannot create '{}': {e}", target.display())))?;

    let expected_sha = pinned_sha.to_ascii_lowercase();
    let res = run_git_cmd(target, &["init", "--quiet"], allow_local_file)
        .and_then(|_| {
            run_git_cmd(
                target,
                &["remote", "add", "origin", remote_url],
                allow_local_file,
            )
        })
        .and_then(|_| {
            run_git_cmd(
                target,
                &[
                    "fetch",
                    "--depth",
                    "1",
                    "--no-tags",
                    "--no-recurse-submodules",
                    "origin",
                    &expected_sha,
                ],
                allow_local_file,
            )
        })
        .and_then(|_| {
            run_git_cmd(
                target,
                &["checkout", "--quiet", "--detach", "FETCH_HEAD"],
                allow_local_file,
            )
        })
        .and_then(|_| {
            run_git_cmd(
                target,
                &["config", "remote.origin.pushurl", "no_push"],
                allow_local_file,
            )
        })
        .and_then(|_| {
            let actual = read_head_sha(target)?;
            if actual != expected_sha {
                return Err(AppError::policy(format!(
                    "Fetched HEAD '{actual}' does not match pinned SHA '{expected_sha}'."
                )));
            }
            Ok(())
        });

    if let Err(e) = res {
        let _ = remove_tree_safe(target);
        return Err(e);
    }

    set_tree_readonly(target, true)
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
    let fork_url = entry.fork_url();
    open_detached_from_url(&target, &fork_url, &entry.pinned_sha, false)?;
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

fn run_git_cmd(cwd: &Path, args: &[&str], allow_local_file: bool) -> Result<(), AppError> {
    let out = hardened_git_cmd_inner(allow_local_file)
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

pub fn swhid_rev(pinned_sha: &str) -> String {
    format!("swh:1:rev:{pinned_sha}")
}

#[derive(Debug, Clone)]
pub struct BundleReceipt {
    pub slug: String,
    pub pinned_sha: String,
    pub swhid: String,
    pub bundle_path: PathBuf,
    pub sidecar_path: PathBuf,
    pub sha256: String,
    pub bytes: u64,
    pub swh_status: Option<String>,
    pub swh_warning: Option<String>,
}

impl BundleReceipt {
    pub fn to_json(&self) -> String {
        let swh_status = match &self.swh_status {
            Some(s) => json::escape_string(s),
            None => "null".to_owned(),
        };
        let swh_warning = match &self.swh_warning {
            Some(w) => json::escape_string(w),
            None => "null".to_owned(),
        };
        format!(
            "{{\"slug\":{},\"pinned_sha\":{},\"swhid\":{},\"bundle_path\":{},\"sidecar_path\":{},\"sha256\":{},\"bytes\":{},\"swh_status\":{},\"swh_warning\":{}}}",
            json::escape_string(&self.slug),
            json::escape_string(&self.pinned_sha),
            json::escape_string(&self.swhid),
            json::escape_string(&self.bundle_path.to_string_lossy()),
            json::escape_string(&self.sidecar_path.to_string_lossy()),
            json::escape_string(&self.sha256),
            self.bytes,
            swh_status,
            swh_warning
        )
    }
}

struct TempWorkDir {
    path: PathBuf,
}

impl TempWorkDir {
    fn create(prefix: &str) -> Result<Self, AppError> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&path).map_err(|e| {
            AppError::runtime(format!("Cannot create temp dir '{}': {e}", path.display()))
        })?;
        Ok(Self { path })
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        if self.path.exists() {
            let _ = remove_tree_safe(&self.path);
        }
    }
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed && self.path.exists() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub fn bundle_from_url(
    entry: &ManifestEntry,
    source_url: &str,
    out_dir: &Path,
    allow_local_file_protocol: bool,
) -> Result<BundleReceipt, AppError> {
    if entry.status != EntryStatus::Active {
        return Err(AppError::policy(format!(
            "Cannot bundle '{}': status is '{}' (expected 'active').",
            entry.slug,
            entry.status.as_str()
        )));
    }
    if entry.pinned_sha == ZERO_SHA40 {
        return Err(AppError::policy(format!(
            "Cannot bundle '{}': pinned_sha is uninitialized (run labs-sync sync first).",
            entry.slug
        )));
    }
    let out_dir = validate_bundle_out_dir(out_dir)?;
    let short_sha = &entry.pinned_sha[..12.min(entry.pinned_sha.len())];
    let bundle_name = format!("{}-{short_sha}.bundle", entry.slug);
    let sidecar_name = format!("{bundle_name}.sha256");
    let bundle_path = out_dir.join(&bundle_name);
    let sidecar_path = out_dir.join(&sidecar_name);

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp_bundle = out_dir.join(format!(".{bundle_name}.tmp-{}-{nanos}", std::process::id()));
    let tmp_sidecar = out_dir.join(format!(
        ".{sidecar_name}.tmp-{}-{nanos}",
        std::process::id()
    ));
    let mut bundle_guard = TempFileGuard::new(tmp_bundle.clone());
    let mut sidecar_guard = TempFileGuard::new(tmp_sidecar.clone());

    let work = TempWorkDir::create("labs-sync-bundle")?;
    let bare_dir = work.path.join("bare.git");
    let verify_dir = work.path.join("verify");
    let restore_dir = work.path.join("restore");
    fs::create_dir_all(&verify_dir).map_err(|e| {
        AppError::runtime(format!(
            "Cannot create verify dir '{}': {e}",
            verify_dir.display()
        ))
    })?;

    let bare_str = bare_dir.to_string_lossy().into_owned();
    run_git_cmd(
        &work.path,
        &[
            "clone",
            "--bare",
            "--quiet",
            "--no-tags",
            "--single-branch",
            "--branch",
            &entry.default_branch,
            source_url,
            &bare_str,
        ],
        allow_local_file_protocol,
    )?;

    let commit_spec = format!("{}^{{commit}}", entry.pinned_sha);
    run_git_cmd(&bare_dir, &["cat-file", "-e", &commit_spec], false).map_err(|_| {
        AppError::policy(format!(
            "Pinned commit {} not found in '{}' history for '{}'.",
            entry.pinned_sha, entry.default_branch, entry.slug
        ))
    })?;
    run_git_cmd(
        &bare_dir,
        &["update-ref", "refs/heads/pinned", &entry.pinned_sha],
        false,
    )?;
    run_git_cmd(
        &bare_dir,
        &["symbolic-ref", "HEAD", "refs/heads/pinned"],
        false,
    )?;

    let tmp_bundle_str = tmp_bundle.to_string_lossy().into_owned();
    run_git_cmd(
        &bare_dir,
        &[
            "bundle",
            "create",
            &tmp_bundle_str,
            "HEAD",
            "refs/heads/pinned",
        ],
        false,
    )?;

    run_git_cmd(&verify_dir, &["init", "--quiet"], false)?;
    run_git_cmd(&verify_dir, &["bundle", "verify", &tmp_bundle_str], false)?;

    let restore_str = restore_dir.to_string_lossy().into_owned();
    run_git_cmd(
        &work.path,
        &[
            "clone",
            "--no-checkout",
            "--quiet",
            &tmp_bundle_str,
            &restore_str,
        ],
        true,
    )?;
    run_git_cmd(
        &restore_dir,
        &["checkout", "--quiet", "--detach", &entry.pinned_sha],
        false,
    )?;
    let restored_sha = read_head_sha(&restore_dir)?;
    if restored_sha != entry.pinned_sha {
        return Err(AppError::policy(format!(
            "Restored bundle HEAD '{}' does not match pinned_sha '{}'.",
            restored_sha, entry.pinned_sha
        )));
    }

    let digest = sha256_file(&tmp_bundle)?;
    let bytes = fs::metadata(&tmp_bundle)
        .map_err(|e| {
            AppError::runtime(format!(
                "Cannot stat bundle '{}': {e}",
                tmp_bundle.display()
            ))
        })?
        .len();
    let swhid = swhid_rev(&entry.pinned_sha);
    let sidecar_text = format!(
        "{digest}  {bundle_name}\n# swhid: {swhid}\n# pinned_sha: {}\n# slug: {}\n# upstream_url: {}\n",
        entry.pinned_sha, entry.slug, entry.upstream_url
    );
    fs::write(&tmp_sidecar, sidecar_text).map_err(|e| {
        AppError::runtime(format!(
            "Cannot write sidecar '{}': {e}",
            tmp_sidecar.display()
        ))
    })?;

    fs::rename(&tmp_bundle, &bundle_path).map_err(|e| {
        AppError::runtime(format!(
            "Cannot move bundle '{}' into place: {e}",
            bundle_path.display()
        ))
    })?;
    bundle_guard.disarm();
    fs::rename(&tmp_sidecar, &sidecar_path).map_err(|e| {
        AppError::runtime(format!(
            "Cannot move sidecar '{}' into place: {e}",
            sidecar_path.display()
        ))
    })?;
    sidecar_guard.disarm();

    Ok(BundleReceipt {
        slug: entry.slug.clone(),
        pinned_sha: entry.pinned_sha.clone(),
        swhid,
        bundle_path,
        sidecar_path,
        sha256: digest,
        bytes,
        swh_status: None,
        swh_warning: None,
    })
}

pub fn verify_existing_bundle(entry: &ManifestEntry, out_dir: &Path) -> Option<BundleReceipt> {
    if entry.pinned_sha == ZERO_SHA40 {
        return None;
    }
    let short_sha = &entry.pinned_sha[..12.min(entry.pinned_sha.len())];
    let bundle_name = format!("{}-{short_sha}.bundle", entry.slug);
    let sidecar_name = format!("{bundle_name}.sha256");
    let bundle_path = out_dir.join(&bundle_name);
    let sidecar_path = out_dir.join(&sidecar_name);

    let b_meta = fs::symlink_metadata(&bundle_path).ok()?;
    let s_meta = fs::symlink_metadata(&sidecar_path).ok()?;
    if b_meta.file_type().is_symlink()
        || !b_meta.is_file()
        || b_meta.len() == 0
        || s_meta.file_type().is_symlink()
        || !s_meta.is_file()
    {
        return None;
    }
    let sidecar_text = fs::read_to_string(&sidecar_path).ok()?;
    let first_line = sidecar_text.lines().next()?;
    let (expected_sha, recorded_name) = first_line.split_once("  ")?;
    if recorded_name != bundle_name
        || expected_sha.len() != 64
        || !expected_sha.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let swhid = swhid_rev(&entry.pinned_sha);
    if !sidecar_text.contains(&format!("# pinned_sha: {}", entry.pinned_sha))
        || !sidecar_text.contains(&format!("# swhid: {swhid}"))
    {
        return None;
    }
    let actual_sha = sha256_file(&bundle_path).ok()?;
    if !actual_sha.eq_ignore_ascii_case(expected_sha) {
        return None;
    }
    Some(BundleReceipt {
        slug: entry.slug.clone(),
        pinned_sha: entry.pinned_sha.clone(),
        swhid,
        bundle_path,
        sidecar_path,
        sha256: actual_sha,
        bytes: b_meta.len(),
        swh_status: None,
        swh_warning: None,
    })
}

pub fn bundle_repo(entry: &ManifestEntry, out_dir: &Path) -> Result<BundleReceipt, AppError> {
    bundle_from_url(entry, &entry.fork_url(), out_dir, false)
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

pub fn parse_df_kp_avail_kib(stdout: &str) -> Result<u64, AppError> {
    let body = stdout
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let tokens: Vec<&str> = body.split_ascii_whitespace().collect();
    if tokens.len() < 4 {
        return Err(AppError::runtime(format!(
            "Unexpected df -kP output (expected >= 4 columns): '{body}'"
        )));
    }
    tokens[3].parse::<u64>().map_err(|e| {
        AppError::runtime(format!(
            "Cannot parse available KiB '{}' from df -kP output: {e}",
            tokens[3]
        ))
    })
}

pub fn available_kib(path: &Path) -> Result<u64, AppError> {
    let out = Command::new("df")
        .arg("-kP")
        .arg(path)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| AppError::runtime(format!("Failed to execute df -kP: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(AppError::runtime(format!(
            "df -kP '{}' failed: {stderr}",
            path.display()
        )));
    }
    let stdout = String::from_utf8(out.stdout)
        .map_err(|e| AppError::runtime(format!("Non-UTF-8 df -kP output: {e}")))?;
    parse_df_kp_avail_kib(&stdout)
}

#[cfg(test)]
mod tests {
    use super::parse_df_kp_avail_kib;

    #[test]
    fn parse_df_kp_handles_standard_wrapped_and_bad_output() {
        let standard = "Filesystem     1024-blocks       Used Available Capacity Mounted on\n/dev/disk3s3s1  1948404040 1872938116  75465924       4% /\n";
        assert_eq!(parse_df_kp_avail_kib(standard).ok(), Some(75_465_924));

        let wrapped = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/mapper/very-long-volume-name\n  1000000 400000 600000 40% /data\n";
        assert_eq!(parse_df_kp_avail_kib(wrapped).ok(), Some(600_000));

        assert!(parse_df_kp_avail_kib("Filesystem 1024-blocks Used Available\n").is_err());
        assert!(parse_df_kp_avail_kib("header\n/dev/x 10 5 notanumber 50% /\n").is_err());
    }
}
