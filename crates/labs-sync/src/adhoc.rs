//! Ad-hoc Room A intake, bounded license gate, bundle staging, and `receipt.json` writer.

use crate::AppError;
use crate::git::{open_detached_from_url, open_repo, remove_tree_safe, validate_outside_sharbh};
use crate::github::{check_rate_limit, gh_api_bytes, gh_api_json};
use crate::json::{self, Value};
use crate::manifest::ManifestEntry;
use crate::sha256::{compute_license_digest, sha256_file};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const RECAST_RECEIPT_SCHEMA: &str = "sharbh.recast-receipt/v1";
pub const MAX_LICENSE_BLOBS: usize = 16;
pub const MAX_LICENSE_BLOB_BYTES: usize = 262_144;
pub const MAX_SPEC_BYTES: u64 = 65_536;
pub const MAX_ORACLE_BYTES: u64 = 65_536;
const MAX_INTAKE_META_BYTES: u64 = 16_384;
const INTAKE_META_FILE: &str = ".intake.json";

const ALLOWED_OSI_SPDX: &[&str] = &[
    "Apache-2.0",
    "MIT",
    "MIT-0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "0BSD",
    "ISC",
    "Unlicense",
    "CC0-1.0",
    "Zlib",
    "BSL-1.0",
    "MPL-2.0",
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "LGPL-2.1-only",
    "LGPL-2.1-or-later",
    "LGPL-3.0-only",
    "LGPL-3.0-or-later",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "EPL-1.0",
    "EPL-2.0",
    "EUPL-1.2",
    "Apache-2.0 WITH LLVM-exception",
];

const EXCLUDED_SPDX: &[&str] = &[
    "BUSL-1.1",
    "FSL-1.0",
    "FSL-1.1",
    "SSPL-1.0",
    "Elastic-2.0",
    "SUL-1.0",
    "BSD-4-Clause",
    "Commons-Clause",
];

const BANNED_LICENSE_PHRASES: &[&str] = &[
    "business source license",
    "busl-1.1",
    "functional source license",
    "fsl-1.0",
    "fsl-1.1",
    "elastic license 2.0",
    "elastic license v2",
    "server side public license",
    "sspl",
    "commons clause",
    "semgrep rules license",
    "sustainable use license",
    "sul-1.0",
    "bsd-4-clause",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenseGateResult {
    pub license_spdx: String,
    pub license_digest_sha256: String,
    pub approved_noassertion: bool,
    pub blob_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntakeMeta {
    pub run_id: String,
    pub checkout_path: PathBuf,
    pub upstream_repo: String,
    pub upstream_sha: String,
    pub license_spdx: String,
    pub license_digest_sha256: String,
    pub approved_noassertion: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenAdhocReport {
    pub run_id: String,
    pub checkout_path: PathBuf,
    pub bundle_dir: PathBuf,
    pub upstream_repo: String,
    pub upstream_sha: String,
    pub license_spdx: String,
    pub license_digest_sha256: String,
    pub approved_noassertion: bool,
}

impl OpenAdhocReport {
    pub fn to_json(&self) -> String {
        format!(
            "{{\n  \"ok\": true,\n  \"run_id\": {},\n  \"checkout_path\": {},\n  \"bundle_dir\": {},\n  \"upstream_repo\": {},\n  \"upstream_sha\": {},\n  \"license_spdx\": {},\n  \"license_digest_sha256\": {},\n  \"approved_noassertion\": {}\n}}\n",
            json::escape_string(&self.run_id),
            json::escape_string(&self.checkout_path.to_string_lossy()),
            json::escape_string(&self.bundle_dir.to_string_lossy()),
            json::escape_string(&self.upstream_repo),
            json::escape_string(&self.upstream_sha),
            json::escape_string(&self.license_spdx),
            json::escape_string(&self.license_digest_sha256),
            self.approved_noassertion
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloseBundleReport {
    pub run_id: String,
    pub bundle_dir: PathBuf,
    pub removed_checkout: bool,
    pub receipt_sha256: String,
    pub spec_sha256: String,
    pub oracle_sha256: String,
    pub unmount_hint: String,
}

impl CloseBundleReport {
    pub fn to_json(&self) -> String {
        format!(
            "{{\n  \"ok\": true,\n  \"run_id\": {},\n  \"bundle_dir\": {},\n  \"removed_checkout\": {},\n  \"receipt_sha256\": {},\n  \"spec_sha256\": {},\n  \"oracle_sha256\": {},\n  \"unmount_hint\": {}\n}}\n",
            json::escape_string(&self.run_id),
            json::escape_string(&self.bundle_dir.to_string_lossy()),
            self.removed_checkout,
            json::escape_string(&self.receipt_sha256),
            json::escape_string(&self.spec_sha256),
            json::escape_string(&self.oracle_sha256),
            json::escape_string(&self.unmount_hint)
        )
    }
}

pub fn is_adhoc_license_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower.starts_with("licenses/")
        || lower.contains("/licenses/")
        || lower.starts_with("licences/")
        || lower.contains("/licences/")
    {
        return true;
    }
    let name = lower.rsplit('/').next().unwrap_or(lower.as_str());
    name.starts_with("license")
        || name.starts_with("licence")
        || name.starts_with("copying")
        || name.starts_with("unlicense")
        || name.starts_with("notice")
        || name.starts_with("eula")
        || name.starts_with("commercial")
        || name.starts_with("patents")
}

fn is_eula_or_commercial_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(lower.as_str());
    name.starts_with("eula") || name.starts_with("commercial")
}

fn is_valid_repo_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.contains("..")
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn parse_owner_repo(raw: &str) -> Result<(String, String), AppError> {
    let trimmed = raw.trim();
    let Some((owner, repo)) = trimmed.split_once('/') else {
        return Err(AppError::policy(format!(
            "Invalid repository '{raw}'; expected <owner>/<repo>."
        )));
    };
    if repo.contains('/') || !is_valid_repo_segment(owner) || !is_valid_repo_segment(repo) {
        return Err(AppError::policy(format!(
            "Invalid repository '{raw}'; expected <owner>/<repo> with ASCII [A-Za-z0-9._-]."
        )));
    }
    Ok((owner.to_owned(), repo.to_owned()))
}

fn is_lower_hex_len(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

pub fn format_utc_rfc3339(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let secs_of_day = epoch_secs % 86_400;
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

pub fn format_utc_yyyymmdd(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}{month:02}{day:02}")
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn derive_run_id(
    slug_raw: &str,
    utc_yyyymmdd: &str,
    upstream_sha: &str,
) -> Result<String, AppError> {
    if utc_yyyymmdd.len() != 8 || !utc_yyyymmdd.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AppError::policy(format!(
            "Invalid UTC date '{utc_yyyymmdd}'; expected YYYYMMDD."
        )));
    }
    let sha_lower = upstream_sha.to_ascii_lowercase();
    if !is_lower_hex_len(&sha_lower, 40) {
        return Err(AppError::policy(format!(
            "Invalid upstream SHA '{upstream_sha}'; expected 40 lowercase hex chars."
        )));
    }
    let short_sha = &sha_lower[..8];
    let suffix = format!("-{utc_yyyymmdd}-{short_sha}");
    let max_prefix = 48usize.saturating_sub(suffix.len());

    let mut clean = String::new();
    let mut prev_dash = false;
    for ch in slug_raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() {
            clean.push(lower);
            prev_dash = false;
        } else if !clean.is_empty() && !prev_dash {
            clean.push('-');
            prev_dash = true;
        }
    }
    let mut prefix = clean.trim_matches('-').to_owned();
    if prefix.len() > max_prefix {
        prefix.truncate(max_prefix);
        prefix = prefix.trim_end_matches('-').to_owned();
    }
    if prefix.is_empty() {
        prefix = "repo".to_owned();
    }
    let run_id = format!("{prefix}{suffix}");
    if !(3..=48).contains(&run_id.len()) {
        return Err(AppError::policy(format!(
            "Derived run_id '{run_id}' violates 3..=48 character limit."
        )));
    }
    Ok(run_id)
}

pub fn is_allowed_osi_spdx(spdx: &str) -> bool {
    let trimmed = spdx.trim();
    if EXCLUDED_SPDX
        .iter()
        .any(|e| e.eq_ignore_ascii_case(trimmed))
    {
        return false;
    }
    ALLOWED_OSI_SPDX
        .iter()
        .any(|a| a.eq_ignore_ascii_case(trimmed))
}

fn canonical_spdx(spdx: &str) -> Option<&'static str> {
    let trimmed = spdx.trim();
    ALLOWED_OSI_SPDX
        .iter()
        .copied()
        .find(|a| a.eq_ignore_ascii_case(trimmed))
}

pub fn check_tree_license_entries(tree_val: &Value) -> Result<Vec<(String, String)>, AppError> {
    if tree_val.get("truncated").and_then(Value::as_bool) == Some(true) {
        return Err(AppError::policy(
            "Upstream git tree is truncated; failing closed (use /scout or manual review)."
                .to_owned(),
        ));
    }
    let items = tree_val
        .get("tree")
        .and_then(Value::as_array)
        .ok_or_else(|| AppError::runtime("Missing tree array in git/trees response."))?;

    let mut targets = Vec::new();
    for item in items {
        if item.get("type").and_then(Value::as_str) != Some("blob") {
            continue;
        }
        if item.get("mode").and_then(Value::as_str) == Some("120000") {
            continue;
        }
        let Some(path) = item.get("path").and_then(Value::as_str) else {
            continue;
        };
        if !is_adhoc_license_path(path) {
            continue;
        }
        let Some(blob_sha) = item.get("sha").and_then(Value::as_str) else {
            continue;
        };
        if let Some(size) = item.get("size").and_then(Value::as_i64)
            && size > MAX_LICENSE_BLOB_BYTES as i64
        {
            return Err(AppError::policy(format!(
                "License blob '{path}' size {size} exceeds cap {MAX_LICENSE_BLOB_BYTES} bytes."
            )));
        }
        targets.push((path.to_owned(), blob_sha.to_owned()));
    }
    if targets.is_empty() {
        return Err(AppError::policy(
            "No license files found; refusing ad-hoc Room A checkout (use /scout).".to_owned(),
        ));
    }
    if targets.len() > MAX_LICENSE_BLOBS {
        return Err(AppError::policy(format!(
            "Found {} license blobs (cap is {MAX_LICENSE_BLOBS}); failing closed.",
            targets.len()
        )));
    }
    targets.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(targets)
}

fn extract_spdx_header(files: &[(String, Vec<u8>)]) -> Option<String> {
    for (_, bytes) in files {
        let text = String::from_utf8_lossy(bytes);
        for line in text.lines() {
            let lower = line.to_ascii_lowercase();
            if let Some(pos) = lower.find("spdx-license-identifier:") {
                let raw = line[pos + "spdx-license-identifier:".len()..].trim();
                let clean = raw.trim_end_matches("*/").trim_end_matches("-->").trim();
                if !clean.is_empty() {
                    return Some(clean.to_owned());
                }
            }
        }
    }
    None
}

pub fn evaluate_license_blobs(
    repo_spdx: Option<&str>,
    files: &[(String, Vec<u8>)],
    approve_spdx: Option<&str>,
) -> Result<LicenseGateResult, AppError> {
    if files.is_empty() {
        return Err(AppError::policy(
            "No license blobs provided; refusing ad-hoc checkout (use /scout).".to_owned(),
        ));
    }
    if files.len() > MAX_LICENSE_BLOBS {
        return Err(AppError::policy(format!(
            "License blob count {} exceeds cap {MAX_LICENSE_BLOBS}; failing closed.",
            files.len()
        )));
    }
    let mut has_eula_or_commercial = false;
    let mut has_non_eula_license = false;
    for (path, bytes) in files {
        if bytes.len() > MAX_LICENSE_BLOB_BYTES {
            return Err(AppError::policy(format!(
                "License blob '{path}' size {} exceeds cap {MAX_LICENSE_BLOB_BYTES} bytes.",
                bytes.len()
            )));
        }
        if is_eula_or_commercial_path(path) {
            has_eula_or_commercial = true;
        } else {
            has_non_eula_license = true;
        }
        let lower = String::from_utf8_lossy(bytes).to_ascii_lowercase();
        for phrase in BANNED_LICENSE_PHRASES {
            if lower.contains(phrase) {
                return Err(AppError::policy(format!(
                    "Excluded license phrase '{phrase}' found in '{path}'. Route study to /scout."
                )));
            }
        }
    }
    if has_eula_or_commercial && !has_non_eula_license {
        return Err(AppError::policy(
            "Only EULA or COMMERCIAL files found with no OSI license. Route study to /scout."
                .to_owned(),
        ));
    }

    let api_spdx = repo_spdx.map(str::trim).filter(|s| {
        !s.is_empty() && !s.eq_ignore_ascii_case("NOASSERTION") && !s.eq_ignore_ascii_case("NONE")
    });
    let detected = api_spdx
        .map(str::to_owned)
        .or_else(|| extract_spdx_header(files));

    let (license_spdx, approved_noassertion) = match detected {
        Some(spdx) => {
            if !is_allowed_osi_spdx(&spdx) {
                return Err(AppError::policy(format!(
                    "License SPDX '{spdx}' is not in the allowed OSI set. Route study to /scout."
                )));
            }
            let canon = canonical_spdx(&spdx).unwrap_or(spdx.as_str()).to_owned();
            (canon, false)
        }
        None => match approve_spdx.map(str::trim).filter(|s| !s.is_empty()) {
            Some(approved) => {
                if !is_allowed_osi_spdx(approved) {
                    return Err(AppError::policy(format!(
                        "--approve-spdx '{approved}' is not an allowed OSI identifier."
                    )));
                }
                let canon = canonical_spdx(approved).unwrap_or(approved).to_owned();
                (canon, true)
            }
            None => {
                return Err(AppError::policy(
                    "Unresolved NOASSERTION license. Pass --approve-spdx <spdx> for an allowed OSI license or route to /scout."
                        .to_owned(),
                ));
            }
        },
    };

    let license_digest_sha256 = compute_license_digest(files);
    Ok(LicenseGateResult {
        license_spdx,
        license_digest_sha256,
        approved_noassertion,
        blob_count: files.len(),
    })
}

pub fn default_recast_bundle_dir(run_id: &str) -> Result<PathBuf, AppError> {
    let base = if let Ok(root) = env::var("SRX_STATE_ROOT")
        && !root.trim().is_empty()
    {
        PathBuf::from(root.trim())
    } else if let Ok(home) = env::var("HOME")
        && !home.trim().is_empty()
    {
        PathBuf::from(home.trim())
            .join(".local")
            .join("state")
            .join("srx")
    } else if let Ok(up) = env::var("USERPROFILE")
        && !up.trim().is_empty()
    {
        PathBuf::from(up.trim())
            .join(".local")
            .join("state")
            .join("srx")
    } else {
        return Err(AppError::runtime(
            "Cannot determine default bundle dir: set SRX_STATE_ROOT or HOME.".to_owned(),
        ));
    };
    Ok(base.join("recast").join(run_id))
}

fn validate_bundle_location(bundle_dir: &Path, room_a_dir: &Path) -> Result<(), AppError> {
    if !bundle_dir.is_absolute() {
        return Err(AppError::policy(format!(
            "Bundle directory '{}' must be an absolute path.",
            bundle_dir.display()
        )));
    }
    validate_outside_sharbh(bundle_dir, "Bundle directory")?;
    let canon_room = fs::canonicalize(room_a_dir).unwrap_or_else(|_| room_a_dir.to_path_buf());
    let cand = fs::canonicalize(bundle_dir).unwrap_or_else(|_| bundle_dir.to_path_buf());
    if cand.starts_with(&canon_room) || bundle_dir.starts_with(room_a_dir) {
        return Err(AppError::policy(format!(
            "Bundle directory '{}' must sit outside SRX_ROOM_A_DIR '{}'.",
            bundle_dir.display(),
            room_a_dir.display()
        )));
    }
    Ok(())
}

fn set_mode_owner_only(path: &Path, is_dir: bool) -> Result<(), AppError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if is_dir { 0o700 } else { 0o600 };
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|e| AppError::runtime(format!("Cannot chmod '{}': {e}", path.display())))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, is_dir);
    }
    Ok(())
}

fn write_atomic_private(path: &Path, content: &str) -> Result<(), AppError> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(AppError::policy(format!(
            "Refusing to overwrite non-regular file '{}'.",
            path.display()
        )));
    }
    let parent = path
        .parent()
        .ok_or_else(|| AppError::runtime("Missing parent directory for atomic write."))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.{}.{seq}.tmp", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp).map_err(|e| {
        AppError::runtime(format!("Cannot create temp file '{}': {e}", tmp.display()))
    })?;
    if let Err(e) = file
        .write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(AppError::runtime(format!(
            "Cannot write temp file '{}': {e}",
            tmp.display()
        )));
    }
    drop(file);
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        AppError::runtime(format!("Cannot replace '{}': {e}", path.display()))
    })?;
    set_mode_owner_only(path, false)
}

fn read_regular_capped(path: &Path, max_bytes: u64, label: &str) -> Result<String, AppError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| AppError::policy(format!("Cannot stat {label} '{}': {e}", path.display())))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(AppError::policy(format!(
            "{label} '{}' must be a regular non-symlink file.",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(AppError::policy(format!(
            "{label} '{}' size {} exceeds cap {max_bytes} bytes.",
            path.display(),
            meta.len()
        )));
    }
    let file = OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|e| AppError::runtime(format!("Cannot open {label} '{}': {e}", path.display())))?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| AppError::runtime(format!("Cannot read {label} '{}': {e}", path.display())))?;
    if (buf.len() as u64) > max_bytes {
        return Err(AppError::policy(format!(
            "{label} '{}' exceeds cap {max_bytes} bytes.",
            path.display()
        )));
    }
    String::from_utf8(buf).map_err(|e| {
        AppError::policy(format!(
            "{label} '{}' is not valid UTF-8: {e}",
            path.display()
        ))
    })
}

pub fn init_recast_bundle(
    bundle_dir: &Path,
    room_a_dir: &Path,
    meta: &IntakeMeta,
) -> Result<(), AppError> {
    validate_bundle_location(bundle_dir, room_a_dir)?;
    if let Ok(m) = fs::symlink_metadata(bundle_dir)
        && (m.file_type().is_symlink() || !m.file_type().is_dir())
    {
        return Err(AppError::policy(format!(
            "Bundle path '{}' must be a regular non-symlink directory.",
            bundle_dir.display()
        )));
    }
    fs::create_dir_all(bundle_dir).map_err(|e| {
        AppError::runtime(format!(
            "Cannot create bundle dir '{}': {e}",
            bundle_dir.display()
        ))
    })?;
    set_mode_owner_only(bundle_dir, true)?;
    let intake_json = format!(
        "{{\n  \"run_id\": {},\n  \"checkout_path\": {},\n  \"upstream_repo\": {},\n  \"upstream_sha\": {},\n  \"license_spdx\": {},\n  \"license_digest_sha256\": {},\n  \"approved_noassertion\": {}\n}}\n",
        json::escape_string(&meta.run_id),
        json::escape_string(&meta.checkout_path.to_string_lossy()),
        json::escape_string(&meta.upstream_repo),
        json::escape_string(&meta.upstream_sha),
        json::escape_string(&meta.license_spdx),
        json::escape_string(&meta.license_digest_sha256),
        meta.approved_noassertion
    );
    write_atomic_private(&bundle_dir.join(INTAKE_META_FILE), &intake_json)
}

pub fn open_adhoc(
    room_a_dir: &Path,
    owner_repo: &str,
    git_ref: Option<&str>,
    approve_spdx: Option<&str>,
    bundle_dir_override: Option<&Path>,
) -> Result<OpenAdhocReport, AppError> {
    let (owner, repo) = parse_owner_repo(owner_repo)?;
    let repo_ep = format!("/repos/{owner}/{repo}");
    let repo_val = gh_api_json(&[&repo_ep])?;
    if repo_val.get("private").and_then(Value::as_bool) == Some(true) {
        return Err(AppError::policy(format!(
            "Repository '{owner}/{repo}' is private; ad-hoc Room A intake requires public OSS."
        )));
    }
    let default_branch = repo_val
        .get("default_branch")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::runtime("Missing default_branch in repository response."))?;
    let repo_spdx = repo_val
        .get("license")
        .and_then(|l| l.get("spdx_id"))
        .and_then(Value::as_str);

    let target_ref = git_ref
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_branch);
    let commit_ep = format!("/repos/{owner}/{repo}/commits/{target_ref}");
    let commit_val = gh_api_json(&[&commit_ep])?;
    let upstream_sha = commit_val
        .get("sha")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
        .ok_or_else(|| AppError::runtime("Missing sha in commit response."))?;
    if !is_lower_hex_len(&upstream_sha, 40) {
        return Err(AppError::runtime(format!(
            "Unexpected commit sha '{upstream_sha}'."
        )));
    }

    let tree_ep = format!("/repos/{owner}/{repo}/git/trees/{upstream_sha}?recursive=1");
    let tree_val = gh_api_json(&[&tree_ep])?;
    let matched = check_tree_license_entries(&tree_val)?;
    let _remaining = check_rate_limit(matched.len() as i64)?;

    let mut files = Vec::with_capacity(matched.len());
    for (path, blob_sha) in matched {
        let blob_ep = format!("/repos/{owner}/{repo}/git/blobs/{blob_sha}");
        let raw = gh_api_bytes(&[
            "--allow-escape-sequences",
            "-H",
            "Accept: application/vnd.github.raw+json",
            &blob_ep,
        ])?;
        if raw.len() > MAX_LICENSE_BLOB_BYTES {
            return Err(AppError::policy(format!(
                "Fetched license blob '{path}' size {} exceeds cap {MAX_LICENSE_BLOB_BYTES} bytes.",
                raw.len()
            )));
        }
        files.push((path, raw));
    }
    let gate = evaluate_license_blobs(repo_spdx, &files, approve_spdx)?;

    let yyyymmdd = format_utc_yyyymmdd(now_epoch_secs());
    let run_id = derive_run_id(&repo, &yyyymmdd, &upstream_sha)?;
    let bundle_dir = match bundle_dir_override {
        Some(p) => p.to_path_buf(),
        None => default_recast_bundle_dir(&run_id)?,
    };
    validate_bundle_location(&bundle_dir, room_a_dir)?;

    let checkout_dir = room_a_dir
        .join("adhoc")
        .join(format!("{owner}--{repo}@{upstream_sha}"));
    let remote_url = format!("https://github.com/{owner}/{repo}.git");
    open_detached_from_url(&checkout_dir, &remote_url, &upstream_sha, false)?;

    let meta = IntakeMeta {
        run_id: run_id.clone(),
        checkout_path: checkout_dir.clone(),
        upstream_repo: format!("{owner}/{repo}"),
        upstream_sha: upstream_sha.clone(),
        license_spdx: gate.license_spdx.clone(),
        license_digest_sha256: gate.license_digest_sha256.clone(),
        approved_noassertion: gate.approved_noassertion,
    };
    if let Err(e) = init_recast_bundle(&bundle_dir, room_a_dir, &meta) {
        let _ = remove_tree_safe(&checkout_dir);
        return Err(e);
    }

    Ok(OpenAdhocReport {
        run_id,
        checkout_path: checkout_dir,
        bundle_dir,
        upstream_repo: meta.upstream_repo,
        upstream_sha,
        license_spdx: gate.license_spdx,
        license_digest_sha256: gate.license_digest_sha256,
        approved_noassertion: gate.approved_noassertion,
    })
}

pub fn open_curated_with_bundle(
    room_a_dir: &Path,
    entry: &ManifestEntry,
    bundle_dir_override: Option<&Path>,
) -> Result<OpenAdhocReport, AppError> {
    let (owner, repo) = entry.upstream_owner_repo()?;
    let yyyymmdd = format_utc_yyyymmdd(now_epoch_secs());
    let run_id = derive_run_id(&entry.slug, &yyyymmdd, &entry.pinned_sha)?;
    let bundle_dir = match bundle_dir_override {
        Some(p) => p.to_path_buf(),
        None => default_recast_bundle_dir(&run_id)?,
    };
    validate_bundle_location(&bundle_dir, room_a_dir)?;
    let checkout_dir = open_repo(room_a_dir, entry)?;
    let spdx = if is_allowed_osi_spdx(&entry.license_notes) {
        canonical_spdx(&entry.license_notes)
            .unwrap_or(&entry.license_notes)
            .to_owned()
    } else {
        entry.license_tier.as_str().to_owned()
    };
    let meta = IntakeMeta {
        run_id: run_id.clone(),
        checkout_path: checkout_dir.clone(),
        upstream_repo: format!("{owner}/{repo}"),
        upstream_sha: entry.pinned_sha.clone(),
        license_spdx: spdx.clone(),
        license_digest_sha256: entry.license_digest_sha256.clone(),
        approved_noassertion: false,
    };
    if let Err(e) = init_recast_bundle(&bundle_dir, room_a_dir, &meta) {
        let _ = remove_tree_safe(&checkout_dir);
        return Err(e);
    }
    Ok(OpenAdhocReport {
        run_id,
        checkout_path: checkout_dir,
        bundle_dir,
        upstream_repo: meta.upstream_repo,
        upstream_sha: meta.upstream_sha,
        license_spdx: spdx,
        license_digest_sha256: meta.license_digest_sha256,
        approved_noassertion: false,
    })
}

fn validate_checkout_inside_room_a(checkout: &Path, room_a_dir: &Path) -> Result<(), AppError> {
    if !checkout.is_absolute() {
        return Err(AppError::policy(format!(
            "Checkout path '{}' must be absolute.",
            checkout.display()
        )));
    }
    if checkout
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(AppError::policy(format!(
            "Checkout path '{}' must not contain '..'.",
            checkout.display()
        )));
    }
    let adhoc_root = room_a_dir.join("adhoc");
    let repos_root = room_a_dir.join("repos");
    if !(checkout.starts_with(&adhoc_root) && checkout != adhoc_root)
        && !(checkout.starts_with(&repos_root) && checkout != repos_root)
    {
        return Err(AppError::policy(format!(
            "Checkout path '{}' is outside Room A adhoc/ and repos/ directories.",
            checkout.display()
        )));
    }
    Ok(())
}

fn parse_intake_meta(raw: &str) -> Result<IntakeMeta, AppError> {
    let val = json::parse(raw)?;
    let req_str = |key: &str| -> Result<String, AppError> {
        let s = val.get(key).and_then(Value::as_str).ok_or_else(|| {
            AppError::policy(format!("Missing string field '{key}' in .intake.json."))
        })?;
        if s.trim().is_empty() {
            return Err(AppError::policy(format!(
                "Empty field '{key}' in .intake.json."
            )));
        }
        Ok(s.to_owned())
    };
    let run_id = req_str("run_id")?;
    let checkout_path = PathBuf::from(req_str("checkout_path")?);
    let upstream_repo = req_str("upstream_repo")?;
    let upstream_sha = req_str("upstream_sha")?.to_ascii_lowercase();
    if !is_lower_hex_len(&upstream_sha, 40) {
        return Err(AppError::policy("Invalid upstream_sha in .intake.json."));
    }
    let license_spdx = req_str("license_spdx")?;
    let license_digest_sha256 = req_str("license_digest_sha256")?.to_ascii_lowercase();
    if !is_lower_hex_len(&license_digest_sha256, 64) {
        return Err(AppError::policy(
            "Invalid license_digest_sha256 in .intake.json.",
        ));
    }
    let approved_noassertion = val
        .get("approved_noassertion")
        .and_then(Value::as_bool)
        .ok_or_else(|| {
            AppError::policy("Missing boolean 'approved_noassertion' in .intake.json.")
        })?;
    Ok(IntakeMeta {
        run_id,
        checkout_path,
        upstream_repo,
        upstream_sha,
        license_spdx,
        license_digest_sha256,
        approved_noassertion,
    })
}

fn unmount_hint_for(room_a_dir: &Path) -> String {
    if cfg!(target_os = "macos") {
        format!("hdiutil detach '{}'", room_a_dir.display())
    } else {
        format!("umount '{}'", room_a_dir.display())
    }
}

pub fn close_recast_bundle(
    room_a_dir: &Path,
    bundle_dir: &Path,
) -> Result<CloseBundleReport, AppError> {
    validate_bundle_location(bundle_dir, room_a_dir)?;
    let bmeta = fs::symlink_metadata(bundle_dir).map_err(|e| {
        AppError::policy(format!(
            "Cannot stat bundle dir '{}': {e}",
            bundle_dir.display()
        ))
    })?;
    if bmeta.file_type().is_symlink() || !bmeta.file_type().is_dir() {
        return Err(AppError::policy(format!(
            "Bundle dir '{}' must be a regular non-symlink directory.",
            bundle_dir.display()
        )));
    }
    set_mode_owner_only(bundle_dir, true)?;

    let intake_path = bundle_dir.join(INTAKE_META_FILE);
    let intake_raw = read_regular_capped(&intake_path, MAX_INTAKE_META_BYTES, INTAKE_META_FILE)?;
    let meta = parse_intake_meta(&intake_raw)?;
    validate_checkout_inside_room_a(&meta.checkout_path, room_a_dir)?;

    let spec_path = bundle_dir.join("spec.md");
    let oracle_path = bundle_dir.join("oracle.yaml");
    let _ = read_regular_capped(&spec_path, MAX_SPEC_BYTES, "spec.md")?;
    let _ = read_regular_capped(&oracle_path, MAX_ORACLE_BYTES, "oracle.yaml")?;
    set_mode_owner_only(&spec_path, false)?;
    set_mode_owner_only(&oracle_path, false)?;

    let removed_checkout = match fs::symlink_metadata(&meta.checkout_path) {
        Ok(cm) => {
            if cm.file_type().is_symlink() {
                return Err(AppError::policy(format!(
                    "Refusing to remove symlinked checkout '{}'.",
                    meta.checkout_path.display()
                )));
            }
            remove_tree_safe(&meta.checkout_path)?;
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            return Err(AppError::runtime(format!(
                "Cannot inspect checkout '{}': {e}",
                meta.checkout_path.display()
            )));
        }
    };

    let spec_sha256 = sha256_file(&spec_path)?;
    let oracle_sha256 = sha256_file(&oracle_path)?;
    let closed_utc = format_utc_rfc3339(now_epoch_secs());

    let receipt_json = format!(
        "{{\n  \"schema\": {},\n  \"run_id\": {},\n  \"spec_sha256\": {},\n  \"oracle_sha256\": {},\n  \"upstream_repo\": {},\n  \"upstream_sha\": {},\n  \"license_spdx\": {},\n  \"license_digest_sha256\": {},\n  \"approved_noassertion\": {},\n  \"room_a_closed_utc\": {}\n}}\n",
        json::escape_string(RECAST_RECEIPT_SCHEMA),
        json::escape_string(&meta.run_id),
        json::escape_string(&spec_sha256),
        json::escape_string(&oracle_sha256),
        json::escape_string(&meta.upstream_repo),
        json::escape_string(&meta.upstream_sha),
        json::escape_string(&meta.license_spdx),
        json::escape_string(&meta.license_digest_sha256),
        meta.approved_noassertion,
        json::escape_string(&closed_utc)
    );
    let receipt_path = bundle_dir.join("receipt.json");
    write_atomic_private(&receipt_path, &receipt_json)?;
    let _ = fs::remove_file(&intake_path);
    let receipt_sha256 = sha256_file(&receipt_path)?;

    Ok(CloseBundleReport {
        run_id: meta.run_id,
        bundle_dir: bundle_dir.to_path_buf(),
        removed_checkout,
        receipt_sha256,
        spec_sha256,
        oracle_sha256,
        unmount_hint: unmount_hint_for(room_a_dir),
    })
}
