//! GitHub REST API wrapper via `gh api` (`GH_PROMPT_DISABLED=1`) with pre-flight safety gates.

use crate::AppError;
use crate::git::{checkout_path, read_head_sha};
use crate::json::{self, Value};
use crate::manifest::{EntryStatus, LicenseTier, Manifest, ManifestEntry, ZERO_SHA40, ZERO_SHA64};
use crate::sha256::compute_license_digest;
use std::collections::{BTreeSet, HashMap};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const RATE_LIMIT_BUFFER: i64 = 50;
static WAIT_ON_CORE_RATE_LIMIT: AtomicBool = AtomicBool::new(false);

pub fn set_wait_on_core_rate_limit(enabled: bool) {
    WAIT_ON_CORE_RATE_LIMIT.store(enabled, Ordering::Relaxed);
}

pub fn is_core_rate_limit_exceeded(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("api rate limit exceeded") && !lower.contains("secondary rate limit")
}

pub fn is_license_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower.starts_with("licenses/") || lower.contains("/licenses/") {
        return true;
    }
    let name = lower.rsplit('/').next().unwrap_or(lower.as_str());
    name.starts_with("license")
        || name.starts_with("copying")
        || name.starts_with("unlicense")
        || name.starts_with("notice")
}

pub fn is_british_licence_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower.starts_with("licences/") || lower.contains("/licences/") {
        return true;
    }
    let name = lower.rsplit('/').next().unwrap_or(lower.as_str());
    name.starts_with("licence")
}

fn gh_cmd() -> Command {
    let mut cmd = Command::new("gh");
    cmd.env("GH_PROMPT_DISABLED", "1").stdin(Stdio::null());
    cmd
}

fn is_transient_rate_limit(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("secondary rate limit")
        || lower.contains("was submitted too quickly")
        || lower.contains("http 429")
        || lower.contains("http 500")
        || lower.contains("http 502")
        || lower.contains("http 503")
        || lower.contains("unexpected end of json input")
        || lower.contains("operation timed out")
        || lower.contains("i/o timeout")
        || lower.contains("tls handshake timeout")
        || lower.contains("connection reset")
        || lower.contains("unexpected eof")
}

pub fn gh_api_bytes(args: &[&str]) -> Result<Vec<u8>, AppError> {
    gh_api_bytes_with_input(args, None)
}

pub fn gh_api_bytes_with_input(args: &[&str], input: Option<&str>) -> Result<Vec<u8>, AppError> {
    for attempt in 0..3 {
        let mut cmd = gh_cmd();
        cmd.arg("api").args(args);
        if input.is_some() {
            cmd.stdin(Stdio::piped());
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd
            .spawn()
            .map_err(|e| AppError::runtime(format!("Failed to invoke gh api {:?}: {e}", args)))?;
        if let Some(payload) = input
            && let Some(mut stdin) = child.stdin.take()
        {
            stdin.write_all(payload.as_bytes()).map_err(|e| {
                AppError::runtime(format!("Failed to write stdin for gh api {:?}: {e}", args))
            })?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| AppError::runtime(format!("Failed waiting for gh api {:?}: {e}", args)))?;
        if out.status.success() {
            return Ok(out.stdout);
        }
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        if is_core_rate_limit_exceeded(&stderr) {
            if attempt < 2
                && args != ["/rate_limit"]
                && WAIT_ON_CORE_RATE_LIMIT.load(Ordering::Relaxed)
            {
                let now_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let reset = fetch_rate_limit()
                    .map(|s| s.reset)
                    .unwrap_or(now_unix.saturating_add(60));
                let wait_secs = compute_reset_wait_secs(now_unix, reset);
                eprintln!(
                    "CORE RATE LIMIT HIT mid-request on {args:?}; sleeping {wait_secs}s until reset={reset}..."
                );
                thread::sleep(Duration::from_secs(wait_secs));
                continue;
            }
            return Err(AppError::rate_limit(format!(
                "gh api {:?} failed: {stderr}",
                args
            )));
        }
        if attempt < 2 && is_transient_rate_limit(&stderr) {
            eprintln!("WARN: GitHub transient/secondary limit hit; retrying in 15s...");
            thread::sleep(Duration::from_secs(15));
            continue;
        }
        return Err(AppError::runtime(format!(
            "gh api {:?} failed: {stderr}",
            args
        )));
    }
    Err(AppError::runtime(format!(
        "gh api {:?} failed after retry",
        args
    )))
}

pub fn gh_api_json(args: &[&str]) -> Result<Value, AppError> {
    let bytes = gh_api_bytes(args)?;
    let text = String::from_utf8(bytes)
        .map_err(|e| AppError::runtime(format!("Non-UTF-8 response from gh api: {e}")))?;
    json::parse(&text)
}

pub fn gh_api_json_with_input(args: &[&str], input: &str) -> Result<Value, AppError> {
    let bytes = gh_api_bytes_with_input(args, Some(input))?;
    let text = String::from_utf8(bytes)
        .map_err(|e| AppError::runtime(format!("Non-UTF-8 response from gh api: {e}")))?;
    json::parse(&text)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitStatus {
    pub remaining: i64,
    pub limit: i64,
    pub reset: i64,
}

pub fn fetch_rate_limit() -> Result<RateLimitStatus, AppError> {
    let val = gh_api_json(&["/rate_limit"])?;
    let core = val
        .get("resources")
        .and_then(|r| r.get("core"))
        .ok_or_else(|| AppError::runtime("Missing resources.core in /rate_limit."))?;
    let remaining = core
        .get("remaining")
        .and_then(Value::as_i64)
        .ok_or_else(|| AppError::runtime("Missing resources.core.remaining in /rate_limit."))?;
    let limit = core.get("limit").and_then(Value::as_i64).unwrap_or(5000);
    let reset = core.get("reset").and_then(Value::as_i64).unwrap_or(0);
    Ok(RateLimitStatus {
        remaining,
        limit,
        reset,
    })
}

pub fn compute_reset_wait_secs(now_unix: i64, reset_unix: i64) -> u64 {
    let delta = reset_unix.saturating_sub(now_unix).max(0) as u64;
    delta.saturating_add(5).min(3700)
}

pub fn check_rate_limit(estimated_calls: i64) -> Result<i64, AppError> {
    let status = ensure_rate_limit_or_wait(estimated_calls, false)?;
    Ok(status.remaining)
}

pub fn ensure_rate_limit_or_wait(
    min_remaining: i64,
    wait_for_reset: bool,
) -> Result<RateLimitStatus, AppError> {
    let status = fetch_rate_limit()?;
    let required = min_remaining.max(0) + RATE_LIMIT_BUFFER;
    if status.remaining >= required {
        return Ok(status);
    }
    if !wait_for_reset {
        return Err(AppError::rate_limit(format!(
            "GitHub API rate-limit reserve not met: remaining={}, required={required}, reset={}.",
            status.remaining, status.reset
        )));
    }
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let wait_secs = compute_reset_wait_secs(now_unix, status.reset);
    eprintln!(
        "RATE LIMIT: remaining={} < required={required}; sleeping {wait_secs}s until reset={}...",
        status.remaining, status.reset
    );
    thread::sleep(Duration::from_secs(wait_secs));
    let fresh = fetch_rate_limit()?;
    if fresh.remaining < required {
        return Err(AppError::rate_limit(format!(
            "GitHub API rate-limit reserve still not met after waiting: remaining={}, required={required}, reset={}.",
            fresh.remaining, fresh.reset
        )));
    }
    Ok(fresh)
}

#[derive(Debug, Clone)]
pub struct CompareStatus {
    pub status: String,
    pub ahead_by: i64,
    pub behind_by: i64,
    pub base_sha: String,
    pub head_sha: String,
}

pub fn compare_refs(
    owner: &str,
    repo: &str,
    base: &str,
    head: &str,
) -> Result<CompareStatus, AppError> {
    let endpoint = format!("/repos/{owner}/{repo}/compare/{base}...{head}");
    let val = gh_api_json(&[&endpoint])?;
    let status = val
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let ahead_by = val
        .get("ahead_by")
        .and_then(Value::as_i64)
        .ok_or_else(|| AppError::runtime("Missing ahead_by in compare response."))?;
    let behind_by = val
        .get("behind_by")
        .and_then(Value::as_i64)
        .ok_or_else(|| AppError::runtime("Missing behind_by in compare response."))?;
    let base_sha = val
        .get("base_commit")
        .and_then(|c| c.get("sha"))
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::runtime("Missing base_commit.sha in compare response."))?
        .to_ascii_lowercase();
    let head_sha = val
        .get("merge_base_commit")
        .and_then(|c| c.get("sha"))
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::runtime("Missing merge_base_commit.sha in compare response."))?
        .to_ascii_lowercase();
    Ok(CompareStatus {
        status,
        ahead_by,
        behind_by,
        base_sha,
        head_sha,
    })
}

pub fn compare_upstream_and_fork(
    owner: &str,
    repo: &str,
    branch: &str,
) -> Result<CompareStatus, AppError> {
    let head = format!("SharbhLabs:{branch}");
    compare_refs(owner, repo, branch, &head)
}

pub fn fetch_branch_sha(owner: &str, repo: &str, branch: &str) -> Result<String, AppError> {
    let endpoint = format!("/repos/{owner}/{repo}/branches/{branch}");
    let val = gh_api_json(&[&endpoint])?;
    val.get("commit")
        .and_then(|c| c.get("sha"))
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
        .ok_or_else(|| {
            AppError::runtime(format!("Missing commit.sha for {owner}/{repo}:{branch}."))
        })
}

pub fn compute_upstream_license_digest(
    owner: &str,
    repo: &str,
    sha: &str,
) -> Result<(String, usize), AppError> {
    let endpoint = format!("/repos/{owner}/{repo}/git/trees/{sha}?recursive=1");
    let tree_val = gh_api_json(&[&endpoint])?;
    if tree_val.get("truncated").and_then(Value::as_bool) == Some(true) {
        return Err(AppError::policy(format!(
            "Upstream tree for {owner}/{repo}@{sha} is truncated; failing closed."
        )));
    }
    let items = tree_val
        .get("tree")
        .and_then(Value::as_array)
        .ok_or_else(|| AppError::runtime("Missing tree array in git/trees response."))?;

    let mut targets: Vec<(String, String)> = Vec::new();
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
        let Some(blob_sha) = item.get("sha").and_then(Value::as_str) else {
            continue;
        };
        if is_license_path(path) {
            targets.push((path.to_owned(), blob_sha.to_owned()));
        }
    }
    if targets.is_empty() {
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
            let Some(blob_sha) = item.get("sha").and_then(Value::as_str) else {
                continue;
            };
            if is_british_licence_path(path) {
                targets.push((path.to_owned(), blob_sha.to_owned()));
            }
        }
    }
    targets.sort_by(|a, b| a.0.cmp(&b.0));

    let mut blob_cache: HashMap<String, Vec<u8>> = HashMap::new();
    let mut files: Vec<(String, Vec<u8>)> = Vec::with_capacity(targets.len());
    for (path, blob_sha) in targets {
        let raw = if let Some(cached) = blob_cache.get(&blob_sha) {
            cached.clone()
        } else {
            let blob_endpoint = format!("/repos/{owner}/{repo}/git/blobs/{blob_sha}");
            let fetched = gh_api_bytes(&[
                "--allow-escape-sequences",
                "-H",
                "Accept: application/vnd.github.raw+json",
                &blob_endpoint,
            ])?;
            blob_cache.insert(blob_sha, fetched.clone());
            fetched
        };
        files.push((path, raw));
    }
    let count = files.len();
    let digest = compute_license_digest(&files);
    Ok((digest, count))
}

pub fn merge_upstream(slug: &str, branch: &str) -> Result<String, AppError> {
    let endpoint = format!("/repos/SharbhLabs/{slug}/merge-upstream");
    let branch_arg = format!("branch={branch}");
    let val = gh_api_json(&["-X", "POST", &endpoint, "-f", &branch_arg])?;
    let merge_type = val
        .get("merge_type")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    if merge_type != "fast-forward" && merge_type != "none" {
        return Err(AppError::policy(format!(
            "Fork SharbhLabs/{slug} merge-upstream returned unexpected merge_type '{merge_type}'."
        )));
    }
    Ok(merge_type.to_owned())
}

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub slug: String,
    pub branch: String,
    pub pinned_sha: String,
    pub fork_sha: String,
    pub ahead_by: i64,
    pub branches: usize,
    pub actions_enabled: bool,
    pub has_issues: bool,
    pub license_files: usize,
    pub license_digest: String,
    pub license_drift: bool,
    pub local_sha_ok: bool,
    pub ok: bool,
}

impl VerifyReport {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"slug\":{},\"branch\":{},\"pinned_sha\":{},\"fork_sha\":{},\"ahead_by\":{},\"branches\":{},\"actions_enabled\":{},\"has_issues\":{},\"license_files\":{},\"license_digest\":{},\"license_drift\":{},\"local_sha_ok\":{},\"ok\":{}}}",
            json::escape_string(&self.slug),
            json::escape_string(&self.branch),
            json::escape_string(&self.pinned_sha),
            json::escape_string(&self.fork_sha),
            self.ahead_by,
            self.branches,
            self.actions_enabled,
            self.has_issues,
            self.license_files,
            json::escape_string(&self.license_digest),
            self.license_drift,
            self.local_sha_ok,
            self.ok
        )
    }
}

pub fn verify_fork(entry: &ManifestEntry, room_a_dir: &Path) -> Result<VerifyReport, AppError> {
    let (owner, repo) = entry.upstream_owner_repo()?;
    let cmp = compare_upstream_and_fork(&owner, &repo, &entry.default_branch)?;
    let fork_sha = fetch_branch_sha("SharbhLabs", &entry.slug, &entry.default_branch)?;

    let repo_ep = format!("/repos/SharbhLabs/{}", entry.slug);
    let repo_val = gh_api_json(&[&repo_ep])?;
    let has_issues = repo_val
        .get("has_issues")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let branches_ep = format!("/repos/SharbhLabs/{}/branches", entry.slug);
    let branches = gh_api_json(&[&branches_ep])?
        .as_array()
        .map_or(0, |items| items.len());

    let actions_ep = format!("/repos/SharbhLabs/{}/actions/permissions", entry.slug);
    let actions_enabled = gh_api_json(&[&actions_ep])?
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let (license_digest, license_files) =
        compute_upstream_license_digest(&owner, &repo, &fork_sha)?;
    let license_drift = entry.license_digest_sha256 != license_digest;

    let local_dir = checkout_path(room_a_dir, entry);
    let local_sha_ok = if local_dir.is_dir() {
        read_head_sha(&local_dir).is_ok_and(|s| s == entry.pinned_sha)
    } else {
        true
    };

    let ok = cmp.ahead_by == 0
        && branches == 1
        && !actions_enabled
        && !has_issues
        && !license_drift
        && fork_sha == entry.pinned_sha
        && local_sha_ok;

    Ok(VerifyReport {
        slug: entry.slug.clone(),
        branch: entry.default_branch.clone(),
        pinned_sha: entry.pinned_sha.clone(),
        fork_sha,
        ahead_by: cmp.ahead_by,
        branches,
        actions_enabled,
        has_issues,
        license_files,
        license_digest,
        license_drift,
        local_sha_ok,
        ok,
    })
}

pub enum SyncOutcome {
    Updated {
        slug: String,
        old_sha: String,
        new_sha: String,
        digest: String,
        license_files: usize,
        merge_type: String,
    },
    Unchanged {
        slug: String,
        sha: String,
        digest: String,
    },
    Quarantined {
        slug: String,
        reason: String,
        candidate_digest: String,
        candidate_sha: String,
    },
}

pub fn sync_entry(
    entry: &mut ManifestEntry,
    approve_license: Option<&str>,
) -> Result<SyncOutcome, AppError> {
    let (owner, repo) = entry.upstream_owner_repo()?;
    let cmp = compare_upstream_and_fork(&owner, &repo, &entry.default_branch)?;
    if cmp.ahead_by != 0 || cmp.status == "diverged" {
        return Err(AppError::policy(format!(
            "Fork SharbhLabs/{} diverged or has custom commits (status={}, ahead_by={}, behind_by={}).",
            entry.slug, cmp.status, cmp.ahead_by, cmp.behind_by
        )));
    }
    if entry.pinned_sha != ZERO_SHA40 {
        let pin_cmp = compare_refs(&owner, &repo, &entry.pinned_sha, &entry.default_branch)?;
        if pin_cmp.behind_by > 0 || pin_cmp.status == "diverged" {
            return Err(AppError::policy(format!(
                "Upstream {owner}/{repo}:{} force-pushed relative to pinned_sha {} (status={}, behind_by={}).",
                entry.default_branch, entry.pinned_sha, pin_cmp.status, pin_cmp.behind_by
            )));
        }
    }
    let upstream_sha = fetch_branch_sha(&owner, &repo, &entry.default_branch)?;
    let (candidate_digest, license_files) =
        compute_upstream_license_digest(&owner, &repo, &upstream_sha)?;

    let is_initial = entry.pinned_sha == ZERO_SHA40 && entry.license_digest_sha256 == ZERO_SHA64;
    let approved = approve_license.is_some_and(|a| a.eq_ignore_ascii_case(&candidate_digest));

    if !is_initial && entry.license_digest_sha256 != candidate_digest && !approved {
        entry.status = EntryStatus::Quarantined;
        return Ok(SyncOutcome::Quarantined {
            slug: entry.slug.clone(),
            reason: format!(
                "license digest changed (manifest={}, upstream={})",
                entry.license_digest_sha256, candidate_digest
            ),
            candidate_digest,
            candidate_sha: upstream_sha,
        });
    }

    let merge_type = if cmp.behind_by > 0 {
        match merge_upstream(&entry.slug, &entry.default_branch) {
            Ok(mt) => mt,
            Err(err) if err.message.contains("Repository rule violations found") => {
                if is_initial {
                    eprintln!(
                        "WARN {}: upstream merge blocked by rule/workflow scope (run `gh auth refresh -s workflow` to fast-forward `.github/workflows/*`); pinning current clean fork SHA.",
                        entry.slug
                    );
                    "deferred-initial".to_owned()
                } else {
                    return Err(AppError::policy(format!(
                        "Fork SharbhLabs/{} merge-upstream blocked (upstream commits may touch `.github/workflows/*`; run `gh auth refresh -s workflow`): {}",
                        entry.slug, err.message
                    )));
                }
            }
            Err(err) => return Err(err),
        }
    } else {
        "none".to_owned()
    };
    let fork_sha = fetch_branch_sha("SharbhLabs", &entry.slug, &entry.default_branch)?;
    let (final_digest, final_count) = if fork_sha != upstream_sha {
        let (d, c) = compute_upstream_license_digest(&owner, &repo, &fork_sha)?;
        if !is_initial
            && entry.license_digest_sha256 != d
            && !approve_license.is_some_and(|a| a.eq_ignore_ascii_case(&d))
        {
            entry.status = EntryStatus::Quarantined;
            return Ok(SyncOutcome::Quarantined {
                slug: entry.slug.clone(),
                reason: format!("TOCTOU license digest changed after merge-upstream ({d})"),
                candidate_digest: d,
                candidate_sha: fork_sha,
            });
        }
        (d, c)
    } else {
        (candidate_digest, license_files)
    };

    let old_sha = entry.pinned_sha.clone();
    let changed = old_sha != fork_sha
        || entry.license_digest_sha256 != final_digest
        || (approved && entry.status == EntryStatus::Quarantined);
    entry.pinned_sha = fork_sha.clone();
    entry.license_digest_sha256 = final_digest.clone();
    if is_initial || approved {
        entry.status = EntryStatus::Active;
    }

    if changed {
        Ok(SyncOutcome::Updated {
            slug: entry.slug.clone(),
            old_sha,
            new_sha: fork_sha,
            digest: final_digest,
            license_files: final_count,
            merge_type,
        })
    } else {
        Ok(SyncOutcome::Unchanged {
            slug: entry.slug.clone(),
            sha: fork_sha,
            digest: final_digest,
        })
    }
}

pub fn submit_swh_save(upstream_url: &str) -> Result<String, AppError> {
    let trimmed = upstream_url.trim().trim_end_matches('/');
    let clean = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    if !clean.starts_with("https://") || clean.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(AppError::policy(format!(
            "Invalid upstream URL for Software Heritage Save Code Now: '{upstream_url}'."
        )));
    }
    let endpoint =
        format!("https://archive.softwareheritage.org/api/1/origin/save/git/url/{clean}/");
    let out = Command::new("curl")
        .args(["-fsSL", "--max-time", "20", "-X", "POST", &endpoint])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| AppError::runtime(format!("Failed to invoke curl for SWH: {e}")))?;
    if !out.status.success() {
        return Err(AppError::runtime(format!(
            "SWH Save Code Now request failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let text = String::from_utf8(out.stdout)
        .map_err(|e| AppError::runtime(format!("Non-UTF-8 response from SWH: {e}")))?;
    let val = json::parse(&text)?;
    let status = val
        .get("save_request_status")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    Ok(status)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntakeCandidate {
    pub slug: String,
    pub owner_repo: String,
    pub license_tier: LicenseTier,
    pub license_notes: String,
}

fn valid_slug_chars(slug: &str) -> bool {
    !slug.is_empty()
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_owner_repo(raw: &str) -> bool {
    let Some((owner, repo)) = raw.split_once('/') else {
        return false;
    };
    !owner.is_empty()
        && !repo.is_empty()
        && !repo.contains('/')
        && !raw.bytes().any(|b| b <= b' ' || b == 0x7f)
}

pub fn parse_intake_tsv(text: &str) -> Result<Vec<IntakeCandidate>, AppError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = raw_line.split('\t').collect();
        if parts.len() != 4 {
            return Err(AppError::policy(format!(
                "Intake TSV line {line_no}: expected 4 tab-separated columns (slug, owner/repo, tier, notes), got {}.",
                parts.len()
            )));
        }
        let slug = parts[0].trim();
        if !valid_slug_chars(slug) {
            return Err(AppError::policy(format!(
                "Intake TSV line {line_no}: invalid slug '{slug}'."
            )));
        }
        if !seen.insert(slug.to_owned()) {
            return Err(AppError::policy(format!(
                "Intake TSV line {line_no}: duplicate slug '{slug}'."
            )));
        }
        let owner_repo = parts[1].trim();
        if !valid_owner_repo(owner_repo) {
            return Err(AppError::policy(format!(
                "Intake TSV line {line_no}: invalid owner/repo '{owner_repo}'."
            )));
        }
        let license_tier = LicenseTier::parse(parts[2].trim())?;
        let license_notes = parts[3].trim().to_owned();
        out.push(IntakeCandidate {
            slug: slug.to_owned(),
            owner_repo: owner_repo.to_owned(),
            license_tier,
            license_notes,
        });
    }
    Ok(out)
}

pub enum IntakeOutcome {
    Added {
        slug: String,
        upstream: String,
        pinned_sha: String,
        license_files: usize,
    },
    AlreadyPresent {
        slug: String,
    },
    Skipped {
        slug: String,
        reason: String,
    },
}

fn gh_repo_fork(full_name: &str, slug: &str) -> Result<(), AppError> {
    let out = gh_cmd()
        .args([
            "repo",
            "fork",
            full_name,
            "--org",
            "SharbhLabs",
            "--fork-name",
            slug,
            "--default-branch-only",
            "--clone=false",
        ])
        .output()
        .map_err(|e| AppError::runtime(format!("Failed to invoke gh repo fork: {e}")))?;
    if !out.status.success() {
        return Err(AppError::runtime(format!(
            "gh repo fork {full_name} --fork-name {slug} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

fn harden_fork(slug: &str) -> Result<(), AppError> {
    let repo_ep = format!("/repos/SharbhLabs/{slug}");
    gh_api_json(&[
        "-X",
        "PATCH",
        &repo_ep,
        "-F",
        "has_issues=false",
        "-F",
        "has_wiki=false",
        "-F",
        "has_projects=false",
        "-F",
        "has_discussions=false",
        "-F",
        "allow_merge_commit=false",
        "-F",
        "allow_rebase_merge=false",
        "-F",
        "allow_auto_merge=false",
        "-F",
        "allow_squash_merge=true",
    ])?;

    let topics_ep = format!("/repos/SharbhLabs/{slug}/topics");
    let _ = gh_api_json(&[
        "-X",
        "PUT",
        &topics_ep,
        "-f",
        "names[]=read-only-upstream-snapshot",
        "-f",
        "names[]=zero-patches",
        "-f",
        "names[]=not-used-by-tantrh",
    ])?;

    let vuln_ep = format!("/repos/SharbhLabs/{slug}/vulnerability-alerts");
    let _ = gh_api_bytes(&["-X", "DELETE", &vuln_ep]);

    let rulesets_ep = format!("/repos/SharbhLabs/{slug}/rulesets");
    let existing = gh_api_json(&[&rulesets_ep])?;
    let mut has_ro = false;
    let mut has_pr = false;
    if let Some(items) = existing.as_array() {
        for item in items {
            match item.get("name").and_then(Value::as_str) {
                Some("zero-commit-read-only-snapshot") => has_ro = true,
                Some("pr-only-admin-sync") => has_pr = true,
                _ => {}
            }
        }
    }
    if !has_ro {
        let ro_payload = r#"{"name":"zero-commit-read-only-snapshot","target":"branch","enforcement":"active","conditions":{"ref_name":{"include":["refs/heads/*"],"exclude":[]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"}],"bypass_actors":[]}"#;
        let _ = gh_api_json_with_input(&["-X", "POST", &rulesets_ep, "--input", "-"], ro_payload)?;
    }
    if !has_pr {
        let pr_payload = r#"{"name":"pr-only-admin-sync","target":"branch","enforcement":"active","conditions":{"ref_name":{"include":["refs/heads/*"],"exclude":[]}},"rules":[{"type":"pull_request","parameters":{"required_approving_review_count":1,"dismiss_stale_reviews_on_push":false,"require_code_owner_review":false,"require_last_push_approval":false,"required_review_thread_resolution":false}}],"bypass_actors":[{"actor_id":5,"actor_type":"RepositoryRole","bypass_mode":"always"}]}"#;
        let _ = gh_api_json_with_input(&["-X", "POST", &rulesets_ep, "--input", "-"], pr_payload)?;
    }
    Ok(())
}

pub fn intake_candidate(
    candidate: &IntakeCandidate,
    manifest: &mut Manifest,
    manifest_path: &Path,
    seen_sources: &mut BTreeSet<String>,
    min_pushed_date: &str,
    pacing_ms: u64,
) -> Result<IntakeOutcome, AppError> {
    if manifest.find(&candidate.slug).is_some() {
        return Ok(IntakeOutcome::AlreadyPresent {
            slug: candidate.slug.clone(),
        });
    }

    let (owner, repo) = candidate.owner_repo.split_once('/').ok_or_else(|| {
        AppError::policy(format!("Invalid owner/repo '{}'.", candidate.owner_repo))
    })?;
    let up_ep = format!("/repos/{owner}/{repo}");
    let up_val = match gh_api_json(&[&up_ep]) {
        Ok(v) => v,
        Err(e) => {
            return Ok(IntakeOutcome::Skipped {
                slug: candidate.slug.clone(),
                reason: format!("unreachable_or_404: {}", e.message),
            });
        }
    };

    if up_val.get("private").and_then(Value::as_bool) == Some(true) {
        return Ok(IntakeOutcome::Skipped {
            slug: candidate.slug.clone(),
            reason: "private".to_owned(),
        });
    }
    if up_val.get("archived").and_then(Value::as_bool) == Some(true) {
        return Ok(IntakeOutcome::Skipped {
            slug: candidate.slug.clone(),
            reason: "archived".to_owned(),
        });
    }
    let pushed_at = up_val
        .get("pushed_at")
        .and_then(Value::as_str)
        .unwrap_or("");
    let pushed_date = &pushed_at[..pushed_at.len().min(10)];
    if pushed_date.is_empty() || pushed_date < min_pushed_date {
        return Ok(IntakeOutcome::Skipped {
            slug: candidate.slug.clone(),
            reason: format!("stale: pushed_at={pushed_at}"),
        });
    }

    let full_name = up_val
        .get("full_name")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            AppError::runtime(format!("Missing full_name for {}", candidate.owner_repo))
        })?
        .to_owned();
    let default_branch = up_val
        .get("default_branch")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            AppError::runtime(format!(
                "Missing default_branch for {}",
                candidate.owner_repo
            ))
        })?
        .to_owned();
    let canonical_url = format!("https://github.com/{full_name}.git");
    if manifest
        .entries
        .iter()
        .any(|e| e.upstream_url.eq_ignore_ascii_case(&canonical_url))
    {
        return Ok(IntakeOutcome::Skipped {
            slug: candidate.slug.clone(),
            reason: format!("duplicate_upstream: {full_name}"),
        });
    }

    let full_lower = full_name.to_ascii_lowercase();
    let source_lower = if up_val.get("fork").and_then(Value::as_bool) == Some(true) {
        up_val
            .get("source")
            .and_then(|s| s.get("full_name"))
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
    } else {
        None
    };
    if seen_sources.contains(&full_lower) {
        return Ok(IntakeOutcome::Skipped {
            slug: candidate.slug.clone(),
            reason: format!("fork_network_collision: repo={full_name}"),
        });
    }
    if let Some(ref src) = source_lower
        && seen_sources.contains(src)
    {
        return Ok(IntakeOutcome::Skipped {
            slug: candidate.slug.clone(),
            reason: format!("fork_network_collision: source={src}"),
        });
    }

    let (canon_owner, canon_repo) = full_name.split_once('/').ok_or_else(|| {
        AppError::runtime(format!("Canonical full_name '{full_name}' missing '/'"))
    })?;
    let tree_ep =
        format!("/repos/{canon_owner}/{canon_repo}/git/trees/{default_branch}?recursive=1");
    let tree_val = gh_api_json(&[&tree_ep])?;
    if tree_val.get("truncated").and_then(Value::as_bool) == Some(true) {
        return Ok(IntakeOutcome::Skipped {
            slug: candidate.slug.clone(),
            reason: "truncated_tree".to_owned(),
        });
    }

    let fork_ep = format!("/repos/SharbhLabs/{}", candidate.slug);
    let fork_exists = gh_api_json(&[&fork_ep]).is_ok();
    if !fork_exists {
        gh_repo_fork(&full_name, &candidate.slug)?;
        let branch_ep = format!(
            "/repos/SharbhLabs/{}/branches/{default_branch}",
            candidate.slug
        );
        let mut ready = false;
        for _ in 0..15 {
            if gh_api_json(&[&branch_ep]).is_ok() {
                ready = true;
                break;
            }
            thread::sleep(Duration::from_secs(2));
        }
        if !ready {
            if gh_api_json(&[&fork_ep]).is_err() {
                return Ok(IntakeOutcome::Skipped {
                    slug: candidate.slug.clone(),
                    reason: "fork_network_alias".to_owned(),
                });
            }
            return Err(AppError::runtime(format!(
                "Fork SharbhLabs/{} branch '{default_branch}' did not become ready in 30s.",
                candidate.slug
            )));
        }
    }

    harden_fork(&candidate.slug)?;

    let mut entry = ManifestEntry {
        slug: candidate.slug.clone(),
        upstream_url: canonical_url,
        default_branch,
        pinned_sha: ZERO_SHA40.to_owned(),
        license_tier: candidate.license_tier,
        license_digest_sha256: ZERO_SHA64.to_owned(),
        license_notes: candidate.license_notes.clone(),
        status: EntryStatus::Active,
    };

    let license_files = match sync_entry(&mut entry, None)? {
        SyncOutcome::Updated { license_files, .. } => license_files,
        SyncOutcome::Unchanged { .. } => 0,
        SyncOutcome::Quarantined { reason, .. } => {
            return Err(AppError::policy(format!(
                "Unexpected quarantine during initial intake for {}: {reason}",
                candidate.slug
            )));
        }
    };

    let pinned_sha = entry.pinned_sha.clone();
    manifest.entries.push(entry);
    seen_sources.insert(full_lower);
    if let Some(src) = source_lower {
        seen_sources.insert(src);
    }
    manifest.save_atomic(manifest_path)?;

    if pacing_ms > 0 {
        thread::sleep(Duration::from_millis(pacing_ms));
    }

    Ok(IntakeOutcome::Added {
        slug: candidate.slug.clone(),
        upstream: full_name,
        pinned_sha,
        license_files,
    })
}

#[cfg(test)]
mod tests {
    use super::{compute_reset_wait_secs, is_core_rate_limit_exceeded, is_transient_rate_limit};

    #[test]
    fn compute_reset_wait_secs_handles_future_past_and_clamp() {
        assert_eq!(compute_reset_wait_secs(1000, 1120), 125);
        assert_eq!(compute_reset_wait_secs(1000, 900), 5);
        assert_eq!(compute_reset_wait_secs(1000, 1000), 5);
        assert_eq!(compute_reset_wait_secs(1000, 99999), 3700);
    }

    #[test]
    fn classifies_core_rate_limit_and_transient_errors() {
        assert!(is_core_rate_limit_exceeded(
            "gh: API rate limit exceeded for user ID 123 (HTTP 403)"
        ));
        assert!(!is_core_rate_limit_exceeded(
            "gh: You have exceeded a secondary rate limit (HTTP 403)"
        ));
        assert!(!is_transient_rate_limit(
            "gh: API rate limit exceeded for user ID 123 (HTTP 403)"
        ));
        assert!(is_transient_rate_limit(
            "gh: You have exceeded a secondary rate limit (HTTP 403)"
        ));
        assert!(is_transient_rate_limit("unexpected end of JSON input"));
        assert!(is_transient_rate_limit("failed: HTTP 500"));
        assert!(is_transient_rate_limit("failed: HTTP 502"));
        assert!(is_transient_rate_limit("failed: HTTP 503"));
        assert!(!is_transient_rate_limit("gh: Not Found (HTTP 404)"));
    }
}
