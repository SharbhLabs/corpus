//! GitHub REST API wrapper via `gh api` (`GH_PROMPT_DISABLED=1`) with pre-flight safety gates.

use crate::AppError;
use crate::git::{checkout_path, read_head_sha};
use crate::json::{self, Value};
use crate::manifest::{EntryStatus, ManifestEntry, ZERO_SHA40, ZERO_SHA64};
use crate::sha256::compute_license_digest;
use std::path::Path;
use std::process::{Command, Stdio};

const RATE_LIMIT_BUFFER: i64 = 50;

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

fn gh_cmd() -> Command {
    let mut cmd = Command::new("gh");
    cmd.env("GH_PROMPT_DISABLED", "1").stdin(Stdio::null());
    cmd
}

pub fn gh_api_bytes(args: &[&str]) -> Result<Vec<u8>, AppError> {
    let mut cmd = gh_cmd();
    cmd.arg("api");
    cmd.args(args);
    let out = cmd
        .output()
        .map_err(|e| AppError::runtime(format!("Failed to invoke gh api {:?}: {e}", args)))?;
    if !out.status.success() {
        return Err(AppError::runtime(format!(
            "gh api {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(out.stdout)
}

pub fn gh_api_json(args: &[&str]) -> Result<Value, AppError> {
    let bytes = gh_api_bytes(args)?;
    let text = String::from_utf8(bytes)
        .map_err(|e| AppError::runtime(format!("Non-UTF-8 response from gh api: {e}")))?;
    json::parse(&text)
}

pub fn check_rate_limit(estimated_calls: i64) -> Result<i64, AppError> {
    let val = gh_api_json(&["/rate_limit"])?;
    let remaining = val
        .get("resources")
        .and_then(|r| r.get("core"))
        .and_then(|c| c.get("remaining"))
        .and_then(Value::as_i64)
        .ok_or_else(|| AppError::runtime("Missing resources.core.remaining in /rate_limit."))?;
    let required = estimated_calls + RATE_LIMIT_BUFFER;
    if remaining < required {
        return Err(AppError::rate_limit(format!(
            "GitHub API rate-limit reserve not met: remaining={remaining}, required={required}."
        )));
    }
    Ok(remaining)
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
    targets.sort_by(|a, b| a.0.cmp(&b.0));

    let mut files: Vec<(String, Vec<u8>)> = Vec::with_capacity(targets.len());
    for (path, blob_sha) in targets {
        let blob_endpoint = format!("/repos/{owner}/{repo}/git/blobs/{blob_sha}");
        let raw = gh_api_bytes(&[
            "-H",
            "Accept: application/vnd.github.raw+json",
            &blob_endpoint,
        ])?;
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
