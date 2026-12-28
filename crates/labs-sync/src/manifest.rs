//! Strict parser and atomic writer for `manifest.yaml` (schema_version: 1).

use crate::AppError;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

pub const SCHEMA_VERSION: u32 = 1;
pub const ZERO_SHA40: &str = "0000000000000000000000000000000000000000";
pub const ZERO_SHA64: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LicenseTier {
    Permissive,
    Copyleft,
}

impl LicenseTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Permissive => "permissive",
            Self::Copyleft => "copyleft",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, AppError> {
        match raw {
            "permissive" => Ok(Self::Permissive),
            "copyleft" => Ok(Self::Copyleft),
            other => Err(AppError::policy(format!(
                "Invalid license_tier '{other}' (expected 'permissive' or 'copyleft')."
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryStatus {
    Active,
    Quarantined,
    Archived,
}

impl EntryStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Quarantined => "quarantined",
            Self::Archived => "archived",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, AppError> {
        match raw {
            "active" => Ok(Self::Active),
            "quarantined" => Ok(Self::Quarantined),
            "archived" => Ok(Self::Archived),
            other => Err(AppError::policy(format!(
                "Invalid status '{other}' (expected 'active', 'quarantined', or 'archived')."
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    pub slug: String,
    pub upstream_url: String,
    pub default_branch: String,
    pub pinned_sha: String,
    pub license_tier: LicenseTier,
    pub license_digest_sha256: String,
    pub license_notes: String,
    pub status: EntryStatus,
}

impl ManifestEntry {
    pub fn fork_url(&self) -> String {
        format!("https://github.com/SharbhLabs/{}.git", self.slug)
    }

    pub fn upstream_owner_repo(&self) -> Result<(String, String), AppError> {
        let stripped = self
            .upstream_url
            .strip_prefix("https://github.com/")
            .ok_or_else(|| {
                AppError::policy(format!(
                    "Entry '{}' upstream_url must start with https://github.com/.",
                    self.slug
                ))
            })?;
        let trimmed = stripped.strip_suffix(".git").unwrap_or(stripped);
        let (owner, repo) = trimmed.split_once('/').ok_or_else(|| {
            AppError::policy(format!(
                "Entry '{}' upstream_url must be https://github.com/<owner>/<repo>.git.",
                self.slug
            ))
        })?;
        if owner.is_empty() || repo.is_empty() || repo.contains('/') {
            return Err(AppError::policy(format!(
                "Entry '{}' has invalid GitHub owner/repo '{}'.",
                self.slug, trimmed
            )));
        }
        Ok((owner.to_owned(), repo.to_owned()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub schema_version: u32,
    pub entries: Vec<ManifestEntry>,
}

impl Manifest {
    pub fn load(path: &Path) -> Result<Self, AppError> {
        let text = fs::read_to_string(path).map_err(|e| {
            AppError::runtime(format!("Cannot read manifest {}: {e}", path.display()))
        })?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self, AppError> {
        let mut schema_version: Option<u32> = None;
        let mut in_entries = false;
        let mut raw_entries: Vec<RawEntry> = Vec::new();
        let mut current: Option<RawEntry> = None;

        for (idx, raw_line) in text.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = strip_comment(raw_line).trim();
            if trimmed.is_empty() {
                continue;
            }
            if !in_entries {
                if let Some(val) = trimmed.strip_prefix("schema_version:") {
                    let parsed = val.trim().parse::<u32>().map_err(|_| {
                        AppError::policy(format!("Invalid schema_version at line {line_no}."))
                    })?;
                    schema_version = Some(parsed);
                    continue;
                }
                if trimmed == "entries:" {
                    in_entries = true;
                    continue;
                }
                return Err(AppError::policy(format!(
                    "Unexpected manifest line {line_no}: '{trimmed}'."
                )));
            }

            if let Some(rest) = trimmed.strip_prefix("- ") {
                if let Some(prev) = current.take() {
                    raw_entries.push(prev);
                }
                let mut item = RawEntry::default();
                apply_kv(&mut item, rest.trim(), line_no)?;
                current = Some(item);
            } else {
                let item = current.as_mut().ok_or_else(|| {
                    AppError::policy(format!(
                        "Entry field without leading '- ' at line {line_no}."
                    ))
                })?;
                apply_kv(item, trimmed, line_no)?;
            }
        }
        if let Some(prev) = current.take() {
            raw_entries.push(prev);
        }

        let ver = schema_version
            .ok_or_else(|| AppError::policy("manifest.yaml is missing schema_version."))?;
        if ver != SCHEMA_VERSION {
            return Err(AppError::policy(format!(
                "Unsupported manifest schema_version {ver} (expected {SCHEMA_VERSION})."
            )));
        }
        let mut seen = BTreeSet::new();
        let mut entries = Vec::with_capacity(raw_entries.len());
        for raw in raw_entries {
            let entry = raw.finalize()?;
            if !seen.insert(entry.slug.clone()) {
                return Err(AppError::policy(format!(
                    "Duplicate slug '{}' in manifest.yaml.",
                    entry.slug
                )));
            }
            entries.push(entry);
        }
        Ok(Self {
            schema_version: ver,
            entries,
        })
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("schema_version: {}\n", self.schema_version));
        out.push_str("entries:\n");
        for e in &self.entries {
            out.push_str(&format!("  - slug: {}\n", e.slug));
            out.push_str(&format!("    upstream_url: {}\n", e.upstream_url));
            out.push_str(&format!("    default_branch: {}\n", e.default_branch));
            out.push_str(&format!("    pinned_sha: \"{}\"\n", e.pinned_sha));
            out.push_str(&format!("    license_tier: {}\n", e.license_tier.as_str()));
            out.push_str(&format!(
                "    license_digest_sha256: \"{}\"\n",
                e.license_digest_sha256
            ));
            out.push_str(&format!(
                "    license_notes: \"{}\"\n",
                escape_yaml_dq(&e.license_notes)
            ));
            out.push_str(&format!("    status: {}\n", e.status.as_str()));
        }
        out
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), AppError> {
        let parent = path.parent().ok_or_else(|| {
            AppError::runtime(format!("Manifest path {} has no parent.", path.display()))
        })?;
        let tmp = parent.join(format!(".manifest.yaml.tmp.{}", std::process::id()));
        fs::write(&tmp, self.render()).map_err(|e| {
            AppError::runtime(format!("Cannot write temp manifest {}: {e}", tmp.display()))
        })?;
        fs::rename(&tmp, path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            AppError::runtime(format!("Cannot rename manifest {}: {e}", path.display()))
        })?;
        Ok(())
    }

    pub fn find(&self, slug: &str) -> Option<&ManifestEntry> {
        self.entries.iter().find(|e| e.slug == slug)
    }

    pub fn find_mut(&mut self, slug: &str) -> Option<&mut ManifestEntry> {
        self.entries.iter_mut().find(|e| e.slug == slug)
    }
}

#[derive(Default)]
struct RawEntry {
    slug: Option<String>,
    upstream_url: Option<String>,
    default_branch: Option<String>,
    pinned_sha: Option<String>,
    license_tier: Option<String>,
    license_digest_sha256: Option<String>,
    license_notes: Option<String>,
    status: Option<String>,
}

impl RawEntry {
    fn finalize(self) -> Result<ManifestEntry, AppError> {
        let slug = req_field(self.slug, "slug")?;
        validate_slug(&slug)?;
        let upstream_url = req_field(self.upstream_url, "upstream_url")?;
        let default_branch = req_field(self.default_branch, "default_branch")?;
        if default_branch.is_empty()
            || default_branch.contains("..")
            || default_branch.starts_with('-')
        {
            return Err(AppError::policy(format!(
                "Entry '{slug}' has invalid default_branch '{default_branch}'."
            )));
        }
        let pinned_sha = req_field(self.pinned_sha, "pinned_sha")?.to_ascii_lowercase();
        validate_hex(&slug, "pinned_sha", &pinned_sha, 40)?;
        let license_tier = LicenseTier::parse(&req_field(self.license_tier, "license_tier")?)?;
        let license_digest_sha256 =
            req_field(self.license_digest_sha256, "license_digest_sha256")?.to_ascii_lowercase();
        validate_hex(&slug, "license_digest_sha256", &license_digest_sha256, 64)?;
        let license_notes = self.license_notes.unwrap_or_default();
        let status = EntryStatus::parse(&req_field(self.status, "status")?)?;

        let entry = ManifestEntry {
            slug,
            upstream_url,
            default_branch,
            pinned_sha,
            license_tier,
            license_digest_sha256,
            license_notes,
            status,
        };
        let _ = entry.upstream_owner_repo()?;
        Ok(entry)
    }
}

fn req_field(opt: Option<String>, name: &str) -> Result<String, AppError> {
    opt.ok_or_else(|| AppError::policy(format!("Manifest entry missing required field '{name}'.")))
}

fn apply_kv(entry: &mut RawEntry, line: &str, line_no: usize) -> Result<(), AppError> {
    let (key, raw_val) = line.split_once(':').ok_or_else(|| {
        AppError::policy(format!(
            "Invalid manifest key-value at line {line_no}: '{line}'."
        ))
    })?;
    let val = unquote(raw_val.trim())?;
    match key.trim() {
        "slug" => entry.slug = Some(val),
        "upstream_url" => entry.upstream_url = Some(val),
        "default_branch" => entry.default_branch = Some(val),
        "pinned_sha" => entry.pinned_sha = Some(val),
        "license_tier" => entry.license_tier = Some(val),
        "license_digest_sha256" => entry.license_digest_sha256 = Some(val),
        "license_notes" => entry.license_notes = Some(val),
        "status" => entry.status = Some(val),
        other => {
            return Err(AppError::policy(format!(
                "Unknown manifest field '{other}' at line {line_no}."
            )));
        }
    }
    Ok(())
}

fn validate_slug(slug: &str) -> Result<(), AppError> {
    let ok = !slug.is_empty()
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !ok {
        return Err(AppError::policy(format!(
            "Invalid slug '{slug}' (expected lowercase ASCII letters, digits, and '-')."
        )));
    }
    Ok(())
}

fn validate_hex(slug: &str, field: &str, val: &str, len: usize) -> Result<(), AppError> {
    if val.len() != len || !val.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::policy(format!(
            "Entry '{slug}' field '{field}' must be {len} hex characters (got '{val}')."
        )));
    }
    Ok(())
}

fn strip_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn unquote(raw: &str) -> Result<String, AppError> {
    if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some(other) => {
                        return Err(AppError::policy(format!(
                            "Unsupported escape '\\{other}' in manifest.yaml."
                        )));
                    }
                    None => {
                        return Err(AppError::policy(
                            "Trailing backslash in quoted manifest value.",
                        ));
                    }
                }
            } else {
                out.push(ch);
            }
        }
        Ok(out)
    } else if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        Ok(inner.to_owned())
    } else {
        Ok(raw.to_owned())
    }
}

fn escape_yaml_dq(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}
