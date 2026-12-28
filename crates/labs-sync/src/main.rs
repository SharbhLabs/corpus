use labs_sync::git::{RoomALock, close_repo, open_repo, resolve_room_a_dir};
use labs_sync::github::{SyncOutcome, check_rate_limit, sync_entry, verify_fork};
use labs_sync::json;
use labs_sync::manifest::Manifest;
use labs_sync::{AppError, ExitKind};
use std::env;
use std::process::ExitCode;

fn print_usage() {
    println!("Usage:");
    println!("  labs-sync open <slug>");
    println!("  labs-sync close <slug>");
    println!("  labs-sync sync <slug>|--all [--approve-license <sha256>] [--verify] [--json]");
}

fn run() -> Result<(), AppError> {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Err(AppError::policy("Missing subcommand."));
    };
    if matches!(cmd, "-h" | "--help" | "help") {
        print_usage();
        return Ok(());
    }

    let room_a_dir = resolve_room_a_dir()?;
    let manifest_path = room_a_dir.join("corpus").join("manifest.yaml");
    let _lock = RoomALock::acquire(&room_a_dir)?;
    let mut manifest = Manifest::load(&manifest_path)?;

    match cmd {
        "open" => {
            let slug = args
                .get(1)
                .ok_or_else(|| AppError::policy("Usage: labs-sync open <slug>"))?;
            let entry = manifest
                .find(slug)
                .ok_or_else(|| AppError::policy(format!("Unknown slug '{slug}'.")))?;
            let path = open_repo(&room_a_dir, entry)?;
            println!(
                "OK: opened {} at {} (detached, read-only, push=no_push)",
                slug,
                path.display()
            );
            Ok(())
        }
        "close" => {
            let slug = args
                .get(1)
                .ok_or_else(|| AppError::policy("Usage: labs-sync close <slug>"))?;
            let entry = manifest
                .find(slug)
                .ok_or_else(|| AppError::policy(format!("Unknown slug '{slug}'.")))?;
            let removed = close_repo(&room_a_dir, entry)?;
            if removed {
                println!("OK: closed {slug}");
            } else {
                println!("OK: {slug} was not open");
            }
            Ok(())
        }
        "sync" => run_sync(&args[1..], &room_a_dir, &manifest_path, &mut manifest),
        other => {
            print_usage();
            Err(AppError::policy(format!("Unknown subcommand '{other}'.")))
        }
    }
}

fn run_sync(
    args: &[String],
    room_a_dir: &std::path::Path,
    manifest_path: &std::path::Path,
    manifest: &mut Manifest,
) -> Result<(), AppError> {
    let mut target_slug: Option<String> = None;
    let mut sync_all = false;
    let mut approve_license: Option<String> = None;
    let mut verify = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--all" => sync_all = true,
            "--verify" => verify = true,
            "--json" => as_json = true,
            "--approve-license" => {
                let val = args.get(i + 1).ok_or_else(|| {
                    AppError::policy(
                        "--approve-license requires a 64-character SHA-256 hex digest.",
                    )
                })?;
                approve_license = Some(val.to_ascii_lowercase());
                i += 1;
            }
            other if other.starts_with('-') => {
                return Err(AppError::policy(format!("Unknown flag '{other}'.")));
            }
            slug => {
                if target_slug.is_some() {
                    return Err(AppError::policy("Specify only one <slug> or --all."));
                }
                target_slug = Some(slug.to_owned());
            }
        }
        i += 1;
    }

    if sync_all == target_slug.is_some() {
        return Err(AppError::policy(
            "Usage: labs-sync sync <slug>|--all [--approve-license <sha256>] [--verify] [--json]",
        ));
    }

    let slugs: Vec<String> = if sync_all {
        manifest.entries.iter().map(|e| e.slug.clone()).collect()
    } else if let Some(s) = target_slug {
        if manifest.find(&s).is_none() {
            return Err(AppError::policy(format!("Unknown slug '{s}'.")));
        }
        vec![s]
    } else {
        Vec::new()
    };

    let estimated_calls = (slugs.len() as i64) * if verify { 12 } else { 6 };
    let _remaining = check_rate_limit(estimated_calls)?;

    let mut any_quarantined = false;
    let mut any_verify_failed = false;
    let mut manifest_dirty = false;
    let mut verify_reports = Vec::new();

    for slug in &slugs {
        let entry = manifest
            .find_mut(slug)
            .ok_or_else(|| AppError::runtime(format!("Missing manifest entry '{slug}'.")))?;

        if !verify {
            match sync_entry(entry, approve_license.as_deref())? {
                SyncOutcome::Updated {
                    slug,
                    old_sha,
                    new_sha,
                    digest,
                    license_files,
                    merge_type,
                } => {
                    manifest_dirty = true;
                    println!(
                        "UPDATED {slug}: {old_sha} -> {new_sha} ({merge_type}, license_files={license_files}, digest={digest})"
                    );
                }
                SyncOutcome::Unchanged { slug, sha, digest } => {
                    println!("UNCHANGED {slug}: {sha} (digest={digest})");
                }
                SyncOutcome::Quarantined {
                    slug,
                    reason,
                    candidate_digest,
                    candidate_sha,
                } => {
                    manifest_dirty = true;
                    any_quarantined = true;
                    eprintln!(
                        "QUARANTINED {slug}: {reason} (candidate_sha={candidate_sha}, approve with --approve-license {candidate_digest})"
                    );
                }
            }
        } else {
            let report = verify_fork(entry, room_a_dir)?;
            if !report.ok {
                any_verify_failed = true;
            }
            verify_reports.push(report);
        }
    }

    if manifest_dirty {
        manifest.save_atomic(manifest_path)?;
    }

    if verify {
        if as_json {
            let items: Vec<String> = verify_reports.iter().map(|r| r.to_json()).collect();
            let ok_all = !any_quarantined && !any_verify_failed;
            println!(
                "{{\"ok\":{},\"count\":{},\"repos\":[{}]}}",
                ok_all,
                verify_reports.len(),
                items.join(",")
            );
        } else {
            for r in &verify_reports {
                println!(
                    "{} {}: branch={} ahead_by={} branches={} actions_enabled={} has_issues={} license_files={} license_drift={} local_sha_ok={}",
                    if r.ok { "OK" } else { "FAIL" },
                    json::escape_string(&r.slug),
                    r.branch,
                    r.ahead_by,
                    r.branches,
                    r.actions_enabled,
                    r.has_issues,
                    r.license_files,
                    r.license_drift,
                    r.local_sha_ok
                );
            }
        }
    }

    if any_quarantined || any_verify_failed {
        return Err(AppError {
            kind: ExitKind::Policy,
            message: "One or more repositories failed sync or verification policy checks."
                .to_owned(),
        });
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ERROR: {}", err.message);
            ExitCode::from(err.kind.code() as u8)
        }
    }
}
