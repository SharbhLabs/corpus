use labs_sync::adhoc::{close_recast_bundle, open_adhoc, open_curated_with_bundle};
use labs_sync::git::{
    RoomALock, available_kib, bundle_repo, close_repo, open_repo, resolve_room_a_dir,
    validate_bundle_out_dir, verify_existing_bundle,
};
use labs_sync::github::{
    IntakeOutcome, SyncOutcome, check_rate_limit, ensure_rate_limit_or_wait, intake_candidate,
    parse_intake_tsv, set_wait_on_core_rate_limit, submit_swh_save, sync_entry, verify_fork,
};
use labs_sync::json;
use labs_sync::manifest::Manifest;
use labs_sync::{AppError, ExitKind};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

fn print_usage() {
    println!("Usage:");
    println!(
        "  labs-sync open <slug | owner/repo> [--ref <sha|branch>] [--approve-spdx <spdx>] [--bundle-dir <path>] [--json]"
    );
    println!("  labs-sync close (<slug> | --bundle <path>) [--json]");
    println!(
        "  labs-sync sync <slug>|--all [--offset N] [--limit M] [--wait-rate-limit] [--approve-license <sha256>] [--verify] [--json]"
    );
    println!(
        "  labs-sync bundle <slug>|--all [--offset N] [--limit M] [--min-free-gib N] [--out-dir <dir>] [--swh] [--force] [--json]"
    );
    println!(
        "  labs-sync intake <tsv-file> [--min-pushed YYYY-MM-DD] [--pacing-ms N] [--wait-rate-limit] [--json]"
    );
}

fn slice_slugs(all: &[String], offset: usize, limit: Option<usize>) -> Vec<String> {
    let iter = all.iter().skip(offset);
    match limit {
        Some(n) => iter.take(n).cloned().collect(),
        None => iter.cloned().collect(),
    }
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

    match cmd {
        "open" => run_open(&args[1..], &room_a_dir, &manifest_path),
        "close" => run_close(&args[1..], &room_a_dir, &manifest_path),
        "sync" => {
            let mut manifest = Manifest::load(&manifest_path)?;
            run_sync(&args[1..], &room_a_dir, &manifest_path, &mut manifest)
        }
        "bundle" => {
            let manifest = Manifest::load(&manifest_path)?;
            run_bundle(&args[1..], &room_a_dir, &manifest)
        }
        "intake" => {
            let mut manifest = Manifest::load(&manifest_path)?;
            run_intake(&args[1..], &manifest_path, &mut manifest)
        }
        other => {
            print_usage();
            Err(AppError::policy(format!("Unknown subcommand '{other}'.")))
        }
    }
}

fn run_open(
    args: &[String],
    room_a_dir: &std::path::Path,
    manifest_path: &std::path::Path,
) -> Result<(), AppError> {
    let mut target: Option<String> = None;
    let mut git_ref: Option<String> = None;
    let mut approve_spdx: Option<String> = None;
    let mut bundle_dir: Option<PathBuf> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--ref" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| AppError::policy("--ref requires a SHA or branch name."))?;
                git_ref = Some(val.to_owned());
                i += 1;
            }
            "--approve-spdx" => {
                let val = args.get(i + 1).ok_or_else(|| {
                    AppError::policy("--approve-spdx requires an allowed OSI SPDX identifier.")
                })?;
                approve_spdx = Some(val.to_owned());
                i += 1;
            }
            "--bundle-dir" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| AppError::policy("--bundle-dir requires an absolute path."))?;
                bundle_dir = Some(PathBuf::from(val));
                i += 1;
            }
            "--json" => as_json = true,
            other if other.starts_with('-') => {
                return Err(AppError::policy(format!("Unknown flag '{other}'.")));
            }
            pos => {
                if target.is_some() {
                    return Err(AppError::policy("Specify only one <slug | owner/repo>."));
                }
                target = Some(pos.to_owned());
            }
        }
        i += 1;
    }

    let tgt = target.ok_or_else(|| {
        AppError::policy(
            "Usage: labs-sync open <slug | owner/repo> [--ref <sha|branch>] [--approve-spdx <spdx>] [--bundle-dir <path>] [--json]",
        )
    })?;

    if tgt.contains('/') {
        let rep = open_adhoc(
            room_a_dir,
            &tgt,
            git_ref.as_deref(),
            approve_spdx.as_deref(),
            bundle_dir.as_deref(),
        )?;
        if as_json {
            print!("{}", rep.to_json());
        } else {
            println!(
                "OK: opened {} at {} (detached, read-only, push=no_push)",
                rep.upstream_repo,
                rep.checkout_path.display()
            );
            println!("  run_id: {}", rep.run_id);
            println!("  bundle_dir: {}", rep.bundle_dir.display());
            println!("  license_spdx: {}", rep.license_spdx);
        }
        return Ok(());
    }

    let manifest = Manifest::load(manifest_path)?;
    let entry = manifest
        .find(&tgt)
        .ok_or_else(|| AppError::policy(format!("Unknown slug '{tgt}'.")))?;
    if bundle_dir.is_some() {
        let rep = open_curated_with_bundle(room_a_dir, entry, bundle_dir.as_deref())?;
        if as_json {
            print!("{}", rep.to_json());
        } else {
            println!(
                "OK: opened {} at {} (detached, read-only, push=no_push)",
                tgt,
                rep.checkout_path.display()
            );
            println!("  run_id: {}", rep.run_id);
            println!("  bundle_dir: {}", rep.bundle_dir.display());
        }
        return Ok(());
    }
    let path = open_repo(room_a_dir, entry)?;
    if as_json {
        println!(
            "{{\"ok\":true,\"slug\":{},\"checkout_path\":{}}}",
            json::escape_string(&tgt),
            json::escape_string(&path.to_string_lossy())
        );
    } else {
        println!(
            "OK: opened {} at {} (detached, read-only, push=no_push)",
            tgt,
            path.display()
        );
    }
    Ok(())
}

fn run_close(
    args: &[String],
    room_a_dir: &std::path::Path,
    manifest_path: &std::path::Path,
) -> Result<(), AppError> {
    let mut slug: Option<String> = None;
    let mut bundle_dir: Option<PathBuf> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bundle" => {
                let val = args.get(i + 1).ok_or_else(|| {
                    AppError::policy("--bundle requires a bundle directory path.")
                })?;
                bundle_dir = Some(PathBuf::from(val));
                i += 1;
            }
            "--json" => as_json = true,
            other if other.starts_with('-') => {
                return Err(AppError::policy(format!("Unknown flag '{other}'.")));
            }
            pos => {
                if slug.is_some() {
                    return Err(AppError::policy("Specify only one <slug>."));
                }
                slug = Some(pos.to_owned());
            }
        }
        i += 1;
    }

    if slug.is_some() == bundle_dir.is_some() {
        return Err(AppError::policy(
            "Usage: labs-sync close (<slug> | --bundle <path>) [--json]",
        ));
    }

    if let Some(bdir) = bundle_dir {
        let rep = close_recast_bundle(room_a_dir, &bdir)?;
        if as_json {
            print!("{}", rep.to_json());
        } else {
            println!("OK: closed recast bundle '{}'", rep.run_id);
            println!("  bundle_dir: {}", rep.bundle_dir.display());
            println!("  removed_checkout: {}", rep.removed_checkout);
            println!("  spec_sha256: {}", rep.spec_sha256);
            println!("  oracle_sha256: {}", rep.oracle_sha256);
            println!("  receipt_sha256: {}", rep.receipt_sha256);
            println!("  unmount: {}", rep.unmount_hint);
        }
        return Ok(());
    }

    let s = slug.ok_or_else(|| AppError::policy("Usage: labs-sync close <slug>"))?;
    let manifest = Manifest::load(manifest_path)?;
    let entry = manifest
        .find(&s)
        .ok_or_else(|| AppError::policy(format!("Unknown slug '{s}'.")))?;
    let removed = close_repo(room_a_dir, entry)?;
    if as_json {
        println!(
            "{{\"ok\":true,\"slug\":{},\"removed\":{removed}}}",
            json::escape_string(&s)
        );
    } else if removed {
        println!("OK: closed {s}");
    } else {
        println!("OK: {s} was not open");
    }
    Ok(())
}

fn run_sync(
    args: &[String],
    room_a_dir: &std::path::Path,
    manifest_path: &std::path::Path,
    manifest: &mut Manifest,
) -> Result<(), AppError> {
    let mut target_slug: Option<String> = None;
    let mut sync_all = false;
    let mut offset: usize = 0;
    let mut offset_set = false;
    let mut limit: Option<usize> = None;
    let mut wait_rate_limit = false;
    let mut approve_license: Option<String> = None;
    let mut verify = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--all" => sync_all = true,
            "--verify" => verify = true,
            "--wait-rate-limit" => wait_rate_limit = true,
            "--json" => as_json = true,
            "--offset" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| AppError::policy("--offset requires a non-negative integer."))?;
                offset = val
                    .parse::<usize>()
                    .map_err(|_| AppError::policy(format!("Invalid --offset value '{val}'.")))?;
                offset_set = true;
                i += 1;
            }
            "--limit" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| AppError::policy("--limit requires a positive integer."))?;
                let parsed = val
                    .parse::<usize>()
                    .map_err(|_| AppError::policy(format!("Invalid --limit value '{val}'.")))?;
                if parsed == 0 {
                    return Err(AppError::policy("--limit must be >= 1."));
                }
                limit = Some(parsed);
                i += 1;
            }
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
            "Usage: labs-sync sync <slug>|--all [--offset N] [--limit M] [--wait-rate-limit] [--approve-license <sha256>] [--verify] [--json]",
        ));
    }
    if (offset_set || limit.is_some()) && !sync_all {
        return Err(AppError::policy("--offset and --limit require --all."));
    }

    let slugs: Vec<String> = if sync_all {
        let all: Vec<String> = manifest.entries.iter().map(|e| e.slug.clone()).collect();
        slice_slugs(&all, offset, limit)
    } else if let Some(s) = target_slug {
        if manifest.find(&s).is_none() {
            return Err(AppError::policy(format!("Unknown slug '{s}'.")));
        }
        vec![s]
    } else {
        Vec::new()
    };

    if slugs.is_empty() {
        if verify && as_json {
            println!("{{\"ok\":true,\"count\":0,\"repos\":[]}}");
        }
        return Ok(());
    }

    const CHUNK_SIZE: usize = 25;
    let per_repo_calls: i64 = if verify { 12 } else { 6 };
    let estimated_calls = (slugs.len() as i64) * per_repo_calls;
    set_wait_on_core_rate_limit(wait_rate_limit);
    if wait_rate_limit {
        let initial_chunk = slugs.len().min(CHUNK_SIZE) as i64;
        ensure_rate_limit_or_wait(per_repo_calls * initial_chunk, true)?;
    } else if estimated_calls + 50 > 4950 {
        return Err(AppError::rate_limit(format!(
            "Batch of {} repos estimates {estimated_calls} API calls (exceeds one 5,000/hr core window); pass --wait-rate-limit or slice with --offset N --limit M.",
            slugs.len()
        )));
    } else {
        let _remaining = check_rate_limit(estimated_calls)?;
    }

    let mut any_quarantined = false;
    let mut any_verify_failed = false;
    let mut manifest_dirty = false;
    let mut verify_reports = Vec::new();

    for (idx, slug) in slugs.iter().enumerate() {
        if wait_rate_limit && idx > 0 && idx % CHUNK_SIZE == 0 {
            let remaining_chunk = (slugs.len() - idx).min(CHUNK_SIZE) as i64;
            ensure_rate_limit_or_wait(per_repo_calls * remaining_chunk, true)?;
        }
        if sync_all {
            eprintln!(
                "[{}/{}] {} {slug}",
                idx + 1,
                slugs.len(),
                if verify { "verify" } else { "sync" }
            );
        }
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

fn run_bundle(
    args: &[String],
    room_a_dir: &std::path::Path,
    manifest: &Manifest,
) -> Result<(), AppError> {
    let mut target_slug: Option<String> = None;
    let mut bundle_all = false;
    let mut offset: usize = 0;
    let mut offset_set = false;
    let mut limit: Option<usize> = None;
    let mut min_free_gib: Option<u64> = None;
    let mut out_dir_arg: Option<PathBuf> = None;
    let mut submit_swh = false;
    let mut force = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--all" => bundle_all = true,
            "--swh" => submit_swh = true,
            "--force" => force = true,
            "--json" => as_json = true,
            "--offset" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| AppError::policy("--offset requires a non-negative integer."))?;
                offset = val
                    .parse::<usize>()
                    .map_err(|_| AppError::policy(format!("Invalid --offset value '{val}'.")))?;
                offset_set = true;
                i += 1;
            }
            "--limit" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| AppError::policy("--limit requires a positive integer."))?;
                let parsed = val
                    .parse::<usize>()
                    .map_err(|_| AppError::policy(format!("Invalid --limit value '{val}'.")))?;
                if parsed == 0 {
                    return Err(AppError::policy("--limit must be >= 1."));
                }
                limit = Some(parsed);
                i += 1;
            }
            "--min-free-gib" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| AppError::policy("--min-free-gib requires an integer GiB."))?;
                let parsed = val.parse::<u64>().map_err(|_| {
                    AppError::policy(format!("Invalid --min-free-gib value '{val}'."))
                })?;
                min_free_gib = Some(parsed);
                i += 1;
            }
            "--out-dir" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| AppError::policy("--out-dir requires an absolute path."))?;
                out_dir_arg = Some(PathBuf::from(val));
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

    if bundle_all == target_slug.is_some() {
        return Err(AppError::policy(
            "Usage: labs-sync bundle <slug>|--all [--offset N] [--limit M] [--min-free-gib N] [--out-dir <dir>] [--swh] [--force] [--json]",
        ));
    }
    if (offset_set || limit.is_some()) && !bundle_all {
        return Err(AppError::policy("--offset and --limit require --all."));
    }

    let raw_out_dir = out_dir_arg.unwrap_or_else(|| room_a_dir.join("bundles"));
    let out_dir = validate_bundle_out_dir(&raw_out_dir)?;

    let slugs: Vec<String> = if bundle_all {
        let all: Vec<String> = manifest.entries.iter().map(|e| e.slug.clone()).collect();
        slice_slugs(&all, offset, limit)
    } else if let Some(s) = target_slug {
        if manifest.find(&s).is_none() {
            return Err(AppError::policy(format!("Unknown slug '{s}'.")));
        }
        vec![s]
    } else {
        Vec::new()
    };

    let total = slugs.len();
    let mut receipts = Vec::with_capacity(total);
    let mut skipped_existing = 0usize;
    let mut failed: Vec<(String, String)> = Vec::new();
    let mut halted_at: Option<(String, u64)> = None;
    for (idx, slug) in slugs.iter().enumerate() {
        let entry = manifest
            .find(slug)
            .ok_or_else(|| AppError::runtime(format!("Missing manifest entry '{slug}'.")))?;
        if bundle_all
            && !force
            && let Some(existing) = verify_existing_bundle(entry, &out_dir)
        {
            skipped_existing += 1;
            eprintln!("[{}/{}] SKIP {slug} (verified existing)", idx + 1, total);
            receipts.push(existing);
            continue;
        }
        if let Some(min_gib) = min_free_gib {
            let avail_kib = available_kib(&out_dir)?;
            let min_kib = min_gib.saturating_mul(1024 * 1024);
            if avail_kib < min_kib {
                let avail_gib = avail_kib / (1024 * 1024);
                eprintln!(
                    "HALT: available disk {avail_gib} GiB < --min-free-gib {min_gib} GiB before bundling '{slug}'; stopping cleanly."
                );
                halted_at = Some((slug.clone(), avail_gib));
                break;
            }
        }
        if bundle_all {
            eprintln!("[{}/{}] bundle {slug}", idx + 1, total);
        }
        let mut receipt = match bundle_repo(entry, &out_dir) {
            Ok(r) => r,
            Err(err) if bundle_all => {
                eprintln!("  FAIL {slug}: {}", err.message);
                failed.push((slug.clone(), err.message));
                continue;
            }
            Err(err) => return Err(err),
        };
        if submit_swh {
            match submit_swh_save(&entry.upstream_url) {
                Ok(status) => receipt.swh_status = Some(status),
                Err(err) => {
                    receipt.swh_warning = Some(err.message.clone());
                    if !as_json {
                        eprintln!("WARN {slug}: SWH submission failed: {}", err.message);
                    }
                }
            }
        }
        if !as_json {
            let swh_note = receipt.swh_status.as_deref().map_or("", |s| s);
            if swh_note.is_empty() {
                println!(
                    "OK {slug}: bundle={} bytes={} sha256={} swhid={}",
                    receipt.bundle_path.display(),
                    receipt.bytes,
                    receipt.sha256,
                    receipt.swhid
                );
            } else {
                println!(
                    "OK {slug}: bundle={} bytes={} sha256={} swhid={} swh_status={swh_note}",
                    receipt.bundle_path.display(),
                    receipt.bytes,
                    receipt.sha256,
                    receipt.swhid
                );
            }
        }
        receipts.push(receipt);
    }

    let ok = failed.is_empty();
    let halted_low_disk = halted_at.is_some();
    let halted_at_json = match &halted_at {
        Some((slug, _)) => json::escape_string(slug),
        None => "null".to_owned(),
    };
    if as_json {
        let items: Vec<String> = receipts.iter().map(|r| r.to_json()).collect();
        let failed_json: Vec<String> = failed
            .iter()
            .map(|(s, e)| {
                format!(
                    "{{\"slug\":{},\"error\":{}}}",
                    json::escape_string(s),
                    json::escape_string(e)
                )
            })
            .collect();
        println!(
            "{{\"ok\":{},\"count\":{},\"skipped_existing\":{},\"halted_low_disk\":{},\"halted_at\":{},\"failed\":[{}],\"bundles\":[{}]}}",
            ok,
            receipts.len(),
            skipped_existing,
            halted_low_disk,
            halted_at_json,
            failed_json.join(","),
            items.join(",")
        );
    }
    if !ok {
        return Err(AppError {
            kind: ExitKind::Runtime,
            message: format!("Bundle finished with {} failed repo(s).", failed.len()),
        });
    }
    Ok(())
}

fn run_intake(
    args: &[String],
    manifest_path: &std::path::Path,
    manifest: &mut Manifest,
) -> Result<(), AppError> {
    let mut tsv_path: Option<PathBuf> = None;
    let mut min_pushed = "2025-12-29".to_owned();
    let mut pacing_ms: u64 = 1500;
    let mut wait_rate_limit = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--wait-rate-limit" => wait_rate_limit = true,
            "--json" => as_json = true,
            "--min-pushed" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| AppError::policy("--min-pushed requires YYYY-MM-DD."))?;
                min_pushed = val.to_owned();
                i += 1;
            }
            "--pacing-ms" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| AppError::policy("--pacing-ms requires an integer."))?;
                pacing_ms = val
                    .parse::<u64>()
                    .map_err(|_| AppError::policy(format!("Invalid --pacing-ms '{val}'.")))?;
                i += 1;
            }
            other if other.starts_with('-') => {
                return Err(AppError::policy(format!("Unknown flag '{other}'.")));
            }
            path => {
                if tsv_path.is_some() {
                    return Err(AppError::policy("Specify only one <tsv-file>."));
                }
                tsv_path = Some(PathBuf::from(path));
            }
        }
        i += 1;
    }

    let tsv_file = tsv_path.ok_or_else(|| {
        AppError::policy(
            "Usage: labs-sync intake <tsv-file> [--min-pushed YYYY-MM-DD] [--pacing-ms N] [--wait-rate-limit] [--json]",
        )
    })?;
    let tsv_text = fs::read_to_string(&tsv_file)
        .map_err(|e| AppError::runtime(format!("Cannot read '{}': {e}", tsv_file.display())))?;
    let candidates = parse_intake_tsv(&tsv_text)?;
    set_wait_on_core_rate_limit(wait_rate_limit);
    if wait_rate_limit {
        ensure_rate_limit_or_wait(300, true)?;
    } else {
        let _remaining = check_rate_limit(100)?;
    }

    let mut seen_sources = BTreeSet::new();
    for entry in &manifest.entries {
        if let Ok((owner, repo)) = entry.upstream_owner_repo() {
            seen_sources.insert(format!("{owner}/{repo}").to_ascii_lowercase());
        }
    }

    let mut added = 0usize;
    let mut already_present = 0usize;
    let mut skipped: Vec<(String, String)> = Vec::new();
    let mut failed: Vec<(String, String)> = Vec::new();
    let total = candidates.len();

    for (idx, candidate) in candidates.iter().enumerate() {
        if wait_rate_limit && idx > 0 && idx % 20 == 0 {
            ensure_rate_limit_or_wait(300, true)?;
        }
        eprintln!("[{}/{}] intake {}", idx + 1, total, candidate.slug);
        match intake_candidate(
            candidate,
            manifest,
            manifest_path,
            &mut seen_sources,
            &min_pushed,
            pacing_ms,
        ) {
            Ok(IntakeOutcome::Added {
                slug,
                upstream,
                pinned_sha,
                license_files,
            }) => {
                added += 1;
                eprintln!(
                    "  ADDED {slug} ({upstream}) sha={} license_files={license_files}",
                    &pinned_sha[..12.min(pinned_sha.len())]
                );
            }
            Ok(IntakeOutcome::AlreadyPresent { slug }) => {
                already_present += 1;
                eprintln!("  EXISTS {slug}");
            }
            Ok(IntakeOutcome::Skipped { slug, reason }) => {
                eprintln!("  SKIP {slug}: {reason}");
                skipped.push((slug, reason));
            }
            Err(err) => {
                eprintln!("  FAIL {}: {}", candidate.slug, err.message);
                failed.push((candidate.slug.clone(), err.message));
            }
        }
    }

    let ok = failed.is_empty();
    if as_json {
        let skipped_json: Vec<String> = skipped
            .iter()
            .map(|(s, r)| {
                format!(
                    "{{\"slug\":{},\"reason\":{}}}",
                    json::escape_string(s),
                    json::escape_string(r)
                )
            })
            .collect();
        let failed_json: Vec<String> = failed
            .iter()
            .map(|(s, r)| {
                format!(
                    "{{\"slug\":{},\"error\":{}}}",
                    json::escape_string(s),
                    json::escape_string(r)
                )
            })
            .collect();
        println!(
            "{{\"ok\":{},\"added\":{},\"already_present\":{},\"skipped\":[{}],\"failed\":[{}]}}",
            ok,
            added,
            already_present,
            skipped_json.join(","),
            failed_json.join(",")
        );
    } else {
        println!(
            "INTAKE SUMMARY: added={added} already_present={already_present} skipped={} failed={}",
            skipped.len(),
            failed.len()
        );
    }
    if !ok {
        return Err(AppError {
            kind: ExitKind::Runtime,
            message: format!("Intake finished with {} failed candidate(s).", failed.len()),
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

#[cfg(test)]
mod tests {
    use super::slice_slugs;

    #[test]
    fn slice_slugs_handles_full_window_and_bounds() {
        let all: Vec<String> = ["a", "b", "c", "d"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(slice_slugs(&all, 0, None), all);
        assert_eq!(slice_slugs(&all, 1, Some(2)), vec!["b", "c"]);
        assert_eq!(slice_slugs(&all, 2, Some(10)), vec!["c", "d"]);
        assert!(slice_slugs(&all, 4, None).is_empty());
        assert!(slice_slugs(&all, 99, Some(5)).is_empty());
    }
}
