use labs_sync::ExitKind;
use labs_sync::adhoc::{
    IntakeMeta, MAX_LICENSE_BLOB_BYTES, MAX_LICENSE_BLOBS, RECAST_RECEIPT_SCHEMA,
    check_tree_license_entries, close_recast_bundle, derive_run_id, evaluate_license_blobs,
    format_utc_rfc3339, format_utc_yyyymmdd, init_recast_bundle, is_adhoc_license_path,
    parse_owner_repo,
};
use labs_sync::git::{RoomALock, open_detached_from_url, read_head_sha};
use labs_sync::json;
use labs_sync::sha256::{compute_license_digest, sha256_file};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn make_temp(prefix: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!(
        "{prefix}-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn tree_license_gate_rejects_truncated_over_cap_oversized_and_missing() -> TestResult {
    let truncated = json::parse(
        r#"{"truncated":true,"tree":[{"path":"LICENSE","mode":"100644","type":"blob","sha":"abc","size":10}]}"#,
    )?;
    let err = check_tree_license_entries(&truncated)
        .err()
        .ok_or("expected err")?;
    assert_eq!(err.kind, ExitKind::Policy);

    let missing = json::parse(
        r#"{"truncated":false,"tree":[{"path":"src/main.rs","mode":"100644","type":"blob","sha":"abc","size":10}]}"#,
    )?;
    let err = check_tree_license_entries(&missing)
        .err()
        .ok_or("expected err")?;
    assert_eq!(err.kind, ExitKind::Policy);

    let symlink_only = json::parse(
        r#"{"truncated":false,"tree":[{"path":"LICENSE","mode":"120000","type":"blob","sha":"abc","size":10}]}"#,
    )?;
    let err = check_tree_license_entries(&symlink_only)
        .err()
        .ok_or("expected err")?;
    assert_eq!(err.kind, ExitKind::Policy);

    let big_size = MAX_LICENSE_BLOB_BYTES + 1;
    let oversized = json::parse(&format!(
        r#"{{"truncated":false,"tree":[{{"path":"LICENSE","mode":"100644","type":"blob","sha":"abc","size":{big_size}}}]}}"#
    ))?;
    let err = check_tree_license_entries(&oversized)
        .err()
        .ok_or("expected err")?;
    assert_eq!(err.kind, ExitKind::Policy);

    let mut entries = Vec::new();
    for i in 0..=MAX_LICENSE_BLOBS {
        entries.push(format!(
            r#"{{"path":"LICENSES/lic-{i}.txt","mode":"100644","type":"blob","sha":"sha{i}","size":10}}"#
        ));
    }
    let over_cap = json::parse(&format!(
        r#"{{"truncated":false,"tree":[{}]}}"#,
        entries.join(",")
    ))?;
    let err = check_tree_license_entries(&over_cap)
        .err()
        .ok_or("expected err")?;
    assert_eq!(err.kind, ExitKind::Policy);

    assert!(is_adhoc_license_path("EULA.txt"));
    assert!(is_adhoc_license_path("COMMERCIAL-LICENSE.md"));
    assert!(is_adhoc_license_path("PATENTS"));
    assert!(is_adhoc_license_path("LICENCE-MIT"));
    Ok(())
}

#[test]
fn license_classifier_enforces_osi_noassertion_and_banned_phrases() -> TestResult {
    let mit = vec![(
        "LICENSE".to_owned(),
        b"MIT License\nPermission is hereby granted".to_vec(),
    )];
    let ok = evaluate_license_blobs(Some("MIT"), &mit, None)?;
    assert_eq!(ok.license_spdx, "MIT");
    assert!(!ok.approved_noassertion);
    assert_eq!(ok.license_digest_sha256, compute_license_digest(&mit));

    let gpl = vec![(
        "COPYING".to_owned(),
        b"GNU General Public License v3".to_vec(),
    )];
    let ok_gpl = evaluate_license_blobs(Some("GPL-3.0-only"), &gpl, None)?;
    assert_eq!(ok_gpl.license_spdx, "GPL-3.0-only");

    for phrase in [
        "Business Source License 1.1",
        "Functional Source License",
        "Elastic License 2.0",
        "Commons Clause",
        "Sustainable Use License",
    ] {
        let bad = vec![("LICENSE".to_owned(), phrase.as_bytes().to_vec())];
        let err = evaluate_license_blobs(Some("Apache-2.0"), &bad, None)
            .err()
            .ok_or("expected banned phrase rejection")?;
        assert_eq!(err.kind, ExitKind::Policy);
    }

    let dual = vec![("LICENSE".to_owned(), b"Dual licensed terms".to_vec())];
    let err = evaluate_license_blobs(Some("NOASSERTION"), &dual, None)
        .err()
        .ok_or("expected NOASSERTION rejection")?;
    assert_eq!(err.kind, ExitKind::Policy);

    let approved = evaluate_license_blobs(Some("NOASSERTION"), &dual, Some("Apache-2.0"))?;
    assert_eq!(approved.license_spdx, "Apache-2.0");
    assert!(approved.approved_noassertion);

    let bad_override = evaluate_license_blobs(Some("NOASSERTION"), &dual, Some("BUSL-1.1"))
        .err()
        .ok_or("expected rejected --approve-spdx")?;
    assert_eq!(bad_override.kind, ExitKind::Policy);

    let eula_only = vec![(
        "EULA.txt".to_owned(),
        b"Proprietary end user agreement".to_vec(),
    )];
    let err = evaluate_license_blobs(Some("MIT"), &eula_only, None)
        .err()
        .ok_or("expected EULA-only rejection")?;
    assert_eq!(err.kind, ExitKind::Policy);
    Ok(())
}

#[test]
fn run_id_owner_repo_and_utc_formatting_match_contract() -> TestResult {
    assert_eq!(
        parse_owner_repo("example/demo-tool")?,
        ("example".to_owned(), "demo-tool".to_owned())
    );
    assert!(parse_owner_repo("no-slash").is_err());
    assert!(parse_owner_repo("a/b/c").is_err());
    assert!(parse_owner_repo("../evil").is_err());

    let sha = "abcdef0123456789abcdef0123456789abcdef01";
    let id = derive_run_id(
        "Demo_Tool_With_A_Very_Very_Very_Long_Repository_Name",
        "20270101",
        sha,
    )?;
    assert!((3..=48).contains(&id.len()));
    assert!(id.ends_with("-20270101-abcdef01"));
    assert!(
        id.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    );

    assert_eq!(format_utc_yyyymmdd(0), "19700101");
    assert_eq!(format_utc_rfc3339(0), "1970-01-01T00:00:00Z");
    Ok(())
}

#[test]
fn room_a_lock_uses_non_unlinked_advisory_lock() -> TestResult {
    let dir = make_temp("labs-sync-flock")?;
    let lock_path = dir.join(".labs-sync.lock");
    let first = RoomALock::acquire(&dir)?;
    assert!(lock_path.exists());
    assert!(RoomALock::acquire(&dir).is_err());
    drop(first);
    // Lock file remains in place (inode stability), yet acquire succeeds again.
    assert!(lock_path.exists());
    let third = RoomALock::acquire(&dir)?;
    drop(third);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn adhoc_checkout_init_close_and_srx_flow_cross_verify() -> TestResult {
    let root = make_temp("labs-sync-adhoc-e2e")?;
    let upstream = root.join("upstream");
    let room_a = root.join("room-a");
    let bundle = root.join("bundles").join("demo-20270101-abcd1234");
    let fake_repo = root.join("fake-consumer");
    fs::create_dir_all(&upstream)?;
    fs::create_dir_all(&room_a)?;
    fs::create_dir_all(&fake_repo)?;

    let run_git =
        |cwd: &std::path::Path, args: &[&str]| -> Result<String, Box<dyn std::error::Error>> {
            let out = Command::new("git")
                .current_dir(cwd)
                .args(args)
                .env("GIT_AUTHOR_NAME", "Test User")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test User")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .output()?;
            if !out.status.success() {
                return Err(format!(
                    "git {:?} failed: {}",
                    args,
                    String::from_utf8_lossy(&out.stderr)
                )
                .into());
            }
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
        };

    run_git(&upstream, &["init", "--quiet", "-b", "main"])?;
    fs::write(upstream.join("LICENSE"), b"MIT License\n")?;
    run_git(&upstream, &["add", "LICENSE"])?;
    run_git(
        &upstream,
        &["commit", "--quiet", "--no-gpg-sign", "-m", "init"],
    )?;
    let sha = run_git(&upstream, &["rev-parse", "HEAD"])?;

    let checkout = room_a.join("adhoc").join(format!("example--demo@{sha}"));
    let remote = format!("file://{}", upstream.display());
    open_detached_from_url(&checkout, &remote, &sha, true)?;
    assert_eq!(read_head_sha(&checkout)?, sha);

    let run_id = derive_run_id("demo", "20270101", &sha)?;
    let meta = IntakeMeta {
        run_id: run_id.clone(),
        checkout_path: checkout.clone(),
        upstream_repo: "example/demo".to_owned(),
        upstream_sha: sha.clone(),
        license_spdx: "MIT".to_owned(),
        license_digest_sha256: compute_license_digest(&[(
            "LICENSE".to_owned(),
            b"MIT License\n".to_vec(),
        )]),
        approved_noassertion: false,
    };
    init_recast_bundle(&bundle, &room_a, &meta)?;

    // Reject bundle inside room_a.
    assert!(init_recast_bundle(&room_a.join("bad-bundle"), &room_a, &meta).is_err());

    let spec = "## Overview\n\nObservable behavior.\n\n## Observable Behavior\n\n```mermaid\nflowchart LR\n    A[\"In\"] --> B[\"Out\"]\n```\n\n## Inputs and Outputs\n\nOne line in and out.\n\n## Edge Cases\n\nEmpty input fails.\n\n## Invariants\n\nOffline only.\n";
    let oracle = "schema_version: 1\nfeature_scope: \"demo\"\noracle_kind: cli_stdio\ncases:\n  - id: case-01\n    input: \"hi\"\n    expected: \"HI\"\n    invariants:\n      - \"upper\"\n    error_class: none\n";
    fs::write(bundle.join("spec.md"), spec)?;
    fs::write(bundle.join("oracle.yaml"), oracle)?;

    let rep = close_recast_bundle(&room_a, &bundle)?;
    assert!(rep.removed_checkout);
    assert!(!checkout.exists());
    assert!(!bundle.join(".intake.json").exists());
    let receipt_path = bundle.join("receipt.json");
    assert!(receipt_path.is_file());
    assert_eq!(rep.receipt_sha256, sha256_file(&receipt_path)?);
    let receipt_val = json::parse(&fs::read_to_string(&receipt_path)?)?;
    assert_eq!(
        receipt_val.get("schema").and_then(|v| v.as_str()),
        Some(RECAST_RECEIPT_SCHEMA)
    );
    assert_eq!(
        receipt_val.get("run_id").and_then(|v| v.as_str()),
        Some(run_id.as_str())
    );

    // Cross-tool verification against installed srx-flow if present.
    if let Ok(home) = std::env::var("HOME") {
        let srx_flow = PathBuf::from(home).join(".local/bin/srx-flow");
        if srx_flow.is_file() {
            let out = Command::new(&srx_flow)
                .args([
                    "recast",
                    "verify",
                    "--bundle",
                    &bundle.to_string_lossy(),
                    "--room-a-dir",
                    &room_a.to_string_lossy(),
                    "--repo",
                    &fake_repo.to_string_lossy(),
                    "--json",
                ])
                .env("HOME", &root)
                .env_remove("SRX_ROOM_A_DIR")
                .output()?;
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success(),
                "srx-flow recast verify failed (code={:?}): stdout={stdout} stderr={}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(stdout.contains("\"ok\": true"));
        }
    }

    let _ = fs::remove_dir_all(&root);
    Ok(())
}
