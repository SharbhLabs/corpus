use labs_sync::git::{
    bundle_from_url, remove_tree_safe, set_tree_readonly, swhid_rev, validate_bundle_out_dir,
    validate_room_a_dir, verify_existing_bundle,
};
use labs_sync::github::{is_british_licence_path, is_license_path, parse_intake_tsv};
use labs_sync::json;
use labs_sync::manifest::{
    EntryStatus, LicenseTier, Manifest, ManifestEntry, ZERO_SHA40, ZERO_SHA64,
};
use labs_sync::sha256::{compute_license_digest, sha256_file, sha256_hex};
use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn make_temp(prefix: &str) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!(
        "{prefix}-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn sha256_matches_nist_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn multi_file_license_digest_is_order_independent() {
    let a = vec![
        ("LICENSE".to_owned(), b"MIT".to_vec()),
        ("NOTICE".to_owned(), b"Attribution".to_vec()),
    ];
    let b = vec![
        ("NOTICE".to_owned(), b"Attribution".to_vec()),
        ("LICENSE".to_owned(), b"MIT".to_vec()),
    ];
    assert_eq!(compute_license_digest(&a), compute_license_digest(&b));

    let c = vec![
        ("LICENSE".to_owned(), b"BSL".to_vec()),
        ("NOTICE".to_owned(), b"Attribution".to_vec()),
    ];
    assert_ne!(compute_license_digest(&a), compute_license_digest(&c));
}

#[test]
fn license_path_matcher_covers_root_and_nested_files() {
    assert!(is_license_path("LICENSE"));
    assert!(is_license_path("LICENSE-APACHE"));
    assert!(is_license_path("LICENSE-GPL"));
    assert!(is_license_path("NOTICE.txt"));
    assert!(is_license_path("COPYING"));
    assert!(is_license_path("crates/gpui/LICENSE-APACHE"));
    assert!(is_license_path("LICENSES/MIT.txt"));
    assert!(!is_license_path("src/main.rs"));
    assert!(!is_license_path("README.md"));
}

#[test]
fn british_licence_path_matcher_covers_root_and_nested_files() {
    assert!(is_british_licence_path("LICENCE-APACHE"));
    assert!(is_british_licence_path("LICENCE-MIT"));
    assert!(is_british_licence_path("LICENCES/MIT.txt"));
    assert!(is_british_licence_path("crates/foo/LICENCE"));
    assert!(!is_british_licence_path("LICENSE"));
    assert!(!is_british_licence_path("src/main.rs"));
}

#[test]
fn json_parser_handles_nested_structures_and_escapes() -> Result<(), Box<dyn std::error::Error>> {
    let v = json::parse(r#"{"ok":true,"n":42,"arr":["a\"b",null,false],"nested":{"x":"hi"}}"#)?;
    assert_eq!(v.get("ok").and_then(|x| x.as_bool()), Some(true));
    assert_eq!(v.get("n").and_then(|x| x.as_i64()), Some(42));
    assert_eq!(
        v.get("nested")
            .and_then(|n| n.get("x"))
            .and_then(|x| x.as_str()),
        Some("hi")
    );
    Ok(())
}

#[test]
fn manifest_round_trips_and_rejects_bad_entries() -> Result<(), Box<dyn std::error::Error>> {
    let sample = r#"schema_version: 1
entries:
  - slug: opencode
    upstream_url: https://github.com/anomalyco/opencode.git
    default_branch: dev
    pinned_sha: "0000000000000000000000000000000000000000"
    license_tier: permissive
    license_digest_sha256: "0000000000000000000000000000000000000000000000000000000000000000"
    license_notes: "MIT"
    status: active
"#;
    let m = Manifest::parse(sample)?;
    assert_eq!(m.entries.len(), 1);
    assert_eq!(m.entries[0].license_tier, LicenseTier::Permissive);
    assert_eq!(m.entries[0].status, EntryStatus::Active);
    let reparsed = Manifest::parse(&m.render())?;
    assert_eq!(m, reparsed);

    let bad_tier = sample.replace("permissive", "proprietary");
    assert!(Manifest::parse(&bad_tier).is_err());

    let bad_sha = sample.replace("0000000000000000000000000000000000000000\"", "1234\"");
    assert!(Manifest::parse(&bad_sha).is_err());
    Ok(())
}

#[test]
fn validate_room_a_dir_rejects_relative_and_sharbh_nested() -> Result<(), Box<dyn std::error::Error>>
{
    assert!(validate_room_a_dir(None).is_err());
    assert!(validate_room_a_dir(Some("relative/path")).is_err());

    let dir = make_temp("labs-sync-room-a")?;
    let nested = dir.join("sharbh").join("room-a");
    fs::create_dir_all(&nested)?;
    assert!(validate_room_a_dir(nested.to_str()).is_err());

    let ok_dir = dir.join("clean-room-a");
    fs::create_dir_all(&ok_dir)?;
    assert!(validate_room_a_dir(ok_dir.to_str()).is_ok());

    #[cfg(unix)]
    {
        let link = dir.join("sym-room-a");
        std::os::unix::fs::symlink(&ok_dir, &link)?;
        assert!(validate_room_a_dir(link.to_str()).is_err());
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn readonly_lockdown_and_safe_remove_round_trip() -> Result<(), Box<dyn std::error::Error>> {
    let dir = make_temp("labs-sync-ro")?;
    let sub = dir.join("sub");
    fs::create_dir_all(&sub)?;
    fs::write(sub.join("file.txt"), b"hello")?;
    set_tree_readonly(&dir, true)?;
    remove_tree_safe(&dir)?;
    assert!(!dir.exists());
    Ok(())
}

#[test]
fn bundle_rejects_out_dir_inside_sharbh() -> Result<(), Box<dyn std::error::Error>> {
    let dir = make_temp("labs-sync-bundle-bad")?;
    let inside = dir.join("sharbh").join("bundles");
    assert!(validate_bundle_out_dir(&inside).is_err());
    let relative = std::path::Path::new("relative/bundles");
    assert!(validate_bundle_out_dir(relative).is_err());
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn bundle_rejects_uninitialized_zero_sha() -> Result<(), Box<dyn std::error::Error>> {
    let dir = make_temp("labs-sync-bundle-zero")?;
    let out_dir = dir.join("bundles");
    let entry = ManifestEntry {
        slug: "sample".to_owned(),
        upstream_url: "https://github.com/example/sample.git".to_owned(),
        default_branch: "main".to_owned(),
        pinned_sha: ZERO_SHA40.to_owned(),
        license_tier: LicenseTier::Permissive,
        license_digest_sha256: ZERO_SHA64.to_owned(),
        license_notes: "MIT".to_owned(),
        status: EntryStatus::Active,
    };
    assert!(bundle_from_url(&entry, "file:///nonexistent", &out_dir, true).is_err());
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn bundle_creates_verifies_restores_and_writes_sha256_sidecar()
-> Result<(), Box<dyn std::error::Error>> {
    let root = make_temp("labs-sync-bundle-ok")?;
    let src = root.join("origin");
    let out_dir = root.join("bundles");
    fs::create_dir_all(&src)?;

    let run = |args: &[&str]| -> Result<String, Box<dyn std::error::Error>> {
        let out = Command::new("git")
            .current_dir(&src)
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

    run(&["init", "--quiet", "-b", "main"])?;
    fs::write(src.join("README.md"), b"v1\n")?;
    run(&["add", "README.md"])?;
    run(&["commit", "--quiet", "--no-gpg-sign", "-m", "init"])?;
    let pinned_sha = run(&["rev-parse", "HEAD"])?;

    fs::write(src.join("README.md"), b"v2\n")?;
    run(&["add", "README.md"])?;
    run(&["commit", "--quiet", "--no-gpg-sign", "-m", "advance"])?;

    let entry = ManifestEntry {
        slug: "sample".to_owned(),
        upstream_url: "https://github.com/example/sample.git".to_owned(),
        default_branch: "main".to_owned(),
        pinned_sha: pinned_sha.clone(),
        license_tier: LicenseTier::Permissive,
        license_digest_sha256: sha256_hex(b"MIT"),
        license_notes: "MIT".to_owned(),
        status: EntryStatus::Active,
    };

    let src_url = format!("file://{}", src.display());
    let receipt = bundle_from_url(&entry, &src_url, &out_dir, true)?;
    assert!(receipt.bundle_path.is_file());
    assert!(receipt.sidecar_path.is_file());
    assert_eq!(receipt.swhid, swhid_rev(&pinned_sha));
    assert_eq!(receipt.sha256, sha256_file(&receipt.bundle_path)?);
    assert!(receipt.bytes > 0);

    let sidecar = fs::read_to_string(&receipt.sidecar_path)?;
    assert!(sidecar.contains(&receipt.sha256));
    assert!(sidecar.contains(&format!("# swhid: swh:1:rev:{pinned_sha}")));
    assert!(sidecar.contains(&format!("# pinned_sha: {pinned_sha}")));

    assert!(verify_existing_bundle(&entry, &out_dir).is_some());
    fs::write(&receipt.bundle_path, b"corrupted")?;
    assert!(verify_existing_bundle(&entry, &out_dir).is_none());

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn intake_tsv_parses_valid_entries_and_rejects_bad_rows() -> Result<(), Box<dyn std::error::Error>>
{
    let valid = "# comment\n\nvelaterm\tvlinx-io/VelaTerm\tpermissive\tMIT\nwarp\twarpdotdev/warp\tcopyleft\tAGPL-3.0; warpui MIT\n";
    let parsed = parse_intake_tsv(valid)?;
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].slug, "velaterm");
    assert_eq!(parsed[0].owner_repo, "vlinx-io/VelaTerm");
    assert_eq!(parsed[0].license_tier, LicenseTier::Permissive);
    assert_eq!(parsed[1].slug, "warp");
    assert_eq!(parsed[1].license_tier, LicenseTier::Copyleft);

    let dup = "warp\twarpdotdev/warp\tcopyleft\tAGPL-3.0\nwarp\tother/repo\tpermissive\tMIT\n";
    assert!(parse_intake_tsv(dup).is_err());

    let bad_tier = "foo\torg/foo\tproprietary\tClosed\n";
    assert!(parse_intake_tsv(bad_tier).is_err());

    let bad_repo = "foo\tnot-a-pair\tpermissive\tMIT\n";
    assert!(parse_intake_tsv(bad_repo).is_err());

    let bad_cols = "foo\torg/foo\tpermissive\n";
    assert!(parse_intake_tsv(bad_cols).is_err());

    Ok(())
}
