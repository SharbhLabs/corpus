use labs_sync::git::{remove_tree_safe, set_tree_readonly, validate_room_a_dir};
use labs_sync::github::is_license_path;
use labs_sync::json;
use labs_sync::manifest::{EntryStatus, LicenseTier, Manifest};
use labs_sync::sha256::{compute_license_digest, sha256_hex};
use std::fs;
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
