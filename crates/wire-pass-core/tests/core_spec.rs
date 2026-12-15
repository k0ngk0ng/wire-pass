use std::collections::BTreeMap;
use std::fs;
use tempfile::TempDir;
use wire_pass_core::crypto::{bucket_pad, bucket_unpad, SecretKey};
use wire_pass_core::device::{generate_mobile_enrollment, EmergencyKit};
use wire_pass_core::error::CoreError;
use wire_pass_core::kdbx::{
    build_kdbx3_fixture, build_kdbx4_fixture, import_kdbx_bytes, ImportedKdbxEntry,
};
use wire_pass_core::passgen::{generate_passphrase, generate_password, PasswordOptions};
use wire_pass_core::schema::{
    AiPolicy, CompartmentId, DeviceKind, EntryKind, EntryPayload, KdfParams, NewEntry, SecurityTier,
};
use wire_pass_core::storage::VaultStore;
use wire_pass_core::totp::{generate_totp, TotpAlgorithm};

fn sample_payload(password: &str, url: &str) -> EntryPayload {
    EntryPayload {
        username: Some("alice@example.com".to_string()),
        password: Some(password.to_string()),
        totp_secret: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_string()),
        urls: vec![url.to_string()],
        notes: Some("test note".to_string()),
        custom_fields: BTreeMap::new(),
        ssh_private_key: None,
        ai_policy: AiPolicy::default(),
    }
}

#[test]
fn root_auth_rejects_wrong_password_or_missing_secret_key() {
    let dir = TempDir::new().unwrap();
    let (store, _session, kit) = VaultStore::init(
        dir.path(),
        "correct-horse-battery-staple",
        "macbook-pro",
        KdfParams::fast_test(),
        None,
    )
    .unwrap();

    let parsed_key = SecretKey::parse_formatted(&kit.secret_key_formatted).unwrap();
    let wrong_key = SecretKey::generate();

    assert!(matches!(
        store.unlock_with_root("wrong-password", &parsed_key, None),
        Err(CoreError::AuthFailed)
    ));
    assert!(matches!(
        store.unlock_with_root("correct-horse-battery-staple", &wrong_key, None),
        Err(CoreError::AuthFailed)
    ));
    assert!(store
        .unlock_with_root("correct-horse-battery-staple", &parsed_key, None)
        .is_ok());
}

#[test]
fn hardware_factor_prevents_offline_unlock_without_device() {
    let dir = TempDir::new().unwrap();
    let hw_secret = [0x5Au8; 32];
    let (store, _session, kit) = VaultStore::init(
        dir.path(),
        "strong-master-pass",
        "workstation",
        KdfParams::fast_test(),
        Some(&hw_secret),
    )
    .unwrap();

    let sk = SecretKey::parse_formatted(&kit.secret_key_formatted).unwrap();

    assert!(matches!(
        store.unlock_with_root("strong-master-pass", &sk, None),
        Err(CoreError::AuthFailed)
    ));
    assert!(matches!(
        store.unlock_with_root("strong-master-pass", &sk, Some(&[0x11u8; 32])),
        Err(CoreError::AuthFailed)
    ));
    assert!(store
        .unlock_with_root("strong-master-pass", &sk, Some(&hw_secret))
        .is_ok());
}

#[test]
fn entry_files_are_bucket_padded_and_tamper_swap_fails() {
    let small = bucket_pad(b"short").unwrap();
    let medium = bucket_pad(&vec![b'a'; 500]).unwrap();
    assert_eq!(small.len(), 1024);
    assert_eq!(medium.len(), 1024);
    assert_eq!(bucket_unpad(&small).unwrap(), b"short");

    let dir = TempDir::new().unwrap();
    let (store, session, _kit) = VaultStore::init(
        dir.path(),
        "master-pass",
        "desktop",
        KdfParams::fast_test(),
        None,
    )
    .unwrap();

    let meta_a = store
        .put_entry(
            &session,
            NewEntry {
                id: None,
                compartment: CompartmentId::Daily,
                kind: EntryKind::Login,
                title: "GitHub".to_string(),
                handle: "vault://daily/github".to_string(),
                tags: vec!["dev".to_string()],
                tier: SecurityTier::Standard,
                payload: sample_payload("secret-A", "https://github.com/login"),
            },
        )
        .unwrap();

    let meta_b = store
        .put_entry(
            &session,
            NewEntry {
                id: None,
                compartment: CompartmentId::Daily,
                kind: EntryKind::Login,
                title: "GitLab".to_string(),
                handle: "vault://daily/gitlab".to_string(),
                tags: vec!["dev".to_string()],
                tier: SecurityTier::Standard,
                payload: sample_payload("secret-B", "https://gitlab.com/users/sign_in"),
            },
        )
        .unwrap();

    let path_a = store.entry_file_path(CompartmentId::Daily, meta_a.id, meta_a.revision);
    let path_b = store.entry_file_path(CompartmentId::Daily, meta_b.id, meta_b.revision);
    let bytes_a = fs::read(&path_a).unwrap();
    let bytes_b = fs::read(&path_b).unwrap();
    assert_eq!(bytes_a.len(), bytes_b.len());

    fs::write(&path_a, &bytes_b).unwrap();
    assert!(matches!(
        store.get_entry_jit(&session, CompartmentId::Daily, meta_a.id),
        Err(CoreError::IntegrityError(_))
    ));
}

#[test]
fn manifest_detects_tampering_and_rollback() {
    let dir = TempDir::new().unwrap();
    let (store, session, _kit) = VaultStore::init(
        dir.path(),
        "master-pass",
        "desktop",
        KdfParams::fast_test(),
        None,
    )
    .unwrap();

    let initial_manifest = store.verify_integrity(None).unwrap();
    let snapshot_bytes = fs::read(store.manifest_path()).unwrap();

    let (_mobile_secret, enroll_req) =
        generate_mobile_enrollment("iphone-16", DeviceKind::MobileIos);
    store.enroll_mobile_device(&session, &enroll_req).unwrap();
    let updated_manifest = store
        .verify_integrity(Some(initial_manifest.manifest_seq))
        .unwrap();
    assert!(updated_manifest.manifest_seq > initial_manifest.manifest_seq);

    fs::write(store.manifest_path(), &snapshot_bytes).unwrap();
    assert!(matches!(
        store.verify_integrity(Some(updated_manifest.manifest_seq)),
        Err(CoreError::RollbackDetected { .. })
    ));

    let mut corrupted = snapshot_bytes;
    if let Some(last) = corrupted.last_mut() {
        *last ^= 0xFF;
    }
    fs::write(store.manifest_path(), &corrupted).unwrap();
    assert!(store.verify_integrity(None).is_err());
}

#[test]
fn mobile_enrollment_unlocks_daily_only_and_supports_revocation() {
    let dir = TempDir::new().unwrap();
    let (store, session, _kit) = VaultStore::init(
        dir.path(),
        "master-pass",
        "mac-studio",
        KdfParams::fast_test(),
        None,
    )
    .unwrap();

    let daily_meta = store
        .put_entry(
            &session,
            NewEntry {
                id: None,
                compartment: CompartmentId::Daily,
                kind: EntryKind::Login,
                title: "Reddit".to_string(),
                handle: "vault://daily/reddit".to_string(),
                tags: vec![],
                tier: SecurityTier::Standard,
                payload: sample_payload("daily-pass", "https://www.reddit.com/login"),
            },
        )
        .unwrap();

    let critical_meta = store
        .put_entry(
            &session,
            NewEntry {
                id: None,
                compartment: CompartmentId::Critical,
                kind: EntryKind::Login,
                title: "Primary Bank".to_string(),
                handle: "vault://critical/bank".to_string(),
                tags: vec!["finance".to_string()],
                tier: SecurityTier::HardwareOnly,
                payload: sample_payload("bank-super-secret", "https://bank.example.com"),
            },
        )
        .unwrap();

    let (mobile_secret, enroll_req) =
        generate_mobile_enrollment("pixel-9", DeviceKind::MobileAndroid);
    let slot = store.enroll_mobile_device(&session, &enroll_req).unwrap();
    assert_eq!(slot.allowed_compartments, vec![CompartmentId::Daily]);

    let mobile_session = store
        .unlock_with_device(&enroll_req.device_id, &mobile_secret)
        .unwrap();

    let (_m, payload) = store
        .get_entry_jit(&mobile_session, CompartmentId::Daily, daily_meta.id)
        .unwrap();
    assert_eq!(payload.password.as_deref(), Some("daily-pass"));

    assert!(matches!(
        store.get_entry_jit(&mobile_session, CompartmentId::Critical, critical_meta.id),
        Err(CoreError::CompartmentLocked(CompartmentId::Critical))
    ));

    store
        .revoke_device_and_rotate(&session, &enroll_req.device_id)
        .unwrap();

    assert!(matches!(
        store.unlock_with_device(&enroll_req.device_id, &mobile_secret),
        Err(CoreError::AuthFailed)
    ));
}

#[test]
fn onedrive_concurrent_edits_merge_without_conflicts() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();

    let (store_a, session_a, kit) = VaultStore::init(
        dir_a.path(),
        "sync-master",
        "macbook",
        KdfParams::fast_test(),
        None,
    )
    .unwrap();

    let shared_meta = store_a
        .put_entry(
            &session_a,
            NewEntry {
                id: None,
                compartment: CompartmentId::Daily,
                kind: EntryKind::Login,
                title: "Shared Site".to_string(),
                handle: "vault://daily/shared".to_string(),
                tags: vec![],
                tier: SecurityTier::Standard,
                payload: sample_payload("v1", "https://shared.example.org"),
            },
        )
        .unwrap();

    copy_dir_recursive(dir_a.path(), dir_b.path()).unwrap();
    let sk = SecretKey::parse_formatted(&kit.secret_key_formatted).unwrap();
    let store_b = VaultStore::open(dir_b.path()).unwrap();
    let session_b = store_b.unlock_with_root("sync-master", &sk, None).unwrap();

    store_a
        .put_entry(
            &session_a,
            NewEntry {
                id: None,
                compartment: CompartmentId::Daily,
                kind: EntryKind::Login,
                title: "Only A".to_string(),
                handle: "vault://daily/only-a".to_string(),
                tags: vec![],
                tier: SecurityTier::Standard,
                payload: sample_payload("pass-a", "https://a.example.org"),
            },
        )
        .unwrap();

    store_b
        .put_entry(
            &session_b,
            NewEntry {
                id: None,
                compartment: CompartmentId::Daily,
                kind: EntryKind::Login,
                title: "Only B".to_string(),
                handle: "vault://daily/only-b".to_string(),
                tags: vec![],
                tier: SecurityTier::Standard,
                payload: sample_payload("pass-b", "https://b.example.org"),
            },
        )
        .unwrap();

    store_b
        .put_entry(
            &session_b,
            NewEntry {
                id: Some(shared_meta.id),
                compartment: CompartmentId::Daily,
                kind: EntryKind::Login,
                title: "Shared Site".to_string(),
                handle: "vault://daily/shared".to_string(),
                tags: vec![],
                tier: SecurityTier::Standard,
                payload: sample_payload("v2-from-b", "https://shared.example.org"),
            },
        )
        .unwrap();

    let report = store_a.merge_sync_dir(&session_a, dir_b.path()).unwrap();
    assert!(report.merged_entries >= 2);

    let items = store_a
        .list_index(&session_a, CompartmentId::Daily)
        .unwrap();
    assert_eq!(items.len(), 3);

    let (_meta, merged_payload) = store_a
        .get_entry_jit(&session_a, CompartmentId::Daily, shared_meta.id)
        .unwrap();
    assert_eq!(merged_payload.password.as_deref(), Some("v2-from-b"));

    let origin_hits = store_a
        .find_by_origin(
            &session_a,
            CompartmentId::Daily,
            "https://a.example.org/login",
        )
        .unwrap();
    assert_eq!(origin_hits.len(), 1);
    assert_eq!(origin_hits[0].title, "Only A");
}

#[test]
fn totp_matches_rfc6238_vectors_and_rejects_bad_base32() {
    let code = generate_totp(
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        59,
        8,
        30,
        TotpAlgorithm::Sha1,
    )
    .unwrap();
    assert_eq!(code, "94287082");

    let code6 = generate_totp(
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        59,
        6,
        30,
        TotpAlgorithm::Sha1,
    )
    .unwrap();
    assert_eq!(code6, "287082");

    assert!(generate_totp("NOT_VALID_BASE32!!!", 59, 6, 30, TotpAlgorithm::Sha1).is_err());
}

#[test]
fn kdbx_importer_decrypts_valid_database_and_rejects_wrong_password() {
    let fixture_entries = vec![
        ImportedKdbxEntry {
            title: "Example Corp".to_string(),
            username: "jason".to_string(),
            password: "kdbx-secret-password".to_string(),
            url: "https://corp.example.com".to_string(),
            notes: "migrated from keepassxc".to_string(),
            group: "Work".to_string(),
            totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
        },
        ImportedKdbxEntry {
            title: "Bank Root".to_string(),
            username: "root-user".to_string(),
            password: "ultra-secret-bank".to_string(),
            url: "https://bank.example.net".to_string(),
            notes: "".to_string(),
            group: "Finance".to_string(),
            totp_secret: None,
        },
    ];

    let bytes = build_kdbx3_fixture(&fixture_entries, "keepass-master", None).unwrap();
    assert!(import_kdbx_bytes(&bytes, "wrong-pass", None).is_err());

    let imported = import_kdbx_bytes(&bytes, "keepass-master", None).unwrap();
    assert_eq!(imported.len(), 2);
    assert_eq!(imported[0].title, "Example Corp");
    assert_eq!(imported[0].password, "kdbx-secret-password");
    assert_eq!(imported[0].totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
    assert_eq!(imported[1].title, "Bank Root");
}

#[test]
fn kdbx4_importer_decrypts_argon2id_chacha20_with_keyfile_and_detects_tamper() {
    let fixture_entries = vec![
        ImportedKdbxEntry {
            title: "KeePassXC Cloud".to_string(),
            username: "jason@wirepass.dev".to_string(),
            password: "kdbx4-chacha20-password!".to_string(),
            url: "https://cloud.example.com".to_string(),
            notes: "kdbx4 inner header test".to_string(),
            group: "Daily".to_string(),
            totp_secret: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_string()),
        },
        ImportedKdbxEntry {
            title: "Prod Root SSH".to_string(),
            username: "root".to_string(),
            password: "kdbx4-second-protected-value".to_string(),
            url: "ssh://prod.internal".to_string(),
            notes: "critical".to_string(),
            group: "Critical".to_string(),
            totp_secret: None,
        },
    ];
    let keyfile = b"offline-local-keyfile-entropy-32b";
    let bytes =
        build_kdbx4_fixture(&fixture_entries, "keepassxc-v4-master", Some(keyfile)).unwrap();

    assert!(import_kdbx_bytes(&bytes, "wrong-master", Some(keyfile)).is_err());
    assert!(import_kdbx_bytes(&bytes, "keepassxc-v4-master", None).is_err());

    let mut tampered = bytes.clone();
    let last_idx = tampered.len() - 5;
    tampered[last_idx] ^= 0xFF;
    assert!(import_kdbx_bytes(&tampered, "keepassxc-v4-master", Some(keyfile)).is_err());

    let imported = import_kdbx_bytes(&bytes, "keepassxc-v4-master", Some(keyfile)).unwrap();
    assert_eq!(imported.len(), 2);
    assert_eq!(imported[0].title, "KeePassXC Cloud");
    assert_eq!(imported[0].password, "kdbx4-chacha20-password!");
    assert_eq!(
        imported[0].totp_secret.as_deref(),
        Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
    );
    assert_eq!(imported[1].password, "kdbx4-second-protected-value");
}

#[test]
fn password_and_passphrase_generators_enforce_policy_and_entropy() {
    assert!(generate_password(&PasswordOptions {
        length: 4,
        ..PasswordOptions::default()
    })
    .is_err());
    assert!(generate_password(&PasswordOptions {
        length: 16,
        uppercase: false,
        lowercase: false,
        digits: false,
        symbols: false,
        avoid_ambiguous: false,
    })
    .is_err());

    let opts = PasswordOptions {
        length: 24,
        uppercase: true,
        lowercase: true,
        digits: true,
        symbols: true,
        avoid_ambiguous: true,
    };
    let pw = generate_password(&opts).unwrap();
    assert_eq!(pw.len(), 24);
    assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
    assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
    assert!(pw.chars().any(|c| c.is_ascii_digit()));
    assert!(pw.chars().any(|c| !c.is_ascii_alphanumeric()));
    assert!(!pw.chars().any(|c| matches!(c, '0' | 'O' | '1' | 'l' | 'I')));

    assert!(generate_passphrase(2, "-").is_err());
    let phrase = generate_passphrase(6, "-").unwrap();
    assert_eq!(phrase.split('-').count(), 6);
}

#[test]
fn emergency_kit_roundtrip_and_checksum_validation() {
    let sk = SecretKey::generate();
    let kit = EmergencyKit::generate("vault-test-123".to_string(), &sk).unwrap();
    assert!(kit.qr_svg.contains("<svg"));

    let restored = SecretKey::parse_formatted(&kit.secret_key_formatted).unwrap();
    assert_eq!(restored.as_bytes(), sk.as_bytes());

    let mut corrupted = kit.secret_key_formatted;
    corrupted.pop();
    corrupted.push('0');
    assert!(SecretKey::parse_formatted(&corrupted).is_err());
}

fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if src_path.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}
