#![allow(clippy::unwrap_used)]

use chrono::Duration;
use tempfile::tempdir;
use wire_pass_core::error::CoreError;
use wire_pass_core::kdbx::{open_kdbx_file, read_kdbx_bytes, save_kdbx4_atomic, write_kdbx4_bytes};
use wire_pass_core::kdbx_model::{
    AiEntryPolicy, CompositeKey, KdbxCipher, KdbxDatabase, KdbxEntry, KdbxKdfParams,
};
use wire_pass_core::keyfile::{generate_keyfile_v2_xml, parse_keyfile_bytes, write_keyfile_v2};
use wire_pass_core::passgen::{generate_passphrase, generate_password, PasswordOptions};
use wire_pass_core::totp::{generate_totp, TotpAlgorithm};

#[test]
fn kdbx4_roundtrip_preserves_groups_entries_totp_ai_policy_and_history() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("vault.kdbx");
    let keyfile_path = dir.path().join("local.keyx");
    let kf_xml = write_keyfile_v2(&keyfile_path).unwrap();
    let kf_key = parse_keyfile_bytes(kf_xml.as_bytes()).unwrap();
    let composite =
        CompositeKey::from_credentials(Some("Master-Pass-2026!"), Some(&kf_key)).unwrap();

    let mut db = KdbxDatabase::new("MyVault", KdbxKdfParams::fast_for_tests());
    db.cipher = KdbxCipher::Aes256Cbc;
    let ai_gid = db.ensure_group_by_name("AI 凭证");

    let mut entry = KdbxEntry::new("OpenAI API");
    entry.set_str("UserName", "org-123", false);
    entry.set_str("Password", "sk-live-secret-9999", true);
    entry.set_str("URL", "https://api.openai.com/v1", false);
    entry.set_str("Notes", "line1\nline2", false);
    entry.tags = "ai;prod".to_string();
    entry.set_totp_secret(Some("JBSWY3DPEHPK3PXP"));
    entry.set_ai_policy(&AiEntryPolicy {
        allow_run: true,
        allow_proxy: true,
        allowed_hosts: vec!["api.openai.com".to_string()],
        inject_header: Some("Authorization: Bearer {{secret}}".to_string()),
        require_biometric: false,
    });
    entry.push_history_snapshot(10);
    entry.set_str("Password", "sk-live-rotated-8888", true);
    let entry_id = entry.uuid;

    db.root.find_group_mut(ai_gid).unwrap().entries.push(entry);
    save_kdbx4_atomic(&db_path, &db, &composite, true).unwrap();

    let (reopened, _) = open_kdbx_file(&db_path, &composite).unwrap();
    let (loaded, _, path) = reopened.root.find_entry(entry_id).unwrap();
    assert!(path.contains("AI 凭证"));
    assert_eq!(loaded.title(), "OpenAI API");
    assert_eq!(loaded.username(), "org-123");
    assert_eq!(loaded.password(), "sk-live-rotated-8888");
    assert_eq!(loaded.totp_secret().as_deref(), Some("JBSWY3DPEHPK3PXP"));
    assert_eq!(loaded.history.len(), 1);
    assert_eq!(loaded.history[0].password(), "sk-live-secret-9999");
    let policy = loaded.ai_policy();
    assert!(policy.allow_run);
    assert!(policy.allow_proxy);
    assert_eq!(policy.allowed_hosts, vec!["api.openai.com"]);

    let wrong = CompositeKey::from_credentials(Some("wrong-pass"), Some(&kf_key)).unwrap();
    assert!(matches!(
        open_kdbx_file(&db_path, &wrong),
        Err(CoreError::AuthFailed)
    ));
}

#[test]
fn kdbx4_chacha20_detects_tamper_and_merges_concurrent_onedrive_edits() {
    let composite = CompositeKey::from_credentials(Some("StrongPass-99!"), None).unwrap();
    let mut base = KdbxDatabase::new("SyncVault", KdbxKdfParams::fast_for_tests());
    base.cipher = KdbxCipher::ChaCha20;
    let gid = base.ensure_group_by_name("日常网站");
    let mut e1 = KdbxEntry::new("GitHub");
    e1.set_str("Password", "v1-pass", true);
    e1.set_str("URL", "https://github.com/login", false);
    let e1_id = e1.uuid;
    base.root.find_group_mut(gid).unwrap().entries.push(e1);

    let mut raw = write_kdbx4_bytes(&base, &composite).unwrap();
    let mut device_b = read_kdbx_bytes(&raw, &composite).unwrap();

    let len = raw.len();
    raw[len - 40] ^= 0xFF;
    assert!(read_kdbx_bytes(&raw, &composite).is_err());

    let mut e2 = KdbxEntry::new("GitLab");
    e2.set_str("Password", "gitlab-pass", true);
    let e2_id = e2.uuid;
    let gid_b = device_b.ensure_group_by_name("日常网站");
    device_b
        .root
        .find_group_mut(gid_b)
        .unwrap()
        .entries
        .push(e2);
    let eb = device_b.root.find_entry_mut(e1_id).unwrap();
    eb.set_str("Password", "v2-pass-from-b", true);
    eb.times.last_modification_time += Duration::seconds(60);

    let report = base.merge_from(&device_b);
    assert_eq!(report.entries_added, 1);
    assert_eq!(report.entries_updated, 1);
    let (merged_e1, _, _) = base.root.find_entry(e1_id).unwrap();
    assert_eq!(merged_e1.password(), "v2-pass-from-b");
    assert_eq!(merged_e1.history.len(), 1);
    assert_eq!(merged_e1.history[0].password(), "v1-pass");
    assert!(base.root.find_entry(e2_id).is_some());
}

#[test]
fn keyfile_v2_xml_validates_sha256_hash_and_rejects_corruption() {
    let xml = generate_keyfile_v2_xml();
    let key = parse_keyfile_bytes(xml.as_bytes()).unwrap();
    assert_eq!(key.len(), 32);

    let corrupted = xml.replacen("Hash=\"", "Hash=\"00000000", 1);
    assert!(parse_keyfile_bytes(corrupted.as_bytes()).is_err());
}

#[test]
fn totp_and_password_generators_work() {
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    assert_eq!(
        generate_totp(secret, 59, 8, 30, TotpAlgorithm::Sha1).unwrap(),
        "94287082"
    );
    let pw = generate_password(&PasswordOptions::default()).unwrap();
    assert_eq!(pw.len(), 24);
    let phrase = generate_passphrase(6, "-").unwrap();
    assert_eq!(phrase.split('-').count(), 6);
}
