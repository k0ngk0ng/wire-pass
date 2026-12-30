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

#[test]
fn entry_search_matches_non_secret_fields_and_never_matches_secrets() {
    let mut entry = KdbxEntry::new("Company GitHub");
    entry.set_str("UserName", "alice@corp.example", false);
    entry.set_str("Password", "UltraSecretPassword-999!", true);
    entry.set_str("URL", "https://github.com/corp", false);
    entry.set_str(
        "Notes",
        "用于生产环境发布\n备用邮箱 backup@corp.example",
        false,
    );
    entry.set_str("Department", "Platform Infra", false);
    entry.set_str("RecoveryPIN", "SECRET_PIN_4242", true);
    entry.set_totp_secret(Some("JBSWY3DPEHPK3PXP"));
    entry.set_ssh_private_key(Some("SECRET_SSH_KEY_MATERIAL"));
    entry.tags = "work;devops".to_string();

    assert!(entry.matches_query("", "Work/Dev"));
    assert!(entry.matches_query("   ", "Work/Dev"));
    assert!(entry.matches_query("生产环境", "Work/Dev"));
    assert!(entry.matches_query("backup@corp.example", "Work/Dev"));
    assert!(entry.matches_query("platform infra", "Work/Dev"));
    assert!(entry.matches_query("department", "Work/Dev"));
    assert!(entry.matches_query("devops github 生产", "Work/Dev"));
    assert!(entry.matches_query("Work/Dev", "Work/Dev"));
    assert!(!entry.matches_query("github missingword", "Work/Dev"));

    assert!(!entry.matches_query("UltraSecretPassword", "Work/Dev"));
    assert!(!entry.matches_query("SECRET_PIN_4242", "Work/Dev"));
    assert!(!entry.matches_query("JBSWY3DPEHPK3PXP", "Work/Dev"));
    assert!(!entry.matches_query("SECRET_SSH_KEY_MATERIAL", "Work/Dev"));

    let snippet = entry.search_snippet("生产环境");
    assert!(snippet.as_deref().is_some_and(|s| s.contains("生产环境")));
}

#[test]
fn kdbx4_roundtrip_preserves_custom_icons_autotype_extra_xml_and_public_custom_data() {
    use wire_pass_core::kdbx_model::KdbxBinary;
    use zeroize::Zeroizing;

    let composite = CompositeKey::from_credentials(Some("Lossless-2026!"), None).unwrap();
    let mut base = KdbxDatabase::new("LosslessVault", KdbxKdfParams::fast_for_tests());
    base.minor_version = 1;
    base.extra_outer_fields.push((12, vec![0x00, 0x01, 0x00]));
    base.meta.extra_xml.push(
        "<CustomIcons><Icon><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>favicon</Name><Data>iVBORw0KGgo=</Data></Icon></CustomIcons>"
            .to_string(),
    );
    base.meta
        .extra_xml
        .push("<Color>#FF00AA</Color>".to_string());
    base.meta
        .extra_xml
        .push("<MaintenanceHistoryDays>90</MaintenanceHistoryDays>".to_string());
    base.meta
        .extra_xml
        .push("<CustomPluginTag attr=\"1\">hello</CustomPluginTag>".to_string());

    let mut group = wire_pass_core::kdbx_model::KdbxGroup::new("Work");
    group
        .extra_xml
        .push("<CustomIconUUID>AAAAAAAAAAAAAAAAAAAAAA==</CustomIconUUID>".to_string());
    group
        .extra_xml
        .push("<EnableAutoType>false</EnableAutoType>".to_string());

    let mut entry = KdbxEntry::new("Corp");
    entry.set_str("Password", "pw", true);
    entry
        .extra_xml
        .push("<CustomIconUUID>AAAAAAAAAAAAAAAAAAAAAA==</CustomIconUUID>".to_string());
    entry.extra_xml.push(
        "<AutoType><Enabled>True</Enabled><DataTransferObfuscation>1</DataTransferObfuscation><DefaultSequence>{USERNAME}{TAB}{PASSWORD}{ENTER}</DefaultSequence><Association><Window>*Corp*</Window><KeystrokeSequence>{PASSWORD}</KeystrokeSequence></Association></AutoType>"
            .to_string(),
    );
    entry
        .extra_xml
        .push("<QualityCheck>False</QualityCheck>".to_string());
    entry.binary_refs.insert("cert.pem".to_string(), 2);
    entry.push_history_snapshot(5);
    let entry_id = entry.uuid;
    group.entries.push(entry);
    base.root.groups.push(group);

    base.binaries.insert(
        0,
        KdbxBinary {
            data: Zeroizing::new(b"first-attachment".to_vec()),
            memory_protected: false,
        },
    );
    base.binaries.insert(
        2,
        KdbxBinary {
            data: Zeroizing::new(b"cert-body".to_vec()),
            memory_protected: true,
        },
    );

    let saved = write_kdbx4_bytes(&base, &composite).unwrap();
    let minor = u16::from_le_bytes([saved[8], saved[9]]);
    assert_eq!(minor, 1);

    let reopened = read_kdbx_bytes(&saved, &composite).unwrap();
    assert_eq!(reopened.minor_version, 1);
    assert!(reopened
        .extra_outer_fields
        .iter()
        .any(|(id, data)| *id == 12 && data == &vec![0x00, 0x01, 0x00]));
    let meta_joined = reopened.meta.extra_xml.join("");
    assert!(meta_joined.contains("iVBORw0KGgo="), "{meta_joined}");
    assert!(
        meta_joined.contains("<Color>#FF00AA</Color>"),
        "{meta_joined}"
    );
    assert!(
        meta_joined.contains("<MaintenanceHistoryDays>90</MaintenanceHistoryDays>"),
        "{meta_joined}"
    );
    assert!(
        meta_joined.contains("<CustomPluginTag attr=\"1\">hello</CustomPluginTag>"),
        "{meta_joined}"
    );

    let work_g = reopened
        .root
        .groups
        .iter()
        .find(|g| g.name == "Work")
        .unwrap();
    let g_joined = work_g.extra_xml.join("");
    assert!(g_joined.contains("CustomIconUUID"), "{g_joined}");
    assert!(
        g_joined.contains("<EnableAutoType>false</EnableAutoType>"),
        "{g_joined}"
    );

    let (re_entry, _, _) = reopened.root.find_entry(entry_id).unwrap();
    let e_joined = re_entry.extra_xml.join("");
    assert!(e_joined.contains("CustomIconUUID"), "{e_joined}");
    assert!(
        e_joined.contains("{USERNAME}{TAB}{PASSWORD}{ENTER}"),
        "{e_joined}"
    );
    assert!(e_joined.contains("*Corp*"), "{e_joined}");
    assert!(
        e_joined.contains("<QualityCheck>False</QualityCheck>"),
        "{e_joined}"
    );

    let remapped_ref = *re_entry.binary_refs.get("cert.pem").unwrap();
    assert_eq!(remapped_ref, 1);
    assert_eq!(
        reopened
            .binaries
            .get(&remapped_ref)
            .unwrap()
            .data
            .as_slice(),
        b"cert-body"
    );
    assert_eq!(
        re_entry.history[0].binary_refs.get("cert.pem").copied(),
        Some(1)
    );

    let saved_again = write_kdbx4_bytes(&reopened, &composite).unwrap();
    let reopened_again = read_kdbx_bytes(&saved_again, &composite).unwrap();
    assert_eq!(
        reopened_again.meta.extra_xml.len(),
        reopened.meta.extra_xml.len()
    );
}

#[test]
fn locale_resolution_follows_system_and_defaults_unsupported_to_english() {
    use wire_pass_core::locale::{normalize_language_pref, resolve_locale, AppLocale};

    assert_eq!(normalize_language_pref("system"), "system");
    assert_eq!(normalize_language_pref("ZH"), "zh");
    assert_eq!(normalize_language_pref("en"), "en");
    assert_eq!(normalize_language_pref("fr"), "system");

    assert_eq!(resolve_locale("system", Some("zh-CN")), AppLocale::Zh);
    assert_eq!(resolve_locale("system", Some("zh_CN.UTF-8")), AppLocale::Zh);
    assert_eq!(resolve_locale("system", Some("zh-Hans-CN")), AppLocale::Zh);
    assert_eq!(resolve_locale("system", Some("zh-Hant-TW")), AppLocale::Zh);
    assert_eq!(resolve_locale("system", Some("en-US")), AppLocale::En);
    assert_eq!(resolve_locale("system", Some("ja-JP")), AppLocale::En);
    assert_eq!(resolve_locale("system", Some("fr_FR.UTF-8")), AppLocale::En);
    assert_eq!(resolve_locale("system", Some("C.UTF-8")), AppLocale::En);
    assert_eq!(resolve_locale("system", None), AppLocale::En);

    assert_eq!(resolve_locale("en", Some("zh-CN")), AppLocale::En);
    assert_eq!(resolve_locale("zh", Some("en-US")), AppLocale::Zh);
    assert_eq!(resolve_locale("zh", Some("ja-JP")), AppLocale::Zh);
}

#[test]
fn attachments_crud_dedup_search_prune_and_merge_roundtrip() {
    let composite = CompositeKey::from_credentials(Some("Attach-Pass-2026!"), None).unwrap();
    let mut db = KdbxDatabase::new("AttachVault", KdbxKdfParams::fast_for_tests());
    let gid = db.ensure_group_by_name("Docs");
    let mut e1 = KdbxEntry::new("SSL Cert");
    let e1_id = e1.uuid;
    let e2 = KdbxEntry::new("Backup Cert");
    let e2_id = e2.uuid;
    e1.set_str("Notes", "production cert", false);
    db.root.find_group_mut(gid).unwrap().entries.push(e1);
    db.root.find_group_mut(gid).unwrap().entries.push(e2);

    assert!(db.set_entry_attachment(e1_id, "server.pem".to_string(), b"PEM-V1-DATA".to_vec()));
    assert!(db.set_entry_attachment(e2_id, "copy.pem".to_string(), b"PEM-V1-DATA".to_vec()));
    assert_eq!(db.binaries.len(), 1);
    assert_eq!(
        db.get_entry_attachment(e1_id, "server.pem")
            .unwrap()
            .data
            .as_slice(),
        b"PEM-V1-DATA"
    );

    let (e1_ref, _, e1_path) = db.root.find_entry(e1_id).unwrap();
    assert!(e1_ref.matches_query("server.pem", &e1_path));

    assert!(db.set_entry_attachment(e1_id, "server.pem".to_string(), b"PEM-V2-DATA".to_vec()));
    assert_eq!(
        db.get_entry_attachment(e1_id, "server.pem")
            .unwrap()
            .data
            .as_slice(),
        b"PEM-V2-DATA"
    );
    assert_eq!(
        db.get_entry_history_attachment(e1_id, 1, "server.pem")
            .unwrap()
            .data
            .as_slice(),
        b"PEM-V1-DATA"
    );

    assert!(db.remove_entry_attachment(e2_id, "copy.pem"));
    assert!(db.get_entry_attachment(e2_id, "copy.pem").is_none());

    let bytes = write_kdbx4_bytes(&db, &composite).unwrap();
    let reopened = read_kdbx_bytes(&bytes, &composite).unwrap();
    assert_eq!(
        reopened
            .get_entry_attachment(e1_id, "server.pem")
            .unwrap()
            .data
            .as_slice(),
        b"PEM-V2-DATA"
    );
    assert_eq!(
        reopened
            .get_entry_history_attachment(e1_id, 1, "server.pem")
            .unwrap()
            .data
            .as_slice(),
        b"PEM-V1-DATA"
    );

    let mut remote = KdbxDatabase::new("AttachVault", KdbxKdfParams::fast_for_tests());
    let rgid = remote.ensure_group_by_name("Docs");
    let e3 = KdbxEntry::new("Remote Key");
    let e3_id = e3.uuid;
    remote.root.find_group_mut(rgid).unwrap().entries.push(e3);
    assert!(remote.set_entry_attachment(e3_id, "remote.txt".to_string(), b"REMOTE-ONLY".to_vec()));

    let mut merged = reopened.clone();
    let rep = merged.merge_from(&remote);
    assert_eq!(rep.entries_added, 1);
    assert_eq!(
        merged
            .get_entry_attachment(e3_id, "remote.txt")
            .unwrap()
            .data
            .as_slice(),
        b"REMOTE-ONLY"
    );
    assert_eq!(
        merged
            .get_entry_attachment(e1_id, "server.pem")
            .unwrap()
            .data
            .as_slice(),
        b"PEM-V2-DATA"
    );
}

#[test]
fn history_restore_preserves_all_fields_attachments_and_is_reversible() {
    let mut db = KdbxDatabase::new("HistVault", KdbxKdfParams::fast_for_tests());
    let gid = db.ensure_group_by_name("Ops");
    let mut entry = KdbxEntry::new("DB Root");
    let eid = entry.uuid;
    entry.set_str("UserName", "root_v1", false);
    entry.set_str("Password", "pass_v1", true);
    entry.set_str("Notes", "important notes v1", false);
    entry.set_str("Env", "staging", false);
    entry.tags = "db;v1".to_string();
    db.root.find_group_mut(gid).unwrap().entries.push(entry);
    assert!(db.set_entry_attachment(eid, "ca.crt".to_string(), b"CERT-V1".to_vec()));

    {
        let e = db.root.find_entry_mut(eid).unwrap();
        e.push_history_snapshot(10);
        e.set_str("Title", "DB Root V2", false);
        e.set_str("UserName", "root_v2", false);
        e.set_str("Password", "pass_v2", true);
        e.set_str("Notes", "notes v2", false);
        e.set_str("Env", "prod", false);
        e.tags = "db;v2".to_string();
        e.binary_refs.clear();
        e.times.last_modification_time = chrono::Utc::now();
    }
    db.prune_unused_binaries();

    assert!(db.get_entry_attachment(eid, "ca.crt").is_none());
    let hist_idx = {
        let (e, _, _) = db.root.find_entry(eid).unwrap();
        e.history
            .iter()
            .position(|h| h.notes() == "important notes v1" && h.binary_refs.contains_key("ca.crt"))
            .unwrap()
    };

    assert!(db.restore_entry_history(eid, hist_idx));
    let (restored, _, _) = db.root.find_entry(eid).unwrap();
    assert_eq!(restored.title(), "DB Root");
    assert_eq!(restored.username(), "root_v1");
    assert_eq!(restored.password(), "pass_v1");
    assert_eq!(restored.notes(), "important notes v1");
    assert_eq!(restored.get_str("Env"), "staging");
    assert_eq!(restored.tags, "db;v1");
    assert_eq!(
        db.get_entry_attachment(eid, "ca.crt")
            .unwrap()
            .data
            .as_slice(),
        b"CERT-V1"
    );
    let (restored2, _, _) = db.root.find_entry(eid).unwrap();
    assert!(restored2.history.iter().any(|h| h.title() == "DB Root V2"));

    let hist_before = restored2.history.len();
    assert!(db.delete_entry_history(eid, 0));
    let (after_del, _, _) = db.root.find_entry(eid).unwrap();
    assert_eq!(after_del.history.len(), hist_before - 1);
}

#[test]
fn entry_multi_url_uses_kdbx_standard_fields_and_roundtrips_kdbx4() {
    let mut db = KdbxDatabase::new("MultiUrlVault", KdbxKdfParams::fast_for_tests());
    let gid = db.ensure_group_by_name("Web");
    let mut entry = KdbxEntry::new("Corp SSO");
    let eid = entry.uuid;
    entry.set_urls(&[
        " https://sso.corp.example/login ".to_string(),
        "https://portal.corp.example".to_string(),
        "https://sso.corp.example/login".to_string(),
        "".to_string(),
        "https://admin.corp.example:8443/app".to_string(),
    ]);
    assert_eq!(entry.url(), "https://sso.corp.example/login");
    assert_eq!(entry.get_str("KP2A_URL_1"), "https://portal.corp.example");
    assert_eq!(
        entry.get_str("KP2A_URL_2"),
        "https://admin.corp.example:8443/app"
    );
    assert_eq!(
        entry.all_urls(),
        vec![
            "https://sso.corp.example/login".to_string(),
            "https://portal.corp.example".to_string(),
            "https://admin.corp.example:8443/app".to_string(),
        ]
    );
    assert!(entry.matches_origin("https://sso.corp.example"));
    assert!(entry.matches_origin("https://portal.corp.example/dashboard"));
    assert!(entry.matches_origin("https://admin.corp.example:8443"));
    assert!(!entry.matches_origin("https://evil.example"));
    assert!(entry.matches_query("portal.corp", "Web"));

    entry.set_urls(&["https://only-one.example".to_string()]);
    assert_eq!(
        entry.all_urls(),
        vec!["https://only-one.example".to_string()]
    );
    assert_eq!(entry.get_str("KP2A_URL_1"), "");
    assert_eq!(entry.get_str("KP2A_URL_2"), "");

    entry.set_urls(&[
        "https://primary.example".to_string(),
        "https://secondary.example".to_string(),
    ]);
    db.root.find_group_mut(gid).unwrap().entries.push(entry);

    let composite = CompositeKey::from_credentials(Some("Multi-Url-Pass!"), None).unwrap();
    let raw = write_kdbx4_bytes(&db, &composite).unwrap();
    let reopened = read_kdbx_bytes(&raw, &composite).unwrap();
    let (loaded, _, _) = reopened.root.find_entry(eid).unwrap();
    assert_eq!(
        loaded.all_urls(),
        vec![
            "https://primary.example".to_string(),
            "https://secondary.example".to_string(),
        ]
    );
}

#[cfg(unix)]
#[test]
fn save_kdbx4_atomic_falls_back_to_direct_write_when_parent_dir_is_read_only() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempdir().unwrap();
    let locked_dir = tmp.path().join("vault-dir");
    std::fs::create_dir_all(&locked_dir).unwrap();
    let db_path = locked_dir.join("vault.kdbx");

    let composite = CompositeKey::from_credentials(Some("ReadOnlyDir-2026!"), None).unwrap();
    let mut db = KdbxDatabase::new("FallbackVault", KdbxKdfParams::fast_for_tests());
    let gid = db.ensure_group_by_name("General");
    let mut entry = KdbxEntry::new("Initial");
    entry.set_str("Password", "pw-1", true);
    db.root.find_group_mut(gid).unwrap().entries.push(entry);
    save_kdbx4_atomic(&db_path, &db, &composite, false).unwrap();

    std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

    let mut second = KdbxEntry::new("SavedViaFallback");
    second.set_str("Password", "pw-2", true);
    db.root.find_group_mut(gid).unwrap().entries.push(second);
    let save_res = save_kdbx4_atomic(&db_path, &db, &composite, true);

    std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

    save_res.expect("direct write fallback must succeed when sibling temp creation is denied");
    let (reopened, _) = open_kdbx_file(&db_path, &composite).unwrap();
    let titles: Vec<String> = reopened
        .root
        .find_group(gid)
        .unwrap()
        .entries
        .iter()
        .map(|e| e.title().to_string())
        .collect();
    assert!(titles.contains(&"SavedViaFallback".to_string()));
}
