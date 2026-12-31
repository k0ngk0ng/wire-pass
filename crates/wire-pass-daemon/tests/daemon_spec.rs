#![allow(clippy::unwrap_used)]

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signature, SigningKey, Verifier};
use std::sync::Arc;
use tempfile::tempdir;
use wire_pass_core::kdbx::save_kdbx4_atomic;
use wire_pass_core::kdbx_model::{AiEntryPolicy, CompositeKey, KdbxDatabase, KdbxKdfParams};
use wire_pass_core::keyfile::{parse_keyfile_bytes, write_keyfile_v2};
use wire_pass_daemon::broker::{redact_secrets, run_with_injected_secrets, REDACTED_MARKER};
use wire_pass_daemon::error::DaemonError;
use wire_pass_daemon::hitl::StaticHitlApprover;
use wire_pass_daemon::ssh_agent::{
    build_identities_request, build_sign_request, handle_ssh_agent_message,
    parse_identities_answer, parse_sign_response,
};
use wire_pass_daemon::state::{DaemonConfig, DaemonCore, EntryMutationInput};
use wire_pass_ipc::protocol::{BrowserRequest, BrowserResponse};

fn setup_kdbx_daemon(
    approver: Arc<dyn wire_pass_daemon::hitl::HitlApprover>,
) -> (tempfile::TempDir, DaemonCore) {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("vault.kdbx");
    let kf_path = dir.path().join("local.keyx");
    let kf_xml = write_keyfile_v2(&kf_path).unwrap();
    let kf_bytes = parse_keyfile_bytes(kf_xml.as_bytes()).unwrap();
    let composite =
        CompositeKey::from_credentials(Some("Master-Kdbx-2026!"), Some(&kf_bytes)).unwrap();
    let db = KdbxDatabase::new("TestKdbx", KdbxKdfParams::fast_for_tests());
    save_kdbx4_atomic(&db_path, &db, &composite, false).unwrap();

    let daemon =
        DaemonCore::new(db_path, Some(kf_path), DaemonConfig::default(), approver).unwrap();
    (dir, daemon)
}

#[test]
fn kdbx_unlock_quick_unlock_and_browser_circuit_breaker() {
    let (_dir, mut daemon) = setup_kdbx_daemon(Arc::new(StaticHitlApprover::always_approve()));
    assert!(daemon.status().locked);

    daemon
        .unlock(Some("Master-Kdbx-2026!"), None, true)
        .unwrap();
    assert!(!daemon.status().locked);

    let created = daemon
        .create_entry(EntryMutationInput {
            group_uuid: None,
            group_name: Some("日常网站".to_string()),
            title: "GitHub".to_string(),
            username: Some("jason".to_string()),
            password: Some("gh-secret-999".to_string()),
            url: Some("https://github.com/login".to_string()),
            urls: None,
            notes: None,
            tags: Some(vec!["dev".to_string()]),
            totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
            ssh_private_key: None,
            custom_fields: None,
            ai_policy: None,
        })
        .unwrap();

    let hw_secret = [0x42u8; 32];
    daemon
        .enroll_quick_unlock_hardware("yubikey-1", "YubiKey Bio", "fido2_ctap_bio", &hw_secret)
        .unwrap();

    daemon.lock("test_lock");
    assert!(daemon.status().locked);

    assert!(daemon
        .unlock_quick("yubikey-1", Some(&[0x00u8; 32]))
        .is_err());
    daemon.unlock_quick("yubikey-1", Some(&hw_secret)).unwrap();
    assert!(!daemon.status().locked);

    let query_ok = daemon.handle_browser_request(BrowserRequest::QueryOrigin {
        origin: "https://github.com".to_string(),
    });
    match query_ok {
        BrowserResponse::OriginMatches { candidates, .. } => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].title, "GitHub");
            assert_eq!(candidates[0].username, "jason");
            assert!(candidates[0].has_totp);
        }
        other => panic!("expected OriginMatches, got {other:?}"),
    }

    let fill_bad = daemon.handle_browser_request(BrowserRequest::FillEntry {
        origin: "https://evil.example".to_string(),
        entry_id: created.uuid,
        user_gesture_token: "click-1".to_string(),
    });
    assert!(
        matches!(fill_bad, BrowserResponse::Error { ref code, .. } if code == "origin_mismatch")
    );

    let fill_ok = daemon.handle_browser_request(BrowserRequest::FillEntry {
        origin: "https://github.com/login".to_string(),
        entry_id: created.uuid,
        user_gesture_token: "click-2".to_string(),
    });
    assert!(
        matches!(fill_ok, BrowserResponse::FillCredential { password: Some(ref p), .. } if p == "gh-secret-999")
    );

    let mut tripped = false;
    for domain in ["a.test", "b.test", "c.test", "d.test"] {
        let resp = daemon.handle_browser_request(BrowserRequest::QueryOrigin {
            origin: format!("https://{domain}"),
        });
        if matches!(resp, BrowserResponse::Error { ref code, .. } if code == "circuit_tripped") {
            tripped = true;
        }
    }
    assert!(tripped);
    assert!(daemon.status().locked);
}

#[test]
fn cli_broker_enforces_ai_policy_redacts_leaks_and_pins_proxy_host() {
    let (_dir, mut daemon) = setup_kdbx_daemon(Arc::new(StaticHitlApprover::always_approve()));
    daemon
        .unlock(Some("Master-Kdbx-2026!"), None, false)
        .unwrap();

    daemon
        .create_entry(EntryMutationInput {
            group_uuid: None,
            group_name: Some("核心保密".to_string()),
            title: "Bank".to_string(),
            username: Some("me".to_string()),
            password: Some("bank-secret-123".to_string()),
            url: Some("https://bank.example".to_string()),
            urls: None,
            notes: None,
            tags: None,
            totp_secret: None,
            ssh_private_key: None,
            custom_fields: None,
            ai_policy: None,
        })
        .unwrap();

    daemon
        .create_entry(EntryMutationInput {
            group_uuid: None,
            group_name: Some("AI 凭证".to_string()),
            title: "OpenAI".to_string(),
            username: None,
            password: Some("sk-secret-token-7777".to_string()),
            url: Some("https://api.openai.com".to_string()),
            urls: None,
            notes: None,
            tags: None,
            totp_secret: None,
            ssh_private_key: None,
            custom_fields: None,
            ai_policy: Some(AiEntryPolicy {
                allow_run: true,
                allow_proxy: true,
                allowed_hosts: vec!["api.openai.com".to_string()],
                inject_header: Some("Authorization: Bearer {{secret}}".to_string()),
                require_biometric: false,
            }),
        })
        .unwrap();

    assert!(matches!(
        daemon.resolve_cli_run_secrets(
            "agent",
            "cmd",
            &[("SECRET".to_string(), "wp://核心保密/Bank".to_string())],
            None
        ),
        Err(DaemonError::PolicyDenied(_))
    ));

    let injected = daemon
        .resolve_cli_run_secrets(
            "agent",
            "echo",
            &[("API_KEY".to_string(), "wp://AI 凭证/OpenAI".to_string())],
            None,
        )
        .unwrap();
    let cmd = if cfg!(windows) {
        vec![
            "cmd".to_string(),
            "/C".to_string(),
            "echo %API_KEY%".to_string(),
        ]
    } else {
        vec![
            "sh".to_string(),
            "-c".to_string(),
            "printf %s \"$API_KEY\"".to_string(),
        ]
    };
    let res = run_with_injected_secrets(&cmd, &injected).unwrap();
    assert!(!res.stdout.contains("sk-secret-token-7777"));
    assert!(res.stdout.contains(REDACTED_MARKER));

    assert!(matches!(
        daemon.resolve_cli_proxy_credential(
            "agent",
            "wp://AI 凭证/OpenAI",
            "https://attacker.example/steal",
            None
        ),
        Err(DaemonError::HostNotAllowed(_))
    ));

    let redacted = redact_secrets(
        "raw=sk-secret-token-7777",
        &["sk-secret-token-7777".to_string()],
    );
    assert!(!redacted.contains("sk-secret-token-7777"));
}

#[test]
fn ssh_agent_signs_keys_from_kdbx_entries() {
    let (_dir, mut daemon) = setup_kdbx_daemon(Arc::new(StaticHitlApprover::always_approve()));
    daemon
        .unlock(Some("Master-Kdbx-2026!"), None, false)
        .unwrap();

    let seed = [0x11u8; 32];
    let signing = SigningKey::from_bytes(&seed);
    let verifying = signing.verifying_key();

    daemon
        .create_entry(EntryMutationInput {
            group_uuid: None,
            group_name: Some("AI 凭证".to_string()),
            title: "Deploy SSH".to_string(),
            username: None,
            password: None,
            url: None,
            urls: None,
            notes: None,
            tags: None,
            totp_secret: None,
            ssh_private_key: Some(B64.encode(seed)),
            custom_fields: None,
            ai_policy: None,
        })
        .unwrap();

    let id_reply = handle_ssh_agent_message(&mut daemon, &build_identities_request()).unwrap();
    let ids = parse_identities_answer(&id_reply).unwrap();
    assert_eq!(ids.len(), 1);
    assert_eq!(ids[0].1, "Deploy SSH");

    let challenge = b"ssh-kdbx-challenge-2026";
    let sign_reply =
        handle_ssh_agent_message(&mut daemon, &build_sign_request(&ids[0].0, challenge)).unwrap();
    let sig_bytes = parse_sign_response(&sign_reply).unwrap();
    let sig = Signature::from_slice(&sig_bytes).unwrap();
    assert!(verifying.verify(challenge, &sig).is_ok());
}

#[test]
fn read_only_mode_and_noop_merge_never_modify_disk_or_create_backup() {
    let (dir, mut daemon) = setup_kdbx_daemon(Arc::new(StaticHitlApprover::always_approve()));
    let db_path = dir.path().join("vault.kdbx");
    let backup_path = dir.path().join("vault.old.kdbx");
    let orig_bytes = std::fs::read(&db_path).unwrap();

    daemon
        .unlock_with_options(Some("Master-Kdbx-2026!"), None, false, true)
        .unwrap();
    assert!(daemon.status().read_only);
    assert!(!daemon.status().locked);
    assert!(daemon.list_entries(false).is_ok());

    assert!(matches!(
        daemon.create_group("Blocked", None),
        Err(DaemonError::ReadOnly)
    ));
    assert!(matches!(
        daemon.create_entry(EntryMutationInput {
            group_uuid: None,
            group_name: None,
            title: "Blocked".to_string(),
            username: None,
            password: None,
            url: None,
            urls: None,
            notes: None,
            tags: None,
            totp_secret: None,
            ssh_private_key: None,
            custom_fields: None,
            ai_policy: None,
        }),
        Err(DaemonError::ReadOnly)
    ));
    assert!(matches!(
        daemon.merge_external_changes(),
        Err(DaemonError::ReadOnly)
    ));
    assert!(matches!(
        daemon.prepare_remote_sync(),
        Err(DaemonError::ReadOnly)
    ));
    assert_eq!(std::fs::read(&db_path).unwrap(), orig_bytes);
    assert!(!backup_path.exists());

    daemon.lock("test");
    assert!(!daemon.status().read_only);

    daemon
        .unlock_with_options(Some("Master-Kdbx-2026!"), None, false, false)
        .unwrap();
    assert!(!daemon.status().read_only);
    let report = daemon.merge_external_changes().unwrap();
    assert_eq!(report.entries_added, 0);
    assert_eq!(report.entries_updated, 0);
    assert_eq!(report.entries_deleted, 0);
    assert_eq!(std::fs::read(&db_path).unwrap(), orig_bytes);
    assert!(!backup_path.exists());
}

#[test]
fn os_quick_unlock_requires_verified_biometric_gate() {
    use wire_pass_daemon::quick_unlock::QuickUnlockStore;

    let composite = CompositeKey::from_credentials(Some("Gate-2026!"), None).unwrap();
    let mut store = QuickUnlockStore::default();
    store
        .enroll_os_biometric("macos-touch-id", "Touch ID", "macos_touch_id", &composite)
        .unwrap();

    let denied = store.unlock_os_biometric("macos-touch-id", || {
        Err(DaemonError::Unauthorized("user cancelled".to_string()))
    });
    assert!(denied.is_err());

    let missing = store.unlock_os_biometric("no-such-slot", || Ok(()));
    assert!(missing.is_err());

    let allowed = store
        .unlock_os_biometric("macos-touch-id", || Ok(()))
        .unwrap();
    assert_eq!(allowed.as_bytes(), composite.as_bytes());
}

#[test]
fn ssh_agent_parses_openssh_pem_attachments_respects_flags_and_returns_empty_when_locked() {
    use wire_pass_core::kdbx_model::{KdbxBinary, KdbxEntry};
    use wire_pass_daemon::ssh_agent::encode_openssh_ed25519_pem;
    use zeroize::Zeroizing;

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("ssh-vault.kdbx");
    let composite = CompositeKey::from_credentials(Some("Ssh-Vault-2026!"), None).unwrap();
    let mut db = KdbxDatabase::new("SshVault", KdbxKdfParams::fast_for_tests());
    let gid = db.ensure_group_by_name("SSH");

    let seed_a = [0x22u8; 32];
    let sk_a = SigningKey::from_bytes(&seed_a);
    let pem_a = encode_openssh_ed25519_pem(&sk_a, "prod-server");

    let seed_b = [0x33u8; 32];
    let sk_b = SigningKey::from_bytes(&seed_b);
    let pem_b = encode_openssh_ed25519_pem(&sk_b, "kpxc-attach");

    let seed_skip = [0x44u8; 32];
    let sk_skip = SigningKey::from_bytes(&seed_skip);
    let pem_skip = encode_openssh_ed25519_pem(&sk_skip, "manual-only");

    let seed_unconfigured = [0x55u8; 32];
    let sk_unconfigured = SigningKey::from_bytes(&seed_unconfigured);
    let pem_unconfigured = encode_openssh_ed25519_pem(&sk_unconfigured, "unconfigured-attach");

    let mut e1 = KdbxEntry::new("Prod PEM");
    e1.set_ssh_private_key(Some(&pem_a));

    let mut e2 = KdbxEntry::new("KPXC Attach");
    e2.binary_refs.insert("id_ed25519".to_string(), 0);
    e2.binary_refs.insert("KeeAgent.settings".to_string(), 10);
    db.binaries.insert(
        0,
        KdbxBinary {
            data: Zeroizing::new(pem_b.into_bytes()),
            memory_protected: true,
        },
    );
    db.binaries.insert(
        10,
        KdbxBinary {
            data: Zeroizing::new(
                br#"<?xml version="1.0" encoding="utf-8"?><EntrySettings><AllowUseOfSshKey>true</AllowUseOfSshKey><AddAtDatabaseOpen>true</AddAtDatabaseOpen><RemoveAtDatabaseClose>true</RemoveAtDatabaseClose><Location><SelectedType>attachment</SelectedType><AttachmentName>id_ed25519</AttachmentName></Location></EntrySettings>"#
                    .to_vec(),
            ),
            memory_protected: false,
        },
    );

    let mut e3 = KdbxEntry::new("Disabled Key");
    e3.binary_refs.insert("id_ed25519_skip".to_string(), 1);
    e3.custom_data.insert(
        "KPXC_SSH_AGENT_SETTINGS".to_string(),
        r#"{"AllowUseOfSshKey":true,"AddAtDatabaseOpen":false,"RemoveAtDatabaseClose":true}"#
            .to_string(),
    );
    db.binaries.insert(
        1,
        KdbxBinary {
            data: Zeroizing::new(pem_skip.into_bytes()),
            memory_protected: true,
        },
    );

    let mut e4 = KdbxEntry::new("Corrupt Key");
    e4.set_ssh_private_key(Some(
        "-----BEGIN OPENSSH PRIVATE KEY-----\nnot-valid!\n-----END OPENSSH PRIVATE KEY-----",
    ));

    let mut e5 = KdbxEntry::new("Unconfigured PEM Attach");
    let e5_id = e5.uuid;
    e5.binary_refs.insert("tls.pem".to_string(), 2);
    db.binaries.insert(
        2,
        KdbxBinary {
            data: Zeroizing::new(pem_unconfigured.into_bytes()),
            memory_protected: true,
        },
    );

    let g = db.root.find_group_mut(gid).unwrap();
    g.entries.push(e1);
    g.entries.push(e2);
    g.entries.push(e3);
    g.entries.push(e4);
    g.entries.push(e5);
    save_kdbx4_atomic(&db_path, &db, &composite, false).unwrap();

    let mut daemon = DaemonCore::new(
        db_path,
        None,
        DaemonConfig::default(),
        Arc::new(StaticHitlApprover::always_deny()),
    )
    .unwrap();

    let locked_reply = handle_ssh_agent_message(&mut daemon, &build_identities_request()).unwrap();
    let locked_ids = parse_identities_answer(&locked_reply).unwrap();
    assert!(locked_ids.is_empty());

    daemon
        .unlock_with_options(Some("Ssh-Vault-2026!"), None, false, true)
        .unwrap();

    let id_reply = handle_ssh_agent_message(&mut daemon, &build_identities_request()).unwrap();
    let ids = parse_identities_answer(&id_reply).unwrap();
    assert_eq!(ids.len(), 2);

    let e5_detail = daemon.get_entry_detail(e5_id).unwrap();
    assert!(e5_detail.ssh_private_key_present);
    assert!(!e5_detail.ssh_policy.allowed);
    assert!(!e5_detail.ssh_policy.add_on_open);

    daemon.load_entry_ssh_key(e5_id).unwrap();
    let id_reply_manual =
        handle_ssh_agent_message(&mut daemon, &build_identities_request()).unwrap();
    assert_eq!(parse_identities_answer(&id_reply_manual).unwrap().len(), 3);

    daemon.unload_entry_ssh_key(e5_id).unwrap();
    let id_reply_unloaded =
        handle_ssh_agent_message(&mut daemon, &build_identities_request()).unwrap();
    assert_eq!(
        parse_identities_answer(&id_reply_unloaded).unwrap().len(),
        2
    );

    daemon
        .unlock_with_options(Some("Ssh-Vault-2026!"), None, false, false)
        .unwrap();
    let updated_e5 = daemon
        .set_entry_ssh_policy(
            e5_id,
            wire_pass_daemon::state::EntrySshPolicyInput {
                allowed: true,
                add_on_open: true,
                remove_on_close: true,
                confirm: false,
                attachment_name: Some("tls.pem".to_string()),
            },
        )
        .unwrap();
    assert!(updated_e5.ssh_policy.allowed);
    assert!(updated_e5.ssh_policy.add_on_open);
    let id_reply_opted_in =
        handle_ssh_agent_message(&mut daemon, &build_identities_request()).unwrap();
    assert_eq!(
        parse_identities_answer(&id_reply_opted_in).unwrap().len(),
        3
    );

    let challenge = b"openssh-pem-auth-challenge";
    let sign_reply =
        handle_ssh_agent_message(&mut daemon, &build_sign_request(&ids[0].0, challenge)).unwrap();
    let sig_bytes = parse_sign_response(&sign_reply).unwrap();
    let sig = Signature::from_slice(&sig_bytes).unwrap();
    assert!(
        sk_a.verifying_key().verify(challenge, &sig).is_ok()
            || sk_b.verifying_key().verify(challenge, &sig).is_ok()
            || sk_unconfigured
                .verifying_key()
                .verify(challenge, &sig)
                .is_ok()
    );

    daemon.lock("test");
    let after_lock = handle_ssh_agent_message(&mut daemon, &build_identities_request()).unwrap();
    assert!(parse_identities_answer(&after_lock).unwrap().is_empty());
    let denied_sign =
        handle_ssh_agent_message(&mut daemon, &build_sign_request(&ids[0].0, challenge)).unwrap();
    assert_eq!(
        denied_sign,
        vec![wire_pass_daemon::ssh_agent::SSH_AGENT_FAILURE]
    );
}

#[test]
fn lock_respects_clear_ssh_agent_on_lock_setting_and_explicit_override() {
    let (_dir, mut daemon) = setup_kdbx_daemon(Arc::new(StaticHitlApprover::always_approve()));
    assert!(daemon.status().clear_ssh_agent_on_lock);

    daemon.update_config(None, None, None, None, Some(false), false);
    assert!(!daemon.status().clear_ssh_agent_on_lock);

    daemon
        .unlock(Some("Master-Kdbx-2026!"), None, false)
        .unwrap();
    assert!(!daemon.status().locked);

    daemon.lock_with_options("api_requested", Some(false));
    assert!(daemon.status().locked);
    assert!(daemon.list_entries(false).is_err());

    daemon.clear_ssh_agent_keys();
    assert_eq!(daemon.status().ssh_loaded_keys, 0);

    daemon.update_config(None, None, None, None, Some(true), false);
    assert!(daemon.status().clear_ssh_agent_on_lock);
}

#[test]
fn attachments_and_full_history_inspect_and_restore_respect_read_only() {
    let (_dir, mut daemon) = setup_kdbx_daemon(Arc::new(StaticHitlApprover::always_approve()));
    daemon
        .unlock(Some("Master-Kdbx-2026!"), None, false)
        .unwrap();

    let mut custom = std::collections::BTreeMap::new();
    custom.insert("Region".to_string(), "ap-east-1".to_string());
    let created = daemon
        .create_entry(EntryMutationInput {
            group_uuid: None,
            group_name: Some("Ops".to_string()),
            title: "Cert Host".to_string(),
            username: Some("admin".to_string()),
            password: Some("pw-v1".to_string()),
            url: Some("https://ops.example".to_string()),
            urls: None,
            notes: Some("initial server notes".to_string()),
            tags: Some(vec!["prod".to_string(), "tls".to_string()]),
            totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
            ssh_private_key: None,
            custom_fields: Some(custom),
            ai_policy: None,
        })
        .unwrap();
    let eid = created.uuid;

    let with_att = daemon
        .put_entry_attachment(eid, "ca.crt".to_string(), b"CERT-BYTES-V1".to_vec())
        .unwrap();
    assert_eq!(with_att.attachments.len(), 1);
    assert_eq!(with_att.attachments[0].name, "ca.crt");
    assert_eq!(with_att.attachments[0].size_bytes, 13);

    let list = daemon.list_entries(false).unwrap();
    let summary = list.iter().find(|e| e.uuid == eid).unwrap();
    assert_eq!(summary.attachment_count, 1);

    let att_data = daemon.get_entry_attachment(eid, "ca.crt").unwrap();
    assert_eq!(att_data.data, b"CERT-BYTES-V1");

    let mut custom_v2 = std::collections::BTreeMap::new();
    custom_v2.insert("Region".to_string(), "us-west-2".to_string());
    let v2 = daemon
        .update_entry(
            eid,
            EntryMutationInput {
                group_uuid: None,
                group_name: None,
                title: "Cert Host V2".to_string(),
                username: Some("admin2".to_string()),
                password: Some("pw-v2".to_string()),
                url: Some("https://ops2.example".to_string()),
                urls: None,
                notes: Some("updated notes v2".to_string()),
                tags: Some(vec!["staging".to_string()]),
                totp_secret: None,
                ssh_private_key: None,
                custom_fields: Some(custom_v2),
                ai_policy: None,
            },
        )
        .unwrap();
    assert!(!v2.history.is_empty());
    let snap = v2
        .history
        .iter()
        .find(|h| h.notes == "initial server notes" && !h.attachments.is_empty())
        .unwrap();
    assert_eq!(snap.username, "admin");
    assert_eq!(snap.password, "pw-v1");
    assert_eq!(snap.tags, vec!["prod".to_string(), "tls".to_string()]);
    assert_eq!(
        snap.custom_fields.get("Region").map(String::as_str),
        Some("ap-east-1")
    );
    assert_eq!(snap.attachments[0].name, "ca.crt");
    let hist_idx = snap.index;

    let hist_att = daemon
        .get_entry_history_attachment(eid, hist_idx, "ca.crt")
        .unwrap();
    assert_eq!(hist_att.data, b"CERT-BYTES-V1");

    let after_del_att = daemon.delete_entry_attachment(eid, "ca.crt").unwrap();
    assert!(after_del_att.attachments.is_empty());

    let restored = daemon.restore_entry_history(eid, hist_idx).unwrap();
    assert_eq!(restored.title, "Cert Host");
    assert_eq!(restored.username, "admin");
    assert_eq!(restored.password, "pw-v1");
    assert_eq!(restored.notes, "initial server notes");
    assert_eq!(restored.attachments.len(), 1);
    assert_eq!(restored.attachments[0].name, "ca.crt");

    daemon.lock("test");
    daemon
        .unlock_with_options(Some("Master-Kdbx-2026!"), None, false, true)
        .unwrap();
    assert_eq!(
        daemon.get_entry_attachment(eid, "ca.crt").unwrap().data,
        b"CERT-BYTES-V1"
    );
    assert!(matches!(
        daemon.put_entry_attachment(eid, "ro.txt".to_string(), b"x".to_vec()),
        Err(DaemonError::ReadOnly)
    ));
    assert!(matches!(
        daemon.delete_entry_attachment(eid, "ca.crt"),
        Err(DaemonError::ReadOnly)
    ));
    assert!(matches!(
        daemon.restore_entry_history(eid, 0),
        Err(DaemonError::ReadOnly)
    ));
}

#[test]
fn biokey_bind_and_unlock_uses_sdk_identify_bound_slots_and_notepad_secret() {
    use wire_pass_bio::biokey::{BioKeyDeviceInfo, MockBioKeyTransport};

    let (_dir, mut daemon) = setup_kdbx_daemon(Arc::new(StaticHitlApprover::always_approve()));
    daemon
        .unlock(Some("Master-Kdbx-2026!"), None, false)
        .unwrap();

    let mock_empty = MockBioKeyTransport::matching_with_slots(1, 100, vec![]);
    assert!(daemon
        .bind_biokey_with_transport(
            "/dev/cu.usbmodem1101",
            57_600,
            "BioKey Empty",
            0,
            &mock_empty,
        )
        .is_err());

    let mock_ok = MockBioKeyTransport::matching_with_slots(2, 32, vec![1, 2]);
    let info = daemon
        .bind_biokey_with_transport("/dev/cu.usbmodem1101", 57_600, "BioKey Desk", 0, &mock_ok)
        .unwrap();
    assert_eq!(info.slot.provider, "biokey");
    assert!(info.slot.hardware_bound);
    assert_eq!(info.bound_slots, vec![1, 2]);
    let _: BioKeyDeviceInfo = info.device;

    daemon.lock("test");
    assert!(daemon.status().locked);
    let audit_count_after_lock = daemon.status().audit_entries;
    daemon.lock("os_idle_timeout");
    assert_eq!(daemon.status().audit_entries, audit_count_after_lock);

    let mock_bad = MockBioKeyTransport::no_match();
    assert!(daemon
        .unlock_biokey_with_transport(&info.slot.slot_id, 0, false, &mock_bad)
        .is_err());
    assert!(daemon.status().locked);

    let mock_other_device = MockBioKeyTransport::matching_with_slots(2, 150, vec![1, 2]);
    assert!(daemon
        .unlock_biokey_with_transport(&info.slot.slot_id, 0, false, &mock_other_device)
        .is_err());
    assert!(daemon.status().locked);

    let mock_unbound_slot = mock_ok.clone_with_match(9, 180);
    assert!(daemon
        .unlock_biokey_with_transport(&info.slot.slot_id, 0, false, &mock_unbound_slot)
        .is_err());
    assert!(daemon.status().locked);

    daemon
        .unlock_biokey_with_transport(&info.slot.slot_id, 0, true, &mock_ok)
        .unwrap();
    assert!(!daemon.status().locked);
    assert!(daemon.status().read_only);
}

#[test]
fn browser_request_unlock_reports_state_audits_and_triggers_desktop_summon_callback() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wire_pass_daemon::server::AppState;

    let (_dir, mut daemon) = setup_kdbx_daemon(Arc::new(StaticHitlApprover::always_approve()));

    assert_eq!(
        daemon.handle_browser_request(BrowserRequest::RequestUnlock),
        BrowserResponse::UnlockRequested {
            state: "locked".to_string()
        }
    );
    assert!(daemon
        .audit_events()
        .iter()
        .any(|ev| ev.action == "browser_request_unlock" && ev.outcome == "ok"));

    daemon
        .unlock(Some("Master-Kdbx-2026!"), None, false)
        .unwrap();
    assert_eq!(
        daemon.handle_browser_request(BrowserRequest::RequestUnlock),
        BrowserResponse::UnlockRequested {
            state: "warm".to_string()
        }
    );

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_cb = Arc::clone(&hits);
    let unlock_hits = Arc::new(AtomicUsize::new(0));
    let unlock_hits_cb = Arc::clone(&unlock_hits);
    let state = AppState::new(
        Arc::new(tokio::sync::Mutex::new(daemon)),
        Arc::new("test-token".to_string()),
    )
    .with_unlock_callback(move || {
        hits_cb.fetch_add(1, Ordering::SeqCst);
    })
    .with_unlocked_callback(move || {
        unlock_hits_cb.fetch_add(1, Ordering::SeqCst);
    });
    state.notify_unlock_requested();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    state.notify_unlocked();
    assert_eq!(unlock_hits.load(Ordering::SeqCst), 1);
}

#[test]
fn biokey_hid_smart_bind_and_unlock_enforces_slots_score_and_dual_mode_metadata() {
    use wire_pass_bio::biokey_hid::BioKeyMode;

    let (_dir, mut daemon) = setup_kdbx_daemon(Arc::new(StaticHitlApprover::always_approve()));
    daemon
        .unlock(Some("Master-Kdbx-2026!"), None, false)
        .unwrap();

    let bound = daemon
        .complete_biokey_hid_bind("E661410403212345", "BioKey HID", 40, vec![0, 2])
        .unwrap();
    assert_eq!(bound.slot.provider, "biokey");
    assert_eq!(bound.slot.slot_id, "biokey-hid:E661410403212345");
    let meta = daemon.get_biokey_binding(&bound.slot.slot_id).unwrap();
    assert_eq!(meta.hid_serial.as_deref(), Some("E661410403212345"));
    assert_eq!(meta.preferred_mode, BioKeyMode::Hid);
    assert!(!meta.uses_notepad_secret);

    daemon.lock("test");
    assert!(daemon.status().locked);

    assert!(daemon
        .unlock_biokey_hid_verified(&bound.slot.slot_id, 0, 25, false)
        .is_err());
    assert!(daemon
        .unlock_biokey_hid_verified(&bound.slot.slot_id, 7, 120, false)
        .is_err());
    assert!(daemon.status().locked);

    daemon
        .unlock_biokey_hid_verified(&bound.slot.slot_id, 0, 95, true)
        .unwrap();
    assert!(!daemon.status().locked);
    assert!(daemon.status().read_only);
    assert!(daemon
        .audit_events()
        .iter()
        .any(|ev| ev.action == "biokey_hid_unlock" && ev.outcome == "ok"));
}

#[test]
fn sync_and_backup_status_defer_cloud_folder_discovery_until_requested() {
    let (_dir, daemon) = setup_kdbx_daemon(Arc::new(StaticHitlApprover::always_approve()));
    assert!(daemon.sync_status().cloud_folders.is_empty());
    assert!(daemon.backup_status().cloud_folders.is_empty());
    let _explicit = daemon.discover_cloud_folders();
}

#[test]
fn scheduled_backup_does_not_fire_on_startup_or_while_locked() {
    let (dir, mut daemon) = setup_kdbx_daemon(Arc::new(StaticHitlApprover::always_approve()));
    let backup_dir = dir.path().join("cloud-backup");
    std::fs::create_dir_all(&backup_dir).unwrap();
    daemon.set_backup_config(
        vec![wire_pass_sync::backup::BackupTargetConfig {
            path: backup_dir.to_string_lossy().into_owned(),
            enabled: true,
            label: "Test Cloud".to_string(),
            max_keep: 5,
        }],
        Some(30),
    );
    daemon.check_scheduled_backup();
    assert!(daemon.backup_status().last_report.is_none());
    assert_eq!(std::fs::read_dir(&backup_dir).unwrap().count(), 0);

    daemon
        .unlock(Some("Master-Kdbx-2026!"), None, false)
        .unwrap();
    daemon.check_scheduled_backup();
    assert!(daemon.backup_status().last_report.is_none());
    assert_eq!(std::fs::read_dir(&backup_dir).unwrap().count(), 0);
}

#[test]
fn multi_url_and_entry_clone_preserve_fields_attachments_and_respect_read_only() {
    let (_dir, mut daemon) = setup_kdbx_daemon(Arc::new(StaticHitlApprover::always_approve()));
    daemon
        .unlock(Some("Master-Kdbx-2026!"), None, false)
        .unwrap();

    let mut custom = std::collections::BTreeMap::new();
    custom.insert("Region".to_string(), "us-east-1".to_string());
    let created = daemon
        .create_entry(EntryMutationInput {
            group_uuid: None,
            group_name: Some("Web".to_string()),
            title: "Multi Site".to_string(),
            username: Some("jason".to_string()),
            password: Some("multi-url-pass".to_string()),
            url: None,
            urls: Some(vec![
                "https://a.example.com".to_string(),
                "https://b.example.com".to_string(),
                "https://c.example.com/login".to_string(),
            ]),
            notes: Some("shared credentials".to_string()),
            tags: Some(vec!["sso".to_string()]),
            totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
            ssh_private_key: None,
            custom_fields: Some(custom),
            ai_policy: None,
        })
        .unwrap();
    assert_eq!(created.url, "https://a.example.com");
    assert_eq!(
        created.urls,
        vec![
            "https://a.example.com".to_string(),
            "https://b.example.com".to_string(),
            "https://c.example.com/login".to_string(),
        ]
    );
    assert!(!created.custom_fields.contains_key("KP2A_URL_1"));

    let _ = daemon
        .put_entry_attachment(
            created.uuid,
            "key.txt".to_string(),
            b"ATTACH-CLONE".to_vec(),
        )
        .unwrap();

    let cloned = daemon
        .clone_entry(created.uuid, Some("Multi Site - Copy".to_string()))
        .unwrap();
    assert_ne!(cloned.uuid, created.uuid);
    assert_eq!(cloned.group_uuid, created.group_uuid);
    assert_eq!(cloned.title, "Multi Site - Copy");
    assert_eq!(cloned.username, "jason");
    assert_eq!(cloned.password, "multi-url-pass");
    assert_eq!(cloned.urls, created.urls);
    assert_eq!(cloned.notes, "shared credentials");
    assert_eq!(cloned.tags, vec!["sso".to_string()]);
    assert_eq!(cloned.totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
    assert_eq!(
        cloned.custom_fields.get("Region").map(String::as_str),
        Some("us-east-1")
    );
    assert_eq!(cloned.attachments.len(), 1);
    assert_eq!(cloned.attachments[0].name, "key.txt");
    assert!(cloned.history.is_empty());

    let att = daemon.get_entry_attachment(cloned.uuid, "key.txt").unwrap();
    assert_eq!(att.data, b"ATTACH-CLONE");

    daemon.lock("test");
    daemon
        .unlock_with_options(Some("Master-Kdbx-2026!"), None, false, true)
        .unwrap();
    assert!(daemon.clone_entry(created.uuid, None).is_err());
}

#[cfg(unix)]
#[test]
fn daemon_core_new_allows_startup_when_db_parent_denies_stat_permission() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempdir().unwrap();
    let blocked_dir = tmp.path().join("tcc-blocked");
    std::fs::create_dir_all(&blocked_dir).unwrap();
    let db_path = blocked_dir.join("vault.kdbx");

    let composite = CompositeKey::from_credentials(Some("BlockedDir-2026!"), None).unwrap();
    let db = KdbxDatabase::new("BlockedVault", KdbxKdfParams::fast_for_tests());
    save_kdbx4_atomic(&db_path, &db, &composite, false).unwrap();

    std::fs::set_permissions(&blocked_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
    let created = DaemonCore::new(
        db_path.clone(),
        None,
        DaemonConfig::default(),
        Arc::new(StaticHitlApprover::always_approve()),
    );
    let unlock_while_blocked = created
        .as_ref()
        .ok()
        .map(|_| std::fs::read(&db_path).is_err());
    std::fs::set_permissions(&blocked_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut daemon =
        created.expect("DaemonCore::new must not fail with NotFound on PermissionDenied");
    assert_eq!(unlock_while_blocked, Some(true));
    daemon
        .unlock(Some("BlockedDir-2026!"), None, false)
        .expect("unlock must succeed immediately after folder permission is restored");
    assert!(!daemon.is_locked());
}

#[tokio::test]
async fn unlock_request_endpoint_summons_desktop_and_waits_until_unlocked() {
    use axum::http::StatusCode;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wire_pass_daemon::server::{request_desktop_unlock_and_wait, AppState};

    let (_dir, daemon) = setup_kdbx_daemon(Arc::new(StaticHitlApprover::always_approve()));
    let daemon_arc = Arc::new(tokio::sync::Mutex::new(daemon));
    let token = Arc::new("unlock-req-token".to_string());

    let headless_state = AppState::new(Arc::clone(&daemon_arc), Arc::clone(&token));
    let headless_err = request_desktop_unlock_and_wait(&headless_state, 2)
        .await
        .unwrap_err();
    assert_eq!(headless_err.0, StatusCode::BAD_REQUEST);

    let summon_hits = Arc::new(AtomicUsize::new(0));
    let summon_hits_cb = Arc::clone(&summon_hits);
    let summoned = Arc::new(tokio::sync::Notify::new());
    let summoned_cb = Arc::clone(&summoned);
    let state = AppState::new(Arc::clone(&daemon_arc), Arc::clone(&token)).with_unlock_callback(
        move || {
            summon_hits_cb.fetch_add(1, Ordering::SeqCst);
            summoned_cb.notify_waiters();
        },
    );

    let wait_summon = summoned.notified();
    let state_wait = state.clone();
    let wait_handle =
        tokio::spawn(async move { request_desktop_unlock_and_wait(&state_wait, 5).await });

    tokio::time::timeout(std::time::Duration::from_secs(2), wait_summon)
        .await
        .unwrap();
    assert_eq!(summon_hits.load(Ordering::SeqCst), 1);

    {
        let mut guard = daemon_arc.lock().await;
        guard
            .unlock(Some("Master-Kdbx-2026!"), None, false)
            .unwrap();
    }
    state.notify_unlocked();

    let waited = wait_handle.await.unwrap().unwrap();
    assert!(!waited.locked);

    let already = request_desktop_unlock_and_wait(&state, 2).await.unwrap();
    assert!(!already.locked);
    assert_eq!(summon_hits.load(Ordering::SeqCst), 1);
}

#[test]
fn p0_role_auth_isolates_admin_and_client_tokens() {
    use axum::http::{HeaderMap, HeaderValue, StatusCode};
    use wire_pass_daemon::server::{check_admin_auth, check_client_auth, AppState, AuthRole};

    let (_dir, daemon) = setup_kdbx_daemon(Arc::new(StaticHitlApprover::always_approve()));
    let state = AppState::new_with_roles(
        Arc::new(tokio::sync::Mutex::new(daemon)),
        Arc::new("admin-secret-token".to_string()),
        Arc::new("cli-restricted-token".to_string()),
    );

    let mut admin_headers = HeaderMap::new();
    admin_headers.insert(
        "authorization",
        HeaderValue::from_static("Bearer admin-secret-token"),
    );
    let mut cli_headers = HeaderMap::new();
    cli_headers.insert(
        "authorization",
        HeaderValue::from_static("Bearer cli-restricted-token"),
    );
    let empty_headers = HeaderMap::new();

    assert!(check_admin_auth(&admin_headers, &state).is_ok());
    assert_eq!(
        check_admin_auth(&cli_headers, &state).unwrap_err().0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        check_admin_auth(&empty_headers, &state).unwrap_err().0,
        StatusCode::UNAUTHORIZED
    );

    assert_eq!(
        check_client_auth(&admin_headers, &state).unwrap(),
        AuthRole::Admin
    );
    assert_eq!(
        check_client_auth(&cli_headers, &state).unwrap(),
        AuthRole::Client
    );
    assert_eq!(
        check_client_auth(&empty_headers, &state).unwrap_err().0,
        StatusCode::UNAUTHORIZED
    );
}

#[test]
fn p0_cli_directory_totp_biometric_and_proxy_sanitization_are_enforced() {
    use std::collections::BTreeMap;
    use wire_pass_core::kdbx_model::AiEntryPolicy;
    use wire_pass_daemon::broker::{filter_proxy_response_headers, sanitize_url_for_audit};
    use wire_pass_daemon::hitl::StaticBiometricGate;

    let (_dir, mut daemon) = setup_kdbx_daemon(Arc::new(StaticHitlApprover::always_approve()));
    daemon.set_biometric_gate(Arc::new(StaticBiometricGate::deny()));
    daemon
        .unlock(Some("Master-Kdbx-2026!"), None, false)
        .unwrap();

    let root = daemon.list_groups().unwrap().uuid;
    let private_entry = daemon
        .create_entry(EntryMutationInput {
            group_uuid: Some(root),
            group_name: None,
            title: "Private Bank".to_string(),
            username: Some("jason".to_string()),
            password: Some("bank-password".to_string()),
            url: Some("https://bank.example".to_string()),
            urls: None,
            notes: Some("secret-note-keyword".to_string()),
            tags: Some(vec![]),
            totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
            ssh_private_key: None,
            custom_fields: Some(BTreeMap::new()),
            ai_policy: Some(AiEntryPolicy::default()),
        })
        .unwrap();

    let _bio_ai_entry = daemon
        .create_entry(EntryMutationInput {
            group_uuid: Some(root),
            group_name: None,
            title: "Prod GitHub".to_string(),
            username: Some("bot".to_string()),
            password: Some("ghp_secret_value".to_string()),
            url: Some("https://api.github.com".to_string()),
            urls: None,
            notes: Some("private-ops-note".to_string()),
            tags: Some(vec!["ci".to_string()]),
            totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
            ssh_private_key: None,
            custom_fields: Some(BTreeMap::new()),
            ai_policy: Some(AiEntryPolicy {
                allow_run: false,
                allow_proxy: true,
                allowed_hosts: vec!["api.github.com".to_string()],
                inject_header: Some("Authorization: Bearer {{secret}}".to_string()),
                require_biometric: true,
            }),
        })
        .unwrap();

    let cli_items = daemon.list_cli_entries(None, None, true).unwrap();
    assert!(cli_items.iter().all(|i| i.title != "Private Bank"));
    assert!(cli_items.iter().any(|i| i.title == "Prod GitHub"));
    assert!(cli_items.iter().all(|i| i.match_snippet.is_none()));

    let note_search = daemon
        .list_cli_entries(None, Some("private-ops-note"), true)
        .unwrap();
    assert!(note_search.is_empty());

    assert!(daemon
        .resolve_cli_totp("agent", &private_entry.uuid.to_string(), None)
        .is_err());

    let lease = daemon
        .grant_lease("agent", vec!["Prod GitHub".to_string()], 300, 3)
        .unwrap();
    assert!(daemon
        .resolve_cli_proxy_credential(
            "agent",
            "Prod GitHub",
            "https://api.github.com/repos/a/b/actions/runs?token=leak",
            Some(&lease.lease_id),
        )
        .is_err());
    assert_eq!(daemon.list_leases()[0].remaining_uses, 3);

    daemon.set_biometric_gate(Arc::new(StaticBiometricGate::allow()));
    let resolved = daemon
        .resolve_cli_proxy_credential(
            "agent",
            "Prod GitHub",
            "https://api.github.com/repos/a/b/actions/runs?token=leak",
            Some(&lease.lease_id),
        )
        .unwrap();
    assert_eq!(resolved.reference, "Prod GitHub");
    assert_eq!(daemon.list_leases()[0].remaining_uses, 2);

    let (code, _) = daemon
        .resolve_cli_totp("agent", "Prod GitHub", Some(&lease.lease_id))
        .unwrap();
    assert_eq!(code.len(), 6);
    assert_eq!(daemon.list_leases()[0].remaining_uses, 1);

    let filtered = filter_proxy_response_headers(
        &[
            ("content-type".to_string(), "application/json".to_string()),
            ("Set-Cookie".to_string(), "sid=abc".to_string()),
            (
                "Location".to_string(),
                "https://pipelines.actions.githubusercontent.com/signed".to_string(),
            ),
            ("x-ratelimit-remaining".to_string(), "4999".to_string()),
        ],
        &["ghp_secret_value".to_string()],
    );
    assert_eq!(filtered.len(), 2);
    assert!(
        filtered
            .iter()
            .all(|(k, _)| !k.eq_ignore_ascii_case("set-cookie")
                && !k.eq_ignore_ascii_case("location"))
    );

    assert_eq!(
        sanitize_url_for_audit("https://user:pass@api.github.com/repos/a/b?token=secret#frag"),
        "https://api.github.com/repos/a/b"
    );
}

#[test]
fn p1_scoped_leases_enforce_uuid_action_method_path_and_invalidate_on_entry_change() {
    use std::collections::BTreeMap;
    use wire_pass_core::kdbx_model::AiEntryPolicy;
    use wire_pass_daemon::hitl::StaticBiometricGate;
    use wire_pass_daemon::state::LeaseScopeInput;

    let (_dir, mut daemon) = setup_kdbx_daemon(Arc::new(StaticHitlApprover::always_approve()));
    daemon.set_biometric_gate(Arc::new(StaticBiometricGate::allow()));
    daemon
        .unlock(Some("Master-Kdbx-2026!"), None, false)
        .unwrap();

    let root = daemon.list_groups().unwrap().uuid;
    let entry = daemon
        .create_entry(EntryMutationInput {
            group_uuid: Some(root),
            group_name: None,
            title: "CI GitHub".to_string(),
            username: Some("bot".to_string()),
            password: Some("ghp_v1_secret".to_string()),
            url: Some("https://api.github.com".to_string()),
            urls: None,
            notes: None,
            tags: Some(vec![]),
            totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
            ssh_private_key: None,
            custom_fields: Some(BTreeMap::new()),
            ai_policy: Some(AiEntryPolicy {
                allow_run: false,
                allow_proxy: true,
                allowed_hosts: vec!["api.github.com".to_string()],
                inject_header: Some("Authorization: Bearer {{secret}}".to_string()),
                require_biometric: false,
            }),
        })
        .unwrap();

    let lease = daemon
        .grant_scoped_lease(
            "codex",
            LeaseScopeInput {
                allowed_entries: vec!["CI GitHub".to_string()],
                allowed_actions: vec!["cli_proxy".to_string()],
                allowed_methods: vec!["GET".to_string()],
                allowed_path_prefixes: vec!["/repos/k0ngk0ng/wire-pass/actions/runs".to_string()],
                ttl_secs: 300,
                max_uses: 2,
            },
        )
        .unwrap();
    assert_eq!(lease.allowed_entry_uuids, vec![entry.uuid]);
    assert_eq!(lease.allowed_actions, vec!["cli_proxy".to_string()]);

    assert!(daemon
        .resolve_cli_proxy_credential_with_method(
            "codex",
            "CI GitHub",
            "POST",
            "https://api.github.com/repos/k0ngk0ng/wire-pass/actions/runs",
            Some(&lease.lease_id),
        )
        .is_err());
    assert_eq!(daemon.list_leases()[0].remaining_uses, 2);

    assert!(daemon
        .resolve_cli_proxy_credential_with_method(
            "codex",
            "CI GitHub",
            "GET",
            "https://api.github.com/repos/other/repo/actions/runs",
            Some(&lease.lease_id),
        )
        .is_err());
    assert_eq!(daemon.list_leases()[0].remaining_uses, 2);

    assert!(daemon
        .resolve_cli_totp("codex", "CI GitHub", Some(&lease.lease_id))
        .is_err());
    assert_eq!(daemon.list_leases()[0].remaining_uses, 2);

    let ok_cred = daemon
        .resolve_cli_proxy_credential_with_method(
            "codex",
            "CI GitHub",
            "GET",
            "https://api.github.com/repos/k0ngk0ng/wire-pass/actions/runs?per_page=5",
            Some(&lease.lease_id),
        )
        .unwrap();
    assert_eq!(ok_cred.reference, "CI GitHub");
    assert_eq!(daemon.list_leases()[0].remaining_uses, 1);

    let _ = daemon
        .update_entry(
            entry.uuid,
            EntryMutationInput {
                group_uuid: Some(root),
                group_name: None,
                title: "CI GitHub".to_string(),
                username: Some("bot".to_string()),
                password: Some("ghp_v2_rotated".to_string()),
                url: Some("https://api.github.com".to_string()),
                urls: None,
                notes: None,
                tags: Some(vec![]),
                totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
                ssh_private_key: None,
                custom_fields: Some(BTreeMap::new()),
                ai_policy: Some(AiEntryPolicy {
                    allow_run: false,
                    allow_proxy: true,
                    allowed_hosts: vec!["api.github.com".to_string()],
                    inject_header: Some("Authorization: Bearer {{secret}}".to_string()),
                    require_biometric: false,
                }),
            },
        )
        .unwrap();

    assert!(daemon
        .resolve_cli_proxy_credential_with_method(
            "codex",
            "CI GitHub",
            "GET",
            "https://api.github.com/repos/k0ngk0ng/wire-pass/actions/runs",
            Some(&lease.lease_id),
        )
        .is_err());

    let _ = daemon
        .grant_lease("other-agent", vec!["CI GitHub".to_string()], 300, 3)
        .unwrap();
    let revoked = daemon.revoke_caller_leases("codex");
    assert_eq!(revoked, 1);
    assert_eq!(daemon.list_leases().len(), 1);
    assert_eq!(daemon.list_leases()[0].caller, "other-agent");
}

#[tokio::test]
async fn p1_async_approval_queue_supports_narrowing_challenge_binding_and_lock_cancel() {
    use wire_pass_daemon::approval::{
        ApprovalDecisionInput, ApprovalDecisionKind, ApprovalQueue, PendingApprovalCreate,
    };

    let queue = ApprovalQueue::new();
    let (pending, rx) = queue.submit(PendingApprovalCreate {
        caller: "codex".to_string(),
        action: "cli_proxy".to_string(),
        target: "https://api.github.com/repos/a/b/actions/runs".to_string(),
        entry_uuids: vec![uuid::Uuid::new_v4()],
        entry_titles: vec!["CI GitHub".to_string()],
        method: Some("GET".to_string()),
        path: Some("/repos/a/b/actions/runs".to_string()),
        reason: Some("check build status".to_string()),
        require_biometric: false,
        timeout_secs: 60,
    });
    assert_eq!(queue.list_pending().len(), 1);

    assert!(queue
        .decide(
            &pending.request_id,
            ApprovalDecisionInput {
                decision: ApprovalDecisionKind::ApproveOnce,
                version: pending.version,
                challenge_nonce: "wrong-nonce".to_string(),
                ttl_secs: None,
                max_uses: None,
                allowed_methods: None,
                allowed_path_prefixes: None,
                approver_device: Some("desktop".to_string()),
            },
        )
        .is_err());

    let decided = queue
        .decide(
            &pending.request_id,
            ApprovalDecisionInput {
                decision: ApprovalDecisionKind::ApproveLease,
                version: pending.version,
                challenge_nonce: pending.challenge_nonce.clone(),
                ttl_secs: Some(300),
                max_uses: Some(2),
                allowed_methods: Some(vec!["GET".to_string()]),
                allowed_path_prefixes: Some(vec!["/repos/a/b/actions/runs".to_string()]),
                approver_device: Some("desktop".to_string()),
            },
        )
        .unwrap();
    assert_eq!(decided.outcome, "approved_lease");
    assert!(queue.list_pending().is_empty());

    let resolution = rx.await.unwrap();
    assert_eq!(resolution.decision, ApprovalDecisionKind::ApproveLease);
    assert_eq!(resolution.max_uses, Some(2));
    assert_eq!(resolution.allowed_methods, vec!["GET".to_string()]);

    let (_pending2, rx2) = queue.submit(PendingApprovalCreate {
        caller: "codex".to_string(),
        action: "cli_proxy".to_string(),
        target: "https://api.github.com/repos/a/b/actions/runs".to_string(),
        entry_uuids: vec![],
        entry_titles: vec!["CI GitHub".to_string()],
        method: Some("GET".to_string()),
        path: Some("/repos/a/b/actions/runs".to_string()),
        reason: None,
        require_biometric: false,
        timeout_secs: 60,
    });
    let cancelled = queue.cancel_all("vault_locked");
    assert_eq!(cancelled, 1);
    let res2 = rx2.await.unwrap();
    assert_eq!(res2.decision, ApprovalDecisionKind::Deny);
    assert!(queue.list_history().len() >= 2);
}

#[test]
fn p2_lan_mobile_approver_pairs_verifies_ed25519_signatures_and_rejects_public_ips() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use std::net::IpAddr;
    use wire_pass_daemon::approval::ApprovalDecisionKind;
    use wire_pass_daemon::lan_approver::{
        canonical_decision_payload, canonical_poll_payload, is_private_lan_ip, LanApproverManager,
        LanSignedDecisionPayload,
    };

    assert!(is_private_lan_ip("192.168.1.20".parse::<IpAddr>().unwrap()));
    assert!(is_private_lan_ip("10.0.0.5".parse::<IpAddr>().unwrap()));
    assert!(is_private_lan_ip("172.16.0.9".parse::<IpAddr>().unwrap()));
    assert!(is_private_lan_ip("100.64.12.3".parse::<IpAddr>().unwrap()));
    assert!(!is_private_lan_ip("8.8.8.8".parse::<IpAddr>().unwrap()));
    assert!(!is_private_lan_ip("1.1.1.1".parse::<IpAddr>().unwrap()));

    let mut mgr = LanApproverManager::new();
    let pairing = mgr.start_pairing(vec!["http://192.168.1.10:47892".to_string()]);

    let phone_key = SigningKey::from_bytes(&[7u8; 32]);
    let phone_pub_b64 = B64.encode(phone_key.verifying_key().to_bytes());

    assert!(mgr
        .complete_pairing(Some(&pairing.pair_id), "000000", "iPhone-j", &phone_pub_b64)
        .is_err());

    let paired = mgr
        .complete_pairing(
            Some(&pairing.pair_id),
            &pairing.pair_code,
            "iPhone-j",
            &phone_pub_b64,
        )
        .unwrap();
    assert_eq!(paired.name, "iPhone-j");
    assert_eq!(mgr.list_devices().len(), 1);

    let pairing2 = mgr.start_pairing(vec!["http://192.168.1.10:47892".to_string()]);
    let paired_by_code = mgr
        .complete_pairing(None, &pairing2.pair_code, "Pixel 8", &phone_pub_b64)
        .unwrap();
    assert_eq!(paired_by_code.name, "Pixel 8");
    assert!(mgr.remove_device(&paired_by_code.device_id));

    let now_ts = chrono::Utc::now().timestamp();
    let poll_msg = canonical_poll_payload("GET", "/lan/v1/pending", now_ts);
    let poll_sig = B64.encode(phone_key.sign(poll_msg.as_bytes()).to_bytes());
    assert!(mgr
        .verify_poll_auth(
            &paired.device_id,
            "GET",
            "/lan/v1/pending",
            now_ts,
            &poll_sig
        )
        .is_ok());
    assert!(mgr
        .verify_poll_auth(
            &paired.device_id,
            "GET",
            "/lan/v1/pending",
            now_ts - 120,
            &poll_sig
        )
        .is_err());

    let decision_payload = LanSignedDecisionPayload {
        request_id: "req-1".to_string(),
        version: 1,
        challenge_nonce: "nonce-abc".to_string(),
        decision: ApprovalDecisionKind::ApproveLease,
        ttl_secs: Some(300),
        max_uses: Some(2),
        allowed_methods: Some(vec!["GET".to_string()]),
        allowed_path_prefixes: Some(vec!["/repos/a/b/actions/runs".to_string()]),
    };
    let canon = canonical_decision_payload(&decision_payload);
    let dec_sig = B64.encode(phone_key.sign(canon.as_bytes()).to_bytes());
    assert_eq!(
        mgr.verify_signed_decision(&paired.device_id, &decision_payload, &dec_sig)
            .unwrap(),
        "iPhone-j"
    );

    let mut tampered = decision_payload.clone();
    tampered.max_uses = Some(50);
    assert!(mgr
        .verify_signed_decision(&paired.device_id, &tampered, &dec_sig)
        .is_err());

    assert!(mgr.remove_device(&paired.device_id));
    assert!(mgr
        .verify_signed_decision(&paired.device_id, &decision_payload, &dec_sig)
        .is_err());
}

#[test]
fn p2_local_sdk_gateway_resolves_bound_lease_and_blocks_wrong_method_or_revoked_token() {
    use std::collections::BTreeMap;
    use wire_pass_core::kdbx_model::AiEntryPolicy;
    use wire_pass_daemon::state::LeaseScopeInput;

    let (_dir, mut daemon) = setup_kdbx_daemon(Arc::new(StaticHitlApprover::always_approve()));
    daemon
        .unlock(Some("Master-Kdbx-2026!"), None, false)
        .unwrap();

    let root = daemon.list_groups().unwrap().uuid;
    let entry = daemon
        .create_entry(EntryMutationInput {
            group_uuid: Some(root),
            group_name: None,
            title: "OpenAI SDK".to_string(),
            username: Some("api".to_string()),
            password: Some("sk-test-gateway-999".to_string()),
            url: Some("https://api.openai.com".to_string()),
            urls: None,
            notes: None,
            tags: Some(vec![]),
            totp_secret: None,
            ssh_private_key: None,
            custom_fields: Some(BTreeMap::new()),
            ai_policy: Some(AiEntryPolicy {
                allow_run: false,
                allow_proxy: true,
                allowed_hosts: vec!["api.openai.com".to_string()],
                inject_header: Some("Authorization: Bearer {{secret}}".to_string()),
                require_biometric: false,
            }),
        })
        .unwrap();

    let lease = daemon
        .grant_scoped_lease(
            "sdk-task",
            LeaseScopeInput {
                allowed_entries: vec![entry.uuid.to_string()],
                allowed_actions: vec!["cli_proxy".to_string()],
                allowed_methods: vec!["POST".to_string()],
                allowed_path_prefixes: vec!["/v1/responses".to_string()],
                ttl_secs: 300,
                max_uses: 2,
            },
        )
        .unwrap();
    let gw = daemon.mint_gateway_token(&lease.lease_id).unwrap();

    assert!(daemon
        .resolve_gateway_request(
            &gw.gateway_token,
            &entry.uuid.to_string(),
            "DELETE",
            "/v1/files"
        )
        .is_err());
    assert_eq!(daemon.list_leases()[0].remaining_uses, 2);

    let resolved = daemon
        .resolve_gateway_request(
            &gw.gateway_token,
            &entry.uuid.to_string(),
            "POST",
            "/v1/responses",
        )
        .unwrap();
    assert_eq!(resolved.upstream_url, "https://api.openai.com/v1/responses");
    assert_eq!(resolved.secret_value.as_str(), "sk-test-gateway-999");
    assert_eq!(daemon.list_leases()[0].remaining_uses, 1);

    daemon.revoke_lease(&lease.lease_id).unwrap();
    assert!(daemon
        .resolve_gateway_request(
            &gw.gateway_token,
            &entry.uuid.to_string(),
            "POST",
            "/v1/responses",
        )
        .is_err());
}

#[tokio::test]
async fn lan_approver_enable_is_idempotent_and_disable_releases_port_before_reenable() {
    use wire_pass_daemon::server::{
        disable_lan_approver_service, enable_lan_approver_service, AppState,
    };

    let (_dir, daemon) = setup_kdbx_daemon(Arc::new(StaticHitlApprover::always_approve()));
    let state = AppState::new(
        Arc::new(tokio::sync::Mutex::new(daemon)),
        Arc::new("lan-idem-token".to_string()),
    );

    let first = enable_lan_approver_service(&state, 0).await.unwrap();
    assert!(first.enabled);
    let port: u16 = first
        .listen_addr
        .as_deref()
        .unwrap()
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();

    let second = enable_lan_approver_service(&state, port).await.unwrap();
    assert!(second.enabled);
    assert_eq!(second.listen_addr, first.listen_addr);

    let disabled = disable_lan_approver_service(&state).await.unwrap();
    assert!(!disabled.enabled);

    let reenabled = enable_lan_approver_service(&state, port).await.unwrap();
    assert!(reenabled.enabled);
    assert_eq!(reenabled.listen_addr, first.listen_addr);

    let _ = disable_lan_approver_service(&state).await.unwrap();
}
