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

    let mut e1 = KdbxEntry::new("Prod PEM");
    e1.set_ssh_private_key(Some(&pem_a));

    let mut e2 = KdbxEntry::new("KPXC Attach");
    e2.binary_refs.insert("id_ed25519".to_string(), 0);
    db.binaries.insert(
        0,
        KdbxBinary {
            data: Zeroizing::new(pem_b.into_bytes()),
            memory_protected: true,
        },
    );

    let mut e3 = KdbxEntry::new("Disabled Key");
    e3.binary_refs.insert("id_ed25519_skip".to_string(), 1);
    e3.custom_data.insert(
        "KPXC_SSH_AGENT_SETTINGS".to_string(),
        r#"{"AddAtDatabaseOpen":false,"RemoveAtDatabaseClose":true}"#.to_string(),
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

    let g = db.root.find_group_mut(gid).unwrap();
    g.entries.push(e1);
    g.entries.push(e2);
    g.entries.push(e3);
    g.entries.push(e4);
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

    let challenge = b"openssh-pem-auth-challenge";
    let sign_reply =
        handle_ssh_agent_message(&mut daemon, &build_sign_request(&ids[0].0, challenge)).unwrap();
    let sig_bytes = parse_sign_response(&sign_reply).unwrap();
    let sig = Signature::from_slice(&sig_bytes).unwrap();
    assert!(
        sk_a.verifying_key().verify(challenge, &sig).is_ok()
            || sk_b.verifying_key().verify(challenge, &sig).is_ok()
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
