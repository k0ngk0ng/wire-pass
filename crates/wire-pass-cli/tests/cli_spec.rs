#![allow(clippy::unwrap_used)]

use clap::Parser;
use serde_json::json;
use std::io::Cursor;
use wire_pass_cli::commands::{
    determine_unlock_strategy, is_biokey_quick_slot, BioCommand, BiokeyCommand, Cli, Commands,
    UnlockOptions, UnlockStrategy, BUILTIN_SKILL_MD,
};
use wire_pass_cli::nmh::{
    build_nmh_manifest, build_nmh_manifest_multi, decode_native_message, default_nmh_manifest_path,
    encode_native_message, SUPPORTED_BROWSERS,
};

#[test]
fn native_messaging_framing_and_all_browser_manifests() {
    let msg = json!({ "op": "query_origin", "origin": "https://github.com" });
    let encoded = encode_native_message(&msg).unwrap();
    let decoded = decode_native_message(&mut Cursor::new(encoded)).unwrap();
    assert_eq!(decoded, msg);

    for browser in SUPPORTED_BROWSERS {
        let p = default_nmh_manifest_path(browser).unwrap();
        assert!(p.to_string_lossy().contains("com.k0ngk0ng.wire_pass.json"));
        let manifest = build_nmh_manifest(browser, "/usr/local/bin/wirepass", "ext-id").unwrap();
        assert_eq!(manifest["name"], "com.k0ngk0ng.wire_pass");
    }
}

#[test]
fn builtin_skill_documents_cli_without_mcp() {
    assert!(BUILTIN_SKILL_MD.contains("wirepass run"));
    assert!(BUILTIN_SKILL_MD.contains("wirepass list"));
    assert!(!BUILTIN_SKILL_MD.to_ascii_lowercase().contains("mcp"));
}

#[test]
fn nmh_subcommand_accepts_chromium_and_firefox_trailing_args() {
    let chrome = Cli::try_parse_from([
        "wirepass",
        "nmh",
        "chrome-extension://ebfhgagjkfgagmlbeljhnemameiddeof/",
    ])
    .unwrap();
    assert!(matches!(chrome.command, Commands::Nmh { .. }));

    let firefox = Cli::try_parse_from([
        "wirepass",
        "nmh",
        "/path/to/com.k0ngk0ng.wire_pass.json",
        "wire-pass@k0ngk0ng.dev",
    ])
    .unwrap();
    assert!(matches!(firefox.command, Commands::Nmh { .. }));
}

#[test]
fn nmh_manifest_multi_registers_both_local_and_store_extension_ids() {
    let manifest = build_nmh_manifest_multi(
        "chrome",
        "/usr/local/bin/wirepass",
        &[
            "ebfhgagjkfgagmlbeljhnemameiddeof",
            "storeidexample000000000000000000",
            "ebfhgagjkfgagmlbeljhnemameiddeof",
            "",
        ],
    )
    .unwrap();
    let origins = manifest["allowed_origins"].as_array().unwrap();
    assert_eq!(origins.len(), 2);
    assert_eq!(
        origins[0],
        "chrome-extension://ebfhgagjkfgagmlbeljhnemameiddeof/"
    );
    assert_eq!(
        origins[1],
        "chrome-extension://storeidexample000000000000000000/"
    );

    let ff = build_nmh_manifest_multi(
        "firefox",
        "/usr/local/bin/wirepass",
        &["wire-pass@k0ngk0ng.dev", "wire-pass@k0ngk0ng.dev"],
    )
    .unwrap();
    assert_eq!(ff["allowed_extensions"].as_array().unwrap().len(), 1);
}

#[test]
fn cli_exposes_biokey_subcommands_and_removes_deprecated_r503() {
    let probe = Cli::try_parse_from(["wirepass", "bio", "biokey", "probe", "/dev/cu.usbmodem1101"])
        .unwrap();
    assert!(matches!(
        probe.command,
        Commands::Bio {
            action: BioCommand::Biokey {
                action: BiokeyCommand::Probe { .. }
            }
        }
    ));

    let enroll_auto = Cli::try_parse_from([
        "wirepass",
        "bio",
        "biokey",
        "enroll",
        "/dev/cu.usbmodem1101",
    ])
    .unwrap();
    assert!(matches!(
        enroll_auto.command,
        Commands::Bio {
            action: BioCommand::Biokey {
                action: BiokeyCommand::Enroll { slot: None, .. }
            }
        }
    ));

    assert!(
        Cli::try_parse_from(["wirepass", "bio", "r503", "probe", "/dev/cu.usbserial-0001",])
            .is_err()
    );

    assert!(is_biokey_quick_slot("biokey:/dev/cu.usbmodem1101", None));
    assert!(is_biokey_quick_slot("biokey-hid:E661410403212345", None));
    assert!(is_biokey_quick_slot("custom-slot", Some("biokey")));
    assert!(!is_biokey_quick_slot(
        "macos-touchid",
        Some("macos_touch_id")
    ));

    let listen = Cli::try_parse_from([
        "wirepass",
        "bio",
        "biokey",
        "listen",
        "--serial",
        "E661410403212345",
        "--once",
    ])
    .unwrap();
    assert!(matches!(
        listen.command,
        Commands::Bio {
            action: BioCommand::Biokey {
                action: BiokeyCommand::Listen {
                    once: true,
                    serial: Some(_),
                    ..
                }
            }
        }
    ));
}

#[test]
fn unlock_strategy_handles_already_unlocked_quick_slot_tty_prompt_and_desktop_fallback() {
    let locked_empty = json!({
        "locked": true,
        "quick_unlock_slots": []
    });
    let locked_with_slot = json!({
        "locked": true,
        "quick_unlock_slots": [
            { "slot_id": "biokey-hid:ABC123", "provider": "biokey", "label": "BioKey" }
        ]
    });
    let unlocked = json!({
        "locked": false,
        "quick_unlock_slots": []
    });

    assert_eq!(
        determine_unlock_strategy(&unlocked, &UnlockOptions::default(), true).unwrap(),
        UnlockStrategy::AlreadyUnlocked
    );
    assert_eq!(
        determine_unlock_strategy(&unlocked, &UnlockOptions::default(), false).unwrap(),
        UnlockStrategy::AlreadyUnlocked
    );
    assert_eq!(
        determine_unlock_strategy(&locked_with_slot, &UnlockOptions::default(), true).unwrap(),
        UnlockStrategy::QuickSlot {
            slot_id: "biokey-hid:ABC123".to_string(),
            provider: Some("biokey".to_string()),
        }
    );
    assert_eq!(
        determine_unlock_strategy(&locked_empty, &UnlockOptions::default(), true).unwrap(),
        UnlockStrategy::InteractivePrompt
    );
    assert_eq!(
        determine_unlock_strategy(&locked_empty, &UnlockOptions::default(), false).unwrap(),
        UnlockStrategy::DesktopRequest
    );
    assert_eq!(
        determine_unlock_strategy(
            &locked_with_slot,
            &UnlockOptions {
                password_prompt: true,
                ..UnlockOptions::default()
            },
            true
        )
        .unwrap(),
        UnlockStrategy::InteractivePrompt
    );
    assert!(determine_unlock_strategy(
        &locked_empty,
        &UnlockOptions {
            password_prompt: true,
            ..UnlockOptions::default()
        },
        false
    )
    .is_err());
    assert_eq!(
        determine_unlock_strategy(
            &locked_with_slot,
            &UnlockOptions {
                desktop: true,
                ..UnlockOptions::default()
            },
            true
        )
        .unwrap(),
        UnlockStrategy::DesktopRequest
    );
    assert_eq!(
        determine_unlock_strategy(
            &locked_empty,
            &UnlockOptions {
                password_env: Some("WP_PW".to_string()),
                ..UnlockOptions::default()
            },
            false
        )
        .unwrap(),
        UnlockStrategy::PasswordEnv("WP_PW".to_string())
    );

    let prompt_cli = Cli::try_parse_from(["wirepass", "unlock", "-p"]).unwrap();
    assert!(matches!(
        prompt_cli.command,
        Commands::Unlock {
            password_prompt: true,
            desktop: false,
            ..
        }
    ));
    let desktop_cli =
        Cli::try_parse_from(["wirepass", "unlock", "--desktop", "--timeout", "45"]).unwrap();
    assert!(matches!(
        desktop_cli.command,
        Commands::Unlock {
            desktop: true,
            timeout: 45,
            ..
        }
    ));
}
