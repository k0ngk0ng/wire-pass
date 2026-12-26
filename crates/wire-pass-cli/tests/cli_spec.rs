#![allow(clippy::unwrap_used)]

use clap::Parser;
use serde_json::json;
use std::io::Cursor;
use wire_pass_cli::commands::{Cli, Commands, BUILTIN_SKILL_MD};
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
