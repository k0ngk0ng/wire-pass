use serde_json::json;
use wire_pass_cli::mcp::{handle_mcp_message, McpToolCatalog};
use wire_pass_cli::nmh::{
    build_nmh_manifest, decode_native_message, default_nmh_manifest_path, encode_native_message,
};

#[test]
fn native_messaging_framing_roundtrip_and_manifest_generation() {
    let payload = json!({ "op": "status" });
    let wire = encode_native_message(&payload).unwrap();
    let decoded = decode_native_message(&mut wire.as_slice()).unwrap();
    assert_eq!(decoded, payload);

    let chrome_manifest = build_nmh_manifest(
        "chrome",
        "/usr/local/bin/wire-pass",
        "abcdefghijklmnopqrstuvwxyzabcdef",
    )
    .unwrap();
    assert_eq!(chrome_manifest["name"], "com.k0ngk0ng.wire_pass");
    assert_eq!(chrome_manifest["type"], "stdio");
    assert_eq!(
        chrome_manifest["allowed_origins"][0],
        "chrome-extension://abcdefghijklmnopqrstuvwxyzabcdef/"
    );

    let ff_manifest = build_nmh_manifest(
        "firefox",
        "/usr/local/bin/wire-pass",
        "wire-pass@k0ngk0ng.dev",
    )
    .unwrap();
    assert_eq!(
        ff_manifest["allowed_extensions"][0],
        "wire-pass@k0ngk0ng.dev"
    );

    let chrome_path = default_nmh_manifest_path("chrome").unwrap();
    assert!(chrome_path
        .to_string_lossy()
        .ends_with("com.k0ngk0ng.wire_pass.json"));
    let edge_path = default_nmh_manifest_path("edge").unwrap();
    assert!(edge_path
        .to_string_lossy()
        .ends_with("com.k0ngk0ng.wire_pass.json"));
    let ff_path = default_nmh_manifest_path("firefox").unwrap();
    assert!(ff_path
        .to_string_lossy()
        .ends_with("com.k0ngk0ng.wire_pass.json"));
    assert!(default_nmh_manifest_path("unknown-browser").is_err());
}

#[tokio::test]
async fn mcp_protocol_exposes_zero_plaintext_tools_and_handles_initialize() {
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2024-11-05" }
    });
    let init_resp = handle_mcp_message(init_req, "http://127.0.0.1:1", "tok")
        .await
        .unwrap();
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "wire-pass-mcp");

    let list_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    });
    let list_resp = handle_mcp_message(list_req, "http://127.0.0.1:1", "tok")
        .await
        .unwrap();
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"list_credential_handles"));
    assert!(names.contains(&"run_command_with_credential"));
    assert!(names.contains(&"http_request_with_credential"));
    assert!(!names.contains(&"get_raw_password"));
    assert_eq!(McpToolCatalog::names().len(), 4);
}
