use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use tempfile::TempDir;
use wire_pass_core::device::generate_mobile_enrollment;
use wire_pass_core::schema::{
    AiPolicy, CompartmentId, DeviceKind, EntryKind, EntryPayload, KdfParams, NewEntry, SecurityTier,
};
use wire_pass_core::storage::VaultStore;
use wire_pass_ffi::{
    wire_pass_free_string, wire_pass_mobile_generate_enrollment, wire_pass_mobile_get_entry,
    wire_pass_mobile_list_daily,
};

#[allow(unsafe_code, clippy::unwrap_used)]
fn take_json(ptr: *mut std::os::raw::c_char) -> serde_json::Value {
    assert!(!ptr.is_null());
    let text = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
    unsafe { wire_pass_free_string(ptr) };
    serde_json::from_str(&text).unwrap()
}

#[test]
fn ffi_handles_null_pointers_and_unlocks_daily_only_without_master_password() {
    let null_resp = take_json(wire_pass_mobile_list_daily(
        std::ptr::null(),
        std::ptr::null(),
        std::ptr::null(),
    ));
    assert_eq!(null_resp["ok"], false);

    let label = CString::new("iPhone-16-Pro").unwrap();
    let kind = CString::new("mobile_ios").unwrap();
    let enrolled = take_json(wire_pass_mobile_generate_enrollment(
        label.as_ptr(),
        kind.as_ptr(),
    ));
    assert_eq!(enrolled["ok"], true);
    assert!(enrolled["data"]["private_key_b64"].as_str().unwrap().len() > 20);

    let dir = TempDir::new().unwrap();
    let (store, session, _kit) = VaultStore::init(
        dir.path(),
        "desktop-only-master-pass",
        "mac-studio",
        KdfParams::fast_test(),
        None,
    )
    .unwrap();

    let daily = store
        .put_entry(
            &session,
            NewEntry {
                id: None,
                compartment: CompartmentId::Daily,
                kind: EntryKind::Login,
                title: "Cloudflare".to_string(),
                handle: "vault://daily/cloudflare".to_string(),
                tags: vec![],
                tier: SecurityTier::Standard,
                payload: EntryPayload {
                    username: Some("ops@example.com".to_string()),
                    password: Some("cf-daily-secret".to_string()),
                    totp_secret: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_string()),
                    urls: vec!["https://dash.cloudflare.com".to_string()],
                    notes: None,
                    custom_fields: BTreeMap::new(),
                    ssh_private_key: None,
                    ai_policy: AiPolicy::default(),
                },
            },
        )
        .unwrap();

    let critical = store
        .put_entry(
            &session,
            NewEntry {
                id: None,
                compartment: CompartmentId::Critical,
                kind: EntryKind::Login,
                title: "Hardware Wallet Seed".to_string(),
                handle: "vault://critical/seed".to_string(),
                tags: vec![],
                tier: SecurityTier::HardwareOnly,
                payload: EntryPayload {
                    username: None,
                    password: Some("never-on-phone".to_string()),
                    totp_secret: None,
                    urls: vec![],
                    notes: None,
                    custom_fields: BTreeMap::new(),
                    ssh_private_key: None,
                    ai_policy: AiPolicy::default(),
                },
            },
        )
        .unwrap();

    let (mobile_priv, enroll_req) =
        generate_mobile_enrollment("Pixel-Zero-Net", DeviceKind::MobileAndroid);
    store.enroll_mobile_device(&session, &enroll_req).unwrap();

    let c_vault = CString::new(dir.path().to_str().unwrap()).unwrap();
    let c_dev = CString::new(enroll_req.device_id.as_str()).unwrap();
    let c_priv = CString::new(B64.encode(mobile_priv.as_bytes())).unwrap();

    let listed = take_json(wire_pass_mobile_list_daily(
        c_vault.as_ptr(),
        c_dev.as_ptr(),
        c_priv.as_ptr(),
    ));
    assert_eq!(listed["ok"], true);
    assert_eq!(listed["data"].as_array().unwrap().len(), 1);
    assert_eq!(listed["data"][0]["title"], "Cloudflare");

    let c_daily_id = CString::new(daily.id.to_string()).unwrap();
    let fetched = take_json(wire_pass_mobile_get_entry(
        c_vault.as_ptr(),
        c_dev.as_ptr(),
        c_priv.as_ptr(),
        c_daily_id.as_ptr(),
    ));
    assert_eq!(fetched["ok"], true);
    assert_eq!(fetched["data"]["password"], "cf-daily-secret");
    assert_eq!(fetched["data"]["totp"].as_str().unwrap().len(), 6);

    let c_crit_id = CString::new(critical.id.to_string()).unwrap();
    let denied = take_json(wire_pass_mobile_get_entry(
        c_vault.as_ptr(),
        c_dev.as_ptr(),
        c_priv.as_ptr(),
        c_crit_id.as_ptr(),
    ));
    assert_eq!(denied["ok"], false);
}
