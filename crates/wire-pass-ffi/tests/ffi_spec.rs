#![allow(clippy::unwrap_used, unsafe_code)]

use serde_json::{json, Value};
use std::ffi::{CStr, CString};
use std::sync::Mutex;

static SESSION_TEST_GUARD: Mutex<()> = Mutex::new(());
use tempfile::tempdir;
use wire_pass_core::kdbx::save_kdbx4_atomic;
use wire_pass_core::kdbx_model::{CompositeKey, KdbxDatabase, KdbxEntry, KdbxKdfParams};
use wire_pass_core::keyfile::{parse_keyfile_bytes, write_keyfile_v2};
use wire_pass_ffi::{
    wire_pass_ed25519_generate, wire_pass_ed25519_sign, wire_pass_free_string,
    wire_pass_generate_password, wire_pass_kdbx_derive_composite, wire_pass_kdbx_find_by_origin,
    wire_pass_kdbx_get_entry, wire_pass_kdbx_list_entries, wire_pass_session_browse,
    wire_pass_session_create_db, wire_pass_session_create_group,
    wire_pass_session_delete_attachment, wire_pass_session_delete_entry,
    wire_pass_session_find_by_origin, wire_pass_session_get_attachment,
    wire_pass_session_get_entry, wire_pass_session_get_history_attachment, wire_pass_session_list,
    wire_pass_session_lock, wire_pass_session_open, wire_pass_session_open_with_key,
    wire_pass_session_put_attachment, wire_pass_session_restore_history,
    wire_pass_session_save_entry, wire_pass_session_search, wire_pass_session_set_read_only,
    wire_pass_session_totp,
};

fn consume(ptr: *mut std::os::raw::c_char) -> Value {
    assert!(!ptr.is_null());
    let text = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
    unsafe { wire_pass_free_string(ptr) };
    serde_json::from_str(&text).unwrap()
}

#[test]
fn ffi_opens_standard_kdbx_with_keyfile_and_handles_null_pointers() {
    let null_err = consume(wire_pass_kdbx_list_entries(
        std::ptr::null(),
        std::ptr::null(),
    ));
    assert_eq!(null_err["ok"], false);
    unsafe { wire_pass_free_string(std::ptr::null_mut()) };

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("mobile.kdbx");
    let kf_path = dir.path().join("local.keyx");
    let kf_xml = write_keyfile_v2(&kf_path).unwrap();
    let kf_bytes = parse_keyfile_bytes(kf_xml.as_bytes()).unwrap();
    let composite =
        CompositeKey::from_credentials(Some("Mobile-Kdbx-2026!"), Some(&kf_bytes)).unwrap();

    let mut db = KdbxDatabase::new("MobileVault", KdbxKdfParams::fast_for_tests());
    let gid = db.ensure_group_by_name("日常网站");
    let mut entry = KdbxEntry::new("GitHub Mobile");
    entry.set_str("UserName", "jason", false);
    entry.set_str("Password", "gh-mobile-pass-123", true);
    entry.set_str("URL", "https://github.com/login", false);
    entry.set_totp_secret(Some("JBSWY3DPEHPK3PXP"));
    let entry_id = entry.uuid;
    db.root.find_group_mut(gid).unwrap().entries.push(entry);
    save_kdbx4_atomic(&db_path, &db, &composite, false).unwrap();

    let c_pw = CString::new("Mobile-Kdbx-2026!").unwrap();
    let c_kf = CString::new(kf_path.to_string_lossy().as_ref()).unwrap();
    let derived = consume(wire_pass_kdbx_derive_composite(
        c_pw.as_ptr(),
        c_kf.as_ptr(),
    ));
    assert_eq!(derived["ok"], true);
    let comp_b64 = derived["data"]["composite_key_b64"].as_str().unwrap();

    let c_db = CString::new(db_path.to_string_lossy().as_ref()).unwrap();
    let c_key = CString::new(comp_b64).unwrap();
    let list = consume(wire_pass_kdbx_list_entries(c_db.as_ptr(), c_key.as_ptr()));
    assert_eq!(list["ok"], true);
    assert_eq!(list["data"].as_array().unwrap().len(), 1);

    let c_origin = CString::new("https://github.com/settings").unwrap();
    let found = consume(wire_pass_kdbx_find_by_origin(
        c_db.as_ptr(),
        c_key.as_ptr(),
        c_origin.as_ptr(),
    ));
    assert_eq!(found["data"].as_array().unwrap().len(), 1);

    let c_id = CString::new(entry_id.to_string()).unwrap();
    let detail = consume(wire_pass_kdbx_get_entry(
        c_db.as_ptr(),
        c_key.as_ptr(),
        c_id.as_ptr(),
    ));
    assert_eq!(detail["ok"], true);
    assert_eq!(detail["data"]["password"], "gh-mobile-pass-123");
    assert_eq!(detail["data"]["totp"].as_str().unwrap().len(), 6);
}

#[test]
fn ffi_session_lifecycle_crud_totp_lock_and_error_cases() {
    let _guard = SESSION_TEST_GUARD.lock().unwrap();
    let _ = consume(wire_pass_session_lock());
    let locked = consume(wire_pass_session_list());
    assert_eq!(locked["ok"], false);

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("session.kdbx");
    let kf_path = dir.path().join("session.keyx");
    let c_db = CString::new(db_path.to_string_lossy().as_ref()).unwrap();
    let c_kf = CString::new(kf_path.to_string_lossy().as_ref()).unwrap();
    let c_name = CString::new("WirePass").unwrap();
    let c_pw = CString::new("Session-Pass-2026!").unwrap();

    let created = consume(wire_pass_session_create_db(
        c_db.as_ptr(),
        c_name.as_ptr(),
        c_pw.as_ptr(),
        c_kf.as_ptr(),
        1,
    ));
    assert_eq!(created["ok"], true, "{created}");
    let comp_b64 = created["data"]["composite_key_b64"]
        .as_str()
        .unwrap()
        .to_string();

    let bad_entry = CString::new(json!({ "title": "  " }).to_string()).unwrap();
    assert_eq!(
        consume(wire_pass_session_save_entry(bad_entry.as_ptr()))["ok"],
        false
    );

    let new_entry = CString::new(
        json!({
            "group": "日常网站",
            "title": "Mail",
            "username": "u@example.com",
            "password": "initial-password",
            "url": "https://mail.example.com",
            "totp_secret": "JBSWY3DPEHPK3PXP",
            "notes": "primary"
        })
        .to_string(),
    )
    .unwrap();
    let saved = consume(wire_pass_session_save_entry(new_entry.as_ptr()));
    assert_eq!(saved["ok"], true, "{saved}");
    let uuid = saved["data"]["id"].as_str().unwrap().to_string();

    let c_uuid = CString::new(uuid.clone()).unwrap();
    let totp = consume(wire_pass_session_totp(c_uuid.as_ptr()));
    assert_eq!(totp["ok"], true);
    assert_eq!(totp["data"]["code"].as_str().unwrap().len(), 6);

    let updated_entry = CString::new(
        json!({
            "id": uuid,
            "title": "Mail",
            "username": "u@example.com",
            "password": "rotated-password",
            "url": "https://mail.example.com"
        })
        .to_string(),
    )
    .unwrap();
    let upd = consume(wire_pass_session_save_entry(updated_entry.as_ptr()));
    assert_eq!(upd["ok"], true);
    assert_eq!(upd["data"]["history_count"], 1);

    let _ = consume(wire_pass_session_lock());
    assert_eq!(consume(wire_pass_session_list())["ok"], false);

    let bad_pw = CString::new("wrong").unwrap();
    assert_eq!(
        consume(wire_pass_session_open(
            c_db.as_ptr(),
            bad_pw.as_ptr(),
            c_kf.as_ptr()
        ))["ok"],
        false
    );

    let c_key = CString::new(comp_b64).unwrap();
    let reopened = consume(wire_pass_session_open_with_key(
        c_db.as_ptr(),
        c_key.as_ptr(),
    ));
    assert_eq!(reopened["ok"], true);
    let detail = consume(wire_pass_session_get_entry(c_uuid.as_ptr()));
    assert_eq!(detail["data"]["password"], "rotated-password");

    let origin = CString::new("https://mail.example.com/inbox").unwrap();
    let matched = consume(wire_pass_session_find_by_origin(origin.as_ptr()));
    assert_eq!(matched["data"].as_array().unwrap().len(), 1);

    assert_eq!(
        consume(wire_pass_session_delete_entry(c_uuid.as_ptr(), 1))["ok"],
        true
    );
    assert_eq!(
        consume(wire_pass_session_list())["data"]["entries"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    let gen = consume(wire_pass_generate_password(24, 1, 0, 0));
    assert_eq!(gen["ok"], true);
    assert_eq!(gen["data"]["value"].as_str().unwrap().len(), 24);
    assert_eq!(
        consume(wire_pass_generate_password(0, 1, 0, 0))["ok"],
        false
    );

    let _ = consume(wire_pass_session_lock());
}

#[test]
fn ffi_session_browse_nested_groups_and_full_non_secret_search() {
    let _guard = SESSION_TEST_GUARD.lock().unwrap();
    let _ = consume(wire_pass_session_lock());
    assert_eq!(
        consume(wire_pass_session_browse(std::ptr::null()))["ok"],
        false
    );

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("tree.kdbx");
    let c_db = CString::new(db_path.to_string_lossy().as_ref()).unwrap();
    let c_name = CString::new("TreeVault").unwrap();
    let c_pw = CString::new("Tree-Pass-2026!").unwrap();
    assert_eq!(
        consume(wire_pass_session_create_db(
            c_db.as_ptr(),
            c_name.as_ptr(),
            c_pw.as_ptr(),
            std::ptr::null(),
            1
        ))["ok"],
        true
    );

    let empty_g = CString::new("  ").unwrap();
    assert_eq!(
        consume(wire_pass_session_create_group(
            std::ptr::null(),
            empty_g.as_ptr()
        ))["ok"],
        false
    );

    let work_name = CString::new("Work").unwrap();
    let work = consume(wire_pass_session_create_group(
        std::ptr::null(),
        work_name.as_ptr(),
    ));
    assert_eq!(work["ok"], true);
    let work_id = work["data"]["id"].as_str().unwrap().to_string();

    let c_work_id = CString::new(work_id.clone()).unwrap();
    let cloud_name = CString::new("Cloud").unwrap();
    let cloud = consume(wire_pass_session_create_group(
        c_work_id.as_ptr(),
        cloud_name.as_ptr(),
    ));
    assert_eq!(cloud["ok"], true);
    let cloud_id = cloud["data"]["id"].as_str().unwrap().to_string();

    let nested_entry = CString::new(
        json!({
            "group_id": cloud_id,
            "title": "AWS Prod",
            "username": "admin",
            "password": "NEVER_MATCH_THIS_PASSWORD",
            "notes": "东京区域主账号"
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(
        consume(wire_pass_session_save_entry(nested_entry.as_ptr()))["ok"],
        true
    );

    let root_view = consume(wire_pass_session_browse(std::ptr::null()));
    assert_eq!(root_view["ok"], true);
    let root_folders = root_view["data"]["folders"].as_array().unwrap();
    assert!(root_folders.iter().any(|f| f["name"] == "Work"));
    assert!(!root_folders.iter().any(|f| f["name"] == "Cloud"));
    assert_eq!(root_view["data"]["entries"].as_array().unwrap().len(), 0);

    let work_view = consume(wire_pass_session_browse(c_work_id.as_ptr()));
    assert_eq!(work_view["data"]["folders"].as_array().unwrap().len(), 1);
    assert_eq!(work_view["data"]["folders"][0]["name"], "Cloud");
    assert_eq!(work_view["data"]["entries"].as_array().unwrap().len(), 0);

    let c_cloud_id = CString::new(cloud_id).unwrap();
    let cloud_view = consume(wire_pass_session_browse(c_cloud_id.as_ptr()));
    assert_eq!(cloud_view["data"]["entries"].as_array().unwrap().len(), 1);
    assert_eq!(cloud_view["data"]["entries"][0]["title"], "AWS Prod");

    let q_note = CString::new("东京区域").unwrap();
    let hits = consume(wire_pass_session_search(q_note.as_ptr()));
    assert_eq!(hits["ok"], true);
    assert_eq!(hits["data"].as_array().unwrap().len(), 1);
    assert!(hits["data"][0]["match_snippet"]
        .as_str()
        .unwrap()
        .contains("东京区域"));

    let q_secret = CString::new("NEVER_MATCH_THIS_PASSWORD").unwrap();
    let no_hits = consume(wire_pass_session_search(q_secret.as_ptr()));
    assert_eq!(no_hits["data"].as_array().unwrap().len(), 0);

    let bad_gid = CString::new("00000000-0000-0000-0000-000000000000").unwrap();
    assert_eq!(
        consume(wire_pass_session_browse(bad_gid.as_ptr()))["ok"],
        false
    );

    let snapshot_bytes = std::fs::read(&db_path).unwrap();
    assert_eq!(consume(wire_pass_session_set_read_only(1))["ok"], true);
    let ro_group = CString::new("ShouldFail").unwrap();
    assert_eq!(
        consume(wire_pass_session_create_group(
            std::ptr::null(),
            ro_group.as_ptr()
        ))["ok"],
        false
    );
    let ro_entry = CString::new(json!({ "title": "ShouldFail" }).to_string()).unwrap();
    assert_eq!(
        consume(wire_pass_session_save_entry(ro_entry.as_ptr()))["ok"],
        false
    );
    assert_eq!(std::fs::read(&db_path).unwrap(), snapshot_bytes);

    let _ = consume(wire_pass_session_lock());
}

#[test]
fn ffi_session_attachments_and_history_restore() {
    let _guard = SESSION_TEST_GUARD.lock().unwrap();
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("attach-hist.kdbx");
    let c_db = CString::new(db_path.to_str().unwrap()).unwrap();
    let c_name = CString::new("AttachHist").unwrap();
    let c_pw = CString::new("Ffi-Attach-2026!").unwrap();

    assert_eq!(
        consume(wire_pass_session_create_db(
            c_db.as_ptr(),
            c_name.as_ptr(),
            c_pw.as_ptr(),
            std::ptr::null(),
            1
        ))["ok"],
        true
    );

    let entry1 = CString::new(
        json!({
            "title": "Server A",
            "username": "ops1",
            "password": "pw1",
            "notes": "notes v1",
            "tags": ["prod"]
        })
        .to_string(),
    )
    .unwrap();
    let saved1 = consume(wire_pass_session_save_entry(entry1.as_ptr()));
    assert_eq!(saved1["ok"], true);
    let eid = saved1["data"]["id"].as_str().unwrap().to_string();
    let c_eid = CString::new(eid.clone()).unwrap();
    let c_att_name = CString::new("notes.txt").unwrap();
    let c_att_b64 = CString::new("aGVsbG8tZmlsZQ==").unwrap();

    let put_res = consume(wire_pass_session_put_attachment(
        c_eid.as_ptr(),
        c_att_name.as_ptr(),
        c_att_b64.as_ptr(),
    ));
    assert_eq!(put_res["ok"], true);
    assert_eq!(put_res["data"]["attachments"].as_array().unwrap().len(), 1);
    assert_eq!(put_res["data"]["attachments"][0]["name"], "notes.txt");

    let get_att = consume(wire_pass_session_get_attachment(
        c_eid.as_ptr(),
        c_att_name.as_ptr(),
    ));
    assert_eq!(get_att["ok"], true);
    assert_eq!(get_att["data"]["data_b64"], "aGVsbG8tZmlsZQ==");

    let entry2 = CString::new(
        json!({
            "id": eid,
            "title": "Server A V2",
            "username": "ops2",
            "password": "pw2",
            "notes": "notes v2",
            "tags": ["staging"]
        })
        .to_string(),
    )
    .unwrap();
    let saved2 = consume(wire_pass_session_save_entry(entry2.as_ptr()));
    assert_eq!(saved2["ok"], true);
    let hist = saved2["data"]["history"].as_array().unwrap();
    assert!(!hist.is_empty());
    let snap = hist
        .iter()
        .find(|h| h["notes"] == "notes v1" && !h["attachments"].as_array().unwrap().is_empty())
        .unwrap();
    assert_eq!(snap["username"], "ops1");
    assert_eq!(snap["attachments"][0]["name"], "notes.txt");
    let snap_idx = snap["index"].as_u64().unwrap() as usize;

    let hist_att = consume(wire_pass_session_get_history_attachment(
        c_eid.as_ptr(),
        snap_idx,
        c_att_name.as_ptr(),
    ));
    assert_eq!(hist_att["ok"], true);
    assert_eq!(hist_att["data"]["data_b64"], "aGVsbG8tZmlsZQ==");

    let del_att = consume(wire_pass_session_delete_attachment(
        c_eid.as_ptr(),
        c_att_name.as_ptr(),
    ));
    assert_eq!(del_att["ok"], true);
    assert_eq!(del_att["data"]["attachments"].as_array().unwrap().len(), 0);

    let restored = consume(wire_pass_session_restore_history(c_eid.as_ptr(), snap_idx));
    assert_eq!(restored["ok"], true);
    assert_eq!(restored["data"]["title"], "Server A");
    assert_eq!(restored["data"]["notes"], "notes v1");
    assert_eq!(restored["data"]["attachments"].as_array().unwrap().len(), 1);

    let _ = consume(wire_pass_session_lock());
}

#[test]
fn ffi_autofill_matches_urls_bare_domains_android_packages_and_emits_live_totp() {
    let _guard = SESSION_TEST_GUARD.lock().unwrap();
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("autofill-mobile.kdbx");
    let c_db = CString::new(db_path.to_string_lossy().as_ref()).unwrap();
    let c_name = CString::new("AutofillMobile").unwrap();
    let c_pw = CString::new("Mobile-AutoFill-2026!").unwrap();

    let created = consume(wire_pass_session_create_db(
        c_db.as_ptr(),
        c_name.as_ptr(),
        c_pw.as_ptr(),
        std::ptr::null(),
        1,
    ));
    assert_eq!(created["ok"], true);

    let gh = CString::new(
        json!({
            "title": "GitHub",
            "username": "jason@example.com",
            "password": "gh-mobile-password",
            "url": "https://github.com/login",
            "totp_secret": "JBSWY3DPEHPK3PXP"
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(
        consume(wire_pass_session_save_entry(gh.as_ptr()))["ok"],
        true
    );

    let other = CString::new(
        json!({
            "title": "Example Bank",
            "username": "alice",
            "password": "bank-password",
            "urls": ["https://bank.example.org", "https://pay.bank.example.org", "androidapp://org.example.bank"]
        })
        .to_string(),
    )
    .unwrap();
    let other_saved = consume(wire_pass_session_save_entry(other.as_ptr()));
    assert_eq!(other_saved["ok"], true);
    let other_urls = other_saved["data"]["urls"].as_array().unwrap();
    assert_eq!(other_urls.len(), 3);

    for bank_q in ["pay.bank.example.org", "org.example.bank"] {
        let c_bq = CString::new(bank_q).unwrap();
        let bres = consume(wire_pass_session_find_by_origin(c_bq.as_ptr()));
        assert_eq!(bres["ok"], true, "bank_q={bank_q}");
        let bitems = bres["data"].as_array().unwrap();
        assert_eq!(bitems.len(), 1, "expected 1 match for bank_q={bank_q}");
        assert_eq!(bitems[0]["title"], "Example Bank");
    }

    for query in [
        "https://github.com/session",
        "github.com",
        "login.github.com",
        "com.github.android",
        "androidapp://com.github.android",
    ] {
        let c_q = CString::new(query).unwrap();
        let res = consume(wire_pass_session_find_by_origin(c_q.as_ptr()));
        assert_eq!(res["ok"], true, "query={query}");
        let items = res["data"].as_array().unwrap();
        assert_eq!(items.len(), 1, "expected 1 match for query={query}");
        assert_eq!(items[0]["title"], "GitHub");
        assert_eq!(items[0]["username"], "jason@example.com");
        assert_eq!(items[0]["password"], "gh-mobile-password");
        assert_eq!(items[0]["has_totp"], true);
        assert_eq!(items[0]["totp"].as_str().unwrap().len(), 6);
    }

    let c_miss = CString::new("com.unrelated.app").unwrap();
    let miss = consume(wire_pass_session_find_by_origin(c_miss.as_ptr()));
    assert_eq!(miss["ok"], true);
    assert!(miss["data"].as_array().unwrap().is_empty());

    let _ = consume(wire_pass_session_lock());
}

#[test]
fn ffi_ed25519_generate_and_sign_roundtrip() {
    let gen = consume(wire_pass_ed25519_generate());
    assert_eq!(gen["ok"], true);
    let seed_b64 = gen["data"]["seed_b64"].as_str().unwrap();
    let pub_b64 = gen["data"]["pub_b64"].as_str().unwrap();
    assert!(!seed_b64.is_empty());
    assert!(!pub_b64.is_empty());

    let c_seed = CString::new(seed_b64).unwrap();
    let c_msg = CString::new("GET\n/lan/v1/pending\n1700000000").unwrap();
    let signed = consume(unsafe { wire_pass_ed25519_sign(c_seed.as_ptr(), c_msg.as_ptr()) });
    assert_eq!(signed["ok"], true);
    let sig_b64 = signed["data"]["signature_b64"].as_str().unwrap();
    assert!(!sig_b64.is_empty());
}
