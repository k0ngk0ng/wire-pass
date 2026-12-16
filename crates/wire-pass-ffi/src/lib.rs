use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::path::Path;
use wire_pass_core::kdbx::open_kdbx_file;
use wire_pass_core::kdbx_model::CompositeKey;
use wire_pass_core::keyfile::load_keyfile;
use wire_pass_core::totp::{generate_totp, TotpAlgorithm};
use zeroize::Zeroize;

fn to_c_json(value: Value) -> *mut c_char {
    let serialized = serde_json::to_string(&value)
        .unwrap_or_else(|_| "{\"ok\":false,\"error\":\"serialization failed\"}".to_string());
    CString::new(serialized)
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

fn err_json(msg: impl Into<String>) -> *mut c_char {
    to_c_json(json!({ "ok": false, "error": msg.into() }))
}

fn ok_json(data: Value) -> *mut c_char {
    to_c_json(json!({ "ok": true, "data": data }))
}

#[allow(unsafe_code)]
fn read_c_str(ptr: *const c_char) -> Result<String, String> {
    if ptr.is_null() {
        return Err("null pointer argument".to_string());
    }
    let s = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|_| "invalid utf-8 argument".to_string())?;
    Ok(s.to_string())
}

#[allow(unsafe_code)]
fn read_opt_c_str(ptr: *const c_char) -> Result<Option<String>, String> {
    if ptr.is_null() {
        return Ok(None);
    }
    let s = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|_| "invalid utf-8 argument".to_string())?;
    if s.trim().is_empty() {
        Ok(None)
    } else {
        Ok(Some(s.to_string()))
    }
}

fn decode_composite_key(b64: &str) -> Result<CompositeKey, String> {
    let mut raw = B64
        .decode(b64.trim())
        .map_err(|_| "invalid composite key base64".to_string())?;
    let arr: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| "composite key must be 32 bytes".to_string())?;
    raw.zeroize();
    Ok(CompositeKey::from_raw(arr))
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_kdbx_derive_composite(
    password: *const c_char,
    keyfile_path: *const c_char,
) -> *mut c_char {
    let pw = match read_opt_c_str(password) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let kf_path = match read_opt_c_str(keyfile_path) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let kf_bytes = match kf_path {
        Some(p) => match load_keyfile(Path::new(&p)) {
            Ok(b) => Some(b),
            Err(e) => return err_json(e.to_string()),
        },
        None => None,
    };
    match CompositeKey::from_credentials(pw.as_deref(), kf_bytes.as_deref()) {
        Ok(composite) => ok_json(json!({
            "composite_key_b64": B64.encode(composite.as_bytes())
        })),
        Err(e) => err_json(e.to_string()),
    }
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_kdbx_list_entries(
    db_path: *const c_char,
    composite_key_b64: *const c_char,
) -> *mut c_char {
    let db_path = match read_c_str(db_path) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let key_b64 = match read_c_str(composite_key_b64) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let composite = match decode_composite_key(&key_b64) {
        Ok(k) => k,
        Err(e) => return err_json(e),
    };
    let (db, _) = match open_kdbx_file(Path::new(&db_path), &composite) {
        Ok(pair) => pair,
        Err(e) => return err_json(e.to_string()),
    };
    let entries: Vec<Value> = db
        .all_entries(false)
        .into_iter()
        .map(|(entry, _, group_path)| {
            json!({
                "id": entry.uuid.to_string(),
                "title": entry.title(),
                "username": entry.username(),
                "url": entry.url(),
                "group": group_path,
                "has_totp": entry.totp_secret().is_some()
            })
        })
        .collect();
    ok_json(json!(entries))
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_kdbx_find_by_origin(
    db_path: *const c_char,
    composite_key_b64: *const c_char,
    origin: *const c_char,
) -> *mut c_char {
    let db_path = match read_c_str(db_path) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let key_b64 = match read_c_str(composite_key_b64) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let origin = match read_c_str(origin) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let composite = match decode_composite_key(&key_b64) {
        Ok(k) => k,
        Err(e) => return err_json(e),
    };
    let (db, _) = match open_kdbx_file(Path::new(&db_path), &composite) {
        Ok(pair) => pair,
        Err(e) => return err_json(e.to_string()),
    };
    let matches: Vec<Value> = db
        .all_entries(false)
        .into_iter()
        .filter(|(entry, _, _)| entry.matches_origin(&origin))
        .map(|(entry, _, group_path)| {
            json!({
                "id": entry.uuid.to_string(),
                "title": entry.title(),
                "username": entry.username(),
                "url": entry.url(),
                "group": group_path
            })
        })
        .collect();
    ok_json(json!(matches))
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_kdbx_get_entry(
    db_path: *const c_char,
    composite_key_b64: *const c_char,
    entry_uuid: *const c_char,
) -> *mut c_char {
    let db_path = match read_c_str(db_path) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let key_b64 = match read_c_str(composite_key_b64) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let entry_id_str = match read_c_str(entry_uuid) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let uuid = match uuid::Uuid::parse_str(&entry_id_str) {
        Ok(u) => u,
        Err(_) => return err_json("invalid entry uuid"),
    };
    let composite = match decode_composite_key(&key_b64) {
        Ok(k) => k,
        Err(e) => return err_json(e),
    };
    let (db, _) = match open_kdbx_file(Path::new(&db_path), &composite) {
        Ok(pair) => pair,
        Err(e) => return err_json(e.to_string()),
    };
    let Some((entry, _, group_path)) = db.root.find_entry(uuid) else {
        return err_json("entry not found");
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let totp = entry
        .totp_secret()
        .as_deref()
        .and_then(|s| generate_totp(s, now, 6, 30, TotpAlgorithm::Sha1).ok());
    ok_json(json!({
        "id": entry.uuid.to_string(),
        "group": group_path,
        "title": entry.title(),
        "username": entry.username(),
        "password": entry.password(),
        "url": entry.url(),
        "notes": entry.notes(),
        "totp": totp
    }))
}

#[no_mangle]
#[allow(unsafe_code, clippy::missing_safety_doc)]
pub unsafe extern "C" fn wire_pass_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = CString::from_raw(ptr);
    }
}
