use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::path::Path;
use wire_pass_core::device::{generate_mobile_enrollment, DevicePrivateKey};
use wire_pass_core::schema::{CompartmentId, DeviceKind};
use wire_pass_core::storage::VaultStore;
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

fn decode_private_key(b64: &str) -> Result<DevicePrivateKey, String> {
    let mut raw = B64
        .decode(b64.trim())
        .map_err(|_| "invalid private key base64".to_string())?;
    let arr: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| "private key must be 32 bytes".to_string())?;
    raw.zeroize();
    Ok(DevicePrivateKey::from_bytes(arr))
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_mobile_generate_enrollment(
    label: *const c_char,
    kind: *const c_char,
) -> *mut c_char {
    let label = match read_c_str(label) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let kind_str = match read_c_str(kind) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let device_kind = match kind_str.as_str() {
        "mobile_ios" => DeviceKind::MobileIos,
        "mobile_android" => DeviceKind::MobileAndroid,
        _ => return err_json("kind must be mobile_ios or mobile_android"),
    };
    let (priv_key, req) = generate_mobile_enrollment(&label, device_kind);
    let priv_b64 = B64.encode(priv_key.as_bytes());
    let qr_svg = req.to_qr_svg().unwrap_or_default();
    ok_json(json!({
        "private_key_b64": priv_b64,
        "enrollment": req,
        "qr_svg": qr_svg
    }))
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_mobile_list_daily(
    vault_dir: *const c_char,
    device_id: *const c_char,
    private_key_b64: *const c_char,
) -> *mut c_char {
    let vault_dir = match read_c_str(vault_dir) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let device_id = match read_c_str(device_id) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let priv_b64 = match read_c_str(private_key_b64) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let priv_key = match decode_private_key(&priv_b64) {
        Ok(k) => k,
        Err(e) => return err_json(e),
    };
    let store = match VaultStore::open(Path::new(&vault_dir)) {
        Ok(s) => s,
        Err(e) => return err_json(e.to_string()),
    };
    let session = match store.unlock_with_device(&device_id, &priv_key) {
        Ok(s) => s,
        Err(e) => return err_json(e.to_string()),
    };
    match store.list_index(&session, CompartmentId::Daily) {
        Ok(items) => ok_json(json!(items)),
        Err(e) => err_json(e.to_string()),
    }
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_mobile_find_by_origin(
    vault_dir: *const c_char,
    device_id: *const c_char,
    private_key_b64: *const c_char,
    origin: *const c_char,
) -> *mut c_char {
    let vault_dir = match read_c_str(vault_dir) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let device_id = match read_c_str(device_id) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let priv_b64 = match read_c_str(private_key_b64) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let origin = match read_c_str(origin) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let priv_key = match decode_private_key(&priv_b64) {
        Ok(k) => k,
        Err(e) => return err_json(e),
    };
    let store = match VaultStore::open(Path::new(&vault_dir)) {
        Ok(s) => s,
        Err(e) => return err_json(e.to_string()),
    };
    let session = match store.unlock_with_device(&device_id, &priv_key) {
        Ok(s) => s,
        Err(e) => return err_json(e.to_string()),
    };
    match store.find_by_origin(&session, CompartmentId::Daily, &origin) {
        Ok(items) => ok_json(json!(items)),
        Err(e) => err_json(e.to_string()),
    }
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_mobile_get_entry(
    vault_dir: *const c_char,
    device_id: *const c_char,
    private_key_b64: *const c_char,
    entry_id: *const c_char,
) -> *mut c_char {
    let vault_dir = match read_c_str(vault_dir) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let device_id = match read_c_str(device_id) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let priv_b64 = match read_c_str(private_key_b64) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let entry_id_str = match read_c_str(entry_id) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let uuid = match uuid::Uuid::parse_str(&entry_id_str) {
        Ok(u) => u,
        Err(_) => return err_json("invalid entry uuid"),
    };
    let priv_key = match decode_private_key(&priv_b64) {
        Ok(k) => k,
        Err(e) => return err_json(e),
    };
    let store = match VaultStore::open(Path::new(&vault_dir)) {
        Ok(s) => s,
        Err(e) => return err_json(e.to_string()),
    };
    let session = match store.unlock_with_device(&device_id, &priv_key) {
        Ok(s) => s,
        Err(e) => return err_json(e.to_string()),
    };
    match store.get_entry_jit(&session, CompartmentId::Daily, uuid) {
        Ok((meta, payload)) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let totp = payload
                .totp_secret
                .as_deref()
                .and_then(|s| generate_totp(s, now, 6, 30, TotpAlgorithm::Sha1).ok());
            ok_json(json!({
                "id": meta.id,
                "title": meta.title,
                "username": payload.username,
                "password": payload.password,
                "urls": payload.urls,
                "totp": totp
            }))
        }
        Err(e) => err_json(e.to_string()),
    }
}

#[no_mangle]
#[allow(unsafe_code, clippy::missing_safety_doc)]
pub unsafe extern "C" fn wire_pass_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = CString::from_raw(ptr);
    }
}
