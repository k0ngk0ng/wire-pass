use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;
use wire_pass_core::kdbx::{open_kdbx_file, save_kdbx4_atomic};
use wire_pass_core::kdbx_model::{
    guess_attachment_mime_and_preview, CompositeKey, KdbxBinary, KdbxDatabase, KdbxEntry,
    KdbxGroup, KdbxKdfParams,
};
use wire_pass_core::keyfile::{load_keyfile, write_keyfile_v2};
use wire_pass_core::passgen::{generate_passphrase, generate_password, PasswordOptions};
use wire_pass_core::totp::{generate_totp, TotpAlgorithm};
use zeroize::Zeroize;

struct UnlockedSession {
    db_path: PathBuf,
    composite: CompositeKey,
    db: KdbxDatabase,
    read_only: bool,
}

static SESSION: OnceLock<Mutex<Option<UnlockedSession>>> = OnceLock::new();

fn session_lock() -> Result<std::sync::MutexGuard<'static, Option<UnlockedSession>>, String> {
    SESSION
        .get_or_init(|| Mutex::new(None))
        .lock()
        .map_err(|_| "session mutex poisoned".to_string())
}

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

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn entry_reference(group_path: &str, title: &str) -> String {
    let short = group_path
        .split('/')
        .next_back()
        .filter(|s| !s.is_empty())
        .unwrap_or("");
    if short.is_empty() {
        format!("wp://{title}")
    } else {
        format!("wp://{short}/{title}")
    }
}

fn collect_groups(group: &KdbxGroup, recycle_id: Option<Uuid>, prefix: &str, out: &mut Vec<Value>) {
    for child in &group.groups {
        if recycle_id == Some(child.uuid) {
            continue;
        }
        let path = if prefix.is_empty() {
            child.name.clone()
        } else {
            format!("{prefix}/{}", child.name)
        };
        out.push(json!({
            "id": child.uuid.to_string(),
            "name": child.name,
            "path": path,
            "entry_count": child.entries.len()
        }));
        collect_groups(child, recycle_id, &path, out);
    }
}

fn entry_has_ssh_key(entry: &KdbxEntry, binaries: &BTreeMap<usize, KdbxBinary>) -> bool {
    if entry.ssh_private_key().is_some() {
        return true;
    }
    entry.binary_refs.values().any(|idx| {
        binaries.get(idx).is_some_and(|b| {
            std::str::from_utf8(&b.data).is_ok_and(|t| {
                let s = t.trim();
                s.contains("-----BEGIN ") && s.contains("PRIVATE KEY-----")
            })
        })
    })
}

fn entry_summary_json(
    entry: &KdbxEntry,
    binaries: &BTreeMap<usize, KdbxBinary>,
    group_path: &str,
    match_snippet: Option<String>,
) -> Value {
    let tags: Vec<String> = entry
        .tags
        .split([';', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let attachment_count = entry
        .binary_refs
        .keys()
        .filter(|name| !name.eq_ignore_ascii_case("KeeAgent.settings"))
        .count();
    let mut obj = json!({
        "id": entry.uuid.to_string(),
        "title": entry.title(),
        "username": entry.username(),
        "url": entry.url(),
        "urls": entry.all_urls(),
        "group": group_path,
        "reference": entry_reference(group_path, entry.title()),
        "tags": tags,
        "has_totp": entry.totp_secret().is_some(),
        "has_ssh_key": entry_has_ssh_key(entry, binaries),
        "attachment_count": attachment_count
    });
    if let Some(snippet) = match_snippet {
        obj["match_snippet"] = json!(snippet);
    }
    obj
}

fn list_entries_json(db: &KdbxDatabase) -> Vec<Value> {
    db.all_entries(false)
        .into_iter()
        .map(|(entry, _, group_path)| entry_summary_json(entry, &db.binaries, &group_path, None))
        .collect()
}

fn entry_attachments_json(entry: &KdbxEntry, binaries: &BTreeMap<usize, KdbxBinary>) -> Vec<Value> {
    entry
        .binary_refs
        .iter()
        .filter(|(name, _)| !name.eq_ignore_ascii_case("KeeAgent.settings"))
        .filter_map(|(name, idx)| {
            let bin = binaries.get(idx)?;
            let (mime, preview) = guess_attachment_mime_and_preview(name, &bin.data);
            Some(json!({
                "name": name,
                "size_bytes": bin.data.len(),
                "mime_type": mime,
                "preview_kind": preview
            }))
        })
        .collect()
}

fn entry_custom_fields_json(entry: &KdbxEntry) -> BTreeMap<String, String> {
    let reserved = [
        "Title",
        "UserName",
        "Password",
        "URL",
        "Notes",
        "otp",
        "TimeOtp-Secret-Base32",
        "WirePass.AI.AllowRun",
        "WirePass.AI.AllowProxy",
        "WirePass.AI.AllowedHosts",
        "WirePass.AI.InjectHeader",
        "WirePass.Security.RequireBio",
        "WirePass.SSH.PrivateKey",
    ];
    entry
        .strings
        .iter()
        .filter(|(k, _)| !reserved.contains(&k.as_str()) && !KdbxEntry::is_additional_url_key(k))
        .map(|(k, v)| (k.clone(), v.value.to_string()))
        .collect()
}

fn entry_detail_json(
    entry: &KdbxEntry,
    binaries: &BTreeMap<usize, KdbxBinary>,
    group_path: &str,
) -> Value {
    let now = now_unix_secs();
    let totp_secret = entry.totp_secret();
    let (totp, totp_remaining_secs) = match &totp_secret {
        Some(s) => match generate_totp(s, now, 6, 30, TotpAlgorithm::Sha1) {
            Ok(code) => (Some(code), Some(30 - (now % 30))),
            Err(_) => (None, None),
        },
        None => (None, None),
    };
    let tags: Vec<String> = entry
        .tags
        .split([';', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let attachments = entry_attachments_json(entry, binaries);
    let custom_fields = entry_custom_fields_json(entry);
    let history: Vec<Value> = entry
        .history
        .iter()
        .enumerate()
        .map(|(index, h)| {
            let h_tags: Vec<String> = h
                .tags
                .split([';', ','])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            json!({
                "index": index,
                "title": h.title(),
                "username": h.username(),
                "password": h.password(),
                "url": h.url(),
                "urls": h.all_urls(),
                "notes": h.notes(),
                "tags": h_tags,
                "totp_secret": h.totp_secret(),
                "ssh_private_key_present": entry_has_ssh_key(h, binaries),
                "custom_fields": entry_custom_fields_json(h),
                "attachments": entry_attachments_json(h, binaries),
                "updated_at": h.times.last_modification_time.to_rfc3339()
            })
        })
        .collect();
    json!({
        "id": entry.uuid.to_string(),
        "group": group_path,
        "reference": entry_reference(group_path, entry.title()),
        "title": entry.title(),
        "username": entry.username(),
        "password": entry.password(),
        "url": entry.url(),
        "urls": entry.all_urls(),
        "notes": entry.notes(),
        "tags": tags,
        "totp_secret": totp_secret,
        "totp": totp,
        "totp_remaining_secs": totp_remaining_secs,
        "ssh_private_key_present": entry_has_ssh_key(entry, binaries),
        "custom_fields": custom_fields,
        "attachments": attachments,
        "history": history,
        "history_count": entry.history.len(),
        "updated_at": entry.times.last_modification_time.to_rfc3339()
    })
}

fn session_snapshot_json(db: &KdbxDatabase, composite_b64: Option<String>) -> Value {
    let entries = list_entries_json(db);
    let mut groups = Vec::new();
    collect_groups(&db.root, db.active_recycle_bin(), "", &mut groups);
    let mut obj = json!({
        "db_name": db.meta.database_name,
        "entry_count": entries.len(),
        "groups": groups,
        "entries": entries
    });
    if let Some(key_b64) = composite_b64 {
        obj["composite_key_b64"] = json!(key_b64);
    }
    obj
}

#[derive(Debug, Deserialize)]
struct MobileEntryInput {
    id: Option<String>,
    group_id: Option<String>,
    group: Option<String>,
    title: String,
    username: Option<String>,
    password: Option<String>,
    url: Option<String>,
    #[serde(default)]
    urls: Option<Vec<String>>,
    notes: Option<String>,
    totp_secret: Option<String>,
    tags: Option<Vec<String>>,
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
    ok_json(json!(list_entries_json(&db)))
}

fn extract_url_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let rest = with_scheme.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = host_port
        .split(':')
        .next()
        .unwrap_or("")
        .trim_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

fn domains_match_loose(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    a.ends_with(&format!(".{b}")) || b.ends_with(&format!(".{a}"))
}

fn entry_matches_mobile_target(entry: &KdbxEntry, target: &str) -> bool {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return false;
    }
    if entry.matches_origin(trimmed) {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    let stripped_android = lower.strip_prefix("androidapp://").unwrap_or(&lower);
    let is_web_url = lower.starts_with("http://") || lower.starts_with("https://");

    if let Some(target_host) = extract_url_host(stripped_android) {
        for candidate in entry.all_urls() {
            if let Some(entry_host) = extract_url_host(&candidate) {
                if domains_match_loose(&entry_host, &target_host) {
                    return true;
                }
            }
        }
    }
    if !is_web_url && stripped_android.contains('.') {
        let stop_words = [
            "com", "org", "net", "io", "co", "app", "android", "mobile", "client", "www", "cn",
            "jp", "uk", "de", "gov", "edu",
        ];
        for candidate in entry.all_urls() {
            if let Some(entry_host) = extract_url_host(&candidate) {
                let entry_labels: Vec<&str> = entry_host.split('.').collect();
                for token in stripped_android.split('.') {
                    if token.len() < 3 || stop_words.contains(&token) {
                        continue;
                    }
                    if entry_labels.contains(&token) {
                        return true;
                    }
                }
            }
        }
    }

    if !is_web_url {
        for candidate in entry.all_urls() {
            if candidate.to_ascii_lowercase().contains(stripped_android) {
                return true;
            }
        }
    }
    false
}

fn autofill_match_json(entry: &KdbxEntry, group_path: &str) -> Value {
    let now = now_unix_secs();
    let totp_secret = entry.totp_secret();
    let has_totp = totp_secret.is_some();
    let totp = totp_secret
        .as_deref()
        .and_then(|s| generate_totp(s, now, 6, 30, TotpAlgorithm::Sha1).ok());
    json!({
        "id": entry.uuid.to_string(),
        "title": entry.title(),
        "username": entry.username(),
        "password": entry.password(),
        "url": entry.url(),
        "urls": entry.all_urls(),
        "group": group_path,
        "has_totp": has_totp,
        "totp": totp
    })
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
        .filter(|(entry, _, _)| entry_matches_mobile_target(entry, &origin))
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
    let uuid = match Uuid::parse_str(&entry_id_str) {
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
    ok_json(entry_detail_json(entry, &db.binaries, &group_path))
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_session_create_db(
    db_path: *const c_char,
    db_name: *const c_char,
    password: *const c_char,
    keyfile_path: *const c_char,
    fast_kdf: c_int,
) -> *mut c_char {
    let db_path = match read_c_str(db_path) {
        Ok(v) => PathBuf::from(v),
        Err(e) => return err_json(e),
    };
    let name = read_opt_c_str(db_name)
        .ok()
        .flatten()
        .unwrap_or_else(|| "WirePass".to_string());
    let pw = match read_opt_c_str(password) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let kf_path = match read_opt_c_str(keyfile_path) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let kf_bytes = match kf_path {
        Some(p) => {
            let path = Path::new(&p);
            if !path.exists() {
                if let Err(e) = write_keyfile_v2(path) {
                    return err_json(e.to_string());
                }
            }
            match load_keyfile(path) {
                Ok(b) => Some(b),
                Err(e) => return err_json(e.to_string()),
            }
        }
        None => None,
    };
    let composite = match CompositeKey::from_credentials(pw.as_deref(), kf_bytes.as_deref()) {
        Ok(c) => c,
        Err(e) => return err_json(e.to_string()),
    };
    let kdf = if fast_kdf != 0 {
        KdbxKdfParams::fast_for_tests()
    } else {
        KdbxKdfParams::standard()
    };
    let db = KdbxDatabase::new(&name, kdf);
    if let Err(e) = save_kdbx4_atomic(&db_path, &db, &composite, false) {
        return err_json(e.to_string());
    }
    let key_b64 = B64.encode(composite.as_bytes());
    let snap = session_snapshot_json(&db, Some(key_b64));
    let mut guard = match session_lock() {
        Ok(g) => g,
        Err(e) => return err_json(e),
    };
    *guard = Some(UnlockedSession {
        db_path,
        composite,
        db,
        read_only: false,
    });
    ok_json(snap)
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_session_open(
    db_path: *const c_char,
    password: *const c_char,
    keyfile_path: *const c_char,
) -> *mut c_char {
    let db_path = match read_c_str(db_path) {
        Ok(v) => PathBuf::from(v),
        Err(e) => return err_json(e),
    };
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
    let composite = match CompositeKey::from_credentials(pw.as_deref(), kf_bytes.as_deref()) {
        Ok(c) => c,
        Err(e) => return err_json(e.to_string()),
    };
    let (db, _) = match open_kdbx_file(&db_path, &composite) {
        Ok(pair) => pair,
        Err(e) => return err_json(e.to_string()),
    };
    let key_b64 = B64.encode(composite.as_bytes());
    let snap = session_snapshot_json(&db, Some(key_b64));
    let mut guard = match session_lock() {
        Ok(g) => g,
        Err(e) => return err_json(e),
    };
    *guard = Some(UnlockedSession {
        db_path,
        composite,
        db,
        read_only: false,
    });
    ok_json(snap)
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_session_open_with_key(
    db_path: *const c_char,
    composite_key_b64: *const c_char,
) -> *mut c_char {
    let db_path = match read_c_str(db_path) {
        Ok(v) => PathBuf::from(v),
        Err(e) => return err_json(e),
    };
    let key_b64 = match read_c_str(composite_key_b64) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let composite = match decode_composite_key(&key_b64) {
        Ok(c) => c,
        Err(e) => return err_json(e),
    };
    let (db, _) = match open_kdbx_file(&db_path, &composite) {
        Ok(pair) => pair,
        Err(e) => return err_json(e.to_string()),
    };
    let snap = session_snapshot_json(&db, None);
    let mut guard = match session_lock() {
        Ok(g) => g,
        Err(e) => return err_json(e),
    };
    *guard = Some(UnlockedSession {
        db_path,
        composite,
        db,
        read_only: false,
    });
    ok_json(snap)
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_session_list() -> *mut c_char {
    let guard = match session_lock() {
        Ok(g) => g,
        Err(e) => return err_json(e),
    };
    let Some(session) = guard.as_ref() else {
        return err_json("vault is locked");
    };
    ok_json(session_snapshot_json(&session.db, None))
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_session_browse(group_uuid: *const c_char) -> *mut c_char {
    let gid_opt = match read_opt_c_str(group_uuid) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let guard = match session_lock() {
        Ok(g) => g,
        Err(e) => return err_json(e),
    };
    let Some(session) = guard.as_ref() else {
        return err_json("vault is locked");
    };
    let (group, path, is_root) = match gid_opt {
        Some(id_str) => {
            let uuid = match Uuid::parse_str(&id_str) {
                Ok(u) => u,
                Err(_) => return err_json("invalid group uuid"),
            };
            let Some((g, p)) = session.db.root.find_group_with_path(uuid) else {
                return err_json("group not found");
            };
            (g, p, uuid == session.db.root.uuid)
        }
        None => (&session.db.root, session.db.root.name.clone(), true),
    };
    let recycle_id = session.db.active_recycle_bin();
    let folders: Vec<Value> = group
        .groups
        .iter()
        .filter(|child| {
            if recycle_id == Some(child.uuid) {
                return !child.entries.is_empty() || !child.groups.is_empty();
            }
            true
        })
        .map(|child| {
            let child_path = format!("{path}/{}", child.name);
            json!({
                "id": child.uuid.to_string(),
                "name": child.name,
                "path": child_path,
                "entry_count": child.entries.len(),
                "folder_count": child.groups.len(),
                "is_recycle_bin": recycle_id == Some(child.uuid)
            })
        })
        .collect();
    let entries: Vec<Value> = group
        .entries
        .iter()
        .map(|e| entry_summary_json(e, &session.db.binaries, &path, None))
        .collect();
    ok_json(json!({
        "group_id": group.uuid.to_string(),
        "name": if is_root { session.db.meta.database_name.clone() } else { group.name.clone() },
        "path": path,
        "is_root": is_root,
        "folders": folders,
        "entries": entries
    }))
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_session_search(query: *const c_char) -> *mut c_char {
    let q = match read_c_str(query) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let guard = match session_lock() {
        Ok(g) => g,
        Err(e) => return err_json(e),
    };
    let Some(session) = guard.as_ref() else {
        return err_json("vault is locked");
    };
    let trimmed = q.trim();
    if trimmed.is_empty() {
        return ok_json(json!([]));
    }
    let hits: Vec<Value> = session
        .db
        .all_entries(false)
        .into_iter()
        .filter(|(entry, _, group_path)| entry.matches_query(trimmed, group_path))
        .map(|(entry, _, group_path)| {
            let snippet = entry.search_snippet(trimmed);
            entry_summary_json(entry, &session.db.binaries, &group_path, snippet)
        })
        .collect();
    ok_json(json!(hits))
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_session_create_group(
    parent_uuid: *const c_char,
    name: *const c_char,
) -> *mut c_char {
    let pid_opt = match read_opt_c_str(parent_uuid) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let raw_name = match read_c_str(name) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let trimmed = raw_name.trim();
    if trimmed.is_empty() {
        return err_json("group name is required");
    }
    let mut guard = match session_lock() {
        Ok(g) => g,
        Err(e) => return err_json(e),
    };
    let Some(session) = guard.as_mut() else {
        return err_json("vault is locked");
    };
    if session.read_only {
        return err_json("数据库为只读模式");
    }
    let new_group = KdbxGroup::new(trimmed);
    let new_id = new_group.uuid;
    let parent = match pid_opt {
        Some(id_str) => {
            let pid = match Uuid::parse_str(&id_str) {
                Ok(u) => u,
                Err(_) => return err_json("invalid parent group uuid"),
            };
            let Some(p) = session.db.root.find_group_mut(pid) else {
                return err_json("parent group not found");
            };
            p
        }
        None => &mut session.db.root,
    };
    parent.groups.push(new_group);
    if let Err(e) = save_kdbx4_atomic(&session.db_path, &session.db, &session.composite, true) {
        return err_json(e.to_string());
    }
    ok_json(json!({
        "id": new_id.to_string(),
        "name": trimmed,
        "entry_count": 0,
        "folder_count": 0,
        "is_recycle_bin": false
    }))
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_session_get_entry(entry_uuid: *const c_char) -> *mut c_char {
    let id_str = match read_c_str(entry_uuid) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let uuid = match Uuid::parse_str(&id_str) {
        Ok(u) => u,
        Err(_) => return err_json("invalid entry uuid"),
    };
    let guard = match session_lock() {
        Ok(g) => g,
        Err(e) => return err_json(e),
    };
    let Some(session) = guard.as_ref() else {
        return err_json("vault is locked");
    };
    let Some((entry, _, group_path)) = session.db.root.find_entry(uuid) else {
        return err_json("entry not found");
    };
    ok_json(entry_detail_json(entry, &session.db.binaries, &group_path))
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_session_totp(entry_uuid: *const c_char) -> *mut c_char {
    let id_str = match read_c_str(entry_uuid) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let uuid = match Uuid::parse_str(&id_str) {
        Ok(u) => u,
        Err(_) => return err_json("invalid entry uuid"),
    };
    let guard = match session_lock() {
        Ok(g) => g,
        Err(e) => return err_json(e),
    };
    let Some(session) = guard.as_ref() else {
        return err_json("vault is locked");
    };
    let Some((entry, _, _)) = session.db.root.find_entry(uuid) else {
        return err_json("entry not found");
    };
    let Some(secret) = entry.totp_secret() else {
        return err_json("entry has no totp");
    };
    let now = now_unix_secs();
    match generate_totp(&secret, now, 6, 30, TotpAlgorithm::Sha1) {
        Ok(code) => ok_json(json!({
            "code": code,
            "remaining_secs": 30 - (now % 30)
        })),
        Err(e) => err_json(e.to_string()),
    }
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_session_find_by_origin(origin: *const c_char) -> *mut c_char {
    let origin = match read_c_str(origin) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let guard = match session_lock() {
        Ok(g) => g,
        Err(e) => return err_json(e),
    };
    let Some(session) = guard.as_ref() else {
        return err_json("vault is locked");
    };
    let matches: Vec<Value> = session
        .db
        .all_entries(false)
        .into_iter()
        .filter(|(entry, _, _)| entry_matches_mobile_target(entry, &origin))
        .map(|(entry, _, group_path)| autofill_match_json(entry, &group_path))
        .collect();
    ok_json(json!(matches))
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_session_save_entry(entry_json: *const c_char) -> *mut c_char {
    let raw = match read_c_str(entry_json) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let input: MobileEntryInput = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => return err_json(format!("invalid entry json: {e}")),
    };
    let title = input.title.trim();
    if title.is_empty() {
        return err_json("title is required");
    }
    let mut guard = match session_lock() {
        Ok(g) => g,
        Err(e) => return err_json(e),
    };
    let Some(session) = guard.as_mut() else {
        return err_json("vault is locked");
    };
    if session.read_only {
        return err_json("数据库为只读模式");
    }
    let target_uuid = match input.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(id_str) => {
            let uuid = match Uuid::parse_str(id_str) {
                Ok(u) => u,
                Err(_) => return err_json("invalid entry uuid"),
            };
            let max_hist = session.db.meta.history_max_items;
            let Some(entry) = session.db.root.find_entry_mut(uuid) else {
                return err_json("entry not found");
            };
            entry.push_history_snapshot(max_hist);
            entry.set_str("Title", title, false);
            if let Some(u) = &input.username {
                entry.set_str("UserName", u, false);
            }
            if let Some(p) = &input.password {
                entry.set_str("Password", p, true);
            }
            if let Some(urls) = &input.urls {
                entry.set_urls(urls);
            } else if let Some(url) = &input.url {
                entry.set_str("URL", url.trim(), false);
            }
            if let Some(notes) = &input.notes {
                entry.set_str("Notes", notes, false);
            }
            if let Some(totp) = &input.totp_secret {
                entry.set_totp_secret(Some(totp));
            }
            if let Some(tags) = &input.tags {
                entry.tags = tags.join(";");
            }
            entry.times.last_modification_time = Utc::now();
            uuid
        }
        None => {
            let explicit_gid = input
                .group_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|s| Uuid::parse_str(s).ok())
                .filter(|u| session.db.root.find_group(*u).is_some());
            let gid = match explicit_gid {
                Some(u) => u,
                None => {
                    let group_name = input
                        .group
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("日常网站");
                    session.db.ensure_group_by_name(group_name)
                }
            };
            let mut entry = KdbxEntry::new(title);
            if let Some(u) = &input.username {
                entry.set_str("UserName", u, false);
            }
            if let Some(p) = &input.password {
                entry.set_str("Password", p, true);
            }
            if let Some(urls) = &input.urls {
                entry.set_urls(urls);
            } else if let Some(url) = &input.url {
                entry.set_str("URL", url.trim(), false);
            }
            if let Some(notes) = &input.notes {
                entry.set_str("Notes", notes, false);
            }
            if let Some(totp) = &input.totp_secret {
                entry.set_totp_secret(Some(totp));
            }
            if let Some(tags) = &input.tags {
                entry.tags = tags.join(";");
            }
            let uuid = entry.uuid;
            if let Some(g) = session.db.root.find_group_mut(gid) {
                g.entries.push(entry);
            }
            uuid
        }
    };
    if let Err(e) = save_kdbx4_atomic(&session.db_path, &session.db, &session.composite, true) {
        return err_json(e.to_string());
    }
    let Some((entry, _, group_path)) = session.db.root.find_entry(target_uuid) else {
        return err_json("entry not found after save");
    };
    ok_json(entry_detail_json(entry, &session.db.binaries, &group_path))
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_session_delete_entry(
    entry_uuid: *const c_char,
    permanent: c_int,
) -> *mut c_char {
    let id_str = match read_c_str(entry_uuid) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let uuid = match Uuid::parse_str(&id_str) {
        Ok(u) => u,
        Err(_) => return err_json("invalid entry uuid"),
    };
    let mut guard = match session_lock() {
        Ok(g) => g,
        Err(e) => return err_json(e),
    };
    let Some(session) = guard.as_mut() else {
        return err_json("vault is locked");
    };
    if session.read_only {
        return err_json("数据库为只读模式");
    }
    if let Err(e) = session.db.delete_entry(uuid, permanent != 0) {
        return err_json(e.to_string());
    }
    if let Err(e) = save_kdbx4_atomic(&session.db_path, &session.db, &session.composite, true) {
        return err_json(e.to_string());
    }
    ok_json(json!({ "deleted": true }))
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_session_sync(
    target_json: *const c_char,
    last_etag: *const c_char,
) -> *mut c_char {
    #[cfg(feature = "sync")]
    {
        let raw_target = match read_c_str(target_json) {
            Ok(v) => v,
            Err(e) => return err_json(e),
        };
        let etag = match read_opt_c_str(last_etag) {
            Ok(v) => v,
            Err(e) => return err_json(e),
        };
        let target: wire_pass_sync::SyncTarget = match serde_json::from_str(&raw_target) {
            Ok(t) => t,
            Err(e) => return err_json(format!("invalid sync target: {e}")),
        };
        let (db_path, composite) = {
            let guard = match session_lock() {
                Ok(g) => g,
                Err(e) => return err_json(e),
            };
            let Some(session) = guard.as_ref() else {
                return err_json("vault is locked");
            };
            if session.read_only {
                return err_json("数据库为只读模式");
            }
            (session.db_path.clone(), session.composite.clone())
        };
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(r) => r,
            Err(e) => return err_json(e.to_string()),
        };
        let result = match rt.block_on(wire_pass_sync::sync_database_with_remote(
            &db_path,
            &target,
            &composite,
            etag.as_deref(),
            true,
        )) {
            Ok(r) => r,
            Err(e) => return err_json(e.to_string()),
        };
        if matches!(
            result.action,
            wire_pass_sync::SyncAction::Merged | wire_pass_sync::SyncAction::Downloaded
        ) {
            if let Ok((db, _)) = open_kdbx_file(&db_path, &composite) {
                if let Ok(mut guard) = session_lock() {
                    if let Some(session) = guard.as_mut() {
                        session.db = db;
                    }
                }
            }
        }
        match serde_json::to_value(result) {
            Ok(v) => ok_json(v),
            Err(e) => err_json(e.to_string()),
        }
    }
    #[cfg(not(feature = "sync"))]
    {
        let _ = (target_json, last_etag);
        err_json("offline build disables direct network sync")
    }
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_session_open_remote(
    db_path: *const c_char,
    target_json: *const c_char,
    password: *const c_char,
    keyfile_path: *const c_char,
) -> *mut c_char {
    #[cfg(feature = "sync")]
    {
        let db_path = match read_c_str(db_path) {
            Ok(v) => PathBuf::from(v),
            Err(e) => return err_json(e),
        };
        let raw_target = match read_c_str(target_json) {
            Ok(v) => v,
            Err(e) => return err_json(e),
        };
        let pw = match read_opt_c_str(password) {
            Ok(v) => v,
            Err(e) => return err_json(e),
        };
        let kf_path = match read_opt_c_str(keyfile_path) {
            Ok(v) => v,
            Err(e) => return err_json(e),
        };
        let target: wire_pass_sync::SyncTarget = match serde_json::from_str(&raw_target) {
            Ok(t) => t,
            Err(e) => return err_json(format!("invalid sync target: {e}")),
        };
        let kf_bytes = match kf_path {
            Some(p) => match load_keyfile(Path::new(&p)) {
                Ok(b) => Some(b),
                Err(e) => return err_json(e.to_string()),
            },
            None => None,
        };
        let composite = match CompositeKey::from_credentials(pw.as_deref(), kf_bytes.as_deref()) {
            Ok(c) => c,
            Err(e) => return err_json(e.to_string()),
        };
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(r) => r,
            Err(e) => return err_json(e.to_string()),
        };
        if let Err(e) = rt.block_on(wire_pass_sync::sync_database_with_remote(
            &db_path, &target, &composite, None, true,
        )) {
            if !db_path.exists() {
                return err_json(e.to_string());
            }
        }
        let (db, _) = match open_kdbx_file(&db_path, &composite) {
            Ok(pair) => pair,
            Err(e) => return err_json(e.to_string()),
        };
        let key_b64 = B64.encode(composite.as_bytes());
        let snap = session_snapshot_json(&db, Some(key_b64));
        let mut guard = match session_lock() {
            Ok(g) => g,
            Err(e) => return err_json(e),
        };
        *guard = Some(UnlockedSession {
            db_path,
            composite,
            db,
            read_only: false,
        });
        ok_json(snap)
    }
    #[cfg(not(feature = "sync"))]
    {
        let _ = (db_path, target_json, password, keyfile_path);
        err_json("offline build disables direct network sync")
    }
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_sync_test(target_json: *const c_char) -> *mut c_char {
    #[cfg(feature = "sync")]
    {
        let raw_target = match read_c_str(target_json) {
            Ok(v) => v,
            Err(e) => return err_json(e),
        };
        let target: wire_pass_sync::SyncTarget = match serde_json::from_str(&raw_target) {
            Ok(t) => t,
            Err(e) => return err_json(format!("invalid sync target: {e}")),
        };
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(r) => r,
            Err(e) => return err_json(e.to_string()),
        };
        match rt.block_on(wire_pass_sync::test_sync_connection(&target)) {
            Ok(probe) => match serde_json::to_value(probe) {
                Ok(v) => ok_json(v),
                Err(e) => err_json(e.to_string()),
            },
            Err(e) => err_json(e.to_string()),
        }
    }
    #[cfg(not(feature = "sync"))]
    {
        let _ = target_json;
        err_json("offline build disables direct network sync")
    }
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_session_set_read_only(read_only: c_int) -> *mut c_char {
    let mut guard = match session_lock() {
        Ok(g) => g,
        Err(e) => return err_json(e),
    };
    let Some(session) = guard.as_mut() else {
        return err_json("vault is locked");
    };
    session.read_only = read_only != 0;
    ok_json(json!({ "read_only": session.read_only }))
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_session_lock() -> *mut c_char {
    let mut guard = match session_lock() {
        Ok(g) => g,
        Err(e) => return err_json(e),
    };
    *guard = None;
    ok_json(json!({ "locked": true }))
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_session_get_attachment(
    entry_uuid: *const c_char,
    name: *const c_char,
) -> *mut c_char {
    let id_str = match read_c_str(entry_uuid) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let att_name = match read_c_str(name) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let uuid = match Uuid::parse_str(&id_str) {
        Ok(u) => u,
        Err(_) => return err_json("invalid entry uuid"),
    };
    let guard = match session_lock() {
        Ok(g) => g,
        Err(e) => return err_json(e),
    };
    let Some(session) = guard.as_ref() else {
        return err_json("vault is locked");
    };
    let Some(bin) = session.db.get_entry_attachment(uuid, &att_name) else {
        return err_json("attachment not found");
    };
    let (mime, preview) = guess_attachment_mime_and_preview(&att_name, &bin.data);
    ok_json(json!({
        "name": att_name,
        "size_bytes": bin.data.len(),
        "mime_type": mime,
        "preview_kind": preview,
        "data_b64": B64.encode(&bin.data)
    }))
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_session_put_attachment(
    entry_uuid: *const c_char,
    name: *const c_char,
    data_b64: *const c_char,
) -> *mut c_char {
    let id_str = match read_c_str(entry_uuid) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let att_name = match read_c_str(name) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let raw_b64 = match read_c_str(data_b64) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let uuid = match Uuid::parse_str(&id_str) {
        Ok(u) => u,
        Err(_) => return err_json("invalid entry uuid"),
    };
    let bytes = match B64.decode(raw_b64.trim()) {
        Ok(b) => b,
        Err(e) => return err_json(format!("invalid base64: {e}")),
    };
    let mut guard = match session_lock() {
        Ok(g) => g,
        Err(e) => return err_json(e),
    };
    let Some(session) = guard.as_mut() else {
        return err_json("vault is locked");
    };
    if session.read_only {
        return err_json("数据库为只读模式");
    }
    if !session.db.set_entry_attachment(uuid, att_name, bytes) {
        return err_json("entry not found");
    }
    if let Err(e) = save_kdbx4_atomic(&session.db_path, &session.db, &session.composite, true) {
        return err_json(e.to_string());
    }
    let Some((entry, _, group_path)) = session.db.root.find_entry(uuid) else {
        return err_json("entry not found after save");
    };
    ok_json(entry_detail_json(entry, &session.db.binaries, &group_path))
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_session_delete_attachment(
    entry_uuid: *const c_char,
    name: *const c_char,
) -> *mut c_char {
    let id_str = match read_c_str(entry_uuid) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let att_name = match read_c_str(name) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let uuid = match Uuid::parse_str(&id_str) {
        Ok(u) => u,
        Err(_) => return err_json("invalid entry uuid"),
    };
    let mut guard = match session_lock() {
        Ok(g) => g,
        Err(e) => return err_json(e),
    };
    let Some(session) = guard.as_mut() else {
        return err_json("vault is locked");
    };
    if session.read_only {
        return err_json("数据库为只读模式");
    }
    if !session.db.remove_entry_attachment(uuid, &att_name) {
        return err_json("attachment not found");
    }
    if let Err(e) = save_kdbx4_atomic(&session.db_path, &session.db, &session.composite, true) {
        return err_json(e.to_string());
    }
    let Some((entry, _, group_path)) = session.db.root.find_entry(uuid) else {
        return err_json("entry not found after save");
    };
    ok_json(entry_detail_json(entry, &session.db.binaries, &group_path))
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_session_get_history_attachment(
    entry_uuid: *const c_char,
    history_index: usize,
    name: *const c_char,
) -> *mut c_char {
    let id_str = match read_c_str(entry_uuid) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let att_name = match read_c_str(name) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let uuid = match Uuid::parse_str(&id_str) {
        Ok(u) => u,
        Err(_) => return err_json("invalid entry uuid"),
    };
    let guard = match session_lock() {
        Ok(g) => g,
        Err(e) => return err_json(e),
    };
    let Some(session) = guard.as_ref() else {
        return err_json("vault is locked");
    };
    let Some(bin) = session
        .db
        .get_entry_history_attachment(uuid, history_index, &att_name)
    else {
        return err_json("history attachment not found");
    };
    let (mime, preview) = guess_attachment_mime_and_preview(&att_name, &bin.data);
    ok_json(json!({
        "name": att_name,
        "size_bytes": bin.data.len(),
        "mime_type": mime,
        "preview_kind": preview,
        "data_b64": B64.encode(&bin.data)
    }))
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_session_restore_history(
    entry_uuid: *const c_char,
    history_index: usize,
) -> *mut c_char {
    let id_str = match read_c_str(entry_uuid) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let uuid = match Uuid::parse_str(&id_str) {
        Ok(u) => u,
        Err(_) => return err_json("invalid entry uuid"),
    };
    let mut guard = match session_lock() {
        Ok(g) => g,
        Err(e) => return err_json(e),
    };
    let Some(session) = guard.as_mut() else {
        return err_json("vault is locked");
    };
    if session.read_only {
        return err_json("数据库为只读模式");
    }
    if !session.db.restore_entry_history(uuid, history_index) {
        return err_json("history snapshot not found");
    }
    if let Err(e) = save_kdbx4_atomic(&session.db_path, &session.db, &session.composite, true) {
        return err_json(e.to_string());
    }
    let Some((entry, _, group_path)) = session.db.root.find_entry(uuid) else {
        return err_json("entry not found after restore");
    };
    ok_json(entry_detail_json(entry, &session.db.binaries, &group_path))
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_session_delete_history(
    entry_uuid: *const c_char,
    history_index: usize,
) -> *mut c_char {
    let id_str = match read_c_str(entry_uuid) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let uuid = match Uuid::parse_str(&id_str) {
        Ok(u) => u,
        Err(_) => return err_json("invalid entry uuid"),
    };
    let mut guard = match session_lock() {
        Ok(g) => g,
        Err(e) => return err_json(e),
    };
    let Some(session) = guard.as_mut() else {
        return err_json("vault is locked");
    };
    if session.read_only {
        return err_json("数据库为只读模式");
    }
    if !session.db.delete_entry_history(uuid, history_index) {
        return err_json("history snapshot not found");
    }
    if let Err(e) = save_kdbx4_atomic(&session.db_path, &session.db, &session.composite, true) {
        return err_json(e.to_string());
    }
    let Some((entry, _, group_path)) = session.db.root.find_entry(uuid) else {
        return err_json("entry not found after delete");
    };
    ok_json(entry_detail_json(entry, &session.db.binaries, &group_path))
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_generate_password(
    length: c_int,
    include_symbols: c_int,
    passphrase: c_int,
    words: c_int,
) -> *mut c_char {
    if passphrase != 0 {
        if words <= 0 {
            return err_json("words must be positive");
        }
        return match generate_passphrase(words as usize, "-") {
            Ok(v) => ok_json(json!({ "value": v })),
            Err(e) => err_json(e.to_string()),
        };
    }
    if length <= 0 {
        return err_json("length must be positive");
    }
    let opts = PasswordOptions {
        length: length as usize,
        symbols: include_symbols != 0,
        ..PasswordOptions::default()
    };
    match generate_password(&opts) {
        Ok(v) => ok_json(json!({ "value": v })),
        Err(e) => err_json(e.to_string()),
    }
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn wire_pass_ed25519_generate() -> *mut c_char {
    use ed25519_dalek::SigningKey;
    use rand::RngCore;
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    let key = SigningKey::from_bytes(&seed);
    let pub_b64 = B64.encode(key.verifying_key().to_bytes());
    let seed_b64 = B64.encode(seed);
    seed.zeroize();
    ok_json(json!({ "seed_b64": seed_b64, "pub_b64": pub_b64 }))
}

#[no_mangle]
#[allow(unsafe_code, clippy::missing_safety_doc)]
pub unsafe extern "C" fn wire_pass_ed25519_sign(
    seed_b64: *const c_char,
    message: *const c_char,
) -> *mut c_char {
    use ed25519_dalek::{Signer, SigningKey};
    let seed_str = match read_c_str(seed_b64) {
        Ok(s) => s,
        Err(e) => return err_json(e),
    };
    let msg_str = match read_c_str(message) {
        Ok(s) => s,
        Err(e) => return err_json(e),
    };
    let Ok(mut raw) = B64.decode(seed_str.trim()) else {
        return err_json("invalid seed base64");
    };
    if raw.len() != 32 {
        raw.zeroize();
        return err_json("seed must be 32 bytes");
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    raw.zeroize();
    let key = SigningKey::from_bytes(&arr);
    arr.zeroize();
    let sig = key.sign(msg_str.as_bytes());
    ok_json(json!({ "signature_b64": B64.encode(sig.to_bytes()) }))
}

#[no_mangle]
#[allow(unsafe_code, clippy::missing_safety_doc)]
pub unsafe extern "C" fn wire_pass_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        let len = unsafe { CStr::from_ptr(ptr) }.to_bytes().len();
        if len > 0 {
            let slice = unsafe { std::slice::from_raw_parts_mut(ptr.cast::<u8>(), len) };
            slice.zeroize();
        }
        let _ = unsafe { CString::from_raw(ptr) };
    }
}
