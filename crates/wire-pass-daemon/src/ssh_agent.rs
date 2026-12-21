use crate::error::DaemonError;
use crate::state::DaemonCore;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use wire_pass_core::kdbx_model::{KdbxBinary, KdbxEntry};
use zeroize::Zeroizing;

pub const KEEAGENT_SETTINGS_ATTACHMENT: &str = "KeeAgent.settings";

pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
pub const SSH_AGENTC_REMOVE_IDENTITY: u8 = 18;

const OPENSSH_KEY_MAGIC: &[u8] = b"openssh-key-v1\0";

pub struct ExtractedSshKey {
    pub label: String,
    pub pem_bytes: Zeroizing<Vec<u8>>,
    pub passphrase: Zeroizing<String>,
    pub confirm: bool,
    pub ed25519_key: Option<SigningKey>,
}

fn write_ssh_string(buf: &mut Vec<u8>, data: &[u8]) {
    let len = data.len() as u32;
    buf.extend_from_slice(&(len.to_be_bytes()));
    buf.extend_from_slice(data);
}

fn read_ssh_string<'a>(input: &'a [u8], pos: &mut usize) -> Result<&'a [u8], DaemonError> {
    let len_slice: [u8; 4] = input
        .get(*pos..*pos + 4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| DaemonError::ExecFailed("truncated ssh string length".to_string()))?;
    let len = u32::from_be_bytes(len_slice) as usize;
    *pos += 4;
    let data = input
        .get(*pos..*pos + len)
        .ok_or_else(|| DaemonError::ExecFailed("truncated ssh string body".to_string()))?;
    *pos += len;
    Ok(data)
}

fn read_u32_be(input: &[u8], pos: &mut usize) -> Option<u32> {
    let bytes: [u8; 4] = input.get(*pos..*pos + 4)?.try_into().ok()?;
    *pos += 4;
    Some(u32::from_be_bytes(bytes))
}

pub fn openssh_ed25519_public_blob(verifying_key: &VerifyingKey) -> Vec<u8> {
    let mut blob = Vec::with_capacity(4 + 11 + 4 + 32);
    write_ssh_string(&mut blob, b"ssh-ed25519");
    write_ssh_string(&mut blob, verifying_key.as_bytes());
    blob
}

pub fn encode_openssh_ed25519_pem(key: &SigningKey, comment: &str) -> String {
    let pub_bytes = key.verifying_key().to_bytes();
    let pub_blob = openssh_ed25519_public_blob(&key.verifying_key());

    let mut priv_block = Zeroizing::new(Vec::new());
    let check_int: u32 = 0x5750_4B45;
    priv_block.extend_from_slice(&check_int.to_be_bytes());
    priv_block.extend_from_slice(&check_int.to_be_bytes());
    write_ssh_string(&mut priv_block, b"ssh-ed25519");
    write_ssh_string(&mut priv_block, &pub_bytes);
    let mut priv64 = Zeroizing::new([0u8; 64]);
    priv64[0..32].copy_from_slice(&key.to_bytes());
    priv64[32..64].copy_from_slice(&pub_bytes);
    write_ssh_string(&mut priv_block, &priv64[..]);
    write_ssh_string(&mut priv_block, comment.as_bytes());
    let mut pad = 1u8;
    while priv_block.len() % 8 != 0 {
        priv_block.push(pad);
        pad = pad.wrapping_add(1);
    }

    let mut raw = Zeroizing::new(Vec::new());
    raw.extend_from_slice(OPENSSH_KEY_MAGIC);
    write_ssh_string(&mut raw, b"none");
    write_ssh_string(&mut raw, b"none");
    write_ssh_string(&mut raw, b"");
    raw.extend_from_slice(&1u32.to_be_bytes());
    write_ssh_string(&mut raw, &pub_blob);
    write_ssh_string(&mut raw, &priv_block);

    let b64 = Zeroizing::new(B64.encode(&raw[..]));
    let mut pem = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(70) {
        pem.push_str(&String::from_utf8_lossy(chunk));
        pem.push('\n');
    }
    pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");
    pem
}

pub fn parse_openssh_ed25519_pem(pem_bytes: &[u8]) -> Option<SigningKey> {
    let text = std::str::from_utf8(pem_bytes).ok()?;
    let begin = "-----BEGIN OPENSSH PRIVATE KEY-----";
    let end = "-----END OPENSSH PRIVATE KEY-----";
    let start_idx = text.find(begin)? + begin.len();
    let end_idx = text[start_idx..].find(end)? + start_idx;
    let compact: String = text[start_idx..end_idx]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let raw = Zeroizing::new(B64.decode(compact.as_bytes()).ok()?);
    if !raw.starts_with(OPENSSH_KEY_MAGIC) {
        return None;
    }
    let mut pos = OPENSSH_KEY_MAGIC.len();
    let cipher = read_ssh_string(&raw, &mut pos).ok()?;
    let kdf = read_ssh_string(&raw, &mut pos).ok()?;
    let _kdf_opts = read_ssh_string(&raw, &mut pos).ok()?;
    if cipher != b"none" || kdf != b"none" {
        return None;
    }
    let num_keys = read_u32_be(&raw, &mut pos)?;
    if num_keys == 0 {
        return None;
    }
    for _ in 0..num_keys {
        let _ = read_ssh_string(&raw, &mut pos).ok()?;
    }
    let priv_blob = read_ssh_string(&raw, &mut pos).ok()?;
    let mut p = 0usize;
    let check1 = read_u32_be(priv_blob, &mut p)?;
    let check2 = read_u32_be(priv_blob, &mut p)?;
    if check1 != check2 {
        return None;
    }
    let key_type = read_ssh_string(priv_blob, &mut p).ok()?;
    if key_type != b"ssh-ed25519" {
        return None;
    }
    let _pub_bytes = read_ssh_string(priv_blob, &mut p).ok()?;
    let priv_bytes = read_ssh_string(priv_blob, &mut p).ok()?;
    if priv_bytes.len() < 32 {
        return None;
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&priv_bytes[0..32]);
    Some(SigningKey::from_bytes(&seed))
}

fn looks_like_pem_private_key(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let trimmed = text.trim();
    trimmed.contains("-----BEGIN ") && trimmed.contains("PRIVATE KEY-----")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntrySshPolicy {
    pub allowed: bool,
    pub add_on_open: bool,
    pub remove_on_close: bool,
    pub confirm: bool,
    pub attachment_name: Option<String>,
}

pub fn parse_entry_ssh_policy(
    entry: &KdbxEntry,
    binaries: &BTreeMap<usize, KdbxBinary>,
) -> EntrySshPolicy {
    let attachment_xml = entry
        .binary_refs
        .get(KEEAGENT_SETTINGS_ATTACHMENT)
        .and_then(|idx| binaries.get(idx))
        .and_then(|b| std::str::from_utf8(&b.data).ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let custom_kpxc = entry
        .custom_data
        .get("KPXC_SSH_AGENT_SETTINGS")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let custom_keeagent = entry
        .custom_data
        .get("KeeAgent.Settings")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());

    let has_explicit_config =
        attachment_xml.is_some() || custom_kpxc.is_some() || custom_keeagent.is_some();
    let has_direct_field = entry.ssh_private_key().is_some();

    let mut policy = EntrySshPolicy {
        allowed: !has_explicit_config && has_direct_field,
        add_on_open: !has_explicit_config && has_direct_field,
        remove_on_close: true,
        confirm: entry.ai_policy().require_biometric,
        attachment_name: None,
    };

    if let Some(raw) = custom_kpxc {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) {
            if let Some(v) = val
                .get("AllowUseOfSshKey")
                .or_else(|| val.get("allowUseOfSshKey"))
                .and_then(|v| v.as_bool())
            {
                policy.allowed = v;
            }
            if let Some(v) = val
                .get("AddAtDatabaseOpen")
                .or_else(|| val.get("addAtDatabaseOpen"))
                .and_then(|v| v.as_bool())
            {
                policy.add_on_open = v;
            }
            if let Some(v) = val
                .get("RemoveAtDatabaseClose")
                .or_else(|| val.get("removeAtDatabaseClose"))
                .and_then(|v| v.as_bool())
            {
                policy.remove_on_close = v;
            }
            if let Some(v) = val
                .get("UseConfirmConstraintWhenAdding")
                .or_else(|| val.get("Confirm"))
                .or_else(|| val.get("confirm"))
                .and_then(|v| v.as_bool())
            {
                policy.confirm = policy.confirm || v;
            }
            if let Some(name) = val
                .get("AttachmentName")
                .or_else(|| val.get("attachmentName"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                policy.attachment_name = Some(name.to_string());
            }
        } else {
            apply_xml_ssh_flags(raw, &mut policy);
        }
    }
    if let Some(raw) = custom_keeagent {
        apply_xml_ssh_flags(raw, &mut policy);
    }
    if let Some(raw) = attachment_xml {
        apply_xml_ssh_flags(raw, &mut policy);
    }
    policy
}

fn xml_escape_text(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn serialize_keeagent_settings_xml(policy: &EntrySshPolicy) -> Vec<u8> {
    let att_tag = match policy
        .attachment_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(name) => format!("<AttachmentName>{}</AttachmentName>", xml_escape_text(name)),
        None => "<AttachmentName/>".to_string(),
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<EntrySettings xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\n  <AllowUseOfSshKey>{}</AllowUseOfSshKey>\n  <AddAtDatabaseOpen>{}</AddAtDatabaseOpen>\n  <RemoveAtDatabaseClose>{}</RemoveAtDatabaseClose>\n  <UseConfirmConstraintWhenAdding>{}</UseConfirmConstraintWhenAdding>\n  <UseLifetimeConstraintWhenAdding>false</UseLifetimeConstraintWhenAdding>\n  <LifetimeConstraintDuration>0</LifetimeConstraintDuration>\n  <Location>\n    <SelectedType>attachment</SelectedType>\n    {att_tag}\n    <SaveAttachmentToTempFile>false</SaveAttachmentToTempFile>\n    <FileName/>\n  </Location>\n</EntrySettings>\n",
        if policy.allowed { "true" } else { "false" },
        if policy.add_on_open { "true" } else { "false" },
        if policy.remove_on_close { "true" } else { "false" },
        if policy.confirm { "true" } else { "false" }
    )
    .into_bytes()
}

fn xml_tag_value<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim())
}

fn apply_xml_ssh_flags(xml: &str, policy: &mut EntrySshPolicy) {
    if let Some(v) = xml_tag_value(xml, "AllowUseOfSshKey") {
        policy.allowed = v.eq_ignore_ascii_case("true");
    }
    if let Some(v) = xml_tag_value(xml, "AddAtDatabaseOpen") {
        policy.add_on_open = v.eq_ignore_ascii_case("true");
    }
    if let Some(v) = xml_tag_value(xml, "RemoveAtDatabaseClose") {
        policy.remove_on_close = !v.eq_ignore_ascii_case("false");
    }
    if let Some(v) = xml_tag_value(xml, "UseConfirmConstraintWhenAdding") {
        policy.confirm = policy.confirm || v.eq_ignore_ascii_case("true");
    }
    if let Some(name) = xml_tag_value(xml, "AttachmentName") {
        if !name.is_empty() {
            policy.attachment_name = Some(name.to_string());
        }
    }
}

pub fn entry_ssh_candidate_attachments(
    entry: &KdbxEntry,
    binaries: &BTreeMap<usize, KdbxBinary>,
) -> Vec<String> {
    entry
        .binary_refs
        .iter()
        .filter(|(name, idx)| {
            !name.eq_ignore_ascii_case(KEEAGENT_SETTINGS_ATTACHMENT)
                && binaries
                    .get(idx)
                    .is_some_and(|b| looks_like_pem_private_key(&b.data))
        })
        .map(|(name, _)| name.clone())
        .collect()
}

pub fn entry_has_ssh_key(entry: &KdbxEntry, binaries: &BTreeMap<usize, KdbxBinary>) -> bool {
    if entry.ssh_private_key().is_some() {
        return true;
    }
    !entry_ssh_candidate_attachments(entry, binaries).is_empty()
}

pub fn extract_entry_ssh_keys(
    entry: &KdbxEntry,
    binaries: &BTreeMap<usize, KdbxBinary>,
) -> Vec<ExtractedSshKey> {
    let policy = parse_entry_ssh_policy(entry, binaries);
    if !policy.allowed || !policy.add_on_open {
        return Vec::new();
    }
    extract_entry_ssh_keys_with_policy(entry, binaries, &policy)
}

pub fn extract_entry_ssh_keys_for_load(
    entry: &KdbxEntry,
    binaries: &BTreeMap<usize, KdbxBinary>,
) -> Vec<ExtractedSshKey> {
    let policy = parse_entry_ssh_policy(entry, binaries);
    extract_entry_ssh_keys_with_policy(entry, binaries, &policy)
}

fn extract_entry_ssh_keys_with_policy(
    entry: &KdbxEntry,
    binaries: &BTreeMap<usize, KdbxBinary>,
    policy: &EntrySshPolicy,
) -> Vec<ExtractedSshKey> {
    let mut out = Vec::new();
    let label = entry.title().to_string();
    let passphrase = Zeroizing::new(entry.password().to_string());

    if let Some(raw) = entry.ssh_private_key() {
        if looks_like_pem_private_key(raw.as_bytes()) {
            let mut bytes = raw.as_bytes().to_vec();
            if !bytes.ends_with(b"\n") {
                bytes.push(b'\n');
            }
            let ed = parse_openssh_ed25519_pem(&bytes);
            out.push(ExtractedSshKey {
                label: label.clone(),
                pem_bytes: Zeroizing::new(bytes),
                passphrase: passphrase.clone(),
                confirm: policy.confirm,
                ed25519_key: ed,
            });
        } else if let Ok(sk) = signing_key_from_seed_str(raw) {
            let pem = encode_openssh_ed25519_pem(&sk, &label);
            out.push(ExtractedSshKey {
                label: label.clone(),
                pem_bytes: Zeroizing::new(pem.into_bytes()),
                passphrase: Zeroizing::new(String::new()),
                confirm: policy.confirm,
                ed25519_key: Some(sk),
            });
        }
    }

    for (att_name, bin_idx) in &entry.binary_refs {
        if att_name.eq_ignore_ascii_case(KEEAGENT_SETTINGS_ATTACHMENT) {
            continue;
        }
        if let Some(expected) = &policy.attachment_name {
            if att_name != expected {
                continue;
            }
        }
        let Some(bin) = binaries.get(bin_idx) else {
            continue;
        };
        if !looks_like_pem_private_key(&bin.data) {
            continue;
        }
        let mut bytes = bin.data.to_vec();
        if !bytes.ends_with(b"\n") {
            bytes.push(b'\n');
        }
        let ed = parse_openssh_ed25519_pem(&bytes);
        out.push(ExtractedSshKey {
            label: if label.is_empty() {
                att_name.clone()
            } else {
                label.clone()
            },
            pem_bytes: Zeroizing::new(bytes),
            passphrase: passphrase.clone(),
            confirm: policy.confirm,
            ed25519_key: ed,
        });
    }

    out
}

pub fn build_identities_request() -> Vec<u8> {
    vec![SSH_AGENTC_REQUEST_IDENTITIES]
}

pub fn build_sign_request(key_blob: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = vec![SSH_AGENTC_SIGN_REQUEST];
    write_ssh_string(&mut out, key_blob);
    write_ssh_string(&mut out, data);
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

pub fn parse_identities_answer(msg: &[u8]) -> Result<Vec<(Vec<u8>, String)>, DaemonError> {
    if msg.first().copied() != Some(SSH_AGENT_IDENTITIES_ANSWER) || msg.len() < 5 {
        return Err(DaemonError::ExecFailed(
            "invalid identities answer".to_string(),
        ));
    }
    let count = u32::from_be_bytes([msg[1], msg[2], msg[3], msg[4]]) as usize;
    let mut pos = 5usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let blob = read_ssh_string(msg, &mut pos)?.to_vec();
        let comment_bytes = read_ssh_string(msg, &mut pos)?;
        let comment = String::from_utf8_lossy(comment_bytes).into_owned();
        out.push((blob, comment));
    }
    Ok(out)
}

pub fn parse_sign_response(msg: &[u8]) -> Result<Vec<u8>, DaemonError> {
    if msg.first().copied() != Some(SSH_AGENT_SIGN_RESPONSE) {
        return Err(DaemonError::ExecFailed("ssh sign failed".to_string()));
    }
    let mut pos = 1usize;
    let sig_blob = read_ssh_string(msg, &mut pos)?;
    let mut inner_pos = 0usize;
    let algo = read_ssh_string(sig_blob, &mut inner_pos)?;
    if algo != b"ssh-ed25519" {
        return Err(DaemonError::ExecFailed(
            "unexpected ssh signature algorithm".to_string(),
        ));
    }
    Ok(read_ssh_string(sig_blob, &mut inner_pos)?.to_vec())
}

pub fn handle_ssh_agent_message(
    daemon: &mut DaemonCore,
    msg: &[u8],
) -> Result<Vec<u8>, DaemonError> {
    let Some(&msg_type) = msg.first() else {
        return Ok(vec![SSH_AGENT_FAILURE]);
    };
    match msg_type {
        SSH_AGENTC_REQUEST_IDENTITIES => {
            let keys = match daemon.list_ssh_identities() {
                Ok(k) => k,
                Err(DaemonError::VaultLocked) => Vec::new(),
                Err(_) => return Ok(vec![SSH_AGENT_FAILURE]),
            };
            let mut reply = vec![SSH_AGENT_IDENTITIES_ANSWER];
            reply.extend_from_slice(&(keys.len() as u32).to_be_bytes());
            for (verifying, label) in keys {
                let blob = openssh_ed25519_public_blob(&verifying);
                write_ssh_string(&mut reply, &blob);
                write_ssh_string(&mut reply, label.as_bytes());
            }
            Ok(reply)
        }
        SSH_AGENTC_SIGN_REQUEST => {
            let mut pos = 1usize;
            let key_blob = read_ssh_string(msg, &mut pos)?;
            let data_to_sign = read_ssh_string(msg, &mut pos)?;
            let Ok(sig_bytes) = daemon.sign_ssh_challenge(key_blob, data_to_sign) else {
                return Ok(vec![SSH_AGENT_FAILURE]);
            };
            let mut sig_blob = Vec::with_capacity(4 + 11 + 4 + sig_bytes.len());
            write_ssh_string(&mut sig_blob, b"ssh-ed25519");
            write_ssh_string(&mut sig_blob, &sig_bytes);
            let mut reply = vec![SSH_AGENT_SIGN_RESPONSE];
            write_ssh_string(&mut reply, &sig_blob);
            Ok(reply)
        }
        _ => Ok(vec![SSH_AGENT_FAILURE]),
    }
}

pub fn signing_key_from_seed_str(raw: &str) -> Result<SigningKey, DaemonError> {
    let trimmed = raw.trim();
    let decoded = B64
        .decode(trimmed)
        .or_else(|_| hex::decode(trimmed))
        .map_err(|_| {
            DaemonError::ExecFailed(
                "ssh key must be base64 or hex 32-byte ed25519 seed".to_string(),
            )
        })?;
    let arr: [u8; 32] = decoded
        .try_into()
        .map_err(|_| DaemonError::ExecFailed("ed25519 seed must be 32 bytes".to_string()))?;
    Ok(SigningKey::from_bytes(&arr))
}

pub fn sign_ed25519(key: &SigningKey, data: &[u8]) -> [u8; 64] {
    key.sign(data).to_bytes()
}

pub fn resolve_system_ssh_agent_socket(
    override_socket: Option<&Path>,
    own_socket: Option<&Path>,
) -> Option<PathBuf> {
    let candidate = if let Some(p) = override_socket {
        Some(p.to_path_buf())
    } else {
        let from_env = std::env::var("SSH_AUTH_SOCK")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        #[cfg(target_os = "macos")]
        let resolved = from_env.or_else(|| {
            std::process::Command::new("launchctl")
                .args(["getenv", "SSH_AUTH_SOCK"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        });
        #[cfg(not(target_os = "macos"))]
        let resolved = from_env;
        resolved
    }?;
    if let Some(own) = own_socket {
        if candidate == own {
            return None;
        }
    }
    if candidate.exists() {
        Some(candidate)
    } else {
        None
    }
}

#[cfg(unix)]
fn send_agent_packet(sock: &Path, payload: &[u8]) -> Result<Vec<u8>, DaemonError> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let mut stream = UnixStream::connect(sock)
        .map_err(|e| DaemonError::ExecFailed(format!("ssh-agent connect failed: {e}")))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let len = (payload.len() as u32).to_be_bytes();
    stream
        .write_all(&len)
        .and_then(|_| stream.write_all(payload))
        .map_err(|e| DaemonError::ExecFailed(format!("ssh-agent write failed: {e}")))?;
    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| DaemonError::ExecFailed(format!("ssh-agent read hdr failed: {e}")))?;
    let resp_len = u32::from_be_bytes(hdr) as usize;
    if resp_len == 0 || resp_len > 2 * 1024 * 1024 {
        return Err(DaemonError::ExecFailed(
            "invalid ssh-agent response length".to_string(),
        ));
    }
    let mut body = vec![0u8; resp_len];
    stream
        .read_exact(&mut body)
        .map_err(|e| DaemonError::ExecFailed(format!("ssh-agent read body failed: {e}")))?;
    Ok(body)
}

#[cfg(unix)]
pub fn query_system_agent_blobs(sock: &Path) -> Result<Vec<Vec<u8>>, DaemonError> {
    let reply = send_agent_packet(sock, &[SSH_AGENTC_REQUEST_IDENTITIES])?;
    let items = parse_identities_answer(&reply)?;
    Ok(items.into_iter().map(|(blob, _)| blob).collect())
}

#[cfg(not(unix))]
pub fn query_system_agent_blobs(_sock: &Path) -> Result<Vec<Vec<u8>>, DaemonError> {
    Ok(Vec::new())
}

#[cfg(unix)]
pub fn remove_blobs_from_system_agent(sock: &Path, blobs: &[Vec<u8>]) {
    for blob in blobs {
        let mut msg = vec![SSH_AGENTC_REMOVE_IDENTITY];
        write_ssh_string(&mut msg, blob);
        let _ = send_agent_packet(sock, &msg);
    }
}

#[cfg(not(unix))]
pub fn remove_blobs_from_system_agent(_sock: &Path, _blobs: &[Vec<u8>]) {}

#[cfg(unix)]
struct AskpassGuard {
    dir: PathBuf,
    secret_file: PathBuf,
    script_file: PathBuf,
}

#[cfg(unix)]
impl AskpassGuard {
    fn create(passphrase: &str) -> Result<Self, DaemonError> {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let mut suffix = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut suffix);
        let dir = std::env::temp_dir().join(format!("wp-ssh-{}", hex::encode(suffix)));
        fs::create_dir_all(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;

        let secret_file = dir.join("p");
        fs::write(&secret_file, passphrase.as_bytes())?;
        fs::set_permissions(&secret_file, fs::Permissions::from_mode(0o600))?;

        let script_file = dir.join("ask.sh");
        fs::write(&script_file, b"#!/bin/sh\ncat \"$WP_ASKPASS_FILE\"\n")?;
        fs::set_permissions(&script_file, fs::Permissions::from_mode(0o700))?;

        Ok(Self {
            dir,
            secret_file,
            script_file,
        })
    }
}

#[cfg(unix)]
impl Drop for AskpassGuard {
    fn drop(&mut self) {
        if let Ok(meta) = std::fs::metadata(&self.secret_file) {
            let zeros = vec![0u8; meta.len() as usize];
            let _ = std::fs::write(&self.secret_file, zeros);
        }
        let _ = std::fs::remove_file(&self.secret_file);
        let _ = std::fs::remove_file(&self.script_file);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

#[cfg(unix)]
pub fn add_keys_to_system_agent(sock: &Path, keys: &[ExtractedSshKey]) -> Vec<Vec<u8>> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let Ok(before) = query_system_agent_blobs(sock) else {
        return Vec::new();
    };
    let mut added_blobs = Vec::new();
    let mut known = before;

    for key in keys {
        let mut cmd = Command::new("ssh-add");
        if key.confirm {
            cmd.arg("-c");
        }
        cmd.arg("-");
        cmd.env("SSH_AUTH_SOCK", sock)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("DISPLAY", "wirepass")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let _guard = if !key.passphrase.is_empty() {
            match AskpassGuard::create(&key.passphrase) {
                Ok(g) => {
                    cmd.env("SSH_ASKPASS", &g.script_file)
                        .env("WP_ASKPASS_FILE", &g.secret_file);
                    Some(g)
                }
                Err(_) => continue,
            }
        } else {
            cmd.env("SSH_ASKPASS", "/usr/bin/false");
            None
        };

        let Ok(mut child) = cmd.spawn() else {
            continue;
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(&key.pem_bytes);
        }
        let Ok(status) = child.wait() else {
            continue;
        };
        if !status.success() {
            continue;
        }
        if let Ok(after) = query_system_agent_blobs(sock) {
            for blob in after {
                if !known.iter().any(|existing| existing == &blob) {
                    known.push(blob.clone());
                    added_blobs.push(blob);
                }
            }
        }
    }

    added_blobs
}

#[cfg(not(unix))]
pub fn add_keys_to_system_agent(_sock: &Path, _keys: &[ExtractedSshKey]) -> Vec<Vec<u8>> {
    Vec::new()
}
