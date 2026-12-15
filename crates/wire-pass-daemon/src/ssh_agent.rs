use crate::error::DaemonError;
use crate::state::DaemonCore;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};

pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

fn write_ssh_string(buf: &mut Vec<u8>, data: &[u8]) {
    let len = data.len() as u32;
    buf.extend_from_slice(&len.to_be_bytes());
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

pub fn openssh_ed25519_public_blob(verifying_key: &VerifyingKey) -> Vec<u8> {
    let mut blob = Vec::with_capacity(4 + 11 + 4 + 32);
    write_ssh_string(&mut blob, b"ssh-ed25519");
    write_ssh_string(&mut blob, verifying_key.as_bytes());
    blob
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
            let Ok(keys) = daemon.list_ssh_identities() else {
                return Ok(vec![SSH_AGENT_FAILURE]);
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
    let decoded = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, trimmed)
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
