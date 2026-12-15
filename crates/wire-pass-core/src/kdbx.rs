use crate::error::CoreError;
use aes::cipher::{
    block_padding::Pkcs7, BlockDecryptMut, BlockEncrypt, BlockEncryptMut, KeyInit, KeyIvInit,
};
use aes::{Aes256, Block};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use cbc::{Decryptor, Encryptor};
use chacha20::cipher::StreamCipher as ChaChaStreamCipher;
use chacha20::ChaCha20;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use hmac::{Hmac, Mac};
use quick_xml::events::Event;
use quick_xml::Reader;
use rand::RngCore;
use salsa20::Salsa20;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use subtle::ConstantTimeEq;

const KDBX_SIG1: u32 = 0x9AA2_D903;
const KDBX_SIG2: u32 = 0xB54B_FB67;
const SALSA20_IV: [u8; 8] = [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A];

const CIPHER_AES256_CBC: [u8; 16] = [
    0x31, 0xC1, 0xF2, 0xE6, 0xBF, 0x71, 0x43, 0x50, 0xBE, 0x58, 0x05, 0x21, 0x6A, 0xFC, 0x5A, 0xFF,
];
const CIPHER_CHACHA20: [u8; 16] = [
    0xD6, 0x03, 0x8A, 0x2B, 0x8B, 0x6F, 0x4C, 0xB5, 0xA5, 0x24, 0x33, 0x9A, 0x31, 0xDB, 0xB5, 0x9A,
];
const KDF_ARGON2D: [u8; 16] = [
    0xEF, 0x63, 0x6D, 0xDF, 0x8C, 0x29, 0x44, 0x4B, 0x91, 0xF7, 0xA9, 0xA4, 0x03, 0xE3, 0x0A, 0x0C,
];
const KDF_ARGON2ID: [u8; 16] = [
    0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73, 0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1, 0xE6,
];
const KDF_AES: [u8; 16] = [
    0xC9, 0xD9, 0xF3, 0x9A, 0x62, 0x8A, 0x44, 0x60, 0xBF, 0x74, 0x0D, 0x08, 0xC1, 0x8A, 0x4F, 0xEA,
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedKdbxEntry {
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    pub group: String,
    pub totp_secret: Option<String>,
}

enum ProtectedStream {
    Salsa20(Salsa20),
    ChaCha20(ChaCha20),
}

impl ProtectedStream {
    fn from_salsa20(key: &[u8]) -> Result<Self, CoreError> {
        let key_hash = Sha256::digest(key);
        let cipher = Salsa20::new_from_slices(&key_hash, &SALSA20_IV)
            .map_err(|_| CoreError::KdbxError("salsa20 init failed".to_string()))?;
        Ok(Self::Salsa20(cipher))
    }

    fn from_chacha20(key: &[u8]) -> Result<Self, CoreError> {
        let digest = Sha512::digest(key);
        let cipher = ChaCha20::new_from_slices(&digest[..32], &digest[32..44])
            .map_err(|_| CoreError::KdbxError("chacha20 stream init failed".to_string()))?;
        Ok(Self::ChaCha20(cipher))
    }

    fn apply(&mut self, data: &mut [u8]) {
        match self {
            Self::Salsa20(c) => c.apply_keystream(data),
            Self::ChaCha20(c) => c.apply_keystream(data),
        }
    }
}

struct Kdbx3Header {
    compression_gzip: bool,
    master_seed: Vec<u8>,
    transform_seed: [u8; 32],
    transform_rounds: u64,
    encryption_iv: [u8; 16],
    protected_stream_key: Vec<u8>,
    stream_start_bytes: Vec<u8>,
    header_end: usize,
}

struct Kdbx4Header {
    cipher_id: [u8; 16],
    compression_gzip: bool,
    master_seed: Vec<u8>,
    encryption_iv: Vec<u8>,
    kdf_params: BTreeMap<String, Vec<u8>>,
    header_end: usize,
}

fn composite_key(password: &str, keyfile: Option<&[u8]>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let pw_hash = Sha256::digest(password.as_bytes());
    hasher.update(pw_hash);
    if let Some(kf) = keyfile {
        if kf.len() == 32 {
            hasher.update(kf);
        } else {
            hasher.update(Sha256::digest(kf));
        }
    }
    let out = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&out);
    key
}

fn transform_key_aes(
    composite: &[u8; 32],
    seed: &[u8; 32],
    rounds: u64,
) -> Result<[u8; 32], CoreError> {
    let cipher = Aes256::new_from_slice(seed)
        .map_err(|_| CoreError::KdbxError("invalid transform seed".to_string()))?;
    let mut left = Block::clone_from_slice(&composite[..16]);
    let mut right = Block::clone_from_slice(&composite[16..]);
    for _ in 0..rounds {
        cipher.encrypt_block(&mut left);
        cipher.encrypt_block(&mut right);
    }
    let mut hasher = Sha256::new();
    hasher.update(left);
    hasher.update(right);
    let digest = hasher.finalize();
    let mut transformed = [0u8; 32];
    transformed.copy_from_slice(&digest);
    Ok(transformed)
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, CoreError> {
    let slice: [u8; 2] = bytes
        .get(offset..offset + 2)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| CoreError::KdbxError("unexpected eof".to_string()))?;
    Ok(u16::from_le_bytes(slice))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, CoreError> {
    let slice: [u8; 4] = bytes
        .get(offset..offset + 4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| CoreError::KdbxError("unexpected eof".to_string()))?;
    Ok(u32::from_le_bytes(slice))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Result<u64, CoreError> {
    let slice: [u8; 8] = bytes
        .get(offset..offset + 8)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| CoreError::KdbxError("unexpected eof".to_string()))?;
    Ok(u64::from_le_bytes(slice))
}

fn parse_variant_dict(bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, CoreError> {
    if bytes.len() < 2 {
        return Err(CoreError::KdbxError(
            "truncated variant dictionary".to_string(),
        ));
    }
    let mut pos = 2;
    let mut map = BTreeMap::new();
    while pos < bytes.len() {
        let val_type = bytes[pos];
        pos += 1;
        if val_type == 0 {
            break;
        }
        let key_len = read_u32_le(bytes, pos)? as usize;
        pos += 4;
        let key_bytes = bytes
            .get(pos..pos + key_len)
            .ok_or_else(|| CoreError::KdbxError("truncated variant key".to_string()))?;
        let key = String::from_utf8(key_bytes.to_vec())
            .map_err(|_| CoreError::KdbxError("invalid variant key utf8".to_string()))?;
        pos += key_len;
        let val_len = read_u32_le(bytes, pos)? as usize;
        pos += 4;
        let val_bytes = bytes
            .get(pos..pos + val_len)
            .ok_or_else(|| CoreError::KdbxError("truncated variant value".to_string()))?;
        pos += val_len;
        map.insert(key, val_bytes.to_vec());
    }
    Ok(map)
}

fn parse_kdbx3_header(bytes: &[u8]) -> Result<Kdbx3Header, CoreError> {
    let mut pos = 12;
    let mut compression_gzip = false;
    let mut master_seed = Vec::new();
    let mut transform_seed = [0u8; 32];
    let mut transform_rounds = 0u64;
    let mut encryption_iv = [0u8; 16];
    let mut protected_stream_key = Vec::new();
    let mut stream_start_bytes = Vec::new();

    loop {
        if pos + 3 > bytes.len() {
            return Err(CoreError::KdbxError("truncated kdbx3 header".to_string()));
        }
        let field_id = bytes[pos];
        let field_len = usize::from(read_u16_le(bytes, pos + 1)?);
        pos += 3;
        let data = bytes
            .get(pos..pos + field_len)
            .ok_or_else(|| CoreError::KdbxError("truncated header field".to_string()))?;
        pos += field_len;

        match field_id {
            0 => {
                return Ok(Kdbx3Header {
                    compression_gzip,
                    master_seed,
                    transform_seed,
                    transform_rounds,
                    encryption_iv,
                    protected_stream_key,
                    stream_start_bytes,
                    header_end: pos,
                });
            }
            3 => {
                if data.len() == 4 {
                    compression_gzip =
                        u32::from_le_bytes([data[0], data[1], data[2], data[3]]) == 1;
                }
            }
            4 => master_seed = data.to_vec(),
            5 => {
                transform_seed = data.try_into().map_err(|_| {
                    CoreError::KdbxError("invalid transform seed length".to_string())
                })?;
            }
            6 => {
                let arr: [u8; 8] = data
                    .try_into()
                    .map_err(|_| CoreError::KdbxError("invalid rounds length".to_string()))?;
                transform_rounds = u64::from_le_bytes(arr);
            }
            7 => {
                encryption_iv = data
                    .try_into()
                    .map_err(|_| CoreError::KdbxError("invalid iv length".to_string()))?;
            }
            8 => protected_stream_key = data.to_vec(),
            9 => stream_start_bytes = data.to_vec(),
            _ => {}
        }
    }
}

fn parse_kdbx4_header(bytes: &[u8]) -> Result<Kdbx4Header, CoreError> {
    let mut pos = 12;
    let mut cipher_id = CIPHER_AES256_CBC;
    let mut compression_gzip = false;
    let mut master_seed = Vec::new();
    let mut encryption_iv = Vec::new();
    let mut kdf_params = BTreeMap::new();

    loop {
        if pos + 5 > bytes.len() {
            return Err(CoreError::KdbxError("truncated kdbx4 header".to_string()));
        }
        let field_id = bytes[pos];
        let field_len = read_u32_le(bytes, pos + 1)? as usize;
        pos += 5;
        let data = bytes
            .get(pos..pos + field_len)
            .ok_or_else(|| CoreError::KdbxError("truncated kdbx4 field".to_string()))?;
        pos += field_len;

        match field_id {
            0 => {
                return Ok(Kdbx4Header {
                    cipher_id,
                    compression_gzip,
                    master_seed,
                    encryption_iv,
                    kdf_params,
                    header_end: pos,
                });
            }
            2 => {
                cipher_id = data
                    .try_into()
                    .map_err(|_| CoreError::KdbxError("invalid cipher uuid".to_string()))?;
            }
            3 => {
                if data.len() == 4 {
                    compression_gzip =
                        u32::from_le_bytes([data[0], data[1], data[2], data[3]]) == 1;
                }
            }
            4 => master_seed = data.to_vec(),
            7 => encryption_iv = data.to_vec(),
            11 => kdf_params = parse_variant_dict(data)?,
            _ => {}
        }
    }
}

fn derive_kdbx4_transformed_key(
    composite: &[u8; 32],
    kdf_params: &BTreeMap<String, Vec<u8>>,
) -> Result<[u8; 32], CoreError> {
    let uuid_bytes = kdf_params
        .get("$UUID")
        .ok_or_else(|| CoreError::KdbxError("missing kdf $UUID".to_string()))?;
    let kdf_uuid: [u8; 16] = uuid_bytes
        .as_slice()
        .try_into()
        .map_err(|_| CoreError::KdbxError("invalid kdf uuid length".to_string()))?;

    if kdf_uuid == KDF_AES {
        let seed_vec = kdf_params
            .get("S")
            .ok_or_else(|| CoreError::KdbxError("missing aes kdf seed".to_string()))?;
        let seed: [u8; 32] = seed_vec
            .as_slice()
            .try_into()
            .map_err(|_| CoreError::KdbxError("invalid aes seed length".to_string()))?;
        let rounds = read_u64_le(
            kdf_params
                .get("R")
                .ok_or_else(|| CoreError::KdbxError("missing aes rounds".to_string()))?,
            0,
        )?;
        return transform_key_aes(composite, &seed, rounds);
    }

    let algo = if kdf_uuid == KDF_ARGON2D {
        Algorithm::Argon2d
    } else if kdf_uuid == KDF_ARGON2ID {
        Algorithm::Argon2id
    } else {
        return Err(CoreError::KdbxError("unsupported kdbx4 kdf".to_string()));
    };

    let salt = kdf_params
        .get("S")
        .ok_or_else(|| CoreError::KdbxError("missing argon2 salt".to_string()))?;
    let parallelism = read_u32_le(
        kdf_params
            .get("P")
            .ok_or_else(|| CoreError::KdbxError("missing argon2 P".to_string()))?,
        0,
    )?;
    let mem_bytes = read_u64_le(
        kdf_params
            .get("M")
            .ok_or_else(|| CoreError::KdbxError("missing argon2 M".to_string()))?,
        0,
    )?;
    let iterations = read_u64_le(
        kdf_params
            .get("I")
            .ok_or_else(|| CoreError::KdbxError("missing argon2 I".to_string()))?,
        0,
    )?;
    let ver_raw = kdf_params
        .get("V")
        .and_then(|v| read_u32_le(v, 0).ok())
        .unwrap_or(0x13);
    let version = if ver_raw == 0x10 {
        Version::V0x10
    } else {
        Version::V0x13
    };
    let mem_kib = u32::try_from(mem_bytes / 1024)
        .map_err(|_| CoreError::KdbxError("argon2 memory out of range".to_string()))?;
    let t_cost = u32::try_from(iterations)
        .map_err(|_| CoreError::KdbxError("argon2 iterations out of range".to_string()))?;

    let params = Params::new(mem_kib, t_cost, parallelism, Some(32))
        .map_err(|err| CoreError::KdbxError(format!("invalid argon2 params: {err}")))?;
    let argon2 = Argon2::new(algo, version, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(composite, salt, &mut out)
        .map_err(|err| CoreError::KdbxError(format!("argon2 kdf failed: {err}")))?;
    Ok(out)
}

fn kdbx4_hmac_block_key(hmac_key_64: &[u8], block_index: u64) -> Vec<u8> {
    let mut hasher = Sha512::new();
    hasher.update(block_index.to_le_bytes());
    hasher.update(hmac_key_64);
    hasher.finalize().to_vec()
}

fn compute_kdbx4_block_hmac(
    hmac_key_64: &[u8],
    block_index: u64,
    block_data: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let key = kdbx4_hmac_block_key(hmac_key_64, block_index);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key)
        .map_err(|_| CoreError::KdbxError("hmac init failed".to_string()))?;
    mac.update(&block_index.to_le_bytes());
    mac.update(&(block_data.len() as u32).to_le_bytes());
    mac.update(block_data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn read_kdbx4_hmac_blocks(mut stream: &[u8], hmac_key_64: &[u8]) -> Result<Vec<u8>, CoreError> {
    let mut out = Vec::new();
    let mut block_idx = 0u64;
    loop {
        if stream.len() < 36 {
            return Err(CoreError::KdbxError(
                "truncated kdbx4 hmac block".to_string(),
            ));
        }
        let expected_hmac = &stream[..32];
        let block_len = read_u32_le(stream, 32)? as usize;
        stream = &stream[36..];
        let block_data = stream
            .get(..block_len)
            .ok_or_else(|| CoreError::KdbxError("truncated kdbx4 block data".to_string()))?;
        let actual_hmac = compute_kdbx4_block_hmac(hmac_key_64, block_idx, block_data)?;
        let ok: bool = actual_hmac.as_slice().ct_eq(expected_hmac).into();
        if !ok {
            return Err(CoreError::KdbxError(
                "kdbx4 block hmac mismatch".to_string(),
            ));
        }
        if block_len == 0 {
            break;
        }
        out.extend_from_slice(block_data);
        stream = &stream[block_len..];
        block_idx = block_idx.saturating_add(1);
    }
    Ok(out)
}

fn parse_kdbx4_inner_header(bytes: &[u8]) -> Result<(ProtectedStream, usize), CoreError> {
    let mut pos = 0usize;
    let mut stream_id = 3u32;
    let mut stream_key = Vec::new();
    loop {
        if pos + 5 > bytes.len() {
            return Err(CoreError::KdbxError(
                "truncated kdbx4 inner header".to_string(),
            ));
        }
        let field_id = bytes[pos];
        let field_len = read_u32_le(bytes, pos + 1)? as usize;
        pos += 5;
        let data = bytes
            .get(pos..pos + field_len)
            .ok_or_else(|| CoreError::KdbxError("truncated inner header field".to_string()))?;
        pos += field_len;
        match field_id {
            0 => break,
            1 if data.len() == 4 => stream_id = read_u32_le(data, 0)?,
            2 => stream_key = data.to_vec(),
            _ => {}
        }
    }
    let stream = match stream_id {
        2 => ProtectedStream::from_salsa20(&stream_key)?,
        3 => ProtectedStream::from_chacha20(&stream_key)?,
        other => {
            return Err(CoreError::KdbxError(format!(
                "unsupported inner stream cipher {other}"
            )));
        }
    };
    Ok((stream, pos))
}

fn read_hashed_blocks(mut stream: &[u8]) -> Result<Vec<u8>, CoreError> {
    let mut out = Vec::new();
    let mut expected_idx = 0u32;
    loop {
        if stream.len() < 40 {
            return Err(CoreError::KdbxError("truncated hashed block".to_string()));
        }
        let block_idx = read_u32_le(stream, 0)?;
        if block_idx != expected_idx {
            return Err(CoreError::KdbxError(
                "invalid hashed block index".to_string(),
            ));
        }
        let expected_hash = &stream[4..36];
        let block_len = read_u32_le(stream, 36)? as usize;
        stream = &stream[40..];
        if block_len == 0 {
            break;
        }
        let block_data = stream
            .get(..block_len)
            .ok_or_else(|| CoreError::KdbxError("truncated block data".to_string()))?;
        let actual_hash = Sha256::digest(block_data);
        let matches: bool = actual_hash.as_slice().ct_eq(expected_hash).into();
        if !matches {
            return Err(CoreError::KdbxError(
                "hashed block integrity mismatch".to_string(),
            ));
        }
        out.extend_from_slice(block_data);
        stream = &stream[block_len..];
        expected_idx = expected_idx.saturating_add(1);
    }
    Ok(out)
}

fn parse_kdbx_xml(
    xml: &str,
    stream: &mut ProtectedStream,
) -> Result<Vec<ImportedKdbxEntry>, CoreError> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut entries = Vec::new();
    let mut group_stack: Vec<String> = Vec::new();
    let mut in_group_name = false;
    let mut in_entry = false;
    let mut in_history = false;
    let mut in_string = false;
    let mut in_key = false;
    let mut in_value = false;
    let mut value_protected = false;
    let mut current_key = String::new();
    let mut current_value = String::new();
    let mut current_entry = ImportedKdbxEntry {
        title: String::new(),
        username: String::new(),
        password: String::new(),
        url: String::new(),
        notes: String::new(),
        group: String::new(),
        totp_secret: None,
    };

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                match name.as_str() {
                    "Group" => group_stack.push(String::new()),
                    "Name" if !in_entry => in_group_name = true,
                    "History" => in_history = true,
                    "Entry" if !in_history => {
                        in_entry = true;
                        current_entry = ImportedKdbxEntry {
                            title: String::new(),
                            username: String::new(),
                            password: String::new(),
                            url: String::new(),
                            notes: String::new(),
                            group: group_stack
                                .iter()
                                .filter(|g| !g.is_empty())
                                .cloned()
                                .collect::<Vec<_>>()
                                .join("/"),
                            totp_secret: None,
                        };
                    }
                    "String" if in_entry && !in_history => {
                        in_string = true;
                        current_key.clear();
                        current_value.clear();
                        value_protected = false;
                    }
                    "Key" if in_string => in_key = true,
                    "Value" if in_string => {
                        in_value = true;
                        value_protected = e.attributes().flatten().any(|attr| {
                            attr.key.as_ref() == b"Protected"
                                && attr.value.as_ref().eq_ignore_ascii_case(b"True")
                        });
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(e)) => {
                let text = e
                    .unescape()
                    .map_err(|err| CoreError::KdbxError(format!("xml unescape: {err}")))?
                    .into_owned();
                if in_group_name {
                    if let Some(last) = group_stack.last_mut() {
                        last.push_str(&text);
                    }
                } else if in_key {
                    current_key.push_str(&text);
                } else if in_value {
                    current_value.push_str(&text);
                }
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                match name.as_str() {
                    "Group" => {
                        group_stack.pop();
                    }
                    "Name" => in_group_name = false,
                    "History" => in_history = false,
                    "Key" => in_key = false,
                    "Value" => in_value = false,
                    "String" if in_string => {
                        in_string = false;
                        let final_val = if value_protected && !current_value.is_empty() {
                            let mut raw = B64.decode(current_value.trim()).map_err(|_| {
                                CoreError::KdbxError("invalid protected base64".to_string())
                            })?;
                            stream.apply(&mut raw);
                            String::from_utf8(raw).map_err(|_| {
                                CoreError::KdbxError("invalid protected utf8".to_string())
                            })?
                        } else {
                            current_value.clone()
                        };
                        match current_key.as_str() {
                            "Title" => current_entry.title = final_val,
                            "UserName" => current_entry.username = final_val,
                            "Password" => current_entry.password = final_val,
                            "URL" => current_entry.url = final_val,
                            "Notes" => current_entry.notes = final_val,
                            "otp" => {
                                if let Some(secret) = extract_otp_secret(&final_val) {
                                    current_entry.totp_secret = Some(secret);
                                }
                            }
                            "TOTP Seed" => current_entry.totp_secret = Some(final_val),
                            _ => {}
                        }
                    }
                    "Entry" if in_entry && !in_history => {
                        in_entry = false;
                        entries.push(current_entry.clone());
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Err(err) => return Err(CoreError::KdbxError(format!("xml parse error: {err}"))),
            _ => {}
        }
    }
    Ok(entries)
}

fn extract_otp_secret(uri: &str) -> Option<String> {
    let parsed = url::Url::parse(uri).ok()?;
    for (k, v) in parsed.query_pairs() {
        if k == "secret" {
            return Some(v.into_owned());
        }
    }
    None
}

pub fn import_kdbx_bytes(
    bytes: &[u8],
    master_password: &str,
    keyfile: Option<&[u8]>,
) -> Result<Vec<ImportedKdbxEntry>, CoreError> {
    if bytes.len() < 12 {
        return Err(CoreError::KdbxError(
            "file too small to be kdbx".to_string(),
        ));
    }
    let sig1 = read_u32_le(bytes, 0)?;
    let sig2 = read_u32_le(bytes, 4)?;
    if sig1 != KDBX_SIG1 || sig2 != KDBX_SIG2 {
        return Err(CoreError::KdbxError("invalid kdbx signature".to_string()));
    }
    let major_version = read_u16_le(bytes, 10)?;
    match major_version {
        3 => import_kdbx3(bytes, master_password, keyfile),
        4 => import_kdbx4(bytes, master_password, keyfile),
        other => Err(CoreError::KdbxError(format!(
            "unsupported kdbx major version {other}"
        ))),
    }
}

fn import_kdbx3(
    bytes: &[u8],
    master_password: &str,
    keyfile: Option<&[u8]>,
) -> Result<Vec<ImportedKdbxEntry>, CoreError> {
    let header = parse_kdbx3_header(bytes)?;
    let composite = composite_key(master_password, keyfile);
    let transformed =
        transform_key_aes(&composite, &header.transform_seed, header.transform_rounds)?;

    let mut master_hasher = Sha256::new();
    master_hasher.update(&header.master_seed);
    master_hasher.update(transformed);
    let master_key = master_hasher.finalize();

    let mut ciphertext = bytes
        .get(header.header_end..)
        .ok_or_else(|| CoreError::KdbxError("missing kdbx payload".to_string()))?
        .to_vec();
    let decryptor = Decryptor::<Aes256>::new_from_slices(&master_key, &header.encryption_iv)
        .map_err(|_| CoreError::KdbxError("aes decryptor init failed".to_string()))?;
    let decrypted = decryptor
        .decrypt_padded_mut::<Pkcs7>(&mut ciphertext)
        .map_err(|_| CoreError::AuthFailed)?;

    if decrypted.len() < header.stream_start_bytes.len() {
        return Err(CoreError::AuthFailed);
    }
    let start_ok: bool = decrypted[..header.stream_start_bytes.len()]
        .ct_eq(&header.stream_start_bytes)
        .into();
    if !start_ok {
        return Err(CoreError::AuthFailed);
    }

    let raw_payload = read_hashed_blocks(&decrypted[header.stream_start_bytes.len()..])?;
    let xml_bytes = if header.compression_gzip {
        decompress_gzip(&raw_payload)?
    } else {
        raw_payload
    };

    let xml = String::from_utf8(xml_bytes)
        .map_err(|_| CoreError::KdbxError("invalid xml utf8".to_string()))?;
    let mut stream = ProtectedStream::from_salsa20(&header.protected_stream_key)?;
    parse_kdbx_xml(&xml, &mut stream)
}

fn import_kdbx4(
    bytes: &[u8],
    master_password: &str,
    keyfile: Option<&[u8]>,
) -> Result<Vec<ImportedKdbxEntry>, CoreError> {
    let header = parse_kdbx4_header(bytes)?;
    if bytes.len() < header.header_end + 64 {
        return Err(CoreError::KdbxError(
            "truncated kdbx4 header digests".to_string(),
        ));
    }
    let header_raw = &bytes[..header.header_end];
    let expected_sha = &bytes[header.header_end..header.header_end + 32];
    let expected_hmac = &bytes[header.header_end + 32..header.header_end + 64];

    let actual_sha = Sha256::digest(header_raw);
    let sha_ok: bool = actual_sha.as_slice().ct_eq(expected_sha).into();
    if !sha_ok {
        return Err(CoreError::KdbxError(
            "kdbx4 header sha256 mismatch".to_string(),
        ));
    }

    let composite = composite_key(master_password, keyfile);
    let transformed = derive_kdbx4_transformed_key(&composite, &header.kdf_params)?;

    let mut enc_hasher = Sha256::new();
    enc_hasher.update(&header.master_seed);
    enc_hasher.update(transformed);
    let enc_key = enc_hasher.finalize();

    let mut hmac_hasher = Sha512::new();
    hmac_hasher.update(&header.master_seed);
    hmac_hasher.update(transformed);
    hmac_hasher.update([0x01u8]);
    let hmac_key_64 = hmac_hasher.finalize();

    let header_hmac_key = kdbx4_hmac_block_key(&hmac_key_64, u64::MAX);
    let mut hdr_mac = <Hmac<Sha256> as Mac>::new_from_slice(&header_hmac_key)
        .map_err(|_| CoreError::KdbxError("header hmac init failed".to_string()))?;
    hdr_mac.update(header_raw);
    let actual_hmac = hdr_mac.finalize().into_bytes();
    let hmac_ok: bool = actual_hmac.as_slice().ct_eq(expected_hmac).into();
    if !hmac_ok {
        return Err(CoreError::AuthFailed);
    }

    let mut ciphertext = read_kdbx4_hmac_blocks(&bytes[header.header_end + 64..], &hmac_key_64)?;
    let decrypted = if header.cipher_id == CIPHER_CHACHA20 {
        let mut cipher = ChaCha20::new_from_slices(&enc_key, &header.encryption_iv)
            .map_err(|_| CoreError::KdbxError("chacha20 outer init failed".to_string()))?;
        cipher.apply_keystream(&mut ciphertext);
        ciphertext
    } else if header.cipher_id == CIPHER_AES256_CBC {
        let decryptor = Decryptor::<Aes256>::new_from_slices(&enc_key, &header.encryption_iv)
            .map_err(|_| CoreError::KdbxError("aes outer init failed".to_string()))?;
        decryptor
            .decrypt_padded_mut::<Pkcs7>(&mut ciphertext)
            .map_err(|_| CoreError::AuthFailed)?
            .to_vec()
    } else {
        return Err(CoreError::KdbxError(
            "unsupported kdbx4 outer cipher".to_string(),
        ));
    };

    let decompressed = if header.compression_gzip {
        decompress_gzip(&decrypted)?
    } else {
        decrypted
    };

    let (mut inner_stream, xml_offset) = parse_kdbx4_inner_header(&decompressed)?;
    let xml = String::from_utf8(decompressed[xml_offset..].to_vec())
        .map_err(|_| CoreError::KdbxError("invalid kdbx4 xml utf8".to_string()))?;
    parse_kdbx_xml(&xml, &mut inner_stream)
}

fn decompress_gzip(raw: &[u8]) -> Result<Vec<u8>, CoreError> {
    let mut decoder = GzDecoder::new(raw);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|err| CoreError::KdbxError(format!("gzip decode failed: {err}")))?;
    Ok(out)
}

fn write_header_field_v3(out: &mut Vec<u8>, id: u8, data: &[u8]) {
    out.push(id);
    let len = data.len() as u16;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(data);
}

fn write_header_field_v4(out: &mut Vec<u8>, id: u8, data: &[u8]) {
    out.push(id);
    let len = data.len() as u32;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(data);
}

fn write_variant_entry(out: &mut Vec<u8>, val_type: u8, key: &str, val: &[u8]) {
    out.push(val_type);
    out.extend_from_slice(&(key.len() as u32).to_le_bytes());
    out.extend_from_slice(key.as_bytes());
    out.extend_from_slice(&(val.len() as u32).to_le_bytes());
    out.extend_from_slice(val);
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn render_entries_xml(entries: &[ImportedKdbxEntry], stream: &mut ProtectedStream) -> String {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><KeePassFile><Root><Group><Name>Root</Name>",
    );
    for entry in entries {
        let mut pw_bytes = entry.password.as_bytes().to_vec();
        stream.apply(&mut pw_bytes);
        let protected_pw = B64.encode(pw_bytes);
        xml.push_str("<Group><Name>");
        xml.push_str(&xml_escape(&entry.group));
        xml.push_str("</Name><Entry>");
        xml.push_str(&format!(
            "<String><Key>Title</Key><Value>{}</Value></String>",
            xml_escape(&entry.title)
        ));
        xml.push_str(&format!(
            "<String><Key>UserName</Key><Value>{}</Value></String>",
            xml_escape(&entry.username)
        ));
        xml.push_str(&format!(
            "<String><Key>Password</Key><Value Protected=\"True\">{protected_pw}</Value></String>"
        ));
        xml.push_str(&format!(
            "<String><Key>URL</Key><Value>{}</Value></String>",
            xml_escape(&entry.url)
        ));
        xml.push_str(&format!(
            "<String><Key>Notes</Key><Value>{}</Value></String>",
            xml_escape(&entry.notes)
        ));
        if let Some(totp) = &entry.totp_secret {
            xml.push_str(&format!(
                "<String><Key>otp</Key><Value>otpauth://totp/x?secret={}</Value></String>",
                xml_escape(totp)
            ));
        }
        xml.push_str("</Entry></Group>");
    }
    xml.push_str("</Group></Root></KeePassFile>");
    xml
}

pub fn build_kdbx3_fixture(
    entries: &[ImportedKdbxEntry],
    master_password: &str,
    keyfile: Option<&[u8]>,
) -> Result<Vec<u8>, CoreError> {
    let mut rng = rand::thread_rng();
    let mut master_seed = [0u8; 32];
    let mut transform_seed = [0u8; 32];
    let mut encryption_iv = [0u8; 16];
    let mut protected_stream_key = [0u8; 32];
    let mut stream_start_bytes = [0u8; 32];
    rng.fill_bytes(&mut master_seed);
    rng.fill_bytes(&mut transform_seed);
    rng.fill_bytes(&mut encryption_iv);
    rng.fill_bytes(&mut protected_stream_key);
    rng.fill_bytes(&mut stream_start_bytes);

    let transform_rounds = 100u64;
    let mut stream = ProtectedStream::from_salsa20(&protected_stream_key)?;
    let xml = render_entries_xml(entries, &mut stream);

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(xml.as_bytes())?;
    let compressed = gz.finish()?;

    let mut plaintext = Vec::new();
    plaintext.extend_from_slice(&stream_start_bytes);
    plaintext.extend_from_slice(&0u32.to_le_bytes());
    plaintext.extend_from_slice(&Sha256::digest(&compressed));
    plaintext.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    plaintext.extend_from_slice(&compressed);
    plaintext.extend_from_slice(&1u32.to_le_bytes());
    plaintext.extend_from_slice(&[0u8; 32]);
    plaintext.extend_from_slice(&0u32.to_le_bytes());

    let composite = composite_key(master_password, keyfile);
    let transformed = transform_key_aes(&composite, &transform_seed, transform_rounds)?;
    let mut master_hasher = Sha256::new();
    master_hasher.update(master_seed);
    master_hasher.update(transformed);
    let master_key = master_hasher.finalize();

    let mut buf = vec![0u8; plaintext.len() + 16];
    buf[..plaintext.len()].copy_from_slice(&plaintext);
    let encryptor = Encryptor::<Aes256>::new_from_slices(&master_key, &encryption_iv)
        .map_err(|_| CoreError::KdbxError("aes encryptor init failed".to_string()))?;
    let ct = encryptor
        .encrypt_padded_mut::<Pkcs7>(&mut buf, plaintext.len())
        .map_err(|_| CoreError::KdbxError("aes encrypt failed".to_string()))?;

    let mut out = Vec::new();
    out.extend_from_slice(&KDBX_SIG1.to_le_bytes());
    out.extend_from_slice(&KDBX_SIG2.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&3u16.to_le_bytes());
    write_header_field_v3(&mut out, 3, &1u32.to_le_bytes());
    write_header_field_v3(&mut out, 4, &master_seed);
    write_header_field_v3(&mut out, 5, &transform_seed);
    write_header_field_v3(&mut out, 6, &transform_rounds.to_le_bytes());
    write_header_field_v3(&mut out, 7, &encryption_iv);
    write_header_field_v3(&mut out, 8, &protected_stream_key);
    write_header_field_v3(&mut out, 9, &stream_start_bytes);
    write_header_field_v3(&mut out, 0, &[0x0D, 0x0A, 0x0D, 0x0A]);
    out.extend_from_slice(ct);
    Ok(out)
}

pub fn build_kdbx4_fixture(
    entries: &[ImportedKdbxEntry],
    master_password: &str,
    keyfile: Option<&[u8]>,
) -> Result<Vec<u8>, CoreError> {
    let mut rng = rand::thread_rng();
    let mut master_seed = [0u8; 32];
    let mut kdf_salt = [0u8; 32];
    let mut encryption_iv = [0u8; 12];
    let mut inner_stream_key = [0u8; 64];
    rng.fill_bytes(&mut master_seed);
    rng.fill_bytes(&mut kdf_salt);
    rng.fill_bytes(&mut encryption_iv);
    rng.fill_bytes(&mut inner_stream_key);

    let mut kdf_dict = Vec::new();
    kdf_dict.extend_from_slice(&0x0100u16.to_le_bytes());
    write_variant_entry(&mut kdf_dict, 0x42, "$UUID", &KDF_ARGON2ID);
    write_variant_entry(&mut kdf_dict, 0x42, "S", &kdf_salt);
    write_variant_entry(&mut kdf_dict, 0x04, "P", &1u32.to_le_bytes());
    write_variant_entry(&mut kdf_dict, 0x05, "M", &(1024u64 * 1024u64).to_le_bytes());
    write_variant_entry(&mut kdf_dict, 0x05, "I", &1u64.to_le_bytes());
    write_variant_entry(&mut kdf_dict, 0x04, "V", &0x13u32.to_le_bytes());
    kdf_dict.push(0x00);

    let mut header = Vec::new();
    header.extend_from_slice(&KDBX_SIG1.to_le_bytes());
    header.extend_from_slice(&KDBX_SIG2.to_le_bytes());
    header.extend_from_slice(&0u16.to_le_bytes());
    header.extend_from_slice(&4u16.to_le_bytes());
    write_header_field_v4(&mut header, 2, &CIPHER_CHACHA20);
    write_header_field_v4(&mut header, 3, &1u32.to_le_bytes());
    write_header_field_v4(&mut header, 4, &master_seed);
    write_header_field_v4(&mut header, 7, &encryption_iv);
    write_header_field_v4(&mut header, 11, &kdf_dict);
    write_header_field_v4(&mut header, 0, &[0x0D, 0x0A, 0x0D, 0x0A]);

    let composite = composite_key(master_password, keyfile);
    let parsed_dict = parse_variant_dict(&kdf_dict)?;
    let transformed = derive_kdbx4_transformed_key(&composite, &parsed_dict)?;

    let mut enc_hasher = Sha256::new();
    enc_hasher.update(master_seed);
    enc_hasher.update(transformed);
    let enc_key = enc_hasher.finalize();

    let mut hmac_hasher = Sha512::new();
    hmac_hasher.update(master_seed);
    hmac_hasher.update(transformed);
    hmac_hasher.update([0x01u8]);
    let hmac_key_64 = hmac_hasher.finalize();

    let header_hmac_key = kdbx4_hmac_block_key(&hmac_key_64, u64::MAX);
    let mut hdr_mac = <Hmac<Sha256> as Mac>::new_from_slice(&header_hmac_key)
        .map_err(|_| CoreError::KdbxError("header hmac init failed".to_string()))?;
    hdr_mac.update(&header);
    let header_hmac = hdr_mac.finalize().into_bytes();

    let mut inner_stream = ProtectedStream::from_chacha20(&inner_stream_key)?;
    let xml = render_entries_xml(entries, &mut inner_stream);

    let mut inner_plain = Vec::new();
    write_header_field_v4(&mut inner_plain, 1, &3u32.to_le_bytes());
    write_header_field_v4(&mut inner_plain, 2, &inner_stream_key);
    write_header_field_v4(&mut inner_plain, 0, &[]);
    inner_plain.extend_from_slice(xml.as_bytes());

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&inner_plain)?;
    let mut payload = gz.finish()?;

    let mut outer_cipher = ChaCha20::new_from_slices(&enc_key, &encryption_iv)
        .map_err(|_| CoreError::KdbxError("chacha20 outer init failed".to_string()))?;
    outer_cipher.apply_keystream(&mut payload);

    let block0_hmac = compute_kdbx4_block_hmac(&hmac_key_64, 0, &payload)?;
    let final_hmac = compute_kdbx4_block_hmac(&hmac_key_64, 1, &[])?;

    let mut out = Vec::new();
    out.extend_from_slice(&header);
    out.extend_from_slice(&Sha256::digest(&header));
    out.extend_from_slice(&header_hmac);
    out.extend_from_slice(&block0_hmac);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&payload);
    out.extend_from_slice(&final_hmac);
    out.extend_from_slice(&0u32.to_le_bytes());
    Ok(out)
}
