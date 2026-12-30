use crate::error::CoreError;
use crate::kdbx_model::{
    CompositeKey, KdbxBinary, KdbxCipher, KdbxDatabase, KdbxDeletedObject, KdbxEntry, KdbxGroup,
    KdbxKdfAlgo, KdbxKdfParams, KdbxMeta, KdbxTimes, KdbxValue,
};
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
use chrono::{DateTime, TimeZone, Utc};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use hmac::{Hmac, Mac};
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};
use rand::RngCore;
use salsa20::Salsa20;
use sha2::{Digest, Sha256, Sha512};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, ErrorKind, Read, Write};
use std::path::Path;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

const KDBX_SIG1: u32 = 0x9AA2_D903;
const KDBX_SIG2: u32 = 0xB54B_FB67;
const SALSA20_IV: [u8; 8] = [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A];
const KDBX4_EPOCH_OFFSET_SECS: i64 = 62_135_596_800;
const HMAC_BLOCK_SIZE: usize = 1024 * 1024;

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

enum ProtectedStream {
    None,
    Salsa20(Salsa20),
    ChaCha20(ChaCha20),
}

impl ProtectedStream {
    fn from_salsa20(key: &[u8]) -> Result<Self, CoreError> {
        let key_hash = Zeroizing::new(Sha256::digest(key).to_vec());
        let cipher = Salsa20::new_from_slices(&key_hash[..], &SALSA20_IV)
            .map_err(|_| CoreError::KdbxError("salsa20 init failed".to_string()))?;
        Ok(Self::Salsa20(cipher))
    }

    fn from_chacha20(key: &[u8]) -> Result<Self, CoreError> {
        let digest = Zeroizing::new(Sha512::digest(key).to_vec());
        let cipher = ChaCha20::new_from_slices(&digest[..32], &digest[32..44])
            .map_err(|_| CoreError::KdbxError("chacha20 stream init failed".to_string()))?;
        Ok(Self::ChaCha20(cipher))
    }

    fn apply(&mut self, data: &mut [u8]) {
        if data.is_empty() {
            return;
        }
        match self {
            Self::None => {}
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
    protected_stream_id: u32,
    stream_start_bytes: Vec<u8>,
    header_end: usize,
}

struct Kdbx4Header {
    minor_version: u16,
    cipher_id: [u8; 16],
    compression_gzip: bool,
    master_seed: Vec<u8>,
    encryption_iv: Vec<u8>,
    kdf_params: BTreeMap<String, Vec<u8>>,
    extra_fields: Vec<(u8, Vec<u8>)>,
    header_end: usize,
}

pub fn file_sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn open_kdbx_file(
    path: &Path,
    composite: &CompositeKey,
) -> Result<(KdbxDatabase, [u8; 32]), CoreError> {
    let bytes = fs::read(path)?;
    let hash = file_sha256(&bytes);
    let db = read_kdbx_bytes(&bytes, composite)?;
    Ok((db, hash))
}

pub fn save_kdbx4_atomic(
    path: &Path,
    db: &KdbxDatabase,
    composite: &CompositeKey,
    create_backup: bool,
) -> Result<[u8; 32], CoreError> {
    let bytes = write_kdbx4_bytes(db, composite)?;
    let hash = file_sha256(&bytes);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let mut suffix = [0u8; 6];
    rand::thread_rng().fill_bytes(&mut suffix);
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("vault.kdbx"),
        hex::encode(suffix)
    );
    let tmp_path = path.with_file_name(tmp_name);

    let create_tmp_res = (|| -> Result<(), CoreError> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    match create_tmp_res {
        Ok(()) => {}
        Err(CoreError::Io(io_err))
            if io_err.kind() == ErrorKind::PermissionDenied && path.exists() =>
        {
            let mut direct = OpenOptions::new().write(true).truncate(true).open(path)?;
            direct.write_all(&bytes)?;
            direct.sync_all()?;
            return Ok(hash);
        }
        Err(other) => return Err(other),
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }

    if create_backup && path.exists() {
        let backup_name = format!(
            "{}.old.kdbx",
            path.file_stem().and_then(|s| s.to_str()).unwrap_or("vault")
        );
        let backup_path = path.with_file_name(backup_name);
        let _ = fs::copy(path, backup_path);
    }

    #[cfg(windows)]
    if path.exists() {
        let _ = fs::remove_file(path);
    }

    fs::rename(&tmp_path, path)?;
    Ok(hash)
}

pub fn read_kdbx_bytes(bytes: &[u8], composite: &CompositeKey) -> Result<KdbxDatabase, CoreError> {
    if bytes.len() < 12 {
        return Err(CoreError::KdbxError("file too short".to_string()));
    }
    let sig1 = u32::from_le_bytes(
        bytes[0..4]
            .try_into()
            .map_err(|_| CoreError::KdbxError("invalid signature".to_string()))?,
    );
    let sig2 = u32::from_le_bytes(
        bytes[4..8]
            .try_into()
            .map_err(|_| CoreError::KdbxError("invalid signature".to_string()))?,
    );
    if sig1 != KDBX_SIG1 || sig2 != KDBX_SIG2 {
        return Err(CoreError::KdbxError("not a kdbx file".to_string()));
    }
    let major_version = u16::from_le_bytes(
        bytes[10..12]
            .try_into()
            .map_err(|_| CoreError::KdbxError("invalid version".to_string()))?,
    );
    match major_version {
        3 => read_kdbx3(bytes, composite),
        4 => read_kdbx4(bytes, composite),
        other => Err(CoreError::KdbxError(format!(
            "unsupported kdbx major version {other}"
        ))),
    }
}

fn transform_key_aes(
    composite: &[u8; 32],
    seed: &[u8; 32],
    rounds: u64,
) -> Result<[u8; 32], CoreError> {
    let cipher = Aes256::new_from_slice(seed)
        .map_err(|_| CoreError::KdbxError("invalid aes kdf seed".to_string()))?;
    let mut left = Block::clone_from_slice(&composite[0..16]);
    let mut right = Block::clone_from_slice(&composite[16..32]);
    for _ in 0..rounds {
        cipher.encrypt_block(&mut left);
        cipher.encrypt_block(&mut right);
    }
    let mut combined = Zeroizing::new([0u8; 32]);
    combined[0..16].copy_from_slice(&left);
    combined[16..32].copy_from_slice(&right);
    let digest = Sha256::digest(&combined[..]);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

fn parse_kdbx3_header(bytes: &[u8]) -> Result<Kdbx3Header, CoreError> {
    let mut pos = 12usize;
    let mut compression_gzip = false;
    let mut master_seed = Vec::new();
    let mut transform_seed = [0u8; 32];
    let mut transform_rounds = 0u64;
    let mut encryption_iv = [0u8; 16];
    let mut protected_stream_key = Vec::new();
    let mut protected_stream_id = 2u32;
    let mut stream_start_bytes = Vec::new();

    while pos + 3 <= bytes.len() {
        let field_id = bytes[pos];
        let field_len = u16::from_le_bytes([bytes[pos + 1], bytes[pos + 2]]) as usize;
        pos += 3;
        if pos + field_len > bytes.len() {
            return Err(CoreError::KdbxError("truncated kdbx3 header".to_string()));
        }
        let field_data = &bytes[pos..pos + field_len];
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
                    protected_stream_id,
                    stream_start_bytes,
                    header_end: pos,
                });
            }
            3 => {
                if field_data.len() == 4 {
                    compression_gzip = u32::from_le_bytes([
                        field_data[0],
                        field_data[1],
                        field_data[2],
                        field_data[3],
                    ]) == 1;
                }
            }
            4 => master_seed = field_data.to_vec(),
            5 => {
                if field_data.len() == 32 {
                    transform_seed.copy_from_slice(field_data);
                }
            }
            6 => {
                if field_data.len() == 8 {
                    transform_rounds = u64::from_le_bytes(
                        field_data
                            .try_into()
                            .map_err(|_| CoreError::KdbxError("invalid rounds".to_string()))?,
                    );
                }
            }
            7 => {
                if field_data.len() == 16 {
                    encryption_iv.copy_from_slice(field_data);
                }
            }
            8 => protected_stream_key = field_data.to_vec(),
            9 => stream_start_bytes = field_data.to_vec(),
            10 if field_data.len() == 4 => {
                protected_stream_id = u32::from_le_bytes([
                    field_data[0],
                    field_data[1],
                    field_data[2],
                    field_data[3],
                ]);
            }
            _ => {}
        }
    }
    Err(CoreError::KdbxError(
        "missing kdbx3 end of header".to_string(),
    ))
}

fn read_kdbx3(bytes: &[u8], composite: &CompositeKey) -> Result<KdbxDatabase, CoreError> {
    let header = parse_kdbx3_header(bytes)?;
    let transformed = Zeroizing::new(transform_key_aes(
        composite.as_bytes(),
        &header.transform_seed,
        header.transform_rounds,
    )?);
    let mut master_hasher = Sha256::new();
    master_hasher.update(&header.master_seed);
    master_hasher.update(&transformed[..]);
    let master_key = Zeroizing::new(master_hasher.finalize().to_vec());

    let mut encrypted = bytes[header.header_end..].to_vec();
    let decryptor = Decryptor::<Aes256>::new_from_slices(&master_key[..], &header.encryption_iv)
        .map_err(|_| CoreError::KdbxError("aes decryptor init failed".to_string()))?;
    let decrypted = decryptor
        .decrypt_padded_mut::<Pkcs7>(&mut encrypted)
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

    let mut pos = header.stream_start_bytes.len();
    let mut payload = Vec::new();
    while pos + 40 <= decrypted.len() {
        pos += 4;
        let expected_hash = &decrypted[pos..pos + 32];
        pos += 32;
        let block_len = u32::from_le_bytes([
            decrypted[pos],
            decrypted[pos + 1],
            decrypted[pos + 2],
            decrypted[pos + 3],
        ]) as usize;
        pos += 4;
        if block_len == 0 {
            break;
        }
        if pos + block_len > decrypted.len() {
            return Err(CoreError::KdbxError(
                "truncated kdbx3 hashed block".to_string(),
            ));
        }
        let block = &decrypted[pos..pos + block_len];
        pos += block_len;
        let actual_hash = Sha256::digest(block);
        if !bool::from(actual_hash.as_slice().ct_eq(expected_hash)) {
            return Err(CoreError::IntegrityError(
                "kdbx3 block sha256 mismatch".to_string(),
            ));
        }
        payload.extend_from_slice(block);
    }

    let xml_bytes = Zeroizing::new(if header.compression_gzip {
        decompress_gzip(&payload)?
    } else {
        payload
    });
    let xml = Zeroizing::new(
        String::from_utf8(xml_bytes.to_vec())
            .map_err(|_| CoreError::KdbxError("invalid kdbx3 utf8 xml".to_string()))?,
    );
    let mut stream = match header.protected_stream_id {
        0 => ProtectedStream::None,
        2 => ProtectedStream::from_salsa20(&header.protected_stream_key)?,
        3 => ProtectedStream::from_chacha20(&header.protected_stream_key)?,
        other => {
            return Err(CoreError::KdbxError(format!(
                "unsupported kdbx3 inner stream {other}"
            )));
        }
    };
    let mut db = parse_kdbx_xml(&xml, &mut stream, BTreeMap::new(), false)?;
    db.cipher = KdbxCipher::Aes256Cbc;
    db.kdf = KdbxKdfParams::standard();
    db.compression_gzip = header.compression_gzip;
    Ok(db)
}

fn parse_variant_dict(raw: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, CoreError> {
    if raw.len() < 3 {
        return Err(CoreError::KdbxError(
            "variant dictionary too short".to_string(),
        ));
    }
    let mut pos = 2usize;
    let mut map = BTreeMap::new();
    while pos < raw.len() {
        let value_type = raw[pos];
        pos += 1;
        if value_type == 0 {
            return Ok(map);
        }
        if pos + 4 > raw.len() {
            return Err(CoreError::KdbxError(
                "truncated variant key len".to_string(),
            ));
        }
        let key_len = u32::from_le_bytes(
            raw[pos..pos + 4]
                .try_into()
                .map_err(|_| CoreError::KdbxError("invalid variant key len".to_string()))?,
        ) as usize;
        pos += 4;
        if pos + key_len + 4 > raw.len() {
            return Err(CoreError::KdbxError("truncated variant entry".to_string()));
        }
        let key = String::from_utf8(raw[pos..pos + key_len].to_vec())
            .map_err(|_| CoreError::KdbxError("non-utf8 variant key".to_string()))?;
        pos += key_len;
        let val_len = u32::from_le_bytes(
            raw[pos..pos + 4]
                .try_into()
                .map_err(|_| CoreError::KdbxError("invalid variant val len".to_string()))?,
        ) as usize;
        pos += 4;
        if pos + val_len > raw.len() {
            return Err(CoreError::KdbxError("truncated variant value".to_string()));
        }
        map.insert(key, raw[pos..pos + val_len].to_vec());
        pos += val_len;
    }
    Err(CoreError::KdbxError(
        "unterminated variant dictionary".to_string(),
    ))
}

fn parse_kdbx4_header(bytes: &[u8]) -> Result<Kdbx4Header, CoreError> {
    let minor_version = u16::from_le_bytes([bytes[8], bytes[9]]);
    let mut pos = 12usize;
    let mut cipher_id = [0u8; 16];
    let mut compression_gzip = false;
    let mut master_seed = Vec::new();
    let mut encryption_iv = Vec::new();
    let mut kdf_params = BTreeMap::new();
    let mut extra_fields = Vec::new();

    while pos + 5 <= bytes.len() {
        let field_id = bytes[pos];
        let field_len = u32::from_le_bytes([
            bytes[pos + 1],
            bytes[pos + 2],
            bytes[pos + 3],
            bytes[pos + 4],
        ]) as usize;
        pos += 5;
        if pos + field_len > bytes.len() {
            return Err(CoreError::KdbxError("truncated kdbx4 header".to_string()));
        }
        let field_data = &bytes[pos..pos + field_len];
        pos += field_len;
        match field_id {
            0 => {
                return Ok(Kdbx4Header {
                    minor_version,
                    cipher_id,
                    compression_gzip,
                    master_seed,
                    encryption_iv,
                    kdf_params,
                    extra_fields,
                    header_end: pos,
                });
            }
            2 => {
                if field_data.len() == 16 {
                    cipher_id.copy_from_slice(field_data);
                }
            }
            3 => {
                if field_data.len() == 4 {
                    compression_gzip = u32::from_le_bytes([
                        field_data[0],
                        field_data[1],
                        field_data[2],
                        field_data[3],
                    ]) == 1;
                }
            }
            4 => master_seed = field_data.to_vec(),
            7 => encryption_iv = field_data.to_vec(),
            11 => kdf_params = parse_variant_dict(field_data)?,
            other => extra_fields.push((other, field_data.to_vec())),
        }
    }
    Err(CoreError::KdbxError(
        "missing kdbx4 end of header".to_string(),
    ))
}

fn read_u64_le(bytes: &[u8]) -> Result<u64, CoreError> {
    if bytes.len() == 8 {
        let arr: [u8; 8] = bytes
            .try_into()
            .map_err(|_| CoreError::KdbxError("invalid u64".to_string()))?;
        Ok(u64::from_le_bytes(arr))
    } else if bytes.len() == 4 {
        let arr: [u8; 4] = bytes
            .try_into()
            .map_err(|_| CoreError::KdbxError("invalid u32".to_string()))?;
        Ok(u64::from(u32::from_le_bytes(arr)))
    } else {
        Err(CoreError::KdbxError(
            "invalid integer kdf param".to_string(),
        ))
    }
}

fn derive_kdbx4_transformed_key(
    composite: &[u8; 32],
    kdf: &BTreeMap<String, Vec<u8>>,
) -> Result<(Zeroizing<[u8; 32]>, KdbxKdfParams), CoreError> {
    let uuid = kdf
        .get("$UUID")
        .ok_or_else(|| CoreError::KdbxError("missing kdf $UUID".to_string()))?;
    if uuid.as_slice() == KDF_AES {
        let seed_vec = kdf
            .get("S")
            .ok_or_else(|| CoreError::KdbxError("missing aes kdf seed".to_string()))?;
        let seed: [u8; 32] = seed_vec
            .as_slice()
            .try_into()
            .map_err(|_| CoreError::KdbxError("invalid aes kdf seed".to_string()))?;
        let rounds = read_u64_le(
            kdf.get("R")
                .ok_or_else(|| CoreError::KdbxError("missing aes kdf rounds".to_string()))?,
        )?;
        let out = Zeroizing::new(transform_key_aes(composite, &seed, rounds)?);
        return Ok((
            out,
            KdbxKdfParams {
                algo: KdbxKdfAlgo::Aes,
                memory_bytes: 0,
                iterations: rounds,
                parallelism: 1,
            },
        ));
    }

    let (algo, model_algo) = if uuid.as_slice() == KDF_ARGON2D {
        (Algorithm::Argon2d, KdbxKdfAlgo::Argon2d)
    } else if uuid.as_slice() == KDF_ARGON2ID {
        (Algorithm::Argon2id, KdbxKdfAlgo::Argon2id)
    } else {
        return Err(CoreError::KdbxError("unsupported kdbx4 kdf".to_string()));
    };

    let salt = kdf
        .get("S")
        .ok_or_else(|| CoreError::KdbxError("missing argon2 salt".to_string()))?;
    let mem_bytes = read_u64_le(
        kdf.get("M")
            .ok_or_else(|| CoreError::KdbxError("missing argon2 memory".to_string()))?,
    )?;
    let iterations = read_u64_le(
        kdf.get("I")
            .ok_or_else(|| CoreError::KdbxError("missing argon2 iterations".to_string()))?,
    )?;
    let lanes = read_u64_le(
        kdf.get("P")
            .ok_or_else(|| CoreError::KdbxError("missing argon2 parallelism".to_string()))?,
    )? as u32;
    let version = match kdf.get("V").and_then(|v| read_u64_le(v).ok()) {
        Some(0x10) => Version::V0x10,
        _ => Version::V0x13,
    };

    let m_kib = (mem_bytes / 1024).max(8) as u32;
    let params = Params::new(m_kib, iterations.max(1) as u32, lanes.max(1), Some(32))
        .map_err(|e| CoreError::KdbxError(format!("invalid argon2 params: {e}")))?;
    let argon2 = Argon2::new(algo, version, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(composite, salt, &mut out[..])
        .map_err(|e| CoreError::KdbxError(format!("argon2 kdf failed: {e}")))?;
    Ok((
        out,
        KdbxKdfParams {
            algo: model_algo,
            memory_bytes: mem_bytes,
            iterations,
            parallelism: lanes.max(1),
        },
    ))
}

fn kdbx4_hmac_block_key(hmac_key_64: &[u8], block_index: u64) -> Zeroizing<[u8; 64]> {
    let mut hasher = Sha512::new();
    hasher.update(block_index.to_le_bytes());
    hasher.update(hmac_key_64);
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&digest);
    out
}

fn compute_kdbx4_block_hmac(
    hmac_key_64: &[u8],
    block_index: u64,
    block_data: &[u8],
) -> Result<[u8; 32], CoreError> {
    let key = kdbx4_hmac_block_key(hmac_key_64, block_index);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key[..])
        .map_err(|_| CoreError::KdbxError("hmac init failed".to_string()))?;
    mac.update(&block_index.to_le_bytes());
    mac.update(&(block_data.len() as u32).to_le_bytes());
    mac.update(block_data);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    Ok(out)
}

fn read_kdbx4_hmac_blocks(data: &[u8], hmac_key_64: &[u8]) -> Result<Vec<u8>, CoreError> {
    let mut pos = 0usize;
    let mut block_index = 0u64;
    let mut payload = Vec::new();
    while pos + 36 <= data.len() {
        let expected_hmac = &data[pos..pos + 32];
        pos += 32;
        let block_len =
            u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + block_len > data.len() {
            return Err(CoreError::KdbxError(
                "truncated kdbx4 hmac block".to_string(),
            ));
        }
        let block = &data[pos..pos + block_len];
        pos += block_len;
        let actual_hmac = compute_kdbx4_block_hmac(hmac_key_64, block_index, block)?;
        if !bool::from(actual_hmac.as_slice().ct_eq(expected_hmac)) {
            return Err(CoreError::IntegrityError(format!(
                "kdbx4 block {block_index} hmac mismatch"
            )));
        }
        if block_len == 0 {
            return Ok(payload);
        }
        payload.extend_from_slice(block);
        block_index += 1;
    }
    Err(CoreError::KdbxError(
        "missing kdbx4 terminating hmac block".to_string(),
    ))
}

struct InnerHeaderParsed {
    stream: ProtectedStream,
    binaries: BTreeMap<usize, KdbxBinary>,
    extra_fields: Vec<(u8, Vec<u8>)>,
    xml_offset: usize,
}

fn parse_kdbx4_inner_header(raw: &[u8]) -> Result<InnerHeaderParsed, CoreError> {
    let mut pos = 0usize;
    let mut stream_id = 0u32;
    let mut stream_key = Zeroizing::new(Vec::new());
    let mut binaries = BTreeMap::new();
    let mut extra_fields = Vec::new();
    let mut next_bin_idx = 0usize;

    while pos + 5 <= raw.len() {
        let field_id = raw[pos];
        let field_len =
            u32::from_le_bytes([raw[pos + 1], raw[pos + 2], raw[pos + 3], raw[pos + 4]]) as usize;
        pos += 5;
        if pos + field_len > raw.len() {
            return Err(CoreError::KdbxError(
                "truncated kdbx4 inner header".to_string(),
            ));
        }
        let field_data = &raw[pos..pos + field_len];
        pos += field_len;
        match field_id {
            0 => {
                let stream = match stream_id {
                    0 => ProtectedStream::None,
                    2 => ProtectedStream::from_salsa20(&stream_key)?,
                    3 => ProtectedStream::from_chacha20(&stream_key)?,
                    other => {
                        return Err(CoreError::KdbxError(format!(
                            "unsupported inner stream id {other}"
                        )));
                    }
                };
                return Ok(InnerHeaderParsed {
                    stream,
                    binaries,
                    extra_fields,
                    xml_offset: pos,
                });
            }
            1 => {
                if field_data.len() == 4 {
                    stream_id = u32::from_le_bytes([
                        field_data[0],
                        field_data[1],
                        field_data[2],
                        field_data[3],
                    ]);
                }
            }
            2 => *stream_key = field_data.to_vec(),
            3 if !field_data.is_empty() => {
                let protected = (field_data[0] & 0x01) != 0;
                binaries.insert(
                    next_bin_idx,
                    KdbxBinary {
                        data: Zeroizing::new(field_data[1..].to_vec()),
                        memory_protected: protected,
                    },
                );
                next_bin_idx += 1;
            }
            other => extra_fields.push((other, field_data.to_vec())),
        }
    }
    Err(CoreError::KdbxError(
        "missing kdbx4 inner header terminator".to_string(),
    ))
}

fn read_kdbx4(bytes: &[u8], composite: &CompositeKey) -> Result<KdbxDatabase, CoreError> {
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
    if !bool::from(actual_sha.as_slice().ct_eq(expected_sha)) {
        return Err(CoreError::IntegrityError(
            "kdbx4 header sha256 mismatch".to_string(),
        ));
    }

    let (transformed, kdf_model) =
        derive_kdbx4_transformed_key(composite.as_bytes(), &header.kdf_params)?;

    let mut enc_hasher = Sha256::new();
    enc_hasher.update(&header.master_seed);
    enc_hasher.update(&transformed[..]);
    let enc_key = Zeroizing::new(enc_hasher.finalize().to_vec());

    let mut hmac_hasher = Sha512::new();
    hmac_hasher.update(&header.master_seed);
    hmac_hasher.update(&transformed[..]);
    hmac_hasher.update([0x01u8]);
    let hmac_key_64 = Zeroizing::new(hmac_hasher.finalize().to_vec());

    let header_hmac_key = kdbx4_hmac_block_key(&hmac_key_64[..], u64::MAX);
    let mut hdr_mac = <Hmac<Sha256> as Mac>::new_from_slice(&header_hmac_key[..])
        .map_err(|_| CoreError::KdbxError("header hmac init failed".to_string()))?;
    hdr_mac.update(header_raw);
    let actual_hmac = hdr_mac.finalize().into_bytes();
    if !bool::from(actual_hmac.as_slice().ct_eq(expected_hmac)) {
        return Err(CoreError::AuthFailed);
    }

    let mut ciphertext =
        read_kdbx4_hmac_blocks(&bytes[header.header_end + 64..], &hmac_key_64[..])?;
    let (decrypted, cipher_kind) = if header.cipher_id == CIPHER_CHACHA20 {
        let mut cipher = ChaCha20::new_from_slices(&enc_key[..], &header.encryption_iv)
            .map_err(|_| CoreError::KdbxError("chacha20 outer init failed".to_string()))?;
        cipher.apply_keystream(&mut ciphertext);
        (Zeroizing::new(ciphertext), KdbxCipher::ChaCha20)
    } else if header.cipher_id == CIPHER_AES256_CBC {
        let decryptor = Decryptor::<Aes256>::new_from_slices(&enc_key[..], &header.encryption_iv)
            .map_err(|_| CoreError::KdbxError("aes outer init failed".to_string()))?;
        let plain = decryptor
            .decrypt_padded_mut::<Pkcs7>(&mut ciphertext)
            .map_err(|_| CoreError::AuthFailed)?
            .to_vec();
        (Zeroizing::new(plain), KdbxCipher::Aes256Cbc)
    } else {
        return Err(CoreError::KdbxError(
            "unsupported kdbx4 outer cipher".to_string(),
        ));
    };

    let decompressed = Zeroizing::new(if header.compression_gzip {
        decompress_gzip(&decrypted)?
    } else {
        decrypted.to_vec()
    });

    let mut inner = parse_kdbx4_inner_header(&decompressed)?;
    let xml = Zeroizing::new(
        String::from_utf8(decompressed[inner.xml_offset..].to_vec())
            .map_err(|_| CoreError::KdbxError("invalid kdbx4 xml utf8".to_string()))?,
    );
    let mut db = parse_kdbx_xml(&xml, &mut inner.stream, inner.binaries, true)?;
    db.minor_version = header.minor_version;
    db.cipher = cipher_kind;
    db.kdf = kdf_model;
    db.compression_gzip = header.compression_gzip;
    db.extra_outer_fields = header.extra_fields;
    db.extra_inner_fields = inner.extra_fields;
    Ok(db)
}

fn decompress_gzip(raw: &[u8]) -> Result<Vec<u8>, CoreError> {
    let mut decoder = GzDecoder::new(raw);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|err| CoreError::KdbxError(format!("gzip decode failed: {err}")))?;
    Ok(out)
}

fn decode_kdbx_uuid(text: &str) -> Option<Uuid> {
    let bytes = B64.decode(text.trim().as_bytes()).ok()?;
    let arr: [u8; 16] = bytes.try_into().ok()?;
    Some(Uuid::from_bytes(arr))
}

fn encode_kdbx_uuid(uuid: Uuid) -> String {
    B64.encode(uuid.as_bytes())
}

fn decode_kdbx_datetime(text: &str, is_kdbx4: bool) -> DateTime<Utc> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Utc::now();
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return dt.with_timezone(&Utc);
    }
    if is_kdbx4 || !trimmed.contains('-') {
        if let Ok(raw) = B64.decode(trimmed.as_bytes()) {
            if raw.len() == 8 {
                if let Ok(arr) = <[u8; 8]>::try_from(raw.as_slice()) {
                    let secs_since_0001 = i64::from_le_bytes(arr);
                    let unix_secs = secs_since_0001.saturating_sub(KDBX4_EPOCH_OFFSET_SECS);
                    if let Some(dt) = Utc.timestamp_opt(unix_secs, 0).single() {
                        return dt;
                    }
                }
            }
        }
    }
    Utc::now()
}

fn encode_kdbx4_datetime(dt: DateTime<Utc>) -> String {
    let secs_since_0001 = dt.timestamp().saturating_add(KDBX4_EPOCH_OFFSET_SECS);
    B64.encode(secs_since_0001.to_le_bytes())
}

enum ExtraOwner {
    Meta,
    Group,
    Entry,
}

fn is_modeled_meta_tag(tag: &str) -> bool {
    matches!(
        tag,
        "Generator"
            | "DatabaseName"
            | "DatabaseDescription"
            | "DefaultUserName"
            | "MemoryProtection"
            | "Binaries"
            | "RecycleBinEnabled"
            | "RecycleBinUUID"
            | "HistoryMaxItems"
            | "HistoryMaxSize"
            | "SettingsChanged"
            | "CustomData"
            | "HeaderHash"
    )
}

fn is_modeled_group_tag(tag: &str) -> bool {
    matches!(
        tag,
        "UUID"
            | "Name"
            | "Notes"
            | "Tags"
            | "IconID"
            | "Times"
            | "IsExpanded"
            | "CustomData"
            | "Entry"
            | "Group"
    )
}

fn is_modeled_entry_tag(tag: &str) -> bool {
    matches!(
        tag,
        "UUID"
            | "IconID"
            | "ForegroundColor"
            | "BackgroundColor"
            | "OverrideURL"
            | "Tags"
            | "Times"
            | "String"
            | "Binary"
            | "CustomData"
            | "History"
    )
}

fn extra_owner_for(parent: &str, tag: &str) -> Option<ExtraOwner> {
    if parent == "Meta" && !is_modeled_meta_tag(tag) {
        Some(ExtraOwner::Meta)
    } else if parent == "Group" && !is_modeled_group_tag(tag) {
        Some(ExtraOwner::Group)
    } else if parent == "Entry" && !is_modeled_entry_tag(tag) {
        Some(ExtraOwner::Entry)
    } else {
        None
    }
}

fn has_extra_tag(extras: &[String], tag: &str) -> bool {
    let open_gt = format!("<{tag}>");
    let open_sp = format!("<{tag} ");
    let open_sl = format!("<{tag}/>");
    extras
        .iter()
        .any(|s| s.starts_with(&open_gt) || s.starts_with(&open_sp) || s.starts_with(&open_sl))
}

fn write_extra_xml<W: Write>(writer: &mut Writer<W>, extras: &[String]) -> Result<(), CoreError> {
    for raw in extras {
        writer
            .get_mut()
            .write_all(raw.as_bytes())
            .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    }
    Ok(())
}

fn parse_kdbx_xml(
    xml: &str,
    stream: &mut ProtectedStream,
    mut binaries: BTreeMap<usize, KdbxBinary>,
    is_kdbx4: bool,
) -> Result<KdbxDatabase, CoreError> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut meta = KdbxMeta::default();
    let mut root_group: Option<KdbxGroup> = None;
    let mut deleted_objects = Vec::new();

    let mut path_stack: Vec<String> = Vec::new();
    let mut group_stack: Vec<KdbxGroup> = Vec::new();
    let mut entry_stack: Vec<KdbxEntry> = Vec::new();

    let mut cur_str_key = String::new();
    let mut cur_str_val = Zeroizing::new(String::new());
    let mut cur_str_protected = false;
    let mut cur_custom_key = String::new();
    let mut cur_custom_val = String::new();
    let mut cur_custom_mtime: Option<DateTime<Utc>> = None;
    let mut cur_bin_id: Option<usize> = None;
    let mut cur_bin_compressed = false;
    let mut cur_bin_b64 = String::new();
    let mut cur_del_uuid: Option<Uuid> = None;
    let mut cur_del_time = Utc::now();
    let mut text_buf = String::new();
    let mut raw_capture: Option<(ExtraOwner, usize, Writer<Vec<u8>>)> = None;

    loop {
        let ev = match reader.read_event_into(&mut buf) {
            Ok(ev) => ev,
            Err(err) => {
                return Err(CoreError::KdbxError(format!("xml parse error: {err}")));
            }
        };
        if let Some((owner, mut depth, mut cap_writer)) = raw_capture.take() {
            let mut finished = false;
            match ev {
                Event::Start(e) => {
                    depth += 1;
                    cap_writer
                        .write_event(Event::Start(e))
                        .map_err(|err| CoreError::KdbxError(err.to_string()))?;
                }
                Event::End(e) => {
                    cap_writer
                        .write_event(Event::End(e))
                        .map_err(|err| CoreError::KdbxError(err.to_string()))?;
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        finished = true;
                    }
                }
                Event::Eof => {
                    return Err(CoreError::KdbxError(
                        "unexpected eof in xml subtree".to_string(),
                    ));
                }
                other => {
                    cap_writer
                        .write_event(other)
                        .map_err(|err| CoreError::KdbxError(err.to_string()))?;
                }
            }
            if finished {
                let raw = String::from_utf8_lossy(&cap_writer.into_inner()).into_owned();
                match owner {
                    ExtraOwner::Meta => meta.extra_xml.push(raw),
                    ExtraOwner::Group => {
                        if let Some(group) = group_stack.last_mut() {
                            group.extra_xml.push(raw);
                        }
                    }
                    ExtraOwner::Entry => {
                        if let Some(entry) = entry_stack.last_mut() {
                            entry.extra_xml.push(raw);
                        }
                    }
                }
            } else {
                raw_capture = Some((owner, depth, cap_writer));
            }
            buf.clear();
            continue;
        }
        match ev {
            Event::Start(e) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                let parent = path_stack.last().map(String::as_str).unwrap_or("");
                if let Some(owner) = extra_owner_for(parent, &tag) {
                    let mut cap_writer = Writer::new(Vec::new());
                    cap_writer
                        .write_event(Event::Start(e))
                        .map_err(|err| CoreError::KdbxError(err.to_string()))?;
                    raw_capture = Some((owner, 1, cap_writer));
                    text_buf.clear();
                    buf.clear();
                    continue;
                }
                text_buf.clear();

                match tag.as_str() {
                    "Group" => {
                        group_stack.push(KdbxGroup::new(""));
                    }
                    "Entry" => {
                        let mut entry = KdbxEntry::new("");
                        entry.strings.clear();
                        entry_stack.push(entry);
                    }
                    "String" => {
                        cur_str_key.clear();
                        cur_str_val.clear();
                        cur_str_protected = false;
                    }
                    "Value" if parent == "String" => {
                        for attr in e.attributes().flatten() {
                            if attr.key.as_ref() == b"Protected" {
                                if let Ok(v) = attr.unescape_value() {
                                    cur_str_protected = v.eq_ignore_ascii_case("true");
                                }
                            }
                        }
                    }
                    "Binary" if parent == "Binaries" => {
                        cur_bin_id = None;
                        cur_bin_compressed = false;
                        cur_bin_b64.clear();
                        for attr in e.attributes().flatten() {
                            if attr.key.as_ref() == b"ID" {
                                if let Ok(v) = attr.unescape_value() {
                                    cur_bin_id = v.parse::<usize>().ok();
                                }
                            } else if attr.key.as_ref() == b"Compressed" {
                                if let Ok(v) = attr.unescape_value() {
                                    cur_bin_compressed = v.eq_ignore_ascii_case("true");
                                }
                            }
                        }
                    }
                    "Binary" if parent == "Entry" => {
                        cur_str_key.clear();
                    }
                    "Value" if parent == "Binary" => {
                        for attr in e.attributes().flatten() {
                            if attr.key.as_ref() == b"Ref" {
                                if let Ok(v) = attr.unescape_value() {
                                    if let Ok(idx) = v.parse::<usize>() {
                                        if let Some(entry) = entry_stack.last_mut() {
                                            if !cur_str_key.is_empty() {
                                                entry.binary_refs.insert(cur_str_key.clone(), idx);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    "Item" if parent == "CustomData" => {
                        cur_custom_key.clear();
                        cur_custom_val.clear();
                        cur_custom_mtime = None;
                    }
                    "DeletedObject" => {
                        cur_del_uuid = None;
                        cur_del_time = Utc::now();
                    }
                    _ => {}
                }
                path_stack.push(tag);
            }
            Event::Empty(e) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                let parent = path_stack.last().map(String::as_str).unwrap_or("");
                if let Some(owner) = extra_owner_for(parent, &tag) {
                    let mut cap_writer = Writer::new(Vec::new());
                    cap_writer
                        .write_event(Event::Empty(e))
                        .map_err(|err| CoreError::KdbxError(err.to_string()))?;
                    let raw = String::from_utf8_lossy(&cap_writer.into_inner()).into_owned();
                    match owner {
                        ExtraOwner::Meta => meta.extra_xml.push(raw),
                        ExtraOwner::Group => {
                            if let Some(group) = group_stack.last_mut() {
                                group.extra_xml.push(raw);
                            }
                        }
                        ExtraOwner::Entry => {
                            if let Some(entry) = entry_stack.last_mut() {
                                entry.extra_xml.push(raw);
                            }
                        }
                    }
                    buf.clear();
                    continue;
                }
                if tag == "Value" && parent == "String" {
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == b"Protected" {
                            if let Ok(v) = attr.unescape_value() {
                                cur_str_protected = v.eq_ignore_ascii_case("true");
                            }
                        }
                    }
                    cur_str_val.clear();
                } else if tag == "Value" && parent == "Binary" {
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == b"Ref" {
                            if let Ok(v) = attr.unescape_value() {
                                if let Ok(idx) = v.parse::<usize>() {
                                    if let Some(entry) = entry_stack.last_mut() {
                                        if !cur_str_key.is_empty() {
                                            entry.binary_refs.insert(cur_str_key.clone(), idx);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Event::Text(t) => {
                if let Ok(unescaped) = t.unescape() {
                    text_buf.push_str(unescaped.as_ref());
                }
            }
            Event::CData(c) => {
                if let Ok(s) = std::str::from_utf8(c.as_ref()) {
                    text_buf.push_str(s);
                }
            }
            Event::End(e) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                path_stack.pop();
                let parent = path_stack.last().map(String::as_str).unwrap_or("");
                let grand = path_stack
                    .len()
                    .checked_sub(2)
                    .and_then(|i| path_stack.get(i))
                    .map(String::as_str)
                    .unwrap_or("");

                match (parent, tag.as_str()) {
                    ("Meta", "Generator") => meta.generator = text_buf.trim().to_string(),
                    ("Meta", "DatabaseName") => meta.database_name = text_buf.trim().to_string(),
                    ("Meta", "DatabaseDescription") => {
                        meta.database_description = text_buf.trim().to_string();
                    }
                    ("Meta", "DefaultUserName") => {
                        meta.default_username = text_buf.trim().to_string();
                    }
                    ("Meta", "RecycleBinEnabled") => {
                        meta.recycle_bin_enabled = text_buf.trim().eq_ignore_ascii_case("true");
                    }
                    ("Meta", "RecycleBinUUID") => {
                        if let Some(u) = decode_kdbx_uuid(&text_buf) {
                            meta.recycle_bin_uuid = u;
                        }
                    }
                    ("Meta", "HistoryMaxItems") => {
                        if let Ok(n) = text_buf.trim().parse::<usize>() {
                            meta.history_max_items = n;
                        }
                    }
                    ("Meta", "HistoryMaxSize") => {
                        if let Ok(n) = text_buf.trim().parse::<usize>() {
                            meta.history_max_size = n;
                        }
                    }
                    ("Meta", "SettingsChanged") => {
                        meta.settings_changed = decode_kdbx_datetime(&text_buf, is_kdbx4);
                    }
                    ("MemoryProtection", "ProtectTitle") => {
                        meta.protect_title = text_buf.trim().eq_ignore_ascii_case("true");
                    }
                    ("MemoryProtection", "ProtectUserName") => {
                        meta.protect_username = text_buf.trim().eq_ignore_ascii_case("true");
                    }
                    ("MemoryProtection", "ProtectPassword") => {
                        meta.protect_password = text_buf.trim().eq_ignore_ascii_case("true");
                    }
                    ("MemoryProtection", "ProtectURL") => {
                        meta.protect_url = text_buf.trim().eq_ignore_ascii_case("true");
                    }
                    ("MemoryProtection", "ProtectNotes") => {
                        meta.protect_notes = text_buf.trim().eq_ignore_ascii_case("true");
                    }
                    ("Binaries", "Binary") => {
                        if let Some(id) = cur_bin_id {
                            let compact: String =
                                text_buf.chars().filter(|c| !c.is_whitespace()).collect();
                            if let Ok(decoded) = B64.decode(compact.as_bytes()) {
                                let final_bytes = if cur_bin_compressed {
                                    decompress_gzip(&decoded).unwrap_or(decoded)
                                } else {
                                    decoded
                                };
                                binaries.insert(
                                    id,
                                    KdbxBinary {
                                        data: Zeroizing::new(final_bytes),
                                        memory_protected: false,
                                    },
                                );
                            }
                        }
                    }
                    ("Item", "Key") if grand == "CustomData" => {
                        cur_custom_key = text_buf.clone();
                    }
                    ("Item", "Value") if grand == "CustomData" => {
                        cur_custom_val = text_buf.clone();
                    }
                    ("Item", "LastModificationTime") if grand == "CustomData" => {
                        cur_custom_mtime = Some(decode_kdbx_datetime(&text_buf, is_kdbx4));
                    }
                    ("CustomData", "Item") => {
                        if !cur_custom_key.is_empty() {
                            if grand == "Entry" {
                                if let Some(entry) = entry_stack.last_mut() {
                                    entry
                                        .custom_data
                                        .insert(cur_custom_key.clone(), cur_custom_val.clone());
                                    if let Some(mt) = cur_custom_mtime {
                                        entry.custom_data_mtime.insert(cur_custom_key.clone(), mt);
                                    }
                                }
                            } else if grand == "Group" {
                                if let Some(group) = group_stack.last_mut() {
                                    group
                                        .custom_data
                                        .insert(cur_custom_key.clone(), cur_custom_val.clone());
                                    if let Some(mt) = cur_custom_mtime {
                                        group.custom_data_mtime.insert(cur_custom_key.clone(), mt);
                                    }
                                }
                            } else if grand == "Meta" {
                                meta.custom_data
                                    .insert(cur_custom_key.clone(), cur_custom_val.clone());
                                if let Some(mt) = cur_custom_mtime {
                                    meta.custom_data_mtime.insert(cur_custom_key.clone(), mt);
                                }
                            }
                        }
                    }
                    ("DeletedObject", "UUID") => {
                        cur_del_uuid = decode_kdbx_uuid(&text_buf);
                    }
                    ("DeletedObject", "DeletionTime") => {
                        cur_del_time = decode_kdbx_datetime(&text_buf, is_kdbx4);
                    }
                    ("DeletedObjects", "DeletedObject") => {
                        if let Some(uuid) = cur_del_uuid {
                            deleted_objects.push(KdbxDeletedObject {
                                uuid,
                                deletion_time: cur_del_time,
                            });
                        }
                    }
                    ("String", "Key") => {
                        cur_str_key = text_buf.clone();
                    }
                    ("String", "Value") => {
                        if cur_str_protected && !text_buf.trim().is_empty() {
                            let mut raw = Zeroizing::new(
                                B64.decode(text_buf.trim().as_bytes()).map_err(|_| {
                                    CoreError::KdbxError("invalid protected base64".to_string())
                                })?,
                            );
                            stream.apply(&mut raw);
                            *cur_str_val = String::from_utf8_lossy(&raw).into_owned();
                        } else {
                            *cur_str_val = text_buf.clone();
                        }
                    }
                    ("Entry", "String") => {
                        if let Some(entry) = entry_stack.last_mut() {
                            if !cur_str_key.is_empty() {
                                entry.strings.insert(
                                    cur_str_key.clone(),
                                    KdbxValue {
                                        value: cur_str_val.clone(),
                                        protected: cur_str_protected,
                                    },
                                );
                            }
                        }
                    }
                    ("Binary", "Key") => {
                        cur_str_key = text_buf.clone();
                    }
                    ("Entry", "UUID") => {
                        if let (Some(entry), Some(u)) =
                            (entry_stack.last_mut(), decode_kdbx_uuid(&text_buf))
                        {
                            entry.uuid = u;
                        }
                    }
                    ("Entry", "IconID") => {
                        if let (Some(entry), Ok(id)) =
                            (entry_stack.last_mut(), text_buf.trim().parse::<u32>())
                        {
                            entry.icon_id = id;
                        }
                    }
                    ("Entry", "Tags") => {
                        if let Some(entry) = entry_stack.last_mut() {
                            entry.tags = text_buf.trim().to_string();
                        }
                    }
                    ("Entry", "ForegroundColor") => {
                        if let Some(entry) = entry_stack.last_mut() {
                            entry.foreground_color = text_buf.trim().to_string();
                        }
                    }
                    ("Entry", "BackgroundColor") => {
                        if let Some(entry) = entry_stack.last_mut() {
                            entry.background_color = text_buf.trim().to_string();
                        }
                    }
                    ("Entry", "OverrideURL") => {
                        if let Some(entry) = entry_stack.last_mut() {
                            entry.override_url = text_buf.trim().to_string();
                        }
                    }
                    ("Times", field) => {
                        let target_times: Option<&mut KdbxTimes> = if grand == "Entry" {
                            entry_stack.last_mut().map(|en| &mut en.times)
                        } else if grand == "Group" {
                            group_stack.last_mut().map(|gr| &mut gr.times)
                        } else {
                            None
                        };
                        if let Some(t) = target_times {
                            apply_time_field(t, field, &text_buf, is_kdbx4);
                        }
                    }
                    ("Group", "UUID") => {
                        if let (Some(group), Some(u)) =
                            (group_stack.last_mut(), decode_kdbx_uuid(&text_buf))
                        {
                            group.uuid = u;
                        }
                    }
                    ("Group", "Name") => {
                        if let Some(group) = group_stack.last_mut() {
                            group.name = text_buf.trim().to_string();
                        }
                    }
                    ("Group", "Notes") => {
                        if let Some(group) = group_stack.last_mut() {
                            group.notes = text_buf.clone();
                        }
                    }
                    ("Group", "Tags") => {
                        if let Some(group) = group_stack.last_mut() {
                            group.tags = text_buf.trim().to_string();
                        }
                    }
                    ("Group", "IconID") => {
                        if let (Some(group), Ok(id)) =
                            (group_stack.last_mut(), text_buf.trim().parse::<u32>())
                        {
                            group.icon_id = id;
                        }
                    }
                    ("Group", "IsExpanded") => {
                        if let Some(group) = group_stack.last_mut() {
                            group.is_expanded = text_buf.trim().eq_ignore_ascii_case("true");
                        }
                    }
                    ("History", "Entry") => {
                        if let Some(hist_entry) = entry_stack.pop() {
                            if let Some(owner) = entry_stack.last_mut() {
                                owner.history.push(hist_entry);
                            }
                        }
                    }
                    ("Group", "Entry") => {
                        if let Some(finished_entry) = entry_stack.pop() {
                            if let Some(group) = group_stack.last_mut() {
                                group.entries.push(finished_entry);
                            }
                        }
                    }
                    ("Group", "Group") => {
                        if let Some(child_group) = group_stack.pop() {
                            if let Some(parent_group) = group_stack.last_mut() {
                                parent_group.groups.push(child_group);
                            }
                        }
                    }
                    ("Root", "Group") => {
                        if let Some(top) = group_stack.pop() {
                            root_group = Some(top);
                        }
                    }
                    _ => {}
                }
                text_buf.clear();
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }

    let root = root_group.unwrap_or_else(|| KdbxGroup::new("Root"));
    Ok(KdbxDatabase {
        minor_version: 0,
        cipher: KdbxCipher::Aes256Cbc,
        kdf: KdbxKdfParams::standard(),
        compression_gzip: true,
        meta,
        root,
        deleted_objects,
        binaries,
        extra_outer_fields: Vec::new(),
        extra_inner_fields: Vec::new(),
    })
}

fn apply_time_field(times: &mut KdbxTimes, field: &str, text: &str, is_kdbx4: bool) {
    match field {
        "CreationTime" => times.creation_time = decode_kdbx_datetime(text, is_kdbx4),
        "LastModificationTime" => {
            times.last_modification_time = decode_kdbx_datetime(text, is_kdbx4);
        }
        "LastAccessTime" => times.last_access_time = decode_kdbx_datetime(text, is_kdbx4),
        "ExpiryTime" => times.expiry_time = decode_kdbx_datetime(text, is_kdbx4),
        "Expires" => times.expires = text.trim().eq_ignore_ascii_case("true"),
        "UsageCount" => {
            if let Ok(n) = text.trim().parse::<u64>() {
                times.usage_count = n;
            }
        }
        "LocationChanged" => times.location_changed = decode_kdbx_datetime(text, is_kdbx4),
        _ => {}
    }
}

fn write_header_field_v4(out: &mut Vec<u8>, id: u8, data: &[u8]) {
    out.push(id);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

fn write_variant_entry(out: &mut Vec<u8>, val_type: u8, key: &str, val: &[u8]) {
    out.push(val_type);
    out.extend_from_slice(&(key.len() as u32).to_le_bytes());
    out.extend_from_slice(key.as_bytes());
    out.extend_from_slice(&(val.len() as u32).to_le_bytes());
    out.extend_from_slice(val);
}

fn write_text_elem<W: Write>(
    writer: &mut Writer<W>,
    name: &str,
    value: &str,
) -> Result<(), CoreError> {
    if value.is_empty() {
        writer
            .write_event(Event::Empty(BytesStart::new(name)))
            .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    } else {
        writer
            .write_event(Event::Start(BytesStart::new(name)))
            .map_err(|e| CoreError::KdbxError(e.to_string()))?;
        writer
            .write_event(Event::Text(BytesText::new(value)))
            .map_err(|e| CoreError::KdbxError(e.to_string()))?;
        writer
            .write_event(Event::End(BytesEnd::new(name)))
            .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    }
    Ok(())
}

fn write_times_xml<W: Write>(writer: &mut Writer<W>, times: &KdbxTimes) -> Result<(), CoreError> {
    writer
        .write_event(Event::Start(BytesStart::new("Times")))
        .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    write_text_elem(
        writer,
        "LastModificationTime",
        &encode_kdbx4_datetime(times.last_modification_time),
    )?;
    write_text_elem(
        writer,
        "CreationTime",
        &encode_kdbx4_datetime(times.creation_time),
    )?;
    write_text_elem(
        writer,
        "LastAccessTime",
        &encode_kdbx4_datetime(times.last_access_time),
    )?;
    write_text_elem(
        writer,
        "ExpiryTime",
        &encode_kdbx4_datetime(times.expiry_time),
    )?;
    write_text_elem(
        writer,
        "Expires",
        if times.expires { "True" } else { "False" },
    )?;
    write_text_elem(writer, "UsageCount", &times.usage_count.to_string())?;
    write_text_elem(
        writer,
        "LocationChanged",
        &encode_kdbx4_datetime(times.location_changed),
    )?;
    writer
        .write_event(Event::End(BytesEnd::new("Times")))
        .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    Ok(())
}

fn write_custom_data_xml<W: Write>(
    writer: &mut Writer<W>,
    custom_data: &BTreeMap<String, String>,
    custom_data_mtime: &BTreeMap<String, DateTime<Utc>>,
) -> Result<(), CoreError> {
    if custom_data.is_empty() {
        return Ok(());
    }
    writer
        .write_event(Event::Start(BytesStart::new("CustomData")))
        .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    for (k, v) in custom_data {
        writer
            .write_event(Event::Start(BytesStart::new("Item")))
            .map_err(|e| CoreError::KdbxError(e.to_string()))?;
        write_text_elem(writer, "Key", k)?;
        write_text_elem(writer, "Value", v)?;
        if let Some(mt) = custom_data_mtime.get(k) {
            write_text_elem(writer, "LastModificationTime", &encode_kdbx4_datetime(*mt))?;
        }
        writer
            .write_event(Event::End(BytesEnd::new("Item")))
            .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    }
    writer
        .write_event(Event::End(BytesEnd::new("CustomData")))
        .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    Ok(())
}

fn write_entry_xml<W: Write>(
    writer: &mut Writer<W>,
    entry: &KdbxEntry,
    meta: &KdbxMeta,
    stream: &mut ProtectedStream,
    bin_map: &BTreeMap<usize, usize>,
    include_history: bool,
) -> Result<(), CoreError> {
    writer
        .write_event(Event::Start(BytesStart::new("Entry")))
        .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    write_text_elem(writer, "UUID", &encode_kdbx_uuid(entry.uuid))?;
    write_text_elem(writer, "IconID", &entry.icon_id.to_string())?;
    write_text_elem(writer, "ForegroundColor", &entry.foreground_color)?;
    write_text_elem(writer, "BackgroundColor", &entry.background_color)?;
    write_text_elem(writer, "OverrideURL", &entry.override_url)?;
    write_text_elem(writer, "Tags", &entry.tags)?;
    write_times_xml(writer, &entry.times)?;

    for (k, v) in &entry.strings {
        writer
            .write_event(Event::Start(BytesStart::new("String")))
            .map_err(|e| CoreError::KdbxError(e.to_string()))?;
        write_text_elem(writer, "Key", k)?;

        let protect = v.protected
            || (k == "Password" && meta.protect_password)
            || (k == "Title" && meta.protect_title)
            || (k == "UserName" && meta.protect_username)
            || (k == "URL" && meta.protect_url)
            || (k == "Notes" && meta.protect_notes);

        let mut val_tag = BytesStart::new("Value");
        if protect {
            val_tag.push_attribute(("Protected", "True"));
        }
        if v.value.is_empty() {
            writer
                .write_event(Event::Empty(val_tag))
                .map_err(|e| CoreError::KdbxError(e.to_string()))?;
        } else {
            writer
                .write_event(Event::Start(val_tag))
                .map_err(|e| CoreError::KdbxError(e.to_string()))?;
            if protect {
                let mut buf = Zeroizing::new(v.value.as_bytes().to_vec());
                stream.apply(&mut buf);
                let encoded = B64.encode(&buf[..]);
                writer
                    .write_event(Event::Text(BytesText::new(&encoded)))
                    .map_err(|e| CoreError::KdbxError(e.to_string()))?;
            } else {
                writer
                    .write_event(Event::Text(BytesText::new(v.value.as_str())))
                    .map_err(|e| CoreError::KdbxError(e.to_string()))?;
            }
            writer
                .write_event(Event::End(BytesEnd::new("Value")))
                .map_err(|e| CoreError::KdbxError(e.to_string()))?;
        }

        writer
            .write_event(Event::End(BytesEnd::new("String")))
            .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    }

    for (name, bin_ref) in &entry.binary_refs {
        let mapped_ref = bin_map.get(bin_ref).copied().unwrap_or(*bin_ref);
        writer
            .write_event(Event::Start(BytesStart::new("Binary")))
            .map_err(|e| CoreError::KdbxError(e.to_string()))?;
        write_text_elem(writer, "Key", name)?;
        let mut ref_tag = BytesStart::new("Value");
        let ref_str = mapped_ref.to_string();
        ref_tag.push_attribute(("Ref", ref_str.as_str()));
        writer
            .write_event(Event::Empty(ref_tag))
            .map_err(|e| CoreError::KdbxError(e.to_string()))?;
        writer
            .write_event(Event::End(BytesEnd::new("Binary")))
            .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    }

    if !has_extra_tag(&entry.extra_xml, "AutoType") {
        writer
            .write_event(Event::Start(BytesStart::new("AutoType")))
            .map_err(|e| CoreError::KdbxError(e.to_string()))?;
        write_text_elem(writer, "Enabled", "True")?;
        write_text_elem(writer, "DataTransferObfuscation", "0")?;
        writer
            .write_event(Event::End(BytesEnd::new("AutoType")))
            .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    }
    write_extra_xml(writer, &entry.extra_xml)?;

    write_custom_data_xml(writer, &entry.custom_data, &entry.custom_data_mtime)?;

    if include_history {
        writer
            .write_event(Event::Start(BytesStart::new("History")))
            .map_err(|e| CoreError::KdbxError(e.to_string()))?;
        for hist in &entry.history {
            write_entry_xml(writer, hist, meta, stream, bin_map, false)?;
        }
        writer
            .write_event(Event::End(BytesEnd::new("History")))
            .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    }

    writer
        .write_event(Event::End(BytesEnd::new("Entry")))
        .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    Ok(())
}

fn write_group_xml<W: Write>(
    writer: &mut Writer<W>,
    group: &KdbxGroup,
    meta: &KdbxMeta,
    stream: &mut ProtectedStream,
    bin_map: &BTreeMap<usize, usize>,
) -> Result<(), CoreError> {
    writer
        .write_event(Event::Start(BytesStart::new("Group")))
        .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    write_text_elem(writer, "UUID", &encode_kdbx_uuid(group.uuid))?;
    write_text_elem(writer, "Name", &group.name)?;
    write_text_elem(writer, "Notes", &group.notes)?;
    if !group.tags.is_empty() {
        write_text_elem(writer, "Tags", &group.tags)?;
    }
    write_text_elem(writer, "IconID", &group.icon_id.to_string())?;
    write_times_xml(writer, &group.times)?;
    write_text_elem(
        writer,
        "IsExpanded",
        if group.is_expanded { "True" } else { "False" },
    )?;
    if !has_extra_tag(&group.extra_xml, "DefaultAutoTypeSequence") {
        write_text_elem(writer, "DefaultAutoTypeSequence", "")?;
    }
    if !has_extra_tag(&group.extra_xml, "EnableAutoType") {
        write_text_elem(writer, "EnableAutoType", "null")?;
    }
    if !has_extra_tag(&group.extra_xml, "EnableSearching") {
        write_text_elem(writer, "EnableSearching", "null")?;
    }
    if !has_extra_tag(&group.extra_xml, "LastTopVisibleEntry") {
        write_text_elem(
            writer,
            "LastTopVisibleEntry",
            &encode_kdbx_uuid(Uuid::nil()),
        )?;
    }
    write_extra_xml(writer, &group.extra_xml)?;
    write_custom_data_xml(writer, &group.custom_data, &group.custom_data_mtime)?;

    for entry in &group.entries {
        write_entry_xml(writer, entry, meta, stream, bin_map, true)?;
    }
    for child in &group.groups {
        write_group_xml(writer, child, meta, stream, bin_map)?;
    }

    writer
        .write_event(Event::End(BytesEnd::new("Group")))
        .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    Ok(())
}

fn render_kdbx4_xml(
    db: &KdbxDatabase,
    stream: &mut ProtectedStream,
    bin_map: &BTreeMap<usize, usize>,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let mut writer = Writer::new(Cursor::new(Vec::new()));
    writer
        .write_event(Event::Decl(BytesDecl::new(
            "1.0",
            Some("utf-8"),
            Some("yes"),
        )))
        .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    writer
        .write_event(Event::Start(BytesStart::new("KeePassFile")))
        .map_err(|e| CoreError::KdbxError(e.to_string()))?;

    writer
        .write_event(Event::Start(BytesStart::new("Meta")))
        .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    let now_enc = encode_kdbx4_datetime(db.meta.settings_changed);
    let m_extra = &db.meta.extra_xml;
    write_text_elem(&mut writer, "Generator", &db.meta.generator)?;
    write_text_elem(&mut writer, "DatabaseName", &db.meta.database_name)?;
    if !has_extra_tag(m_extra, "DatabaseNameChanged") {
        write_text_elem(&mut writer, "DatabaseNameChanged", &now_enc)?;
    }
    write_text_elem(
        &mut writer,
        "DatabaseDescription",
        &db.meta.database_description,
    )?;
    if !has_extra_tag(m_extra, "DatabaseDescriptionChanged") {
        write_text_elem(&mut writer, "DatabaseDescriptionChanged", &now_enc)?;
    }
    write_text_elem(&mut writer, "DefaultUserName", &db.meta.default_username)?;
    if !has_extra_tag(m_extra, "DefaultUserNameChanged") {
        write_text_elem(&mut writer, "DefaultUserNameChanged", &now_enc)?;
    }
    if !has_extra_tag(m_extra, "MaintenanceHistoryDays") {
        write_text_elem(&mut writer, "MaintenanceHistoryDays", "365")?;
    }
    if !has_extra_tag(m_extra, "Color") {
        write_text_elem(&mut writer, "Color", "")?;
    }
    if !has_extra_tag(m_extra, "MasterKeyChanged") {
        write_text_elem(&mut writer, "MasterKeyChanged", &now_enc)?;
    }
    if !has_extra_tag(m_extra, "MasterKeyChangeRec") {
        write_text_elem(&mut writer, "MasterKeyChangeRec", "-1")?;
    }
    if !has_extra_tag(m_extra, "MasterKeyChangeForce") {
        write_text_elem(&mut writer, "MasterKeyChangeForce", "-1")?;
    }

    writer
        .write_event(Event::Start(BytesStart::new("MemoryProtection")))
        .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    write_text_elem(
        &mut writer,
        "ProtectTitle",
        if db.meta.protect_title {
            "True"
        } else {
            "False"
        },
    )?;
    write_text_elem(
        &mut writer,
        "ProtectUserName",
        if db.meta.protect_username {
            "True"
        } else {
            "False"
        },
    )?;
    write_text_elem(
        &mut writer,
        "ProtectPassword",
        if db.meta.protect_password {
            "True"
        } else {
            "False"
        },
    )?;
    write_text_elem(
        &mut writer,
        "ProtectURL",
        if db.meta.protect_url { "True" } else { "False" },
    )?;
    write_text_elem(
        &mut writer,
        "ProtectNotes",
        if db.meta.protect_notes {
            "True"
        } else {
            "False"
        },
    )?;
    writer
        .write_event(Event::End(BytesEnd::new("MemoryProtection")))
        .map_err(|e| CoreError::KdbxError(e.to_string()))?;

    if !has_extra_tag(m_extra, "CustomIcons") {
        writer
            .write_event(Event::Empty(BytesStart::new("CustomIcons")))
            .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    }
    write_text_elem(
        &mut writer,
        "RecycleBinEnabled",
        if db.meta.recycle_bin_enabled {
            "True"
        } else {
            "False"
        },
    )?;
    write_text_elem(
        &mut writer,
        "RecycleBinUUID",
        &encode_kdbx_uuid(db.meta.recycle_bin_uuid),
    )?;
    if !has_extra_tag(m_extra, "RecycleBinChanged") {
        write_text_elem(&mut writer, "RecycleBinChanged", &now_enc)?;
    }
    if !has_extra_tag(m_extra, "EntryTemplatesGroup") {
        write_text_elem(
            &mut writer,
            "EntryTemplatesGroup",
            &encode_kdbx_uuid(Uuid::nil()),
        )?;
    }
    if !has_extra_tag(m_extra, "EntryTemplatesGroupChanged") {
        write_text_elem(&mut writer, "EntryTemplatesGroupChanged", &now_enc)?;
    }
    if !has_extra_tag(m_extra, "LastSelectedGroup") {
        write_text_elem(
            &mut writer,
            "LastSelectedGroup",
            &encode_kdbx_uuid(Uuid::nil()),
        )?;
    }
    if !has_extra_tag(m_extra, "LastTopVisibleGroup") {
        write_text_elem(
            &mut writer,
            "LastTopVisibleGroup",
            &encode_kdbx_uuid(Uuid::nil()),
        )?;
    }
    write_text_elem(
        &mut writer,
        "HistoryMaxItems",
        &db.meta.history_max_items.to_string(),
    )?;
    write_text_elem(
        &mut writer,
        "HistoryMaxSize",
        &db.meta.history_max_size.to_string(),
    )?;
    write_text_elem(&mut writer, "SettingsChanged", &now_enc)?;
    write_extra_xml(&mut writer, m_extra)?;
    write_custom_data_xml(
        &mut writer,
        &db.meta.custom_data,
        &db.meta.custom_data_mtime,
    )?;
    writer
        .write_event(Event::End(BytesEnd::new("Meta")))
        .map_err(|e| CoreError::KdbxError(e.to_string()))?;

    writer
        .write_event(Event::Start(BytesStart::new("Root")))
        .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    write_group_xml(&mut writer, &db.root, &db.meta, stream, bin_map)?;

    writer
        .write_event(Event::Start(BytesStart::new("DeletedObjects")))
        .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    for del in &db.deleted_objects {
        writer
            .write_event(Event::Start(BytesStart::new("DeletedObject")))
            .map_err(|e| CoreError::KdbxError(e.to_string()))?;
        write_text_elem(&mut writer, "UUID", &encode_kdbx_uuid(del.uuid))?;
        write_text_elem(
            &mut writer,
            "DeletionTime",
            &encode_kdbx4_datetime(del.deletion_time),
        )?;
        writer
            .write_event(Event::End(BytesEnd::new("DeletedObject")))
            .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    }
    writer
        .write_event(Event::End(BytesEnd::new("DeletedObjects")))
        .map_err(|e| CoreError::KdbxError(e.to_string()))?;

    writer
        .write_event(Event::End(BytesEnd::new("Root")))
        .map_err(|e| CoreError::KdbxError(e.to_string()))?;
    writer
        .write_event(Event::End(BytesEnd::new("KeePassFile")))
        .map_err(|e| CoreError::KdbxError(e.to_string()))?;

    Ok(Zeroizing::new(writer.into_inner().into_inner()))
}

pub fn write_kdbx4_bytes(
    db: &KdbxDatabase,
    composite: &CompositeKey,
) -> Result<Vec<u8>, CoreError> {
    let mut rng = rand::thread_rng();
    let mut master_seed = [0u8; 32];
    let mut kdf_salt = [0u8; 32];
    let mut inner_stream_key = Zeroizing::new([0u8; 64]);
    rng.fill_bytes(&mut master_seed);
    rng.fill_bytes(&mut kdf_salt);
    rng.fill_bytes(&mut inner_stream_key[..]);

    let (cipher_uuid, iv_len) = match db.cipher {
        KdbxCipher::Aes256Cbc => (CIPHER_AES256_CBC, 16usize),
        KdbxCipher::ChaCha20 => (CIPHER_CHACHA20, 12usize),
    };
    let mut encryption_iv = vec![0u8; iv_len];
    rng.fill_bytes(&mut encryption_iv);

    let mut kdf_dict = Vec::new();
    kdf_dict.extend_from_slice(&0x0100u16.to_le_bytes());
    match db.kdf.algo {
        KdbxKdfAlgo::Aes => {
            write_variant_entry(&mut kdf_dict, 0x42, "$UUID", &KDF_AES);
            write_variant_entry(&mut kdf_dict, 0x42, "S", &kdf_salt);
            write_variant_entry(
                &mut kdf_dict,
                0x05,
                "R",
                &db.kdf.iterations.max(1).to_le_bytes(),
            );
        }
        KdbxKdfAlgo::Argon2id | KdbxKdfAlgo::Argon2d => {
            let kdf_uuid = match db.kdf.algo {
                KdbxKdfAlgo::Argon2id => KDF_ARGON2ID,
                KdbxKdfAlgo::Argon2d => KDF_ARGON2D,
                KdbxKdfAlgo::Aes => KDF_AES,
            };
            write_variant_entry(&mut kdf_dict, 0x42, "$UUID", &kdf_uuid);
            write_variant_entry(&mut kdf_dict, 0x42, "S", &kdf_salt);
            write_variant_entry(
                &mut kdf_dict,
                0x04,
                "P",
                &db.kdf.parallelism.max(1).to_le_bytes(),
            );
            write_variant_entry(
                &mut kdf_dict,
                0x05,
                "M",
                &db.kdf.memory_bytes.max(1024 * 1024).to_le_bytes(),
            );
            write_variant_entry(
                &mut kdf_dict,
                0x05,
                "I",
                &db.kdf.iterations.max(1).to_le_bytes(),
            );
            write_variant_entry(&mut kdf_dict, 0x04, "V", &0x13u32.to_le_bytes());
        }
    }
    kdf_dict.push(0x00);

    let mut header = Vec::new();
    header.extend_from_slice(&KDBX_SIG1.to_le_bytes());
    header.extend_from_slice(&KDBX_SIG2.to_le_bytes());
    header.extend_from_slice(&db.minor_version.to_le_bytes());
    header.extend_from_slice(&4u16.to_le_bytes());
    write_header_field_v4(&mut header, 2, &cipher_uuid);
    write_header_field_v4(
        &mut header,
        3,
        &(if db.compression_gzip { 1u32 } else { 0u32 }).to_le_bytes(),
    );
    write_header_field_v4(&mut header, 4, &master_seed);
    write_header_field_v4(&mut header, 7, &encryption_iv);
    write_header_field_v4(&mut header, 11, &kdf_dict);
    for (field_id, field_data) in &db.extra_outer_fields {
        write_header_field_v4(&mut header, *field_id, field_data);
    }
    write_header_field_v4(&mut header, 0, &[0x0D, 0x0A, 0x0D, 0x0A]);

    let parsed_dict = parse_variant_dict(&kdf_dict)?;
    let (transformed, _) = derive_kdbx4_transformed_key(composite.as_bytes(), &parsed_dict)?;

    let mut enc_hasher = Sha256::new();
    enc_hasher.update(master_seed);
    enc_hasher.update(&transformed[..]);
    let enc_key = Zeroizing::new(enc_hasher.finalize().to_vec());

    let mut hmac_hasher = Sha512::new();
    hmac_hasher.update(master_seed);
    hmac_hasher.update(&transformed[..]);
    hmac_hasher.update([0x01u8]);
    let hmac_key_64 = Zeroizing::new(hmac_hasher.finalize().to_vec());

    let header_hmac_key = kdbx4_hmac_block_key(&hmac_key_64[..], u64::MAX);
    let mut hdr_mac = <Hmac<Sha256> as Mac>::new_from_slice(&header_hmac_key[..])
        .map_err(|_| CoreError::KdbxError("header hmac init failed".to_string()))?;
    hdr_mac.update(&header);
    let header_hmac = hdr_mac.finalize().into_bytes();

    let bin_map: BTreeMap<usize, usize> = db
        .binaries
        .keys()
        .enumerate()
        .map(|(new_idx, old_idx)| (*old_idx, new_idx))
        .collect();
    let mut inner_stream = ProtectedStream::from_chacha20(&inner_stream_key[..])?;
    let xml_bytes = render_kdbx4_xml(db, &mut inner_stream, &bin_map)?;

    let mut inner_plain = Zeroizing::new(Vec::new());
    write_header_field_v4(&mut inner_plain, 1, &3u32.to_le_bytes());
    write_header_field_v4(&mut inner_plain, 2, &inner_stream_key[..]);
    for bin in db.binaries.values() {
        let mut entry = Vec::with_capacity(1 + bin.data.len());
        entry.push(if bin.memory_protected { 0x01 } else { 0x00 });
        entry.extend_from_slice(&bin.data);
        write_header_field_v4(&mut inner_plain, 3, &entry);
    }
    for (field_id, field_data) in &db.extra_inner_fields {
        write_header_field_v4(&mut inner_plain, *field_id, field_data);
    }
    write_header_field_v4(&mut inner_plain, 0, &[]);
    inner_plain.extend_from_slice(&xml_bytes);

    let payload_plain = Zeroizing::new(if db.compression_gzip {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&inner_plain)?;
        gz.finish()?
    } else {
        inner_plain.to_vec()
    });

    let ciphertext = match db.cipher {
        KdbxCipher::ChaCha20 => {
            let mut ct = payload_plain.to_vec();
            let mut outer = ChaCha20::new_from_slices(&enc_key[..], &encryption_iv)
                .map_err(|_| CoreError::KdbxError("chacha20 outer init failed".to_string()))?;
            outer.apply_keystream(&mut ct);
            ct
        }
        KdbxCipher::Aes256Cbc => {
            let mut buf = vec![0u8; payload_plain.len() + 16];
            buf[..payload_plain.len()].copy_from_slice(&payload_plain);
            let encryptor = Encryptor::<Aes256>::new_from_slices(&enc_key[..], &encryption_iv)
                .map_err(|_| CoreError::KdbxError("aes outer init failed".to_string()))?;
            encryptor
                .encrypt_padded_mut::<Pkcs7>(&mut buf, payload_plain.len())
                .map_err(|_| CoreError::KdbxError("aes encrypt failed".to_string()))?
                .to_vec()
        }
    };

    let mut out = Vec::new();
    out.extend_from_slice(&header);
    out.extend_from_slice(&Sha256::digest(&header));
    out.extend_from_slice(&header_hmac);

    let mut block_index = 0u64;
    for chunk in ciphertext.chunks(HMAC_BLOCK_SIZE) {
        let block_hmac = compute_kdbx4_block_hmac(&hmac_key_64[..], block_index, chunk)?;
        out.extend_from_slice(&block_hmac);
        out.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
        out.extend_from_slice(chunk);
        block_index += 1;
    }
    let final_hmac = compute_kdbx4_block_hmac(&hmac_key_64[..], block_index, &[])?;
    out.extend_from_slice(&final_hmac);
    out.extend_from_slice(&0u32.to_le_bytes());
    Ok(out)
}
