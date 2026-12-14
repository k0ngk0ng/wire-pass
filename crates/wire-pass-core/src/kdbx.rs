use crate::error::CoreError;
use aes::cipher::{
    block_padding::Pkcs7, BlockDecryptMut, BlockEncrypt, BlockEncryptMut, KeyInit, KeyIvInit,
};
use aes::{Aes256, Block};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use cbc::{Decryptor, Encryptor};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use quick_xml::events::Event;
use quick_xml::Reader;
use rand::RngCore;
use salsa20::cipher::StreamCipher;
use salsa20::Salsa20;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use subtle::ConstantTimeEq;

const KDBX_SIG1: u32 = 0x9AA2_D903;
const KDBX_SIG2: u32 = 0xB54B_FB67;
const SALSA20_IV: [u8; 8] = [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A];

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

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, CoreError> {
    let slice: [u8; 4] = bytes
        .get(offset..offset + 4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| CoreError::KdbxError("unexpected eof".to_string()))?;
    Ok(u32::from_le_bytes(slice))
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, CoreError> {
    let slice: [u8; 2] = bytes
        .get(offset..offset + 2)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| CoreError::KdbxError("unexpected eof".to_string()))?;
    Ok(u16::from_le_bytes(slice))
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
            return Err(CoreError::KdbxError("truncated kdbx header".to_string()));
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

fn parse_kdbx_xml(xml: &str, stream_key: &[u8]) -> Result<Vec<ImportedKdbxEntry>, CoreError> {
    let key_hash = Sha256::digest(stream_key);
    let mut salsa = Salsa20::new_from_slices(&key_hash, &SALSA20_IV)
        .map_err(|_| CoreError::KdbxError("salsa20 init failed".to_string()))?;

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
                            salsa.apply_keystream(&mut raw);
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
    if major_version != 3 {
        return Err(CoreError::KdbxError(format!(
            "unsupported kdbx major version {major_version} (export KDBX 3.1 or use keepassxc-cli export)"
        )));
    }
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
        let mut decoder = GzDecoder::new(raw_payload.as_slice());
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .map_err(|err| CoreError::KdbxError(format!("gzip decode failed: {err}")))?;
        out
    } else {
        raw_payload
    };

    let xml = String::from_utf8(xml_bytes)
        .map_err(|_| CoreError::KdbxError("invalid xml utf8".to_string()))?;
    parse_kdbx_xml(&xml, &header.protected_stream_key)
}

fn write_header_field(out: &mut Vec<u8>, id: u8, data: &[u8]) {
    out.push(id);
    let len = data.len() as u16;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(data);
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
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
    let key_hash = Sha256::digest(protected_stream_key);
    let mut salsa = Salsa20::new_from_slices(&key_hash, &SALSA20_IV)
        .map_err(|_| CoreError::KdbxError("salsa20 init failed".to_string()))?;

    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><KeePassFile><Root><Group><Name>Root</Name>",
    );
    for entry in entries {
        let mut pw_bytes = entry.password.as_bytes().to_vec();
        salsa.apply_keystream(&mut pw_bytes);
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
    write_header_field(&mut out, 3, &1u32.to_le_bytes());
    write_header_field(&mut out, 4, &master_seed);
    write_header_field(&mut out, 5, &transform_seed);
    write_header_field(&mut out, 6, &transform_rounds.to_le_bytes());
    write_header_field(&mut out, 7, &encryption_iv);
    write_header_field(&mut out, 8, &protected_stream_key);
    write_header_field(&mut out, 9, &stream_start_bytes);
    write_header_field(&mut out, 0, &[0x0D, 0x0A, 0x0D, 0x0A]);
    out.extend_from_slice(ct);
    Ok(out)
}
