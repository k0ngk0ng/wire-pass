use crate::error::CoreError;
use crate::schema::KdfParams;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use data_encoding::BASE32_NOPAD;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const BUCKET_SIZE: usize = 1024;
const XNONCE_LEN: usize = 24;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct KeyBytes([u8; 32]);

impl KeyBytes {
    pub fn random() -> Self {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, CoreError> {
        let arr: [u8; 32] = slice
            .try_into()
            .map_err(|_| CoreError::InvalidFormat("expected 32-byte key".to_string()))?;
        Ok(Self(arr))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; 32]);

impl SecretKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn format_human(&self) -> String {
        let mut payload = [0u8; 34];
        payload[..32].copy_from_slice(&self.0);
        let digest = Sha256::digest(self.0);
        payload[32] = digest[0];
        payload[33] = digest[1];
        let encoded = BASE32_NOPAD.encode(&payload);
        let chunks: Vec<&str> = encoded
            .as_bytes()
            .chunks(5)
            .filter_map(|chunk| std::str::from_utf8(chunk).ok())
            .collect();
        format!("WP-{}", chunks.join("-"))
    }

    pub fn parse_formatted(formatted: &str) -> Result<Self, CoreError> {
        let trimmed = formatted.trim().to_ascii_uppercase();
        let stripped = trimmed.strip_prefix("WP-").ok_or_else(|| {
            CoreError::InvalidFormat("secret key must start with WP-".to_string())
        })?;
        let compact: String = stripped
            .chars()
            .filter(|c| *c != '-' && !c.is_whitespace())
            .collect();
        let decoded = BASE32_NOPAD
            .decode(compact.as_bytes())
            .map_err(|_| CoreError::InvalidFormat("invalid secret key base32".to_string()))?;
        if decoded.len() != 34 {
            return Err(CoreError::InvalidFormat(
                "invalid secret key length".to_string(),
            ));
        }
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&decoded[..32]);
        let digest = Sha256::digest(raw);
        let checksum_ok: bool = digest[..2].ct_eq(&decoded[32..34]).into();
        if !checksum_ok {
            raw.zeroize();
            return Err(CoreError::InvalidFormat(
                "secret key checksum mismatch".to_string(),
            ));
        }
        Ok(Self(raw))
    }
}

pub fn derive_root_key(
    master_password: &str,
    secret_key: &SecretKey,
    hardware_secret: Option<&[u8]>,
    salt: &[u8],
    kdf_params: &KdfParams,
) -> Result<KeyBytes, CoreError> {
    let params = Params::new(
        kdf_params.memory_kib,
        kdf_params.iterations,
        kdf_params.parallelism,
        Some(32),
    )
    .map_err(|err| CoreError::InvalidFormat(format!("invalid argon2 params: {err}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut pw_hash = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(master_password.as_bytes(), salt, pw_hash.as_mut())
        .map_err(|err| CoreError::InvalidFormat(format!("argon2 failed: {err}")))?;

    let mut ikm = Zeroizing::new(Vec::with_capacity(
        64 + hardware_secret.map_or(0, <[u8]>::len),
    ));
    ikm.extend_from_slice(pw_hash.as_ref());
    ikm.extend_from_slice(secret_key.as_bytes());
    if let Some(hw) = hardware_secret {
        ikm.extend_from_slice(hw);
    }

    let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut out = [0u8; 32];
    hk.expand(b"wire-pass-root-v1", &mut out)
        .map_err(|_| CoreError::InvalidFormat("hkdf expand failed".to_string()))?;
    Ok(KeyBytes(out))
}

pub fn derive_subkey(parent: &KeyBytes, salt: &[u8], info: &[u8]) -> Result<KeyBytes, CoreError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), parent.as_bytes());
    let mut out = [0u8; 32];
    hk.expand(info, &mut out)
        .map_err(|_| CoreError::InvalidFormat("hkdf expand failed".to_string()))?;
    Ok(KeyBytes(out))
}

pub fn bucket_pad(data: &[u8]) -> Result<Vec<u8>, CoreError> {
    let raw_len = u32::try_from(data.len())
        .map_err(|_| CoreError::InvalidFormat("payload too large".to_string()))?;
    let min_len = 4 + data.len();
    let padded_len = min_len.div_ceil(BUCKET_SIZE) * BUCKET_SIZE;
    let mut out = vec![0u8; padded_len];
    out[..4].copy_from_slice(&raw_len.to_le_bytes());
    out[4..4 + data.len()].copy_from_slice(data);
    if padded_len > min_len {
        rand::thread_rng().fill_bytes(&mut out[min_len..]);
    }
    Ok(out)
}

pub fn bucket_unpad(padded: &[u8]) -> Result<Vec<u8>, CoreError> {
    if padded.len() < 4 || !padded.len().is_multiple_of(BUCKET_SIZE) {
        return Err(CoreError::IntegrityError(
            "invalid bucket padding size".to_string(),
        ));
    }
    let len_bytes: [u8; 4] = padded[..4]
        .try_into()
        .map_err(|_| CoreError::IntegrityError("truncated length header".to_string()))?;
    let raw_len = u32::from_le_bytes(len_bytes) as usize;
    if 4 + raw_len > padded.len() {
        return Err(CoreError::IntegrityError(
            "corrupted padded length".to_string(),
        ));
    }
    Ok(padded[4..4 + raw_len].to_vec())
}

pub fn encrypt_aead(key: &KeyBytes, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CoreError> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let mut nonce_bytes = [0u8; XNONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CoreError::IntegrityError("aead encryption failed".to_string()))?;
    let mut out = Vec::with_capacity(XNONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decrypt_aead(key: &KeyBytes, blob: &[u8], aad: &[u8]) -> Result<Vec<u8>, CoreError> {
    if blob.len() < XNONCE_LEN + 16 {
        return Err(CoreError::IntegrityError(
            "ciphertext too short".to_string(),
        ));
    }
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let nonce = XNonce::from_slice(&blob[..XNONCE_LEN]);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: &blob[XNONCE_LEN..],
                aad,
            },
        )
        .map_err(|_| CoreError::IntegrityError("aead authentication failed".to_string()))
}

pub fn wrap_key_symmetric(
    wrapping_key: &KeyBytes,
    target_key: &KeyBytes,
    aad: &[u8],
) -> Result<String, CoreError> {
    let ct = encrypt_aead(wrapping_key, target_key.as_bytes(), aad)?;
    Ok(B64.encode(ct))
}

pub fn unwrap_key_symmetric(
    wrapping_key: &KeyBytes,
    wrapped_b64: &str,
    aad: &[u8],
) -> Result<KeyBytes, CoreError> {
    let blob = B64
        .decode(wrapped_b64)
        .map_err(|_| CoreError::InvalidFormat("invalid wrapped key base64".to_string()))?;
    let raw = decrypt_aead(wrapping_key, &blob, aad).map_err(|_| CoreError::AuthFailed)?;
    let mut zeroed = Zeroizing::new(raw);
    let key = KeyBytes::from_slice(&zeroed)?;
    zeroed.zeroize();
    Ok(key)
}

pub fn wrap_key_x25519(
    recipient_pub_bytes: &[u8; 32],
    key_to_wrap: &KeyBytes,
    context: &[u8],
) -> Result<String, CoreError> {
    let recipient_pub = X25519PublicKey::from(*recipient_pub_bytes);
    let mut eph_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut eph_bytes);
    let eph_secret = X25519Secret::from(eph_bytes);
    eph_bytes.zeroize();
    let eph_pub = X25519PublicKey::from(&eph_secret);
    let shared = eph_secret.diffie_hellman(&recipient_pub);

    let mut salt = Vec::with_capacity(64);
    salt.extend_from_slice(eph_pub.as_bytes());
    salt.extend_from_slice(recipient_pub.as_bytes());

    let hk = Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes());
    let mut wrap_key_raw = [0u8; 32];
    hk.expand(context, &mut wrap_key_raw)
        .map_err(|_| CoreError::InvalidFormat("x25519 hkdf failed".to_string()))?;
    let wrap_key = KeyBytes(wrap_key_raw);

    let mut aad = Vec::with_capacity(context.len() + 32);
    aad.extend_from_slice(context);
    aad.extend_from_slice(eph_pub.as_bytes());
    let ct = encrypt_aead(&wrap_key, key_to_wrap.as_bytes(), &aad)?;

    let mut out = Vec::with_capacity(32 + ct.len());
    out.extend_from_slice(eph_pub.as_bytes());
    out.extend_from_slice(&ct);
    Ok(B64.encode(out))
}

pub fn unwrap_key_x25519(
    recipient_secret_bytes: &[u8; 32],
    wrapped_b64: &str,
    context: &[u8],
) -> Result<KeyBytes, CoreError> {
    let blob = B64
        .decode(wrapped_b64)
        .map_err(|_| CoreError::InvalidFormat("invalid x25519 wrapped key".to_string()))?;
    if blob.len() < 32 + XNONCE_LEN + 16 {
        return Err(CoreError::AuthFailed);
    }
    let eph_pub_arr: [u8; 32] = blob[..32].try_into().map_err(|_| CoreError::AuthFailed)?;
    let eph_pub = X25519PublicKey::from(eph_pub_arr);
    let recipient_secret = X25519Secret::from(*recipient_secret_bytes);
    let recipient_pub = X25519PublicKey::from(&recipient_secret);
    let shared = recipient_secret.diffie_hellman(&eph_pub);

    let mut salt = Vec::with_capacity(64);
    salt.extend_from_slice(eph_pub.as_bytes());
    salt.extend_from_slice(recipient_pub.as_bytes());

    let hk = Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes());
    let mut wrap_key_raw = [0u8; 32];
    hk.expand(context, &mut wrap_key_raw)
        .map_err(|_| CoreError::AuthFailed)?;
    let wrap_key = KeyBytes(wrap_key_raw);

    let mut aad = Vec::with_capacity(context.len() + 32);
    aad.extend_from_slice(context);
    aad.extend_from_slice(eph_pub.as_bytes());
    let raw = decrypt_aead(&wrap_key, &blob[32..], &aad).map_err(|_| CoreError::AuthFailed)?;
    KeyBytes::from_slice(&raw)
}

pub fn extract_exact_origin(input: &str) -> Option<String> {
    extract_domain_tokens(input).into_iter().next()
}

pub fn extract_domain_tokens(input: &str) -> Vec<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let parsed = Url::parse(trimmed)
        .or_else(|_| Url::parse(&format!("https://{trimmed}")))
        .ok();
    let Some(host) = parsed.and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase())) else {
        return Vec::new();
    };
    let clean = host.trim_start_matches("www.").to_string();
    if clean.is_empty() {
        return Vec::new();
    }
    vec![clean]
}

pub fn blind_domain_hashes(index_key: &KeyBytes, urls: &[String]) -> Vec<String> {
    let mut hashes = Vec::new();
    for url in urls {
        for token in extract_domain_tokens(url) {
            if let Ok(mut mac) = <Hmac<Sha256> as Mac>::new_from_slice(index_key.as_bytes()) {
                mac.update(b"wire-pass-domain-v1:");
                mac.update(token.as_bytes());
                let digest = hex::encode(mac.finalize().into_bytes());
                if !hashes.contains(&digest) {
                    hashes.push(digest);
                }
            }
        }
    }
    hashes
}
