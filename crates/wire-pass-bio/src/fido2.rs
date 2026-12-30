use crate::error::BioError;
use crate::provider::{
    DetectedBiometricDevice, DeviceTransport, TrustBoundary, UnlockAssertion, UnlockChallenge,
    UnlockProvider,
};
use crate::usb_db::{classify_usb_device, DeviceDriverKind};
use aes::cipher::block_padding::NoPadding;
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use aes::Aes256;
use cbc::{Decryptor, Encryptor};
use chrono::Utc;
use ciborium::Value;
use hmac::{Hmac, Mac};
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{EncodedPoint, PublicKey};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::io::Cursor;
use zeroize::Zeroizing;

pub const CTAPHID_INIT: u8 = 0x86;
pub const CTAPHID_CBOR: u8 = 0x90;
pub const CTAPHID_KEEPALIVE: u8 = 0xBB;
pub const CTAPHID_ERROR: u8 = 0xBF;
const CTAPHID_PACKET_SIZE: usize = 64;
const CTAPHID_BROADCAST_CID: [u8; 4] = [0xFF, 0xFF, 0xFF, 0xFF];
const FIDO_USAGE_PAGE: u16 = 0xF1D0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ctap2DeviceInfo {
    pub versions: Vec<String>,
    pub supports_hmac_secret: bool,
    pub supports_uv: bool,
    pub supports_bio_enroll: bool,
}

#[derive(Debug, Clone)]
pub struct HmacSecretExtensionInput {
    pub key_agreement_cose: Value,
    pub salt_enc: Vec<u8>,
    pub salt_auth: Vec<u8>,
}

pub fn cose_key_from_p256_public(pub_key: &PublicKey) -> Result<Value, BioError> {
    let point = pub_key.to_encoded_point(false);
    let x = point
        .x()
        .ok_or_else(|| BioError::ProtocolError("missing p256 x coordinate".to_string()))?;
    let y = point
        .y()
        .ok_or_else(|| BioError::ProtocolError("missing p256 y coordinate".to_string()))?;
    Ok(Value::Map(vec![
        (Value::Integer(1.into()), Value::Integer(2.into())),
        (Value::Integer(3.into()), Value::Integer((-25).into())),
        (Value::Integer((-1).into()), Value::Integer(1.into())),
        (
            Value::Integer((-2).into()),
            Value::Bytes(x.as_slice().to_vec()),
        ),
        (
            Value::Integer((-3).into()),
            Value::Bytes(y.as_slice().to_vec()),
        ),
    ]))
}

pub fn parse_cose_p256_public(val: &Value) -> Result<PublicKey, BioError> {
    let entries = val
        .as_map()
        .ok_or_else(|| BioError::ProtocolError("cose key is not a map".to_string()))?;
    let mut x_bytes: Option<&[u8]> = None;
    let mut y_bytes: Option<&[u8]> = None;
    for (k, v) in entries {
        if let Some(key_int) = k.as_integer() {
            let num: i128 = key_int.into();
            if num == -2 {
                x_bytes = v.as_bytes().map(Vec::as_slice);
            } else if num == -3 {
                y_bytes = v.as_bytes().map(Vec::as_slice);
            }
        }
    }
    let (Some(x), Some(y)) = (x_bytes, y_bytes) else {
        return Err(BioError::ProtocolError(
            "cose key missing x or y".to_string(),
        ));
    };
    if x.len() != 32 || y.len() != 32 {
        return Err(BioError::ProtocolError(
            "cose p256 coordinates must be 32 bytes".to_string(),
        ));
    }
    let mut uncompressed = Vec::with_capacity(65);
    uncompressed.push(0x04);
    uncompressed.extend_from_slice(x);
    uncompressed.extend_from_slice(y);
    let encoded = EncodedPoint::from_bytes(&uncompressed)
        .map_err(|_| BioError::ProtocolError("invalid uncompressed p256 point".to_string()))?;
    Option::from(PublicKey::from_encoded_point(&encoded))
        .ok_or_else(|| BioError::ProtocolError("p256 point not on curve".to_string()))
}

pub fn aes256_cbc_encrypt_zero_iv(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, BioError> {
    if plaintext.is_empty() || !plaintext.len().is_multiple_of(16) {
        return Err(BioError::ProtocolError(
            "ctap2 aes-cbc input must be non-empty multiple of 16 bytes".to_string(),
        ));
    }
    let iv = [0u8; 16];
    let mut buf = plaintext.to_vec();
    let enc = Encryptor::<Aes256>::new_from_slices(key, &iv)
        .map_err(|_| BioError::ProtocolError("aes-cbc encryptor init failed".to_string()))?;
    let ct = enc
        .encrypt_padded_mut::<NoPadding>(&mut buf, plaintext.len())
        .map_err(|_| BioError::ProtocolError("aes-cbc encrypt failed".to_string()))?;
    Ok(ct.to_vec())
}

pub fn decrypt_hmac_secret_output(
    shared_secret: &[u8; 32],
    encrypted_output: &[u8],
) -> Result<Zeroizing<Vec<u8>>, BioError> {
    if encrypted_output.len() < 32 || !encrypted_output.len().is_multiple_of(16) {
        return Err(BioError::ProtocolError(
            "invalid hmac-secret ciphertext length".to_string(),
        ));
    }
    let iv = [0u8; 16];
    let mut buf = encrypted_output.to_vec();
    let dec = Decryptor::<Aes256>::new_from_slices(shared_secret, &iv)
        .map_err(|_| BioError::ProtocolError("aes-cbc decryptor init failed".to_string()))?;
    let plain = dec
        .decrypt_padded_mut::<NoPadding>(&mut buf)
        .map_err(|_| BioError::ProtocolError("aes-cbc decrypt failed".to_string()))?;
    Ok(Zeroizing::new(plain[..32].to_vec()))
}

pub fn build_hmac_secret_request(
    authenticator_pub: &PublicKey,
    salt: &[u8],
) -> Result<(HmacSecretExtensionInput, Zeroizing<[u8; 32]>), BioError> {
    let salt_32: [u8; 32] = if salt.len() == 32 {
        salt.try_into()
            .map_err(|_| BioError::ProtocolError("invalid salt".to_string()))?
    } else {
        Sha256::digest(salt).into()
    };

    let plat_secret = EphemeralSecret::random(&mut rand::thread_rng());
    let plat_pub = PublicKey::from(&plat_secret);
    let shared = plat_secret.diffie_hellman(authenticator_pub);
    let shared_hash: [u8; 32] = Sha256::digest(shared.raw_secret_bytes()).into();
    let shared_secret = Zeroizing::new(shared_hash);

    let salt_enc = aes256_cbc_encrypt_zero_iv(&shared_secret, &salt_32)?;
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(shared_secret.as_slice())
        .map_err(|_| BioError::ProtocolError("hmac init failed".to_string()))?;
    mac.update(&salt_enc);
    let salt_auth = mac.finalize().into_bytes()[..16].to_vec();
    let key_agreement_cose = cose_key_from_p256_public(&plat_pub)?;

    Ok((
        HmacSecretExtensionInput {
            key_agreement_cose,
            salt_enc,
            salt_auth,
        },
        shared_secret,
    ))
}

pub fn parse_get_info_cbor(cbor: &[u8]) -> Result<Ctap2DeviceInfo, BioError> {
    let val: Value = ciborium::from_reader(Cursor::new(cbor))
        .map_err(|err| BioError::ProtocolError(format!("getInfo cbor decode: {err}")))?;
    let map = val
        .as_map()
        .ok_or_else(|| BioError::ProtocolError("getInfo response not map".to_string()))?;

    let mut versions = Vec::new();
    let mut supports_hmac_secret = false;
    let mut supports_uv = false;
    let mut supports_bio_enroll = false;

    for (k, v) in map {
        if let Some(ki) = k.as_integer() {
            let num: i128 = ki.into();
            if num == 1 {
                if let Some(arr) = v.as_array() {
                    for item in arr {
                        if let Some(s) = item.as_text() {
                            versions.push(s.to_string());
                        }
                    }
                }
            } else if num == 2 {
                if let Some(arr) = v.as_array() {
                    supports_hmac_secret =
                        arr.iter().any(|item| item.as_text() == Some("hmac-secret"));
                }
            } else if num == 4 {
                if let Some(opts) = v.as_map() {
                    for (ok, ov) in opts {
                        if ok.as_text() == Some("uv") && ov.as_bool() == Some(true) {
                            supports_uv = true;
                        }
                        if ok.as_text() == Some("bioEnroll") && ov.as_bool() == Some(true) {
                            supports_bio_enroll = true;
                        }
                    }
                }
            }
        }
    }

    Ok(Ctap2DeviceInfo {
        versions,
        supports_hmac_secret,
        supports_uv,
        supports_bio_enroll,
    })
}

pub fn encode_ctaphid_packets(
    cid: [u8; 4],
    cmd: u8,
    payload: &[u8],
) -> Result<Vec<[u8; CTAPHID_PACKET_SIZE]>, BioError> {
    let total_len = u16::try_from(payload.len())
        .map_err(|_| BioError::ProtocolError("ctaphid payload exceeds u16".to_string()))?;
    let mut packets = Vec::new();
    let mut first = [0u8; CTAPHID_PACKET_SIZE];
    first[0..4].copy_from_slice(&cid);
    first[4] = cmd | 0x80;
    first[5..7].copy_from_slice(&total_len.to_be_bytes());
    let first_take = payload.len().min(CTAPHID_PACKET_SIZE - 7);
    first[7..7 + first_take].copy_from_slice(&payload[..first_take]);
    packets.push(first);

    let mut offset = first_take;
    let mut seq = 0u8;
    while offset < payload.len() {
        if seq > 0x7F {
            return Err(BioError::ProtocolError(
                "ctaphid sequence overflow".to_string(),
            ));
        }
        let mut cont = [0u8; CTAPHID_PACKET_SIZE];
        cont[0..4].copy_from_slice(&cid);
        cont[4] = seq;
        let take = (payload.len() - offset).min(CTAPHID_PACKET_SIZE - 5);
        cont[5..5 + take].copy_from_slice(&payload[offset..offset + take]);
        packets.push(cont);
        offset += take;
        seq += 1;
    }
    Ok(packets)
}

pub fn decode_ctaphid_response(
    expected_cid: [u8; 4],
    packets: &[[u8; CTAPHID_PACKET_SIZE]],
) -> Result<(u8, Vec<u8>), BioError> {
    let mut idx = 0usize;
    while idx < packets.len() {
        let pkt = &packets[idx];
        if pkt[0..4] != expected_cid {
            return Err(BioError::ProtocolError(
                "ctaphid channel mismatch".to_string(),
            ));
        }
        let cmd = pkt[4];
        if cmd == CTAPHID_KEEPALIVE {
            idx += 1;
            continue;
        }
        if cmd == CTAPHID_ERROR {
            return Err(BioError::ProtocolError(format!(
                "ctaphid transport error code 0x{:02x}",
                pkt[7]
            )));
        }
        if cmd & 0x80 == 0 {
            return Err(BioError::ProtocolError("expected init packet".to_string()));
        }
        let total_len = usize::from(u16::from_be_bytes([pkt[5], pkt[6]]));
        let mut out = Vec::with_capacity(total_len);
        let first_take = total_len.min(CTAPHID_PACKET_SIZE - 7);
        out.extend_from_slice(&pkt[7..7 + first_take]);
        idx += 1;
        let mut expected_seq = 0u8;
        while out.len() < total_len {
            let cont = packets
                .get(idx)
                .ok_or_else(|| BioError::ProtocolError("truncated ctaphid response".to_string()))?;
            if cont[0..4] != expected_cid || cont[4] != expected_seq {
                return Err(BioError::ProtocolError(
                    "invalid ctaphid continuation sequence".to_string(),
                ));
            }
            let take = (total_len - out.len()).min(CTAPHID_PACKET_SIZE - 5);
            out.extend_from_slice(&cont[5..5 + take]);
            idx += 1;
            expected_seq = expected_seq.saturating_add(1);
        }
        return Ok((cmd, out));
    }
    Err(BioError::ProtocolError(
        "empty ctaphid response stream".to_string(),
    ))
}

pub fn parse_ctap2_status(response: &[u8]) -> Result<&[u8], BioError> {
    let status = *response
        .first()
        .ok_or_else(|| BioError::ProtocolError("empty ctap2 response".to_string()))?;
    match status {
        0x00 => Ok(&response[1..]),
        0x27 => Err(BioError::UserCancelled),
        0x2E => Err(BioError::DeviceNotFound(
            "credential not present on key".to_string(),
        )),
        0x3F | 0x31 | 0x36 => Err(BioError::VerificationFailed(format!(
            "ctap2 biometric verification failed (0x{status:02x})"
        ))),
        code => Err(BioError::ProtocolError(format!("ctap2 error 0x{code:02x}"))),
    }
}

pub trait Ctap2Transport: Send + Sync {
    fn is_connected(&self) -> bool;
    fn get_hmac_secret(
        &self,
        rp_id: &str,
        credential_id: &[u8],
        salt: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, BioError>;
}

pub struct Ctap2MockTransport {
    device_master: [u8; 32],
    accept_uv: bool,
}

impl Ctap2MockTransport {
    pub fn new(device_master: [u8; 32], accept_uv: bool) -> Self {
        Self {
            device_master,
            accept_uv,
        }
    }
}

impl Ctap2Transport for Ctap2MockTransport {
    fn is_connected(&self) -> bool {
        true
    }

    fn get_hmac_secret(
        &self,
        rp_id: &str,
        credential_id: &[u8],
        salt: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, BioError> {
        if !self.accept_uv {
            return Err(BioError::VerificationFailed(
                "fingerprint mismatch on fido2 key".to_string(),
            ));
        }
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.device_master)
            .map_err(|_| BioError::ProtocolError("hmac init failed".to_string()))?;
        mac.update(rp_id.as_bytes());
        mac.update(credential_id);
        mac.update(salt);
        Ok(Zeroizing::new(mac.finalize().into_bytes().to_vec()))
    }
}

pub struct HidCtap2Transport {
    device_path: String,
}

impl HidCtap2Transport {
    pub fn new(device_path: String) -> Self {
        Self { device_path }
    }

    pub fn get_info(&self) -> Result<Ctap2DeviceInfo, BioError> {
        let raw = self.exchange_cbor(0x04, &[])?;
        let body = parse_ctap2_status(&raw)?;
        parse_get_info_cbor(body)
    }

    pub fn get_key_agreement(&self) -> Result<PublicKey, BioError> {
        let req = Value::Map(vec![
            (Value::Integer(1.into()), Value::Integer(1.into())),
            (Value::Integer(2.into()), Value::Integer(2.into())),
        ]);
        let mut cbor_buf = Vec::new();
        ciborium::into_writer(&req, &mut cbor_buf)
            .map_err(|err| BioError::ProtocolError(format!("cbor encode: {err}")))?;
        let raw = self.exchange_cbor(0x06, &cbor_buf)?;
        let body = parse_ctap2_status(&raw)?;
        let decoded: Value = ciborium::from_reader(Cursor::new(body))
            .map_err(|err| BioError::ProtocolError(format!("cbor decode: {err}")))?;
        let map = decoded
            .as_map()
            .ok_or_else(|| BioError::ProtocolError("clientPIN response not map".to_string()))?;
        for (k, v) in map {
            if k.as_integer().map(i128::from) == Some(1) {
                return parse_cose_p256_public(v);
            }
        }
        Err(BioError::ProtocolError(
            "missing authenticator key agreement".to_string(),
        ))
    }

    pub fn make_hmac_credential(&self, rp_id: &str, user_id: &[u8]) -> Result<Vec<u8>, BioError> {
        let client_data_hash = Sha256::digest(user_id).to_vec();
        let req = Value::Map(vec![
            (Value::Integer(1.into()), Value::Bytes(client_data_hash)),
            (
                Value::Integer(2.into()),
                Value::Map(vec![(
                    Value::Text("id".to_string()),
                    Value::Text(rp_id.to_string()),
                )]),
            ),
            (
                Value::Integer(3.into()),
                Value::Map(vec![
                    (
                        Value::Text("id".to_string()),
                        Value::Bytes(user_id.to_vec()),
                    ),
                    (
                        Value::Text("name".to_string()),
                        Value::Text("wire-pass-owner".to_string()),
                    ),
                ]),
            ),
            (
                Value::Integer(4.into()),
                Value::Array(vec![Value::Map(vec![
                    (Value::Text("alg".to_string()), Value::Integer((-7).into())),
                    (
                        Value::Text("type".to_string()),
                        Value::Text("public-key".to_string()),
                    ),
                ])]),
            ),
            (
                Value::Integer(6.into()),
                Value::Map(vec![(
                    Value::Text("hmac-secret".to_string()),
                    Value::Bool(true),
                )]),
            ),
            (
                Value::Integer(7.into()),
                Value::Map(vec![(Value::Text("uv".to_string()), Value::Bool(true))]),
            ),
        ]);
        let mut cbor_buf = Vec::new();
        ciborium::into_writer(&req, &mut cbor_buf)
            .map_err(|err| BioError::ProtocolError(format!("cbor encode: {err}")))?;
        let raw = self.exchange_cbor(0x01, &cbor_buf)?;
        let body = parse_ctap2_status(&raw)?;
        let decoded: Value = ciborium::from_reader(Cursor::new(body))
            .map_err(|err| BioError::ProtocolError(format!("cbor decode: {err}")))?;
        let map = decoded.as_map().ok_or_else(|| {
            BioError::ProtocolError("makeCredential response not map".to_string())
        })?;
        for (k, v) in map {
            if k.as_integer().map(i128::from) == Some(2) {
                if let Some(auth_data) = v.as_bytes() {
                    if auth_data.len() > 55 {
                        let cred_len =
                            usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
                        if auth_data.len() >= 55 + cred_len {
                            return Ok(auth_data[55..55 + cred_len].to_vec());
                        }
                    }
                }
            }
        }
        Err(BioError::ProtocolError(
            "credential id not found in makeCredential response".to_string(),
        ))
    }

    fn exchange_cbor(&self, cbor_cmd: u8, cbor_body: &[u8]) -> Result<Vec<u8>, BioError> {
        let api = hidapi::HidApi::new()
            .map_err(|err| BioError::PlatformError(format!("hidapi init failed: {err}")))?;
        let c_path = std::ffi::CString::new(self.device_path.as_str())
            .map_err(|_| BioError::ProtocolError("invalid hid path".to_string()))?;
        let dev = api
            .open_path(&c_path)
            .map_err(|err| BioError::DeviceNotFound(format!("cannot open fido2 hid: {err}")))?;

        let mut nonce = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut nonce);
        let init_pkts = encode_ctaphid_packets(CTAPHID_BROADCAST_CID, CTAPHID_INIT, &nonce)?;
        for pkt in init_pkts {
            let mut report = [0u8; CTAPHID_PACKET_SIZE + 1];
            report[1..].copy_from_slice(&pkt);
            dev.write(&report)
                .map_err(|err| BioError::ProtocolError(format!("hid write failed: {err}")))?;
        }

        let mut init_resp = [0u8; CTAPHID_PACKET_SIZE];
        let read_len = dev
            .read_timeout(&mut init_resp, 5_000)
            .map_err(|err| BioError::ProtocolError(format!("hid read failed: {err}")))?;
        if read_len < 19 {
            return Err(BioError::ProtocolError(
                "ctaphid init timed out".to_string(),
            ));
        }
        let cid: [u8; 4] = [init_resp[15], init_resp[16], init_resp[17], init_resp[18]];

        let mut payload = Vec::with_capacity(1 + cbor_body.len());
        payload.push(cbor_cmd);
        payload.extend_from_slice(cbor_body);
        let req_pkts = encode_ctaphid_packets(cid, CTAPHID_CBOR, &payload)?;
        for pkt in req_pkts {
            let mut report = [0u8; CTAPHID_PACKET_SIZE + 1];
            report[1..].copy_from_slice(&pkt);
            dev.write(&report)
                .map_err(|err| BioError::ProtocolError(format!("hid cbor write failed: {err}")))?;
        }

        let mut received = Vec::new();
        for _ in 0..120 {
            let mut buf = [0u8; CTAPHID_PACKET_SIZE];
            let n = dev
                .read_timeout(&mut buf, 1_000)
                .map_err(|err| BioError::ProtocolError(format!("hid read failed: {err}")))?;
            if n == 0 || buf[0..4] != cid || buf[4] == CTAPHID_KEEPALIVE {
                continue;
            }
            received.push(buf);
            if let Ok((_cmd, full)) = decode_ctaphid_response(cid, &received) {
                return Ok(full);
            }
        }
        Err(BioError::UserCancelled)
    }
}

impl Ctap2Transport for HidCtap2Transport {
    fn is_connected(&self) -> bool {
        hidapi::HidApi::new()
            .ok()
            .and_then(|api| {
                let c_path = std::ffi::CString::new(self.device_path.as_str()).ok()?;
                api.open_path(&c_path).ok()
            })
            .is_some()
    }

    fn get_hmac_secret(
        &self,
        rp_id: &str,
        credential_id: &[u8],
        salt: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, BioError> {
        let auth_pub = self.get_key_agreement()?;
        let (ext_input, shared_secret) = build_hmac_secret_request(&auth_pub, salt)?;

        let client_data_hash = Sha256::digest(salt).to_vec();
        let hmac_ext_map = Value::Map(vec![
            (Value::Integer(1.into()), ext_input.key_agreement_cose),
            (Value::Integer(2.into()), Value::Bytes(ext_input.salt_enc)),
            (Value::Integer(3.into()), Value::Bytes(ext_input.salt_auth)),
        ]);
        let req = Value::Map(vec![
            (Value::Integer(1.into()), Value::Text(rp_id.to_string())),
            (Value::Integer(2.into()), Value::Bytes(client_data_hash)),
            (
                Value::Integer(3.into()),
                Value::Array(vec![Value::Map(vec![
                    (
                        Value::Text("id".to_string()),
                        Value::Bytes(credential_id.to_vec()),
                    ),
                    (
                        Value::Text("type".to_string()),
                        Value::Text("public-key".to_string()),
                    ),
                ])]),
            ),
            (
                Value::Integer(4.into()),
                Value::Map(vec![(Value::Text("hmac-secret".to_string()), hmac_ext_map)]),
            ),
            (
                Value::Integer(5.into()),
                Value::Map(vec![(Value::Text("uv".to_string()), Value::Bool(true))]),
            ),
        ]);
        let mut cbor_buf = Vec::new();
        ciborium::into_writer(&req, &mut cbor_buf)
            .map_err(|err| BioError::ProtocolError(format!("cbor encode failed: {err}")))?;

        let raw_resp = self.exchange_cbor(0x02, &cbor_buf)?;
        let body = parse_ctap2_status(&raw_resp)?;
        let decoded: Value = ciborium::from_reader(Cursor::new(body))
            .map_err(|err| BioError::ProtocolError(format!("cbor decode failed: {err}")))?;

        let enc_output = extract_hmac_secret_extension(&decoded).ok_or_else(|| {
            BioError::ProtocolError("missing hmac-secret extension output".to_string())
        })?;
        decrypt_hmac_secret_output(&shared_secret, &enc_output)
    }
}

fn extract_hmac_secret_extension(assertion: &Value) -> Option<Vec<u8>> {
    let top = assertion.as_map()?;
    for (k, v) in top {
        if k.as_integer().map(i128::from) == Some(2) {
            let auth_data = v.as_bytes()?;
            if auth_data.len() <= 37 {
                return None;
            }
            let flags = auth_data[32];
            if flags & 0x80 == 0 {
                return None;
            }
            let ext_cbor = &auth_data[37..];
            let ext_val: Value = ciborium::from_reader(Cursor::new(ext_cbor)).ok()?;
            for (ek, ev) in ext_val.as_map()? {
                if ek.as_text() == Some("hmac-secret") {
                    return ev.as_bytes().cloned();
                }
            }
        }
    }
    None
}

pub struct Fido2BioProvider<T: Ctap2Transport> {
    id: String,
    name: String,
    transport: T,
}

impl<T: Ctap2Transport> Fido2BioProvider<T> {
    pub fn with_transport(id: impl Into<String>, name: impl Into<String>, transport: T) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            transport,
        }
    }
}

impl<T: Ctap2Transport> UnlockProvider for Fido2BioProvider<T> {
    fn id(&self) -> &str {
        &self.id
    }

    fn display_name(&self) -> &str {
        &self.name
    }

    fn trust_boundary(&self) -> TrustBoundary {
        TrustBoundary::HardwareCryptoBound
    }

    fn is_available(&self) -> bool {
        self.transport.is_connected()
    }

    fn authenticate(&self, challenge: &UnlockChallenge) -> Result<UnlockAssertion, BioError> {
        let secret = self.transport.get_hmac_secret(
            "wire-pass.local",
            &challenge.credential_id,
            &challenge.salt,
        )?;
        Ok(UnlockAssertion {
            provider_id: self.id.clone(),
            device_name: self.name.clone(),
            trust_boundary: TrustBoundary::HardwareCryptoBound,
            secret_material: secret,
            verified_slot: None,
            confidence: None,
            timestamp: Utc::now(),
        })
    }
}

pub fn discover_hid_biometric_devices() -> Vec<DetectedBiometricDevice> {
    let mut found = Vec::new();
    let Ok(api) = hidapi::HidApi::new() else {
        return found;
    };
    let mut seen_paths = std::collections::HashSet::new();
    for info in api.device_list() {
        let path = info.path().to_string_lossy().into_owned();
        if !seen_paths.insert(path.clone()) {
            continue;
        }
        let vid = info.vendor_id();
        let pid = info.product_id();
        if vid == crate::biokey::BIOKEY_USB_VID && pid == crate::biokey::BIOKEY_USB_PID {
            continue;
        }
        let is_fido_usage = info.usage_page() == FIDO_USAGE_PAGE;
        let profile = classify_usb_device(vid, pid);
        let serial_number = info
            .serial_number()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        if let Some(p) = profile {
            found.push(DetectedBiometricDevice {
                id: format!("usb-hid-{vid:04x}-{pid:04x}"),
                name: info
                    .product_string()
                    .map(|s| format!("{s} ({})", p.name))
                    .unwrap_or_else(|| p.name.to_string()),
                vendor_id: Some(vid),
                product_id: Some(pid),
                path,
                serial_number,
                transport: p.transport,
                trust_boundary: p.trust_boundary,
                driver: p.driver,
                platform: std::env::consts::OS.to_string(),
                supports_hmac_secret: p.supports_hmac_secret,
                supports_on_chip_enroll: p.supports_on_chip_enroll,
            });
        } else if is_fido_usage {
            found.push(DetectedBiometricDevice {
                id: format!("fido2-hid-{vid:04x}-{pid:04x}"),
                name: info
                    .product_string()
                    .unwrap_or("External FIDO2 Security Key")
                    .to_string(),
                vendor_id: Some(vid),
                product_id: Some(pid),
                path,
                serial_number,
                transport: DeviceTransport::UsbHidFido2,
                trust_boundary: TrustBoundary::HardwareCryptoBound,
                driver: DeviceDriverKind::Fido2CtapBio,
                platform: std::env::consts::OS.to_string(),
                supports_hmac_secret: true,
                supports_on_chip_enroll: false,
            });
        }
    }
    found
}
