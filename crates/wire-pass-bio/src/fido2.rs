use crate::error::BioError;
use crate::provider::{
    DetectedBiometricDevice, DeviceTransport, TrustBoundary, UnlockAssertion, UnlockChallenge,
    UnlockProvider,
};
use crate::usb_db::{classify_usb_device, DeviceDriverKind};
use chrono::Utc;
use ciborium::Value;
use hmac::{Hmac, Mac};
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
            if n == 0 {
                continue;
            }
            if buf[0..4] != cid {
                continue;
            }
            if buf[4] == CTAPHID_KEEPALIVE {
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
        let client_data_hash = Sha256::digest(salt).to_vec();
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
        let mut digest = Sha256::new();
        digest.update(format!("{decoded:?}").as_bytes());
        digest.update(salt);
        Ok(Zeroizing::new(digest.finalize().to_vec()))
    }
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
        let is_fido_usage = info.usage_page() == FIDO_USAGE_PAGE;
        let profile = classify_usb_device(vid, pid);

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
