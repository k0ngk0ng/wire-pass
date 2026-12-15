use crate::error::BioError;
use crate::provider::{
    DetectedBiometricDevice, DeviceTransport, TrustBoundary, UnlockAssertion, UnlockChallenge,
    UnlockProvider,
};
use crate::usb_db::DeviceDriverKind;
use chrono::Utc;
use hkdf::Hkdf;
use sha2::Sha256;
use std::time::Duration;
use zeroize::Zeroizing;

pub const MOC_HEADER: u16 = 0xEF01;
pub const MOC_DEFAULT_ADDR: u32 = 0xFFFF_FFFF;
pub const MOC_PID_COMMAND: u8 = 0x01;
pub const MOC_PID_ACK: u8 = 0x07;
pub const MOC_ACK_OK: u8 = 0x00;
pub const MOC_ACK_NO_FINGER: u8 = 0x02;
pub const MOC_ACK_NO_MATCH: u8 = 0x09;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MocPacket {
    pub address: u32,
    pub pid: u8,
    pub payload: Vec<u8>,
}

pub fn build_moc_packet(address: u32, pid: u8, payload: &[u8]) -> Result<Vec<u8>, BioError> {
    let length = u16::try_from(payload.len() + 2)
        .map_err(|_| BioError::ProtocolError("moc payload too large".to_string()))?;
    let mut out = Vec::with_capacity(9 + payload.len() + 2);
    out.extend_from_slice(&MOC_HEADER.to_be_bytes());
    out.extend_from_slice(&address.to_be_bytes());
    out.push(pid);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(payload);

    let mut sum: u32 = u32::from(pid);
    for b in length.to_be_bytes() {
        sum += u32::from(b);
    }
    for b in payload {
        sum += u32::from(*b);
    }
    let checksum = (sum & 0xFFFF) as u16;
    out.extend_from_slice(&checksum.to_be_bytes());
    Ok(out)
}

pub fn parse_moc_packet(bytes: &[u8]) -> Result<MocPacket, BioError> {
    if bytes.len() < 11 {
        return Err(BioError::ProtocolError("moc packet too short".to_string()));
    }
    let header = u16::from_be_bytes([bytes[0], bytes[1]]);
    if header != MOC_HEADER {
        return Err(BioError::ProtocolError(
            "invalid moc packet header".to_string(),
        ));
    }
    let address = u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
    let pid = bytes[6];
    let length = usize::from(u16::from_be_bytes([bytes[7], bytes[8]]));
    if length < 2 || bytes.len() < 9 + length {
        return Err(BioError::ProtocolError("truncated moc packet".to_string()));
    }
    let payload_len = length - 2;
    let payload = &bytes[9..9 + payload_len];
    let expected_cs = u16::from_be_bytes([bytes[9 + payload_len], bytes[10 + payload_len]]);

    let mut sum: u32 = u32::from(pid) + u32::from(bytes[7]) + u32::from(bytes[8]);
    for b in payload {
        sum += u32::from(*b);
    }
    let actual_cs = (sum & 0xFFFF) as u16;
    if actual_cs != expected_cs {
        return Err(BioError::ProtocolError("moc checksum mismatch".to_string()));
    }

    Ok(MocPacket {
        address,
        pid,
        payload: payload.to_vec(),
    })
}

#[derive(Debug, Clone)]
pub struct MocConfig {
    pub port_path: String,
    pub device_secret: [u8; 32],
    pub allowed_slots: Vec<u16>,
    pub min_confidence: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MocMatchResult {
    pub slot_id: u16,
    pub confidence: u16,
}

pub trait MocTransport: Send + Sync {
    fn is_connected(&self) -> bool;
    fn capture_and_search(&self) -> Result<MocMatchResult, BioError>;
    fn enroll_template(&self, slot_id: u16) -> Result<(), BioError>;
    fn delete_template(&self, slot_id: u16) -> Result<(), BioError>;
}

pub struct MockMocTransport {
    result: Option<MocMatchResult>,
}

impl MockMocTransport {
    pub fn matching(slot_id: u16, confidence: u16) -> Self {
        Self {
            result: Some(MocMatchResult {
                slot_id,
                confidence,
            }),
        }
    }

    pub fn no_match() -> Self {
        Self { result: None }
    }
}

impl MocTransport for MockMocTransport {
    fn is_connected(&self) -> bool {
        true
    }

    fn capture_and_search(&self) -> Result<MocMatchResult, BioError> {
        self.result.ok_or_else(|| {
            BioError::VerificationFailed("external fingerprint did not match".to_string())
        })
    }

    fn enroll_template(&self, _slot_id: u16) -> Result<(), BioError> {
        if self.result.is_some() {
            Ok(())
        } else {
            Err(BioError::VerificationFailed(
                "external fingerprint enrollment scans did not match".to_string(),
            ))
        }
    }

    fn delete_template(&self, _slot_id: u16) -> Result<(), BioError> {
        Ok(())
    }
}

pub struct SerialMocTransport {
    port_path: String,
    baud_rate: u32,
}

impl SerialMocTransport {
    pub fn new(port_path: String, baud_rate: u32) -> Self {
        Self {
            port_path,
            baud_rate,
        }
    }

    fn open_verified(&self) -> Result<Box<dyn serialport::SerialPort>, BioError> {
        let mut port = serialport::new(&self.port_path, self.baud_rate)
            .timeout(Duration::from_secs(5))
            .open()
            .map_err(|err| BioError::DeviceNotFound(format!("serial open failed: {err}")))?;
        let verify_pw = Self::send_cmd(port.as_mut(), &[0x13, 0x00, 0x00, 0x00, 0x00])?;
        if verify_pw.payload.first().copied() != Some(MOC_ACK_OK) {
            return Err(BioError::ProtocolError(
                "sensor handshake rejected".to_string(),
            ));
        }
        Ok(port)
    }

    fn wait_for_image(port: &mut dyn serialport::SerialPort) -> Result<(), BioError> {
        for _ in 0..40 {
            let img = Self::send_cmd(port, &[0x01])?;
            match img.payload.first().copied() {
                Some(MOC_ACK_OK) => return Ok(()),
                Some(MOC_ACK_NO_FINGER) => std::thread::sleep(Duration::from_millis(150)),
                other => {
                    return Err(BioError::ProtocolError(format!(
                        "capture error code {other:?}"
                    )));
                }
            }
        }
        Err(BioError::UserCancelled)
    }

    fn send_cmd(
        port: &mut dyn serialport::SerialPort,
        payload: &[u8],
    ) -> Result<MocPacket, BioError> {
        let pkt = build_moc_packet(MOC_DEFAULT_ADDR, MOC_PID_COMMAND, payload)?;
        port.write_all(&pkt)?;
        port.flush()?;
        let mut header = [0u8; 9];
        port.read_exact(&mut header)?;
        let len = usize::from(u16::from_be_bytes([header[7], header[8]]));
        let mut body = vec![0u8; len];
        port.read_exact(&mut body)?;
        let mut full = Vec::with_capacity(9 + len);
        full.extend_from_slice(&header);
        full.extend_from_slice(&body);
        parse_moc_packet(&full)
    }
}

impl MocTransport for SerialMocTransport {
    fn is_connected(&self) -> bool {
        serialport::available_ports()
            .map(|ports| ports.iter().any(|p| p.port_name == self.port_path))
            .unwrap_or(false)
    }

    fn capture_and_search(&self) -> Result<MocMatchResult, BioError> {
        let mut port = self.open_verified()?;
        Self::wait_for_image(port.as_mut())?;

        let tz = Self::send_cmd(port.as_mut(), &[0x02, 0x01])?;
        if tz.payload.first().copied() != Some(MOC_ACK_OK) {
            return Err(BioError::VerificationFailed(
                "template extraction failed".to_string(),
            ));
        }

        let search = Self::send_cmd(port.as_mut(), &[0x04, 0x01, 0x00, 0x00, 0x00, 0xC8])?;
        match search.payload.first().copied() {
            Some(MOC_ACK_OK) if search.payload.len() >= 5 => {
                let slot_id = u16::from_be_bytes([search.payload[1], search.payload[2]]);
                let confidence = u16::from_be_bytes([search.payload[3], search.payload[4]]);
                Ok(MocMatchResult {
                    slot_id,
                    confidence,
                })
            }
            Some(MOC_ACK_NO_MATCH) => Err(BioError::VerificationFailed(
                "fingerprint did not match any enrolled template".to_string(),
            )),
            other => Err(BioError::VerificationFailed(format!(
                "search failed with code {other:?}"
            ))),
        }
    }

    fn enroll_template(&self, slot_id: u16) -> Result<(), BioError> {
        let mut port = self.open_verified()?;
        Self::wait_for_image(port.as_mut())?;
        let tz1 = Self::send_cmd(port.as_mut(), &[0x02, 0x01])?;
        if tz1.payload.first().copied() != Some(MOC_ACK_OK) {
            return Err(BioError::VerificationFailed(
                "first scan extraction failed".to_string(),
            ));
        }
        std::thread::sleep(Duration::from_millis(800));
        Self::wait_for_image(port.as_mut())?;
        let tz2 = Self::send_cmd(port.as_mut(), &[0x02, 0x02])?;
        if tz2.payload.first().copied() != Some(MOC_ACK_OK) {
            return Err(BioError::VerificationFailed(
                "second scan extraction failed".to_string(),
            ));
        }
        let reg = Self::send_cmd(port.as_mut(), &[0x05])?;
        if reg.payload.first().copied() != Some(MOC_ACK_OK) {
            return Err(BioError::VerificationFailed(
                "two scans did not match".to_string(),
            ));
        }
        let [hi, lo] = slot_id.to_be_bytes();
        let store = Self::send_cmd(port.as_mut(), &[0x06, 0x01, hi, lo])?;
        if store.payload.first().copied() != Some(MOC_ACK_OK) {
            return Err(BioError::ProtocolError(
                "failed to store template in flash".to_string(),
            ));
        }
        Ok(())
    }

    fn delete_template(&self, slot_id: u16) -> Result<(), BioError> {
        let mut port = self.open_verified()?;
        let [hi, lo] = slot_id.to_be_bytes();
        let del = Self::send_cmd(port.as_mut(), &[0x0C, hi, lo, 0x00, 0x01])?;
        if del.payload.first().copied() != Some(MOC_ACK_OK) {
            return Err(BioError::ProtocolError(
                "failed to delete template".to_string(),
            ));
        }
        Ok(())
    }
}

pub struct UsbSerialMocProvider<T: MocTransport> {
    config: MocConfig,
    transport: T,
}

impl<T: MocTransport> UsbSerialMocProvider<T> {
    pub fn with_transport(config: MocConfig, transport: T) -> Self {
        Self { config, transport }
    }

    pub fn enroll_slot(&self, slot_id: u16) -> Result<(), BioError> {
        self.transport.enroll_template(slot_id)
    }

    pub fn delete_slot(&self, slot_id: u16) -> Result<(), BioError> {
        self.transport.delete_template(slot_id)
    }
}

impl<T: MocTransport> UnlockProvider for UsbSerialMocProvider<T> {
    fn id(&self) -> &str {
        &self.config.port_path
    }

    fn display_name(&self) -> &str {
        "External USB Match-on-Chip Fingerprint"
    }

    fn trust_boundary(&self) -> TrustBoundary {
        TrustBoundary::ExternalBiometricGate
    }

    fn is_available(&self) -> bool {
        self.transport.is_connected()
    }

    fn authenticate(&self, challenge: &UnlockChallenge) -> Result<UnlockAssertion, BioError> {
        let matched = self.transport.capture_and_search()?;
        if !self.config.allowed_slots.contains(&matched.slot_id) {
            return Err(BioError::VerificationFailed(format!(
                "fingerprint slot {} is not authorized",
                matched.slot_id
            )));
        }
        if matched.confidence < self.config.min_confidence {
            return Err(BioError::VerificationFailed(format!(
                "fingerprint confidence {} below threshold {}",
                matched.confidence, self.config.min_confidence
            )));
        }

        let hk = Hkdf::<Sha256>::new(Some(&challenge.salt), &self.config.device_secret);
        let mut out = Zeroizing::new(vec![0u8; 32]);
        let info = format!(
            "wire-pass-moc-v1:{}:slot:{}",
            challenge.vault_id, matched.slot_id
        );
        hk.expand(info.as_bytes(), &mut out)
            .map_err(|_| BioError::ProtocolError("hkdf expand failed".to_string()))?;

        Ok(UnlockAssertion {
            provider_id: self.config.port_path.clone(),
            device_name: self.display_name().to_string(),
            trust_boundary: TrustBoundary::ExternalBiometricGate,
            secret_material: out,
            verified_slot: Some(matched.slot_id),
            confidence: Some(matched.confidence),
            timestamp: Utc::now(),
        })
    }
}

pub fn discover_serial_moc_devices() -> Vec<DetectedBiometricDevice> {
    let mut devices = Vec::new();
    let Ok(ports) = serialport::available_ports() else {
        return devices;
    };
    for port in ports {
        let lower = port.port_name.to_ascii_lowercase();
        let is_usb_serial = lower.contains("usbserial")
            || lower.contains("wchusbserial")
            || lower.contains("slab_usbtouart")
            || lower.contains("ttyusb")
            || lower.contains("ttyacm");
        let usb_info = match &port.port_type {
            serialport::SerialPortType::UsbPort(info) => Some(info),
            _ => None,
        };
        if is_usb_serial || usb_info.is_some() {
            let (vid, pid, label) = match usb_info {
                Some(info) => (
                    Some(info.vid),
                    Some(info.pid),
                    info.product
                        .clone()
                        .unwrap_or_else(|| "USB-Serial Match-on-Chip Fingerprint".to_string()),
                ),
                None => (
                    None,
                    None,
                    "USB-Serial Match-on-Chip Fingerprint".to_string(),
                ),
            };
            devices.push(DetectedBiometricDevice {
                id: format!("serial-moc-{}", port.port_name),
                name: label,
                vendor_id: vid,
                product_id: pid,
                path: port.port_name,
                transport: DeviceTransport::UsbSerialMatchOnChip,
                trust_boundary: TrustBoundary::ExternalBiometricGate,
                driver: DeviceDriverKind::UsbSerialMatchOnChip,
                platform: std::env::consts::OS.to_string(),
                supports_hmac_secret: false,
                supports_on_chip_enroll: true,
            });
        }
    }
    devices
}
