use crate::error::BioError;
use crate::provider::{
    DetectedBiometricDevice, DeviceTransport, TrustBoundary, UnlockAssertion, UnlockChallenge,
    UnlockProvider,
};
use crate::usb_db::{classify_usb_device, DeviceDriverKind};
use chrono::Utc;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::sync::Mutex;
use std::time::Duration;
use zeroize::Zeroizing;

pub const MOC_HEADER: u16 = 0xEF01;
pub const MOC_DEFAULT_ADDR: u32 = 0xFFFF_FFFF;
pub const MOC_DEFAULT_BAUD: u32 = 57_600;
pub const MOC_DEFAULT_PASSWORD: [u8; 4] = [0x00, 0x00, 0x00, 0x00];
pub const MOC_PID_COMMAND: u8 = 0x01;
pub const MOC_PID_ACK: u8 = 0x07;
pub const MOC_ACK_OK: u8 = 0x00;
pub const MOC_ACK_PACKET_ERR: u8 = 0x01;
pub const MOC_ACK_NO_FINGER: u8 = 0x02;
pub const MOC_ACK_ENROLL_FAIL: u8 = 0x03;
pub const MOC_ACK_NO_MATCH: u8 = 0x09;

pub const CMD_GEN_IMG: u8 = 0x01;
pub const CMD_IMG_2_TZ: u8 = 0x02;
pub const CMD_SEARCH: u8 = 0x04;
pub const CMD_REG_MODEL: u8 = 0x05;
pub const CMD_STORE: u8 = 0x06;
pub const CMD_DELET_CHAR: u8 = 0x0C;
pub const CMD_EMPTY: u8 = 0x0D;
pub const CMD_READ_SYS_PARA: u8 = 0x0F;
pub const CMD_VFY_PWD: u8 = 0x13;
pub const CMD_WRITE_NOTEPAD: u8 = 0x18;
pub const CMD_READ_NOTEPAD: u8 = 0x19;
pub const CMD_TEMPLATE_NUM: u8 = 0x1D;
pub const CMD_AURA_LED: u8 = 0x35;
pub const CMD_CHECK_SENSOR: u8 = 0x36;

pub const R503_NOTEPAD_SECRET_PAGE: u8 = 0;
pub const R503_NOTEPAD_META_PAGE: u8 = 1;
pub const R503_NOTEPAD_MAGIC: &[u8; 8] = b"WPR503V1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuraLedMode {
    Breathing,
    Flashing,
    AlwaysOn,
    AlwaysOff,
    FadeIn,
    FadeOut,
}

impl AuraLedMode {
    pub fn code(self) -> u8 {
        match self {
            AuraLedMode::Breathing => 0x01,
            AuraLedMode::Flashing => 0x02,
            AuraLedMode::AlwaysOn => 0x03,
            AuraLedMode::AlwaysOff => 0x04,
            AuraLedMode::FadeIn => 0x05,
            AuraLedMode::FadeOut => 0x06,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuraLedColor {
    Red,
    Blue,
    Purple,
    Green,
    Yellow,
    Cyan,
    White,
}

impl AuraLedColor {
    pub fn code(self) -> u8 {
        match self {
            AuraLedColor::Red => 0x01,
            AuraLedColor::Blue => 0x02,
            AuraLedColor::Purple => 0x03,
            AuraLedColor::Green => 0x04,
            AuraLedColor::Yellow => 0x05,
            AuraLedColor::Cyan => 0x06,
            AuraLedColor::White => 0x07,
        }
    }
}

pub fn build_aura_led_payload(
    mode: AuraLedMode,
    speed: u8,
    color: AuraLedColor,
    count: u8,
) -> [u8; 5] {
    [CMD_AURA_LED, mode.code(), speed, color.code(), count]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct R503SysPara {
    pub status_reg: u16,
    pub system_id: u16,
    pub library_size: u16,
    pub security_level: u16,
    pub device_address: u32,
    pub packet_size_bytes: u16,
    pub baud_rate: u32,
}

pub fn parse_r503_sys_para(bytes: &[u8]) -> Result<R503SysPara, BioError> {
    if bytes.len() < 16 {
        return Err(BioError::ProtocolError(
            "R503 system parameters shorter than 16 bytes".to_string(),
        ));
    }
    let status_reg = u16::from_be_bytes([bytes[0], bytes[1]]);
    let system_id = u16::from_be_bytes([bytes[2], bytes[3]]);
    let library_size = u16::from_be_bytes([bytes[4], bytes[5]]);
    let security_level = u16::from_be_bytes([bytes[6], bytes[7]]);
    let device_address = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let packet_code = u16::from_be_bytes([bytes[12], bytes[13]]);
    let packet_size_bytes = match packet_code {
        0 => 32,
        1 => 64,
        2 => 128,
        _ => 256,
    };
    let baud_n = u32::from(u16::from_be_bytes([bytes[14], bytes[15]]));
    let baud_rate = baud_n.saturating_mul(9_600);
    Ok(R503SysPara {
        status_reg,
        system_id,
        library_size,
        security_level,
        device_address,
        packet_size_bytes,
        baud_rate,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct R503DeviceInfo {
    pub port_path: String,
    pub baud_rate: u32,
    pub system_id: u16,
    pub library_size: u16,
    pub template_count: u16,
    pub security_level: u16,
    pub packet_size_bytes: u16,
    pub sensor_ok: bool,
}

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

pub struct R503Channel<S: Read + Write> {
    stream: S,
    address: u32,
    password: [u8; 4],
    poll_interval: Duration,
}

impl<S: Read + Write> R503Channel<S> {
    pub fn new(stream: S, address: u32, password: [u8; 4]) -> Self {
        Self {
            stream,
            address,
            password,
            poll_interval: Duration::from_millis(120),
        }
    }

    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval;
        self
    }

    pub fn inner(&self) -> &S {
        &self.stream
    }

    pub fn send_cmd(&mut self, payload: &[u8]) -> Result<MocPacket, BioError> {
        let pkt = build_moc_packet(self.address, MOC_PID_COMMAND, payload)?;
        self.stream.write_all(&pkt)?;
        self.stream.flush()?;
        let mut header = [0u8; 9];
        self.stream.read_exact(&mut header)?;
        let len = usize::from(u16::from_be_bytes([header[7], header[8]]));
        if !(2..=1024).contains(&len) {
            return Err(BioError::ProtocolError(format!(
                "invalid R503 response length {len}"
            )));
        }
        let mut body = vec![0u8; len];
        self.stream.read_exact(&mut body)?;
        let mut full = Vec::with_capacity(9 + len);
        full.extend_from_slice(&header);
        full.extend_from_slice(&body);
        parse_moc_packet(&full)
    }

    pub fn verify_password(&mut self) -> Result<(), BioError> {
        let payload = [
            CMD_VFY_PWD,
            self.password[0],
            self.password[1],
            self.password[2],
            self.password[3],
        ];
        let ack = self.send_cmd(&payload)?;
        if ack.payload.first().copied() != Some(MOC_ACK_OK) {
            return Err(BioError::ProtocolError(
                "R503 handshake password rejected".to_string(),
            ));
        }
        Ok(())
    }

    pub fn read_sys_para(&mut self) -> Result<R503SysPara, BioError> {
        let ack = self.send_cmd(&[CMD_READ_SYS_PARA])?;
        if ack.payload.first().copied() != Some(MOC_ACK_OK) || ack.payload.len() < 17 {
            return Err(BioError::ProtocolError(
                "R503 ReadSysPara failed".to_string(),
            ));
        }
        parse_r503_sys_para(&ack.payload[1..17])
    }

    pub fn template_count(&mut self) -> Result<u16, BioError> {
        let ack = self.send_cmd(&[CMD_TEMPLATE_NUM])?;
        if ack.payload.first().copied() != Some(MOC_ACK_OK) || ack.payload.len() < 3 {
            return Err(BioError::ProtocolError(
                "R503 TemplateNum failed".to_string(),
            ));
        }
        Ok(u16::from_be_bytes([ack.payload[1], ack.payload[2]]))
    }

    pub fn check_sensor(&mut self) -> bool {
        self.send_cmd(&[CMD_CHECK_SENSOR])
            .map(|ack| ack.payload.first().copied() == Some(MOC_ACK_OK))
            .unwrap_or(true)
    }

    pub fn set_aura_led(
        &mut self,
        mode: AuraLedMode,
        speed: u8,
        color: AuraLedColor,
        count: u8,
    ) -> Result<(), BioError> {
        let payload = build_aura_led_payload(mode, speed, color, count);
        let ack = self.send_cmd(&payload)?;
        if ack.payload.first().copied() != Some(MOC_ACK_OK) {
            return Err(BioError::ProtocolError("R503 AuraLED failed".to_string()));
        }
        Ok(())
    }

    pub fn probe(&mut self, port_path: &str, baud_rate: u32) -> Result<R503DeviceInfo, BioError> {
        self.verify_password()?;
        let para = self.read_sys_para()?;
        let template_count = self.template_count()?;
        let sensor_ok = self.check_sensor();
        let _ = self.set_aura_led(AuraLedMode::Flashing, 0x40, AuraLedColor::Blue, 1);
        Ok(R503DeviceInfo {
            port_path: port_path.to_string(),
            baud_rate: if para.baud_rate > 0 {
                para.baud_rate
            } else {
                baud_rate
            },
            system_id: para.system_id,
            library_size: if para.library_size > 0 {
                para.library_size
            } else {
                200
            },
            template_count,
            security_level: para.security_level,
            packet_size_bytes: para.packet_size_bytes,
            sensor_ok,
        })
    }

    pub fn write_notepad(&mut self, page: u8, data: &[u8; 32]) -> Result<(), BioError> {
        if page >= 16 {
            return Err(BioError::ProtocolError(
                "R503 notepad page out of range (0..15)".to_string(),
            ));
        }
        let mut payload = [0u8; 34];
        payload[0] = CMD_WRITE_NOTEPAD;
        payload[1] = page;
        payload[2..34].copy_from_slice(data);
        let ack = self.send_cmd(&payload)?;
        if ack.payload.first().copied() != Some(MOC_ACK_OK) {
            return Err(BioError::ProtocolError(
                "R503 WriteNotepad failed".to_string(),
            ));
        }
        Ok(())
    }

    pub fn read_notepad(&mut self, page: u8) -> Result<[u8; 32], BioError> {
        if page >= 16 {
            return Err(BioError::ProtocolError(
                "R503 notepad page out of range (0..15)".to_string(),
            ));
        }
        let ack = self.send_cmd(&[CMD_READ_NOTEPAD, page])?;
        if ack.payload.first().copied() != Some(MOC_ACK_OK) || ack.payload.len() < 33 {
            return Err(BioError::ProtocolError(
                "R503 ReadNotepad failed".to_string(),
            ));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&ack.payload[1..33]);
        Ok(out)
    }

    fn wait_for_finger(&mut self) -> Result<(), BioError> {
        for _ in 0..80 {
            let ack = self.send_cmd(&[CMD_GEN_IMG])?;
            match ack.payload.first().copied() {
                Some(MOC_ACK_OK) => return Ok(()),
                Some(MOC_ACK_NO_FINGER) => {
                    if !self.poll_interval.is_zero() {
                        std::thread::sleep(self.poll_interval);
                    }
                }
                other => {
                    return Err(BioError::ProtocolError(format!(
                        "R503 capture error code {other:?}"
                    )));
                }
            }
        }
        Err(BioError::UserCancelled)
    }

    fn wait_for_finger_release(&mut self) {
        for _ in 0..40 {
            let Ok(ack) = self.send_cmd(&[CMD_GEN_IMG]) else {
                break;
            };
            if ack.payload.first().copied() == Some(MOC_ACK_NO_FINGER) {
                break;
            }
            if !self.poll_interval.is_zero() {
                std::thread::sleep(self.poll_interval);
            }
        }
    }

    pub fn capture_and_search(&mut self, library_size: u16) -> Result<MocMatchResult, BioError> {
        let count = if library_size == 0 { 200 } else { library_size };
        let _ = self.set_aura_led(AuraLedMode::Breathing, 0x80, AuraLedColor::Blue, 0);
        if let Err(err) = self.wait_for_finger() {
            let _ = self.set_aura_led(AuraLedMode::AlwaysOff, 0, AuraLedColor::Blue, 0);
            return Err(err);
        }
        let _ = self.set_aura_led(AuraLedMode::AlwaysOn, 0, AuraLedColor::Purple, 0);

        let tz = self.send_cmd(&[CMD_IMG_2_TZ, 0x01])?;
        if tz.payload.first().copied() != Some(MOC_ACK_OK) {
            let _ = self.set_aura_led(AuraLedMode::Flashing, 0x40, AuraLedColor::Red, 2);
            return Err(BioError::VerificationFailed(
                "R503 feature extraction failed".to_string(),
            ));
        }

        let [cnt_hi, cnt_lo] = count.to_be_bytes();
        let search = self.send_cmd(&[CMD_SEARCH, 0x01, 0x00, 0x00, cnt_hi, cnt_lo])?;
        match search.payload.first().copied() {
            Some(MOC_ACK_OK) if search.payload.len() >= 5 => {
                let slot_id = u16::from_be_bytes([search.payload[1], search.payload[2]]);
                let confidence = u16::from_be_bytes([search.payload[3], search.payload[4]]);
                let _ = self.set_aura_led(AuraLedMode::Flashing, 0x40, AuraLedColor::Blue, 2);
                Ok(MocMatchResult {
                    slot_id,
                    confidence,
                })
            }
            Some(MOC_ACK_NO_MATCH) => {
                let _ = self.set_aura_led(AuraLedMode::Flashing, 0x40, AuraLedColor::Red, 3);
                Err(BioError::VerificationFailed(
                    "fingerprint did not match any enrolled template".to_string(),
                ))
            }
            other => {
                let _ = self.set_aura_led(AuraLedMode::Flashing, 0x40, AuraLedColor::Red, 3);
                Err(BioError::VerificationFailed(format!(
                    "R503 search failed with code {other:?}"
                )))
            }
        }
    }

    pub fn enroll_template(&mut self, slot_id: u16, library_size: u16) -> Result<(), BioError> {
        let cap = if library_size == 0 { 200 } else { library_size };
        if slot_id >= cap {
            return Err(BioError::ProtocolError(format!(
                "slot {slot_id} exceeds R503 library capacity {cap}"
            )));
        }

        let _ = self.set_aura_led(AuraLedMode::Breathing, 0x80, AuraLedColor::Purple, 0);
        if let Err(err) = self.wait_for_finger() {
            let _ = self.set_aura_led(AuraLedMode::AlwaysOff, 0, AuraLedColor::Purple, 0);
            return Err(err);
        }
        let tz1 = self.send_cmd(&[CMD_IMG_2_TZ, 0x01])?;
        if tz1.payload.first().copied() != Some(MOC_ACK_OK) {
            let _ = self.set_aura_led(AuraLedMode::Flashing, 0x40, AuraLedColor::Red, 2);
            return Err(BioError::VerificationFailed(
                "first scan extraction failed".to_string(),
            ));
        }

        let _ = self.set_aura_led(AuraLedMode::Flashing, 0x40, AuraLedColor::Blue, 1);
        self.wait_for_finger_release();

        let _ = self.set_aura_led(AuraLedMode::Breathing, 0x80, AuraLedColor::Blue, 0);
        if let Err(err) = self.wait_for_finger() {
            let _ = self.set_aura_led(AuraLedMode::AlwaysOff, 0, AuraLedColor::Blue, 0);
            return Err(err);
        }
        let tz2 = self.send_cmd(&[CMD_IMG_2_TZ, 0x02])?;
        if tz2.payload.first().copied() != Some(MOC_ACK_OK) {
            let _ = self.set_aura_led(AuraLedMode::Flashing, 0x40, AuraLedColor::Red, 2);
            return Err(BioError::VerificationFailed(
                "second scan extraction failed".to_string(),
            ));
        }

        let reg = self.send_cmd(&[CMD_REG_MODEL])?;
        if reg.payload.first().copied() != Some(MOC_ACK_OK) {
            let _ = self.set_aura_led(AuraLedMode::Flashing, 0x40, AuraLedColor::Red, 3);
            return Err(BioError::VerificationFailed(
                "two scans did not match".to_string(),
            ));
        }

        let [hi, lo] = slot_id.to_be_bytes();
        let store = self.send_cmd(&[CMD_STORE, 0x01, hi, lo])?;
        if store.payload.first().copied() != Some(MOC_ACK_OK) {
            let _ = self.set_aura_led(AuraLedMode::Flashing, 0x40, AuraLedColor::Red, 3);
            return Err(BioError::ProtocolError(
                "failed to store template in flash".to_string(),
            ));
        }
        let _ = self.set_aura_led(AuraLedMode::Flashing, 0x40, AuraLedColor::Blue, 2);
        Ok(())
    }

    pub fn delete_template(&mut self, slot_id: u16) -> Result<(), BioError> {
        let [hi, lo] = slot_id.to_be_bytes();
        let del = self.send_cmd(&[CMD_DELET_CHAR, hi, lo, 0x00, 0x01])?;
        if del.payload.first().copied() != Some(MOC_ACK_OK) {
            return Err(BioError::ProtocolError(
                "failed to delete template".to_string(),
            ));
        }
        Ok(())
    }

    pub fn empty_library(&mut self) -> Result<(), BioError> {
        let ack = self.send_cmd(&[CMD_EMPTY])?;
        if ack.payload.first().copied() != Some(MOC_ACK_OK) {
            return Err(BioError::ProtocolError(
                "failed to empty R503 library".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct MocConfig {
    pub port_path: String,
    pub device_secret: [u8; 32],
    pub allowed_slots: Vec<u16>,
    pub min_confidence: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MocMatchResult {
    pub slot_id: u16,
    pub confidence: u16,
}

pub trait MocTransport: Send + Sync {
    fn is_connected(&self) -> bool;
    fn capture_and_search(&self) -> Result<MocMatchResult, BioError>;
    fn enroll_template(&self, slot_id: u16) -> Result<(), BioError>;
    fn delete_template(&self, slot_id: u16) -> Result<(), BioError>;

    fn probe(&self) -> Result<R503DeviceInfo, BioError> {
        Ok(R503DeviceInfo {
            port_path: "mock://r503".to_string(),
            baud_rate: MOC_DEFAULT_BAUD,
            system_id: 0x0009,
            library_size: 200,
            template_count: 1,
            security_level: 3,
            packet_size_bytes: 128,
            sensor_ok: true,
        })
    }

    fn set_aura_led(
        &self,
        _mode: AuraLedMode,
        _speed: u8,
        _color: AuraLedColor,
        _count: u8,
    ) -> Result<(), BioError> {
        Ok(())
    }

    fn read_notepad(&self, _page: u8) -> Result<[u8; 32], BioError> {
        Err(BioError::ProtocolError("notepad unsupported".to_string()))
    }

    fn write_notepad(&self, _page: u8, _data: &[u8; 32]) -> Result<(), BioError> {
        Err(BioError::ProtocolError("notepad unsupported".to_string()))
    }

    fn empty_library(&self) -> Result<(), BioError> {
        Ok(())
    }
}

pub struct MockMocTransport {
    result: Option<MocMatchResult>,
    notepad: Mutex<[[u8; 32]; 16]>,
}

impl MockMocTransport {
    pub fn matching(slot_id: u16, confidence: u16) -> Self {
        Self {
            result: Some(MocMatchResult {
                slot_id,
                confidence,
            }),
            notepad: Mutex::new([[0u8; 32]; 16]),
        }
    }

    pub fn no_match() -> Self {
        Self {
            result: None,
            notepad: Mutex::new([[0u8; 32]; 16]),
        }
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

    fn read_notepad(&self, page: u8) -> Result<[u8; 32], BioError> {
        let guard = self
            .notepad
            .lock()
            .map_err(|_| BioError::ProtocolError("mock notepad lock poisoned".to_string()))?;
        guard
            .get(usize::from(page))
            .copied()
            .ok_or_else(|| BioError::ProtocolError("page out of range".to_string()))
    }

    fn write_notepad(&self, page: u8, data: &[u8; 32]) -> Result<(), BioError> {
        let mut guard = self
            .notepad
            .lock()
            .map_err(|_| BioError::ProtocolError("mock notepad lock poisoned".to_string()))?;
        let slot = guard
            .get_mut(usize::from(page))
            .ok_or_else(|| BioError::ProtocolError("page out of range".to_string()))?;
        slot.copy_from_slice(data);
        Ok(())
    }
}

pub struct SerialMocTransport {
    port_path: String,
    baud_rate: u32,
    address: u32,
    password: [u8; 4],
}

impl SerialMocTransport {
    pub fn new(port_path: String, baud_rate: u32) -> Self {
        Self {
            port_path,
            baud_rate: if baud_rate == 0 {
                MOC_DEFAULT_BAUD
            } else {
                baud_rate
            },
            address: MOC_DEFAULT_ADDR,
            password: MOC_DEFAULT_PASSWORD,
        }
    }

    pub fn with_password(mut self, password: [u8; 4]) -> Self {
        self.password = password;
        self
    }

    fn open_channel(
        &self,
    ) -> Result<(R503Channel<Box<dyn serialport::SerialPort>>, u32), BioError> {
        let candidates = if self.baud_rate == MOC_DEFAULT_BAUD {
            vec![MOC_DEFAULT_BAUD, 115_200, 9_600]
        } else {
            vec![self.baud_rate, MOC_DEFAULT_BAUD]
        };
        let mut last_err =
            BioError::DeviceNotFound(format!("R503 serial open failed on {}", self.port_path));
        for baud in candidates {
            match serialport::new(&self.port_path, baud)
                .timeout(Duration::from_secs(2))
                .open()
            {
                Ok(port) => {
                    let mut ch = R503Channel::new(port, self.address, self.password);
                    if ch.verify_password().is_ok() {
                        return Ok((ch, baud));
                    }
                    last_err = BioError::ProtocolError(format!(
                        "R503 handshake failed at {baud} bps on {}",
                        self.port_path
                    ));
                }
                Err(err) => {
                    last_err = BioError::DeviceNotFound(format!("serial open failed: {err}"));
                }
            }
        }
        Err(last_err)
    }
}

impl MocTransport for SerialMocTransport {
    fn is_connected(&self) -> bool {
        serialport::available_ports()
            .map(|ports| ports.iter().any(|p| p.port_name == self.port_path))
            .unwrap_or(false)
    }

    fn probe(&self) -> Result<R503DeviceInfo, BioError> {
        let (mut ch, baud) = self.open_channel()?;
        ch.probe(&self.port_path, baud)
    }

    fn set_aura_led(
        &self,
        mode: AuraLedMode,
        speed: u8,
        color: AuraLedColor,
        count: u8,
    ) -> Result<(), BioError> {
        let (mut ch, _) = self.open_channel()?;
        ch.set_aura_led(mode, speed, color, count)
    }

    fn read_notepad(&self, page: u8) -> Result<[u8; 32], BioError> {
        let (mut ch, _) = self.open_channel()?;
        ch.read_notepad(page)
    }

    fn write_notepad(&self, page: u8, data: &[u8; 32]) -> Result<(), BioError> {
        let (mut ch, _) = self.open_channel()?;
        ch.write_notepad(page, data)
    }

    fn capture_and_search(&self) -> Result<MocMatchResult, BioError> {
        let (mut ch, _) = self.open_channel()?;
        let lib_size = ch.read_sys_para().map(|p| p.library_size).unwrap_or(200);
        ch.capture_and_search(lib_size)
    }

    fn enroll_template(&self, slot_id: u16) -> Result<(), BioError> {
        let (mut ch, _) = self.open_channel()?;
        let lib_size = ch.read_sys_para().map(|p| p.library_size).unwrap_or(200);
        ch.enroll_template(slot_id, lib_size)
    }

    fn delete_template(&self, slot_id: u16) -> Result<(), BioError> {
        let (mut ch, _) = self.open_channel()?;
        ch.delete_template(slot_id)
    }

    fn empty_library(&self) -> Result<(), BioError> {
        let (mut ch, _) = self.open_channel()?;
        ch.empty_library()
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
        "GROW R503 Fingerprint"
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

pub fn deduplicate_serial_port_names(names: Vec<String>) -> Vec<String> {
    let cu_suffixes: BTreeSet<String> = names
        .iter()
        .filter_map(|n| n.strip_prefix("/dev/cu.").map(str::to_string))
        .collect();
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        if let Some(suffix) = name.strip_prefix("/dev/tty.") {
            if cu_suffixes.contains(suffix) {
                continue;
            }
        }
        if !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

pub fn discover_serial_moc_devices() -> Vec<DetectedBiometricDevice> {
    let mut devices = Vec::new();
    let Ok(ports) = serialport::available_ports() else {
        return devices;
    };
    let allowed: BTreeSet<String> =
        deduplicate_serial_port_names(ports.iter().map(|p| p.port_name.clone()).collect())
            .into_iter()
            .collect();

    for port in ports {
        if !allowed.contains(&port.port_name) {
            continue;
        }
        let lower = port.port_name.to_ascii_lowercase();
        let is_usb_serial = lower.contains("usbserial")
            || lower.contains("wchusbserial")
            || lower.contains("slab_usbtouart")
            || lower.contains("usbmodem")
            || lower.contains("ttyusb")
            || lower.contains("ttyacm");
        let usb_info = match &port.port_type {
            serialport::SerialPortType::UsbPort(info) => Some(info),
            _ => None,
        };
        if is_usb_serial || usb_info.is_some() {
            let (vid, pid, label) = match usb_info {
                Some(info) => {
                    let known = classify_usb_device(info.vid, info.pid);
                    let name = known
                        .map(|k| k.name.to_string())
                        .or_else(|| info.product.clone())
                        .unwrap_or_else(|| "GROW R503 / USB-Serial Fingerprint".to_string());
                    (Some(info.vid), Some(info.pid), name)
                }
                None => (None, None, "GROW R503 / USB-Serial Fingerprint".to_string()),
            };
            devices.push(DetectedBiometricDevice {
                id: format!("r503-{}", port.port_name),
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
