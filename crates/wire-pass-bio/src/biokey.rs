use crate::error::BioError;
use crate::provider::{
    DetectedBiometricDevice, DeviceTransport, TrustBoundary, UnlockAssertion, UnlockChallenge,
    UnlockProvider,
};
use crate::usb_db::{classify_usb_device, DeviceDriverKind};
use biokey_r503::{Error as SdkError, Inventory, R503};
use chrono::Utc;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const BIOKEY_USB_VID: u16 = 0xCAFE;
pub const BIOKEY_USB_PID: u16 = 0xB10D;
pub const BIOKEY_DEFAULT_BAUD: u32 = biokey_r503::DEFAULT_BAUD;
pub const BIOKEY_DEFAULT_ADDRESS: u32 = biokey_r503::DEFAULT_ADDRESS;
pub const BIOKEY_DEFAULT_PASSWORD: u32 = 0;
pub const BIOKEY_AUTO_SLOT: u8 = 200;
pub const BIOKEY_NOTEPAD_SECRET_PAGE: u8 = 0;
pub const BIOKEY_NOTEPAD_META_PAGE: u8 = 1;
pub const BIOKEY_NOTEPAD_MAGIC: &[u8; 8] = b"WPBIOK01";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BioKeyLedMode {
    Breathing,
    Flashing,
    AlwaysOn,
    AlwaysOff,
    FadeIn,
    FadeOut,
}

impl BioKeyLedMode {
    pub fn code(self) -> u8 {
        match self {
            BioKeyLedMode::Breathing => 1,
            BioKeyLedMode::Flashing => 2,
            BioKeyLedMode::AlwaysOn => 3,
            BioKeyLedMode::AlwaysOff => 4,
            BioKeyLedMode::FadeIn => 5,
            BioKeyLedMode::FadeOut => 6,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BioKeyLedColor {
    Red,
    Blue,
    Purple,
    Green,
    Yellow,
    Cyan,
    White,
}

impl BioKeyLedColor {
    pub fn code(self) -> u8 {
        match self {
            BioKeyLedColor::Red => 1,
            BioKeyLedColor::Blue => 2,
            BioKeyLedColor::Purple => 3,
            BioKeyLedColor::Green => 4,
            BioKeyLedColor::Yellow => 5,
            BioKeyLedColor::Cyan => 6,
            BioKeyLedColor::White => 7,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BioKeyDeviceInfo {
    pub port_path: String,
    pub baud_rate: u32,
    pub system_id: u16,
    pub capacity: u16,
    pub slots: Vec<u16>,
    pub template_count: u16,
    pub security_level: u16,
    pub packet_size_bytes: u16,
    pub sensor_ok: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BioKeyMatchResult {
    pub slot_id: u16,
    pub score: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BioKeyEnrollResult {
    pub enrolled_slot: Option<u16>,
    pub device: BioKeyDeviceInfo,
}

pub fn map_sdk_error(err: SdkError) -> BioError {
    match err {
        SdkError::Sensor {
            command: 4, ack: 9, ..
        }
        | SdkError::Sensor { ack: 8, .. }
        | SdkError::Sensor { ack: 9, .. } => {
            BioError::VerificationFailed("fingerprint did not match any enrolled template".into())
        }
        SdkError::Empty => BioError::VerificationFailed(
            "BioKey fingerprint library is empty; enroll a finger first".into(),
        ),
        SdkError::Timeout => {
            BioError::VerificationFailed("BioKey timed out waiting for finger".into())
        }
        SdkError::Cancelled => BioError::UserCancelled,
        SdkError::Inconsistent => {
            BioError::ProtocolError("BioKey inventory index inconsistent".into())
        }
        SdkError::Sensor { ack: 0x13, .. } => {
            BioError::ProtocolError("BioKey handshake password rejected".into())
        }
        SdkError::Sensor { ack: 0x1F, .. } => {
            BioError::ProtocolError("BioKey fingerprint library is full".into())
        }
        SdkError::Sensor { ack: 0x26, .. } => {
            BioError::VerificationFailed("BioKey enrollment timed out".into())
        }
        SdkError::Sensor { ack: 0x27, .. } => {
            BioError::VerificationFailed("duplicate fingerprint already enrolled on BioKey".into())
        }
        SdkError::Serial(e) => BioError::DeviceNotFound(format!("BioKey serial error: {e}")),
        SdkError::Io(e) => BioError::Io(e),
        other => BioError::ProtocolError(other.to_string()),
    }
}

fn info_from_inventory(
    inv: Inventory,
    port_path: &str,
    fallback_baud: u32,
    sensor_ok: bool,
) -> BioKeyDeviceInfo {
    let template_count = u16::try_from(inv.slots.len()).unwrap_or(u16::MAX);
    let packet_size_bytes = u16::try_from(inv.parameters.packet_size).unwrap_or(128);
    BioKeyDeviceInfo {
        port_path: port_path.to_string(),
        baud_rate: if inv.parameters.baud_rate > 0 {
            inv.parameters.baud_rate
        } else {
            fallback_baud
        },
        system_id: inv.parameters.system_id,
        capacity: inv.parameters.capacity,
        slots: inv.slots,
        template_count,
        security_level: inv.parameters.security,
        packet_size_bytes,
        sensor_ok,
    }
}

pub struct BioKeySession<T: Read + Write> {
    dev: R503<T>,
    password: u32,
    verified: bool,
}

impl<T: Read + Write> BioKeySession<T> {
    pub fn new(stream: T, address: u32, password: u32) -> Self {
        Self {
            dev: R503::new_at(stream, address),
            password,
            verified: false,
        }
    }

    pub fn into_inner(self) -> T {
        self.dev.into_inner()
    }

    fn ensure_verified(&mut self) -> Result<(), BioError> {
        if !self.verified {
            self.dev.vfy_pwd(self.password).map_err(map_sdk_error)?;
            self.verified = true;
        }
        Ok(())
    }

    pub fn probe(&mut self, port_path: &str, baud_rate: u32) -> Result<BioKeyDeviceInfo, BioError> {
        self.ensure_verified()?;
        let inv = self.dev.inventory().map_err(map_sdk_error)?;
        let sensor_ok = self.dev.check_sensor().is_ok();
        let _ = self.dev.aura_led_config(
            BioKeyLedMode::Flashing.code(),
            0x40,
            BioKeyLedColor::Cyan.code(),
            1,
        );
        Ok(info_from_inventory(inv, port_path, baud_rate, sensor_ok))
    }

    pub fn set_aura_led(
        &mut self,
        mode: BioKeyLedMode,
        speed: u8,
        color: BioKeyLedColor,
        cycles: u8,
    ) -> Result<(), BioError> {
        self.ensure_verified()?;
        self.dev
            .aura_led_config(mode.code(), speed, color.code(), cycles)
            .map_err(map_sdk_error)
    }

    pub fn identify(&mut self) -> Result<BioKeyMatchResult, BioError> {
        let never_cancel = AtomicBool::new(false);
        self.identify_cancellable(&never_cancel)
    }

    pub fn identify_cancellable(
        &mut self,
        cancel: &AtomicBool,
    ) -> Result<BioKeyMatchResult, BioError> {
        self.ensure_verified()?;
        if cancel.load(Ordering::Acquire) {
            let _ = self.dev.aura_led_config(
                BioKeyLedMode::AlwaysOff.code(),
                0,
                BioKeyLedColor::Blue.code(),
                0,
            );
            return Err(BioError::UserCancelled);
        }
        let inv = self.dev.inventory().map_err(map_sdk_error)?;
        if inv.slots.is_empty() {
            return Err(map_sdk_error(SdkError::Empty));
        }
        let _ = self.dev.aura_led_config(
            BioKeyLedMode::Breathing.code(),
            0x80,
            BioKeyLedColor::Blue.code(),
            0,
        );
        let start = Instant::now();
        let mut free = 0u8;
        while start.elapsed() < Duration::from_secs(12) {
            if cancel.load(Ordering::Acquire) {
                let _ = self.dev.aura_led_config(
                    BioKeyLedMode::AlwaysOff.code(),
                    0,
                    BioKeyLedColor::Blue.code(),
                    0,
                );
                return Err(BioError::UserCancelled);
            }
            std::thread::sleep(Duration::from_millis(75));
            if cancel.load(Ordering::Acquire) {
                let _ = self.dev.aura_led_config(
                    BioKeyLedMode::AlwaysOff.code(),
                    0,
                    BioKeyLedColor::Blue.code(),
                    0,
                );
                return Err(BioError::UserCancelled);
            }
            match self.dev.get_image_ex() {
                Err(SdkError::Sensor { ack: 2, .. }) => {
                    free = free.saturating_add(1);
                    continue;
                }
                Err(SdkError::Sensor { ack: 3 | 7, .. }) if free < 3 => {
                    free = 0;
                    continue;
                }
                Err(err) => {
                    let _ = self.dev.aura_led_config(
                        BioKeyLedMode::Flashing.code(),
                        0x40,
                        BioKeyLedColor::Red.code(),
                        3,
                    );
                    return Err(map_sdk_error(err));
                }
                Ok(()) if free < 3 => {
                    free = 0;
                    continue;
                }
                Ok(()) => {}
            }
            if let Err(err) = self.dev.gen_char(1) {
                let _ = self.dev.aura_led_config(
                    BioKeyLedMode::Flashing.code(),
                    0x40,
                    BioKeyLedColor::Red.code(),
                    3,
                );
                return Err(map_sdk_error(err));
            }
            match self.dev.search(1, 0, inv.parameters.capacity) {
                Ok(hit) => {
                    if !inv.slots.contains(&hit.slot) {
                        let _ = self.dev.aura_led_config(
                            BioKeyLedMode::Flashing.code(),
                            0x40,
                            BioKeyLedColor::Red.code(),
                            3,
                        );
                        return Err(map_sdk_error(SdkError::Inconsistent));
                    }
                    let _ = self.dev.aura_led_config(
                        BioKeyLedMode::Flashing.code(),
                        0x40,
                        BioKeyLedColor::Green.code(),
                        2,
                    );
                    return Ok(BioKeyMatchResult {
                        slot_id: hit.slot,
                        score: hit.score,
                    });
                }
                Err(err) => {
                    let _ = self.dev.aura_led_config(
                        BioKeyLedMode::Flashing.code(),
                        0x40,
                        BioKeyLedColor::Red.code(),
                        3,
                    );
                    return Err(map_sdk_error(err));
                }
            }
        }
        let _ = self.dev.aura_led_config(
            BioKeyLedMode::AlwaysOff.code(),
            0,
            BioKeyLedColor::Blue.code(),
            0,
        );
        Err(map_sdk_error(SdkError::Timeout))
    }

    pub fn auto_enroll(
        &mut self,
        slot: Option<u8>,
        port_path: &str,
        baud_rate: u32,
    ) -> Result<BioKeyEnrollResult, BioError> {
        self.ensure_verified()?;
        let before = self.dev.inventory().map_err(map_sdk_error)?;
        let target_slot = match slot {
            Some(s) if s < BIOKEY_AUTO_SLOT => {
                let slot_u16 = u16::from(s);
                if slot_u16 >= before.parameters.capacity {
                    return Err(BioError::ProtocolError(format!(
                        "slot {s} exceeds BioKey capacity {}",
                        before.parameters.capacity
                    )));
                }
                if before.slots.contains(&slot_u16) {
                    return Err(BioError::ProtocolError(format!(
                        "slot #{s} is already occupied; delete it first or choose another slot"
                    )));
                }
                s
            }
            _ => BIOKEY_AUTO_SLOT,
        };

        let _ = self.dev.aura_led_config(
            BioKeyLedMode::Breathing.code(),
            0x80,
            BioKeyLedColor::Purple.code(),
            0,
        );
        let assigned = match self.dev.auto_enroll(target_slot, false, false, true, true) {
            Ok(s) => s,
            Err(err) => {
                let _ = self.dev.aura_led_config(
                    BioKeyLedMode::Flashing.code(),
                    0x40,
                    BioKeyLedColor::Red.code(),
                    3,
                );
                return Err(map_sdk_error(err));
            }
        };

        let after = self.dev.inventory().map_err(map_sdk_error)?;
        let sensor_ok = self.dev.check_sensor().is_ok();
        let before_set: BTreeSet<u16> = before.slots.into_iter().collect();
        let enrolled_slot = assigned.map(u16::from).or_else(|| {
            after
                .slots
                .iter()
                .copied()
                .find(|s| !before_set.contains(s))
        });
        let _ = self.dev.aura_led_config(
            BioKeyLedMode::Flashing.code(),
            0x40,
            BioKeyLedColor::Green.code(),
            2,
        );
        Ok(BioKeyEnrollResult {
            enrolled_slot,
            device: info_from_inventory(after, port_path, baud_rate, sensor_ok),
        })
    }

    pub fn delete_slot(
        &mut self,
        slot_id: u16,
        port_path: &str,
        baud_rate: u32,
    ) -> Result<BioKeyDeviceInfo, BioError> {
        self.ensure_verified()?;
        let before = self.dev.inventory().map_err(map_sdk_error)?;
        if slot_id >= before.parameters.capacity {
            return Err(BioError::ProtocolError(format!(
                "slot {slot_id} exceeds BioKey capacity {}",
                before.parameters.capacity
            )));
        }
        self.dev.delete_char(slot_id, 1).map_err(map_sdk_error)?;
        let after = self.dev.inventory().map_err(map_sdk_error)?;
        let sensor_ok = self.dev.check_sensor().is_ok();
        Ok(info_from_inventory(after, port_path, baud_rate, sensor_ok))
    }

    pub fn read_notepad(&mut self, page: u8) -> Result<[u8; 32], BioError> {
        self.ensure_verified()?;
        self.dev.read_notepad(page).map_err(map_sdk_error)
    }

    pub fn write_notepad(&mut self, page: u8, data: &[u8; 32]) -> Result<(), BioError> {
        self.ensure_verified()?;
        self.dev.write_notepad(page, data).map_err(map_sdk_error)
    }

    fn ensure_notepad_secret_inner(
        &mut self,
        fallback_secret: &[u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>, BioError> {
        if let Ok(meta) = self.read_notepad(BIOKEY_NOTEPAD_META_PAGE) {
            if &meta[0..8] == BIOKEY_NOTEPAD_MAGIC {
                let existing = self.read_notepad(BIOKEY_NOTEPAD_SECRET_PAGE)?;
                if existing.iter().any(|&b| b != 0) {
                    return Ok(Zeroizing::new(existing));
                }
            }
        }
        let mut meta = [0u8; 32];
        meta[0..8].copy_from_slice(BIOKEY_NOTEPAD_MAGIC);
        self.write_notepad(BIOKEY_NOTEPAD_SECRET_PAGE, fallback_secret)?;
        self.write_notepad(BIOKEY_NOTEPAD_META_PAGE, &meta)?;
        Ok(Zeroizing::new(*fallback_secret))
    }

    fn bind_and_ensure_secret(
        &mut self,
        port_path: &str,
        baud_rate: u32,
        fallback_secret: &[u8; 32],
    ) -> Result<(BioKeyDeviceInfo, Zeroizing<[u8; 32]>), BioError> {
        let info = self.probe(port_path, baud_rate)?;
        if info.slots.is_empty() {
            return Err(BioError::VerificationFailed(
                "BioKey fingerprint library is empty; enroll a finger first".into(),
            ));
        }
        let secret = self.ensure_notepad_secret_inner(fallback_secret)?;
        let _ = self.dev.aura_led_config(
            BioKeyLedMode::Flashing.code(),
            0x40,
            BioKeyLedColor::Green.code(),
            2,
        );
        Ok((info, secret))
    }

    fn verify_and_read_secret_cancellable(
        &mut self,
        min_score: u16,
        allowed_slots: &[u16],
        cancel: &AtomicBool,
    ) -> Result<(BioKeyMatchResult, Zeroizing<[u8; 32]>), BioError> {
        let matched = self.identify_cancellable(cancel)?;
        if matched.score < min_score {
            return Err(BioError::VerificationFailed(format!(
                "BioKey score {} below threshold {}",
                matched.score, min_score
            )));
        }
        if !allowed_slots.is_empty() && !allowed_slots.contains(&matched.slot_id) {
            let _ = self.dev.aura_led_config(
                BioKeyLedMode::Flashing.code(),
                0x40,
                BioKeyLedColor::Red.code(),
                3,
            );
            return Err(BioError::VerificationFailed(format!(
                "BioKey slot #{} is not bound to this WirePass database",
                matched.slot_id
            )));
        }
        let meta = self.read_notepad(BIOKEY_NOTEPAD_META_PAGE)?;
        if &meta[0..8] != BIOKEY_NOTEPAD_MAGIC {
            return Err(BioError::VerificationFailed(
                "BioKey device is not bound to WirePass".into(),
            ));
        }
        let secret = self.read_notepad(BIOKEY_NOTEPAD_SECRET_PAGE)?;
        Ok((matched, Zeroizing::new(secret)))
    }
}

pub trait BioKeyTransport: Send + Sync {
    fn is_connected(&self) -> bool;
    fn probe(&self) -> Result<BioKeyDeviceInfo, BioError>;
    fn identify(&self) -> Result<BioKeyMatchResult, BioError>;
    fn auto_enroll(&self, slot: Option<u8>) -> Result<BioKeyEnrollResult, BioError>;
    fn delete_slot(&self, slot_id: u16) -> Result<BioKeyDeviceInfo, BioError>;
    fn set_aura_led(
        &self,
        mode: BioKeyLedMode,
        speed: u8,
        color: BioKeyLedColor,
        cycles: u8,
    ) -> Result<(), BioError>;
    fn read_notepad(&self, page: u8) -> Result<[u8; 32], BioError>;
    fn write_notepad(&self, page: u8, data: &[u8; 32]) -> Result<(), BioError>;

    fn bind_and_ensure_secret(
        &self,
        fallback_secret: &[u8; 32],
    ) -> Result<(BioKeyDeviceInfo, Zeroizing<[u8; 32]>), BioError> {
        let info = self.probe()?;
        if info.slots.is_empty() {
            return Err(BioError::VerificationFailed(
                "BioKey fingerprint library is empty; enroll a finger first".into(),
            ));
        }
        if let Ok(meta) = self.read_notepad(BIOKEY_NOTEPAD_META_PAGE) {
            if &meta[0..8] == BIOKEY_NOTEPAD_MAGIC {
                let existing = self.read_notepad(BIOKEY_NOTEPAD_SECRET_PAGE)?;
                if existing.iter().any(|&b| b != 0) {
                    return Ok((info, Zeroizing::new(existing)));
                }
            }
        }
        let mut meta = [0u8; 32];
        meta[0..8].copy_from_slice(BIOKEY_NOTEPAD_MAGIC);
        self.write_notepad(BIOKEY_NOTEPAD_SECRET_PAGE, fallback_secret)?;
        self.write_notepad(BIOKEY_NOTEPAD_META_PAGE, &meta)?;
        Ok((info, Zeroizing::new(*fallback_secret)))
    }

    fn identify_and_read_secret_cancellable(
        &self,
        min_score: u16,
        allowed_slots: &[u16],
        cancel: &AtomicBool,
    ) -> Result<(BioKeyMatchResult, Zeroizing<[u8; 32]>), BioError> {
        if cancel.load(Ordering::Acquire) {
            return Err(BioError::UserCancelled);
        }
        let matched = self.identify()?;
        if matched.score < min_score {
            return Err(BioError::VerificationFailed(format!(
                "BioKey score {} below threshold {}",
                matched.score, min_score
            )));
        }
        if !allowed_slots.is_empty() && !allowed_slots.contains(&matched.slot_id) {
            return Err(BioError::VerificationFailed(format!(
                "BioKey slot #{} is not bound to this WirePass database",
                matched.slot_id
            )));
        }
        let meta = self.read_notepad(BIOKEY_NOTEPAD_META_PAGE)?;
        if &meta[0..8] != BIOKEY_NOTEPAD_MAGIC {
            return Err(BioError::VerificationFailed(
                "BioKey device is not bound to WirePass".into(),
            ));
        }
        let secret = self.read_notepad(BIOKEY_NOTEPAD_SECRET_PAGE)?;
        Ok((matched, Zeroizing::new(secret)))
    }

    fn identify_and_read_secret(
        &self,
        min_score: u16,
        allowed_slots: &[u16],
    ) -> Result<(BioKeyMatchResult, Zeroizing<[u8; 32]>), BioError> {
        let never = AtomicBool::new(false);
        self.identify_and_read_secret_cancellable(min_score, allowed_slots, &never)
    }
}

pub struct MockBioKeyTransport {
    result: Option<BioKeyMatchResult>,
    slots: Mutex<Vec<u16>>,
    notepad: Mutex<[[u8; 32]; 16]>,
}

impl MockBioKeyTransport {
    pub fn matching(slot_id: u16, score: u16) -> Self {
        Self::matching_with_slots(slot_id, score, vec![slot_id])
    }

    pub fn matching_with_slots(slot_id: u16, score: u16, slots: Vec<u16>) -> Self {
        Self {
            result: Some(BioKeyMatchResult { slot_id, score }),
            slots: Mutex::new(slots),
            notepad: Mutex::new([[0u8; 32]; 16]),
        }
    }

    pub fn no_match() -> Self {
        Self {
            result: None,
            slots: Mutex::new(vec![0]),
            notepad: Mutex::new([[0u8; 32]; 16]),
        }
    }

    pub fn clone_with_match(&self, slot_id: u16, score: u16) -> Self {
        let slots = self.slots.lock().map(|g| g.clone()).unwrap_or_default();
        let notepad = self.notepad.lock().map(|g| *g).unwrap_or([[0u8; 32]; 16]);
        Self {
            result: Some(BioKeyMatchResult { slot_id, score }),
            slots: Mutex::new(slots),
            notepad: Mutex::new(notepad),
        }
    }
}

impl BioKeyTransport for MockBioKeyTransport {
    fn is_connected(&self) -> bool {
        true
    }

    fn probe(&self) -> Result<BioKeyDeviceInfo, BioError> {
        let slots = self
            .slots
            .lock()
            .map_err(|_| BioError::ProtocolError("mock slots lock poisoned".into()))?
            .clone();
        let template_count = u16::try_from(slots.len()).unwrap_or(u16::MAX);
        Ok(BioKeyDeviceInfo {
            port_path: "mock://biokey".to_string(),
            baud_rate: BIOKEY_DEFAULT_BAUD,
            system_id: 0x0009,
            capacity: 200,
            slots,
            template_count,
            security_level: 3,
            packet_size_bytes: 128,
            sensor_ok: true,
        })
    }

    fn identify(&self) -> Result<BioKeyMatchResult, BioError> {
        self.result.ok_or_else(|| {
            BioError::VerificationFailed("fingerprint did not match any enrolled template".into())
        })
    }

    fn auto_enroll(&self, slot: Option<u8>) -> Result<BioKeyEnrollResult, BioError> {
        if self.result.is_none() {
            return Err(BioError::VerificationFailed(
                "BioKey enrollment failed".into(),
            ));
        }
        let assigned = {
            let mut guard = self
                .slots
                .lock()
                .map_err(|_| BioError::ProtocolError("mock slots lock poisoned".into()))?;
            let chosen = match slot {
                Some(s) if s < BIOKEY_AUTO_SLOT => u16::from(s),
                _ => (0u16..200u16).find(|s| !guard.contains(s)).unwrap_or(0),
            };
            if !guard.contains(&chosen) {
                guard.push(chosen);
                guard.sort_unstable();
            }
            chosen
        };
        Ok(BioKeyEnrollResult {
            enrolled_slot: Some(assigned),
            device: self.probe()?,
        })
    }

    fn delete_slot(&self, slot_id: u16) -> Result<BioKeyDeviceInfo, BioError> {
        {
            let mut guard = self
                .slots
                .lock()
                .map_err(|_| BioError::ProtocolError("mock slots lock poisoned".into()))?;
            guard.retain(|&s| s != slot_id);
        }
        self.probe()
    }

    fn set_aura_led(
        &self,
        _mode: BioKeyLedMode,
        _speed: u8,
        _color: BioKeyLedColor,
        _cycles: u8,
    ) -> Result<(), BioError> {
        Ok(())
    }

    fn read_notepad(&self, page: u8) -> Result<[u8; 32], BioError> {
        let guard = self
            .notepad
            .lock()
            .map_err(|_| BioError::ProtocolError("mock notepad lock poisoned".into()))?;
        guard
            .get(usize::from(page))
            .copied()
            .ok_or_else(|| BioError::ProtocolError("page out of range".into()))
    }

    fn write_notepad(&self, page: u8, data: &[u8; 32]) -> Result<(), BioError> {
        let mut guard = self
            .notepad
            .lock()
            .map_err(|_| BioError::ProtocolError("mock notepad lock poisoned".into()))?;
        let slot = guard
            .get_mut(usize::from(page))
            .ok_or_else(|| BioError::ProtocolError("page out of range".into()))?;
        slot.copy_from_slice(data);
        Ok(())
    }
}

pub struct SerialBioKeyTransport {
    port_path: String,
    baud_rate: u32,
    address: u32,
    password: u32,
}

impl SerialBioKeyTransport {
    pub fn new(port_path: String, baud_rate: u32) -> Self {
        Self {
            port_path,
            baud_rate: if baud_rate == 0 {
                BIOKEY_DEFAULT_BAUD
            } else {
                baud_rate
            },
            address: BIOKEY_DEFAULT_ADDRESS,
            password: BIOKEY_DEFAULT_PASSWORD,
        }
    }

    pub fn with_password(mut self, password: u32) -> Self {
        self.password = password;
        self
    }

    fn open_session(&self) -> Result<BioKeySession<Box<dyn serialport::SerialPort>>, BioError> {
        let dev =
            R503::open_at(&self.port_path, self.baud_rate, self.address).map_err(map_sdk_error)?;
        Ok(BioKeySession {
            dev,
            password: self.password,
            verified: false,
        })
    }
    pub fn read_bound_notepad_secret(&self) -> Result<Zeroizing<[u8; 32]>, BioError> {
        let mut last_err: Option<BioError> = None;
        for attempt in 0..8 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(80));
            }
            match self.open_session() {
                Ok(mut session) => {
                    let meta = match session.read_notepad(BIOKEY_NOTEPAD_META_PAGE) {
                        Ok(m) => m,
                        Err(err) => {
                            last_err = Some(err);
                            continue;
                        }
                    };
                    if &meta[0..8] != BIOKEY_NOTEPAD_MAGIC {
                        return Err(BioError::VerificationFailed(
                            "BioKey device is not bound to WirePass".into(),
                        ));
                    }
                    let secret = session.read_notepad(BIOKEY_NOTEPAD_SECRET_PAGE)?;
                    return Ok(Zeroizing::new(secret));
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            BioError::DeviceNotFound("BioKey CDC interface unavailable after HID handoff".into())
        }))
    }
}

impl BioKeyTransport for SerialBioKeyTransport {
    fn is_connected(&self) -> bool {
        serialport::available_ports()
            .map(|ports| ports.iter().any(|p| p.port_name == self.port_path))
            .unwrap_or(false)
    }

    fn probe(&self) -> Result<BioKeyDeviceInfo, BioError> {
        let mut session = self.open_session()?;
        session.probe(&self.port_path, self.baud_rate)
    }

    fn identify(&self) -> Result<BioKeyMatchResult, BioError> {
        let mut session = self.open_session()?;
        session.identify()
    }

    fn auto_enroll(&self, slot: Option<u8>) -> Result<BioKeyEnrollResult, BioError> {
        let mut session = self.open_session()?;
        session.auto_enroll(slot, &self.port_path, self.baud_rate)
    }

    fn delete_slot(&self, slot_id: u16) -> Result<BioKeyDeviceInfo, BioError> {
        let mut session = self.open_session()?;
        session.delete_slot(slot_id, &self.port_path, self.baud_rate)
    }

    fn set_aura_led(
        &self,
        mode: BioKeyLedMode,
        speed: u8,
        color: BioKeyLedColor,
        cycles: u8,
    ) -> Result<(), BioError> {
        let mut session = self.open_session()?;
        session.set_aura_led(mode, speed, color, cycles)
    }

    fn read_notepad(&self, page: u8) -> Result<[u8; 32], BioError> {
        let mut session = self.open_session()?;
        session.read_notepad(page)
    }

    fn write_notepad(&self, page: u8, data: &[u8; 32]) -> Result<(), BioError> {
        let mut session = self.open_session()?;
        session.write_notepad(page, data)
    }

    fn bind_and_ensure_secret(
        &self,
        fallback_secret: &[u8; 32],
    ) -> Result<(BioKeyDeviceInfo, Zeroizing<[u8; 32]>), BioError> {
        let mut session = self.open_session()?;
        session.bind_and_ensure_secret(&self.port_path, self.baud_rate, fallback_secret)
    }

    fn identify_and_read_secret_cancellable(
        &self,
        min_score: u16,
        allowed_slots: &[u16],
        cancel: &AtomicBool,
    ) -> Result<(BioKeyMatchResult, Zeroizing<[u8; 32]>), BioError> {
        let mut session = self.open_session()?;
        session.verify_and_read_secret_cancellable(min_score, allowed_slots, cancel)
    }
}

#[derive(Debug, Clone)]
pub struct BioKeyConfig {
    pub port_path: String,
    pub device_secret: [u8; 32],
    pub allowed_slots: Vec<u16>,
    pub min_score: u16,
}

pub struct BioKeyProvider<T: BioKeyTransport> {
    config: BioKeyConfig,
    transport: T,
}

impl<T: BioKeyTransport> BioKeyProvider<T> {
    pub fn with_transport(config: BioKeyConfig, transport: T) -> Self {
        Self { config, transport }
    }

    pub fn enroll_slot(&self, slot: Option<u8>) -> Result<BioKeyEnrollResult, BioError> {
        self.transport.auto_enroll(slot)
    }

    pub fn delete_slot(&self, slot_id: u16) -> Result<BioKeyDeviceInfo, BioError> {
        self.transport.delete_slot(slot_id)
    }
}

impl<T: BioKeyTransport> UnlockProvider for BioKeyProvider<T> {
    fn id(&self) -> &str {
        &self.config.port_path
    }

    fn display_name(&self) -> &str {
        "BioKey Fingerprint"
    }

    fn trust_boundary(&self) -> TrustBoundary {
        TrustBoundary::ExternalBiometricGate
    }

    fn is_available(&self) -> bool {
        self.transport.is_connected()
    }

    fn authenticate(&self, challenge: &UnlockChallenge) -> Result<UnlockAssertion, BioError> {
        let matched = self.transport.identify()?;
        if !self.config.allowed_slots.contains(&matched.slot_id) {
            return Err(BioError::VerificationFailed(format!(
                "BioKey fingerprint slot {} is not authorized",
                matched.slot_id
            )));
        }
        if matched.score < self.config.min_score {
            return Err(BioError::VerificationFailed(format!(
                "BioKey fingerprint score {} below threshold {}",
                matched.score, self.config.min_score
            )));
        }

        let hk = Hkdf::<Sha256>::new(Some(&challenge.salt), &self.config.device_secret);
        let mut out = Zeroizing::new(vec![0u8; 32]);
        let info = format!(
            "wire-pass-biokey-v1:{}:slot:{}",
            challenge.vault_id, matched.slot_id
        );
        hk.expand(info.as_bytes(), &mut out)
            .map_err(|_| BioError::ProtocolError("hkdf expand failed".into()))?;

        Ok(UnlockAssertion {
            provider_id: self.config.port_path.clone(),
            device_name: self.display_name().to_string(),
            trust_boundary: TrustBoundary::ExternalBiometricGate,
            secret_material: out,
            verified_slot: Some(matched.slot_id),
            confidence: Some(matched.score),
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

pub fn select_active_biokey_port(
    preferred_port: &str,
    available_ports: &[String],
    discovered_biokey_ports: &[String],
) -> String {
    if available_ports.iter().any(|p| p == preferred_port) {
        return preferred_port.to_string();
    }
    if let Some(first) = discovered_biokey_ports.first() {
        return first.clone();
    }
    preferred_port.to_string()
}

pub fn resolve_biokey_port_for_unlock(preferred_port: &str) -> String {
    let available: Vec<String> = serialport::available_ports()
        .map(|ports| ports.into_iter().map(|p| p.port_name).collect())
        .unwrap_or_default();
    let discovered: Vec<String> = discover_biokey_devices()
        .into_iter()
        .map(|d| d.path)
        .collect();
    select_active_biokey_port(preferred_port, &available, &discovered)
}

pub fn discover_biokey_devices() -> Vec<DetectedBiometricDevice> {
    let mut exact = Vec::new();
    let mut candidates = Vec::new();
    let Ok(ports) = serialport::available_ports() else {
        return exact;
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
        let is_cdc_name = lower.contains("usbmodem") || lower.contains("ttyacm");
        let usb_info = match &port.port_type {
            serialport::SerialPortType::UsbPort(info) => Some(info),
            _ => None,
        };
        let is_biokey_vid_pid = usb_info
            .map(|u| u.vid == BIOKEY_USB_VID && u.pid == BIOKEY_USB_PID)
            .unwrap_or(false);
        let is_windows_usb_com =
            cfg!(target_os = "windows") && usb_info.is_some() && lower.starts_with("com");

        if !(is_biokey_vid_pid || is_cdc_name || is_windows_usb_com) {
            continue;
        }

        let (vid, pid, label) = match usb_info {
            Some(info) => {
                let known = classify_usb_device(info.vid, info.pid);
                let name = known
                    .map(|k| k.name.to_string())
                    .or_else(|| {
                        info.product
                            .as_ref()
                            .filter(|s| !s.trim().is_empty())
                            .cloned()
                    })
                    .unwrap_or_else(|| "BioKey Fingerprint (USB CDC)".to_string());
                (Some(info.vid), Some(info.pid), name)
            }
            None => (None, None, "BioKey Fingerprint (USB CDC)".to_string()),
        };

        let serial_number = usb_info
            .and_then(|u| u.serial_number.as_ref())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let device = DetectedBiometricDevice {
            id: format!("biokey-{}", port.port_name),
            name: label,
            vendor_id: vid,
            product_id: pid,
            path: port.port_name,
            serial_number,
            transport: DeviceTransport::BioKeyCdc,
            trust_boundary: TrustBoundary::ExternalBiometricGate,
            driver: DeviceDriverKind::BioKeyCdc,
            platform: std::env::consts::OS.to_string(),
            supports_hmac_secret: false,
            supports_on_chip_enroll: true,
        };

        if is_biokey_vid_pid {
            exact.push(device);
        } else {
            candidates.push(device);
        }
    }
    exact.extend(candidates);
    exact
}
