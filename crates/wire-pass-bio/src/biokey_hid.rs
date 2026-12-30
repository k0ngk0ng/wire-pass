use crate::biokey::{BioKeyMatchResult, BIOKEY_USB_PID, BIOKEY_USB_VID};
use crate::error::BioError;
use crate::provider::{DetectedBiometricDevice, DeviceTransport, TrustBoundary};
use crate::usb_db::DeviceDriverKind;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::ffi::CString;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const BIOKEY_HID_VID: u16 = BIOKEY_USB_VID;
pub const BIOKEY_HID_PID: u16 = BIOKEY_USB_PID;
pub const BIOKEY_HID_USAGE_PAGE: u16 = 0xFF59;
pub const BIOKEY_HID_USAGE: u16 = 0x01;
pub const BKZ1_MAGIC: [u8; 4] = *b"BKZ1";
pub const BKZ1_REPORT_LEN: usize = 64;

pub const BK_START: u8 = 1;
pub const BK_PING: u8 = 2;
pub const BK_STOP: u8 = 3;

pub const BK_READY: u8 = 128;
pub const BK_DOWN: u8 = 129;
pub const BK_MATCH: u8 = 130;
pub const BK_MISS: u8 = 131;
pub const BK_UP: u8 = 132;
pub const BK_FAULT: u8 = 133;
pub const BK_BUSY: u8 = 134;
pub const BK_PONG: u8 = 135;
pub const BK_STOPPED: u8 = 136;
pub const BK_QUALITY: u8 = 137;

pub const BIOKEY_HID_HEARTBEAT: Duration = Duration::from_secs(2);
pub const BIOKEY_HID_LEASE_TIMEOUT: Duration = Duration::from_secs(6);
pub const BIOKEY_HID_POST_MATCH_LED_GRACE: Duration = Duration::from_millis(600);
pub const BIOKEY_HID_RING_LED_MIN_BCD: u16 = 0x0121;
pub const BIOKEY_HID_READ_POLL_MS: i32 = 100;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BioKeyMode {
    #[default]
    Auto,
    Hid,
    Cdc,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BioKeyHidEndpoint {
    pub path: String,
    pub serial: String,
    pub product: String,
    pub release_number: u16,
    pub firmware_version: String,
    pub supports_smart_ring_led: bool,
}

pub fn format_bcd_version(bcd: u16) -> String {
    let major = ((bcd >> 12) & 0x0f) * 10 + ((bcd >> 8) & 0x0f);
    let minor = (bcd >> 4) & 0x0f;
    let patch = bcd & 0x0f;
    format!("{major}.{minor}.{patch}")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BioKeySmartEvent {
    Ready,
    FingerDown,
    Matched {
        slot: u16,
        score: u16,
    },
    #[serde(rename = "no_match")]
    Unmatched,
    PoorImage {
        command: u8,
        ack: u8,
    },
    FingerUp,
    Stopped,
}

#[derive(Debug, Clone, Copy)]
pub struct RawSmartFrame {
    pub kind: u8,
    pub command: u8,
    pub ack: u8,
    pub token: u32,
    pub seq: u32,
    pub slot: u16,
    pub score: u16,
}

#[derive(Debug, Clone)]
pub struct BioKeySmartSessionConfig {
    pub token: u32,
    pub heartbeat: Duration,
    pub lease_timeout: Duration,
    pub max_wait: Duration,
    pub busy_retries: u8,
    pub post_match_led_grace: Duration,
}

impl Default for BioKeySmartSessionConfig {
    fn default() -> Self {
        Self {
            token: random_nonzero_token(),
            heartbeat: BIOKEY_HID_HEARTBEAT,
            lease_timeout: BIOKEY_HID_LEASE_TIMEOUT,
            max_wait: Duration::from_secs(60),
            busy_retries: 4,
            post_match_led_grace: BIOKEY_HID_POST_MATCH_LED_GRACE,
        }
    }
}

pub fn random_nonzero_token() -> u32 {
    let mut rng = rand::thread_rng();
    loop {
        let mut buf = [0u8; 4];
        rng.fill_bytes(&mut buf);
        let val = u32::from_be_bytes(buf);
        if val != 0 {
            return val;
        }
    }
}

pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut value = u32::MAX;
    for &byte in data {
        value ^= u32::from(byte);
        for _ in 0..8 {
            value = (value >> 1) ^ if (value & 1) != 0 { 0xEDB8_8320 } else { 0 };
        }
    }
    !value
}

pub fn pack_control_report(op: u8, token: u32) -> [u8; 65] {
    let mut report = [0u8; 65];
    let p = &mut report[1..65];
    p[0..4].copy_from_slice(&BKZ1_MAGIC);
    p[4] = op;
    p[8..12].copy_from_slice(&token.to_be_bytes());
    let crc = crc32_ieee(&p[0..60]);
    p[60..64].copy_from_slice(&crc.to_be_bytes());
    report
}

pub fn pack_event_report(
    kind: u8,
    command: u8,
    ack: u8,
    token: u32,
    seq: u32,
    slot: u16,
    score: u16,
) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[0..4].copy_from_slice(&BKZ1_MAGIC);
    out[4] = kind;
    out[5] = command;
    out[6] = ack;
    out[8..12].copy_from_slice(&token.to_be_bytes());
    out[12..16].copy_from_slice(&seq.to_be_bytes());
    if kind == BK_MATCH {
        out[16..18].copy_from_slice(&slot.to_be_bytes());
        out[18..20].copy_from_slice(&score.to_be_bytes());
    }
    let crc = crc32_ieee(&out[0..60]);
    out[60..64].copy_from_slice(&crc.to_be_bytes());
    out
}

pub fn normalize_hid_input(raw: &[u8]) -> Result<&[u8; 64], BioError> {
    if raw.len() == BKZ1_REPORT_LEN {
        raw.try_into()
            .map_err(|_| BioError::ProtocolError("invalid BioKey HID report length".into()))
    } else if raw.len() == BKZ1_REPORT_LEN + 1 && raw[0] == 0 {
        raw[1..65]
            .try_into()
            .map_err(|_| BioError::ProtocolError("invalid BioKey HID report slice".into()))
    } else {
        Err(BioError::ProtocolError(format!(
            "unexpected BioKey HID report length {}",
            raw.len()
        )))
    }
}

pub fn decode_hid_report(
    raw: &[u8],
    expected_token: u32,
) -> Result<Option<RawSmartFrame>, BioError> {
    let p = normalize_hid_input(raw)?;
    if p[0..4] != BKZ1_MAGIC {
        return Err(BioError::ProtocolError(
            "invalid BioKey HID BKZ1 magic".into(),
        ));
    }
    let expected_crc = u32::from_be_bytes([p[60], p[61], p[62], p[63]]);
    if crc32_ieee(&p[0..60]) != expected_crc {
        return Err(BioError::ProtocolError("BioKey HID CRC-32 mismatch".into()));
    }
    let token = u32::from_be_bytes([p[8], p[9], p[10], p[11]]);
    if token != expected_token {
        return Ok(None);
    }
    let kind = p[4];
    let command = p[5];
    let ack = p[6];
    let seq = u32::from_be_bytes([p[12], p[13], p[14], p[15]]);
    let payload_word = u32::from_be_bytes([p[16], p[17], p[18], p[19]]);
    if p[7] != 0
        || (kind != BK_FAULT && kind != BK_QUALITY && (command != 0 || ack != 0))
        || (kind != BK_MATCH && payload_word != 0)
    {
        return Err(BioError::ProtocolError(
            "BioKey HID reserved field violation".into(),
        ));
    }
    let slot = u16::from_be_bytes([p[16], p[17]]);
    let score = u16::from_be_bytes([p[18], p[19]]);
    Ok(Some(RawSmartFrame {
        kind,
        command,
        ack,
        token,
        seq,
        slot,
        score,
    }))
}

#[derive(Debug, Default)]
pub struct BioKeySmartState {
    seq: u32,
    ready: bool,
    held: bool,
    result: bool,
}

impl BioKeySmartState {
    pub fn dispatch(
        &mut self,
        frame: &RawSmartFrame,
    ) -> Result<Option<BioKeySmartEvent>, BioError> {
        if frame.kind == BK_BUSY && frame.seq == 0 {
            return Err(BioError::DeviceBusy(
                "BioKey HID channel busy (CDC serial or another client active)".into(),
            ));
        }
        if frame.kind == BK_STOPPED && frame.seq == 0 {
            return Ok(Some(BioKeySmartEvent::Stopped));
        }
        if frame.kind == BK_PONG && frame.seq == 0 {
            return Ok(None);
        }
        if frame.seq == 0 || frame.seq != self.seq.saturating_add(1) {
            return Err(BioError::ProtocolError(format!(
                "BioKey HID sequence discontinuity: expected {}, got {}",
                self.seq.saturating_add(1),
                frame.seq
            )));
        }
        self.seq = frame.seq;

        if frame.kind == BK_FAULT {
            if frame.ack == 254 {
                return Err(BioError::ProtocolError(
                    "BioKey HID sensor frame or inventory fault".into(),
                ));
            }
            if frame.ack == 255 {
                return Err(BioError::VerificationFailed(
                    "BioKey HID sensor timed out".into(),
                ));
            }
            return Err(BioError::ProtocolError(format!(
                "BioKey HID sensor fault cmd=0x{:02x} ack=0x{:02x}",
                frame.command, frame.ack
            )));
        }

        if !self.ready && frame.kind != BK_READY {
            return Err(BioError::ProtocolError(
                "BioKey HID event received before ready".into(),
            ));
        }

        match frame.kind {
            BK_READY => {
                if self.ready {
                    return Err(BioError::ProtocolError(
                        "duplicate BioKey HID ready event".into(),
                    ));
                }
                self.ready = true;
                Ok(Some(BioKeySmartEvent::Ready))
            }
            BK_DOWN => {
                if self.held {
                    return Err(BioError::ProtocolError(
                        "duplicate BioKey HID finger_down event".into(),
                    ));
                }
                self.held = true;
                Ok(Some(BioKeySmartEvent::FingerDown))
            }
            BK_MATCH | BK_MISS | BK_QUALITY => {
                if !self.held || self.result {
                    return Err(BioError::ProtocolError(
                        "unexpected BioKey HID identification result state".into(),
                    ));
                }
                self.result = true;
                if frame.kind == BK_MATCH {
                    if frame.slot >= 1024 {
                        return Err(BioError::ProtocolError(format!(
                            "BioKey HID slot {} out of bounds",
                            frame.slot
                        )));
                    }
                    Ok(Some(BioKeySmartEvent::Matched {
                        slot: frame.slot,
                        score: frame.score,
                    }))
                } else if frame.kind == BK_MISS {
                    Ok(Some(BioKeySmartEvent::Unmatched))
                } else {
                    Ok(Some(BioKeySmartEvent::PoorImage {
                        command: frame.command,
                        ack: frame.ack,
                    }))
                }
            }
            BK_UP => {
                if !self.held || !self.result {
                    return Err(BioError::ProtocolError(
                        "unexpected BioKey HID finger_up event".into(),
                    ));
                }
                self.held = false;
                self.result = false;
                Ok(Some(BioKeySmartEvent::FingerUp))
            }
            other => Err(BioError::ProtocolError(format!(
                "unknown BioKey HID event kind {other}"
            ))),
        }
    }
}

pub fn choose_biokey_hid_endpoint(
    endpoints: &[BioKeyHidEndpoint],
    preferred_serial: Option<&str>,
) -> Result<BioKeyHidEndpoint, BioError> {
    let filter = preferred_serial.map(str::trim).filter(|s| !s.is_empty());
    let mut chosen: Option<&BioKeyHidEndpoint> = None;
    for ep in endpoints {
        if ep.path.trim().is_empty() || ep.serial.trim().is_empty() {
            continue;
        }
        if let Some(wanted) = filter {
            if ep.serial != wanted {
                continue;
            }
        }
        if chosen.is_some() {
            return Err(BioError::ProtocolError(
                "multiple BioKey HID devices detected; select a serial number".into(),
            ));
        }
        chosen = Some(ep);
    }
    chosen
        .cloned()
        .ok_or_else(|| BioError::DeviceNotFound("no BioKey 1.2 smart HID interface found".into()))
}

pub fn resolve_biokey_unlock_mode(
    requested: BioKeyMode,
    has_hid: bool,
    has_cdc: bool,
    custom_password: bool,
    custom_baud: bool,
) -> BioKeyMode {
    match requested {
        BioKeyMode::Hid => BioKeyMode::Hid,
        BioKeyMode::Cdc => BioKeyMode::Cdc,
        BioKeyMode::Auto => {
            if has_hid && !custom_password && !custom_baud {
                BioKeyMode::Hid
            } else if has_cdc {
                BioKeyMode::Cdc
            } else if has_hid {
                BioKeyMode::Hid
            } else {
                BioKeyMode::Cdc
            }
        }
    }
}

pub trait BioKeyHidPort: Send {
    fn serial(&self) -> &str;
    fn write_report(&mut self, report: &[u8; 65]) -> Result<(), BioError>;
    fn read_report(&mut self, buf: &mut [u8; 65], timeout_ms: i32) -> Result<usize, BioError>;
}

pub struct HidApiSmartPort {
    serial: String,
    device: hidapi::HidDevice,
}

impl HidApiSmartPort {
    pub fn open(preferred_serial: Option<&str>) -> Result<Self, BioError> {
        let endpoints = discover_biokey_hid_endpoints();
        let chosen = choose_biokey_hid_endpoint(&endpoints, preferred_serial)?;
        let api = hidapi::HidApi::new()
            .map_err(|e| BioError::PlatformError(format!("hidapi init failed: {e}")))?;
        let c_path = CString::new(chosen.path.as_str())
            .map_err(|_| BioError::ProtocolError("invalid BioKey HID path".into()))?;
        let device = api
            .open_path(&c_path)
            .map_err(|e| BioError::DeviceNotFound(format!("cannot open BioKey HID: {e}")))?;
        Ok(Self {
            serial: chosen.serial,
            device,
        })
    }
}

impl BioKeyHidPort for HidApiSmartPort {
    fn serial(&self) -> &str {
        &self.serial
    }

    fn write_report(&mut self, report: &[u8; 65]) -> Result<(), BioError> {
        let written = self
            .device
            .write(report)
            .map_err(|e| BioError::ProtocolError(format!("BioKey HID write failed: {e}")))?;
        if written != report.len() {
            return Err(BioError::ProtocolError(format!(
                "short BioKey HID write: {written}/{}",
                report.len()
            )));
        }
        Ok(())
    }

    fn read_report(&mut self, buf: &mut [u8; 65], timeout_ms: i32) -> Result<usize, BioError> {
        self.device
            .read_timeout(buf, timeout_ms)
            .map_err(|e| BioError::ProtocolError(format!("BioKey HID read failed: {e}")))
    }
}

pub struct MockBioKeyHidPort {
    serial: String,
    frames: VecDeque<Vec<u8>>,
    sent_ops: Vec<u8>,
}

impl MockBioKeyHidPort {
    pub fn new(serial: impl Into<String>, frames: VecDeque<Vec<u8>>) -> Self {
        Self {
            serial: serial.into(),
            frames,
            sent_ops: Vec::new(),
        }
    }

    pub fn sent_ops(&self) -> &[u8] {
        &self.sent_ops
    }
}

impl BioKeyHidPort for MockBioKeyHidPort {
    fn serial(&self) -> &str {
        &self.serial
    }

    fn write_report(&mut self, report: &[u8; 65]) -> Result<(), BioError> {
        if report[0] != 0 || report[1..5] != BKZ1_MAGIC {
            return Err(BioError::ProtocolError("invalid mock HID write".into()));
        }
        let expected_crc = u32::from_be_bytes([report[61], report[62], report[63], report[64]]);
        if crc32_ieee(&report[1..61]) != expected_crc {
            return Err(BioError::ProtocolError("invalid mock HID CRC".into()));
        }
        self.sent_ops.push(report[5]);
        Ok(())
    }

    fn read_report(&mut self, buf: &mut [u8; 65], _timeout_ms: i32) -> Result<usize, BioError> {
        if let Some(next) = self.frames.pop_front() {
            let n = next.len().min(buf.len());
            buf[..n].copy_from_slice(&next[..n]);
            return Ok(n);
        }
        std::thread::sleep(Duration::from_millis(2));
        Ok(0)
    }
}

pub fn discover_biokey_hid_endpoints() -> Vec<BioKeyHidEndpoint> {
    let mut found = Vec::new();
    let Ok(api) = hidapi::HidApi::new() else {
        return found;
    };
    let mut seen = std::collections::BTreeSet::new();
    for info in api.device_list() {
        if info.vendor_id() != BIOKEY_HID_VID || info.product_id() != BIOKEY_HID_PID {
            continue;
        }
        if info.usage_page() != BIOKEY_HID_USAGE_PAGE || info.usage() != BIOKEY_HID_USAGE {
            continue;
        }
        let path = info.path().to_string_lossy().into_owned();
        if !seen.insert(path.clone()) {
            continue;
        }
        let serial = info
            .serial_number()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| path.clone());
        let product = info
            .product_string()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("BioKey")
            .to_string();
        let release_number = info.release_number();
        let firmware_version = format_bcd_version(release_number);
        let supports_smart_ring_led = release_number >= BIOKEY_HID_RING_LED_MIN_BCD;
        found.push(BioKeyHidEndpoint {
            path,
            serial,
            product,
            release_number,
            firmware_version,
            supports_smart_ring_led,
        });
    }
    found
}

pub fn discover_biokey_hid_devices() -> Vec<DetectedBiometricDevice> {
    discover_biokey_hid_endpoints()
        .into_iter()
        .map(|ep| DetectedBiometricDevice {
            id: format!("biokey-hid-{}", ep.serial),
            name: format!("{} Fingerprint (HID Smart)", ep.product),
            vendor_id: Some(BIOKEY_HID_VID),
            product_id: Some(BIOKEY_HID_PID),
            path: format!("hid://{}", ep.serial),
            serial_number: Some(ep.serial),
            transport: DeviceTransport::BioKeyHid,
            trust_boundary: TrustBoundary::ExternalBiometricGate,
            driver: DeviceDriverKind::BioKeyHid,
            platform: std::env::consts::OS.to_string(),
            supports_hmac_secret: false,
            supports_on_chip_enroll: false,
        })
        .collect()
}

pub fn run_smart_session<P, F>(
    port: &mut P,
    cancel: &AtomicBool,
    cfg: &BioKeySmartSessionConfig,
    mut on_event: F,
) -> Result<(), BioError>
where
    P: BioKeyHidPort,
    F: FnMut(BioKeySmartEvent) -> ControlFlow<()>,
{
    let mut attempt = 0u8;
    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(BioError::UserCancelled);
        }
        let token = if attempt == 0 {
            cfg.token
        } else {
            random_nonzero_token()
        };
        let res = run_smart_session_once(port, cancel, cfg, token, &mut on_event);
        match res {
            Err(BioError::DeviceBusy(_)) if attempt < cfg.busy_retries => {
                attempt = attempt.saturating_add(1);
                for _ in 0..4 {
                    if cancel.load(Ordering::Acquire) {
                        return Err(BioError::UserCancelled);
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                continue;
            }
            other => return other,
        }
    }
}

fn run_smart_session_once<P, F>(
    port: &mut P,
    cancel: &AtomicBool,
    cfg: &BioKeySmartSessionConfig,
    token: u32,
    on_event: &mut F,
) -> Result<(), BioError>
where
    P: BioKeyHidPort,
    F: FnMut(BioKeySmartEvent) -> ControlFlow<()>,
{
    port.write_report(&pack_control_report(BK_START, token))?;
    let started_at = Instant::now();
    let mut last_rx = Instant::now();
    let mut last_ping = Instant::now();
    let mut state = BioKeySmartState::default();
    let mut buf = [0u8; 65];

    let result = loop {
        if cancel.load(Ordering::Acquire) {
            break Err(BioError::UserCancelled);
        }
        if started_at.elapsed() >= cfg.max_wait {
            break Err(BioError::VerificationFailed(
                "BioKey HID timed out waiting for finger".into(),
            ));
        }
        if last_rx.elapsed() >= cfg.lease_timeout {
            break Err(BioError::ProtocolError(
                "BioKey HID link heartbeat timed out".into(),
            ));
        }
        if last_ping.elapsed() >= cfg.heartbeat {
            if let Err(err) = port.write_report(&pack_control_report(BK_PING, token)) {
                break Err(err);
            }
            last_ping = Instant::now();
        }

        let n = match port.read_report(&mut buf, BIOKEY_HID_READ_POLL_MS) {
            Ok(n) => n,
            Err(err) => break Err(err),
        };
        if n == 0 {
            continue;
        }
        let frame = match decode_hid_report(&buf[..n], token) {
            Ok(Some(f)) => f,
            Ok(None) => continue,
            Err(err) => break Err(err),
        };
        if cancel.load(Ordering::Acquire) {
            break Err(BioError::UserCancelled);
        }
        last_rx = Instant::now();
        match state.dispatch(&frame) {
            Ok(Some(BioKeySmartEvent::Stopped)) => {
                break Err(BioError::VerificationFailed(
                    "BioKey HID session stopped by device".into(),
                ));
            }
            Ok(Some(ev)) => {
                if on_event(ev).is_break() {
                    break Ok(());
                }
            }
            Ok(None) => {}
            Err(err) => break Err(err),
        }
    };

    if result.is_ok() && !cfg.post_match_led_grace.is_zero() {
        let grace_start = Instant::now();
        while grace_start.elapsed() < cfg.post_match_led_grace {
            if cancel.load(Ordering::Acquire) {
                break;
            }
            let remaining = cfg
                .post_match_led_grace
                .saturating_sub(grace_start.elapsed());
            std::thread::sleep(remaining.min(Duration::from_millis(20)));
        }
    }
    let _ = port.write_report(&pack_control_report(BK_STOP, token));
    result
}

pub fn wait_for_match_with_config<P, F>(
    port: &mut P,
    cancel: &AtomicBool,
    cfg: &BioKeySmartSessionConfig,
    mut on_event: F,
) -> Result<BioKeyMatchResult, BioError>
where
    P: BioKeyHidPort,
    F: FnMut(&BioKeySmartEvent),
{
    let mut matched: Option<BioKeyMatchResult> = None;
    run_smart_session(port, cancel, cfg, |ev| {
        on_event(&ev);
        if let BioKeySmartEvent::Matched { slot, score } = ev {
            matched = Some(BioKeyMatchResult {
                slot_id: slot,
                score,
            });
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    })?;
    matched.ok_or_else(|| BioError::VerificationFailed("BioKey HID ended without match".into()))
}

pub fn wait_for_match_cancellable_with_grace<F>(
    preferred_serial: Option<&str>,
    cancel: &AtomicBool,
    max_wait: Duration,
    post_match_led_grace: Duration,
    on_event: F,
) -> Result<(String, BioKeyMatchResult), BioError>
where
    F: FnMut(&BioKeySmartEvent),
{
    let mut port = HidApiSmartPort::open(preferred_serial)?;
    let serial = port.serial().to_string();
    let cfg = BioKeySmartSessionConfig {
        max_wait,
        post_match_led_grace,
        ..BioKeySmartSessionConfig::default()
    };
    let hit = wait_for_match_with_config(&mut port, cancel, &cfg, on_event)?;
    Ok((serial, hit))
}

pub fn wait_for_match_cancellable<F>(
    preferred_serial: Option<&str>,
    cancel: &AtomicBool,
    max_wait: Duration,
    on_event: F,
) -> Result<(String, BioKeyMatchResult), BioError>
where
    F: FnMut(&BioKeySmartEvent),
{
    wait_for_match_cancellable_with_grace(
        preferred_serial,
        cancel,
        max_wait,
        BIOKEY_HID_POST_MATCH_LED_GRACE,
        on_event,
    )
}
