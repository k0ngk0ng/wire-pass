use crate::error::BioError;
use crate::usb_db::DeviceDriverKind;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use wire_pass_core::schema::CompartmentId;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustBoundary {
    HardwareCryptoBound,
    ExternalBiometricGate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceTransport {
    BuiltIn,
    UsbHidFido2,
    #[serde(rename = "biokey_cdc")]
    BioKeyCdc,
    #[serde(rename = "biokey_hid")]
    BioKeyHid,
    UsbRawSensor,
    ExternalPlugin,
    MobileCompanion,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedBiometricDevice {
    pub id: String,
    pub name: String,
    pub vendor_id: Option<u16>,
    pub product_id: Option<u16>,
    pub path: String,
    #[serde(default)]
    pub serial_number: Option<String>,
    pub transport: DeviceTransport,
    pub trust_boundary: TrustBoundary,
    pub driver: DeviceDriverKind,
    pub platform: String,
    pub supports_hmac_secret: bool,
    pub supports_on_chip_enroll: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlockChallenge {
    pub challenge_id: String,
    pub vault_id: String,
    pub slot_id: String,
    pub compartment: CompartmentId,
    pub prompt: String,
    pub salt: Vec<u8>,
    pub credential_id: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct UnlockAssertion {
    pub provider_id: String,
    pub device_name: String,
    pub trust_boundary: TrustBoundary,
    pub secret_material: Zeroizing<Vec<u8>>,
    pub verified_slot: Option<u16>,
    pub confidence: Option<u16>,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct BiometricPolicy {
    pub allow_gate_for_critical: bool,
}

impl BiometricPolicy {
    pub fn check(
        &self,
        compartment: CompartmentId,
        boundary: TrustBoundary,
    ) -> Result<(), BioError> {
        if compartment == CompartmentId::Critical
            && boundary == TrustBoundary::ExternalBiometricGate
            && !self.allow_gate_for_critical
        {
            return Err(BioError::PolicyRejected(
                "critical compartment requires HardwareCryptoBound provider".to_string(),
            ));
        }
        Ok(())
    }
}

pub trait UnlockProvider: Send + Sync {
    fn id(&self) -> &str;
    fn display_name(&self) -> &str;
    fn trust_boundary(&self) -> TrustBoundary;
    fn is_available(&self) -> bool;
    fn authenticate(&self, challenge: &UnlockChallenge) -> Result<UnlockAssertion, BioError>;
}
