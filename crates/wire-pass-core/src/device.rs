use crate::crypto::SecretKey;
use crate::error::CoreError;
use crate::schema::DeviceKind;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{DateTime, Utc};
use qrcode::render::svg;
use qrcode::QrCode;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmergencyKit {
    pub vault_id: String,
    pub secret_key_formatted: String,
    pub qr_svg: String,
    pub created_at: DateTime<Utc>,
}

impl EmergencyKit {
    pub fn generate(vault_id: String, secret_key: &SecretKey) -> Result<Self, CoreError> {
        let formatted = secret_key.format_human();
        let qr_payload = format!("wire-pass://emergency?vault={vault_id}&key={formatted}");
        let code = QrCode::new(qr_payload.as_bytes())
            .map_err(|err| CoreError::InvalidFormat(format!("qr generation failed: {err}")))?;
        let qr_svg = code
            .render::<svg::Color<'_>>()
            .min_dimensions(240, 240)
            .build();
        Ok(Self {
            vault_id,
            secret_key_formatted: formatted,
            qr_svg,
            created_at: Utc::now(),
        })
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DevicePrivateKey([u8; 32]);

impl DevicePrivateKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobileEnrollmentRequest {
    pub device_id: String,
    pub label: String,
    pub kind: DeviceKind,
    pub public_key_b64: String,
    pub verification_code: String,
}

impl MobileEnrollmentRequest {
    pub fn to_qr_svg(&self) -> Result<String, CoreError> {
        let payload = serde_json::to_string(self)?;
        let code = QrCode::new(payload.as_bytes())
            .map_err(|err| CoreError::InvalidFormat(format!("qr generation failed: {err}")))?;
        Ok(code
            .render::<svg::Color<'_>>()
            .min_dimensions(240, 240)
            .build())
    }
}

pub fn generate_mobile_enrollment(
    label: &str,
    kind: DeviceKind,
) -> (DevicePrivateKey, MobileEnrollmentRequest) {
    let mut secret_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut secret_bytes);
    let static_secret = StaticSecret::from(secret_bytes);
    let public = PublicKey::from(&static_secret);
    let device_id = format!("dev-{}", Uuid::new_v4());
    let public_key_b64 = B64.encode(public.as_bytes());
    let digest = Sha256::digest(public.as_bytes());
    let code_num = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    let verification_code = format!("{code_num:06}");
    (
        DevicePrivateKey(secret_bytes),
        MobileEnrollmentRequest {
            device_id,
            label: label.to_string(),
            kind,
            public_key_b64,
            verification_code,
        },
    )
}
