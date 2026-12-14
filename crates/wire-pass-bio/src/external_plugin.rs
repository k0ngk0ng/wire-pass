use crate::error::BioError;
use crate::provider::{TrustBoundary, UnlockAssertion, UnlockChallenge};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashSet;
use std::sync::Mutex;
use zeroize::Zeroizing;

const MAX_CLOCK_SKEW_MS: i64 = 30_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedChallengeResponse {
    pub challenge_id: String,
    pub nonce: String,
    pub timestamp_ms: i64,
    pub signature_b64: String,
}

pub struct SignedPluginProvider {
    id: String,
    name: String,
    verifying_key: VerifyingKey,
    binding_secret: [u8; 32],
    trust_boundary: TrustBoundary,
    seen_nonces: Mutex<HashSet<String>>,
}

impl SignedPluginProvider {
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        verifying_key: VerifyingKey,
        binding_secret: [u8; 32],
        trust_boundary: TrustBoundary,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            verifying_key,
            binding_secret,
            trust_boundary,
            seen_nonces: Mutex::new(HashSet::new()),
        }
    }

    pub fn canonical_message(
        challenge: &UnlockChallenge,
        timestamp_ms: i64,
        nonce: &str,
    ) -> String {
        format!(
            "wire-pass-bio-v1|{}|{}|{}|{}|{}|{}",
            challenge.challenge_id,
            challenge.vault_id,
            challenge.slot_id,
            challenge.compartment.as_str(),
            timestamp_ms,
            nonce
        )
    }

    pub fn verify_response(
        &self,
        challenge: &UnlockChallenge,
        response: &SignedChallengeResponse,
    ) -> Result<UnlockAssertion, BioError> {
        if response.challenge_id != challenge.challenge_id {
            return Err(BioError::VerificationFailed(
                "challenge id mismatch".to_string(),
            ));
        }
        let now_ms = Utc::now().timestamp_millis();
        if (now_ms - response.timestamp_ms).abs() > MAX_CLOCK_SKEW_MS {
            return Err(BioError::ExpiredChallenge);
        }

        let sig_bytes = B64
            .decode(&response.signature_b64)
            .map_err(|_| BioError::VerificationFailed("invalid signature base64".to_string()))?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| BioError::VerificationFailed("invalid signature length".to_string()))?;
        let signature = Signature::from_bytes(&sig_arr);
        let msg = Self::canonical_message(challenge, response.timestamp_ms, &response.nonce);
        self.verifying_key
            .verify(msg.as_bytes(), &signature)
            .map_err(|_| BioError::VerificationFailed("signature check failed".to_string()))?;

        let mut guard = self
            .seen_nonces
            .lock()
            .map_err(|_| BioError::PlatformError("nonce lock poisoned".to_string()))?;
        if !guard.insert(response.nonce.clone()) {
            return Err(BioError::ReplayDetected);
        }
        drop(guard);

        let hk = Hkdf::<Sha256>::new(Some(&challenge.salt), &self.binding_secret);
        let mut out = Zeroizing::new(vec![0u8; 32]);
        hk.expand(format!("wire-pass-plugin:{}", self.id).as_bytes(), &mut out)
            .map_err(|_| BioError::ProtocolError("hkdf failed".to_string()))?;

        Ok(UnlockAssertion {
            provider_id: self.id.clone(),
            device_name: self.name.clone(),
            trust_boundary: self.trust_boundary,
            secret_material: out,
            verified_slot: None,
            confidence: None,
            timestamp: Utc::now(),
        })
    }
}
