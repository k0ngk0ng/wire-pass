use crate::error::DaemonError;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;
use wire_pass_core::crypto::{decrypt_aead, encrypt_aead, KeyBytes};
use wire_pass_core::kdbx_model::CompositeKey;
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuickUnlockSlotInfo {
    pub slot_id: String,
    pub label: String,
    pub provider: String,
    pub hardware_bound: bool,
}

struct SealedQuickUnlockSlot {
    info: QuickUnlockSlotInfo,
    encrypted_composite: Vec<u8>,
    session_gate_key: Option<KeyBytes>,
}

impl Drop for SealedQuickUnlockSlot {
    fn drop(&mut self) {
        self.encrypted_composite.zeroize();
    }
}

#[derive(Default)]
pub struct QuickUnlockStore {
    slots: BTreeMap<String, SealedQuickUnlockSlot>,
}

impl QuickUnlockStore {
    pub fn enroll_hardware_bound(
        &mut self,
        slot_id: impl Into<String>,
        label: impl Into<String>,
        provider: impl Into<String>,
        composite: &CompositeKey,
        hardware_secret: &[u8],
    ) -> Result<QuickUnlockSlotInfo, DaemonError> {
        let id = slot_id.into();
        let wrap_key = derive_wrap_key(hardware_secret, &id)?;
        let aad = format!("wirepass-quick-unlock:{id}");
        let encrypted = encrypt_aead(&wrap_key, composite.as_bytes(), aad.as_bytes())?;
        let info = QuickUnlockSlotInfo {
            slot_id: id.clone(),
            label: label.into(),
            provider: provider.into(),
            hardware_bound: true,
        };
        self.slots.insert(
            id,
            SealedQuickUnlockSlot {
                info: info.clone(),
                encrypted_composite: encrypted,
                session_gate_key: None,
            },
        );
        Ok(info)
    }

    pub fn enroll_os_biometric(
        &mut self,
        slot_id: impl Into<String>,
        label: impl Into<String>,
        provider: impl Into<String>,
        composite: &CompositeKey,
    ) -> Result<QuickUnlockSlotInfo, DaemonError> {
        let id = slot_id.into();
        let wrap_key = KeyBytes::random();
        let aad = format!("wirepass-quick-unlock:{id}");
        let encrypted = encrypt_aead(&wrap_key, composite.as_bytes(), aad.as_bytes())?;
        let info = QuickUnlockSlotInfo {
            slot_id: id.clone(),
            label: label.into(),
            provider: provider.into(),
            hardware_bound: false,
        };
        self.slots.insert(
            id,
            SealedQuickUnlockSlot {
                info: info.clone(),
                encrypted_composite: encrypted,
                session_gate_key: Some(wrap_key),
            },
        );
        Ok(info)
    }

    pub fn unlock_hardware_bound(
        &self,
        slot_id: &str,
        hardware_secret: &[u8],
    ) -> Result<CompositeKey, DaemonError> {
        let slot = self
            .slots
            .get(slot_id)
            .ok_or_else(|| DaemonError::NotFound(format!("quick unlock slot {slot_id}")))?;
        let wrap_key = derive_wrap_key(hardware_secret, slot_id)?;
        let aad = format!("wirepass-quick-unlock:{slot_id}");
        let plain = Zeroizing::new(
            decrypt_aead(&wrap_key, &slot.encrypted_composite, aad.as_bytes()).map_err(|_| {
                DaemonError::Unauthorized("quick unlock verification failed".to_string())
            })?,
        );
        let arr: [u8; 32] = plain
            .as_slice()
            .try_into()
            .map_err(|_| DaemonError::Unauthorized("corrupted quick unlock key".to_string()))?;
        Ok(CompositeKey::from_raw(arr))
    }

    pub fn has_os_biometric_slot(&self, slot_id: &str) -> bool {
        self.slots
            .get(slot_id)
            .is_some_and(|s| s.session_gate_key.is_some())
    }

    pub fn unlock_os_biometric(
        &self,
        slot_id: &str,
        verify: impl FnOnce() -> Result<(), DaemonError>,
    ) -> Result<CompositeKey, DaemonError> {
        let slot = self
            .slots
            .get(slot_id)
            .ok_or_else(|| DaemonError::NotFound(format!("quick unlock slot {slot_id}")))?;
        let wrap_key = slot.session_gate_key.as_ref().ok_or_else(|| {
            DaemonError::Unauthorized("slot requires hardware secret".to_string())
        })?;
        verify()?;
        let aad = format!("wirepass-quick-unlock:{slot_id}");
        let plain = Zeroizing::new(
            decrypt_aead(wrap_key, &slot.encrypted_composite, aad.as_bytes())
                .map_err(|_| DaemonError::Unauthorized("biometric decrypt failed".to_string()))?,
        );
        let arr: [u8; 32] = plain
            .as_slice()
            .try_into()
            .map_err(|_| DaemonError::Unauthorized("corrupted quick unlock key".to_string()))?;
        Ok(CompositeKey::from_raw(arr))
    }

    pub fn list(&self) -> Vec<QuickUnlockSlotInfo> {
        self.slots.values().map(|s| s.info.clone()).collect()
    }

    pub fn clear(&mut self) {
        self.slots.clear();
    }
}

fn derive_wrap_key(hardware_secret: &[u8], slot_id: &str) -> Result<KeyBytes, DaemonError> {
    let hk = Hkdf::<Sha256>::new(Some(slot_id.as_bytes()), hardware_secret);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(b"wirepass-quick-unlock-v1", &mut out[..])
        .map_err(|_| DaemonError::ExecFailed("hkdf expand failed".to_string()))?;
    Ok(KeyBytes::from_bytes(*out))
}
