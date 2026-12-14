use crate::crypto::{
    blind_domain_hashes, bucket_pad, bucket_unpad, decrypt_aead, derive_root_key, derive_subkey,
    encrypt_aead, unwrap_key_symmetric, unwrap_key_x25519, wrap_key_symmetric, wrap_key_x25519,
    KeyBytes, SecretKey,
};
use crate::device::{DevicePrivateKey, EmergencyKit, MobileEnrollmentRequest};
use crate::error::CoreError;
use crate::schema::{
    CompartmentId, CompartmentIndex, DeviceKeySlot, DeviceKind, EntryMeta, EntryPayload,
    HardwareFactorSlot, KdfParams, NewEntry, SyncReport, UnsignedManifest, VaultManifest,
};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const FORMAT_VERSION: u32 = 1;

pub struct VaultSession {
    pub vault_id: Uuid,
    pub device_id: String,
    root_key: Option<KeyBytes>,
    signing_key: Option<SigningKey>,
    compartments: BTreeMap<CompartmentId, KeyBytes>,
    compartment_dir_salts: BTreeMap<CompartmentId, String>,
}

impl VaultSession {
    pub fn has_compartment(&self, compartment: CompartmentId) -> bool {
        self.compartments.contains_key(&compartment)
    }

    pub fn unlocked_compartments(&self) -> Vec<CompartmentId> {
        self.compartments.keys().copied().collect()
    }

    pub fn compartment_key(&self, compartment: CompartmentId) -> Result<&KeyBytes, CoreError> {
        self.compartments
            .get(&compartment)
            .ok_or(CoreError::CompartmentLocked(compartment))
    }

    pub fn is_root(&self) -> bool {
        self.root_key.is_some() && self.signing_key.is_some()
    }

    pub fn drop_compartment(&mut self, compartment: CompartmentId) {
        self.compartments.remove(&compartment);
    }

    pub fn insert_compartment_key(&mut self, compartment: CompartmentId, key: KeyBytes) {
        self.compartments.insert(compartment, key);
    }

    pub fn clone_compartment_key(&self, compartment: CompartmentId) -> Result<KeyBytes, CoreError> {
        self.compartment_key(compartment).cloned()
    }
}

pub struct HardwareEnrollParams<'a> {
    pub slot_id: &'a str,
    pub label: &'a str,
    pub provider: &'a str,
    pub credential_id_b64: &'a str,
    pub salt: &'a [u8],
    pub hardware_secret: &'a [u8],
    pub compartments: &'a [CompartmentId],
}

pub struct VaultStore {
    root_dir: PathBuf,
}

impl VaultStore {
    pub fn open(root_dir: impl AsRef<Path>) -> Result<Self, CoreError> {
        let root_dir = root_dir.as_ref().to_path_buf();
        let store = Self { root_dir };
        if !store.manifest_path().exists() {
            return Err(CoreError::NotFound("vault manifest not found".to_string()));
        }
        Ok(store)
    }

    pub fn init(
        root_dir: impl AsRef<Path>,
        master_password: &str,
        device_label: &str,
        kdf_params: KdfParams,
        hardware_secret: Option<&[u8]>,
    ) -> Result<(Self, VaultSession, EmergencyKit), CoreError> {
        let root_dir = root_dir.as_ref().to_path_buf();
        fs::create_dir_all(root_dir.join("compartments"))?;

        let vault_id = Uuid::new_v4();
        let secret_key = SecretKey::generate();
        let mut salt = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut salt);

        let root_key = derive_root_key(
            master_password,
            &secret_key,
            hardware_secret,
            &salt,
            &kdf_params,
        )?;

        let mut signing_seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut signing_seed);
        let signing_key = SigningKey::from_bytes(&signing_seed);
        let verifying_key = signing_key.verifying_key();

        let signing_key_wrap = wrap_key_symmetric(
            &root_key,
            &KeyBytes::from_bytes(signing_seed),
            format!("signing:{vault_id}").as_bytes(),
        )?;

        let mut compartments = BTreeMap::new();
        let mut root_wrapped_compartments = BTreeMap::new();
        let mut compartment_dir_salts = BTreeMap::new();

        for comp in CompartmentId::all() {
            let cmk = KeyBytes::random();
            let wrapped = wrap_key_symmetric(
                &root_key,
                &cmk,
                format!("cmk:{vault_id}:{}", comp.as_str()).as_bytes(),
            )?;
            let mut dir_salt = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut dir_salt);
            let dir_salt_hex = hex::encode(dir_salt);
            compartments.insert(comp, cmk);
            root_wrapped_compartments.insert(comp, wrapped);
            compartment_dir_salts.insert(comp, dir_salt_hex);
        }

        let body = UnsignedManifest {
            vault_id,
            format_version: FORMAT_VERSION,
            manifest_seq: 1,
            kdf_params,
            kdf_salt_b64: B64.encode(salt),
            hardware_required_for_root: hardware_secret.is_some(),
            signing_pub_key_b64: B64.encode(verifying_key.as_bytes()),
            root_wrapped_signing_key: signing_key_wrap,
            root_wrapped_compartments,
            compartment_dir_salts: compartment_dir_salts.clone(),
            device_slots: Vec::new(),
            hardware_slots: Vec::new(),
            updated_at: Utc::now(),
        };

        let manifest = sign_manifest(body, &signing_key)?;
        let store = Self { root_dir };
        store.write_manifest(&manifest)?;

        let session = VaultSession {
            vault_id,
            device_id: format!("desktop-{device_label}"),
            root_key: Some(root_key),
            signing_key: Some(signing_key),
            compartments,
            compartment_dir_salts,
        };

        for comp in CompartmentId::all() {
            let comp_dir = store.compartment_dir_with_salts(&session.compartment_dir_salts, comp);
            fs::create_dir_all(comp_dir.join("entries"))?;
            store.write_index(&session, comp, &CompartmentIndex::default())?;
        }

        let kit = EmergencyKit::generate(vault_id.to_string(), &secret_key)?;
        Ok((store, session, kit))
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn manifest_path(&self) -> PathBuf {
        self.root_dir.join("manifest.json")
    }

    pub fn verify_integrity(
        &self,
        min_manifest_seq: Option<u64>,
    ) -> Result<VaultManifest, CoreError> {
        let bytes = fs::read(self.manifest_path())?;
        let manifest: VaultManifest = serde_json::from_slice(&bytes)?;
        verify_manifest_signature(&manifest)?;
        if let Some(min_seq) = min_manifest_seq {
            if manifest.manifest_seq < min_seq {
                return Err(CoreError::RollbackDetected {
                    expected_min: min_seq,
                    found: manifest.manifest_seq,
                });
            }
        }
        Ok(manifest)
    }

    pub fn unlock_with_root(
        &self,
        master_password: &str,
        secret_key: &SecretKey,
        hardware_secret: Option<&[u8]>,
    ) -> Result<VaultSession, CoreError> {
        let manifest = self.verify_integrity(None)?;
        if manifest.hardware_required_for_root && hardware_secret.is_none() {
            return Err(CoreError::AuthFailed);
        }
        let salt = B64
            .decode(&manifest.kdf_salt_b64)
            .map_err(|_| CoreError::InvalidFormat("invalid salt base64".to_string()))?;
        let root_key = derive_root_key(
            master_password,
            secret_key,
            hardware_secret,
            &salt,
            &manifest.kdf_params,
        )?;

        let signing_bytes = unwrap_key_symmetric(
            &root_key,
            &manifest.root_wrapped_signing_key,
            format!("signing:{}", manifest.vault_id).as_bytes(),
        )?;
        let signing_key = SigningKey::from_bytes(signing_bytes.as_bytes());

        let mut compartments = BTreeMap::new();
        for comp in CompartmentId::all() {
            if let Some(wrapped) = manifest.root_wrapped_compartments.get(&comp) {
                let cmk = unwrap_key_symmetric(
                    &root_key,
                    wrapped,
                    format!("cmk:{}:{}", manifest.vault_id, comp.as_str()).as_bytes(),
                )?;
                compartments.insert(comp, cmk);
            }
        }

        Ok(VaultSession {
            vault_id: manifest.vault_id,
            device_id: "desktop-root".to_string(),
            root_key: Some(root_key),
            signing_key: Some(signing_key),
            compartments,
            compartment_dir_salts: manifest.compartment_dir_salts.clone(),
        })
    }

    pub fn unlock_with_device(
        &self,
        device_id: &str,
        private_key: &DevicePrivateKey,
    ) -> Result<VaultSession, CoreError> {
        let manifest = self.verify_integrity(None)?;
        let slot = manifest
            .device_slots
            .iter()
            .find(|s| s.device_id == device_id && !s.revoked)
            .ok_or(CoreError::AuthFailed)?;

        let mut compartments = BTreeMap::new();
        for (comp, wrapped) in &slot.wrapped_keys {
            if !slot.allowed_compartments.contains(comp) {
                continue;
            }
            let ctx = format!(
                "device:{}:{}:{}",
                manifest.vault_id,
                device_id,
                comp.as_str()
            );
            let cmk = unwrap_key_x25519(private_key.as_bytes(), wrapped, ctx.as_bytes())?;
            compartments.insert(*comp, cmk);
        }
        if compartments.is_empty() {
            return Err(CoreError::AuthFailed);
        }

        Ok(VaultSession {
            vault_id: manifest.vault_id,
            device_id: device_id.to_string(),
            root_key: None,
            signing_key: None,
            compartments,
            compartment_dir_salts: manifest.compartment_dir_salts.clone(),
        })
    }

    pub fn unlock_with_hardware_slot(
        &self,
        slot_id: &str,
        hardware_secret: &[u8],
    ) -> Result<VaultSession, CoreError> {
        let manifest = self.verify_integrity(None)?;
        let slot = manifest
            .hardware_slots
            .iter()
            .find(|s| s.slot_id == slot_id)
            .ok_or(CoreError::AuthFailed)?;
        let salt = B64
            .decode(&slot.salt_b64)
            .map_err(|_| CoreError::InvalidFormat("invalid hardware salt".to_string()))?;
        let hw_key = derive_subkey(
            &KeyBytes::from_slice(&Sha256::digest(hardware_secret))?,
            &salt,
            format!("hw-slot:{}:{slot_id}", manifest.vault_id).as_bytes(),
        )?;

        let mut compartments = BTreeMap::new();
        for (comp, wrapped) in &slot.wrapped_compartments {
            let aad = format!("hw:{}:{slot_id}:{}", manifest.vault_id, comp.as_str());
            let cmk = unwrap_key_symmetric(&hw_key, wrapped, aad.as_bytes())?;
            compartments.insert(*comp, cmk);
        }
        if compartments.is_empty() {
            return Err(CoreError::AuthFailed);
        }

        Ok(VaultSession {
            vault_id: manifest.vault_id,
            device_id: format!("hw-{slot_id}"),
            root_key: None,
            signing_key: None,
            compartments,
            compartment_dir_salts: manifest.compartment_dir_salts.clone(),
        })
    }

    pub fn enroll_hardware_slot(
        &self,
        session: &VaultSession,
        params: &HardwareEnrollParams<'_>,
    ) -> Result<HardwareFactorSlot, CoreError> {
        let signing_key = session.signing_key.as_ref().ok_or(CoreError::AuthFailed)?;
        let manifest = self.verify_integrity(None)?;
        let hw_key = derive_subkey(
            &KeyBytes::from_slice(&Sha256::digest(params.hardware_secret))?,
            params.salt,
            format!("hw-slot:{}:{}", manifest.vault_id, params.slot_id).as_bytes(),
        )?;

        let mut wrapped_compartments = BTreeMap::new();
        for comp in params.compartments {
            let cmk = session.compartment_key(*comp)?;
            let aad = format!(
                "hw:{}:{}:{}",
                manifest.vault_id,
                params.slot_id,
                comp.as_str()
            );
            wrapped_compartments.insert(*comp, wrap_key_symmetric(&hw_key, cmk, aad.as_bytes())?);
        }

        let slot = HardwareFactorSlot {
            slot_id: params.slot_id.to_string(),
            label: params.label.to_string(),
            provider: params.provider.to_string(),
            salt_b64: B64.encode(params.salt),
            credential_id_b64: params.credential_id_b64.to_string(),
            wrapped_compartments,
            created_at: Utc::now(),
        };

        let mut body = manifest.body;
        body.hardware_slots.retain(|s| s.slot_id != params.slot_id);
        body.hardware_slots.push(slot.clone());
        body.manifest_seq = body.manifest_seq.saturating_add(1);
        body.updated_at = Utc::now();

        let signed = sign_manifest(body, signing_key)?;
        self.write_manifest(&signed)?;
        Ok(slot)
    }

    pub fn enroll_mobile_device(
        &self,
        session: &VaultSession,
        req: &MobileEnrollmentRequest,
    ) -> Result<DeviceKeySlot, CoreError> {
        let signing_key = session.signing_key.as_ref().ok_or(CoreError::AuthFailed)?;
        let manifest = self.verify_integrity(None)?;
        let pub_bytes = B64
            .decode(&req.public_key_b64)
            .map_err(|_| CoreError::InvalidFormat("invalid mobile public key".to_string()))?;
        let pub_arr: [u8; 32] = pub_bytes.try_into().map_err(|_| {
            CoreError::InvalidFormat("mobile public key must be 32 bytes".to_string())
        })?;

        let allowed = match req.kind {
            DeviceKind::MobileIos | DeviceKind::MobileAndroid => vec![CompartmentId::Daily],
            DeviceKind::Desktop | DeviceKind::HardwareKey => {
                vec![CompartmentId::Daily, CompartmentId::Agent]
            }
        };

        let mut wrapped_keys = BTreeMap::new();
        for comp in &allowed {
            let cmk = session.compartment_key(*comp)?;
            let ctx = format!(
                "device:{}:{}:{}",
                manifest.vault_id,
                req.device_id,
                comp.as_str()
            );
            wrapped_keys.insert(*comp, wrap_key_x25519(&pub_arr, cmk, ctx.as_bytes())?);
        }

        let slot = DeviceKeySlot {
            device_id: req.device_id.clone(),
            label: req.label.clone(),
            kind: req.kind,
            public_key_b64: req.public_key_b64.clone(),
            allowed_compartments: allowed,
            wrapped_keys,
            created_at: Utc::now(),
            revoked: false,
        };

        let mut body = manifest.body;
        body.device_slots.retain(|s| s.device_id != req.device_id);
        body.device_slots.push(slot.clone());
        body.manifest_seq = body.manifest_seq.saturating_add(1);
        body.updated_at = Utc::now();

        let signed = sign_manifest(body, signing_key)?;
        self.write_manifest(&signed)?;
        Ok(slot)
    }

    pub fn revoke_device_and_rotate(
        &self,
        session: &VaultSession,
        device_id: &str,
    ) -> Result<(), CoreError> {
        let root_key = session.root_key.as_ref().ok_or(CoreError::AuthFailed)?;
        let signing_key = session.signing_key.as_ref().ok_or(CoreError::AuthFailed)?;
        let manifest = self.verify_integrity(None)?;

        let mut body = manifest.body;
        let mut rotated_compartments = Vec::new();
        let mut found = false;
        for slot in &mut body.device_slots {
            if slot.device_id == device_id {
                slot.revoked = true;
                slot.wrapped_keys.clear();
                rotated_compartments = slot.allowed_compartments.clone();
                found = true;
            }
        }
        if !found {
            return Err(CoreError::NotFound(format!("device {device_id}")));
        }

        for comp in rotated_compartments {
            let entries = self.read_index(session, comp)?;
            let mut decrypted_items = Vec::new();
            for meta in entries.entries.values() {
                if !meta.deleted {
                    let (_, payload) = self.get_entry_jit(session, comp, meta.id)?;
                    decrypted_items.push((meta.clone(), payload));
                }
            }

            let new_cmk = KeyBytes::random();
            let new_root_wrap = wrap_key_symmetric(
                root_key,
                &new_cmk,
                format!("cmk:{}:{}", body.vault_id, comp.as_str()).as_bytes(),
            )?;
            body.root_wrapped_compartments.insert(comp, new_root_wrap);

            for slot in &mut body.device_slots {
                if !slot.revoked && slot.allowed_compartments.contains(&comp) {
                    let pub_bytes = B64.decode(&slot.public_key_b64).map_err(|_| {
                        CoreError::InvalidFormat("invalid device pub key".to_string())
                    })?;
                    let pub_arr: [u8; 32] = pub_bytes.try_into().map_err(|_| {
                        CoreError::InvalidFormat("device pub key length".to_string())
                    })?;
                    let ctx = format!(
                        "device:{}:{}:{}",
                        body.vault_id,
                        slot.device_id,
                        comp.as_str()
                    );
                    let wrapped = wrap_key_x25519(&pub_arr, &new_cmk, ctx.as_bytes())?;
                    slot.wrapped_keys.insert(comp, wrapped);
                }
            }

            let mut temp_compartments = BTreeMap::new();
            temp_compartments.insert(comp, new_cmk);
            let rotated_session = VaultSession {
                vault_id: session.vault_id,
                device_id: session.device_id.clone(),
                root_key: None,
                signing_key: None,
                compartments: temp_compartments,
                compartment_dir_salts: session.compartment_dir_salts.clone(),
            };

            let mut new_index = CompartmentIndex::default();
            let idx_key = derive_index_key(rotated_session.compartment_key(comp)?, comp)?;
            for (mut meta, payload) in decrypted_items {
                meta.revision = meta.revision.saturating_add(1);
                meta.domain_hashes = blind_domain_hashes(&idx_key, &payload.urls);
                meta.updated_at = Utc::now();
                self.write_entry_file(&rotated_session, &meta, &payload)?;
                new_index.entries.insert(meta.id, meta);
            }
            self.write_index(&rotated_session, comp, &new_index)?;
        }

        body.manifest_seq = body.manifest_seq.saturating_add(1);
        body.updated_at = Utc::now();
        let signed = sign_manifest(body, signing_key)?;
        self.write_manifest(&signed)?;
        Ok(())
    }

    pub fn put_entry(
        &self,
        session: &VaultSession,
        new_entry: NewEntry,
    ) -> Result<EntryMeta, CoreError> {
        let cmk = session.compartment_key(new_entry.compartment)?;
        let idx_key = derive_index_key(cmk, new_entry.compartment)?;
        let mut index = self.read_index(session, new_entry.compartment)?;

        let id = new_entry.id.unwrap_or_else(Uuid::new_v4);
        let now_ms = Utc::now().timestamp_millis().max(0) as u64;
        let (revision, hlc_ms) = match index.entries.get(&id) {
            Some(existing) => (
                existing.revision.saturating_add(1),
                now_ms.max(existing.hlc_ms.saturating_add(1)),
            ),
            None => (1, now_ms),
        };

        let meta = EntryMeta {
            id,
            compartment: new_entry.compartment,
            kind: new_entry.kind,
            title: new_entry.title,
            handle: new_entry.handle,
            domain_hashes: blind_domain_hashes(&idx_key, &new_entry.payload.urls),
            tags: new_entry.tags,
            tier: new_entry.tier,
            revision,
            hlc_ms,
            device_id: session.device_id.clone(),
            deleted: false,
            updated_at: Utc::now(),
        };

        self.write_entry_file(session, &meta, &new_entry.payload)?;
        index.entries.insert(meta.id, meta.clone());
        self.write_index(session, new_entry.compartment, &index)?;
        Ok(meta)
    }

    pub fn delete_entry(
        &self,
        session: &VaultSession,
        compartment: CompartmentId,
        id: Uuid,
    ) -> Result<(), CoreError> {
        let mut index = self.read_index(session, compartment)?;
        let entry = index
            .entries
            .get_mut(&id)
            .ok_or_else(|| CoreError::NotFound(id.to_string()))?;
        entry.deleted = true;
        entry.revision = entry.revision.saturating_add(1);
        entry.hlc_ms = entry
            .hlc_ms
            .saturating_add(1)
            .max(Utc::now().timestamp_millis().max(0) as u64);
        entry.updated_at = Utc::now();
        self.write_index(session, compartment, &index)?;
        Ok(())
    }

    pub fn list_index(
        &self,
        session: &VaultSession,
        compartment: CompartmentId,
    ) -> Result<Vec<EntryMeta>, CoreError> {
        let index = self.read_index(session, compartment)?;
        Ok(index.entries.into_values().filter(|m| !m.deleted).collect())
    }

    pub fn find_by_origin(
        &self,
        session: &VaultSession,
        compartment: CompartmentId,
        origin_url: &str,
    ) -> Result<Vec<EntryMeta>, CoreError> {
        let cmk = session.compartment_key(compartment)?;
        let idx_key = derive_index_key(cmk, compartment)?;
        let target_hashes = blind_domain_hashes(&idx_key, &[origin_url.to_string()]);
        if target_hashes.is_empty() {
            return Ok(Vec::new());
        }
        let index = self.read_index(session, compartment)?;
        Ok(index
            .entries
            .into_values()
            .filter(|m| {
                !m.deleted
                    && m.domain_hashes
                        .iter()
                        .any(|hash| target_hashes.contains(hash))
            })
            .collect())
    }

    pub fn get_entry_jit(
        &self,
        session: &VaultSession,
        compartment: CompartmentId,
        entry_id: Uuid,
    ) -> Result<(EntryMeta, EntryPayload), CoreError> {
        let index = self.read_index(session, compartment)?;
        let meta = index
            .entries
            .get(&entry_id)
            .filter(|m| !m.deleted)
            .cloned()
            .ok_or_else(|| CoreError::NotFound(entry_id.to_string()))?;
        let payload = self.read_entry_file(session, &meta)?;
        Ok((meta, payload))
    }

    pub fn get_entry_by_handle(
        &self,
        session: &VaultSession,
        handle: &str,
    ) -> Result<(EntryMeta, EntryPayload), CoreError> {
        for comp in session.unlocked_compartments() {
            let index = self.read_index(session, comp)?;
            if let Some(meta) = index
                .entries
                .values()
                .find(|m| !m.deleted && m.handle == handle)
                .cloned()
            {
                let payload = self.read_entry_file(session, &meta)?;
                return Ok((meta, payload));
            }
        }
        Err(CoreError::NotFound(handle.to_string()))
    }

    pub fn merge_sync_dir(
        &self,
        session: &VaultSession,
        other_dir: &Path,
    ) -> Result<SyncReport, CoreError> {
        let other = Self::open(other_dir)?;
        let _other_manifest = other.verify_integrity(None)?;
        let mut report = SyncReport::default();

        for comp in session.unlocked_compartments() {
            let mut local_index = self.read_index(session, comp)?;
            let remote_index = other.read_index(session, comp)?;

            for (id, remote_meta) in remote_index.entries {
                let remote_wins = match local_index.entries.get(&id) {
                    None => true,
                    Some(local_meta) => is_newer(&remote_meta, local_meta),
                };

                if !remote_meta.deleted {
                    let remote_file = other.entry_file_path_with_salts(
                        &session.compartment_dir_salts,
                        comp,
                        id,
                        remote_meta.revision,
                    );
                    let local_file = self.entry_file_path_with_salts(
                        &session.compartment_dir_salts,
                        comp,
                        id,
                        remote_meta.revision,
                    );
                    if remote_file.exists() && !local_file.exists() {
                        let _verified = other.read_entry_file(session, &remote_meta)?;
                        let raw = fs::read(&remote_file)?;
                        write_atomic(&local_file, &raw)?;
                        report.copied_revisions += 1;
                    }
                }

                if remote_wins {
                    local_index.entries.insert(id, remote_meta);
                    report.merged_entries += 1;
                } else {
                    report.kept_local += 1;
                }
            }

            self.write_index(session, comp, &local_index)?;
        }

        Ok(report)
    }

    pub fn entry_file_path(
        &self,
        compartment: CompartmentId,
        entry_id: Uuid,
        revision: u64,
    ) -> PathBuf {
        let salts = self
            .verify_integrity(None)
            .map(|m| m.compartment_dir_salts.clone())
            .unwrap_or_default();
        self.entry_file_path_with_salts(&salts, compartment, entry_id, revision)
    }

    fn entry_file_path_with_salts(
        &self,
        salts: &BTreeMap<CompartmentId, String>,
        compartment: CompartmentId,
        entry_id: Uuid,
        revision: u64,
    ) -> PathBuf {
        self.compartment_dir_with_salts(salts, compartment)
            .join("entries")
            .join(format!("{entry_id}.{revision}.enc"))
    }

    fn compartment_dir_with_salts(
        &self,
        salts: &BTreeMap<CompartmentId, String>,
        compartment: CompartmentId,
    ) -> PathBuf {
        let salt = salts
            .get(&compartment)
            .map_or(compartment.as_str(), String::as_str);
        let dir_hash =
            hex::encode(&Sha256::digest(format!("{}:{salt}", compartment.as_str()))[..12]);
        self.root_dir.join("compartments").join(dir_hash)
    }

    fn write_manifest(&self, manifest: &VaultManifest) -> Result<(), CoreError> {
        let bytes = serde_json::to_vec_pretty(manifest)?;
        write_atomic(&self.manifest_path(), &bytes)
    }

    fn write_index(
        &self,
        session: &VaultSession,
        compartment: CompartmentId,
        index: &CompartmentIndex,
    ) -> Result<(), CoreError> {
        let cmk = session.compartment_key(compartment)?;
        let idx_key = derive_index_key(cmk, compartment)?;
        let raw = serde_json::to_vec(index)?;
        let padded = bucket_pad(&raw)?;
        let aad = format!("index:{}:{}", session.vault_id, compartment.as_str());
        let enc = encrypt_aead(&idx_key, &padded, aad.as_bytes())?;
        let path = self
            .compartment_dir_with_salts(&session.compartment_dir_salts, compartment)
            .join("index.enc");
        write_atomic(&path, &enc)
    }

    fn read_index(
        &self,
        session: &VaultSession,
        compartment: CompartmentId,
    ) -> Result<CompartmentIndex, CoreError> {
        let cmk = session.compartment_key(compartment)?;
        let idx_key = derive_index_key(cmk, compartment)?;
        let path = self
            .compartment_dir_with_salts(&session.compartment_dir_salts, compartment)
            .join("index.enc");
        let enc = fs::read(&path)?;
        let aad = format!("index:{}:{}", session.vault_id, compartment.as_str());
        let padded = decrypt_aead(&idx_key, &enc, aad.as_bytes())?;
        let raw = bucket_unpad(&padded)?;
        Ok(serde_json::from_slice(&raw)?)
    }

    fn write_entry_file(
        &self,
        session: &VaultSession,
        meta: &EntryMeta,
        payload: &EntryPayload,
    ) -> Result<(), CoreError> {
        let cmk = session.compartment_key(meta.compartment)?;
        let entry_key = derive_entry_key(cmk, meta.id, meta.revision)?;
        let raw = serde_json::to_vec(payload)?;
        let padded = bucket_pad(&raw)?;
        let aad = entry_aad(session.vault_id, meta.compartment, meta.id, meta.revision);
        let enc = encrypt_aead(&entry_key, &padded, aad.as_bytes())?;
        let path = self.entry_file_path_with_salts(
            &session.compartment_dir_salts,
            meta.compartment,
            meta.id,
            meta.revision,
        );
        write_atomic(&path, &enc)
    }

    fn read_entry_file(
        &self,
        session: &VaultSession,
        meta: &EntryMeta,
    ) -> Result<EntryPayload, CoreError> {
        let cmk = session.compartment_key(meta.compartment)?;
        let entry_key = derive_entry_key(cmk, meta.id, meta.revision)?;
        let path = self.entry_file_path_with_salts(
            &session.compartment_dir_salts,
            meta.compartment,
            meta.id,
            meta.revision,
        );
        let enc = fs::read(&path)?;
        let aad = entry_aad(session.vault_id, meta.compartment, meta.id, meta.revision);
        let padded = decrypt_aead(&entry_key, &enc, aad.as_bytes())?;
        let raw = bucket_unpad(&padded)?;
        Ok(serde_json::from_slice(&raw)?)
    }
}

fn derive_index_key(cmk: &KeyBytes, compartment: CompartmentId) -> Result<KeyBytes, CoreError> {
    derive_subkey(cmk, compartment.as_str().as_bytes(), b"wire-pass-index-v1")
}

fn derive_entry_key(cmk: &KeyBytes, entry_id: Uuid, revision: u64) -> Result<KeyBytes, CoreError> {
    let salt = format!("{entry_id}:{revision}");
    derive_subkey(cmk, salt.as_bytes(), b"wire-pass-entry-v1")
}

fn entry_aad(vault_id: Uuid, compartment: CompartmentId, entry_id: Uuid, revision: u64) -> String {
    format!(
        "entry:{vault_id}:{}:{entry_id}:{revision}",
        compartment.as_str()
    )
}

fn is_newer(candidate: &EntryMeta, current: &EntryMeta) -> bool {
    (candidate.hlc_ms, candidate.revision, &candidate.device_id)
        > (current.hlc_ms, current.revision, &current.device_id)
}

fn sign_manifest(
    body: UnsignedManifest,
    signing_key: &SigningKey,
) -> Result<VaultManifest, CoreError> {
    let canonical = serde_json::to_vec(&body)?;
    let sig = signing_key.sign(&canonical);
    Ok(VaultManifest {
        body,
        signature_b64: B64.encode(sig.to_bytes()),
    })
}

fn verify_manifest_signature(manifest: &VaultManifest) -> Result<(), CoreError> {
    let pub_raw = B64
        .decode(&manifest.signing_pub_key_b64)
        .map_err(|_| CoreError::InvalidSignature)?;
    let pub_arr: [u8; 32] = pub_raw
        .try_into()
        .map_err(|_| CoreError::InvalidSignature)?;
    let verifying_key =
        VerifyingKey::from_bytes(&pub_arr).map_err(|_| CoreError::InvalidSignature)?;
    let sig_raw = B64
        .decode(&manifest.signature_b64)
        .map_err(|_| CoreError::InvalidSignature)?;
    let sig_arr: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| CoreError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_arr);
    let canonical = serde_json::to_vec(&manifest.body)?;
    verifying_key
        .verify(&canonical, &sig)
        .map_err(|_| CoreError::InvalidSignature)
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<(), CoreError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(".tmp-{}", Uuid::new_v4());
    let tmp_path = path.with_file_name(tmp_name);
    let mut file = File::create(&tmp_path)?;
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);
    #[cfg(windows)]
    {
        if path.exists() {
            let _ = fs::remove_file(path);
        }
    }
    fs::rename(&tmp_path, path)?;
    Ok(())
}
