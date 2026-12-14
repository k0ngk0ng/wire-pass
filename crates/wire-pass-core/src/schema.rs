use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CompartmentId {
    Critical,
    Daily,
    Agent,
}

impl CompartmentId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::Daily => "daily",
            Self::Agent => "agent",
        }
    }

    pub fn all() -> [Self; 3] {
        [Self::Critical, Self::Daily, Self::Agent]
    }
}

impl fmt::Display for CompartmentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CompartmentId {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "critical" => Ok(Self::Critical),
            "daily" => Ok(Self::Daily),
            "agent" => Ok(Self::Agent),
            other => Err(format!("unknown compartment: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityTier {
    Standard,
    Elevated,
    HardwareOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    Login,
    ApiToken,
    SshKey,
    Passkey,
    SecureNote,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiPolicy {
    pub allow_run_inject: bool,
    pub allow_proxy_inject: bool,
    pub allow_plaintext_read: bool,
    pub allowed_hosts: Vec<String>,
    pub inject_header: Option<String>,
    pub allowed_commands: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryPayload {
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp_secret: Option<String>,
    pub urls: Vec<String>,
    pub notes: Option<String>,
    pub custom_fields: BTreeMap<String, String>,
    pub ssh_private_key: Option<String>,
    pub ai_policy: AiPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryMeta {
    pub id: Uuid,
    pub compartment: CompartmentId,
    pub kind: EntryKind,
    pub title: String,
    pub handle: String,
    pub domain_hashes: Vec<String>,
    pub tags: Vec<String>,
    pub tier: SecurityTier,
    pub revision: u64,
    pub hlc_ms: u64,
    pub device_id: String,
    pub deleted: bool,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewEntry {
    pub id: Option<Uuid>,
    pub compartment: CompartmentId,
    pub kind: EntryKind,
    pub title: String,
    pub handle: String,
    pub tags: Vec<String>,
    pub tier: SecurityTier,
    pub payload: EntryPayload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Desktop,
    MobileIos,
    MobileAndroid,
    HardwareKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKeySlot {
    pub device_id: String,
    pub label: String,
    pub kind: DeviceKind,
    pub public_key_b64: String,
    pub allowed_compartments: Vec<CompartmentId>,
    pub wrapped_keys: BTreeMap<CompartmentId, String>,
    pub created_at: DateTime<Utc>,
    pub revoked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareFactorSlot {
    pub slot_id: String,
    pub label: String,
    pub provider: String,
    pub salt_b64: String,
    pub credential_id_b64: String,
    pub wrapped_compartments: BTreeMap<CompartmentId, String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfParams {
    pub fn standard() -> Self {
        Self {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 1,
        }
    }

    pub fn fast_test() -> Self {
        Self {
            memory_kib: 1_024,
            iterations: 1,
            parallelism: 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsignedManifest {
    pub vault_id: Uuid,
    pub format_version: u32,
    pub manifest_seq: u64,
    pub kdf_params: KdfParams,
    pub kdf_salt_b64: String,
    pub hardware_required_for_root: bool,
    pub signing_pub_key_b64: String,
    pub root_wrapped_signing_key: String,
    pub root_wrapped_compartments: BTreeMap<CompartmentId, String>,
    pub compartment_dir_salts: BTreeMap<CompartmentId, String>,
    pub device_slots: Vec<DeviceKeySlot>,
    pub hardware_slots: Vec<HardwareFactorSlot>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultManifest {
    #[serde(flatten)]
    pub body: UnsignedManifest,
    pub signature_b64: String,
}

impl std::ops::Deref for VaultManifest {
    type Target = UnsignedManifest;

    fn deref(&self) -> &Self::Target {
        &self.body
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CompartmentIndex {
    pub entries: BTreeMap<Uuid, EntryMeta>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SyncReport {
    pub merged_entries: usize,
    pub kept_local: usize,
    pub copied_revisions: usize,
}
