use crate::audit::{AuditEvent, AuditLog};
use crate::broker::{sanitize_url_for_audit, validate_proxy_target, InjectedEnvSecret};
use crate::clipboard::clear_clipboard_if_ours;
use crate::error::DaemonError;
use crate::hitl::{
    ApprovalDecision, ApprovalRequest, BiometricGate, HitlApprover, NativeBiometricGate,
};
use crate::quick_unlock::{QuickUnlockSlotInfo, QuickUnlockStore};
use crate::ssh_agent::{
    add_keys_to_system_agent, entry_has_ssh_key, entry_ssh_candidate_attachments,
    extract_entry_ssh_keys_for_load, parse_entry_ssh_policy, remove_blobs_from_system_agent,
    resolve_system_ssh_agent_socket, serialize_keeagent_settings_xml, EntrySshPolicy,
    ExtractedSshKey, KEEAGENT_SETTINGS_ATTACHMENT,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use ed25519_dalek::{Signer, VerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;
use wire_pass_bio::biokey::{BioKeyDeviceInfo, BioKeyTransport};
use wire_pass_bio::biokey_hid::BioKeyMode;
use wire_pass_bio::platform::{
    discover_all_biometric_devices, is_native_os_biometric_available, verify_native_os_biometric,
};
use wire_pass_bio::provider::DetectedBiometricDevice;
use wire_pass_core::crypto::KeyBytes;
use wire_pass_core::kdbx::{file_sha256, open_kdbx_file, save_kdbx4_atomic};
use wire_pass_core::kdbx_model::{
    guess_attachment_mime_and_preview, AiEntryPolicy, CompositeKey, KdbxBinary, KdbxDatabase,
    KdbxEntry, KdbxGroup, MergeReport,
};
use wire_pass_core::keyfile::load_keyfile;
use wire_pass_core::schema::{CompartmentId, EntryKind, SecurityTier};
use wire_pass_core::totp::{generate_totp, TotpAlgorithm};
use wire_pass_ipc::error::IpcError;
use wire_pass_ipc::limiter::DomainRateLimiter;
use wire_pass_ipc::protocol::{BrowserOriginCandidate, BrowserRequest, BrowserResponse};
use wire_pass_ipc::session::EphemeralSession;
use wire_pass_sync::backup::{run_multi_cloud_backup, BackupRunReport, BackupTargetConfig};
use wire_pass_sync::{discover_cloud_folders, CloudFolderInfo, SyncTarget};
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub warm_ttl_secs: u64,
    pub max_distinct_domains_in_window: usize,
    pub domain_window_secs: u64,
    pub max_browser_requests_in_window: usize,
    pub backup_before_save: bool,
    pub sync_system_ssh_agent: bool,
    pub clear_ssh_agent_on_lock: bool,
    pub system_ssh_agent_socket: Option<PathBuf>,
    pub own_ssh_agent_socket: Option<PathBuf>,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            warm_ttl_secs: 900,
            max_distinct_domains_in_window: 3,
            domain_window_secs: 5,
            max_browser_requests_in_window: 20,
            backup_before_save: true,
            sync_system_ssh_agent: false,
            clear_ssh_agent_on_lock: true,
            system_ssh_agent_socket: None,
            own_ssh_agent_socket: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentLease {
    pub lease_id: String,
    pub caller: String,
    pub allowed_entries: Vec<String>,
    #[serde(default)]
    pub allowed_entry_uuids: Vec<Uuid>,
    #[serde(default)]
    pub allowed_actions: Vec<String>,
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    #[serde(default)]
    pub allowed_path_prefixes: Vec<String>,
    #[serde(default)]
    pub entry_versions: BTreeMap<Uuid, String>,
    pub expires_at: DateTime<Utc>,
    pub remaining_uses: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LeaseScopeInput {
    pub allowed_entries: Vec<String>,
    #[serde(default)]
    pub allowed_actions: Vec<String>,
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    #[serde(default)]
    pub allowed_path_prefixes: Vec<String>,
    pub ttl_secs: u64,
    pub max_uses: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayTokenDto {
    pub gateway_token: String,
    pub lease_id: String,
    pub caller: String,
    pub allowed_entry_uuids: Vec<Uuid>,
    pub expires_at: DateTime<Utc>,
    pub remaining_uses: u32,
}

#[derive(Debug, Clone)]
pub struct ResolvedGatewayRequest {
    pub caller: String,
    pub upstream_url: String,
    pub allowed_hosts: Vec<String>,
    pub inject_header: String,
    pub secret_value: Zeroizing<String>,
}

#[derive(Debug, Clone)]
pub struct ApprovalPreparation {
    pub entry_uuids: Vec<Uuid>,
    pub entry_titles: Vec<String>,
    pub require_biometric: bool,
    pub target: String,
    pub method: Option<String>,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub locked: bool,
    pub read_only: bool,
    pub db_path: String,
    pub keyfile_path: Option<String>,
    pub db_name: String,
    pub entry_count: usize,
    pub group_count: usize,
    pub quick_unlock_slots: Vec<QuickUnlockSlotInfo>,
    pub circuit_tripped: bool,
    pub active_leases: usize,
    pub audit_entries: usize,
    pub warm_ttl_secs: u64,
    pub max_distinct_domains_in_window: usize,
    pub backup_before_save: bool,
    pub sync_system_ssh_agent: bool,
    pub clear_ssh_agent_on_lock: bool,
    pub ssh_loaded_keys: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupNodeDto {
    pub uuid: Uuid,
    pub name: String,
    pub icon_id: u32,
    pub entry_count: usize,
    pub is_recycle_bin: bool,
    pub children: Vec<GroupNodeDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentMetaDto {
    pub name: String,
    pub size_bytes: usize,
    pub mime_type: String,
    pub preview_kind: String,
}

#[derive(Debug, Clone)]
pub struct AttachmentContentDto {
    pub name: String,
    pub size_bytes: usize,
    pub mime_type: String,
    pub preview_kind: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntrySshPolicyInput {
    pub allowed: bool,
    pub add_on_open: bool,
    pub remove_on_close: bool,
    pub confirm: bool,
    pub attachment_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadedSshEntryDto {
    pub uuid: Uuid,
    pub title: String,
    pub group_path: String,
    pub auto_load: bool,
    pub attachment_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntrySummaryDto {
    pub uuid: Uuid,
    pub group_uuid: Uuid,
    pub group_path: String,
    pub reference: String,
    pub title: String,
    pub username: String,
    pub url: String,
    #[serde(default)]
    pub urls: Vec<String>,
    pub tags: Vec<String>,
    pub has_totp: bool,
    pub has_ssh_key: bool,
    pub ssh_auto_load: bool,
    pub ssh_loaded: bool,
    pub attachment_count: usize,
    pub ai_policy: AiEntryPolicy,
    pub updated_at: DateTime<Utc>,
    pub history_count: usize,
    pub in_recycle_bin: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub match_snippet: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryItemDto {
    pub index: usize,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    #[serde(default)]
    pub urls: Vec<String>,
    pub notes: String,
    pub tags: Vec<String>,
    pub totp_secret: Option<String>,
    pub ssh_private_key_present: bool,
    pub custom_fields: BTreeMap<String, String>,
    pub attachments: Vec<AttachmentMetaDto>,
    pub ai_policy: AiEntryPolicy,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntryDetailDto {
    pub uuid: Uuid,
    pub group_uuid: Uuid,
    pub group_path: String,
    pub reference: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    #[serde(default)]
    pub urls: Vec<String>,
    pub notes: String,
    pub tags: Vec<String>,
    pub totp_secret: Option<String>,
    pub totp_code: Option<String>,
    pub totp_remaining_secs: Option<u64>,
    pub ssh_private_key_present: bool,
    pub ssh_policy: EntrySshPolicy,
    pub ssh_loaded: bool,
    pub ssh_candidate_attachments: Vec<String>,
    pub attachments: Vec<AttachmentMetaDto>,
    pub custom_fields: BTreeMap<String, String>,
    pub ai_policy: AiEntryPolicy,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub history: Vec<HistoryItemDto>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EntryMutationInput {
    pub group_uuid: Option<Uuid>,
    pub group_name: Option<String>,
    pub title: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub url: Option<String>,
    #[serde(default)]
    pub urls: Option<Vec<String>>,
    pub notes: Option<String>,
    pub tags: Option<Vec<String>>,
    pub totp_secret: Option<String>,
    pub ssh_private_key: Option<String>,
    pub custom_fields: Option<BTreeMap<String, String>>,
    pub ai_policy: Option<AiEntryPolicy>,
}

pub struct ResolvedProxyCredential {
    pub reference: String,
    pub allowed_hosts: Vec<String>,
    pub inject_header: String,
    pub secret_value: Zeroizing<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncStatusDto {
    pub kind: String,
    pub enabled: bool,
    pub summary: String,
    pub last_etag: Option<String>,
    pub last_synced_at: Option<String>,
    pub target: SyncTarget,
    pub cloud_folders: Vec<CloudFolderInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BioKeyBindingMeta {
    pub slot_id: String,
    pub port_path: String,
    pub baud_rate: u32,
    pub min_score: u16,
    pub bound_slots: Vec<u16>,
    #[serde(default)]
    pub hid_serial: Option<String>,
    #[serde(default)]
    pub preferred_mode: BioKeyMode,
    #[serde(default = "default_true")]
    pub uses_notepad_secret: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BioKeyBindResult {
    pub slot: QuickUnlockSlotInfo,
    pub device: BioKeyDeviceInfo,
    pub bound_slots: Vec<u16>,
}

pub fn bind_biokey_secret(
    transport: &dyn BioKeyTransport,
) -> Result<(BioKeyDeviceInfo, Zeroizing<[u8; 32]>), DaemonError> {
    let key = KeyBytes::random();
    let mut fallback = [0u8; 32];
    fallback.copy_from_slice(key.as_bytes());
    let (device, secret) = transport.bind_and_ensure_secret(&fallback)?;
    Ok((device, secret))
}

pub fn read_verified_biokey_secret(
    transport: &dyn BioKeyTransport,
    min_score: u16,
    allowed_slots: &[u16],
) -> Result<(Zeroizing<[u8; 32]>, u16, u16), DaemonError> {
    let never = AtomicBool::new(false);
    read_verified_biokey_secret_cancellable(transport, min_score, allowed_slots, &never)
}

pub fn read_verified_biokey_secret_cancellable(
    transport: &dyn BioKeyTransport,
    min_score: u16,
    allowed_slots: &[u16],
    cancel: &AtomicBool,
) -> Result<(Zeroizing<[u8; 32]>, u16, u16), DaemonError> {
    let (matched, secret) =
        transport.identify_and_read_secret_cancellable(min_score, allowed_slots, cancel)?;
    Ok((secret, matched.slot_id, matched.score))
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupStatusDto {
    pub targets: Vec<BackupTargetConfig>,
    pub interval_mins: u64,
    pub last_report: Option<BackupRunReport>,
    pub cloud_folders: Vec<CloudFolderInfo>,
}

pub struct DaemonCore {
    db_path: PathBuf,
    keyfile_path: Option<PathBuf>,
    config: DaemonConfig,
    approver: Arc<dyn HitlApprover>,
    bio_gate: Arc<dyn BiometricGate>,
    open_db: Option<KdbxDatabase>,
    read_only: bool,
    active_composite: Option<CompositeKey>,
    last_file_hash: Option<[u8; 32]>,
    last_activity: Option<Instant>,
    quick_unlock: QuickUnlockStore,
    rate_limiter: DomainRateLimiter,
    pending_browser_pairings: BTreeMap<String, (EphemeralSession, String)>,
    paired_browser_sessions: BTreeMap<String, EphemeralSession>,
    leases: BTreeMap<String, AgentLease>,
    gateway_tokens: BTreeMap<String, String>,
    audit: AuditLog,
    sync_target: SyncTarget,
    last_sync_etag: Option<String>,
    last_synced_at: Option<String>,
    backup_targets: Vec<BackupTargetConfig>,
    backup_interval_mins: u64,
    last_backup_at: Option<Instant>,
    last_backup_report: Option<BackupRunReport>,
    loaded_system_ssh_blobs: Vec<Vec<u8>>,
    active_system_ssh_socket: Option<PathBuf>,
    session_ssh_loaded_entries: BTreeSet<Uuid>,
    session_ssh_unloaded_entries: BTreeSet<Uuid>,
    biokey_bindings: BTreeMap<String, BioKeyBindingMeta>,
}

impl Drop for DaemonCore {
    fn drop(&mut self) {
        self.clear_system_ssh_agent_keys();
    }
}

impl DaemonCore {
    pub fn new(
        db_path: PathBuf,
        keyfile_path: Option<PathBuf>,
        config: DaemonConfig,
        approver: Arc<dyn HitlApprover>,
    ) -> Result<Self, DaemonError> {
        match db_path.try_exists() {
            Ok(true) => {}
            Ok(false) => {
                return Err(DaemonError::NotFound(format!(
                    "kdbx database not found: {}",
                    db_path.display()
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {}
            Err(e) => return Err(DaemonError::Io(e)),
        }
        let rate_limiter = DomainRateLimiter::new(
            config.max_distinct_domains_in_window,
            Duration::from_secs(config.domain_window_secs),
            config.max_browser_requests_in_window,
        );
        Ok(Self {
            db_path,
            keyfile_path,
            config,
            approver,
            bio_gate: Arc::new(NativeBiometricGate),
            open_db: None,
            read_only: false,
            active_composite: None,
            last_file_hash: None,
            last_activity: None,
            quick_unlock: QuickUnlockStore::default(),
            rate_limiter,
            pending_browser_pairings: BTreeMap::new(),
            paired_browser_sessions: BTreeMap::new(),
            leases: BTreeMap::new(),
            gateway_tokens: BTreeMap::new(),
            audit: AuditLog::default(),
            sync_target: SyncTarget::None,
            last_sync_etag: None,
            last_synced_at: None,
            backup_targets: Vec::new(),
            backup_interval_mins: 30,
            last_backup_at: Some(Instant::now()),
            last_backup_report: None,
            loaded_system_ssh_blobs: Vec::new(),
            active_system_ssh_socket: None,
            session_ssh_loaded_entries: BTreeSet::new(),
            session_ssh_unloaded_entries: BTreeSet::new(),
            biokey_bindings: BTreeMap::new(),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn set_biometric_gate(&mut self, gate: Arc<dyn BiometricGate>) {
        self.bio_gate = gate;
    }

    pub fn is_locked(&self) -> bool {
        self.open_db.is_none()
    }

    pub fn set_sync_target(&mut self, target: SyncTarget) -> Result<SyncStatusDto, DaemonError> {
        target
            .validate()
            .map_err(|e| DaemonError::InvalidRequest(e.to_string()))?;
        self.sync_target = target;
        self.last_sync_etag = None;
        self.audit
            .record("admin", "sync_config", self.sync_target.kind_name(), "ok");
        Ok(self.sync_status())
    }

    pub fn sync_status(&self) -> SyncStatusDto {
        SyncStatusDto {
            kind: self.sync_target.kind_name().to_string(),
            enabled: self.sync_target.is_enabled(),
            summary: self.sync_target.redacted_summary(),
            last_etag: self.last_sync_etag.clone(),
            last_synced_at: self.last_synced_at.clone(),
            target: self.sync_target.clone(),
            cloud_folders: Vec::new(),
        }
    }

    pub fn discover_cloud_folders(&self) -> Vec<CloudFolderInfo> {
        discover_cloud_folders()
    }

    pub fn set_backup_config(
        &mut self,
        targets: Vec<BackupTargetConfig>,
        interval_mins: Option<u64>,
    ) -> BackupStatusDto {
        self.backup_targets = targets
            .into_iter()
            .filter(|t| !t.path.trim().is_empty())
            .collect();
        if let Some(mins) = interval_mins {
            self.backup_interval_mins = mins.min(1440);
        }
        self.audit.record(
            "admin",
            "multi_backup_config",
            &format!(
                "{} targets, interval={}m",
                self.backup_targets.len(),
                self.backup_interval_mins
            ),
            "ok",
        );
        self.backup_status()
    }

    pub fn backup_status(&self) -> BackupStatusDto {
        BackupStatusDto {
            targets: self.backup_targets.clone(),
            interval_mins: self.backup_interval_mins,
            last_report: self.last_backup_report.clone(),
            cloud_folders: Vec::new(),
        }
    }

    pub fn run_multi_cloud_backups(&mut self, actor: &str) -> BackupRunReport {
        let report = run_multi_cloud_backup(&self.db_path, &self.backup_targets);
        self.last_backup_at = Some(Instant::now());
        if report.copied > 0 || report.failed > 0 {
            let outcome = if report.failed > 0 && report.copied == 0 {
                "error"
            } else {
                "ok"
            };
            self.audit.record(
                actor,
                "multi_backup_run",
                &format!(
                    "copied={},unchanged={},failed={}",
                    report.copied, report.unchanged, report.failed
                ),
                outcome,
            );
        }
        self.last_backup_report = Some(report.clone());
        report
    }

    pub fn check_scheduled_backup(&mut self) {
        if self.is_locked() || self.backup_interval_mins == 0 {
            return;
        }
        if !self
            .backup_targets
            .iter()
            .any(|t| t.enabled && !t.path.trim().is_empty())
        {
            return;
        }
        let Some(last) = self.last_backup_at else {
            self.last_backup_at = Some(Instant::now());
            return;
        };
        if last.elapsed() >= Duration::from_secs(self.backup_interval_mins * 60) {
            let _ = self.run_multi_cloud_backups("scheduler");
        }
    }

    fn ensure_writable(&self) -> Result<(), DaemonError> {
        if self.read_only {
            return Err(DaemonError::ReadOnly);
        }
        Ok(())
    }

    pub fn prepare_remote_sync(
        &mut self,
    ) -> Result<(PathBuf, SyncTarget, CompositeKey, Option<String>, bool), DaemonError> {
        self.check_idle_timeout();
        self.ensure_writable()?;
        let composite = self
            .active_composite
            .clone()
            .ok_or(DaemonError::VaultLocked)?;
        Ok((
            self.db_path.clone(),
            self.sync_target.clone(),
            composite,
            self.last_sync_etag.clone(),
            self.config.backup_before_save,
        ))
    }

    pub fn finish_remote_sync(
        &mut self,
        etag: Option<String>,
        synced_at: String,
        updated_access_token: Option<String>,
        reload_from_disk: bool,
    ) -> Result<(), DaemonError> {
        if let Some(new_tok) = updated_access_token {
            match &mut self.sync_target {
                SyncTarget::OneDrive { access_token, .. }
                | SyncTarget::GoogleDrive { access_token, .. }
                | SyncTarget::Dropbox { access_token, .. } => {
                    *access_token = new_tok;
                }
                _ => {}
            }
        }
        if reload_from_disk {
            if let Some(composite) = &self.active_composite {
                let (db, hash) = open_kdbx_file(&self.db_path, composite)?;
                self.open_db = Some(db);
                self.last_file_hash = Some(hash);
                self.sync_system_ssh_agent_keys();
            }
        }
        self.last_sync_etag = etag;
        self.last_synced_at = Some(synced_at);
        self.touch_activity();
        self.audit
            .record("user", "database_sync", self.sync_target.kind_name(), "ok");
        Ok(())
    }

    pub fn unlock(
        &mut self,
        master_password: Option<&str>,
        keyfile_override: Option<&Path>,
        enable_os_quick_unlock: bool,
    ) -> Result<(), DaemonError> {
        self.unlock_with_options(
            master_password,
            keyfile_override,
            enable_os_quick_unlock,
            false,
        )
    }

    pub fn unlock_with_options(
        &mut self,
        master_password: Option<&str>,
        keyfile_override: Option<&Path>,
        enable_os_quick_unlock: bool,
        read_only: bool,
    ) -> Result<(), DaemonError> {
        let kf_path = keyfile_override.or(self.keyfile_path.as_deref());
        let kf_bytes = match kf_path {
            Some(p) => Some(load_keyfile(p)?),
            None => None,
        };
        let composite = CompositeKey::from_credentials(master_password, kf_bytes.as_deref())?;
        let (db, hash) = open_kdbx_file(&self.db_path, &composite)?;
        if let Some(p) = keyfile_override {
            self.keyfile_path = Some(p.to_path_buf());
        }
        if enable_os_quick_unlock && is_native_os_biometric_available() {
            let (slot_id, label, provider) = default_os_biometric_slot();
            let _ = self
                .quick_unlock
                .enroll_os_biometric(slot_id, label, provider, &composite);
        }
        self.open_db = Some(db);
        self.read_only = read_only;
        self.active_composite = Some(composite);
        self.last_file_hash = Some(hash);
        self.last_activity = Some(Instant::now());
        self.rate_limiter.reset();
        self.session_ssh_loaded_entries.clear();
        self.session_ssh_unloaded_entries.clear();
        self.sync_system_ssh_agent_keys();
        self.audit.record(
            "user",
            "unlock",
            if read_only { "kdbx_ro" } else { "kdbx" },
            "ok",
        );
        Ok(())
    }

    pub fn enroll_quick_unlock_hardware(
        &mut self,
        slot_id: &str,
        label: &str,
        provider: &str,
        hardware_secret: &[u8],
    ) -> Result<QuickUnlockSlotInfo, DaemonError> {
        let composite = self
            .active_composite
            .as_ref()
            .ok_or(DaemonError::VaultLocked)?;
        let info = self.quick_unlock.enroll_hardware_bound(
            slot_id,
            label,
            provider,
            composite,
            hardware_secret,
        )?;
        self.audit.record("hardware", "bio_enroll", slot_id, "ok");
        Ok(info)
    }

    pub fn complete_biokey_bind(
        &mut self,
        port_path: &str,
        baud_rate: u32,
        label: &str,
        min_score: u16,
        device: BioKeyDeviceInfo,
        hardware_secret: &[u8; 32],
    ) -> Result<BioKeyBindResult, DaemonError> {
        self.complete_biokey_bind_with_hid(
            port_path,
            baud_rate,
            label,
            min_score,
            device,
            hardware_secret,
            None,
            BioKeyMode::Auto,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn complete_biokey_bind_with_hid(
        &mut self,
        port_path: &str,
        baud_rate: u32,
        label: &str,
        min_score: u16,
        device: BioKeyDeviceInfo,
        hardware_secret: &[u8; 32],
        hid_serial: Option<String>,
        preferred_mode: BioKeyMode,
    ) -> Result<BioKeyBindResult, DaemonError> {
        let slot_id = format!("biokey:{port_path}");
        let display_label = if label.trim().is_empty() {
            "BioKey".to_string()
        } else {
            label.trim().to_string()
        };
        let bound_slots = device.slots.clone();
        let slot =
            self.enroll_quick_unlock_hardware(&slot_id, &display_label, "biokey", hardware_secret)?;
        self.biokey_bindings.insert(
            slot_id.clone(),
            BioKeyBindingMeta {
                slot_id,
                port_path: port_path.to_string(),
                baud_rate,
                min_score,
                bound_slots: bound_slots.clone(),
                hid_serial,
                preferred_mode,
                uses_notepad_secret: true,
            },
        );
        self.audit
            .record("hardware", "biokey_bind", port_path, "ok");
        Ok(BioKeyBindResult {
            slot,
            device,
            bound_slots,
        })
    }

    pub fn complete_biokey_hid_bind(
        &mut self,
        hid_serial: &str,
        label: &str,
        min_score: u16,
        bound_slots: Vec<u16>,
    ) -> Result<BioKeyBindResult, DaemonError> {
        let composite = self
            .active_composite
            .as_ref()
            .ok_or(DaemonError::VaultLocked)?;
        let serial = hid_serial.trim();
        if serial.is_empty() {
            return Err(DaemonError::InvalidRequest(
                "BioKey HID serial is required".to_string(),
            ));
        }
        let slot_id = format!("biokey-hid:{serial}");
        let display_label = if label.trim().is_empty() {
            "BioKey HID".to_string()
        } else {
            label.trim().to_string()
        };
        let slot =
            self.quick_unlock
                .enroll_os_biometric(&slot_id, &display_label, "biokey", composite)?;
        self.biokey_bindings.insert(
            slot_id.clone(),
            BioKeyBindingMeta {
                slot_id,
                port_path: format!("hid://{serial}"),
                baud_rate: 57_600,
                min_score,
                bound_slots: bound_slots.clone(),
                hid_serial: Some(serial.to_string()),
                preferred_mode: BioKeyMode::Hid,
                uses_notepad_secret: false,
            },
        );
        let template_count = u16::try_from(bound_slots.len()).unwrap_or(u16::MAX);
        let device = BioKeyDeviceInfo {
            port_path: format!("hid://{serial}"),
            baud_rate: 57_600,
            system_id: 0,
            capacity: 200,
            slots: bound_slots.clone(),
            template_count,
            security_level: 3,
            packet_size_bytes: 64,
            sensor_ok: true,
        };
        self.audit
            .record("hardware", "biokey_hid_bind", serial, "ok");
        Ok(BioKeyBindResult {
            slot,
            device,
            bound_slots,
        })
    }

    pub fn unlock_biokey_hid_verified(
        &mut self,
        slot_id: &str,
        finger_slot: u16,
        score: u16,
        read_only: bool,
    ) -> Result<(), DaemonError> {
        let meta = self
            .biokey_bindings
            .get(slot_id)
            .cloned()
            .ok_or_else(|| DaemonError::NotFound(format!("BioKey binding {slot_id}")))?;
        if score < meta.min_score {
            self.audit
                .record("biometric", "biokey_hid_unlock", slot_id, "denied");
            return Err(DaemonError::Unauthorized(format!(
                "BioKey HID score {score} below threshold {}",
                meta.min_score
            )));
        }
        if !meta.bound_slots.is_empty() && !meta.bound_slots.contains(&finger_slot) {
            self.audit
                .record("biometric", "biokey_hid_unlock", slot_id, "denied");
            return Err(DaemonError::Unauthorized(format!(
                "BioKey HID slot #{finger_slot} is not bound to this WirePass database"
            )));
        }
        let composite = self.quick_unlock.unlock_os_biometric(slot_id, || Ok(()))?;
        let (db, hash) = open_kdbx_file(&self.db_path, &composite)?;
        self.open_db = Some(db);
        self.read_only = read_only;
        self.active_composite = Some(composite);
        self.last_file_hash = Some(hash);
        self.last_activity = Some(Instant::now());
        self.rate_limiter.reset();
        self.session_ssh_loaded_entries.clear();
        self.session_ssh_unloaded_entries.clear();
        self.sync_system_ssh_agent_keys();
        self.audit
            .record("biometric", "biokey_hid_unlock", slot_id, "ok");
        Ok(())
    }

    pub fn get_biokey_binding(&self, slot_id: &str) -> Option<BioKeyBindingMeta> {
        self.biokey_bindings.get(slot_id).cloned()
    }

    pub fn bind_biokey_with_transport(
        &mut self,
        port_path: &str,
        baud_rate: u32,
        label: &str,
        min_score: u16,
        transport: &dyn BioKeyTransport,
    ) -> Result<BioKeyBindResult, DaemonError> {
        if self.active_composite.is_none() {
            return Err(DaemonError::VaultLocked);
        }
        let (device, secret) = bind_biokey_secret(transport)?;
        self.complete_biokey_bind(port_path, baud_rate, label, min_score, device, &secret)
    }

    pub fn unlock_biokey_with_transport(
        &mut self,
        slot_id: &str,
        min_score: u16,
        read_only: bool,
        transport: &dyn BioKeyTransport,
    ) -> Result<(), DaemonError> {
        let allowed_slots = self
            .biokey_bindings
            .get(slot_id)
            .map(|b| b.bound_slots.clone())
            .unwrap_or_default();
        let (secret, _finger_slot, _score) =
            read_verified_biokey_secret(transport, min_score, &allowed_slots)?;
        self.unlock_quick_hardware(slot_id, &secret[..], read_only)
    }

    pub fn has_os_biometric_slot(&self, slot_id: &str) -> bool {
        self.quick_unlock.has_os_biometric_slot(slot_id)
    }

    pub fn record_audit_denied(&mut self, actor: &str, action: &str, target: &str) {
        self.audit.record(actor, action, target, "denied");
    }

    pub fn unlock_quick(
        &mut self,
        slot_id: &str,
        hardware_secret: Option<&[u8]>,
    ) -> Result<(), DaemonError> {
        match hardware_secret {
            Some(sec) => self.unlock_quick_hardware(slot_id, sec, false),
            None => self.unlock_quick_os_verified(slot_id, false, || {
                verify_native_os_biometric("解锁 WirePass").map_err(DaemonError::Bio)
            }),
        }
    }

    pub fn unlock_quick_hardware(
        &mut self,
        slot_id: &str,
        hardware_secret: &[u8],
        read_only: bool,
    ) -> Result<(), DaemonError> {
        let composite = self
            .quick_unlock
            .unlock_hardware_bound(slot_id, hardware_secret)?;
        let (db, hash) = open_kdbx_file(&self.db_path, &composite)?;
        self.open_db = Some(db);
        self.read_only = read_only;
        self.active_composite = Some(composite);
        self.last_file_hash = Some(hash);
        self.last_activity = Some(Instant::now());
        self.rate_limiter.reset();
        self.session_ssh_loaded_entries.clear();
        self.session_ssh_unloaded_entries.clear();
        self.sync_system_ssh_agent_keys();
        self.audit
            .record("biometric", "unlock_quick", slot_id, "ok");
        Ok(())
    }

    pub fn unlock_quick_os_verified(
        &mut self,
        slot_id: &str,
        read_only: bool,
        verify: impl FnOnce() -> Result<(), DaemonError>,
    ) -> Result<(), DaemonError> {
        let composite = self.quick_unlock.unlock_os_biometric(slot_id, verify)?;
        let (db, hash) = open_kdbx_file(&self.db_path, &composite)?;
        self.open_db = Some(db);
        self.read_only = read_only;
        self.active_composite = Some(composite);
        self.last_file_hash = Some(hash);
        self.last_activity = Some(Instant::now());
        self.rate_limiter.reset();
        self.session_ssh_loaded_entries.clear();
        self.session_ssh_unloaded_entries.clear();
        self.sync_system_ssh_agent_keys();
        self.audit
            .record("biometric", "unlock_quick", slot_id, "ok");
        Ok(())
    }

    pub fn lock(&mut self, reason: &str) {
        self.lock_with_options(reason, None);
    }

    pub fn lock_with_options(&mut self, reason: &str, clear_ssh_override: Option<bool>) {
        let should_clear = clear_ssh_override.unwrap_or(self.config.clear_ssh_agent_on_lock);
        let already_locked = self.open_db.is_none() && self.active_composite.is_none();
        let has_ssh = !self.loaded_system_ssh_blobs.is_empty();
        if already_locked && (!should_clear || !has_ssh) {
            return;
        }
        if should_clear {
            self.clear_system_ssh_agent_keys();
        }
        self.open_db = None;
        self.read_only = false;
        self.active_composite = None;
        self.last_activity = None;
        self.leases.clear();
        self.gateway_tokens.clear();
        self.session_ssh_loaded_entries.clear();
        self.session_ssh_unloaded_entries.clear();
        clear_clipboard_if_ours();
        self.audit.record("daemon", "lock", reason, "ok");
    }

    pub fn clear_ssh_agent_keys(&mut self) {
        if let Some(db) = self.open_db.as_ref() {
            for (entry, _, _) in db.all_entries(false) {
                if entry_has_ssh_key(entry, &db.binaries) {
                    self.session_ssh_unloaded_entries.insert(entry.uuid);
                }
            }
        }
        self.session_ssh_loaded_entries.clear();
        self.clear_system_ssh_agent_keys();
    }

    fn is_entry_ssh_active(
        &self,
        entry: &KdbxEntry,
        binaries: &BTreeMap<usize, KdbxBinary>,
    ) -> bool {
        if self.session_ssh_unloaded_entries.contains(&entry.uuid) {
            return false;
        }
        if self.session_ssh_loaded_entries.contains(&entry.uuid) {
            return entry_has_ssh_key(entry, binaries);
        }
        let policy = parse_entry_ssh_policy(entry, binaries);
        policy.allowed && policy.add_on_open && entry_has_ssh_key(entry, binaries)
    }

    fn collect_unlocked_ssh_keys(&self) -> Vec<ExtractedSshKey> {
        let Some(db) = self.open_db.as_ref() else {
            return Vec::new();
        };
        let mut keys = Vec::new();
        for (entry, _, _) in db.all_entries(false) {
            if self.is_entry_ssh_active(entry, &db.binaries) {
                keys.extend(extract_entry_ssh_keys_for_load(entry, &db.binaries));
            }
        }
        keys
    }

    pub fn list_loaded_ssh_entries(&self) -> Vec<LoadedSshEntryDto> {
        let Some(db) = self.open_db.as_ref() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (entry, _, path) in db.all_entries(false) {
            if self.is_entry_ssh_active(entry, &db.binaries) {
                let policy = parse_entry_ssh_policy(entry, &db.binaries);
                out.push(LoadedSshEntryDto {
                    uuid: entry.uuid,
                    title: entry.title().to_string(),
                    group_path: path,
                    auto_load: policy.allowed && policy.add_on_open,
                    attachment_name: policy.attachment_name,
                });
            }
        }
        out
    }

    fn sync_system_ssh_agent_keys(&mut self) {
        self.clear_system_ssh_agent_keys();
        if !self.config.sync_system_ssh_agent || self.open_db.is_none() {
            return;
        }
        let keys = self.collect_unlocked_ssh_keys();
        if keys.is_empty() {
            return;
        }
        let Some(sock) = resolve_system_ssh_agent_socket(
            self.config.system_ssh_agent_socket.as_deref(),
            self.config.own_ssh_agent_socket.as_deref(),
        ) else {
            return;
        };
        let added = add_keys_to_system_agent(&sock, &keys);
        if !added.is_empty() {
            let count = added.len();
            self.active_system_ssh_socket = Some(sock);
            self.loaded_system_ssh_blobs = added;
            self.audit
                .record("daemon", "ssh_agent_load", &format!("{count} keys"), "ok");
        }
    }

    fn clear_system_ssh_agent_keys(&mut self) {
        if self.loaded_system_ssh_blobs.is_empty() {
            self.active_system_ssh_socket = None;
            return;
        }
        let blobs = std::mem::take(&mut self.loaded_system_ssh_blobs);
        let sock = self.active_system_ssh_socket.take().or_else(|| {
            resolve_system_ssh_agent_socket(
                self.config.system_ssh_agent_socket.as_deref(),
                self.config.own_ssh_agent_socket.as_deref(),
            )
        });
        let count = blobs.len();
        if let Some(s) = sock {
            remove_blobs_from_system_agent(&s, &blobs);
        }
        self.audit
            .record("daemon", "ssh_agent_clear", &format!("{count} keys"), "ok");
    }

    pub fn forget_quick_unlock(&mut self) {
        self.quick_unlock.clear();
        self.biokey_bindings.clear();
        self.audit
            .record("admin", "quick_unlock_clear", "all", "ok");
    }

    pub fn update_config(
        &mut self,
        warm_ttl_secs: Option<u64>,
        max_distinct_domains: Option<usize>,
        backup_before_save: Option<bool>,
        sync_system_ssh_agent: Option<bool>,
        clear_ssh_agent_on_lock: Option<bool>,
        reset_circuit: bool,
    ) {
        if let Some(secs) = warm_ttl_secs {
            self.config.warm_ttl_secs = secs.clamp(30, 86_400);
        }
        if let Some(limit) = max_distinct_domains {
            self.config.max_distinct_domains_in_window = limit.clamp(2, 50);
            self.rate_limiter = DomainRateLimiter::new(
                self.config.max_distinct_domains_in_window,
                Duration::from_secs(self.config.domain_window_secs),
                self.config.max_browser_requests_in_window,
            );
        } else if reset_circuit {
            self.rate_limiter.reset();
        }
        if let Some(b) = backup_before_save {
            self.config.backup_before_save = b;
        }
        if let Some(clear_ssh) = clear_ssh_agent_on_lock {
            self.config.clear_ssh_agent_on_lock = clear_ssh;
        }
        if let Some(sync_ssh) = sync_system_ssh_agent {
            if self.config.sync_system_ssh_agent != sync_ssh {
                self.config.sync_system_ssh_agent = sync_ssh;
                if sync_ssh {
                    self.sync_system_ssh_agent_keys();
                } else {
                    self.clear_system_ssh_agent_keys();
                }
            }
        }
        self.audit.record(
            "admin",
            "config_update",
            &format!(
                "warm_ttl_secs={},max_domains={},sync_ssh={},clear_ssh_on_lock={}",
                self.config.warm_ttl_secs,
                self.config.max_distinct_domains_in_window,
                self.config.sync_system_ssh_agent,
                self.config.clear_ssh_agent_on_lock
            ),
            "ok",
        );
    }

    pub fn check_idle_timeout(&mut self) {
        if let Some(last) = self.last_activity {
            if last.elapsed() > Duration::from_secs(self.config.warm_ttl_secs) {
                self.lock("idle_timeout");
            }
        }
    }

    pub fn touch_activity(&mut self) {
        if self.open_db.is_some() {
            self.last_activity = Some(Instant::now());
        }
    }

    pub fn status(&mut self) -> DaemonStatus {
        self.check_idle_timeout();
        let (db_name, entry_count, group_count) = match &self.open_db {
            Some(db) => (
                db.meta.database_name.clone(),
                db.all_entries(false).len(),
                count_groups(&db.root),
            ),
            None => (
                self.db_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("WirePass")
                    .to_string(),
                0,
                0,
            ),
        };
        DaemonStatus {
            locked: self.open_db.is_none(),
            read_only: self.open_db.is_some() && self.read_only,
            db_path: self.db_path.to_string_lossy().into_owned(),
            keyfile_path: self
                .keyfile_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            db_name,
            entry_count,
            group_count,
            quick_unlock_slots: self.quick_unlock.list(),
            circuit_tripped: self.rate_limiter.is_tripped(),
            active_leases: self.leases.len(),
            audit_entries: self.audit.events().len(),
            warm_ttl_secs: self.config.warm_ttl_secs,
            max_distinct_domains_in_window: self.config.max_distinct_domains_in_window,
            backup_before_save: self.config.backup_before_save,
            sync_system_ssh_agent: self.config.sync_system_ssh_agent,
            clear_ssh_agent_on_lock: self.config.clear_ssh_agent_on_lock,
            ssh_loaded_keys: self.loaded_system_ssh_blobs.len(),
        }
    }

    fn persist_with_merge(&mut self) -> Result<MergeReport, DaemonError> {
        self.ensure_writable()?;
        let mut report = MergeReport::default();
        let composite = self
            .active_composite
            .as_ref()
            .ok_or(DaemonError::VaultLocked)?
            .clone();

        if let Ok(disk_bytes) = fs::read(&self.db_path) {
            let disk_hash = file_sha256(&disk_bytes);
            if self.last_file_hash.is_some_and(|h| h != disk_hash) {
                if let Ok((remote_db, _)) = open_kdbx_file(&self.db_path, &composite) {
                    if let Some(db) = self.open_db.as_mut() {
                        report = db.merge_from(&remote_db);
                    }
                }
            }
        }

        let db = self.open_db.as_ref().ok_or(DaemonError::VaultLocked)?;
        let new_hash = save_kdbx4_atomic(
            &self.db_path,
            db,
            &composite,
            self.config.backup_before_save,
        )?;
        self.last_file_hash = Some(new_hash);
        if self
            .backup_targets
            .iter()
            .any(|t| t.enabled && !t.path.trim().is_empty())
        {
            let _ = self.run_multi_cloud_backups("auto_save");
        }
        Ok(report)
    }

    pub fn merge_external_changes(&mut self) -> Result<MergeReport, DaemonError> {
        self.check_idle_timeout();
        self.ensure_writable()?;
        let composite = self
            .active_composite
            .as_ref()
            .ok_or(DaemonError::VaultLocked)?
            .clone();
        let disk_bytes = fs::read(&self.db_path)?;
        let disk_hash = file_sha256(&disk_bytes);
        if self.last_file_hash == Some(disk_hash) {
            self.touch_activity();
            return Ok(MergeReport::default());
        }
        let (remote_db, _) = open_kdbx_file(&self.db_path, &composite)?;
        let report = if let Some(db) = self.open_db.as_mut() {
            db.merge_from(&remote_db)
        } else {
            return Err(DaemonError::VaultLocked);
        };
        self.open_db = Some(remote_db);
        self.last_file_hash = Some(disk_hash);
        self.sync_system_ssh_agent_keys();
        self.touch_activity();
        self.audit.record("sync", "kdbx_merge", "reload", "ok");
        Ok(report)
    }

    pub fn list_groups(&mut self) -> Result<GroupNodeDto, DaemonError> {
        self.check_idle_timeout();
        let db = self.open_db.as_ref().ok_or(DaemonError::VaultLocked)?;
        let bin_uuid = db.active_recycle_bin();
        Ok(build_group_dto(&db.root, bin_uuid))
    }

    pub fn create_group(
        &mut self,
        name: &str,
        parent_uuid: Option<Uuid>,
    ) -> Result<GroupNodeDto, DaemonError> {
        self.check_idle_timeout();
        self.ensure_writable()?;
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(DaemonError::InvalidRequest("empty group name".to_string()));
        }
        let new_group = KdbxGroup::new(trimmed);
        let new_uuid = new_group.uuid;
        {
            let db = self.open_db.as_mut().ok_or(DaemonError::VaultLocked)?;
            let parent = match parent_uuid {
                Some(pid) => db
                    .root
                    .find_group_mut(pid)
                    .ok_or_else(|| DaemonError::NotFound(pid.to_string()))?,
                None => &mut db.root,
            };
            parent.groups.push(new_group);
        }
        self.persist_with_merge()?;
        self.touch_activity();
        self.audit.record("admin", "group_create", trimmed, "ok");
        let db = self.open_db.as_ref().ok_or(DaemonError::VaultLocked)?;
        let created = db
            .root
            .find_group(new_uuid)
            .ok_or_else(|| DaemonError::NotFound(new_uuid.to_string()))?;
        Ok(build_group_dto(created, db.active_recycle_bin()))
    }

    pub fn list_entries(
        &mut self,
        include_recycle_bin: bool,
    ) -> Result<Vec<EntrySummaryDto>, DaemonError> {
        self.search_entries(include_recycle_bin, None)
    }

    pub fn search_entries(
        &mut self,
        include_recycle_bin: bool,
        query: Option<&str>,
    ) -> Result<Vec<EntrySummaryDto>, DaemonError> {
        self.check_idle_timeout();
        let db = self.open_db.as_ref().ok_or(DaemonError::VaultLocked)?;
        let bin_uuid = db.active_recycle_bin();
        let q = query.map(str::trim).filter(|s| !s.is_empty());
        let out = db
            .all_entries(include_recycle_bin)
            .into_iter()
            .filter(|(entry, _, path)| match q {
                Some(term) => entry.matches_query(term, path),
                None => true,
            })
            .map(|(entry, gid, path)| {
                let ssh_loaded = self.is_entry_ssh_active(entry, &db.binaries);
                let mut dto = to_entry_summary(
                    entry,
                    &db.binaries,
                    gid,
                    &path,
                    bin_uuid == Some(gid),
                    ssh_loaded,
                );
                if let Some(term) = q {
                    dto.match_snippet = entry.search_snippet(term);
                }
                dto
            })
            .collect();
        Ok(out)
    }

    pub fn get_entry_detail(&mut self, uuid: Uuid) -> Result<EntryDetailDto, DaemonError> {
        self.check_idle_timeout();
        let db = self.open_db.as_ref().ok_or(DaemonError::VaultLocked)?;
        let (entry, gid, path) = db
            .root
            .find_entry(uuid)
            .ok_or_else(|| DaemonError::NotFound(uuid.to_string()))?;
        let ssh_loaded = self.is_entry_ssh_active(entry, &db.binaries);
        let dto = to_entry_detail(entry, &db.binaries, gid, &path, ssh_loaded);
        self.touch_activity();
        self.audit
            .record("admin", "entry_read", &dto.reference, "ok");
        Ok(dto)
    }

    pub fn get_entry_attachment(
        &mut self,
        uuid: Uuid,
        name: &str,
    ) -> Result<AttachmentContentDto, DaemonError> {
        self.check_idle_timeout();
        let db = self.open_db.as_ref().ok_or(DaemonError::VaultLocked)?;
        let bin = db
            .get_entry_attachment(uuid, name)
            .ok_or_else(|| DaemonError::NotFound(format!("attachment not found: {name}")))?;
        let (mime, preview) = guess_attachment_mime_and_preview(name, &bin.data);
        let dto = AttachmentContentDto {
            name: name.to_string(),
            size_bytes: bin.data.len(),
            mime_type: mime.to_string(),
            preview_kind: preview.to_string(),
            data: bin.data.to_vec(),
        };
        self.touch_activity();
        self.audit.record("admin", "attachment_read", name, "ok");
        Ok(dto)
    }

    pub fn get_entry_history_attachment(
        &mut self,
        uuid: Uuid,
        history_index: usize,
        name: &str,
    ) -> Result<AttachmentContentDto, DaemonError> {
        self.check_idle_timeout();
        let db = self.open_db.as_ref().ok_or(DaemonError::VaultLocked)?;
        let bin = db
            .get_entry_history_attachment(uuid, history_index, name)
            .ok_or_else(|| {
                DaemonError::NotFound(format!("history attachment not found: {name}"))
            })?;
        let (mime, preview) = guess_attachment_mime_and_preview(name, &bin.data);
        let dto = AttachmentContentDto {
            name: name.to_string(),
            size_bytes: bin.data.len(),
            mime_type: mime.to_string(),
            preview_kind: preview.to_string(),
            data: bin.data.to_vec(),
        };
        self.touch_activity();
        self.audit
            .record("admin", "history_attachment_read", name, "ok");
        Ok(dto)
    }

    pub fn put_entry_attachment(
        &mut self,
        uuid: Uuid,
        name: String,
        data: Vec<u8>,
    ) -> Result<EntryDetailDto, DaemonError> {
        self.check_idle_timeout();
        self.ensure_writable()?;
        let clean_name = name.trim().to_string();
        if clean_name.is_empty()
            || clean_name.contains('/')
            || clean_name.contains('\\')
            || clean_name.eq_ignore_ascii_case(KEEAGENT_SETTINGS_ATTACHMENT)
        {
            return Err(DaemonError::InvalidRequest(
                "invalid attachment name".to_string(),
            ));
        }
        if data.len() > 50 * 1024 * 1024 {
            return Err(DaemonError::InvalidRequest(
                "attachment exceeds 50 MiB limit".to_string(),
            ));
        }
        {
            let db = self.open_db.as_mut().ok_or(DaemonError::VaultLocked)?;
            if !db.set_entry_attachment(uuid, clean_name.clone(), data) {
                return Err(DaemonError::NotFound(uuid.to_string()));
            }
        }
        self.persist_with_merge()?;
        self.sync_system_ssh_agent_keys();
        self.touch_activity();
        self.audit
            .record("admin", "attachment_add", &clean_name, "ok");
        self.get_entry_detail(uuid)
    }

    pub fn delete_entry_attachment(
        &mut self,
        uuid: Uuid,
        name: &str,
    ) -> Result<EntryDetailDto, DaemonError> {
        self.check_idle_timeout();
        self.ensure_writable()?;
        {
            let db = self.open_db.as_mut().ok_or(DaemonError::VaultLocked)?;
            if !db.remove_entry_attachment(uuid, name) {
                return Err(DaemonError::NotFound(format!(
                    "attachment not found: {name}"
                )));
            }
        }
        self.persist_with_merge()?;
        self.sync_system_ssh_agent_keys();
        self.touch_activity();
        self.audit.record("admin", "attachment_delete", name, "ok");
        self.get_entry_detail(uuid)
    }

    pub fn restore_entry_history(
        &mut self,
        uuid: Uuid,
        history_index: usize,
    ) -> Result<EntryDetailDto, DaemonError> {
        self.check_idle_timeout();
        self.ensure_writable()?;
        {
            let db = self.open_db.as_mut().ok_or(DaemonError::VaultLocked)?;
            if !db.restore_entry_history(uuid, history_index) {
                return Err(DaemonError::NotFound(format!(
                    "history snapshot {history_index} not found"
                )));
            }
        }
        self.persist_with_merge()?;
        self.sync_system_ssh_agent_keys();
        self.touch_activity();
        self.audit.record(
            "admin",
            "history_restore",
            &format!("{uuid}#{history_index}"),
            "ok",
        );
        self.get_entry_detail(uuid)
    }

    pub fn delete_entry_history(
        &mut self,
        uuid: Uuid,
        history_index: usize,
    ) -> Result<EntryDetailDto, DaemonError> {
        self.check_idle_timeout();
        self.ensure_writable()?;
        {
            let db = self.open_db.as_mut().ok_or(DaemonError::VaultLocked)?;
            if !db.delete_entry_history(uuid, history_index) {
                return Err(DaemonError::NotFound(format!(
                    "history snapshot {history_index} not found"
                )));
            }
        }
        self.persist_with_merge()?;
        self.touch_activity();
        self.audit.record(
            "admin",
            "history_delete",
            &format!("{uuid}#{history_index}"),
            "ok",
        );
        self.get_entry_detail(uuid)
    }

    pub fn set_entry_ssh_policy(
        &mut self,
        uuid: Uuid,
        input: EntrySshPolicyInput,
    ) -> Result<EntryDetailDto, DaemonError> {
        self.check_idle_timeout();
        self.ensure_writable()?;
        let policy = EntrySshPolicy {
            allowed: input.allowed,
            add_on_open: input.allowed && input.add_on_open,
            remove_on_close: input.remove_on_close,
            confirm: input.confirm,
            attachment_name: input
                .attachment_name
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        };
        let xml = serialize_keeagent_settings_xml(&policy);
        {
            let db = self.open_db.as_mut().ok_or(DaemonError::VaultLocked)?;
            if let Some(entry) = db.root.find_entry_mut(uuid) {
                entry.custom_data.remove("KPXC_SSH_AGENT_SETTINGS");
                entry.custom_data.remove("KeeAgent.Settings");
            } else {
                return Err(DaemonError::NotFound(uuid.to_string()));
            }
            let _ = db.set_entry_attachment_silent(
                uuid,
                KEEAGENT_SETTINGS_ATTACHMENT.to_string(),
                xml,
                false,
            );
        }
        self.session_ssh_loaded_entries.remove(&uuid);
        self.session_ssh_unloaded_entries.remove(&uuid);
        self.persist_with_merge()?;
        self.sync_system_ssh_agent_keys();
        self.touch_activity();
        self.audit
            .record("admin", "ssh_policy_update", &uuid.to_string(), "ok");
        self.get_entry_detail(uuid)
    }

    pub fn load_entry_ssh_key(&mut self, uuid: Uuid) -> Result<EntryDetailDto, DaemonError> {
        self.check_idle_timeout();
        let has_key = {
            let db = self.open_db.as_ref().ok_or(DaemonError::VaultLocked)?;
            let (entry, _, _) = db
                .root
                .find_entry(uuid)
                .ok_or_else(|| DaemonError::NotFound(uuid.to_string()))?;
            entry_has_ssh_key(entry, &db.binaries)
        };
        if !has_key {
            return Err(DaemonError::InvalidRequest(
                "entry has no SSH private key".to_string(),
            ));
        }
        self.session_ssh_unloaded_entries.remove(&uuid);
        self.session_ssh_loaded_entries.insert(uuid);
        self.sync_system_ssh_agent_keys();
        self.touch_activity();
        self.audit
            .record("user", "ssh_entry_load", &uuid.to_string(), "ok");
        self.get_entry_detail(uuid)
    }

    pub fn unload_entry_ssh_key(&mut self, uuid: Uuid) -> Result<EntryDetailDto, DaemonError> {
        self.check_idle_timeout();
        {
            let db = self.open_db.as_ref().ok_or(DaemonError::VaultLocked)?;
            if db.root.find_entry(uuid).is_none() {
                return Err(DaemonError::NotFound(uuid.to_string()));
            }
        }
        self.session_ssh_loaded_entries.remove(&uuid);
        self.session_ssh_unloaded_entries.insert(uuid);
        self.sync_system_ssh_agent_keys();
        self.touch_activity();
        self.audit
            .record("user", "ssh_entry_unload", &uuid.to_string(), "ok");
        self.get_entry_detail(uuid)
    }

    pub fn create_entry(
        &mut self,
        input: EntryMutationInput,
    ) -> Result<EntryDetailDto, DaemonError> {
        self.check_idle_timeout();
        self.ensure_writable()?;
        let title = input.title.trim();
        if title.is_empty() {
            return Err(DaemonError::InvalidRequest("title required".to_string()));
        }
        let mut entry = KdbxEntry::new(title);
        apply_mutation_fields(&mut entry, &input);
        let entry_id = entry.uuid;
        {
            let db = self.open_db.as_mut().ok_or(DaemonError::VaultLocked)?;
            let target_gid = if let Some(gid) = input.group_uuid {
                gid
            } else if let Some(name) = input.group_name.as_deref().filter(|s| !s.trim().is_empty())
            {
                db.ensure_group_by_name(name.trim())
            } else {
                db.root
                    .groups
                    .first()
                    .map(|g| g.uuid)
                    .unwrap_or(db.root.uuid)
            };
            let group = db
                .root
                .find_group_mut(target_gid)
                .ok_or_else(|| DaemonError::NotFound(target_gid.to_string()))?;
            group.entries.push(entry);
        }
        self.persist_with_merge()?;
        self.sync_system_ssh_agent_keys();
        self.touch_activity();
        self.audit.record("admin", "entry_create", title, "ok");
        self.get_entry_detail(entry_id)
    }

    pub fn update_entry(
        &mut self,
        uuid: Uuid,
        input: EntryMutationInput,
    ) -> Result<EntryDetailDto, DaemonError> {
        self.check_idle_timeout();
        self.ensure_writable()?;
        {
            let db = self.open_db.as_mut().ok_or(DaemonError::VaultLocked)?;
            let max_hist = db.meta.history_max_items;
            let entry = db
                .root
                .find_entry_mut(uuid)
                .ok_or_else(|| DaemonError::NotFound(uuid.to_string()))?;
            entry.push_history_snapshot(max_hist);
            apply_mutation_fields(entry, &input);
            entry.times.last_modification_time = Utc::now();
        }
        self.persist_with_merge()?;
        self.sync_system_ssh_agent_keys();
        self.touch_activity();
        self.audit
            .record("admin", "entry_update", &uuid.to_string(), "ok");
        self.get_entry_detail(uuid)
    }

    pub fn clone_entry(
        &mut self,
        uuid: Uuid,
        title_override: Option<String>,
    ) -> Result<EntryDetailDto, DaemonError> {
        self.check_idle_timeout();
        self.ensure_writable()?;
        let new_uuid = Uuid::new_v4();
        let cloned_title: String;
        {
            let db = self.open_db.as_mut().ok_or(DaemonError::VaultLocked)?;
            let (source_entry, group_uuid, _) = db
                .root
                .find_entry(uuid)
                .ok_or_else(|| DaemonError::NotFound(uuid.to_string()))?;
            let mut copy = source_entry.clone();
            copy.uuid = new_uuid;
            copy.history.clear();
            let now = Utc::now();
            copy.times.creation_time = now;
            copy.times.last_modification_time = now;
            copy.times.last_access_time = now;
            cloned_title = title_override
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("{} - Copy", copy.title()));
            copy.set_str("Title", &cloned_title, false);
            let group = db
                .root
                .find_group_mut(group_uuid)
                .ok_or_else(|| DaemonError::NotFound(group_uuid.to_string()))?;
            group.entries.push(copy);
        }
        self.persist_with_merge()?;
        self.sync_system_ssh_agent_keys();
        self.touch_activity();
        self.audit
            .record("admin", "entry_clone", &cloned_title, "ok");
        self.get_entry_detail(new_uuid)
    }

    pub fn delete_entry(&mut self, uuid: Uuid, permanent: bool) -> Result<(), DaemonError> {
        self.check_idle_timeout();
        self.ensure_writable()?;
        {
            let db = self.open_db.as_mut().ok_or(DaemonError::VaultLocked)?;
            db.delete_entry(uuid, permanent)?;
        }
        self.persist_with_merge()?;
        self.sync_system_ssh_agent_keys();
        self.touch_activity();
        self.audit
            .record("admin", "entry_delete", &uuid.to_string(), "ok");
        Ok(())
    }

    pub fn entry_totp(&mut self, reference_or_uuid: &str) -> Result<(String, u64), DaemonError> {
        self.check_idle_timeout();
        let db = self.open_db.as_ref().ok_or(DaemonError::VaultLocked)?;
        let (entry, _, _) = db
            .resolve_reference(reference_or_uuid)
            .ok_or_else(|| DaemonError::NotFound(reference_or_uuid.to_string()))?;
        let secret = entry
            .totp_secret()
            .ok_or_else(|| DaemonError::NotFound("entry has no TOTP configured".to_string()))?;
        let now = Utc::now().timestamp().max(0) as u64;
        let code = generate_totp(&secret, now, 6, 30, TotpAlgorithm::Sha1)?;
        let remaining = 30 - (now % 30);
        self.touch_activity();
        Ok((code, remaining))
    }

    pub fn list_cli_entries(
        &mut self,
        group_filter: Option<&str>,
        search: Option<&str>,
        ai_only: bool,
    ) -> Result<Vec<EntrySummaryDto>, DaemonError> {
        let gf = group_filter.map(|s| s.trim().to_ascii_lowercase());
        if ai_only {
            let all = self.search_entries(false, None)?;
            let q = search
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            return Ok(all
                .into_iter()
                .filter(|item| {
                    if !(item.ai_policy.allow_run || item.ai_policy.allow_proxy) {
                        return false;
                    }
                    if let Some(g) = &gf {
                        if !item.group_path.to_ascii_lowercase().contains(g) {
                            return false;
                        }
                    }
                    if let Some(needle) = &q {
                        let matched = item.title.to_ascii_lowercase().contains(needle)
                            || item.group_path.to_ascii_lowercase().contains(needle)
                            || item.username.to_ascii_lowercase().contains(needle)
                            || item.url.to_ascii_lowercase().contains(needle)
                            || item
                                .urls
                                .iter()
                                .any(|u| u.to_ascii_lowercase().contains(needle))
                            || item
                                .tags
                                .iter()
                                .any(|t| t.to_ascii_lowercase().contains(needle));
                        if !matched {
                            return false;
                        }
                    }
                    true
                })
                .map(|mut item| {
                    item.match_snippet = None;
                    item
                })
                .collect());
        }
        let all = self.search_entries(false, search)?;
        Ok(all
            .into_iter()
            .filter(|item| {
                if let Some(g) = &gf {
                    if !item.group_path.to_ascii_lowercase().contains(g) {
                        return false;
                    }
                }
                true
            })
            .collect())
    }

    pub fn grant_lease(
        &mut self,
        caller: &str,
        allowed_entries: Vec<String>,
        ttl_secs: u64,
        max_uses: u32,
    ) -> Result<AgentLease, DaemonError> {
        self.grant_scoped_lease(
            caller,
            LeaseScopeInput {
                allowed_entries,
                allowed_actions: Vec::new(),
                allowed_methods: Vec::new(),
                allowed_path_prefixes: Vec::new(),
                ttl_secs,
                max_uses,
            },
        )
    }

    pub fn grant_scoped_lease(
        &mut self,
        caller: &str,
        scope: LeaseScopeInput,
    ) -> Result<AgentLease, DaemonError> {
        self.check_idle_timeout();
        let db = self.open_db.as_ref().ok_or(DaemonError::VaultLocked)?;
        let mut allowed_entry_uuids = Vec::new();
        let mut entry_versions = BTreeMap::new();
        for reference in &scope.allowed_entries {
            if let Some((entry, _, _)) = db.resolve_reference(reference) {
                if !allowed_entry_uuids.contains(&entry.uuid) {
                    allowed_entry_uuids.push(entry.uuid);
                }
                entry_versions.insert(entry.uuid, entry_policy_version(entry));
            }
        }
        let allowed_actions: Vec<String> = scope
            .allowed_actions
            .into_iter()
            .map(|a| a.trim().to_ascii_lowercase())
            .filter(|a| !a.is_empty())
            .collect();
        let allowed_methods: Vec<String> = scope
            .allowed_methods
            .into_iter()
            .map(|m| m.trim().to_ascii_uppercase())
            .filter(|m| !m.is_empty())
            .collect();
        let allowed_path_prefixes: Vec<String> = scope
            .allowed_path_prefixes
            .into_iter()
            .filter_map(|p| normalize_path_prefix(&p))
            .collect();
        let lease_id = Uuid::new_v4().to_string();
        let lease = AgentLease {
            lease_id: lease_id.clone(),
            caller: caller.to_string(),
            allowed_entries: scope.allowed_entries,
            allowed_entry_uuids,
            allowed_actions,
            allowed_methods,
            allowed_path_prefixes,
            entry_versions,
            expires_at: Utc::now() + ChronoDuration::seconds(scope.ttl_secs.clamp(10, 3600) as i64),
            remaining_uses: scope.max_uses.clamp(1, 50),
        };
        self.leases.insert(lease_id, lease.clone());
        self.audit
            .record(caller, "lease_grant", &lease.lease_id, "ok");
        Ok(lease)
    }

    pub fn list_leases(&self) -> Vec<AgentLease> {
        let now = Utc::now();
        self.leases
            .values()
            .filter(|l| l.expires_at > now && l.remaining_uses > 0)
            .cloned()
            .collect()
    }

    pub fn revoke_lease(&mut self, lease_id: &str) -> Result<(), DaemonError> {
        self.leases
            .remove(lease_id)
            .ok_or_else(|| DaemonError::NotFound(lease_id.to_string()))?;
        self.gateway_tokens.retain(|_, lid| lid != lease_id);
        self.audit.record("admin", "lease_revoke", lease_id, "ok");
        Ok(())
    }

    pub fn revoke_caller_leases(&mut self, caller: &str) -> usize {
        let to_remove: Vec<String> = self
            .leases
            .iter()
            .filter(|(_, l)| l.caller == caller)
            .map(|(k, _)| k.clone())
            .collect();
        let count = to_remove.len();
        for id in &to_remove {
            self.leases.remove(id);
            self.gateway_tokens.retain(|_, lid| lid != id);
        }
        if count > 0 {
            self.audit
                .record("admin", "lease_revoke_caller", caller, "ok");
        }
        count
    }

    pub fn mint_gateway_token(&mut self, lease_id: &str) -> Result<GatewayTokenDto, DaemonError> {
        self.check_idle_timeout();
        if self.open_db.is_none() {
            return Err(DaemonError::VaultLocked);
        }
        let now = Utc::now();
        let lease = self
            .leases
            .get(lease_id)
            .filter(|l| l.expires_at > now && l.remaining_uses > 0)
            .ok_or_else(|| DaemonError::NotFound(format!("active lease {lease_id}")))?
            .clone();
        if !lease.allowed_actions.is_empty()
            && !lease.allowed_actions.iter().any(|a| a == "cli_proxy")
        {
            return Err(DaemonError::PolicyDenied(
                "lease does not allow proxy gateway access".to_string(),
            ));
        }
        let mut raw = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut raw);
        let token = format!("wpgw_{}", hex::encode(raw));
        self.gateway_tokens
            .insert(token.clone(), lease.lease_id.clone());
        self.audit
            .record(&lease.caller, "gateway_token_mint", &lease.lease_id, "ok");
        Ok(GatewayTokenDto {
            gateway_token: token,
            lease_id: lease.lease_id,
            caller: lease.caller,
            allowed_entry_uuids: lease.allowed_entry_uuids,
            expires_at: lease.expires_at,
            remaining_uses: lease.remaining_uses,
        })
    }

    pub fn resolve_gateway_request(
        &mut self,
        gateway_token: &str,
        entry_ref: &str,
        method: &str,
        upstream_path: &str,
    ) -> Result<ResolvedGatewayRequest, DaemonError> {
        self.check_idle_timeout();
        let lease_id = self
            .gateway_tokens
            .get(gateway_token)
            .cloned()
            .ok_or_else(|| {
                DaemonError::Unauthorized("invalid or revoked gateway token".to_string())
            })?;
        let caller = self
            .leases
            .get(&lease_id)
            .map(|l| l.caller.clone())
            .ok_or_else(|| {
                DaemonError::Unauthorized("expired or revoked gateway lease".to_string())
            })?;
        let base_origin = {
            let db = self.open_db.as_ref().ok_or(DaemonError::VaultLocked)?;
            let (entry, _, _) = db
                .resolve_reference(entry_ref)
                .ok_or_else(|| DaemonError::NotFound(entry_ref.to_string()))?;
            let primary_url = entry.url().trim().to_string();
            if !primary_url.is_empty() {
                if let Ok(parsed) = url::Url::parse(&primary_url) {
                    if let Some(host) = parsed.host_str() {
                        let scheme = parsed.scheme();
                        if let Some(port) = parsed.port() {
                            format!("{scheme}://{host}:{port}")
                        } else {
                            format!("{scheme}://{host}")
                        }
                    } else {
                        String::new()
                    }
                } else {
                    String::new()
                }
            } else {
                entry
                    .ai_policy()
                    .allowed_hosts
                    .first()
                    .map(|h| format!("https://{}", h.trim().trim_start_matches("*.")))
                    .unwrap_or_default()
            }
        };
        if base_origin.is_empty() {
            return Err(DaemonError::PolicyDenied(
                "entry has no valid upstream origin for gateway".to_string(),
            ));
        }
        let clean_path = if upstream_path.starts_with('/') {
            upstream_path.to_string()
        } else {
            format!("/{upstream_path}")
        };
        let upstream_url = format!("{}{}", base_origin.trim_end_matches('/'), clean_path);
        let cred = self.resolve_cli_proxy_credential_with_method(
            &caller,
            entry_ref,
            method,
            &upstream_url,
            Some(&lease_id),
        )?;
        Ok(ResolvedGatewayRequest {
            caller,
            upstream_url,
            allowed_hosts: cred.allowed_hosts,
            inject_header: cred.inject_header,
            secret_value: cred.secret_value,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn try_consume_lease(
        &mut self,
        caller: &str,
        action: &str,
        refs: &[String],
        entry_uuids: &[Uuid],
        entry_versions: &[(Uuid, String)],
        method: Option<&str>,
        url_path: Option<&str>,
        lease_id: &str,
    ) -> Result<(), DaemonError> {
        let now = Utc::now();
        let Some(lease) = self.leases.get_mut(lease_id) else {
            return Err(DaemonError::PolicyDenied(
                "invalid, expired, or unscoped lease".to_string(),
            ));
        };
        if lease.caller != caller || lease.expires_at <= now || lease.remaining_uses == 0 {
            return Err(DaemonError::PolicyDenied(
                "invalid, expired, or unscoped lease".to_string(),
            ));
        }
        let covers_entries = if !lease.allowed_entry_uuids.is_empty() && !entry_uuids.is_empty() {
            entry_uuids
                .iter()
                .all(|u| lease.allowed_entry_uuids.contains(u))
        } else {
            refs.iter().all(|r| {
                lease
                    .allowed_entries
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(r))
            })
        };
        if !covers_entries {
            return Err(DaemonError::PolicyDenied(
                "lease does not cover target entry".to_string(),
            ));
        }
        for (uid, current_ver) in entry_versions {
            if let Some(bound_ver) = lease.entry_versions.get(uid) {
                if bound_ver != current_ver {
                    return Err(DaemonError::PolicyDenied(
                        "lease invalidated because entry credentials or policy changed".to_string(),
                    ));
                }
            }
        }
        if !lease.allowed_actions.is_empty()
            && !lease
                .allowed_actions
                .iter()
                .any(|a| a.eq_ignore_ascii_case(action))
        {
            return Err(DaemonError::PolicyDenied(format!(
                "lease does not allow action '{action}'"
            )));
        }
        if !lease.allowed_methods.is_empty() {
            let Some(m) = method else {
                return Err(DaemonError::PolicyDenied(
                    "lease requires matching HTTP method".to_string(),
                ));
            };
            if !lease
                .allowed_methods
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(m))
            {
                return Err(DaemonError::PolicyDenied(format!(
                    "lease does not allow HTTP method '{m}'"
                )));
            }
        }
        if !lease.allowed_path_prefixes.is_empty() {
            let Some(actual_path) = url_path else {
                return Err(DaemonError::PolicyDenied(
                    "lease requires matching request path".to_string(),
                ));
            };
            let norm_actual = normalize_request_path(actual_path);
            let path_ok = lease
                .allowed_path_prefixes
                .iter()
                .any(|prefix| path_matches_prefix(&norm_actual, prefix));
            if !path_ok {
                return Err(DaemonError::PolicyDenied(format!(
                    "lease does not allow path '{norm_actual}'"
                )));
            }
        }
        lease.remaining_uses -= 1;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn consume_or_approve_cli(
        &mut self,
        caller: &str,
        action: &str,
        target: &str,
        refs: &[String],
        entry_uuids: &[Uuid],
        entry_versions: &[(Uuid, String)],
        method: Option<&str>,
        url_path: Option<&str>,
        lease_id: Option<&str>,
    ) -> Result<(), DaemonError> {
        if let Some(id) = lease_id {
            return self.try_consume_lease(
                caller,
                action,
                refs,
                entry_uuids,
                entry_versions,
                method,
                url_path,
                id,
            );
        }

        let decision = self.approver.request_approval(&ApprovalRequest {
            caller: caller.to_string(),
            action: action.to_string(),
            target: target.to_string(),
            detail: refs.join(", "),
        });
        match decision {
            ApprovalDecision::ApproveOnce => Ok(()),
            ApprovalDecision::ApproveLease { ttl_secs, max_uses } => {
                let _ = self.grant_scoped_lease(
                    caller,
                    LeaseScopeInput {
                        allowed_entries: refs.to_vec(),
                        allowed_actions: vec![action.to_string()],
                        allowed_methods: method.map(|m| vec![m.to_string()]).unwrap_or_default(),
                        allowed_path_prefixes: url_path
                            .map(|p| vec![normalize_request_path(p)])
                            .unwrap_or_default(),
                        ttl_secs,
                        max_uses,
                    },
                );
                Ok(())
            }
            ApprovalDecision::Deny => {
                self.audit.record(caller, action, target, "denied");
                Err(DaemonError::PolicyDenied("user denied request".to_string()))
            }
        }
    }

    pub fn prepare_cli_run_approval(
        &mut self,
        caller: &str,
        command_preview: &str,
        env_refs: &[(String, String)],
    ) -> Result<ApprovalPreparation, DaemonError> {
        self.check_idle_timeout();
        let mut entry_uuids = Vec::new();
        let mut entry_titles = Vec::new();
        let mut require_biometric = false;
        let mut denied_ref = None;
        {
            let db = self.open_db.as_ref().ok_or(DaemonError::VaultLocked)?;
            for (_, reference) in env_refs {
                let (entry, _, _) = db
                    .resolve_reference(reference)
                    .ok_or_else(|| DaemonError::NotFound(reference.clone()))?;
                let policy = entry.ai_policy();
                if !policy.allow_run {
                    denied_ref = Some(reference.clone());
                    break;
                }
                if entry.password().is_empty() {
                    return Err(DaemonError::NotFound(format!(
                        "entry '{reference}' has empty secret"
                    )));
                }
                if policy.require_biometric {
                    require_biometric = true;
                }
                entry_uuids.push(entry.uuid);
                entry_titles.push(entry.title().to_string());
            }
        }
        if let Some(reference) = denied_ref {
            self.audit.record(caller, "cli_run", &reference, "denied");
            return Err(DaemonError::PolicyDenied(format!(
                "entry '{reference}' does not allow CLI run injection (enable WirePass.AI.AllowRun)"
            )));
        }
        Ok(ApprovalPreparation {
            entry_uuids,
            entry_titles,
            require_biometric,
            target: command_preview.to_string(),
            method: None,
            path: None,
        })
    }

    pub fn prepare_cli_proxy_approval(
        &mut self,
        caller: &str,
        reference: &str,
        method: &str,
        url: &str,
    ) -> Result<ApprovalPreparation, DaemonError> {
        self.check_idle_timeout();
        let safe_url = sanitize_url_for_audit(url);
        let parsed = url::Url::parse(url)
            .map_err(|err| DaemonError::ProxyFailed(format!("invalid url: {err}")))?;
        let mut denied = false;
        let res = {
            let db = self.open_db.as_ref().ok_or(DaemonError::VaultLocked)?;
            let (entry, _, _) = db
                .resolve_reference(reference)
                .ok_or_else(|| DaemonError::NotFound(reference.to_string()))?;
            let policy = entry.ai_policy();
            if !policy.allow_proxy {
                denied = true;
                None
            } else {
                validate_proxy_target(url, &policy.allowed_hosts)?;
                if entry.password().is_empty() {
                    return Err(DaemonError::NotFound(format!(
                        "entry '{reference}' has empty secret"
                    )));
                }
                Some((
                    entry.uuid,
                    entry.title().to_string(),
                    policy.require_biometric,
                ))
            }
        };
        if denied {
            self.audit.record(caller, "cli_proxy", reference, "denied");
            return Err(DaemonError::PolicyDenied(format!(
                "entry '{reference}' does not allow CLI proxy injection (enable WirePass.AI.AllowProxy)"
            )));
        }
        let Some((uuid, title, require_biometric)) = res else {
            return Err(DaemonError::PolicyDenied(
                "proxy policy resolution failed".to_string(),
            ));
        };
        Ok(ApprovalPreparation {
            entry_uuids: vec![uuid],
            entry_titles: vec![title],
            require_biometric,
            target: safe_url,
            method: Some(method.trim().to_ascii_uppercase()),
            path: Some(normalize_request_path(parsed.path())),
        })
    }

    pub fn prepare_cli_totp_approval(
        &mut self,
        caller: &str,
        reference: &str,
    ) -> Result<ApprovalPreparation, DaemonError> {
        self.check_idle_timeout();
        let mut denied = false;
        let res = {
            let db = self.open_db.as_ref().ok_or(DaemonError::VaultLocked)?;
            let (entry, _, _) = db
                .resolve_reference(reference)
                .ok_or_else(|| DaemonError::NotFound(reference.to_string()))?;
            let policy = entry.ai_policy();
            if !(policy.allow_run || policy.allow_proxy) {
                denied = true;
                None
            } else {
                let _ = entry.totp_secret().ok_or_else(|| {
                    DaemonError::NotFound("entry has no TOTP configured".to_string())
                })?;
                Some((
                    entry.uuid,
                    entry.title().to_string(),
                    policy.require_biometric,
                ))
            }
        };
        if denied {
            self.audit.record(caller, "cli_totp", reference, "denied");
            return Err(DaemonError::PolicyDenied(format!(
                "entry '{reference}' does not allow AI CLI access"
            )));
        }
        let Some((uuid, title, require_biometric)) = res else {
            return Err(DaemonError::PolicyDenied(
                "totp policy resolution failed".to_string(),
            ));
        };
        Ok(ApprovalPreparation {
            entry_uuids: vec![uuid],
            entry_titles: vec![title],
            require_biometric,
            target: reference.to_string(),
            method: None,
            path: None,
        })
    }

    pub fn resolve_cli_run_secrets_approved(
        &mut self,
        caller: &str,
        command_preview: &str,
        env_refs: &[(String, String)],
    ) -> Result<Vec<InjectedEnvSecret>, DaemonError> {
        self.resolve_cli_run_secrets_inner(caller, command_preview, env_refs, None, true)
    }

    pub fn resolve_cli_run_secrets(
        &mut self,
        caller: &str,
        command_preview: &str,
        env_refs: &[(String, String)],
        lease_id: Option<&str>,
    ) -> Result<Vec<InjectedEnvSecret>, DaemonError> {
        self.resolve_cli_run_secrets_inner(caller, command_preview, env_refs, lease_id, false)
    }

    fn resolve_cli_run_secrets_inner(
        &mut self,
        caller: &str,
        command_preview: &str,
        env_refs: &[(String, String)],
        lease_id: Option<&str>,
        preapproved: bool,
    ) -> Result<Vec<InjectedEnvSecret>, DaemonError> {
        self.check_idle_timeout();
        let ref_names: Vec<String> = env_refs.iter().map(|(_, r)| r.clone()).collect();
        let mut needs_biometric = false;
        let mut out = Vec::with_capacity(env_refs.len());
        let mut entry_uuids = Vec::with_capacity(env_refs.len());
        let mut entry_versions = Vec::with_capacity(env_refs.len());
        let mut denied_ref: Option<String> = None;
        {
            let db = self.open_db.as_ref().ok_or(DaemonError::VaultLocked)?;
            for (env_var, reference) in env_refs {
                let (entry, _, _) = db
                    .resolve_reference(reference)
                    .ok_or_else(|| DaemonError::NotFound(reference.clone()))?;
                let policy = entry.ai_policy();
                if !policy.allow_run {
                    denied_ref = Some(reference.clone());
                    break;
                }
                if policy.require_biometric {
                    needs_biometric = true;
                }
                let secret = entry.password();
                if secret.is_empty() {
                    return Err(DaemonError::NotFound(format!(
                        "entry '{reference}' has empty secret"
                    )));
                }
                entry_uuids.push(entry.uuid);
                entry_versions.push((entry.uuid, entry_policy_version(entry)));
                out.push(InjectedEnvSecret {
                    env_name: env_var.clone(),
                    handle: reference.clone(),
                    secret_value: Zeroizing::new(secret.to_string()),
                });
            }
        }
        if let Some(reference) = denied_ref {
            self.audit.record(caller, "cli_run", &reference, "denied");
            return Err(DaemonError::PolicyDenied(format!(
                "entry '{reference}' does not allow CLI run injection (enable WirePass.AI.AllowRun)"
            )));
        }
        if needs_biometric {
            let reason = format!("WirePass biometric approval for {caller}: {command_preview}");
            if let Err(err) = self.bio_gate.verify(&reason) {
                self.audit
                    .record(caller, "cli_run", command_preview, "bio_denied");
                return Err(DaemonError::PolicyDenied(err));
            }
        }
        if !preapproved {
            self.consume_or_approve_cli(
                caller,
                "cli_run",
                command_preview,
                &ref_names,
                &entry_uuids,
                &entry_versions,
                None,
                None,
                lease_id,
            )?;
        }
        self.touch_activity();
        self.audit.record(caller, "cli_run", command_preview, "ok");
        Ok(out)
    }

    pub fn resolve_cli_proxy_credential(
        &mut self,
        caller: &str,
        reference: &str,
        url: &str,
        lease_id: Option<&str>,
    ) -> Result<ResolvedProxyCredential, DaemonError> {
        self.resolve_cli_proxy_credential_with_method(caller, reference, "GET", url, lease_id)
    }

    pub fn resolve_cli_proxy_credential_approved(
        &mut self,
        caller: &str,
        reference: &str,
        method: &str,
        url: &str,
    ) -> Result<ResolvedProxyCredential, DaemonError> {
        self.resolve_cli_proxy_credential_inner(caller, reference, method, url, None, true)
    }

    pub fn resolve_cli_proxy_credential_with_method(
        &mut self,
        caller: &str,
        reference: &str,
        method: &str,
        url: &str,
        lease_id: Option<&str>,
    ) -> Result<ResolvedProxyCredential, DaemonError> {
        self.resolve_cli_proxy_credential_inner(caller, reference, method, url, lease_id, false)
    }

    fn resolve_cli_proxy_credential_inner(
        &mut self,
        caller: &str,
        reference: &str,
        method: &str,
        url: &str,
        lease_id: Option<&str>,
        preapproved: bool,
    ) -> Result<ResolvedProxyCredential, DaemonError> {
        self.check_idle_timeout();
        let safe_url = sanitize_url_for_audit(url);
        let parsed = validate_proxy_target(url, &["*".to_string()]).ok();
        let mut denied = false;
        let resolved = {
            let db = self.open_db.as_ref().ok_or(DaemonError::VaultLocked)?;
            let (entry, _, _) = db
                .resolve_reference(reference)
                .ok_or_else(|| DaemonError::NotFound(reference.to_string()))?;
            let policy = entry.ai_policy();
            if !policy.allow_proxy {
                denied = true;
                None
            } else {
                let valid_url = validate_proxy_target(url, &policy.allowed_hosts)?;
                let secret = entry.password();
                if secret.is_empty() {
                    return Err(DaemonError::NotFound(format!(
                        "entry '{reference}' has empty secret"
                    )));
                }
                let inject_header = policy
                    .inject_header
                    .unwrap_or_else(|| "Authorization: Bearer {{secret}}".to_string());
                Some((
                    entry.uuid,
                    entry_policy_version(entry),
                    valid_url.path().to_string(),
                    policy.allowed_hosts,
                    inject_header,
                    Zeroizing::new(secret.to_string()),
                    policy.require_biometric,
                ))
            }
        };
        let _ = parsed;
        if denied {
            self.audit.record(caller, "cli_proxy", reference, "denied");
            return Err(DaemonError::PolicyDenied(format!(
                "entry '{reference}' does not allow CLI proxy injection (enable WirePass.AI.AllowProxy)"
            )));
        }
        let Some((
            entry_uuid,
            entry_ver,
            req_path,
            allowed_hosts,
            inject_header,
            secret_val,
            require_biometric,
        )) = resolved
        else {
            return Err(DaemonError::PolicyDenied(
                "proxy policy resolution failed".to_string(),
            ));
        };
        if require_biometric {
            let reason = format!("WirePass biometric approval for {caller}: {safe_url}");
            if let Err(err) = self.bio_gate.verify(&reason) {
                self.audit
                    .record(caller, "cli_proxy", &safe_url, "bio_denied");
                return Err(DaemonError::PolicyDenied(err));
            }
        }
        if !preapproved {
            let refs = vec![reference.to_string()];
            let uuids = vec![entry_uuid];
            let versions = vec![(entry_uuid, entry_ver)];
            self.consume_or_approve_cli(
                caller,
                "cli_proxy",
                &safe_url,
                &refs,
                &uuids,
                &versions,
                Some(method),
                Some(&req_path),
                lease_id,
            )?;
        }
        self.touch_activity();
        self.audit
            .record(caller, "cli_proxy_approved", &safe_url, "ok");
        Ok(ResolvedProxyCredential {
            reference: reference.to_string(),
            allowed_hosts,
            inject_header,
            secret_value: secret_val,
        })
    }

    pub fn record_proxy_outcome(&mut self, caller: &str, url: &str, outcome: &str) {
        let safe_url = sanitize_url_for_audit(url);
        self.audit.record(caller, "cli_proxy", &safe_url, outcome);
    }

    pub fn resolve_cli_totp_approved(
        &mut self,
        caller: &str,
        reference: &str,
    ) -> Result<(String, u64), DaemonError> {
        self.resolve_cli_totp_inner(caller, reference, None, true)
    }

    pub fn resolve_cli_totp(
        &mut self,
        caller: &str,
        reference: &str,
        lease_id: Option<&str>,
    ) -> Result<(String, u64), DaemonError> {
        self.resolve_cli_totp_inner(caller, reference, lease_id, false)
    }

    fn resolve_cli_totp_inner(
        &mut self,
        caller: &str,
        reference: &str,
        lease_id: Option<&str>,
        preapproved: bool,
    ) -> Result<(String, u64), DaemonError> {
        self.check_idle_timeout();
        let mut denied = false;
        let resolved = {
            let db = self.open_db.as_ref().ok_or(DaemonError::VaultLocked)?;
            let (entry, _, _) = db
                .resolve_reference(reference)
                .ok_or_else(|| DaemonError::NotFound(reference.to_string()))?;
            let policy = entry.ai_policy();
            if !(policy.allow_run || policy.allow_proxy) {
                denied = true;
                None
            } else {
                let secret = entry.totp_secret().ok_or_else(|| {
                    DaemonError::NotFound("entry has no TOTP configured".to_string())
                })?;
                Some((
                    entry.uuid,
                    entry_policy_version(entry),
                    secret,
                    policy.require_biometric,
                ))
            }
        };
        if denied {
            self.audit.record(caller, "cli_totp", reference, "denied");
            return Err(DaemonError::PolicyDenied(format!(
                "entry '{reference}' does not allow AI CLI access"
            )));
        }
        let Some((entry_uuid, entry_ver, secret, require_biometric)) = resolved else {
            return Err(DaemonError::PolicyDenied(
                "totp policy resolution failed".to_string(),
            ));
        };
        if require_biometric {
            let reason = format!("WirePass biometric approval for {caller}: totp {reference}");
            if let Err(err) = self.bio_gate.verify(&reason) {
                self.audit
                    .record(caller, "cli_totp", reference, "bio_denied");
                return Err(DaemonError::PolicyDenied(err));
            }
        }
        if !preapproved {
            let refs = vec![reference.to_string()];
            let uuids = vec![entry_uuid];
            let versions = vec![(entry_uuid, entry_ver)];
            self.consume_or_approve_cli(
                caller, "cli_totp", reference, &refs, &uuids, &versions, None, None, lease_id,
            )?;
        }
        let now = Utc::now().timestamp().max(0) as u64;
        let code = generate_totp(&secret, now, 6, 30, TotpAlgorithm::Sha1)?;
        let remaining = 30 - (now % 30);
        self.touch_activity();
        self.audit.record(caller, "cli_totp", reference, "ok");
        Ok((code, remaining))
    }

    pub fn handle_browser_request(&mut self, req: BrowserRequest) -> BrowserResponse {
        self.check_idle_timeout();
        match req {
            BrowserRequest::PairStart {
                client_pub_b64,
                browser_name,
            } => {
                let (pending, server_pub_b64) = EphemeralSession::initiate();
                match pending.complete(&client_pub_b64, false) {
                    Ok(session) => {
                        let session_id = session.session_id().to_string();
                        let sas = session.sas_code().to_string();
                        self.pending_browser_pairings
                            .insert(session_id.clone(), (session, sas.clone()));
                        self.audit
                            .record(&browser_name, "browser_pair_start", &session_id, "ok");
                        BrowserResponse::PairChallenge {
                            session_id,
                            server_pub_b64,
                            sas_code: sas,
                        }
                    }
                    Err(e) => BrowserResponse::Error {
                        code: "bad_key".to_string(),
                        message: e.to_string(),
                    },
                }
            }
            BrowserRequest::PairConfirm {
                session_id,
                sas_code,
            } => {
                let Some((session, expected_sas)) =
                    self.pending_browser_pairings.remove(&session_id)
                else {
                    return BrowserResponse::Error {
                        code: "unknown_session".to_string(),
                        message: "pairing session not found".to_string(),
                    };
                };
                if sas_code.trim() != expected_sas {
                    return BrowserResponse::Error {
                        code: "sas_mismatch".to_string(),
                        message: "verification code mismatch".to_string(),
                    };
                }
                self.paired_browser_sessions
                    .insert(session_id.clone(), session);
                self.audit
                    .record("browser", "browser_pair_confirm", &session_id, "ok");
                BrowserResponse::Paired { session_id }
            }
            BrowserRequest::Status => {
                let unlocked = if self.open_db.is_some() {
                    vec![CompartmentId::Daily]
                } else {
                    Vec::new()
                };
                BrowserResponse::Status {
                    state: if self.open_db.is_some() {
                        "warm".to_string()
                    } else {
                        "locked".to_string()
                    },
                    unlocked_compartments: unlocked,
                    circuit_tripped: self.rate_limiter.is_tripped(),
                }
            }
            BrowserRequest::RequestUnlock => {
                let state = if self.open_db.is_some() {
                    "warm".to_string()
                } else {
                    "locked".to_string()
                };
                self.audit
                    .record("browser", "browser_request_unlock", "desktop", "ok");
                BrowserResponse::UnlockRequested { state }
            }
            BrowserRequest::Lock => {
                self.lock("browser_requested");
                BrowserResponse::Locked
            }
            BrowserRequest::QueryOrigin { origin } => {
                if let Err(err) = self.rate_limiter.record(&origin) {
                    if matches!(err, IpcError::CircuitTripped { .. }) {
                        self.lock("anti_harvest_circuit_breaker");
                        return BrowserResponse::Error {
                            code: "circuit_tripped".to_string(),
                            message: err.to_string(),
                        };
                    }
                    return BrowserResponse::Error {
                        code: "rate_limited".to_string(),
                        message: err.to_string(),
                    };
                }
                let Some(db) = self.open_db.as_ref() else {
                    return BrowserResponse::Locked;
                };
                let candidates: Vec<BrowserOriginCandidate> = db
                    .all_entries(false)
                    .into_iter()
                    .filter(|(entry, _, _)| entry.matches_origin(&origin))
                    .map(|(entry, _, _)| {
                        let req_bio = entry.ai_policy().require_biometric;
                        BrowserOriginCandidate {
                            entry_id: entry.uuid,
                            compartment: CompartmentId::Daily,
                            title: entry.title().to_string(),
                            username: entry.username().to_string(),
                            has_totp: entry.totp_secret().is_some(),
                            kind: EntryKind::Login,
                            tier: if req_bio {
                                SecurityTier::Elevated
                            } else {
                                SecurityTier::Standard
                            },
                            requires_biometric: req_bio,
                        }
                    })
                    .collect();
                self.touch_activity();
                BrowserResponse::OriginMatches { origin, candidates }
            }
            BrowserRequest::FillEntry {
                origin,
                entry_id,
                user_gesture_token,
            } => {
                if user_gesture_token.trim().is_empty() {
                    return BrowserResponse::Error {
                        code: "gesture_required".to_string(),
                        message: "explicit user gesture required".to_string(),
                    };
                }
                let Some(db) = self.open_db.as_ref() else {
                    return BrowserResponse::Locked;
                };
                let Some((entry, _, _)) = db.root.find_entry(entry_id) else {
                    return BrowserResponse::Error {
                        code: "not_found".to_string(),
                        message: "entry not found".to_string(),
                    };
                };
                if !entry.matches_origin(&origin) {
                    self.audit
                        .record("browser", "browser_fill_blocked", &origin, "denied");
                    return BrowserResponse::Error {
                        code: "origin_mismatch".to_string(),
                        message: "entry URL does not match active tab origin".to_string(),
                    };
                }
                let totp = entry.totp_secret().and_then(|s| {
                    let now = Utc::now().timestamp().max(0) as u64;
                    generate_totp(&s, now, 6, 30, TotpAlgorithm::Sha1).ok()
                });
                let username = if entry.username().is_empty() {
                    None
                } else {
                    Some(entry.username().to_string())
                };
                let password = if entry.password().is_empty() {
                    None
                } else {
                    Some(entry.password().to_string())
                };
                self.touch_activity();
                self.audit.record("browser", "browser_fill", &origin, "ok");
                BrowserResponse::FillCredential {
                    entry_id,
                    username,
                    password,
                    totp,
                }
            }
            BrowserRequest::GetTotp { origin, entry_id } => {
                let Some(db) = self.open_db.as_ref() else {
                    return BrowserResponse::Locked;
                };
                let Some((entry, _, _)) = db.root.find_entry(entry_id) else {
                    return BrowserResponse::Error {
                        code: "not_found".to_string(),
                        message: "entry not found".to_string(),
                    };
                };
                if !entry.matches_origin(&origin) {
                    return BrowserResponse::Error {
                        code: "origin_mismatch".to_string(),
                        message: "origin mismatch".to_string(),
                    };
                }
                let Some(sec) = entry.totp_secret() else {
                    return BrowserResponse::Error {
                        code: "no_totp".to_string(),
                        message: "entry has no TOTP".to_string(),
                    };
                };
                let now = Utc::now().timestamp().max(0) as u64;
                match generate_totp(&sec, now, 6, 30, TotpAlgorithm::Sha1) {
                    Ok(code) => BrowserResponse::TotpCode {
                        entry_id,
                        code,
                        remaining_secs: 30 - (now % 30),
                    },
                    Err(e) => BrowserResponse::Error {
                        code: "totp_error".to_string(),
                        message: e.to_string(),
                    },
                }
            }
        }
    }

    pub fn list_ssh_identities(&mut self) -> Result<Vec<(VerifyingKey, String)>, DaemonError> {
        self.check_idle_timeout();
        if self.open_db.is_none() {
            return Err(DaemonError::VaultLocked);
        }
        let keys = self
            .collect_unlocked_ssh_keys()
            .into_iter()
            .filter_map(|k| k.ed25519_key.map(|sk| (sk.verifying_key(), k.label)))
            .collect();
        Ok(keys)
    }

    pub fn sign_ssh_challenge(
        &mut self,
        key_blob: &[u8],
        data_to_sign: &[u8],
    ) -> Result<Vec<u8>, DaemonError> {
        self.check_idle_timeout();
        if self.open_db.is_none() {
            return Err(DaemonError::VaultLocked);
        }
        let matched = self.collect_unlocked_ssh_keys().into_iter().find_map(|k| {
            let sk = k.ed25519_key?;
            let blob = crate::ssh_agent::openssh_ed25519_public_blob(&sk.verifying_key());
            if blob.as_slice() == key_blob {
                Some((sk, k.label, k.confirm))
            } else {
                None
            }
        });
        let Some((sk, label, confirm)) = matched else {
            return Err(DaemonError::NotFound("ssh identity not found".to_string()));
        };
        if confirm {
            let decision = self.approver.request_approval(&ApprovalRequest {
                caller: "ssh-agent".to_string(),
                action: "ssh_sign".to_string(),
                target: label.clone(),
                detail: label.clone(),
            });
            if decision == ApprovalDecision::Deny {
                self.audit.record("ssh-agent", "ssh_sign", &label, "denied");
                return Err(DaemonError::PolicyDenied("ssh sign denied".to_string()));
            }
        }
        let sig = sk.sign(data_to_sign);
        self.touch_activity();
        self.audit.record("ssh-agent", "ssh_sign", &label, "ok");
        Ok(sig.to_bytes().to_vec())
    }

    pub fn biometric_devices(&self) -> Vec<DetectedBiometricDevice> {
        discover_all_biometric_devices()
    }

    pub fn audit_events(&self) -> Vec<AuditEvent> {
        self.audit.events().to_vec()
    }
}

fn default_os_biometric_slot() -> (&'static str, &'static str, &'static str) {
    #[cfg(target_os = "macos")]
    {
        ("macos-touch-id", "macOS Touch ID", "macos_touch_id")
    }
    #[cfg(target_os = "windows")]
    {
        ("windows-hello", "Windows Hello", "windows_hello")
    }
    #[cfg(target_os = "linux")]
    {
        ("linux-fprintd", "Linux 指纹", "linux_fprintd")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        ("os-biometric", "系统生物识别", "os_biometric")
    }
}

fn count_groups(group: &KdbxGroup) -> usize {
    1 + group.groups.iter().map(count_groups).sum::<usize>()
}

fn build_group_dto(group: &KdbxGroup, recycle_bin: Option<Uuid>) -> GroupNodeDto {
    GroupNodeDto {
        uuid: group.uuid,
        name: group.name.clone(),
        icon_id: group.icon_id,
        entry_count: group.entries.len(),
        is_recycle_bin: recycle_bin == Some(group.uuid),
        children: group
            .groups
            .iter()
            .map(|c| build_group_dto(c, recycle_bin))
            .collect(),
    }
}

fn entry_reference(group_path: &str, title: &str) -> String {
    let short_group = group_path
        .split('/')
        .next_back()
        .filter(|s| !s.is_empty())
        .unwrap_or("Root");
    format!("wp://{short_group}/{title}")
}

fn parse_tags(raw: &str) -> Vec<String> {
    raw.split([';', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn list_entry_attachments(
    entry: &KdbxEntry,
    binaries: &BTreeMap<usize, KdbxBinary>,
) -> Vec<AttachmentMetaDto> {
    entry
        .binary_refs
        .iter()
        .filter(|(name, _)| !name.eq_ignore_ascii_case(KEEAGENT_SETTINGS_ATTACHMENT))
        .filter_map(|(name, idx)| {
            let bin = binaries.get(idx)?;
            let (mime, preview) = guess_attachment_mime_and_preview(name, &bin.data);
            Some(AttachmentMetaDto {
                name: name.clone(),
                size_bytes: bin.data.len(),
                mime_type: mime.to_string(),
                preview_kind: preview.to_string(),
            })
        })
        .collect()
}

fn to_entry_summary(
    entry: &KdbxEntry,
    binaries: &BTreeMap<usize, KdbxBinary>,
    group_uuid: Uuid,
    group_path: &str,
    in_recycle_bin: bool,
    ssh_loaded: bool,
) -> EntrySummaryDto {
    let policy = parse_entry_ssh_policy(entry, binaries);
    let has_ssh = entry_has_ssh_key(entry, binaries);
    let attachment_count = entry
        .binary_refs
        .keys()
        .filter(|name| !name.eq_ignore_ascii_case(KEEAGENT_SETTINGS_ATTACHMENT))
        .count();
    EntrySummaryDto {
        uuid: entry.uuid,
        group_uuid,
        group_path: group_path.to_string(),
        reference: entry_reference(group_path, entry.title()),
        title: entry.title().to_string(),
        username: entry.username().to_string(),
        url: entry.url().to_string(),
        urls: entry.all_urls(),
        tags: parse_tags(&entry.tags),
        has_totp: entry.totp_secret().is_some(),
        has_ssh_key: has_ssh,
        ssh_auto_load: has_ssh && policy.allowed && policy.add_on_open,
        ssh_loaded,
        attachment_count,
        ai_policy: entry.ai_policy(),
        updated_at: entry.times.last_modification_time,
        history_count: entry.history.len(),
        in_recycle_bin,
        match_snippet: None,
    }
}

fn extract_custom_fields(entry: &KdbxEntry) -> BTreeMap<String, String> {
    let reserved = [
        "Title",
        "UserName",
        "Password",
        "URL",
        "Notes",
        "otp",
        "TimeOtp-Secret-Base32",
        "WirePass.AI.AllowRun",
        "WirePass.AI.AllowProxy",
        "WirePass.AI.AllowedHosts",
        "WirePass.AI.InjectHeader",
        "WirePass.Security.RequireBio",
        "WirePass.SSH.PrivateKey",
    ];
    entry
        .strings
        .iter()
        .filter(|(k, _)| !reserved.contains(&k.as_str()) && !KdbxEntry::is_additional_url_key(k))
        .map(|(k, v)| (k.clone(), v.value.to_string()))
        .collect()
}

fn to_entry_detail(
    entry: &KdbxEntry,
    binaries: &BTreeMap<usize, KdbxBinary>,
    group_uuid: Uuid,
    group_path: &str,
    ssh_loaded: bool,
) -> EntryDetailDto {
    let totp_secret = entry.totp_secret();
    let (totp_code, totp_remaining_secs) = match &totp_secret {
        Some(sec) => {
            let now = Utc::now().timestamp().max(0) as u64;
            match generate_totp(sec, now, 6, 30, TotpAlgorithm::Sha1) {
                Ok(code) => (Some(code), Some(30 - (now % 30))),
                Err(_) => (None, None),
            }
        }
        None => (None, None),
    };
    let custom_fields = extract_custom_fields(entry);
    let history = entry
        .history
        .iter()
        .enumerate()
        .map(|(index, h)| HistoryItemDto {
            index,
            title: h.title().to_string(),
            username: h.username().to_string(),
            password: h.password().to_string(),
            url: h.url().to_string(),
            urls: h.all_urls(),
            notes: h.notes().to_string(),
            tags: parse_tags(&h.tags),
            totp_secret: h.totp_secret(),
            ssh_private_key_present: entry_has_ssh_key(h, binaries),
            custom_fields: extract_custom_fields(h),
            attachments: list_entry_attachments(h, binaries),
            ai_policy: h.ai_policy(),
            updated_at: h.times.last_modification_time,
        })
        .collect();

    EntryDetailDto {
        uuid: entry.uuid,
        group_uuid,
        group_path: group_path.to_string(),
        reference: entry_reference(group_path, entry.title()),
        title: entry.title().to_string(),
        username: entry.username().to_string(),
        password: entry.password().to_string(),
        url: entry.url().to_string(),
        urls: entry.all_urls(),
        notes: entry.notes().to_string(),
        tags: parse_tags(&entry.tags),
        totp_secret,
        totp_code,
        totp_remaining_secs,
        ssh_private_key_present: entry_has_ssh_key(entry, binaries),
        ssh_policy: parse_entry_ssh_policy(entry, binaries),
        ssh_loaded,
        ssh_candidate_attachments: entry_ssh_candidate_attachments(entry, binaries),
        attachments: list_entry_attachments(entry, binaries),
        custom_fields,
        ai_policy: entry.ai_policy(),
        created_at: entry.times.creation_time,
        updated_at: entry.times.last_modification_time,
        history,
    }
}

fn apply_mutation_fields(entry: &mut KdbxEntry, input: &EntryMutationInput) {
    entry.set_str("Title", input.title.trim(), false);
    if let Some(u) = &input.username {
        entry.set_str("UserName", u, false);
    }
    if let Some(p) = &input.password {
        entry.set_str("Password", p, true);
    }
    if let Some(urls) = &input.urls {
        entry.set_urls(urls);
    } else if let Some(url) = &input.url {
        entry.set_str("URL", url.trim(), false);
    }
    if let Some(notes) = &input.notes {
        entry.set_str("Notes", notes, false);
    }
    if let Some(tags) = &input.tags {
        entry.tags = tags.join(";");
    }
    if let Some(totp) = &input.totp_secret {
        entry.set_totp_secret(Some(totp));
    }
    if let Some(ssh) = &input.ssh_private_key {
        entry.set_ssh_private_key(Some(ssh));
    }
    if let Some(custom) = &input.custom_fields {
        for (k, v) in custom {
            entry.set_str(k, v, false);
        }
    }
    if let Some(policy) = &input.ai_policy {
        entry.set_ai_policy(policy);
    }
}

fn entry_policy_version(entry: &KdbxEntry) -> String {
    let policy = entry.ai_policy();
    let mut h = Sha256::new();
    h.update(entry.uuid.as_bytes());
    h.update(b"\0");
    h.update(entry.password().as_bytes());
    h.update(b"\0");
    h.update(entry.totp_secret().unwrap_or_default().as_bytes());
    h.update(b"\0");
    h.update([
        u8::from(policy.allow_run),
        u8::from(policy.allow_proxy),
        u8::from(policy.require_biometric),
    ]);
    for host in &policy.allowed_hosts {
        h.update(host.as_bytes());
        h.update(b",");
    }
    h.update(b"\0");
    h.update(policy.inject_header.unwrap_or_default().as_bytes());
    hex::encode(h.finalize())
}

fn normalize_path_prefix(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = normalize_request_path(trimmed);
    Some(normalized)
}

fn normalize_request_path(raw: &str) -> String {
    let without_query = raw.split('?').next().unwrap_or(raw);
    let mut segments: Vec<&str> = Vec::new();
    for seg in without_query.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            segments.pop();
            continue;
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segments.join("/"))
    }
}

fn path_matches_prefix(actual: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return actual.starts_with('/');
    }
    let clean_prefix = prefix.trim_end_matches('/');
    actual == clean_prefix
        || actual
            .strip_prefix(clean_prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}
