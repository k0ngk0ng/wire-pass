use crate::audit::{AuditEvent, AuditLog};
use crate::broker::{validate_proxy_target, InjectedEnvSecret};
use crate::error::DaemonError;
use crate::hitl::{ApprovalDecision, ApprovalRequest, HitlApprover};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;
use wire_pass_bio::platform::discover_all_biometric_devices;
use wire_pass_bio::provider::DetectedBiometricDevice;
use wire_pass_core::crypto::SecretKey;
use wire_pass_core::device::MobileEnrollmentRequest;
use wire_pass_core::kdbx::import_kdbx_bytes;
use wire_pass_core::schema::{
    AiPolicy, CompartmentId, DeviceKeySlot, EntryKind, EntryMeta, EntryPayload, HardwareFactorSlot,
    NewEntry, SecurityTier, SyncReport,
};
use wire_pass_core::storage::{HardwareEnrollParams, VaultSession, VaultStore};
use wire_pass_core::totp::{generate_totp, TotpAlgorithm};
use wire_pass_ipc::error::IpcError;
use wire_pass_ipc::limiter::DomainRateLimiter;
use wire_pass_ipc::protocol::{
    AgentHandleSummary, BrowserOriginCandidate, BrowserRequest, BrowserResponse,
};
use wire_pass_ipc::session::{EphemeralSession, PendingSession};
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub warm_ttl_secs: u64,
    pub max_distinct_domains_in_window: usize,
    pub domain_window_secs: u64,
    pub max_browser_requests_in_window: usize,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            warm_ttl_secs: 900,
            max_distinct_domains_in_window: 3,
            domain_window_secs: 5,
            max_browser_requests_in_window: 20,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentLease {
    pub lease_id: String,
    pub caller: String,
    pub allowed_handles: Vec<String>,
    pub expires_at: DateTime<Utc>,
    pub remaining_uses: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub locked: bool,
    pub unlocked_compartments: Vec<CompartmentId>,
    pub circuit_tripped: bool,
    pub active_leases: usize,
    pub audit_entries: usize,
    pub vault_dir: String,
    pub warm_ttl_secs: u64,
    pub max_distinct_domains_in_window: usize,
}

pub struct ResolvedProxyCredential {
    pub handle: String,
    pub allowed_hosts: Vec<String>,
    pub inject_header: String,
    pub secret_value: Zeroizing<String>,
}

pub struct DaemonCore {
    store: VaultStore,
    config: DaemonConfig,
    approver: Arc<dyn HitlApprover>,
    warm_session: Option<VaultSession>,
    last_activity: Option<Instant>,
    rate_limiter: DomainRateLimiter,
    pending_browser_pairings: BTreeMap<String, (PendingSession, String, String)>,
    paired_browser_sessions: BTreeMap<String, EphemeralSession>,
    leases: BTreeMap<String, AgentLease>,
    audit: AuditLog,
}

impl DaemonCore {
    pub fn new(
        vault_dir: PathBuf,
        config: DaemonConfig,
        approver: Arc<dyn HitlApprover>,
    ) -> Result<Self, DaemonError> {
        let store = VaultStore::open(&vault_dir)?;
        let rate_limiter = DomainRateLimiter::new(
            config.max_distinct_domains_in_window,
            Duration::from_secs(config.domain_window_secs),
            config.max_browser_requests_in_window,
        );
        Ok(Self {
            store,
            config,
            approver,
            warm_session: None,
            last_activity: None,
            rate_limiter,
            pending_browser_pairings: BTreeMap::new(),
            paired_browser_sessions: BTreeMap::new(),
            leases: BTreeMap::new(),
            audit: AuditLog::default(),
        })
    }

    pub fn store(&self) -> &VaultStore {
        &self.store
    }

    pub fn unlock_warm(
        &mut self,
        master_password: &str,
        secret_key: &SecretKey,
        hardware_secret: Option<&[u8]>,
    ) -> Result<(), DaemonError> {
        let mut session =
            self.store
                .unlock_with_root(master_password, secret_key, hardware_secret)?;
        session.drop_compartment(CompartmentId::Critical);
        self.warm_session = Some(session);
        self.last_activity = Some(Instant::now());
        self.rate_limiter.reset();
        self.audit
            .record("user", "unlock_warm", "daily+agent", "ok");
        Ok(())
    }

    pub fn unlock_with_hardware_slot(
        &mut self,
        slot_id: &str,
        hardware_secret: &[u8],
    ) -> Result<(), DaemonError> {
        let mut session = self
            .store
            .unlock_with_hardware_slot(slot_id, hardware_secret)?;
        session.drop_compartment(CompartmentId::Critical);
        self.warm_session = Some(session);
        self.last_activity = Some(Instant::now());
        self.rate_limiter.reset();
        self.audit
            .record("hardware", "unlock_hardware_slot", slot_id, "ok");
        Ok(())
    }

    pub fn lock(&mut self, reason: &str) {
        self.warm_session = None;
        self.last_activity = None;
        self.leases.clear();
        self.audit.record("daemon", "lock", reason, "ok");
    }

    pub fn update_config(
        &mut self,
        warm_ttl_secs: Option<u64>,
        max_distinct_domains: Option<usize>,
        reset_circuit: bool,
    ) {
        if let Some(secs) = warm_ttl_secs {
            self.config.warm_ttl_secs = secs.clamp(30, 86_400);
        }
        if let Some(limit) = max_distinct_domains {
            let clamped = limit.clamp(2, 50);
            self.config.max_distinct_domains_in_window = clamped;
            self.rate_limiter = DomainRateLimiter::new(
                self.config.max_distinct_domains_in_window,
                Duration::from_secs(self.config.domain_window_secs),
                self.config.max_browser_requests_in_window,
            );
        } else if reset_circuit {
            self.rate_limiter.reset();
        }
        self.audit.record(
            "admin",
            "config_update",
            &format!(
                "warm_ttl_secs={},max_domains={}",
                self.config.warm_ttl_secs, self.config.max_distinct_domains_in_window
            ),
            "ok",
        );
    }

    pub fn set_warm_ttl_secs(&mut self, secs: u64) {
        self.update_config(Some(secs), None, false);
    }

    pub fn check_idle_timeout(&mut self) {
        if let Some(last) = self.last_activity {
            if last.elapsed() > Duration::from_secs(self.config.warm_ttl_secs) {
                self.lock("idle_timeout");
            }
        }
    }

    pub fn is_compartment_warm(&self, compartment: CompartmentId) -> bool {
        self.warm_session
            .as_ref()
            .is_some_and(|s| s.has_compartment(compartment))
    }

    pub fn status(&mut self) -> DaemonStatus {
        self.check_idle_timeout();
        let unlocked = self
            .warm_session
            .as_ref()
            .map(VaultSession::unlocked_compartments)
            .unwrap_or_default();
        DaemonStatus {
            locked: self.warm_session.is_none(),
            unlocked_compartments: unlocked,
            circuit_tripped: self.rate_limiter.is_tripped(),
            active_leases: self.leases.len(),
            audit_entries: self.audit.events().len(),
            vault_dir: self.store.root_dir().to_string_lossy().into_owned(),
            warm_ttl_secs: self.config.warm_ttl_secs,
            max_distinct_domains_in_window: self.config.max_distinct_domains_in_window,
        }
    }

    pub fn list_entries(
        &mut self,
        compartment: CompartmentId,
    ) -> Result<Vec<EntryMeta>, DaemonError> {
        self.check_idle_timeout();
        let session = self.warm_session.as_ref().ok_or(DaemonError::VaultLocked)?;
        Ok(self.store.list_index(session, compartment)?)
    }

    pub fn put_entry(&mut self, new_entry: NewEntry) -> Result<EntryMeta, DaemonError> {
        self.check_idle_timeout();
        let session = self.warm_session.as_ref().ok_or(DaemonError::VaultLocked)?;
        let meta = self.store.put_entry(session, new_entry)?;
        self.last_activity = Some(Instant::now());
        self.audit.record("admin", "put_entry", &meta.handle, "ok");
        Ok(meta)
    }

    pub fn get_entry_admin(
        &mut self,
        compartment: CompartmentId,
        id: Uuid,
    ) -> Result<(EntryMeta, EntryPayload), DaemonError> {
        self.check_idle_timeout();
        let session = self.warm_session.as_ref().ok_or(DaemonError::VaultLocked)?;
        let res = self.store.get_entry_jit(session, compartment, id)?;
        self.last_activity = Some(Instant::now());
        self.audit
            .record("admin", "get_entry_jit", &res.0.handle, "ok");
        Ok(res)
    }

    pub fn get_critical_entry_jit(
        &mut self,
        master_password: &str,
        secret_key: &SecretKey,
        hardware_secret: Option<&[u8]>,
        entry_id: Uuid,
    ) -> Result<(EntryMeta, EntryPayload), DaemonError> {
        let decision = self.approver.request_approval(&ApprovalRequest {
            caller: "desktop".to_string(),
            action: "critical_jit_read".to_string(),
            target: entry_id.to_string(),
            detail: "One-time critical compartment decryption (TTL=0)".to_string(),
        });
        if matches!(decision, ApprovalDecision::Deny) {
            self.audit.record(
                "desktop",
                "critical_jit_read",
                &entry_id.to_string(),
                "denied",
            );
            return Err(DaemonError::ApprovalDenied);
        }
        let temp_session =
            self.store
                .unlock_with_root(master_password, secret_key, hardware_secret)?;
        let result = self
            .store
            .get_entry_jit(&temp_session, CompartmentId::Critical, entry_id)?;
        drop(temp_session);
        self.audit
            .record("desktop", "critical_jit_read", &result.0.handle, "ok");
        Ok(result)
    }

    pub fn enroll_mobile_device(
        &mut self,
        master_password: &str,
        secret_key: &SecretKey,
        hardware_secret: Option<&[u8]>,
        req: &MobileEnrollmentRequest,
    ) -> Result<DeviceKeySlot, DaemonError> {
        let root_session =
            self.store
                .unlock_with_root(master_password, secret_key, hardware_secret)?;
        let slot = self.store.enroll_mobile_device(&root_session, req)?;
        self.audit
            .record("admin", "enroll_mobile", &slot.device_id, "ok");
        Ok(slot)
    }

    pub fn revoke_mobile_device(
        &mut self,
        master_password: &str,
        secret_key: &SecretKey,
        hardware_secret: Option<&[u8]>,
        device_id: &str,
    ) -> Result<(), DaemonError> {
        let root_session =
            self.store
                .unlock_with_root(master_password, secret_key, hardware_secret)?;
        self.store
            .revoke_device_and_rotate(&root_session, device_id)?;
        self.lock("device_revoked_key_rotated");
        self.audit.record("admin", "revoke_mobile", device_id, "ok");
        Ok(())
    }

    pub fn enroll_hardware_slot(
        &mut self,
        master_password: &str,
        secret_key: &SecretKey,
        hardware_secret: Option<&[u8]>,
        params: &HardwareEnrollParams<'_>,
    ) -> Result<HardwareFactorSlot, DaemonError> {
        let root_session =
            self.store
                .unlock_with_root(master_password, secret_key, hardware_secret)?;
        let slot = self.store.enroll_hardware_slot(&root_session, params)?;
        self.audit
            .record("admin", "enroll_hardware_slot", &slot.slot_id, "ok");
        Ok(slot)
    }

    pub fn delete_entry(
        &mut self,
        compartment: CompartmentId,
        id: Uuid,
    ) -> Result<(), DaemonError> {
        self.check_idle_timeout();
        let session = self.warm_session.as_ref().ok_or(DaemonError::VaultLocked)?;
        self.store.delete_entry(session, compartment, id)?;
        self.last_activity = Some(Instant::now());
        self.audit
            .record("admin", "delete_entry", &id.to_string(), "ok");
        Ok(())
    }

    pub fn list_critical_index_jit(
        &mut self,
        master_password: &str,
        secret_key: &SecretKey,
        hardware_secret: Option<&[u8]>,
    ) -> Result<Vec<EntryMeta>, DaemonError> {
        let temp_session =
            self.store
                .unlock_with_root(master_password, secret_key, hardware_secret)?;
        let items = self
            .store
            .list_index(&temp_session, CompartmentId::Critical)?;
        drop(temp_session);
        self.audit
            .record("desktop", "list_critical_jit", "critical", "ok");
        Ok(items)
    }

    pub fn list_registered_slots(
        &self,
    ) -> Result<(Vec<DeviceKeySlot>, Vec<HardwareFactorSlot>), DaemonError> {
        let manifest = self.store.verify_integrity(None)?;
        Ok((
            manifest.device_slots.clone(),
            manifest.hardware_slots.clone(),
        ))
    }

    pub fn import_kdbx(
        &mut self,
        kdbx_bytes: &[u8],
        kdbx_password: &str,
        keyfile: Option<&[u8]>,
        compartment: CompartmentId,
    ) -> Result<usize, DaemonError> {
        self.check_idle_timeout();
        let session = self.warm_session.as_ref().ok_or(DaemonError::VaultLocked)?;
        let imported = import_kdbx_bytes(kdbx_bytes, kdbx_password, keyfile)?;
        let mut count = 0usize;
        for item in imported {
            let slug: String = item
                .title
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        c.to_ascii_lowercase()
                    } else {
                        '-'
                    }
                })
                .collect();
            self.store.put_entry(
                session,
                NewEntry {
                    id: None,
                    compartment,
                    kind: EntryKind::Login,
                    title: item.title,
                    handle: format!("vault://{}/{slug}-{count}", compartment.as_str()),
                    tags: if item.group.is_empty() {
                        vec!["kdbx-import".to_string()]
                    } else {
                        vec!["kdbx-import".to_string(), item.group]
                    },
                    tier: if compartment == CompartmentId::Critical {
                        SecurityTier::HardwareOnly
                    } else {
                        SecurityTier::Standard
                    },
                    payload: EntryPayload {
                        username: Some(item.username),
                        password: Some(item.password),
                        totp_secret: item.totp_secret,
                        urls: if item.url.is_empty() {
                            vec![]
                        } else {
                            vec![item.url]
                        },
                        notes: if item.notes.is_empty() {
                            None
                        } else {
                            Some(item.notes)
                        },
                        custom_fields: BTreeMap::new(),
                        ssh_private_key: None,
                        ai_policy: AiPolicy::default(),
                    },
                },
            )?;
            count += 1;
        }
        self.audit
            .record("admin", "import_kdbx", &format!("count={count}"), "ok");
        Ok(count)
    }

    pub fn merge_sync_dir(
        &mut self,
        remote_dir: &std::path::Path,
    ) -> Result<SyncReport, DaemonError> {
        self.check_idle_timeout();
        let session = self.warm_session.as_ref().ok_or(DaemonError::VaultLocked)?;
        let report = self.store.merge_sync_dir(session, remote_dir)?;
        self.audit.record(
            "admin",
            "sync_merge",
            &format!("merged={}", report.merged_entries),
            "ok",
        );
        Ok(report)
    }

    pub fn list_ssh_identities(
        &mut self,
    ) -> Result<Vec<(ed25519_dalek::VerifyingKey, String)>, DaemonError> {
        self.check_idle_timeout();
        let session = self.warm_session.as_ref().ok_or(DaemonError::VaultLocked)?;
        let mut out = Vec::new();
        for comp in [CompartmentId::Agent, CompartmentId::Daily] {
            if !session.has_compartment(comp) {
                continue;
            }
            for meta in self.store.list_index(session, comp)? {
                if meta.kind != EntryKind::SshKey {
                    continue;
                }
                let (_, payload) = self.store.get_entry_jit(session, comp, meta.id)?;
                if let Some(seed) = payload.ssh_private_key.as_deref() {
                    if let Ok(sk) = crate::ssh_agent::signing_key_from_seed_str(seed) {
                        out.push((sk.verifying_key(), meta.handle));
                    }
                }
            }
        }
        Ok(out)
    }

    pub fn sign_ssh_challenge(
        &mut self,
        requested_blob: &[u8],
        data: &[u8],
    ) -> Result<[u8; 64], DaemonError> {
        self.check_idle_timeout();
        let session = self.warm_session.as_ref().ok_or(DaemonError::VaultLocked)?;
        for comp in [CompartmentId::Agent, CompartmentId::Daily] {
            if !session.has_compartment(comp) {
                continue;
            }
            for meta in self.store.list_index(session, comp)? {
                if meta.kind != EntryKind::SshKey {
                    continue;
                }
                let (_, payload) = self.store.get_entry_jit(session, comp, meta.id)?;
                if let Some(seed) = payload.ssh_private_key.as_deref() {
                    if let Ok(sk) = crate::ssh_agent::signing_key_from_seed_str(seed) {
                        let blob =
                            crate::ssh_agent::openssh_ed25519_public_blob(&sk.verifying_key());
                        if blob == requested_blob {
                            let decision = self.approver.request_approval(&ApprovalRequest {
                                caller: "ssh-agent".to_string(),
                                action: "ssh_sign".to_string(),
                                target: meta.handle.clone(),
                                detail: format!("Sign SSH challenge ({} bytes)", data.len()),
                            });
                            if matches!(decision, ApprovalDecision::Deny) {
                                self.audit
                                    .record("ssh-agent", "ssh_sign", &meta.handle, "denied");
                                return Err(DaemonError::ApprovalDenied);
                            }
                            let sig = crate::ssh_agent::sign_ed25519(&sk, data);
                            self.last_activity = Some(Instant::now());
                            self.audit
                                .record("ssh-agent", "ssh_sign", &meta.handle, "ok");
                            return Ok(sig);
                        }
                    }
                }
            }
        }
        Err(DaemonError::PolicyDenied(
            "ssh identity not found".to_string(),
        ))
    }

    pub fn list_biometric_devices(&self) -> Vec<DetectedBiometricDevice> {
        discover_all_biometric_devices()
    }

    pub fn handle_browser_request(&mut self, request: BrowserRequest) -> BrowserResponse {
        self.check_idle_timeout();
        match request {
            BrowserRequest::PairStart {
                client_pub_b64,
                browser_name,
            } => {
                let (pending, server_pub_b64) = EphemeralSession::initiate();
                let preview = EphemeralSession::initiate();
                let _ = preview;
                let pair_id = format!("pair-{}", Uuid::new_v4());
                let temp_complete = EphemeralSession::initiate();
                let _ = temp_complete;
                let Ok(session) = pending.complete(&client_pub_b64, false) else {
                    return BrowserResponse::Error {
                        code: "invalid_key".to_string(),
                        message: "invalid client public key".to_string(),
                    };
                };
                let sas_code = session.sas_code().to_string();
                let session_id = session.session_id().to_string();
                self.paired_browser_sessions
                    .insert(session_id.clone(), session);
                self.audit
                    .record(&browser_name, "browser_pair_start", &pair_id, "ok");
                BrowserResponse::PairChallenge {
                    session_id,
                    server_pub_b64,
                    sas_code,
                }
            }
            BrowserRequest::PairConfirm {
                session_id,
                sas_code,
            } => {
                if let Some(sess) = self.paired_browser_sessions.get(&session_id) {
                    if sess.sas_code() == sas_code {
                        self.audit
                            .record("browser", "browser_pair_confirm", &session_id, "ok");
                        return BrowserResponse::Paired { session_id };
                    }
                }
                self.pending_browser_pairings.remove(&session_id);
                BrowserResponse::Error {
                    code: "sas_mismatch".to_string(),
                    message: "pairing confirmation failed".to_string(),
                }
            }
            BrowserRequest::Status => {
                let st = self.status();
                BrowserResponse::Status {
                    state: if st.locked {
                        "locked".to_string()
                    } else {
                        "warm".to_string()
                    },
                    unlocked_compartments: st.unlocked_compartments,
                    circuit_tripped: st.circuit_tripped,
                }
            }
            BrowserRequest::Lock => {
                self.lock("browser_requested");
                BrowserResponse::Locked
            }
            BrowserRequest::QueryOrigin { origin } => {
                if let Err(err) = self.check_browser_domain_rate(&origin) {
                    return err;
                }
                let Some(session) = self.warm_session.as_ref() else {
                    return BrowserResponse::Error {
                        code: "locked".to_string(),
                        message: "vault is locked".to_string(),
                    };
                };
                let matches = self
                    .store
                    .find_by_origin(session, CompartmentId::Daily, &origin)
                    .unwrap_or_default();
                let candidates = matches
                    .into_iter()
                    .map(|m| BrowserOriginCandidate {
                        entry_id: m.id,
                        compartment: m.compartment,
                        title: m.title,
                        kind: m.kind,
                        tier: m.tier,
                        requires_biometric: m.tier != SecurityTier::Standard,
                    })
                    .collect();
                BrowserResponse::OriginMatches { origin, candidates }
            }
            BrowserRequest::FillEntry {
                origin,
                entry_id,
                user_gesture_token,
            } => {
                if user_gesture_token.trim().is_empty() {
                    return BrowserResponse::Error {
                        code: "missing_gesture".to_string(),
                        message: "explicit user gesture is required for autofill".to_string(),
                    };
                }
                if let Err(err) = self.check_browser_domain_rate(&origin) {
                    return err;
                }
                let Some(session) = self.warm_session.as_ref() else {
                    return BrowserResponse::Error {
                        code: "locked".to_string(),
                        message: "vault is locked".to_string(),
                    };
                };
                let matches = self
                    .store
                    .find_by_origin(session, CompartmentId::Daily, &origin)
                    .unwrap_or_default();
                let Some(matched) = matches.iter().find(|m| m.id == entry_id) else {
                    self.audit
                        .record("browser", "fill_cross_origin_blocked", &origin, "denied");
                    return BrowserResponse::Error {
                        code: "origin_mismatch".to_string(),
                        message: "entry does not belong to requested origin".to_string(),
                    };
                };
                if matched.tier != SecurityTier::Standard {
                    let decision = self.approver.request_approval(&ApprovalRequest {
                        caller: "browser".to_string(),
                        action: "elevated_fill".to_string(),
                        target: origin.clone(),
                        detail: format!("Fill {}", matched.title),
                    });
                    if matches!(decision, ApprovalDecision::Deny) {
                        return BrowserResponse::Error {
                            code: "approval_denied".to_string(),
                            message: "user denied elevated fill".to_string(),
                        };
                    }
                }
                let Ok((meta, payload)) =
                    self.store
                        .get_entry_jit(session, CompartmentId::Daily, entry_id)
                else {
                    return BrowserResponse::Error {
                        code: "decrypt_failed".to_string(),
                        message: "unable to decrypt entry".to_string(),
                    };
                };
                let now_secs = Utc::now().timestamp().max(0) as u64;
                let totp = payload
                    .totp_secret
                    .as_deref()
                    .and_then(|s| generate_totp(s, now_secs, 6, 30, TotpAlgorithm::Sha1).ok());
                self.last_activity = Some(Instant::now());
                self.audit
                    .record("browser", "fill_entry", &meta.handle, "ok");
                BrowserResponse::FillCredential {
                    entry_id,
                    username: payload.username,
                    password: payload.password,
                    totp,
                }
            }
            BrowserRequest::GetTotp { origin, entry_id } => {
                if let Err(err) = self.check_browser_domain_rate(&origin) {
                    return err;
                }
                let Some(session) = self.warm_session.as_ref() else {
                    return BrowserResponse::Error {
                        code: "locked".to_string(),
                        message: "vault is locked".to_string(),
                    };
                };
                let matches = self
                    .store
                    .find_by_origin(session, CompartmentId::Daily, &origin)
                    .unwrap_or_default();
                if !matches.iter().any(|m| m.id == entry_id) {
                    return BrowserResponse::Error {
                        code: "origin_mismatch".to_string(),
                        message: "entry does not match origin".to_string(),
                    };
                }
                let Ok((_meta, payload)) =
                    self.store
                        .get_entry_jit(session, CompartmentId::Daily, entry_id)
                else {
                    return BrowserResponse::Error {
                        code: "not_found".to_string(),
                        message: "entry not found".to_string(),
                    };
                };
                let Some(secret) = payload.totp_secret.as_deref() else {
                    return BrowserResponse::Error {
                        code: "no_totp".to_string(),
                        message: "entry has no totp secret".to_string(),
                    };
                };
                let now_secs = Utc::now().timestamp().max(0) as u64;
                let Ok(code) = generate_totp(secret, now_secs, 6, 30, TotpAlgorithm::Sha1) else {
                    return BrowserResponse::Error {
                        code: "totp_error".to_string(),
                        message: "failed to generate totp".to_string(),
                    };
                };
                BrowserResponse::TotpCode {
                    entry_id,
                    code,
                    remaining_secs: 30 - (now_secs % 30),
                }
            }
        }
    }

    pub fn list_agent_handles(&mut self) -> Result<Vec<AgentHandleSummary>, DaemonError> {
        self.check_idle_timeout();
        let session = self.warm_session.as_ref().ok_or(DaemonError::VaultLocked)?;
        let mut out = Vec::new();
        for comp in [CompartmentId::Agent, CompartmentId::Daily] {
            if !session.has_compartment(comp) {
                continue;
            }
            for meta in self.store.list_index(session, comp)? {
                let (_, payload) = self.store.get_entry_jit(session, comp, meta.id)?;
                if payload.ai_policy.allow_run_inject || payload.ai_policy.allow_proxy_inject {
                    out.push(AgentHandleSummary {
                        handle: meta.handle,
                        title: meta.title,
                        compartment: meta.compartment,
                        allow_run_inject: payload.ai_policy.allow_run_inject,
                        allow_proxy_inject: payload.ai_policy.allow_proxy_inject,
                        allowed_hosts: payload.ai_policy.allowed_hosts,
                    });
                }
            }
        }
        Ok(out)
    }

    pub fn grant_lease(
        &mut self,
        caller: &str,
        allowed_handles: Vec<String>,
        ttl_secs: u64,
        max_uses: u32,
    ) -> AgentLease {
        let lease = AgentLease {
            lease_id: format!("lease-{}", Uuid::new_v4()),
            caller: caller.to_string(),
            allowed_handles,
            expires_at: Utc::now() + ChronoDuration::seconds(ttl_secs as i64),
            remaining_uses: max_uses,
        };
        self.leases.insert(lease.lease_id.clone(), lease.clone());
        self.audit
            .record(caller, "grant_lease", &lease.lease_id, "ok");
        lease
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
            .ok_or_else(|| DaemonError::LeaseInvalid(lease_id.to_string()))?;
        self.audit.record("user", "revoke_lease", lease_id, "ok");
        Ok(())
    }

    pub fn resolve_agent_run(
        &mut self,
        caller: &str,
        command: &[String],
        env_refs: &[(String, String)],
        lease_id: Option<&str>,
    ) -> Result<Vec<InjectedEnvSecret>, DaemonError> {
        self.check_idle_timeout();
        let program = command
            .first()
            .ok_or_else(|| DaemonError::PolicyDenied("empty command".to_string()))?;

        let mut handles = Vec::with_capacity(env_refs.len());
        for (_, handle) in env_refs {
            if handle.starts_with("vault://critical/") {
                self.audit
                    .record(caller, "agent_run_critical_blocked", handle, "denied");
                return Err(DaemonError::PolicyDenied(
                    "critical compartment is strictly forbidden for AI agents".to_string(),
                ));
            }
            handles.push(handle.clone());
        }

        let session = self.warm_session.as_ref().ok_or(DaemonError::VaultLocked)?;
        let mut resolved = Vec::with_capacity(env_refs.len());
        for (env_name, handle) in env_refs {
            let (meta, payload) = self.store.get_entry_by_handle(session, handle)?;
            if meta.compartment == CompartmentId::Critical {
                return Err(DaemonError::PolicyDenied(
                    "critical compartment forbidden for AI agents".to_string(),
                ));
            }
            if !payload.ai_policy.allow_run_inject {
                return Err(DaemonError::PolicyDenied(format!(
                    "entry {handle} does not allow run injection"
                )));
            }
            if !payload.ai_policy.allowed_commands.is_empty()
                && !payload
                    .ai_policy
                    .allowed_commands
                    .iter()
                    .any(|allowed| allowed == program)
            {
                return Err(DaemonError::PolicyDenied(format!(
                    "command {program} is not in allowlist for {handle}"
                )));
            }
            let secret_val = payload.password.ok_or_else(|| {
                DaemonError::PolicyDenied(format!("entry {handle} has no secret value"))
            })?;
            resolved.push(InjectedEnvSecret {
                env_name: env_name.clone(),
                handle: handle.clone(),
                secret_value: Zeroizing::new(secret_val),
            });
        }

        self.authorize_agent_action(
            caller,
            "agent_run_inject",
            &handles,
            &command.join(" "),
            lease_id,
        )?;
        self.last_activity = Some(Instant::now());
        self.audit
            .record(caller, "agent_run_inject", &handles.join(","), "ok");
        Ok(resolved)
    }

    pub fn resolve_agent_proxy(
        &mut self,
        caller: &str,
        handle: &str,
        target_url: &str,
        lease_id: Option<&str>,
    ) -> Result<ResolvedProxyCredential, DaemonError> {
        self.check_idle_timeout();
        if handle.starts_with("vault://critical/") {
            self.audit
                .record(caller, "agent_proxy_critical_blocked", handle, "denied");
            return Err(DaemonError::PolicyDenied(
                "critical compartment is strictly forbidden for AI agents".to_string(),
            ));
        }

        let session = self.warm_session.as_ref().ok_or(DaemonError::VaultLocked)?;
        let (meta, payload) = self.store.get_entry_by_handle(session, handle)?;
        if meta.compartment == CompartmentId::Critical {
            return Err(DaemonError::PolicyDenied(
                "critical compartment forbidden for AI agents".to_string(),
            ));
        }
        if !payload.ai_policy.allow_proxy_inject {
            return Err(DaemonError::PolicyDenied(format!(
                "entry {handle} does not allow proxy injection"
            )));
        }
        validate_proxy_target(target_url, &payload.ai_policy.allowed_hosts)?;

        let secret = payload.password.ok_or_else(|| {
            DaemonError::PolicyDenied(format!("entry {handle} has no secret value"))
        })?;
        let inject_header = payload
            .ai_policy
            .inject_header
            .unwrap_or_else(|| "Authorization: Bearer {{secret}}".to_string());

        self.authorize_agent_action(
            caller,
            "agent_proxy_call",
            &[handle.to_string()],
            target_url,
            lease_id,
        )?;
        self.last_activity = Some(Instant::now());
        self.audit
            .record(caller, "agent_proxy_call", target_url, "ok");

        Ok(ResolvedProxyCredential {
            handle: handle.to_string(),
            allowed_hosts: payload.ai_policy.allowed_hosts,
            inject_header,
            secret_value: Zeroizing::new(secret),
        })
    }

    pub fn audit_events(&self) -> &[AuditEvent] {
        self.audit.events()
    }

    pub fn verify_audit_chain(&self) -> Result<(), DaemonError> {
        self.audit.verify_chain()
    }

    fn check_browser_domain_rate(&mut self, origin: &str) -> Result<(), BrowserResponse> {
        let host = url::Url::parse(origin)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_else(|| origin.to_string());
        match self.rate_limiter.record(&host) {
            Ok(()) => Ok(()),
            Err(IpcError::CircuitTripped { distinct_domains }) => {
                self.lock("anti_harvesting_circuit_tripped");
                self.audit.record(
                    "browser",
                    "CRITICAL_CIRCUIT_TRIPPED",
                    &format!("domains={distinct_domains}"),
                    "auto_locked",
                );
                Err(BrowserResponse::Error {
                    code: "circuit_tripped".to_string(),
                    message: "anomalous multi-domain harvesting detected; vault auto-locked"
                        .to_string(),
                })
            }
            Err(err) => Err(BrowserResponse::Error {
                code: "rate_limited".to_string(),
                message: err.to_string(),
            }),
        }
    }

    fn authorize_agent_action(
        &mut self,
        caller: &str,
        action: &str,
        handles: &[String],
        detail: &str,
        lease_id: Option<&str>,
    ) -> Result<(), DaemonError> {
        if let Some(id) = lease_id {
            let now = Utc::now();
            if let Some(lease) = self.leases.get_mut(id) {
                let covers_all = handles
                    .iter()
                    .all(|h| lease.allowed_handles.iter().any(|allowed| allowed == h));
                if lease.caller == caller
                    && lease.expires_at > now
                    && lease.remaining_uses > 0
                    && covers_all
                {
                    lease.remaining_uses -= 1;
                    return Ok(());
                }
            }
        }

        let decision = self.approver.request_approval(&ApprovalRequest {
            caller: caller.to_string(),
            action: action.to_string(),
            target: handles.join(", "),
            detail: detail.to_string(),
        });
        match decision {
            ApprovalDecision::ApproveOnce => Ok(()),
            ApprovalDecision::ApproveLease { ttl_secs, max_uses } => {
                self.grant_lease(caller, handles.to_vec(), ttl_secs, max_uses);
                Ok(())
            }
            ApprovalDecision::Deny => {
                self.audit
                    .record(caller, action, &handles.join(","), "denied");
                Err(DaemonError::ApprovalDenied)
            }
        }
    }
}
