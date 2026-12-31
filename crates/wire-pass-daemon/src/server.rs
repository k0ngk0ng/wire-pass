use crate::approval::{
    ApprovalDecisionInput, ApprovalDecisionKind, ApprovalHistoryItem, ApprovalQueue,
    ApprovalResolution, PendingApproval, PendingApprovalCreate,
};
use crate::audit::AuditEvent;
use crate::broker::{
    execute_proxy_http_request, run_with_injected_secrets, BrokerExecResult, ProxyCallResult,
};
use crate::clipboard::{clear_clipboard_if_ours, copy_concealed_with_auto_clear};
use crate::error::DaemonError;
use crate::lan_approver::{
    build_lan_approver_router, detect_private_lan_urls, ActiveLanPairing, LanApproverManager,
    LanApproverState, LanApproverStatus, DEFAULT_LAN_APPROVER_PORT,
};
use crate::quick_unlock::QuickUnlockSlotInfo;
use crate::state::{
    bind_biokey_secret, read_verified_biokey_secret_cancellable, AgentLease, BackupStatusDto,
    BioKeyBindResult, DaemonCore, DaemonStatus, EntryDetailDto, EntryMutationInput,
    EntrySshPolicyInput, EntrySummaryDto, GatewayTokenDto, GroupNodeDto, LeaseScopeInput,
    LoadedSshEntryDto, SyncStatusDto,
};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;
use uuid::Uuid;
use wire_pass_bio::biokey::{
    discover_biokey_devices, resolve_biokey_port_for_unlock, BioKeyDeviceInfo, BioKeyEnrollResult,
    BioKeyLedColor, BioKeyLedMode, BioKeyMatchResult, BioKeyTransport, SerialBioKeyTransport,
    BIOKEY_DEFAULT_BAUD, BIOKEY_USB_PID, BIOKEY_USB_VID,
};
use wire_pass_bio::biokey_hid::{
    discover_biokey_hid_endpoints, resolve_biokey_unlock_mode, wait_for_match_cancellable,
    wait_for_match_cancellable_with_grace, wait_for_match_with_config, BioKeyHidEndpoint,
    BioKeyHidPort, BioKeyMode, BioKeySmartEvent, BioKeySmartSessionConfig, HidApiSmartPort,
};
use wire_pass_bio::error::BioError;
use wire_pass_bio::platform::verify_native_os_biometric;
use wire_pass_bio::provider::DetectedBiometricDevice;
use wire_pass_core::kdbx_model::MergeReport;
use wire_pass_core::passgen::{generate_passphrase, generate_password, PasswordOptions};
use wire_pass_ipc::protocol::{BrowserRequest, BrowserResponse};
use wire_pass_sync::backup::{BackupRunReport, BackupTargetConfig};
use wire_pass_sync::{
    sync_database_with_remote, test_sync_connection, CloudFolderInfo, ConnectionProbe,
    RemoteSyncResult, SyncAction, SyncTarget,
};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BioKeyHidLiveStatus {
    pub active: bool,
    pub mode: BioKeyMode,
    pub state: String,
    pub serial: Option<String>,
    pub slot: Option<u16>,
    pub score: Option<u16>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BioKeyHidStatusResponse {
    pub live: BioKeyHidLiveStatus,
    pub endpoints: Vec<BioKeyHidEndpoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BioKeyHidIdentifyResponse {
    pub serial: String,
    pub slot_id: u16,
    pub score: u16,
    pub events: Vec<BioKeySmartEvent>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRole {
    Admin,
    Client,
}

pub struct LanServerHandle {
    pub port: u16,
    pub shutdown: tokio::sync::oneshot::Sender<()>,
    pub task: tokio::task::JoinHandle<()>,
}

#[derive(Clone)]
pub struct AppState {
    pub daemon: Arc<Mutex<DaemonCore>>,
    pub admin_token: Arc<String>,
    pub client_token: Arc<String>,
    pub biokey_active_cancel: Arc<StdMutex<Option<Arc<AtomicBool>>>>,
    pub biokey_serial_lock: Arc<Mutex<()>>,
    pub biokey_hid_status: Arc<StdMutex<BioKeyHidLiveStatus>>,
    pub on_unlock_requested: Option<Arc<dyn Fn() + Send + Sync>>,
    pub on_unlocked: Option<Arc<dyn Fn() + Send + Sync>>,
    pub on_approval_requested: Option<Arc<dyn Fn() + Send + Sync>>,
    pub unlock_notify: Arc<tokio::sync::Notify>,
    pub approvals: ApprovalQueue,
    pub use_async_approval_queue: bool,
    pub lan_approver: Arc<StdMutex<LanApproverManager>>,
    pub lan_server: Arc<Mutex<Option<LanServerHandle>>>,
}

impl AppState {
    pub fn new(daemon: Arc<Mutex<DaemonCore>>, bearer_token: Arc<String>) -> Self {
        Self::new_with_roles(daemon, Arc::clone(&bearer_token), bearer_token)
    }

    pub fn new_with_roles(
        daemon: Arc<Mutex<DaemonCore>>,
        admin_token: Arc<String>,
        client_token: Arc<String>,
    ) -> Self {
        Self {
            daemon,
            admin_token,
            client_token,
            biokey_active_cancel: Arc::new(StdMutex::new(None)),
            biokey_serial_lock: Arc::new(Mutex::new(())),
            biokey_hid_status: Arc::new(StdMutex::new(BioKeyHidLiveStatus {
                active: false,
                mode: BioKeyMode::Auto,
                state: "idle".to_string(),
                serial: None,
                slot: None,
                score: None,
                message: None,
            })),
            on_unlock_requested: None,
            on_unlocked: None,
            on_approval_requested: None,
            unlock_notify: Arc::new(tokio::sync::Notify::new()),
            approvals: ApprovalQueue::new(),
            use_async_approval_queue: false,
            lan_approver: Arc::new(StdMutex::new(LanApproverManager::new())),
            lan_server: Arc::new(Mutex::new(None)),
        }
    }

    pub fn with_async_approval_queue(mut self, enabled: bool) -> Self {
        self.use_async_approval_queue = enabled;
        self
    }

    pub fn with_approval_callback<F>(mut self, callback: F) -> Self
    where
        F: Fn() + Send + Sync + 'static,
    {
        self.on_approval_requested = Some(Arc::new(callback));
        self
    }

    pub fn notify_approval_requested(&self) {
        if let Some(cb) = &self.on_approval_requested {
            cb();
        }
    }

    pub fn set_biokey_hid_status(&self, status: BioKeyHidLiveStatus) {
        if let Ok(mut guard) = self.biokey_hid_status.lock() {
            *guard = status;
        }
    }

    pub fn get_biokey_hid_status(&self) -> BioKeyHidLiveStatus {
        self.biokey_hid_status
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn with_unlock_callback<F>(mut self, callback: F) -> Self
    where
        F: Fn() + Send + Sync + 'static,
    {
        self.on_unlock_requested = Some(Arc::new(callback));
        self
    }

    pub fn with_unlocked_callback<F>(mut self, callback: F) -> Self
    where
        F: Fn() + Send + Sync + 'static,
    {
        self.on_unlocked = Some(Arc::new(callback));
        self
    }

    pub fn notify_unlock_requested(&self) {
        if let Some(cb) = &self.on_unlock_requested {
            cb();
        }
    }

    pub fn notify_unlocked(&self) {
        self.unlock_notify.notify_waiters();
        if let Some(cb) = &self.on_unlocked {
            cb();
        }
    }

    pub fn cancel_active_biokey(&self) {
        if let Ok(guard) = self.biokey_active_cancel.lock() {
            if let Some(flag) = guard.as_ref() {
                flag.store(true, Ordering::Release);
            }
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct UnlockRequest {
    pub master_password: Option<String>,
    pub keyfile_path: Option<PathBuf>,
    pub enable_quick_unlock: Option<bool>,
    pub read_only: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct QuickUnlockRequest {
    pub slot_id: String,
    pub hardware_secret_hex: Option<String>,
    pub read_only: Option<bool>,
}

#[derive(Debug, Deserialize, Default)]
pub struct UnlockWaitRequest {
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct EnrollQuickUnlockRequest {
    pub slot_id: String,
    pub label: String,
    pub provider: String,
    pub hardware_secret_hex: String,
}

#[derive(Debug, Deserialize)]
pub struct BioKeyProbeRequest {
    pub port_path: String,
    pub baud_rate: Option<u32>,
    pub password_hex: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct BioKeyLedRequest {
    pub port_path: String,
    pub baud_rate: Option<u32>,
    pub password_hex: Option<String>,
    pub mode: BioKeyLedMode,
    pub speed: Option<u8>,
    pub color: BioKeyLedColor,
    pub count: Option<u8>,
}

#[derive(Debug, Deserialize)]
pub struct BioKeyEnrollFingerRequest {
    pub port_path: String,
    pub baud_rate: Option<u32>,
    pub password_hex: Option<String>,
    pub slot_id: Option<u8>,
}

#[derive(Debug, Deserialize)]
pub struct BioKeyDeleteFingerRequest {
    pub port_path: String,
    pub baud_rate: Option<u32>,
    pub password_hex: Option<String>,
    pub slot_id: u16,
}

#[derive(Debug, Deserialize)]
pub struct BioKeyBindRequest {
    pub port_path: Option<String>,
    pub baud_rate: Option<u32>,
    pub password_hex: Option<String>,
    pub label: Option<String>,
    pub min_score: Option<u16>,
    pub hid_serial: Option<String>,
    pub mode: Option<BioKeyMode>,
}

#[derive(Debug, Deserialize)]
pub struct BioKeyUnlockRequest {
    pub slot_id: String,
    pub port_path: Option<String>,
    pub baud_rate: Option<u32>,
    pub password_hex: Option<String>,
    pub min_score: Option<u16>,
    pub read_only: Option<bool>,
    pub hid_serial: Option<String>,
    pub mode: Option<BioKeyMode>,
}

#[derive(Debug, Default, Deserialize)]
pub struct BioKeyHidIdentifyRequest {
    pub serial: Option<String>,
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateConfigRequest {
    pub warm_ttl_secs: Option<u64>,
    pub max_distinct_domains_in_window: Option<usize>,
    pub backup_before_save: Option<bool>,
    pub sync_system_ssh_agent: Option<bool>,
    pub clear_ssh_agent_on_lock: Option<bool>,
    pub reset_circuit: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
pub struct LockRequest {
    pub keep_ssh_keys: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct BackupConfigRequest {
    pub targets: Vec<BackupTargetConfig>,
    pub interval_mins: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct CreateGroupRequest {
    pub name: String,
    pub parent_uuid: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
pub struct ListEntriesQuery {
    pub include_recycle_bin: Option<bool>,
    pub q: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DeleteEntryQuery {
    pub permanent: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct AttachmentNameQuery {
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct PutAttachmentRequest {
    pub name: String,
    pub data_b64: String,
}

#[derive(Debug, Serialize)]
pub struct AttachmentDataResponse {
    pub name: String,
    pub size_bytes: usize,
    pub mime_type: String,
    pub preview_kind: String,
    pub data_b64: String,
}

#[derive(Debug, Deserialize)]
pub struct CliListQuery {
    pub group: Option<String>,
    pub search: Option<String>,
    pub ai_only: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct CliRunRequest {
    pub caller: String,
    pub command: Vec<String>,
    pub env_refs: Vec<(String, String)>,
    pub lease_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CliProxyRequest {
    pub caller: String,
    pub entry: String,
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    pub lease_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CliTotpRequest {
    pub entry: String,
    pub caller: Option<String>,
    pub lease_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct GrantLeaseRequest {
    pub caller: String,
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

#[derive(Debug, Deserialize)]
pub struct RevokeCallerRequest {
    pub caller: String,
}

#[derive(Debug, Deserialize)]
pub struct MintGatewayTokenRequest {
    pub lease_id: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct EnableLanApproverRequest {
    pub port: Option<u16>,
}

#[derive(Debug, Deserialize)]
pub struct GenPassApiRequest {
    pub mode: Option<String>,
    pub length: Option<usize>,
    pub words: Option<usize>,
    pub separator: Option<String>,
    pub symbols: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct GenPassApiResponse {
    pub value: String,
}

#[derive(Debug, Serialize)]
pub struct TotpApiResponse {
    pub code: String,
    pub remaining_secs: u64,
}

#[derive(Debug, Deserialize)]
pub struct ClipboardApiRequest {
    pub text: String,
    pub clear_after_secs: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct ApiErrorBody {
    pub error: String,
}

fn token_matches(provided: &str, expected: &str) -> bool {
    let a = provided.as_bytes();
    let b = expected.as_bytes();
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

pub fn check_client_auth(
    headers: &HeaderMap,
    st: &AppState,
) -> Result<AuthRole, (StatusCode, Json<ApiErrorBody>)> {
    let provided = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    let Some(token) = provided else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(ApiErrorBody {
                error: "unauthorized".to_string(),
            }),
        ));
    };
    if token_matches(token, st.admin_token.as_str()) {
        Ok(AuthRole::Admin)
    } else if token_matches(token, st.client_token.as_str()) {
        Ok(AuthRole::Client)
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(ApiErrorBody {
                error: "unauthorized".to_string(),
            }),
        ))
    }
}

pub fn check_admin_auth(
    headers: &HeaderMap,
    st: &AppState,
) -> Result<(), (StatusCode, Json<ApiErrorBody>)> {
    match check_client_auth(headers, st)? {
        AuthRole::Admin => Ok(()),
        AuthRole::Client => Err((
            StatusCode::FORBIDDEN,
            Json(ApiErrorBody {
                error: "admin role required".to_string(),
            }),
        )),
    }
}

fn err_resp(status: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<ApiErrorBody>) {
    (status, Json(ApiErrorBody { error: msg.into() }))
}

fn is_allowed_local_origin(origin: &str) -> bool {
    origin.starts_with("http://127.0.0.1:")
        || origin.starts_with("http://localhost:")
        || origin == "http://localhost"
        || origin == "tauri://localhost"
        || origin == "https://tauri.localhost"
}

async fn local_cors_middleware(req: Request, next: Next) -> Response {
    let origin = req
        .headers()
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    if req.method() == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        if let Some(orig) = origin.filter(|o| is_allowed_local_origin(o)) {
            if let Ok(val) = HeaderValue::from_str(&orig) {
                resp.headers_mut()
                    .insert("access-control-allow-origin", val);
                resp.headers_mut().insert(
                    "access-control-allow-headers",
                    HeaderValue::from_static("authorization, content-type"),
                );
                resp.headers_mut().insert(
                    "access-control-allow-methods",
                    HeaderValue::from_static("GET, POST, PUT, DELETE, OPTIONS"),
                );
            }
        }
        return resp;
    }

    let mut resp = next.run(req).await;
    if let Some(orig) = origin.filter(|o| is_allowed_local_origin(o)) {
        if let Ok(val) = HeaderValue::from_str(&orig) {
            resp.headers_mut()
                .insert("access-control-allow-origin", val);
            resp.headers_mut()
                .insert("vary", HeaderValue::from_static("origin"));
        }
    }
    resp
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/v1/status", get(handle_status))
        .route("/v1/config", post(handle_update_config))
        .route("/v1/unlock", post(handle_unlock))
        .route("/v1/unlock/quick", post(handle_quick_unlock))
        .route("/v1/unlock/request", post(handle_unlock_request))
        .route("/v1/lock", post(handle_lock))
        .route("/v1/ssh/clear", post(handle_ssh_clear))
        .route("/v1/ssh/loaded", get(handle_ssh_loaded))
        .route(
            "/v1/groups",
            get(handle_list_groups).post(handle_create_group),
        )
        .route(
            "/v1/entries",
            get(handle_list_entries).post(handle_create_entry),
        )
        .route(
            "/v1/entries/{id}",
            get(handle_get_entry)
                .put(handle_update_entry)
                .delete(handle_delete_entry),
        )
        .route("/v1/entries/{id}/clone", post(handle_clone_entry))
        .route("/v1/entries/{id}/totp", get(handle_entry_totp))
        .route(
            "/v1/entries/{id}/attachment",
            get(handle_get_attachment)
                .post(handle_put_attachment)
                .delete(handle_delete_attachment)
                .layer(DefaultBodyLimit::max(72 * 1024 * 1024)),
        )
        .route(
            "/v1/entries/{id}/history/{index}/attachment",
            get(handle_get_history_attachment),
        )
        .route(
            "/v1/entries/{id}/history/{index}/restore",
            post(handle_restore_history),
        )
        .route(
            "/v1/entries/{id}/history/{index}",
            delete(handle_delete_history),
        )
        .route("/v1/entries/{id}/ssh-policy", post(handle_set_ssh_policy))
        .route("/v1/entries/{id}/ssh/load", post(handle_load_entry_ssh))
        .route("/v1/entries/{id}/ssh/unload", post(handle_unload_entry_ssh))
        .route("/v1/database/merge", post(handle_merge_external))
        .route("/v1/sync/status", get(handle_sync_status))
        .route("/v1/sync/config", post(handle_sync_config))
        .route("/v1/sync/test", post(handle_sync_test))
        .route("/v1/sync/run", post(handle_sync_run))
        .route("/v1/backups/status", get(handle_backup_status))
        .route("/v1/backups/config", post(handle_backup_config))
        .route("/v1/backups/run", post(handle_backup_run))
        .route("/v1/cloud/folders", get(handle_cloud_folders))
        .route("/v1/browser", post(handle_browser))
        .route("/v1/cli/entries", get(handle_cli_list))
        .route("/v1/cli/run", post(handle_cli_run))
        .route("/v1/cli/proxy", post(handle_cli_proxy))
        .route("/v1/cli/totp", post(handle_cli_totp))
        .route(
            "/v1/cli/leases",
            get(handle_list_leases).post(handle_grant_lease),
        )
        .route("/v1/cli/leases/revoke-caller", post(handle_revoke_caller))
        .route("/v1/cli/leases/{id}/revoke", post(handle_revoke_lease))
        .route("/v1/approvals/pending", get(handle_list_pending_approvals))
        .route("/v1/approvals/history", get(handle_list_approval_history))
        .route("/v1/approvals/{id}/decide", post(handle_decide_approval))
        .route("/v1/gateway/tokens", post(handle_mint_gateway_token))
        .route("/v1/gw/{entry}/{*upstream_path}", any(handle_sdk_gateway))
        .route("/v1/lan-approver/status", get(handle_lan_approver_status))
        .route("/v1/lan-approver/enable", post(handle_lan_approver_enable))
        .route(
            "/v1/lan-approver/disable",
            post(handle_lan_approver_disable),
        )
        .route(
            "/v1/lan-approver/pair/start",
            post(handle_lan_approver_pair_start),
        )
        .route(
            "/v1/lan-approver/devices/{id}",
            delete(handle_lan_approver_remove_device),
        )
        .route("/v1/bio/devices", get(handle_bio_devices))
        .route("/v1/bio/quick-enroll", post(handle_bio_quick_enroll))
        .route("/v1/bio/quick-clear", post(handle_bio_quick_clear))
        .route("/v1/bio/biokey/probe", post(handle_bio_biokey_probe))
        .route("/v1/bio/biokey/led", post(handle_bio_biokey_led))
        .route(
            "/v1/bio/biokey/enroll-finger",
            post(handle_bio_biokey_enroll_finger),
        )
        .route(
            "/v1/bio/biokey/delete-finger",
            post(handle_bio_biokey_delete_finger),
        )
        .route("/v1/bio/biokey/bind", post(handle_bio_biokey_bind))
        .route("/v1/bio/biokey/unlock", post(handle_bio_biokey_unlock))
        .route("/v1/bio/biokey/cancel", post(handle_bio_biokey_cancel))
        .route(
            "/v1/bio/biokey/hid/status",
            get(handle_bio_biokey_hid_status),
        )
        .route(
            "/v1/bio/biokey/hid/identify",
            post(handle_bio_biokey_hid_identify),
        )
        .route("/v1/tools/genpass", post(handle_genpass))
        .route(
            "/v1/tools/clipboard",
            post(handle_clipboard).delete(handle_clear_clipboard),
        )
        .route("/v1/audit", get(handle_audit))
        .layer(middleware::from_fn(local_cors_middleware))
        .with_state(state)
}

async fn handle_status(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<DaemonStatus>, (StatusCode, Json<ApiErrorBody>)> {
    let _ = check_client_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    Ok(Json(daemon.status()))
}

async fn handle_update_config(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UpdateConfigRequest>,
) -> Result<Json<DaemonStatus>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    daemon.update_config(
        req.warm_ttl_secs,
        req.max_distinct_domains_in_window,
        req.backup_before_save,
        req.sync_system_ssh_agent,
        req.clear_ssh_agent_on_lock,
        req.reset_circuit.unwrap_or(false),
    );
    Ok(Json(daemon.status()))
}

async fn handle_unlock(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UnlockRequest>,
) -> Result<Json<DaemonStatus>, (StatusCode, Json<ApiErrorBody>)> {
    let _ = check_client_auth(&headers, &st)?;
    st.cancel_active_biokey();
    let enable_quick = req.enable_quick_unlock.unwrap_or(true);
    {
        let mut daemon = st.daemon.lock().await;
        daemon
            .unlock_with_options(
                req.master_password.as_deref(),
                req.keyfile_path.as_deref(),
                enable_quick,
                req.read_only.unwrap_or(false),
            )
            .map_err(|e| err_resp(StatusCode::UNAUTHORIZED, e.to_string()))?;
    }
    st.notify_unlocked();
    if enable_quick {
        let biokey_dev = discover_biokey_devices()
            .into_iter()
            .find(|d| d.vendor_id == Some(BIOKEY_USB_VID) && d.product_id == Some(BIOKEY_USB_PID));
        if let Some(dev) = biokey_dev {
            let port_path = dev.path;
            let hid_endpoints = discover_biokey_hid_endpoints();
            let hid_serial = dev
                .serial_number
                .filter(|s| hid_endpoints.iter().any(|ep| &ep.serial == s))
                .or_else(|| (hid_endpoints.len() == 1).then(|| hid_endpoints[0].serial.clone()));
            let _serial_guard = st.biokey_serial_lock.lock().await;
            let transport = SerialBioKeyTransport::new(port_path.clone(), BIOKEY_DEFAULT_BAUD);
            if let Ok(Ok((device, secret))) =
                tokio::task::spawn_blocking(move || bind_biokey_secret(&transport)).await
            {
                let mut daemon = st.daemon.lock().await;
                let _ = daemon.complete_biokey_bind_with_hid(
                    &port_path,
                    BIOKEY_DEFAULT_BAUD,
                    "BioKey",
                    0,
                    device,
                    &secret,
                    hid_serial,
                    BioKeyMode::Auto,
                );
            }
        }
    }
    let mut daemon = st.daemon.lock().await;
    Ok(Json(daemon.status()))
}

pub async fn request_desktop_unlock_and_wait(
    st: &AppState,
    timeout_secs: u64,
) -> Result<DaemonStatus, (StatusCode, Json<ApiErrorBody>)> {
    {
        let mut daemon = st.daemon.lock().await;
        if !daemon.is_locked() {
            return Ok(daemon.status());
        }
    }
    if st.on_unlock_requested.is_none() {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "desktop app is not attached; unlock in WirePass desktop app or pass --password-env <VAR>",
        ));
    }
    let clamped_timeout = timeout_secs.clamp(1, 300);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(clamped_timeout);
    let initial_wait = st.unlock_notify.notified();
    tokio::pin!(initial_wait);
    initial_wait.as_mut().enable();
    st.notify_unlock_requested();

    let mut first_wait = true;
    loop {
        {
            let mut daemon = st.daemon.lock().await;
            if !daemon.is_locked() {
                return Ok(daemon.status());
            }
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(err_resp(
                StatusCode::REQUEST_TIMEOUT,
                "timed out waiting for unlock in WirePass desktop app",
            ));
        }
        let remaining = deadline - now;
        if first_wait {
            first_wait = false;
            if tokio::time::timeout(remaining, initial_wait.as_mut())
                .await
                .is_err()
            {
                let mut daemon = st.daemon.lock().await;
                if !daemon.is_locked() {
                    return Ok(daemon.status());
                }
                return Err(err_resp(
                    StatusCode::REQUEST_TIMEOUT,
                    "timed out waiting for unlock in WirePass desktop app",
                ));
            }
        } else {
            let next_wait = st.unlock_notify.notified();
            if tokio::time::timeout(remaining, next_wait).await.is_err() {
                let mut daemon = st.daemon.lock().await;
                if !daemon.is_locked() {
                    return Ok(daemon.status());
                }
                return Err(err_resp(
                    StatusCode::REQUEST_TIMEOUT,
                    "timed out waiting for unlock in WirePass desktop app",
                ));
            }
        }
    }
}

async fn handle_unlock_request(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UnlockWaitRequest>,
) -> Result<Json<DaemonStatus>, (StatusCode, Json<ApiErrorBody>)> {
    let _ = check_client_auth(&headers, &st)?;
    let status = request_desktop_unlock_and_wait(&st, req.timeout_secs.unwrap_or(120)).await?;
    Ok(Json(status))
}

async fn handle_quick_unlock(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<QuickUnlockRequest>,
) -> Result<Json<DaemonStatus>, (StatusCode, Json<ApiErrorBody>)> {
    let _ = check_client_auth(&headers, &st)?;
    let read_only = req.read_only.unwrap_or(false);
    if let Some(h) = req.hardware_secret_hex {
        let hw_bytes =
            hex::decode(&h).map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
        let status = {
            let mut daemon = st.daemon.lock().await;
            daemon
                .unlock_quick_hardware(&req.slot_id, &hw_bytes, read_only)
                .map_err(|e| err_resp(StatusCode::UNAUTHORIZED, e.to_string()))?;
            daemon.status()
        };
        st.notify_unlocked();
        return Ok(Json(status));
    }
    let has_slot = {
        let daemon = st.daemon.lock().await;
        daemon.has_os_biometric_slot(&req.slot_id)
    };
    if !has_slot {
        return Err(err_resp(
            StatusCode::UNAUTHORIZED,
            "快速解锁凭据不可用，请使用主密码",
        ));
    }
    let verified = tokio::task::spawn_blocking(|| verify_native_os_biometric("解锁 WirePass"))
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let status = {
        let mut daemon = st.daemon.lock().await;
        if let Err(err) = verified {
            daemon.record_audit_denied("biometric", "unlock_quick", &req.slot_id);
            return Err(err_resp(StatusCode::UNAUTHORIZED, err.to_string()));
        }
        daemon
            .unlock_quick_os_verified(&req.slot_id, read_only, || Ok(()))
            .map_err(|e| err_resp(StatusCode::UNAUTHORIZED, e.to_string()))?;
        daemon.status()
    };
    st.notify_unlocked();
    Ok(Json(status))
}

async fn handle_lock(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<DaemonStatus>, (StatusCode, Json<ApiErrorBody>)> {
    let _ = check_client_auth(&headers, &st)?;
    let req = if body.is_empty() {
        LockRequest::default()
    } else {
        serde_json::from_slice::<LockRequest>(&body).unwrap_or_default()
    };
    let clear_override = req.keep_ssh_keys.map(|keep| !keep);
    st.approvals.cancel_all("cancelled_on_lock");
    let mut daemon = st.daemon.lock().await;
    daemon.lock_with_options("api_requested", clear_override);
    Ok(Json(daemon.status()))
}

async fn handle_ssh_clear(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<DaemonStatus>, (StatusCode, Json<ApiErrorBody>)> {
    let _ = check_client_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    daemon.clear_ssh_agent_keys();
    Ok(Json(daemon.status()))
}

async fn handle_list_groups(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<GroupNodeDto>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    let tree = daemon
        .list_groups()
        .map_err(|e| err_resp(StatusCode::LOCKED, e.to_string()))?;
    Ok(Json(tree))
}

async fn handle_create_group(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateGroupRequest>,
) -> Result<Json<GroupNodeDto>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    let g = daemon
        .create_group(&req.name, req.parent_uuid)
        .map_err(|e| mutation_err(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(g))
}

async fn handle_list_entries(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListEntriesQuery>,
) -> Result<Json<Vec<EntrySummaryDto>>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    let list = daemon
        .search_entries(q.include_recycle_bin.unwrap_or(false), q.q.as_deref())
        .map_err(|e| err_resp(StatusCode::LOCKED, e.to_string()))?;
    Ok(Json(list))
}

async fn handle_get_entry(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<EntryDetailDto>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    let detail = daemon
        .get_entry_detail(id)
        .map_err(|e| err_resp(StatusCode::NOT_FOUND, e.to_string()))?;
    Ok(Json(detail))
}

async fn handle_create_entry(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<EntryMutationInput>,
) -> Result<Json<EntryDetailDto>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    let created = daemon
        .create_entry(req)
        .map_err(|e| mutation_err(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(created))
}

async fn handle_update_entry(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(req): Json<EntryMutationInput>,
) -> Result<Json<EntryDetailDto>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    let updated = daemon
        .update_entry(id, req)
        .map_err(|e| mutation_err(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(updated))
}

#[derive(Debug, Default, Deserialize)]
struct CloneEntryRequest {
    title: Option<String>,
}

async fn handle_clone_entry(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    body: Option<Json<CloneEntryRequest>>,
) -> Result<Json<EntryDetailDto>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let title = body.and_then(|Json(req)| req.title);
    let mut daemon = st.daemon.lock().await;
    let cloned = daemon
        .clone_entry(id, title)
        .map_err(|e| mutation_err(StatusCode::NOT_FOUND, e))?;
    Ok(Json(cloned))
}

async fn handle_delete_entry(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Query(q): Query<DeleteEntryQuery>,
) -> Result<StatusCode, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    daemon
        .delete_entry(id, q.permanent.unwrap_or(false))
        .map_err(|e| mutation_err(StatusCode::NOT_FOUND, e))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn handle_entry_totp(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<TotpApiResponse>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    let (code, remaining_secs) = daemon
        .entry_totp(&id.to_string())
        .map_err(|e| err_resp(StatusCode::NOT_FOUND, e.to_string()))?;
    Ok(Json(TotpApiResponse {
        code,
        remaining_secs,
    }))
}

async fn handle_merge_external(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<MergeReport>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    let report = daemon
        .merge_external_changes()
        .map_err(|e| mutation_err(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(report))
}

async fn handle_sync_status(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SyncStatusDto>, (StatusCode, Json<ApiErrorBody>)> {
    let _ = check_client_auth(&headers, &st)?;
    let daemon = st.daemon.lock().await;
    Ok(Json(daemon.sync_status()))
}

async fn handle_sync_config(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(target): Json<SyncTarget>,
) -> Result<Json<SyncStatusDto>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    let status = daemon
        .set_sync_target(target)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(status))
}

async fn handle_sync_test(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(target): Json<SyncTarget>,
) -> Result<Json<ConnectionProbe>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let probe = test_sync_connection(&target)
        .await
        .map_err(|e| err_resp(StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok(Json(probe))
}

async fn handle_sync_run(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<RemoteSyncResult>, (StatusCode, Json<ApiErrorBody>)> {
    let _ = check_client_auth(&headers, &st)?;
    let (db_path, target, composite, last_etag, backup) = {
        let mut daemon = st.daemon.lock().await;
        daemon
            .prepare_remote_sync()
            .map_err(|e| mutation_err(StatusCode::LOCKED, e))?
    };
    if !target.is_enabled() {
        let report = {
            let mut daemon = st.daemon.lock().await;
            daemon
                .merge_external_changes()
                .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?
        };
        return Ok(Json(RemoteSyncResult {
            action: if report.entries_added + report.entries_updated + report.entries_deleted > 0 {
                SyncAction::Merged
            } else {
                SyncAction::UpToDate
            },
            entries_added: report.entries_added,
            entries_updated: report.entries_updated,
            entries_deleted: report.entries_deleted,
            groups_added: report.groups_added,
            etag: None,
            updated_access_token: None,
            synced_at: chrono::Utc::now().to_rfc3339(),
        }));
    }
    let result =
        sync_database_with_remote(&db_path, &target, &composite, last_etag.as_deref(), backup)
            .await
            .map_err(|e| err_resp(StatusCode::BAD_GATEWAY, e.to_string()))?;
    let reload = matches!(result.action, SyncAction::Merged | SyncAction::Downloaded);
    {
        let mut daemon = st.daemon.lock().await;
        daemon
            .finish_remote_sync(
                result.etag.clone(),
                result.synced_at.clone(),
                result.updated_access_token.clone(),
                reload,
            )
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    Ok(Json(result))
}

async fn handle_browser(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BrowserRequest>,
) -> Result<Json<BrowserResponse>, (StatusCode, Json<ApiErrorBody>)> {
    let _ = check_client_auth(&headers, &st)?;
    let resp = {
        let mut daemon = st.daemon.lock().await;
        daemon.handle_browser_request(req)
    };
    if matches!(resp, BrowserResponse::UnlockRequested { ref state } if state == "locked") {
        st.notify_unlock_requested();
    }
    Ok(Json(resp))
}

async fn handle_cli_list(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<CliListQuery>,
) -> Result<Json<Vec<EntrySummaryDto>>, (StatusCode, Json<ApiErrorBody>)> {
    let role = check_client_auth(&headers, &st)?;
    let enforce_ai_only = role == AuthRole::Client || q.ai_only.unwrap_or(false);
    let mut daemon = st.daemon.lock().await;
    let items = daemon
        .list_cli_entries(q.group.as_deref(), q.search.as_deref(), enforce_ai_only)
        .map_err(|e| err_resp(StatusCode::LOCKED, e.to_string()))?;
    Ok(Json(items))
}

async fn await_queued_approval(
    st: &AppState,
    create: PendingApprovalCreate,
) -> Result<ApprovalResolution, (StatusCode, Json<ApiErrorBody>)> {
    let timeout_secs = create.timeout_secs.clamp(5, 300);
    let (pending, rx) = st.approvals.submit(create);
    let req_id = pending.request_id.clone();
    st.notify_approval_requested();
    let resolution =
        match tokio::time::timeout(std::time::Duration::from_secs(timeout_secs), rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => {
                return Err(err_resp(
                    StatusCode::FORBIDDEN,
                    "approval request cancelled",
                ));
            }
            Err(_) => {
                let _ = st.approvals.cancel_request(&req_id, "expired");
                return Err(err_resp(
                    StatusCode::REQUEST_TIMEOUT,
                    "approval request timed out",
                ));
            }
        };
    if resolution.decision == ApprovalDecisionKind::Deny {
        return Err(err_resp(StatusCode::FORBIDDEN, "user denied request"));
    }
    Ok(resolution)
}

async fn handle_cli_run(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CliRunRequest>,
) -> Result<Json<BrokerExecResult>, (StatusCode, Json<ApiErrorBody>)> {
    let _ = check_client_auth(&headers, &st)?;
    let preview = req.command.join(" ");
    let injected = if st.use_async_approval_queue && req.lease_id.is_none() {
        let prep = {
            let mut daemon = st.daemon.lock().await;
            daemon
                .prepare_cli_run_approval(&req.caller, &preview, &req.env_refs)
                .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?
        };
        let resolution = await_queued_approval(
            &st,
            PendingApprovalCreate {
                caller: req.caller.clone(),
                action: "cli_run".to_string(),
                target: prep.target,
                entry_uuids: prep.entry_uuids,
                entry_titles: prep.entry_titles,
                method: None,
                path: None,
                reason: None,
                require_biometric: prep.require_biometric,
                timeout_secs: 120,
            },
        )
        .await?;
        let mut daemon = st.daemon.lock().await;
        if resolution.decision == ApprovalDecisionKind::ApproveLease {
            let refs: Vec<String> = req.env_refs.iter().map(|(_, r)| r.clone()).collect();
            let _ = daemon.grant_scoped_lease(
                &req.caller,
                LeaseScopeInput {
                    allowed_entries: refs,
                    allowed_actions: vec!["cli_run".to_string()],
                    allowed_methods: Vec::new(),
                    allowed_path_prefixes: Vec::new(),
                    ttl_secs: resolution.ttl_secs.unwrap_or(300),
                    max_uses: resolution.max_uses.unwrap_or(5).saturating_sub(1).max(1),
                },
            );
        }
        daemon
            .resolve_cli_run_secrets_approved(&req.caller, &preview, &req.env_refs)
            .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?
    } else {
        let mut daemon = st.daemon.lock().await;
        daemon
            .resolve_cli_run_secrets(
                &req.caller,
                &preview,
                &req.env_refs,
                req.lease_id.as_deref(),
            )
            .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?
    };
    let result = run_with_injected_secrets(&req.command, &injected)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(result))
}

async fn handle_cli_proxy(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CliProxyRequest>,
) -> Result<Json<ProxyCallResult>, (StatusCode, Json<ApiErrorBody>)> {
    let _ = check_client_auth(&headers, &st)?;
    let cred = if st.use_async_approval_queue && req.lease_id.is_none() {
        let prep = {
            let mut daemon = st.daemon.lock().await;
            daemon
                .prepare_cli_proxy_approval(&req.caller, &req.entry, &req.method, &req.url)
                .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?
        };
        let resolution = await_queued_approval(
            &st,
            PendingApprovalCreate {
                caller: req.caller.clone(),
                action: "cli_proxy".to_string(),
                target: prep.target,
                entry_uuids: prep.entry_uuids,
                entry_titles: prep.entry_titles,
                method: prep.method.clone(),
                path: prep.path.clone(),
                reason: None,
                require_biometric: prep.require_biometric,
                timeout_secs: 120,
            },
        )
        .await?;
        let mut daemon = st.daemon.lock().await;
        if resolution.decision == ApprovalDecisionKind::ApproveLease {
            let methods = if resolution.allowed_methods.is_empty() {
                prep.method.into_iter().collect()
            } else {
                resolution.allowed_methods
            };
            let prefixes = if resolution.allowed_path_prefixes.is_empty() {
                prep.path.into_iter().collect()
            } else {
                resolution.allowed_path_prefixes
            };
            let _ = daemon.grant_scoped_lease(
                &req.caller,
                LeaseScopeInput {
                    allowed_entries: vec![req.entry.clone()],
                    allowed_actions: vec!["cli_proxy".to_string()],
                    allowed_methods: methods,
                    allowed_path_prefixes: prefixes,
                    ttl_secs: resolution.ttl_secs.unwrap_or(300),
                    max_uses: resolution.max_uses.unwrap_or(5).saturating_sub(1).max(1),
                },
            );
        }
        daemon
            .resolve_cli_proxy_credential_approved(&req.caller, &req.entry, &req.method, &req.url)
            .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?
    } else {
        let mut daemon = st.daemon.lock().await;
        daemon
            .resolve_cli_proxy_credential_with_method(
                &req.caller,
                &req.entry,
                &req.method,
                &req.url,
                req.lease_id.as_deref(),
            )
            .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?
    };
    match execute_proxy_http_request(
        &req.method,
        &req.url,
        &cred.allowed_hosts,
        &cred.inject_header,
        &cred.secret_value,
        &req.headers,
        req.body,
    )
    .await
    {
        Ok(result) => {
            let outcome = format!("http_{}", result.status);
            let mut daemon = st.daemon.lock().await;
            daemon.record_proxy_outcome(&req.caller, &req.url, &outcome);
            Ok(Json(result))
        }
        Err(err) => {
            let mut daemon = st.daemon.lock().await;
            daemon.record_proxy_outcome(&req.caller, &req.url, "upstream_error");
            Err(err_resp(StatusCode::BAD_GATEWAY, err.to_string()))
        }
    }
}

async fn handle_cli_totp(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CliTotpRequest>,
) -> Result<Json<TotpApiResponse>, (StatusCode, Json<ApiErrorBody>)> {
    let _ = check_client_auth(&headers, &st)?;
    let caller = req.caller.as_deref().unwrap_or("cli");
    let (code, remaining_secs) = if st.use_async_approval_queue && req.lease_id.is_none() {
        let prep = {
            let mut daemon = st.daemon.lock().await;
            daemon
                .prepare_cli_totp_approval(caller, &req.entry)
                .map_err(|e| match e {
                    DaemonError::PolicyDenied(_) => err_resp(StatusCode::FORBIDDEN, e.to_string()),
                    DaemonError::VaultLocked => err_resp(StatusCode::LOCKED, e.to_string()),
                    _ => err_resp(StatusCode::NOT_FOUND, e.to_string()),
                })?
        };
        let _ = await_queued_approval(
            &st,
            PendingApprovalCreate {
                caller: caller.to_string(),
                action: "cli_totp".to_string(),
                target: prep.target,
                entry_uuids: prep.entry_uuids,
                entry_titles: prep.entry_titles,
                method: None,
                path: None,
                reason: None,
                require_biometric: prep.require_biometric,
                timeout_secs: 60,
            },
        )
        .await?;
        let mut daemon = st.daemon.lock().await;
        daemon
            .resolve_cli_totp_approved(caller, &req.entry)
            .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?
    } else {
        let mut daemon = st.daemon.lock().await;
        daemon
            .resolve_cli_totp(caller, &req.entry, req.lease_id.as_deref())
            .map_err(|e| match e {
                DaemonError::PolicyDenied(_) => err_resp(StatusCode::FORBIDDEN, e.to_string()),
                DaemonError::VaultLocked => err_resp(StatusCode::LOCKED, e.to_string()),
                _ => err_resp(StatusCode::NOT_FOUND, e.to_string()),
            })?
    };
    Ok(Json(TotpApiResponse {
        code,
        remaining_secs,
    }))
}

async fn handle_list_leases(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<AgentLease>>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let daemon = st.daemon.lock().await;
    Ok(Json(daemon.list_leases()))
}

async fn handle_grant_lease(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<GrantLeaseRequest>,
) -> Result<Json<AgentLease>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    let lease = daemon
        .grant_scoped_lease(
            &req.caller,
            LeaseScopeInput {
                allowed_entries: req.allowed_entries,
                allowed_actions: req.allowed_actions,
                allowed_methods: req.allowed_methods,
                allowed_path_prefixes: req.allowed_path_prefixes,
                ttl_secs: req.ttl_secs,
                max_uses: req.max_uses,
            },
        )
        .map_err(|e| err_resp(StatusCode::LOCKED, e.to_string()))?;
    Ok(Json(lease))
}

async fn handle_revoke_caller(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RevokeCallerRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    let revoked = daemon.revoke_caller_leases(&req.caller);
    Ok(Json(serde_json::json!({ "revoked": revoked })))
}

async fn handle_list_pending_approvals(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<PendingApproval>>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    Ok(Json(st.approvals.list_pending()))
}

async fn handle_list_approval_history(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ApprovalHistoryItem>>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    Ok(Json(st.approvals.list_history()))
}

async fn handle_decide_approval(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<ApprovalDecisionInput>,
) -> Result<Json<ApprovalResolution>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let res = st
        .approvals
        .decide(&id, input)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(res))
}

async fn handle_mint_gateway_token(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<MintGatewayTokenRequest>,
) -> Result<Json<GatewayTokenDto>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    let dto = daemon
        .mint_gateway_token(&req.lease_id)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(dto))
}

async fn handle_sdk_gateway(
    State(st): State<AppState>,
    Path((entry, upstream_path)): Path<(String, String)>,
    req: Request,
) -> Result<Response, (StatusCode, Json<ApiErrorBody>)> {
    let method = req.method().as_str().to_string();
    let query = req
        .uri()
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let full_path = format!("/{}{}", upstream_path.trim_start_matches('/'), query);
    let headers = req.headers().clone();
    let gw_token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .or_else(|| headers.get("x-api-key").and_then(|v| v.to_str().ok()))
        .map(str::trim)
        .filter(|s| s.starts_with("wpgw_"))
        .map(str::to_string)
        .ok_or_else(|| err_resp(StatusCode::UNAUTHORIZED, "missing gateway token"))?;

    let mut forward_headers = Vec::new();
    for (k, v) in &headers {
        let name = k.as_str();
        if name.eq_ignore_ascii_case("authorization")
            || name.eq_ignore_ascii_case("x-api-key")
            || name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        if let Ok(val) = v.to_str() {
            forward_headers.push((name.to_string(), val.to_string()));
        }
    }

    let body_bytes = axum::body::to_bytes(req.into_body(), 16 * 1024 * 1024)
        .await
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let body_str = if body_bytes.is_empty() {
        None
    } else {
        Some(String::from_utf8_lossy(&body_bytes).into_owned())
    };

    let resolved = {
        let mut daemon = st.daemon.lock().await;
        daemon
            .resolve_gateway_request(&gw_token, &entry, &method, &full_path)
            .map_err(|e| match e {
                DaemonError::Unauthorized(_) => err_resp(StatusCode::UNAUTHORIZED, e.to_string()),
                _ => err_resp(StatusCode::FORBIDDEN, e.to_string()),
            })?
    };

    let call = execute_proxy_http_request(
        &method,
        &resolved.upstream_url,
        &resolved.allowed_hosts,
        &resolved.inject_header,
        &resolved.secret_value,
        &forward_headers,
        body_str,
    )
    .await;

    match call {
        Ok(res) => {
            let outcome = format!("gw_http_{}", res.status);
            {
                let mut daemon = st.daemon.lock().await;
                daemon.record_proxy_outcome(&resolved.caller, &resolved.upstream_url, &outcome);
            }
            let status = StatusCode::from_u16(res.status).unwrap_or(StatusCode::BAD_GATEWAY);
            let mut builder = Response::builder().status(status);
            for (k, v) in res.headers {
                if k.eq_ignore_ascii_case("transfer-encoding")
                    || k.eq_ignore_ascii_case("content-length")
                {
                    continue;
                }
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(&v),
                ) {
                    builder = builder.header(hn, hv);
                }
            }
            builder
                .body(axum::body::Body::from(res.body))
                .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
        }
        Err(err) => {
            let mut daemon = st.daemon.lock().await;
            daemon.record_proxy_outcome(
                &resolved.caller,
                &resolved.upstream_url,
                "gw_upstream_error",
            );
            Err(err_resp(StatusCode::BAD_GATEWAY, err.to_string()))
        }
    }
}

async fn handle_lan_approver_status(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<LanApproverStatus>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut mgr = st
        .lan_approver
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lan lock poisoned"))?;
    Ok(Json(mgr.status()))
}

pub async fn enable_lan_approver_service(
    st: &AppState,
    port: u16,
) -> Result<LanApproverStatus, (StatusCode, Json<ApiErrorBody>)> {
    let mut guard = st.lan_server.lock().await;
    if let Some(existing) = guard.as_ref() {
        if !existing.task.is_finished() && (port == 0 || existing.port == port) {
            let mut mgr = st
                .lan_approver
                .lock()
                .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lan lock poisoned"))?;
            return Ok(mgr.status());
        }
    }
    if let Some(old) = guard.take() {
        let _ = old.shutdown.send(());
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), old.task).await;
    }
    let bind_addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = match tokio::net::TcpListener::bind(bind_addr).await {
        Ok(l) => l,
        Err(e)
            if e.kind() == std::io::ErrorKind::AddrInUse && port == DEFAULT_LAN_APPROVER_PORT =>
        {
            tokio::net::TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], 0)))
                .await
                .map_err(|err| {
                    err_resp(
                        StatusCode::BAD_REQUEST,
                        format!("bind mobile approver port failed: {err}"),
                    )
                })?
        }
        Err(e) => {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                format!("bind mobile approver port failed: {e}"),
            ));
        }
    };
    let actual_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    let lan_urls = detect_private_lan_urls(actual_port);
    let lan_state = LanApproverState {
        manager: Arc::clone(&st.lan_approver),
        approvals: st.approvals.clone(),
    };
    let router = build_lan_approver_router(lan_state);
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = rx.await;
        })
        .await;
    });
    *guard = Some(LanServerHandle {
        port: actual_port,
        shutdown: tx,
        task,
    });
    let mut mgr = st
        .lan_approver
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lan lock poisoned"))?;
    mgr.set_enabled(true, Some(format!("0.0.0.0:{actual_port}")), lan_urls);
    Ok(mgr.status())
}

pub async fn disable_lan_approver_service(
    st: &AppState,
) -> Result<LanApproverStatus, (StatusCode, Json<ApiErrorBody>)> {
    let mut guard = st.lan_server.lock().await;
    if let Some(old) = guard.take() {
        let _ = old.shutdown.send(());
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), old.task).await;
    }
    let mut mgr = st
        .lan_approver
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lan lock poisoned"))?;
    mgr.set_enabled(false, None, Vec::new());
    Ok(mgr.status())
}

async fn handle_lan_approver_enable(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<LanApproverStatus>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let req: EnableLanApproverRequest = if body.is_empty() {
        EnableLanApproverRequest::default()
    } else {
        serde_json::from_slice(&body).unwrap_or_default()
    };
    let port = req.port.unwrap_or(DEFAULT_LAN_APPROVER_PORT);
    Ok(Json(enable_lan_approver_service(&st, port).await?))
}

async fn handle_lan_approver_disable(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<LanApproverStatus>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    Ok(Json(disable_lan_approver_service(&st).await?))
}

async fn handle_lan_approver_pair_start(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ActiveLanPairing>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut mgr = st
        .lan_approver
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lan lock poisoned"))?;
    let urls = {
        let st_now = mgr.status();
        if !st_now.enabled {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                "enable LAN mobile approver first",
            ));
        }
        st_now.lan_urls
    };
    Ok(Json(mgr.start_pairing(urls)))
}

async fn handle_lan_approver_remove_device(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut mgr = st
        .lan_approver
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lan lock poisoned"))?;
    if mgr.remove_device(&id) {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(err_resp(StatusCode::NOT_FOUND, "paired device not found"))
    }
}

async fn handle_revoke_lease(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    daemon
        .revoke_lease(&id)
        .map_err(|e| err_resp(StatusCode::NOT_FOUND, e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn handle_bio_devices(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<DetectedBiometricDevice>>, (StatusCode, Json<ApiErrorBody>)> {
    let _ = check_client_auth(&headers, &st)?;
    let daemon = st.daemon.lock().await;
    Ok(Json(daemon.biometric_devices()))
}

async fn handle_bio_quick_enroll(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<EnrollQuickUnlockRequest>,
) -> Result<Json<QuickUnlockSlotInfo>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let hw_bytes = hex::decode(&req.hardware_secret_hex)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let mut daemon = st.daemon.lock().await;
    let slot = daemon
        .enroll_quick_unlock_hardware(&req.slot_id, &req.label, &req.provider, &hw_bytes)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(slot))
}

async fn handle_bio_quick_clear(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<StatusCode, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    daemon.forget_quick_unlock();
    Ok(StatusCode::NO_CONTENT)
}

fn build_biokey_transport(
    port_path: &str,
    baud_rate: Option<u32>,
    password_hex: Option<&str>,
) -> Result<SerialBioKeyTransport, (StatusCode, Json<ApiErrorBody>)> {
    let port = port_path.trim();
    if port.is_empty() {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "serial port_path required",
        ));
    }
    let mut transport =
        SerialBioKeyTransport::new(port.to_string(), baud_rate.unwrap_or(BIOKEY_DEFAULT_BAUD));
    if let Some(hex_pw) = password_hex.map(str::trim).filter(|s| !s.is_empty()) {
        let raw = hex::decode(hex_pw)
            .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "invalid BioKey password_hex"))?;
        let arr: [u8; 4] = raw
            .try_into()
            .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "BioKey password must be 4 bytes"))?;
        transport = transport.with_password(u32::from_be_bytes(arr));
    }
    Ok(transport)
}

async fn handle_bio_biokey_probe(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BioKeyProbeRequest>,
) -> Result<Json<BioKeyDeviceInfo>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let transport =
        build_biokey_transport(&req.port_path, req.baud_rate, req.password_hex.as_deref())?;
    st.cancel_active_biokey();
    let _serial_guard = st.biokey_serial_lock.lock().await;
    let info = tokio::task::spawn_blocking(move || transport.probe())
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| err_resp(StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok(Json(info))
}

async fn handle_bio_biokey_led(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BioKeyLedRequest>,
) -> Result<StatusCode, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let transport =
        build_biokey_transport(&req.port_path, req.baud_rate, req.password_hex.as_deref())?;
    let mode = req.mode;
    let speed = req.speed.unwrap_or(0x80);
    let color = req.color;
    let count = req.count.unwrap_or(2);
    st.cancel_active_biokey();
    let _serial_guard = st.biokey_serial_lock.lock().await;
    tokio::task::spawn_blocking(move || transport.set_aura_led(mode, speed, color, count))
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| err_resp(StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn handle_bio_biokey_enroll_finger(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BioKeyEnrollFingerRequest>,
) -> Result<Json<BioKeyEnrollResult>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let transport =
        build_biokey_transport(&req.port_path, req.baud_rate, req.password_hex.as_deref())?;
    let slot_id = req.slot_id;
    st.cancel_active_biokey();
    let _serial_guard = st.biokey_serial_lock.lock().await;
    let enrolled = tokio::task::spawn_blocking(move || transport.auto_enroll(slot_id))
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(enrolled))
}

async fn handle_bio_biokey_delete_finger(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BioKeyDeleteFingerRequest>,
) -> Result<Json<BioKeyDeviceInfo>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let transport =
        build_biokey_transport(&req.port_path, req.baud_rate, req.password_hex.as_deref())?;
    let slot_id = req.slot_id;
    st.cancel_active_biokey();
    let _serial_guard = st.biokey_serial_lock.lock().await;
    let info = tokio::task::spawn_blocking(move || transport.delete_slot(slot_id))
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(info))
}

fn update_live_from_event(
    status_store: &Arc<StdMutex<BioKeyHidLiveStatus>>,
    serial: Option<String>,
    ev: &BioKeySmartEvent,
) {
    let next = match ev {
        BioKeySmartEvent::Ready => BioKeyHidLiveStatus {
            active: true,
            mode: BioKeyMode::Hid,
            state: "ready".to_string(),
            serial,
            slot: None,
            score: None,
            message: None,
        },
        BioKeySmartEvent::FingerDown => BioKeyHidLiveStatus {
            active: true,
            mode: BioKeyMode::Hid,
            state: "finger_down".to_string(),
            serial,
            slot: None,
            score: None,
            message: None,
        },
        BioKeySmartEvent::Matched { slot, score } => BioKeyHidLiveStatus {
            active: false,
            mode: BioKeyMode::Hid,
            state: "matched".to_string(),
            serial,
            slot: Some(*slot),
            score: Some(*score),
            message: None,
        },
        BioKeySmartEvent::Unmatched => BioKeyHidLiveStatus {
            active: true,
            mode: BioKeyMode::Hid,
            state: "no_match".to_string(),
            serial,
            slot: None,
            score: None,
            message: None,
        },
        BioKeySmartEvent::PoorImage { .. } => BioKeyHidLiveStatus {
            active: true,
            mode: BioKeyMode::Hid,
            state: "poor_image".to_string(),
            serial,
            slot: None,
            score: None,
            message: None,
        },
        BioKeySmartEvent::FingerUp => BioKeyHidLiveStatus {
            active: true,
            mode: BioKeyMode::Hid,
            state: "finger_up".to_string(),
            serial,
            slot: None,
            score: None,
            message: None,
        },
        BioKeySmartEvent::Stopped => BioKeyHidLiveStatus {
            active: false,
            mode: BioKeyMode::Hid,
            state: "idle".to_string(),
            serial,
            slot: None,
            score: None,
            message: None,
        },
    };
    if let Ok(mut guard) = status_store.lock() {
        *guard = next;
    }
}

async fn handle_bio_biokey_hid_status(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<BioKeyHidStatusResponse>, (StatusCode, Json<ApiErrorBody>)> {
    let _ = check_client_auth(&headers, &st)?;
    let endpoints = discover_biokey_hid_endpoints();
    Ok(Json(BioKeyHidStatusResponse {
        live: st.get_biokey_hid_status(),
        endpoints,
    }))
}

async fn handle_bio_biokey_hid_identify(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BioKeyHidIdentifyRequest>,
) -> Result<Json<BioKeyHidIdentifyResponse>, (StatusCode, Json<ApiErrorBody>)> {
    let _ = check_client_auth(&headers, &st)?;
    st.cancel_active_biokey();
    let _serial_guard = st.biokey_serial_lock.lock().await;
    let cancel_flag = Arc::new(AtomicBool::new(false));
    if let Ok(mut guard) = st.biokey_active_cancel.lock() {
        *guard = Some(Arc::clone(&cancel_flag));
    }
    let preferred_serial = req
        .serial
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let max_wait = std::time::Duration::from_secs(req.timeout_secs.unwrap_or(30).clamp(3, 120));
    st.set_biokey_hid_status(BioKeyHidLiveStatus {
        active: true,
        mode: BioKeyMode::Hid,
        state: "starting".to_string(),
        serial: preferred_serial.clone(),
        slot: None,
        score: None,
        message: None,
    });
    let status_store = Arc::clone(&st.biokey_hid_status);
    let cancel_for_task = Arc::clone(&cancel_flag);
    let serial_for_cb = preferred_serial.clone();
    let res = tokio::task::spawn_blocking(move || {
        let mut events = Vec::new();
        let (serial, hit) = wait_for_match_cancellable(
            preferred_serial.as_deref(),
            &cancel_for_task,
            max_wait,
            |ev| {
                events.push(ev.clone());
                update_live_from_event(&status_store, serial_for_cb.clone(), ev);
            },
        )?;
        Ok::<(String, u16, u16, Vec<BioKeySmartEvent>), BioError>((
            serial,
            hit.slot_id,
            hit.score,
            events,
        ))
    })
    .await;
    if let Ok(mut guard) = st.biokey_active_cancel.lock() {
        if guard
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(active, &cancel_flag))
        {
            *guard = None;
        }
    }
    match res.map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))? {
        Ok((serial, slot_id, score, events)) => {
            st.set_biokey_hid_status(BioKeyHidLiveStatus {
                active: false,
                mode: BioKeyMode::Hid,
                state: "matched".to_string(),
                serial: Some(serial.clone()),
                slot: Some(slot_id),
                score: Some(score),
                message: None,
            });
            Ok(Json(BioKeyHidIdentifyResponse {
                serial,
                slot_id,
                score,
                events,
            }))
        }
        Err(BioError::UserCancelled) => {
            st.set_biokey_hid_status(BioKeyHidLiveStatus {
                active: false,
                mode: BioKeyMode::Hid,
                state: "idle".to_string(),
                serial: None,
                slot: None,
                score: None,
                message: None,
            });
            Err(err_resp(StatusCode::REQUEST_TIMEOUT, "biokey_cancelled"))
        }
        Err(BioError::DeviceNotFound(msg)) => {
            st.set_biokey_hid_status(BioKeyHidLiveStatus {
                active: false,
                mode: BioKeyMode::Hid,
                state: "error".to_string(),
                serial: None,
                slot: None,
                score: None,
                message: Some(msg.clone()),
            });
            Err(err_resp(StatusCode::NOT_FOUND, msg))
        }
        Err(BioError::DeviceBusy(msg)) => {
            st.set_biokey_hid_status(BioKeyHidLiveStatus {
                active: false,
                mode: BioKeyMode::Hid,
                state: "busy".to_string(),
                serial: None,
                slot: None,
                score: None,
                message: Some(msg.clone()),
            });
            Err(err_resp(StatusCode::CONFLICT, msg))
        }
        Err(other) => {
            st.set_biokey_hid_status(BioKeyHidLiveStatus {
                active: false,
                mode: BioKeyMode::Hid,
                state: "error".to_string(),
                serial: None,
                slot: None,
                score: None,
                message: Some(other.to_string()),
            });
            Err(err_resp(StatusCode::BAD_GATEWAY, other.to_string()))
        }
    }
}

async fn handle_bio_biokey_bind(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BioKeyBindRequest>,
) -> Result<Json<BioKeyBindResult>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    {
        let daemon = st.daemon.lock().await;
        if daemon.is_locked() {
            return Err(err_resp(StatusCode::LOCKED, "vault is locked"));
        }
    }
    let preferred_mode = req.mode.unwrap_or(BioKeyMode::Auto);
    let min_score = req.min_score.unwrap_or(0);
    let requested_port = req
        .port_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let hid_endpoints = discover_biokey_hid_endpoints();
    let requested_hid_serial = req
        .hid_serial
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| (hid_endpoints.len() == 1).then(|| hid_endpoints[0].serial.clone()));

    let cdc_port = requested_port.or_else(|| {
        discover_biokey_devices()
            .into_iter()
            .find(|d| d.vendor_id == Some(BIOKEY_USB_VID) && d.product_id == Some(BIOKEY_USB_PID))
            .map(|d| d.path)
    });

    if let Some(port_path) = cdc_port {
        let baud_rate = req.baud_rate.unwrap_or(BIOKEY_DEFAULT_BAUD);
        let transport =
            build_biokey_transport(&port_path, Some(baud_rate), req.password_hex.as_deref())?;
        st.cancel_active_biokey();
        let _serial_guard = st.biokey_serial_lock.lock().await;
        let (device, secret) = tokio::task::spawn_blocking(move || bind_biokey_secret(&transport))
            .await
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;

        let mut daemon = st.daemon.lock().await;
        let label = req.label.unwrap_or_else(|| "BioKey".to_string());
        let bound = daemon
            .complete_biokey_bind_with_hid(
                &port_path,
                baud_rate,
                &label,
                min_score,
                device,
                &secret,
                requested_hid_serial,
                preferred_mode,
            )
            .map_err(|e| mutation_err(StatusCode::BAD_REQUEST, e))?;
        return Ok(Json(bound));
    }

    if requested_hid_serial.is_none() && hid_endpoints.is_empty() {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "BioKey serial port or HID interface required",
        ));
    }
    st.cancel_active_biokey();
    let _serial_guard = st.biokey_serial_lock.lock().await;
    let cancel_flag = Arc::new(AtomicBool::new(false));
    if let Ok(mut guard) = st.biokey_active_cancel.lock() {
        *guard = Some(Arc::clone(&cancel_flag));
    }
    let status_store = Arc::clone(&st.biokey_hid_status);
    let cancel_for_task = Arc::clone(&cancel_flag);
    let serial_for_task = requested_hid_serial.clone();
    let serial_for_cb = requested_hid_serial.clone();
    let verify_res = tokio::task::spawn_blocking(move || {
        wait_for_match_cancellable(
            serial_for_task.as_deref(),
            &cancel_for_task,
            std::time::Duration::from_secs(30),
            |ev| update_live_from_event(&status_store, serial_for_cb.clone(), ev),
        )
    })
    .await;
    if let Ok(mut guard) = st.biokey_active_cancel.lock() {
        if guard
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(active, &cancel_flag))
        {
            *guard = None;
        }
    }
    let (serial, hit) = verify_res
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| match e {
            BioError::UserCancelled => err_resp(StatusCode::REQUEST_TIMEOUT, "biokey_cancelled"),
            other => err_resp(StatusCode::BAD_REQUEST, other.to_string()),
        })?;
    st.set_biokey_hid_status(BioKeyHidLiveStatus {
        active: false,
        mode: BioKeyMode::Hid,
        state: "matched".to_string(),
        serial: Some(serial.clone()),
        slot: Some(hit.slot_id),
        score: Some(hit.score),
        message: None,
    });
    let mut daemon = st.daemon.lock().await;
    let label = req.label.unwrap_or_else(|| "BioKey HID".to_string());
    let bound = daemon
        .complete_biokey_hid_bind(&serial, &label, min_score, vec![hit.slot_id])
        .map_err(|e| mutation_err(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(bound))
}

async fn handle_bio_biokey_cancel(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<StatusCode, (StatusCode, Json<ApiErrorBody>)> {
    let _ = check_client_auth(&headers, &st)?;
    st.cancel_active_biokey();
    st.set_biokey_hid_status(BioKeyHidLiveStatus {
        active: false,
        mode: BioKeyMode::Auto,
        state: "idle".to_string(),
        serial: None,
        slot: None,
        score: None,
        message: None,
    });
    Ok(StatusCode::NO_CONTENT)
}

async fn handle_bio_biokey_unlock(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BioKeyUnlockRequest>,
) -> Result<Json<DaemonStatus>, (StatusCode, Json<ApiErrorBody>)> {
    let _ = check_client_auth(&headers, &st)?;
    let binding = {
        let daemon = st.daemon.lock().await;
        daemon.get_biokey_binding(&req.slot_id)
    };
    let read_only = req.read_only.unwrap_or(false);
    let min_score = req
        .min_score
        .or_else(|| binding.as_ref().map(|b| b.min_score))
        .unwrap_or(0);
    let allowed_slots = binding
        .as_ref()
        .map(|b| b.bound_slots.clone())
        .unwrap_or_default();
    let uses_notepad_secret = binding
        .as_ref()
        .map(|b| b.uses_notepad_secret)
        .unwrap_or(!req.slot_id.starts_with("biokey-hid:"));
    let hid_endpoints = discover_biokey_hid_endpoints();
    let target_hid_serial = req
        .hid_serial
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| binding.as_ref().and_then(|b| b.hid_serial.clone()))
        .or_else(|| req.slot_id.strip_prefix("biokey-hid:").map(str::to_string))
        .or_else(|| (hid_endpoints.len() == 1).then(|| hid_endpoints[0].serial.clone()));
    let has_matching_hid = match &target_hid_serial {
        Some(wanted) => hid_endpoints.iter().any(|ep| &ep.serial == wanted),
        None => !hid_endpoints.is_empty(),
    };
    let requested_port = req
        .port_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            binding
                .as_ref()
                .filter(|b| !b.port_path.starts_with("hid://"))
                .map(|b| b.port_path.clone())
        })
        .or_else(|| req.slot_id.strip_prefix("biokey:").map(str::to_string));
    let has_cdc = requested_port.is_some();
    let custom_password = req
        .password_hex
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    let baud_rate = req
        .baud_rate
        .or_else(|| binding.as_ref().map(|b| b.baud_rate))
        .unwrap_or(BIOKEY_DEFAULT_BAUD);
    let custom_baud = baud_rate != BIOKEY_DEFAULT_BAUD;
    let requested_mode = req
        .mode
        .or_else(|| binding.as_ref().map(|b| b.preferred_mode))
        .unwrap_or(BioKeyMode::Auto);
    let effective_mode = if !uses_notepad_secret {
        BioKeyMode::Hid
    } else {
        resolve_biokey_unlock_mode(
            requested_mode,
            has_matching_hid,
            has_cdc,
            custom_password,
            custom_baud,
        )
    };

    if effective_mode == BioKeyMode::Hid {
        if !has_matching_hid {
            return Err(err_resp(
                StatusCode::NOT_FOUND,
                "no BioKey 1.2 smart HID interface found",
            ));
        }
        st.cancel_active_biokey();
        if !uses_notepad_secret {
            let serial_guard = Arc::clone(&st.biokey_serial_lock).lock_owned().await;
            let cancel_flag = Arc::new(AtomicBool::new(false));
            if let Ok(mut guard) = st.biokey_active_cancel.lock() {
                *guard = Some(Arc::clone(&cancel_flag));
            }
            st.set_biokey_hid_status(BioKeyHidLiveStatus {
                active: true,
                mode: BioKeyMode::Hid,
                state: "starting".to_string(),
                serial: target_hid_serial.clone(),
                slot: None,
                score: None,
                message: None,
            });
            let status_store = Arc::clone(&st.biokey_hid_status);
            let active_cancel_store = Arc::clone(&st.biokey_active_cancel);
            let cancel_for_task = Arc::clone(&cancel_flag);
            let serial_for_task = target_hid_serial.clone();
            let (match_tx, match_rx) =
                tokio::sync::oneshot::channel::<Result<(String, BioKeyMatchResult), BioError>>();
            tokio::task::spawn_blocking(move || {
                let _guard = serial_guard;
                let mut tx = Some(match_tx);
                let run_res = match HidApiSmartPort::open(serial_for_task.as_deref()) {
                    Ok(mut port) => {
                        let actual_serial = port.serial().to_string();
                        let cfg = BioKeySmartSessionConfig {
                            max_wait: std::time::Duration::from_secs(60),
                            ..BioKeySmartSessionConfig::default()
                        };
                        wait_for_match_with_config(&mut port, &cancel_for_task, &cfg, |ev| {
                            update_live_from_event(&status_store, Some(actual_serial.clone()), ev);
                            if let BioKeySmartEvent::Matched { slot, score } = ev {
                                if let Some(sender) = tx.take() {
                                    let _ = sender.send(Ok((
                                        actual_serial.clone(),
                                        BioKeyMatchResult {
                                            slot_id: *slot,
                                            score: *score,
                                        },
                                    )));
                                }
                            }
                        })
                        .map(|hit| (actual_serial, hit))
                    }
                    Err(err) => Err(err),
                };
                if let Some(sender) = tx.take() {
                    let _ = sender.send(run_res);
                }
                if let Ok(mut guard) = active_cancel_store.lock() {
                    if guard
                        .as_ref()
                        .is_some_and(|active| Arc::ptr_eq(active, &cancel_for_task))
                    {
                        *guard = None;
                    }
                }
            });
            let (matched_serial, matched) = match match_rx
                .await
                .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            {
                Ok(ok) => ok,
                Err(BioError::UserCancelled) => {
                    st.set_biokey_hid_status(BioKeyHidLiveStatus {
                        active: false,
                        mode: BioKeyMode::Hid,
                        state: "idle".to_string(),
                        serial: None,
                        slot: None,
                        score: None,
                        message: None,
                    });
                    return Err(err_resp(StatusCode::REQUEST_TIMEOUT, "biokey_cancelled"));
                }
                Err(other) => {
                    st.set_biokey_hid_status(BioKeyHidLiveStatus {
                        active: false,
                        mode: BioKeyMode::Hid,
                        state: "error".to_string(),
                        serial: None,
                        slot: None,
                        score: None,
                        message: Some(other.to_string()),
                    });
                    return Err(err_resp(StatusCode::UNAUTHORIZED, other.to_string()));
                }
            };
            st.set_biokey_hid_status(BioKeyHidLiveStatus {
                active: false,
                mode: BioKeyMode::Hid,
                state: "matched".to_string(),
                serial: Some(matched_serial),
                slot: Some(matched.slot_id),
                score: Some(matched.score),
                message: None,
            });
            let status = {
                let mut daemon = st.daemon.lock().await;
                match daemon.unlock_biokey_hid_verified(
                    &req.slot_id,
                    matched.slot_id,
                    matched.score,
                    read_only,
                ) {
                    Ok(()) => daemon.status(),
                    Err(e) => {
                        cancel_flag.store(true, Ordering::Release);
                        return Err(err_resp(StatusCode::UNAUTHORIZED, e.to_string()));
                    }
                }
            };
            st.notify_unlocked();
            return Ok(Json(status));
        }

        let _serial_guard = st.biokey_serial_lock.lock().await;
        let cancel_flag = Arc::new(AtomicBool::new(false));
        if let Ok(mut guard) = st.biokey_active_cancel.lock() {
            *guard = Some(Arc::clone(&cancel_flag));
        }
        st.set_biokey_hid_status(BioKeyHidLiveStatus {
            active: true,
            mode: BioKeyMode::Hid,
            state: "starting".to_string(),
            serial: target_hid_serial.clone(),
            slot: None,
            score: None,
            message: None,
        });
        let status_store = Arc::clone(&st.biokey_hid_status);
        let cancel_for_task = Arc::clone(&cancel_flag);
        let serial_for_task = target_hid_serial.clone();
        let serial_for_cb = target_hid_serial.clone();
        let hid_res = tokio::task::spawn_blocking(move || {
            wait_for_match_cancellable_with_grace(
                serial_for_task.as_deref(),
                &cancel_for_task,
                std::time::Duration::from_secs(60),
                std::time::Duration::from_millis(400),
                |ev| update_live_from_event(&status_store, serial_for_cb.clone(), ev),
            )
        })
        .await;
        if let Ok(mut guard) = st.biokey_active_cancel.lock() {
            if guard
                .as_ref()
                .is_some_and(|active| Arc::ptr_eq(active, &cancel_flag))
            {
                *guard = None;
            }
        }
        let (matched_serial, matched) = match hid_res
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        {
            Ok(ok) => ok,
            Err(BioError::UserCancelled) => {
                st.set_biokey_hid_status(BioKeyHidLiveStatus {
                    active: false,
                    mode: BioKeyMode::Hid,
                    state: "idle".to_string(),
                    serial: None,
                    slot: None,
                    score: None,
                    message: None,
                });
                return Err(err_resp(StatusCode::REQUEST_TIMEOUT, "biokey_cancelled"));
            }
            Err(other) => {
                st.set_biokey_hid_status(BioKeyHidLiveStatus {
                    active: false,
                    mode: BioKeyMode::Hid,
                    state: "error".to_string(),
                    serial: None,
                    slot: None,
                    score: None,
                    message: Some(other.to_string()),
                });
                return Err(err_resp(StatusCode::UNAUTHORIZED, other.to_string()));
            }
        };

        st.set_biokey_hid_status(BioKeyHidLiveStatus {
            active: false,
            mode: BioKeyMode::Hid,
            state: "matched".to_string(),
            serial: Some(matched_serial),
            slot: Some(matched.slot_id),
            score: Some(matched.score),
            message: None,
        });

        if matched.score < min_score {
            return Err(err_resp(
                StatusCode::UNAUTHORIZED,
                format!(
                    "BioKey HID score {} below threshold {min_score}",
                    matched.score
                ),
            ));
        }
        if !allowed_slots.is_empty() && !allowed_slots.contains(&matched.slot_id) {
            return Err(err_resp(
                StatusCode::UNAUTHORIZED,
                format!(
                    "BioKey HID slot #{} is not bound to this WirePass database",
                    matched.slot_id
                ),
            ));
        }
        let raw_port = requested_port.ok_or_else(|| {
            err_resp(
                StatusCode::BAD_REQUEST,
                "BioKey CDC port_path unavailable for Notepad secret handoff",
            )
        })?;
        let port_path = if req
            .port_path
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
        {
            raw_port
        } else {
            resolve_biokey_port_for_unlock(&raw_port)
        };
        let transport =
            build_biokey_transport(&port_path, Some(baud_rate), req.password_hex.as_deref())?;
        let secret = tokio::task::spawn_blocking(move || transport.read_bound_notepad_secret())
            .await
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .map_err(|e| err_resp(StatusCode::UNAUTHORIZED, e.to_string()))?;
        let status = {
            let mut daemon = st.daemon.lock().await;
            daemon
                .unlock_quick_hardware(&req.slot_id, &secret[..], read_only)
                .map_err(|e| err_resp(StatusCode::UNAUTHORIZED, e.to_string()))?;
            daemon.status()
        };
        st.notify_unlocked();
        return Ok(Json(status));
    }

    let raw_port = requested_port
        .ok_or_else(|| err_resp(StatusCode::BAD_REQUEST, "BioKey port_path unavailable"))?;
    let port_path = if req
        .port_path
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
    {
        raw_port
    } else {
        resolve_biokey_port_for_unlock(&raw_port)
    };
    let transport =
        build_biokey_transport(&port_path, Some(baud_rate), req.password_hex.as_deref())?;

    st.cancel_active_biokey();
    let _serial_guard = st.biokey_serial_lock.lock().await;
    let cancel_flag = Arc::new(AtomicBool::new(false));
    if let Ok(mut guard) = st.biokey_active_cancel.lock() {
        *guard = Some(Arc::clone(&cancel_flag));
    }
    st.set_biokey_hid_status(BioKeyHidLiveStatus {
        active: true,
        mode: BioKeyMode::Cdc,
        state: "listening".to_string(),
        serial: None,
        slot: None,
        score: None,
        message: None,
    });
    let cancel_for_task = Arc::clone(&cancel_flag);
    let verify_res = tokio::task::spawn_blocking(move || {
        read_verified_biokey_secret_cancellable(
            &transport,
            min_score,
            &allowed_slots,
            &cancel_for_task,
        )
    })
    .await;
    if let Ok(mut guard) = st.biokey_active_cancel.lock() {
        if guard
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(active, &cancel_flag))
        {
            *guard = None;
        }
    }
    st.set_biokey_hid_status(BioKeyHidLiveStatus {
        active: false,
        mode: BioKeyMode::Cdc,
        state: "idle".to_string(),
        serial: None,
        slot: None,
        score: None,
        message: None,
    });
    let (secret, _finger_slot, _score) = verify_res
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| match e {
            DaemonError::Bio(BioError::UserCancelled) => {
                err_resp(StatusCode::REQUEST_TIMEOUT, "biokey_cancelled")
            }
            other => err_resp(StatusCode::UNAUTHORIZED, other.to_string()),
        })?;

    let status = {
        let mut daemon = st.daemon.lock().await;
        daemon
            .unlock_quick_hardware(&req.slot_id, &secret[..], read_only)
            .map_err(|e| err_resp(StatusCode::UNAUTHORIZED, e.to_string()))?;
        daemon.status()
    };
    st.notify_unlocked();
    Ok(Json(status))
}

async fn handle_genpass(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<GenPassApiRequest>,
) -> Result<Json<GenPassApiResponse>, (StatusCode, Json<ApiErrorBody>)> {
    let _ = check_client_auth(&headers, &st)?;
    let value = if req.mode.as_deref() == Some("passphrase") {
        generate_passphrase(
            req.words.unwrap_or(6),
            req.separator.as_deref().unwrap_or("-"),
        )
    } else {
        let opts = PasswordOptions {
            length: req.length.unwrap_or(24),
            symbols: req.symbols.unwrap_or(true),
            ..PasswordOptions::default()
        };
        generate_password(&opts)
    }
    .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(GenPassApiResponse { value }))
}

async fn handle_clipboard(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ClipboardApiRequest>,
) -> Result<StatusCode, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    copy_concealed_with_auto_clear(&req.text, req.clear_after_secs.unwrap_or(20))
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn handle_clear_clipboard(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<StatusCode, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    clear_clipboard_if_ours();
    Ok(StatusCode::NO_CONTENT)
}

fn mutation_err(fallback: StatusCode, err: DaemonError) -> (StatusCode, Json<ApiErrorBody>) {
    let code = match err {
        DaemonError::ReadOnly => StatusCode::FORBIDDEN,
        DaemonError::VaultLocked => StatusCode::LOCKED,
        _ => fallback,
    };
    err_resp(code, err.to_string())
}

async fn handle_audit(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<AuditEvent>>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let daemon = st.daemon.lock().await;
    Ok(Json(daemon.audit_events()))
}

async fn handle_backup_status(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<BackupStatusDto>, (StatusCode, Json<ApiErrorBody>)> {
    let _ = check_client_auth(&headers, &st)?;
    let daemon = st.daemon.lock().await;
    Ok(Json(daemon.backup_status()))
}

async fn handle_cloud_folders(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<CloudFolderInfo>>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let daemon = st.daemon.lock().await;
    Ok(Json(daemon.discover_cloud_folders()))
}

async fn handle_backup_config(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BackupConfigRequest>,
) -> Result<Json<BackupStatusDto>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    Ok(Json(
        daemon.set_backup_config(req.targets, req.interval_mins),
    ))
}

async fn handle_backup_run(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<BackupRunReport>, (StatusCode, Json<ApiErrorBody>)> {
    let _ = check_client_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    Ok(Json(daemon.run_multi_cloud_backups("user")))
}

async fn handle_ssh_loaded(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<LoadedSshEntryDto>>, (StatusCode, Json<ApiErrorBody>)> {
    let _ = check_client_auth(&headers, &st)?;
    let daemon = st.daemon.lock().await;
    Ok(Json(daemon.list_loaded_ssh_entries()))
}

async fn handle_get_attachment(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Query(q): Query<AttachmentNameQuery>,
) -> Result<Json<AttachmentDataResponse>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    let att = daemon
        .get_entry_attachment(id, &q.name)
        .map_err(|e| mutation_err(StatusCode::NOT_FOUND, e))?;
    Ok(Json(AttachmentDataResponse {
        name: att.name,
        size_bytes: att.size_bytes,
        mime_type: att.mime_type,
        preview_kind: att.preview_kind,
        data_b64: B64.encode(&att.data),
    }))
}

async fn handle_put_attachment(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(req): Json<PutAttachmentRequest>,
) -> Result<Json<EntryDetailDto>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let bytes = B64
        .decode(req.data_b64.trim())
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, format!("invalid base64: {e}")))?;
    let mut daemon = st.daemon.lock().await;
    let detail = daemon
        .put_entry_attachment(id, req.name, bytes)
        .map_err(|e| mutation_err(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(detail))
}

async fn handle_delete_attachment(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Query(q): Query<AttachmentNameQuery>,
) -> Result<Json<EntryDetailDto>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    let detail = daemon
        .delete_entry_attachment(id, &q.name)
        .map_err(|e| mutation_err(StatusCode::NOT_FOUND, e))?;
    Ok(Json(detail))
}

async fn handle_get_history_attachment(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path((id, index)): Path<(Uuid, usize)>,
    Query(q): Query<AttachmentNameQuery>,
) -> Result<Json<AttachmentDataResponse>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    let att = daemon
        .get_entry_history_attachment(id, index, &q.name)
        .map_err(|e| mutation_err(StatusCode::NOT_FOUND, e))?;
    Ok(Json(AttachmentDataResponse {
        name: att.name,
        size_bytes: att.size_bytes,
        mime_type: att.mime_type,
        preview_kind: att.preview_kind,
        data_b64: B64.encode(&att.data),
    }))
}

async fn handle_restore_history(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path((id, index)): Path<(Uuid, usize)>,
) -> Result<Json<EntryDetailDto>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    let detail = daemon
        .restore_entry_history(id, index)
        .map_err(|e| mutation_err(StatusCode::NOT_FOUND, e))?;
    Ok(Json(detail))
}

async fn handle_delete_history(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path((id, index)): Path<(Uuid, usize)>,
) -> Result<Json<EntryDetailDto>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    let detail = daemon
        .delete_entry_history(id, index)
        .map_err(|e| mutation_err(StatusCode::NOT_FOUND, e))?;
    Ok(Json(detail))
}

async fn handle_set_ssh_policy(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(req): Json<EntrySshPolicyInput>,
) -> Result<Json<EntryDetailDto>, (StatusCode, Json<ApiErrorBody>)> {
    check_admin_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    let detail = daemon
        .set_entry_ssh_policy(id, req)
        .map_err(|e| mutation_err(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(detail))
}

async fn handle_load_entry_ssh(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<EntryDetailDto>, (StatusCode, Json<ApiErrorBody>)> {
    let _ = check_client_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    let detail = daemon
        .load_entry_ssh_key(id)
        .map_err(|e| mutation_err(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(detail))
}

async fn handle_unload_entry_ssh(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<EntryDetailDto>, (StatusCode, Json<ApiErrorBody>)> {
    let _ = check_client_auth(&headers, &st)?;
    let mut daemon = st.daemon.lock().await;
    let detail = daemon
        .unload_entry_ssh_key(id)
        .map_err(|e| mutation_err(StatusCode::NOT_FOUND, e))?;
    Ok(Json(detail))
}
