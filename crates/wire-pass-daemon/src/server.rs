use crate::audit::AuditEvent;
use crate::broker::{
    execute_proxy_http_request, run_with_injected_secrets, BrokerExecResult, ProxyCallResult,
};
use crate::state::{AgentLease, DaemonCore, DaemonStatus};
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::sync::Mutex;
use uuid::Uuid;
use wire_pass_bio::provider::DetectedBiometricDevice;
use wire_pass_core::crypto::SecretKey;
use wire_pass_core::device::MobileEnrollmentRequest;
use wire_pass_core::schema::{
    AiPolicy, CompartmentId, DeviceKeySlot, EntryKind, EntryMeta, EntryPayload, NewEntry,
    SecurityTier,
};
use wire_pass_ipc::protocol::{AgentHandleSummary, BrowserRequest, BrowserResponse};

#[derive(Clone)]
pub struct AppState {
    pub daemon: Arc<Mutex<DaemonCore>>,
    pub bearer_token: Arc<String>,
}

#[derive(Debug, Deserialize)]
pub struct UnlockRequest {
    pub master_password: String,
    pub secret_key: String,
    pub hardware_secret_hex: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct HardwareUnlockRequest {
    pub slot_id: String,
    pub hardware_secret_hex: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateEntryRequest {
    pub id: Option<Uuid>,
    pub compartment: CompartmentId,
    pub kind: EntryKind,
    pub title: String,
    pub handle: String,
    pub tags: Vec<String>,
    pub tier: SecurityTier,
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp_secret: Option<String>,
    pub urls: Vec<String>,
    pub notes: Option<String>,
    pub custom_fields: Option<BTreeMap<String, String>>,
    pub ssh_private_key: Option<String>,
    pub ai_policy: Option<AiPolicy>,
}

#[derive(Debug, Deserialize)]
pub struct AgentRunRequest {
    pub caller: String,
    pub command: Vec<String>,
    pub env_refs: Vec<(String, String)>,
    pub lease_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AgentProxyRequest {
    pub caller: String,
    pub handle: String,
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    pub lease_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct GrantLeaseRequest {
    pub caller: String,
    pub allowed_handles: Vec<String>,
    pub ttl_secs: u64,
    pub max_uses: u32,
}

#[derive(Debug, Deserialize)]
pub struct EnrollMobileApiRequest {
    pub master_password: String,
    pub secret_key: String,
    pub enrollment: MobileEnrollmentRequest,
}

#[derive(Debug, Serialize)]
pub struct ApiErrorBody {
    pub error: String,
}

fn check_auth(headers: &HeaderMap, expected: &str) -> Result<(), (StatusCode, Json<ApiErrorBody>)> {
    let provided = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    if provided == Some(expected) {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(ApiErrorBody {
                error: "unauthorized".to_string(),
            }),
        ))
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
                    HeaderValue::from_static("GET, POST, OPTIONS"),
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
        .route("/v1/unlock", post(handle_unlock))
        .route("/v1/unlock/hardware", post(handle_hardware_unlock))
        .route("/v1/lock", post(handle_lock))
        .route("/v1/entries/{compartment}", get(handle_list_entries))
        .route("/v1/entries", post(handle_create_entry))
        .route("/v1/entries/{compartment}/{id}", get(handle_get_entry))
        .route("/v1/browser", post(handle_browser))
        .route("/v1/agent/handles", get(handle_agent_handles))
        .route("/v1/agent/run", post(handle_agent_run))
        .route("/v1/agent/proxy", post(handle_agent_proxy))
        .route(
            "/v1/agent/leases",
            get(handle_list_leases).post(handle_grant_lease),
        )
        .route("/v1/agent/leases/{id}/revoke", post(handle_revoke_lease))
        .route("/v1/devices/enroll", post(handle_enroll_mobile))
        .route("/v1/bio/devices", get(handle_bio_devices))
        .route("/v1/audit", get(handle_audit))
        .layer(middleware::from_fn(local_cors_middleware))
        .with_state(state)
}

async fn handle_status(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<DaemonStatus>, (StatusCode, Json<ApiErrorBody>)> {
    check_auth(&headers, &st.bearer_token)?;
    let mut daemon = st.daemon.lock().await;
    Ok(Json(daemon.status()))
}

async fn handle_unlock(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UnlockRequest>,
) -> Result<Json<DaemonStatus>, (StatusCode, Json<ApiErrorBody>)> {
    check_auth(&headers, &st.bearer_token)?;
    let sk = SecretKey::parse_formatted(&req.secret_key)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let hw = match req.hardware_secret_hex {
        Some(h) => {
            Some(hex::decode(&h).map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?)
        }
        None => None,
    };
    let mut daemon = st.daemon.lock().await;
    daemon
        .unlock_warm(&req.master_password, &sk, hw.as_deref())
        .map_err(|e| err_resp(StatusCode::UNAUTHORIZED, e.to_string()))?;
    Ok(Json(daemon.status()))
}

async fn handle_hardware_unlock(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<HardwareUnlockRequest>,
) -> Result<Json<DaemonStatus>, (StatusCode, Json<ApiErrorBody>)> {
    check_auth(&headers, &st.bearer_token)?;
    let hw = hex::decode(&req.hardware_secret_hex)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let mut daemon = st.daemon.lock().await;
    daemon
        .unlock_with_hardware_slot(&req.slot_id, &hw)
        .map_err(|e| err_resp(StatusCode::UNAUTHORIZED, e.to_string()))?;
    Ok(Json(daemon.status()))
}

async fn handle_lock(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<DaemonStatus>, (StatusCode, Json<ApiErrorBody>)> {
    check_auth(&headers, &st.bearer_token)?;
    let mut daemon = st.daemon.lock().await;
    daemon.lock("api_requested");
    Ok(Json(daemon.status()))
}

async fn handle_list_entries(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(compartment): Path<CompartmentId>,
) -> Result<Json<Vec<EntryMeta>>, (StatusCode, Json<ApiErrorBody>)> {
    check_auth(&headers, &st.bearer_token)?;
    let mut daemon = st.daemon.lock().await;
    let items = daemon
        .list_entries(compartment)
        .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;
    Ok(Json(items))
}

async fn handle_create_entry(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateEntryRequest>,
) -> Result<Json<EntryMeta>, (StatusCode, Json<ApiErrorBody>)> {
    check_auth(&headers, &st.bearer_token)?;
    let new_entry = NewEntry {
        id: req.id,
        compartment: req.compartment,
        kind: req.kind,
        title: req.title,
        handle: req.handle,
        tags: req.tags,
        tier: req.tier,
        payload: EntryPayload {
            username: req.username,
            password: req.password,
            totp_secret: req.totp_secret,
            urls: req.urls,
            notes: req.notes,
            custom_fields: req.custom_fields.unwrap_or_default(),
            ssh_private_key: req.ssh_private_key,
            ai_policy: req.ai_policy.unwrap_or_default(),
        },
    };
    let mut daemon = st.daemon.lock().await;
    let meta = daemon
        .put_entry(new_entry)
        .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;
    Ok(Json(meta))
}

async fn handle_get_entry(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path((compartment, id)): Path<(CompartmentId, Uuid)>,
) -> Result<Json<(EntryMeta, EntryPayload)>, (StatusCode, Json<ApiErrorBody>)> {
    check_auth(&headers, &st.bearer_token)?;
    let mut daemon = st.daemon.lock().await;
    let entry = daemon
        .get_entry_admin(compartment, id)
        .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;
    Ok(Json(entry))
}

async fn handle_browser(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BrowserRequest>,
) -> Result<Json<BrowserResponse>, (StatusCode, Json<ApiErrorBody>)> {
    check_auth(&headers, &st.bearer_token)?;
    let mut daemon = st.daemon.lock().await;
    Ok(Json(daemon.handle_browser_request(req)))
}

async fn handle_agent_handles(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<AgentHandleSummary>>, (StatusCode, Json<ApiErrorBody>)> {
    check_auth(&headers, &st.bearer_token)?;
    let mut daemon = st.daemon.lock().await;
    let handles = daemon
        .list_agent_handles()
        .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;
    Ok(Json(handles))
}

async fn handle_agent_run(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AgentRunRequest>,
) -> Result<Json<BrokerExecResult>, (StatusCode, Json<ApiErrorBody>)> {
    check_auth(&headers, &st.bearer_token)?;
    let resolved = {
        let mut daemon = st.daemon.lock().await;
        daemon
            .resolve_agent_run(
                &req.caller,
                &req.command,
                &req.env_refs,
                req.lease_id.as_deref(),
            )
            .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?
    };
    let result = run_with_injected_secrets(&req.command, &resolved)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(result))
}

async fn handle_agent_proxy(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AgentProxyRequest>,
) -> Result<Json<ProxyCallResult>, (StatusCode, Json<ApiErrorBody>)> {
    check_auth(&headers, &st.bearer_token)?;
    let cred = {
        let mut daemon = st.daemon.lock().await;
        daemon
            .resolve_agent_proxy(&req.caller, &req.handle, &req.url, req.lease_id.as_deref())
            .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?
    };
    let result = execute_proxy_http_request(
        &req.method,
        &req.url,
        &cred.allowed_hosts,
        &cred.inject_header,
        cred.secret_value.as_str(),
        &req.headers,
        req.body,
    )
    .await
    .map_err(|e| err_resp(StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok(Json(result))
}

async fn handle_list_leases(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<AgentLease>>, (StatusCode, Json<ApiErrorBody>)> {
    check_auth(&headers, &st.bearer_token)?;
    let daemon = st.daemon.lock().await;
    Ok(Json(daemon.list_leases()))
}

async fn handle_grant_lease(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<GrantLeaseRequest>,
) -> Result<Json<AgentLease>, (StatusCode, Json<ApiErrorBody>)> {
    check_auth(&headers, &st.bearer_token)?;
    let mut daemon = st.daemon.lock().await;
    let lease = daemon.grant_lease(&req.caller, req.allowed_handles, req.ttl_secs, req.max_uses);
    Ok(Json(lease))
}

async fn handle_revoke_lease(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ApiErrorBody>)> {
    check_auth(&headers, &st.bearer_token)?;
    let mut daemon = st.daemon.lock().await;
    daemon
        .revoke_lease(&id)
        .map_err(|e| err_resp(StatusCode::NOT_FOUND, e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn handle_enroll_mobile(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<EnrollMobileApiRequest>,
) -> Result<Json<DeviceKeySlot>, (StatusCode, Json<ApiErrorBody>)> {
    check_auth(&headers, &st.bearer_token)?;
    let sk = SecretKey::parse_formatted(&req.secret_key)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let mut daemon = st.daemon.lock().await;
    let slot = daemon
        .enroll_mobile_device(&req.master_password, &sk, None, &req.enrollment)
        .map_err(|e| err_resp(StatusCode::UNAUTHORIZED, e.to_string()))?;
    Ok(Json(slot))
}

async fn handle_bio_devices(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<DetectedBiometricDevice>>, (StatusCode, Json<ApiErrorBody>)> {
    check_auth(&headers, &st.bearer_token)?;
    let daemon = st.daemon.lock().await;
    Ok(Json(daemon.list_biometric_devices()))
}

async fn handle_audit(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<AuditEvent>>, (StatusCode, Json<ApiErrorBody>)> {
    check_auth(&headers, &st.bearer_token)?;
    let daemon = st.daemon.lock().await;
    Ok(Json(daemon.audit_events().to_vec()))
}
