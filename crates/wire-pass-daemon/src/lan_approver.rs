use crate::approval::{ApprovalDecisionKind, ApprovalQueue, PendingApproval};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey};
use qrcode::render::svg;
use qrcode::QrCode;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;
use uuid::Uuid;

pub const DEFAULT_LAN_APPROVER_PORT: u16 = 47892;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedApproverDevice {
    pub device_id: String,
    pub name: String,
    pub pub_key_b64: String,
    pub paired_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveLanPairing {
    pub pair_id: String,
    pub pair_code: String,
    pub desktop_pub_key_b64: String,
    pub lan_urls: Vec<String>,
    pub qr_payload: String,
    pub qr_svg: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanApproverStatus {
    pub enabled: bool,
    pub listen_addr: Option<String>,
    pub lan_urls: Vec<String>,
    pub paired_devices: Vec<PairedApproverDevice>,
    pub active_pairing: Option<ActiveLanPairing>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanSignedDecisionPayload {
    pub request_id: String,
    pub version: u32,
    pub challenge_nonce: String,
    pub decision: ApprovalDecisionKind,
    pub ttl_secs: Option<u64>,
    pub max_uses: Option<u32>,
    pub allowed_methods: Option<Vec<String>>,
    pub allowed_path_prefixes: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct LanPairCompleteRequest {
    pair_id: String,
    pair_code: String,
    device_name: String,
    device_pub_key_b64: String,
}

#[derive(Debug, Serialize)]
struct LanPairCompleteResponse {
    device_id: String,
    device_name: String,
    desktop_pub_key_b64: String,
}

#[derive(Debug, Deserialize)]
struct LanSignedDecisionRequest {
    device_id: String,
    signature_b64: String,
    payload: LanSignedDecisionPayload,
}

#[derive(Debug, Serialize)]
struct LanApiError {
    error: String,
}

pub fn is_private_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_ipv4(v4),
        IpAddr::V6(v6) => is_private_ipv6(v6),
    }
}

fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
}

fn is_private_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_private_ipv4(v4);
    }
    let seg0 = ip.segments()[0];
    ip.is_loopback() || (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
}

pub fn detect_private_lan_urls(port: u16) -> Vec<String> {
    let mut urls = Vec::new();
    for probe in [
        "192.168.1.1:80",
        "10.0.0.1:80",
        "172.16.0.1:80",
        "1.1.1.1:80",
    ] {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(probe).is_ok() {
                if let Ok(local) = sock.local_addr() {
                    let ip = local.ip();
                    if is_private_lan_ip(ip) && !ip.is_loopback() {
                        let url = format!("http://{ip}:{port}");
                        if !urls.contains(&url) {
                            urls.push(url);
                        }
                    }
                }
            }
        }
    }
    if urls.is_empty() {
        urls.push(format!("http://127.0.0.1:{port}"));
    }
    urls
}

pub fn canonical_poll_payload(method: &str, path: &str, timestamp: i64) -> String {
    format!("{}\n{}\n{}", method.to_ascii_uppercase(), path, timestamp)
}

pub fn canonical_decision_payload(payload: &LanSignedDecisionPayload) -> String {
    let decision = match payload.decision {
        ApprovalDecisionKind::ApproveOnce => "approve_once",
        ApprovalDecisionKind::ApproveLease => "approve_lease",
        ApprovalDecisionKind::Deny => "deny",
    };
    let ttl = payload.ttl_secs.map(|v| v.to_string()).unwrap_or_default();
    let max_uses = payload.max_uses.map(|v| v.to_string()).unwrap_or_default();
    let methods = payload
        .allowed_methods
        .as_ref()
        .map(|v| v.join(","))
        .unwrap_or_default();
    let paths = payload
        .allowed_path_prefixes
        .as_ref()
        .map(|v| v.join(","))
        .unwrap_or_default();
    format!(
        "decide\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        payload.request_id,
        payload.version,
        payload.challenge_nonce,
        decision,
        ttl,
        max_uses,
        methods,
        paths
    )
}

pub struct LanApproverManager {
    desktop_key: SigningKey,
    devices: BTreeMap<String, PairedApproverDevice>,
    active_pairing: Option<ActiveLanPairing>,
    enabled: bool,
    listen_addr: Option<String>,
    lan_urls: Vec<String>,
}

impl Default for LanApproverManager {
    fn default() -> Self {
        Self::new()
    }
}

impl LanApproverManager {
    pub fn new() -> Self {
        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        Self {
            desktop_key: SigningKey::from_bytes(&seed),
            devices: BTreeMap::new(),
            active_pairing: None,
            enabled: false,
            listen_addr: None,
            lan_urls: Vec::new(),
        }
    }

    pub fn desktop_pub_key_b64(&self) -> String {
        B64.encode(self.desktop_key.verifying_key().to_bytes())
    }

    pub fn set_enabled(
        &mut self,
        enabled: bool,
        listen_addr: Option<String>,
        lan_urls: Vec<String>,
    ) {
        self.enabled = enabled;
        self.listen_addr = listen_addr;
        self.lan_urls = lan_urls;
        if !enabled {
            self.active_pairing = None;
        }
    }

    pub fn status(&mut self) -> LanApproverStatus {
        self.prune_expired_pairing();
        LanApproverStatus {
            enabled: self.enabled,
            listen_addr: self.listen_addr.clone(),
            lan_urls: self.lan_urls.clone(),
            paired_devices: self.list_devices(),
            active_pairing: self.active_pairing.clone(),
        }
    }

    pub fn start_pairing(&mut self, lan_urls: Vec<String>) -> ActiveLanPairing {
        let mut code_bytes = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut code_bytes);
        let num = u32::from_be_bytes(code_bytes) % 1_000_000;
        let pair_code = format!("{num:06}");
        let pair_id = Uuid::new_v4().to_string();
        let desktop_pub = self.desktop_pub_key_b64();
        let expires_at = Utc::now() + ChronoDuration::minutes(3);
        let qr_payload = serde_json::json!({
            "v": 1,
            "type": "wirepass_lan_approver_pair",
            "pair_id": pair_id,
            "pair_code": pair_code,
            "desktop_pub": desktop_pub,
            "urls": lan_urls,
        })
        .to_string();
        let qr_svg = QrCode::new(qr_payload.as_bytes())
            .map(|code| {
                code.render::<svg::Color>()
                    .min_dimensions(200, 200)
                    .dark_color(svg::Color("#111827"))
                    .light_color(svg::Color("#ffffff"))
                    .build()
            })
            .unwrap_or_default();
        let pairing = ActiveLanPairing {
            pair_id,
            pair_code,
            desktop_pub_key_b64: desktop_pub,
            lan_urls,
            qr_payload,
            qr_svg,
            expires_at,
        };
        self.active_pairing = Some(pairing.clone());
        pairing
    }

    pub fn complete_pairing(
        &mut self,
        pair_id: &str,
        pair_code: &str,
        device_name: &str,
        device_pub_key_b64: &str,
    ) -> Result<PairedApproverDevice, String> {
        self.prune_expired_pairing();
        let Some(active) = self.active_pairing.as_ref() else {
            return Err("no active pairing session".to_string());
        };
        if active.pair_id != pair_id {
            return Err("invalid pairing id".to_string());
        }
        let code_a = pair_code.trim().as_bytes();
        let code_b = active.pair_code.as_bytes();
        if code_a.len() != code_b.len() || !bool::from(code_a.ct_eq(code_b)) {
            return Err("invalid pairing code".to_string());
        }
        let pub_bytes = B64
            .decode(device_pub_key_b64.trim())
            .map_err(|_| "invalid device public key base64".to_string())?;
        let pub_arr: [u8; 32] = pub_bytes
            .try_into()
            .map_err(|_| "device public key must be 32 bytes".to_string())?;
        let _ = VerifyingKey::from_bytes(&pub_arr)
            .map_err(|_| "invalid ed25519 public key".to_string())?;

        let clean_name = device_name.trim();
        let name = if clean_name.is_empty() {
            "Mobile Approver".to_string()
        } else {
            clean_name.chars().take(64).collect()
        };
        let device = PairedApproverDevice {
            device_id: Uuid::new_v4().to_string(),
            name,
            pub_key_b64: B64.encode(pub_arr),
            paired_at: Utc::now(),
        };
        self.devices
            .insert(device.device_id.clone(), device.clone());
        self.active_pairing = None;
        Ok(device)
    }

    pub fn list_devices(&self) -> Vec<PairedApproverDevice> {
        self.devices.values().cloned().collect()
    }

    pub fn remove_device(&mut self, device_id: &str) -> bool {
        self.devices.remove(device_id).is_some()
    }

    pub fn verify_poll_auth(
        &self,
        device_id: &str,
        method: &str,
        path: &str,
        timestamp: i64,
        signature_b64: &str,
    ) -> Result<String, String> {
        let now = Utc::now().timestamp();
        if (now - timestamp).abs() > 30 {
            return Err("timestamp expired or out of skew window".to_string());
        }
        let msg = canonical_poll_payload(method, path, timestamp);
        self.verify_device_signature(device_id, msg.as_bytes(), signature_b64)
    }

    pub fn verify_signed_decision(
        &self,
        device_id: &str,
        payload: &LanSignedDecisionPayload,
        signature_b64: &str,
    ) -> Result<String, String> {
        let msg = canonical_decision_payload(payload);
        self.verify_device_signature(device_id, msg.as_bytes(), signature_b64)
    }

    fn verify_device_signature(
        &self,
        device_id: &str,
        msg: &[u8],
        signature_b64: &str,
    ) -> Result<String, String> {
        let Some(dev) = self.devices.get(device_id) else {
            return Err("unknown or unpaired approver device".to_string());
        };
        let pub_bytes = B64
            .decode(&dev.pub_key_b64)
            .map_err(|_| "corrupt stored device key".to_string())?;
        let pub_arr: [u8; 32] = pub_bytes
            .try_into()
            .map_err(|_| "corrupt stored device key length".to_string())?;
        let vk = VerifyingKey::from_bytes(&pub_arr)
            .map_err(|_| "corrupt ed25519 verifying key".to_string())?;
        let sig_bytes = B64
            .decode(signature_b64.trim())
            .map_err(|_| "invalid signature base64".to_string())?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| "ed25519 signature must be 64 bytes".to_string())?;
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify(msg, &sig)
            .map_err(|_| "ed25519 signature verification failed".to_string())?;
        Ok(dev.name.clone())
    }

    fn prune_expired_pairing(&mut self) {
        if let Some(active) = self.active_pairing.as_ref() {
            if active.expires_at <= Utc::now() {
                self.active_pairing = None;
            }
        }
    }
}

#[derive(Clone)]
pub struct LanApproverState {
    pub manager: Arc<Mutex<LanApproverManager>>,
    pub approvals: ApprovalQueue,
}

fn lan_err(status: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<LanApiError>) {
    (status, Json(LanApiError { error: msg.into() }))
}

fn require_private_peer(addr: SocketAddr) -> Result<(), (StatusCode, Json<LanApiError>)> {
    if is_private_lan_ip(addr.ip()) {
        Ok(())
    } else {
        Err(lan_err(
            StatusCode::FORBIDDEN,
            "LAN approver only accepts private local network peers",
        ))
    }
}

pub fn build_lan_approver_router(state: LanApproverState) -> Router {
    Router::new()
        .route("/lan/v1/ping", get(handle_lan_ping))
        .route("/lan/v1/pair/complete", post(handle_lan_pair_complete))
        .route("/lan/v1/pending", get(handle_lan_pending))
        .route("/lan/v1/approvals/{id}/decide", post(handle_lan_decide))
        .with_state(state)
}

async fn handle_lan_ping(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<LanApiError>)> {
    require_private_peer(peer)?;
    Ok(Json(
        serde_json::json!({ "ok": true, "mode": "lan_approver" }),
    ))
}

async fn handle_lan_pair_complete(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<LanApproverState>,
    Json(req): Json<LanPairCompleteRequest>,
) -> Result<Json<LanPairCompleteResponse>, (StatusCode, Json<LanApiError>)> {
    require_private_peer(peer)?;
    let mut mgr = st
        .manager
        .lock()
        .map_err(|_| lan_err(StatusCode::INTERNAL_SERVER_ERROR, "manager lock poisoned"))?;
    let dev = mgr
        .complete_pairing(
            &req.pair_id,
            &req.pair_code,
            &req.device_name,
            &req.device_pub_key_b64,
        )
        .map_err(|e| lan_err(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(LanPairCompleteResponse {
        device_id: dev.device_id,
        device_name: dev.name,
        desktop_pub_key_b64: mgr.desktop_pub_key_b64(),
    }))
}

async fn handle_lan_pending(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<LanApproverState>,
    headers: HeaderMap,
) -> Result<Json<Vec<PendingApproval>>, (StatusCode, Json<LanApiError>)> {
    require_private_peer(peer)?;
    let device_id = headers
        .get("x-wp-device")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| lan_err(StatusCode::UNAUTHORIZED, "missing x-wp-device"))?;
    let ts: i64 = headers
        .get("x-wp-timestamp")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| lan_err(StatusCode::UNAUTHORIZED, "invalid x-wp-timestamp"))?;
    let sig = headers
        .get("x-wp-signature")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| lan_err(StatusCode::UNAUTHORIZED, "missing x-wp-signature"))?;
    {
        let mgr = st
            .manager
            .lock()
            .map_err(|_| lan_err(StatusCode::INTERNAL_SERVER_ERROR, "manager lock poisoned"))?;
        mgr.verify_poll_auth(device_id, "GET", "/lan/v1/pending", ts, sig)
            .map_err(|e| lan_err(StatusCode::UNAUTHORIZED, e))?;
    }
    Ok(Json(st.approvals.list_pending()))
}

async fn handle_lan_decide(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<LanApproverState>,
    Path(id): Path<String>,
    Json(req): Json<LanSignedDecisionRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<LanApiError>)> {
    require_private_peer(peer)?;
    if req.payload.request_id != id {
        return Err(lan_err(StatusCode::BAD_REQUEST, "request_id mismatch"));
    }
    let device_name = {
        let mgr = st
            .manager
            .lock()
            .map_err(|_| lan_err(StatusCode::INTERNAL_SERVER_ERROR, "manager lock poisoned"))?;
        mgr.verify_signed_decision(&req.device_id, &req.payload, &req.signature_b64)
            .map_err(|e| lan_err(StatusCode::UNAUTHORIZED, e))?
    };
    let resolution = st
        .approvals
        .decide(
            &id,
            crate::approval::ApprovalDecisionInput {
                decision: req.payload.decision,
                version: req.payload.version,
                challenge_nonce: req.payload.challenge_nonce,
                ttl_secs: req.payload.ttl_secs,
                max_uses: req.payload.max_uses,
                allowed_methods: req.payload.allowed_methods,
                allowed_path_prefixes: req.payload.allowed_path_prefixes,
                approver_device: Some(device_name),
            },
        )
        .map_err(|e| lan_err(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "outcome": resolution.outcome,
        "approver_device": resolution.approver_device,
    })))
}
