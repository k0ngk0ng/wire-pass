use serde::{Deserialize, Serialize};
use uuid::Uuid;
use wire_pass_core::schema::{CompartmentId, EntryKind, SecurityTier};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IpcChannel {
    Admin,
    Browser,
    Agent,
}

impl IpcChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Browser => "browser",
            Self::Agent => "agent",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum BrowserRequest {
    PairStart {
        client_pub_b64: String,
        browser_name: String,
    },
    PairConfirm {
        session_id: String,
        sas_code: String,
    },
    Status,
    QueryOrigin {
        origin: String,
    },
    FillEntry {
        origin: String,
        entry_id: Uuid,
        user_gesture_token: String,
    },
    GetTotp {
        origin: String,
        entry_id: Uuid,
    },
    RequestUnlock,
    Lock,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserOriginCandidate {
    pub entry_id: Uuid,
    pub compartment: CompartmentId,
    pub title: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub has_totp: bool,
    pub kind: EntryKind,
    pub tier: SecurityTier,
    pub requires_biometric: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BrowserResponse {
    PairChallenge {
        session_id: String,
        server_pub_b64: String,
        sas_code: String,
    },
    Paired {
        session_id: String,
    },
    Status {
        state: String,
        unlocked_compartments: Vec<CompartmentId>,
        circuit_tripped: bool,
    },
    OriginMatches {
        origin: String,
        candidates: Vec<BrowserOriginCandidate>,
    },
    FillCredential {
        entry_id: Uuid,
        username: Option<String>,
        password: Option<String>,
        totp: Option<String>,
    },
    TotpCode {
        entry_id: Uuid,
        code: String,
        remaining_secs: u64,
    },
    UnlockRequested {
        state: String,
    },
    Locked,
    Error {
        code: String,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AgentRequest {
    ListHandles,
    RequestRunInject {
        caller: String,
        command: Vec<String>,
        env_refs: Vec<(String, String)>,
        lease_id: Option<String>,
    },
    RequestProxyCall {
        caller: String,
        handle: String,
        method: String,
        url: String,
        headers: Vec<(String, String)>,
        body: Option<String>,
        lease_id: Option<String>,
    },
    ListLeases,
    RevokeLease {
        lease_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentHandleSummary {
    pub handle: String,
    pub title: String,
    pub compartment: CompartmentId,
    pub allow_run_inject: bool,
    pub allow_proxy_inject: bool,
    pub allowed_hosts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedFrame {
    pub session_id: String,
    pub seq: u64,
    pub ciphertext_b64: String,
}
