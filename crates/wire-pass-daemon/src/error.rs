use thiserror::Error;
use wire_pass_bio::error::BioError;
use wire_pass_core::error::CoreError;
use wire_pass_ipc::error::IpcError;

#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("vault is locked")]
    VaultLocked,
    #[error("数据库为只读模式")]
    ReadOnly,
    #[error("not found: {0}")]
    NotFound(String),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error("policy denied: {0}")]
    PolicyDenied(String),
    #[error("human approval denied")]
    ApprovalDenied,
    #[error("proxy host not in allowlist: {0}")]
    HostNotAllowed(String),
    #[error("lease not found or expired: {0}")]
    LeaseInvalid(String),
    #[error("audit chain verification failed at index {0}")]
    AuditTampered(usize),
    #[error("process execution failed: {0}")]
    ExecFailed(String),
    #[error("http proxy failed: {0}")]
    ProxyFailed(String),
    #[error("core error: {0}")]
    Core(#[from] CoreError),
    #[error("bio error: {0}")]
    Bio(#[from] BioError),
    #[error("ipc error: {0}")]
    Ipc(#[from] IpcError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}
