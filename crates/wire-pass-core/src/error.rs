use crate::schema::CompartmentId;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("authentication failed")]
    AuthFailed,
    #[error("integrity verification failed: {0}")]
    IntegrityError(String),
    #[error("manifest rollback detected: expected >= {expected_min}, found {found}")]
    RollbackDetected { expected_min: u64, found: u64 },
    #[error("invalid manifest signature")]
    InvalidSignature,
    #[error("compartment is locked: {0}")]
    CompartmentLocked(CompartmentId),
    #[error("compartment access denied: {0}")]
    CompartmentAccessDenied(CompartmentId),
    #[error("entry or resource not found: {0}")]
    NotFound(String),
    #[error("invalid format: {0}")]
    InvalidFormat(String),
    #[error("kdbx error: {0}")]
    KdbxError(String),
    #[error("totp error: {0}")]
    TotpError(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}
