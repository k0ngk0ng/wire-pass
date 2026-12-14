use thiserror::Error;

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("frame too large: {0} bytes")]
    FrameTooLarge(usize),
    #[error("encryption or decryption failed")]
    CryptoFailed,
    #[error("replay sequence number detected")]
    ReplayDetected,
    #[error("peer authentication rejected: {0}")]
    PeerRejected(String),
    #[error("anti-harvesting circuit breaker tripped after {distinct_domains} domains")]
    CircuitTripped { distinct_domains: usize },
    #[error("rate limit exceeded")]
    RateLimited,
    #[error("invalid protocol message: {0}")]
    InvalidMessage(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}
