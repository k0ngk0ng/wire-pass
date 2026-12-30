use thiserror::Error;

#[derive(Debug, Error)]
pub enum BioError {
    #[error("biometric device not found: {0}")]
    DeviceNotFound(String),
    #[error("biometric device busy: {0}")]
    DeviceBusy(String),
    #[error("biometric verification failed: {0}")]
    VerificationFailed(String),
    #[error("biometric prompt cancelled by user")]
    UserCancelled,
    #[error("challenge expired")]
    ExpiredChallenge,
    #[error("challenge replay detected")]
    ReplayDetected,
    #[error("trust boundary policy rejected: {0}")]
    PolicyRejected(String),
    #[error("hardware protocol error: {0}")]
    ProtocolError(String),
    #[error("platform error: {0}")]
    PlatformError(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}
