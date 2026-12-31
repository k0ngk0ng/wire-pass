use serde::{Deserialize, Serialize};
use std::process::Command;
use wire_pass_bio::error::BioError;
use wire_pass_bio::platform::verify_native_os_biometric;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub caller: String,
    pub action: String,
    pub target: String,
    pub detail: String,
}

pub trait BiometricGate: Send + Sync {
    fn verify(&self, reason: &str) -> Result<(), String>;
}

pub struct NativeBiometricGate;

impl BiometricGate for NativeBiometricGate {
    fn verify(&self, reason: &str) -> Result<(), String> {
        verify_native_os_biometric(reason).map_err(|e| match e {
            BioError::UserCancelled => "biometric verification cancelled".to_string(),
            BioError::VerificationFailed(msg) => format!("biometric verification failed: {msg}"),
            other => format!("biometric verification required but unavailable: {other}"),
        })
    }
}

pub struct StaticBiometricGate {
    allow: bool,
}

impl StaticBiometricGate {
    pub fn allow() -> Self {
        Self { allow: true }
    }

    pub fn deny() -> Self {
        Self { allow: false }
    }
}

impl BiometricGate for StaticBiometricGate {
    fn verify(&self, _reason: &str) -> Result<(), String> {
        if self.allow {
            Ok(())
        } else {
            Err("biometric verification denied".to_string())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    ApproveOnce,
    ApproveLease { ttl_secs: u64, max_uses: u32 },
    Deny,
}

pub trait HitlApprover: Send + Sync {
    fn request_approval(&self, req: &ApprovalRequest) -> ApprovalDecision;
}

pub struct StaticHitlApprover {
    decision: ApprovalDecision,
}

impl StaticHitlApprover {
    pub fn always_approve() -> Self {
        Self {
            decision: ApprovalDecision::ApproveOnce,
        }
    }

    pub fn always_deny() -> Self {
        Self {
            decision: ApprovalDecision::Deny,
        }
    }
}

impl HitlApprover for StaticHitlApprover {
    fn request_approval(&self, _req: &ApprovalRequest) -> ApprovalDecision {
        self.decision
    }
}

pub struct NativeOsHitlApprover;

impl HitlApprover for NativeOsHitlApprover {
    fn request_approval(&self, req: &ApprovalRequest) -> ApprovalDecision {
        let prompt = format!(
            "WirePass approval: {} wants {} on {} ({})",
            req.caller, req.action, req.target, req.detail
        );
        #[cfg(target_os = "macos")]
        {
            match verify_native_os_biometric(&prompt) {
                Ok(()) => return ApprovalDecision::ApproveOnce,
                Err(BioError::UserCancelled) | Err(BioError::VerificationFailed(_)) => {
                    return ApprovalDecision::Deny;
                }
                Err(_) => {}
            }
            let escaped = prompt.replace('"', "\\\"");
            let osa = format!(
                "display dialog \"{escaped}\" buttons {{\"Deny\", \"Approve Once\"}} default button \"Approve Once\" with title \"WirePass\""
            );
            let ok = Command::new("osascript")
                .args(["-e", &osa])
                .output()
                .map(|o| {
                    o.status.success()
                        && String::from_utf8_lossy(&o.stdout).contains("Approve Once")
                })
                .unwrap_or(false);
            if ok {
                ApprovalDecision::ApproveOnce
            } else {
                ApprovalDecision::Deny
            }
        }
        #[cfg(target_os = "linux")]
        {
            let ok = Command::new("zenity")
                .args([
                    "--question",
                    "--title=WirePass",
                    &format!("--text={prompt}"),
                ])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                ApprovalDecision::ApproveOnce
            } else {
                ApprovalDecision::Deny
            }
        }
        #[cfg(target_os = "windows")]
        {
            let ps = format!(
                "Add-Type -AssemblyName PresentationFramework; $r = [System.Windows.MessageBox]::Show('{}', 'WirePass', 'YesNo', 'Question'); if ($r -eq 'Yes') {{ exit 0 }} else {{ exit 1 }}",
                prompt.replace('\'', "''")
            );
            let ok = Command::new("powershell")
                .args(["-NoProfile", "-Command", &ps])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                ApprovalDecision::ApproveOnce
            } else {
                ApprovalDecision::Deny
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            let _ = prompt;
            ApprovalDecision::Deny
        }
    }
}
