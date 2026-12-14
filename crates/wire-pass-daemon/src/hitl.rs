use serde::{Deserialize, Serialize};
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub caller: String,
    pub action: String,
    pub target: String,
    pub detail: String,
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
            "wire-pass approval: {} wants {} on {} ({})",
            req.caller, req.action, req.target, req.detail
        );
        #[cfg(target_os = "macos")]
        {
            let bio_script = format!(
                "import LocalAuthentication\nimport Foundation\nlet ctx = LAContext()\nvar err: NSError?\nif ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) {{\n let sema = DispatchSemaphore(value: 0)\n var ok = false\n ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: {:?}) {{ s, _ in ok = s; sema.signal() }}\n sema.wait()\n exit(ok ? 0 : 1)\n}}\nexit(2)\n",
                prompt
            );
            if let Ok(status) = Command::new("swift").arg("-e").arg(bio_script).status() {
                if status.code() == Some(0) {
                    return ApprovalDecision::ApproveOnce;
                }
                if status.code() == Some(1) {
                    return ApprovalDecision::Deny;
                }
            }
            let escaped = prompt.replace('"', "\\\"");
            let osa = format!(
                "display dialog \"{escaped}\" buttons {{\"Deny\", \"Approve Once\"}} default button \"Approve Once\" with title \"wire-pass\""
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
                    "--title=wire-pass",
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
                "Add-Type -AssemblyName PresentationFramework; $r = [System.Windows.MessageBox]::Show('{}', 'wire-pass', 'YesNo', 'Question'); if ($r -eq 'Yes') {{ exit 0 }} else {{ exit 1 }}",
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
