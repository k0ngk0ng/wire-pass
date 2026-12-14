use crate::error::BioError;
use crate::fido2::discover_hid_biometric_devices;
use crate::provider::{
    DetectedBiometricDevice, DeviceTransport, TrustBoundary, UnlockAssertion, UnlockChallenge,
    UnlockProvider,
};
use crate::usb_db::DeviceDriverKind;
use crate::usb_serial_moc::discover_serial_moc_devices;
use chrono::Utc;
use hkdf::Hkdf;
use sha2::Sha256;
use std::process::Command;
use zeroize::Zeroizing;

pub struct NativeOsBiometricProvider {
    device_secret: [u8; 32],
}

impl NativeOsBiometricProvider {
    pub fn new(device_secret: [u8; 32]) -> Self {
        Self { device_secret }
    }

    fn verify_os_biometrics(&self, prompt: &str) -> Result<(), BioError> {
        #[cfg(target_os = "macos")]
        {
            let swift_script = format!(
                "import LocalAuthentication\nimport Foundation\nlet ctx = LAContext()\nvar err: NSError?\nguard ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) else {{ exit(2) }}\nlet sema = DispatchSemaphore(value: 0)\nvar ok = false\nctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: {:?}) {{ success, _ in ok = success; sema.signal() }}\nsema.wait()\nexit(ok ? 0 : 1)\n",
                prompt
            );
            let status = Command::new("swift")
                .arg("-e")
                .arg(swift_script)
                .status()
                .map_err(|err| {
                    BioError::PlatformError(format!("macos touchid invocation failed: {err}"))
                })?;
            match status.code() {
                Some(0) => Ok(()),
                Some(2) => Err(BioError::DeviceNotFound(
                    "macOS Touch ID unavailable; plug in an external FIDO2 or USB fingerprint sensor".to_string(),
                )),
                _ => Err(BioError::UserCancelled),
            }
        }

        #[cfg(target_os = "windows")]
        {
            let ps_script = format!(
                "$null = [Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime]; $t = [Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync('{}'); while ($t.Status -eq 0) {{ Start-Sleep -Milliseconds 50 }}; if ($t.GetResults() -eq 'Verified') {{ exit 0 }} else {{ exit 1 }}",
                prompt.replace('\'', "''")
            );
            let status = Command::new("powershell")
                .args(["-NoProfile", "-Command", &ps_script])
                .status()
                .map_err(|err| {
                    BioError::PlatformError(format!("windows hello invocation failed: {err}"))
                })?;
            if status.success() {
                Ok(())
            } else {
                Err(BioError::UserCancelled)
            }
        }

        #[cfg(target_os = "linux")]
        {
            let _ = prompt;
            let status = Command::new("fprintd-verify").status().map_err(|err| {
                BioError::DeviceNotFound(format!("fprintd-verify unavailable: {err}"))
            })?;
            if status.success() {
                Ok(())
            } else {
                Err(BioError::VerificationFailed(
                    "fprintd verification failed".to_string(),
                ))
            }
        }

        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            let _ = prompt;
            Err(BioError::DeviceNotFound("unsupported platform".to_string()))
        }
    }
}

impl UnlockProvider for NativeOsBiometricProvider {
    fn id(&self) -> &str {
        #[cfg(target_os = "macos")]
        {
            "macos-touchid"
        }
        #[cfg(target_os = "windows")]
        {
            "windows-hello"
        }
        #[cfg(target_os = "linux")]
        {
            "linux-fprintd"
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            "native-unsupported"
        }
    }

    fn display_name(&self) -> &str {
        #[cfg(target_os = "macos")]
        {
            "macOS Touch ID (Built-in & Magic Keyboard)"
        }
        #[cfg(target_os = "windows")]
        {
            "Windows Hello (Built-in & External WBF USB Fingerprint)"
        }
        #[cfg(target_os = "linux")]
        {
            "Linux fprintd / TPM2"
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            "Native OS Biometrics"
        }
    }

    fn trust_boundary(&self) -> TrustBoundary {
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        {
            TrustBoundary::HardwareCryptoBound
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            TrustBoundary::ExternalBiometricGate
        }
    }

    fn is_available(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            let check = "import LocalAuthentication\nlet ctx = LAContext()\nvar err: NSError?\nexit(ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) ? 0 : 1)\n";
            Command::new("swift")
                .arg("-e")
                .arg(check)
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        }
        #[cfg(target_os = "windows")]
        {
            true
        }
        #[cfg(target_os = "linux")]
        {
            Command::new("which")
                .arg("fprintd-verify")
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            false
        }
    }

    fn authenticate(&self, challenge: &UnlockChallenge) -> Result<UnlockAssertion, BioError> {
        self.verify_os_biometrics(&challenge.prompt)?;
        let hk = Hkdf::<Sha256>::new(Some(&challenge.salt), &self.device_secret);
        let mut out = Zeroizing::new(vec![0u8; 32]);
        hk.expand(
            format!("wire-pass-native-bio:{}", challenge.vault_id).as_bytes(),
            &mut out,
        )
        .map_err(|_| BioError::ProtocolError("hkdf failed".to_string()))?;

        Ok(UnlockAssertion {
            provider_id: self.id().to_string(),
            device_name: self.display_name().to_string(),
            trust_boundary: self.trust_boundary(),
            secret_material: out,
            verified_slot: None,
            confidence: None,
            timestamp: Utc::now(),
        })
    }
}

pub fn discover_all_biometric_devices() -> Vec<DetectedBiometricDevice> {
    let mut devices = Vec::new();

    #[cfg(target_os = "macos")]
    {
        devices.push(DetectedBiometricDevice {
            id: "macos-touchid".to_string(),
            name: "macOS Touch ID (Built-in & External Magic Keyboard)".to_string(),
            vendor_id: Some(0x05ac),
            product_id: None,
            path: "local-authentication://touchid".to_string(),
            transport: DeviceTransport::BuiltIn,
            trust_boundary: TrustBoundary::HardwareCryptoBound,
            driver: DeviceDriverKind::MacosTouchId,
            platform: "macos".to_string(),
            supports_hmac_secret: false,
            supports_on_chip_enroll: false,
        });
    }

    #[cfg(target_os = "windows")]
    {
        devices.push(DetectedBiometricDevice {
            id: "windows-hello".to_string(),
            name: "Windows Hello (Built-in & External WBF USB Fingerprint)".to_string(),
            vendor_id: None,
            product_id: None,
            path: "winrt://UserConsentVerifier".to_string(),
            transport: DeviceTransport::BuiltIn,
            trust_boundary: TrustBoundary::HardwareCryptoBound,
            driver: DeviceDriverKind::WindowsHello,
            platform: "windows".to_string(),
            supports_hmac_secret: false,
            supports_on_chip_enroll: false,
        });
    }

    #[cfg(target_os = "linux")]
    {
        devices.push(DetectedBiometricDevice {
            id: "linux-fprintd".to_string(),
            name: "Linux fprintd Fingerprint Daemon".to_string(),
            vendor_id: None,
            product_id: None,
            path: "dbus://net.reactivated.Fprint".to_string(),
            transport: DeviceTransport::BuiltIn,
            trust_boundary: TrustBoundary::ExternalBiometricGate,
            driver: DeviceDriverKind::LinuxFprintd,
            platform: "linux".to_string(),
            supports_hmac_secret: false,
            supports_on_chip_enroll: true,
        });
    }

    devices.extend(discover_hid_biometric_devices());
    devices.extend(discover_serial_moc_devices());
    devices
}
