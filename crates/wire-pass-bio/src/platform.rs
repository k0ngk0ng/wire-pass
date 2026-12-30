use crate::biokey::discover_biokey_devices;
use crate::biokey_hid::discover_biokey_hid_devices;
use crate::error::BioError;
use crate::fido2::discover_hid_biometric_devices;
use crate::provider::{
    DetectedBiometricDevice, DeviceTransport, TrustBoundary, UnlockAssertion, UnlockChallenge,
    UnlockProvider,
};
use crate::usb_db::DeviceDriverKind;
use chrono::Utc;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
extern "C" {
    fn wp_macos_bio_available() -> i32;
    fn wp_macos_bio_verify(reason_utf8: *const std::os::raw::c_char) -> i32;
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
use std::process::Command;

#[allow(unsafe_code)]
pub fn is_native_os_biometric_available() -> bool {
    #[cfg(target_os = "macos")]
    {
        unsafe { wp_macos_bio_available() == 1 }
    }
    #[cfg(target_os = "windows")]
    {
        let script = "$null = [Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime]; $t = [Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync(); while ($t.Status -eq 0) { Start-Sleep -Milliseconds 30 }; Write-Output $t.GetResults()";
        Command::new("powershell")
            .args(["-NoProfile", "-Command", script])
            .output()
            .map(|o| {
                o.status.success()
                    && String::from_utf8_lossy(&o.stdout)
                        .trim()
                        .eq_ignore_ascii_case("Available")
            })
            .unwrap_or(false)
    }
    #[cfg(target_os = "linux")]
    {
        let has_bin = Command::new("which")
            .arg("fprintd-verify")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !has_bin {
            return false;
        }
        let user = std::env::var("USER").unwrap_or_default();
        if user.is_empty() {
            return false;
        }
        Command::new("fprintd-list")
            .arg(user)
            .output()
            .map(|o| {
                let text = String::from_utf8_lossy(&o.stdout);
                let err = String::from_utf8_lossy(&o.stderr);
                o.status.success()
                    && !text.trim().is_empty()
                    && !text.contains("No devices")
                    && !err.contains("No devices")
            })
            .unwrap_or(false)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        false
    }
}

#[allow(unsafe_code)]
pub fn verify_native_os_biometric(prompt: &str) -> Result<(), BioError> {
    #[cfg(target_os = "macos")]
    {
        let c_reason =
            std::ffi::CString::new(prompt).unwrap_or_else(|_| std::ffi::CString::default());
        match unsafe { wp_macos_bio_verify(c_reason.as_ptr()) } {
            0 => Ok(()),
            2 => Err(BioError::DeviceNotFound(
                "当前设备未启用触控 ID".to_string(),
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

pub struct NativeOsBiometricProvider {
    device_secret: [u8; 32],
}

impl NativeOsBiometricProvider {
    pub fn new(device_secret: [u8; 32]) -> Self {
        Self { device_secret }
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
            "macOS Touch ID"
        }
        #[cfg(target_os = "windows")]
        {
            "Windows Hello"
        }
        #[cfg(target_os = "linux")]
        {
            "Linux 指纹"
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            "系统生物识别"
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
        is_native_os_biometric_available()
    }

    fn authenticate(&self, challenge: &UnlockChallenge) -> Result<UnlockAssertion, BioError> {
        verify_native_os_biometric(&challenge.prompt)?;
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
    if is_native_os_biometric_available() {
        devices.push(DetectedBiometricDevice {
            id: "macos-touchid".to_string(),
            name: "macOS Touch ID".to_string(),
            vendor_id: Some(0x05ac),
            product_id: None,
            path: "local-authentication://touchid".to_string(),
            serial_number: None,
            transport: DeviceTransport::BuiltIn,
            trust_boundary: TrustBoundary::HardwareCryptoBound,
            driver: DeviceDriverKind::MacosTouchId,
            platform: "macos".to_string(),
            supports_hmac_secret: false,
            supports_on_chip_enroll: false,
        });
    }

    #[cfg(target_os = "windows")]
    if is_native_os_biometric_available() {
        devices.push(DetectedBiometricDevice {
            id: "windows-hello".to_string(),
            name: "Windows Hello".to_string(),
            vendor_id: None,
            product_id: None,
            path: "winrt://UserConsentVerifier".to_string(),
            serial_number: None,
            transport: DeviceTransport::BuiltIn,
            trust_boundary: TrustBoundary::HardwareCryptoBound,
            driver: DeviceDriverKind::WindowsHello,
            platform: "windows".to_string(),
            supports_hmac_secret: false,
            supports_on_chip_enroll: false,
        });
    }

    #[cfg(target_os = "linux")]
    if is_native_os_biometric_available() {
        devices.push(DetectedBiometricDevice {
            id: "linux-fprintd".to_string(),
            name: "Linux 指纹".to_string(),
            vendor_id: None,
            product_id: None,
            path: "dbus://net.reactivated.Fprint".to_string(),
            serial_number: None,
            transport: DeviceTransport::BuiltIn,
            trust_boundary: TrustBoundary::ExternalBiometricGate,
            driver: DeviceDriverKind::LinuxFprintd,
            platform: "linux".to_string(),
            supports_hmac_secret: false,
            supports_on_chip_enroll: true,
        });
    }

    devices.extend(discover_hid_biometric_devices());
    devices.extend(discover_biokey_hid_devices());
    devices.extend(discover_biokey_devices());
    devices
}
