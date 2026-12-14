use crate::provider::{DeviceTransport, TrustBoundary};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceDriverKind {
    MacosTouchId,
    WindowsHello,
    LinuxFprintd,
    Fido2CtapBio,
    UsbSerialMatchOnChip,
    UsbRawFingerprint,
    SignedExternalPlugin,
    MobileCompanion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbDeviceProfile {
    pub vendor_id: u16,
    pub product_id: Option<u16>,
    pub name: &'static str,
    pub driver: DeviceDriverKind,
    pub transport: DeviceTransport,
    pub trust_boundary: TrustBoundary,
    pub supports_hmac_secret: bool,
    pub supports_on_chip_enroll: bool,
}

const KNOWN_USB_DEVICES: &[UsbDeviceProfile] = &[
    UsbDeviceProfile {
        vendor_id: 0x1050,
        product_id: Some(0x0407),
        name: "YubiKey Bio Series (FIDO2)",
        driver: DeviceDriverKind::Fido2CtapBio,
        transport: DeviceTransport::UsbHidFido2,
        trust_boundary: TrustBoundary::HardwareCryptoBound,
        supports_hmac_secret: true,
        supports_on_chip_enroll: true,
    },
    UsbDeviceProfile {
        vendor_id: 0x1050,
        product_id: None,
        name: "Yubico FIDO2 Security Key",
        driver: DeviceDriverKind::Fido2CtapBio,
        transport: DeviceTransport::UsbHidFido2,
        trust_boundary: TrustBoundary::HardwareCryptoBound,
        supports_hmac_secret: true,
        supports_on_chip_enroll: false,
    },
    UsbDeviceProfile {
        vendor_id: 0x096e,
        product_id: Some(0x085b),
        name: "Feitian BioPass FIDO2",
        driver: DeviceDriverKind::Fido2CtapBio,
        transport: DeviceTransport::UsbHidFido2,
        trust_boundary: TrustBoundary::HardwareCryptoBound,
        supports_hmac_secret: true,
        supports_on_chip_enroll: true,
    },
    UsbDeviceProfile {
        vendor_id: 0x096e,
        product_id: None,
        name: "Feitian FIDO2 / BioPass Key",
        driver: DeviceDriverKind::Fido2CtapBio,
        transport: DeviceTransport::UsbHidFido2,
        trust_boundary: TrustBoundary::HardwareCryptoBound,
        supports_hmac_secret: true,
        supports_on_chip_enroll: true,
    },
    UsbDeviceProfile {
        vendor_id: 0x349e,
        product_id: None,
        name: "Token2 FIDO2 Bio Key",
        driver: DeviceDriverKind::Fido2CtapBio,
        transport: DeviceTransport::UsbHidFido2,
        trust_boundary: TrustBoundary::HardwareCryptoBound,
        supports_hmac_secret: true,
        supports_on_chip_enroll: true,
    },
    UsbDeviceProfile {
        vendor_id: 0x047d,
        product_id: Some(0x8055),
        name: "Kensington VeriMark Guard FIDO2",
        driver: DeviceDriverKind::Fido2CtapBio,
        transport: DeviceTransport::UsbHidFido2,
        trust_boundary: TrustBoundary::HardwareCryptoBound,
        supports_hmac_secret: true,
        supports_on_chip_enroll: true,
    },
    UsbDeviceProfile {
        vendor_id: 0x20a0,
        product_id: Some(0x42b2),
        name: "Nitrokey 3 FIDO2",
        driver: DeviceDriverKind::Fido2CtapBio,
        transport: DeviceTransport::UsbHidFido2,
        trust_boundary: TrustBoundary::HardwareCryptoBound,
        supports_hmac_secret: true,
        supports_on_chip_enroll: false,
    },
    UsbDeviceProfile {
        vendor_id: 0x1a86,
        product_id: Some(0x7523),
        name: "USB-Serial Match-on-Chip Fingerprint (CH340 / R503 / ZW101)",
        driver: DeviceDriverKind::UsbSerialMatchOnChip,
        transport: DeviceTransport::UsbSerialMatchOnChip,
        trust_boundary: TrustBoundary::ExternalBiometricGate,
        supports_hmac_secret: false,
        supports_on_chip_enroll: true,
    },
    UsbDeviceProfile {
        vendor_id: 0x10c4,
        product_id: Some(0xea60),
        name: "USB-Serial Match-on-Chip Fingerprint (CP210x / R503 / AS608)",
        driver: DeviceDriverKind::UsbSerialMatchOnChip,
        transport: DeviceTransport::UsbSerialMatchOnChip,
        trust_boundary: TrustBoundary::ExternalBiometricGate,
        supports_hmac_secret: false,
        supports_on_chip_enroll: true,
    },
    UsbDeviceProfile {
        vendor_id: 0x27c6,
        product_id: None,
        name: "Goodix External USB Fingerprint Sensor",
        driver: DeviceDriverKind::UsbRawFingerprint,
        transport: DeviceTransport::UsbRawSensor,
        trust_boundary: TrustBoundary::ExternalBiometricGate,
        supports_hmac_secret: false,
        supports_on_chip_enroll: true,
    },
    UsbDeviceProfile {
        vendor_id: 0x06cb,
        product_id: None,
        name: "Synaptics External USB Fingerprint Sensor",
        driver: DeviceDriverKind::UsbRawFingerprint,
        transport: DeviceTransport::UsbRawSensor,
        trust_boundary: TrustBoundary::ExternalBiometricGate,
        supports_hmac_secret: false,
        supports_on_chip_enroll: true,
    },
    UsbDeviceProfile {
        vendor_id: 0x04f3,
        product_id: None,
        name: "Elan External USB Fingerprint Sensor",
        driver: DeviceDriverKind::UsbRawFingerprint,
        transport: DeviceTransport::UsbRawSensor,
        trust_boundary: TrustBoundary::ExternalBiometricGate,
        supports_hmac_secret: false,
        supports_on_chip_enroll: false,
    },
    UsbDeviceProfile {
        vendor_id: 0x1c7a,
        product_id: None,
        name: "EgisTec External USB Fingerprint Sensor",
        driver: DeviceDriverKind::UsbRawFingerprint,
        transport: DeviceTransport::UsbRawSensor,
        trust_boundary: TrustBoundary::ExternalBiometricGate,
        supports_hmac_secret: false,
        supports_on_chip_enroll: false,
    },
    UsbDeviceProfile {
        vendor_id: 0x2808,
        product_id: None,
        name: "FocalTech External USB Fingerprint Sensor",
        driver: DeviceDriverKind::UsbRawFingerprint,
        transport: DeviceTransport::UsbRawSensor,
        trust_boundary: TrustBoundary::ExternalBiometricGate,
        supports_hmac_secret: false,
        supports_on_chip_enroll: false,
    },
];

pub fn classify_usb_device(vendor_id: u16, product_id: u16) -> Option<UsbDeviceProfile> {
    if let Some(exact) = KNOWN_USB_DEVICES
        .iter()
        .find(|p| p.vendor_id == vendor_id && p.product_id == Some(product_id))
    {
        return Some(*exact);
    }
    KNOWN_USB_DEVICES
        .iter()
        .find(|p| p.vendor_id == vendor_id && p.product_id.is_none())
        .copied()
}
