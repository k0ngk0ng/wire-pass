# macOS External Fingerprint Support

macOS `LocalAuthentication` (`LAContext`) only exposes Apple built-in Touch ID and Apple Magic Keyboard with Touch ID. `wire-pass-bio` extends macOS to support external fingerprint hardware across four tiers:

## 1. External USB FIDO2 Biometric Keys (Recommended — `HardwareCryptoBound`)

- **Supported Hardware**: YubiKey Bio, Feitian BioPass FIDO2, Token2 Bio, Kensington VeriMark Guard FIDO2, Nitrokey 3, and any CTAP2 `hmac-secret` biometric key.
- **How it works on macOS**: Connects directly through macOS IOKit HID via `hidapi` (`macos-shared-device` — no kernel extension required). Fingerprint matching runs inside the hardware secure element, releasing a deterministic 32-byte `hmac-secret` used to unwrap compartment keys.
- **Compartment Eligibility**: `daily`, `agent`, and `critical`.
- **Cross-platform**: Plug the same USB key (or via KVM) into Windows, macOS, and Linux identically.

## 2. BioKey USB CDC Fingerprint Reader (`ExternalBiometricGate`)

- **Supported Hardware**: BioKey (`BioKey.uf2` USB CDC firmware on RP2040-Zero, prototype VID `0xCAFE` / PID `0xB10D`, `/dev/cu.usbmodem*`, `/dev/ttyACM*`, `COM*`).
- **How it works**: `wire-pass-bio::biokey` integrates the official BioKey Rust SDK (`biokey-r503` v1.1.0 in `crates/wire-pass-biokey`), using `inventory()` index cross-checking, 6-press `auto_enroll`, finger-lift-verified `identify()`, and hardware-bound Flash Notepad secret (`WPBIOK01`) with bound slot enforcement.
- **Compartment Eligibility**: `daily` and `agent` by default (`critical` requires explicit `allow_gate_for_critical` opt-in).

## 3. Apple Built-in Touch ID & External Magic Keyboard with Touch ID (`HardwareCryptoBound`)

- Invoked via native `LocalAuthentication` (`deviceOwnerAuthenticationWithBiometrics`) and Secure Enclave Keychain access control.

## 4. Custom External Fingerprint Bridges & Companion Mobile (`SignedPluginProvider`)

- Any custom USB reader (`libfprint`), DIY microcontroller fingerprint pad, or Companion Phone app can integrate via Ed25519 signed challenge-response (`wire-pass-bio::external_plugin`) with 30-second expiration and nonce replay protection.

## Inspect Connected Devices

```bash
wire-pass bio list
```
