# wire-pass Architecture & Threat Model

## Workspace Layout

- `crates/wire-pass-core`: Cryptography (`Argon2id`, `HKDF-SHA256`, `XChaCha20-Poly1305`, `Ed25519`, `X25519`), sharded atomic OneDrive storage, HLC conflict-free sync merge, RFC 6238 TOTP, KeePassXC `.kdbx` importer, Emergency Kit, and Mobile QR enrollment.
- `crates/wire-pass-bio`: Cross-platform `UnlockProvider` layer supporting macOS Touch ID, external USB FIDO2 CTAP2 `hmac-secret` biometric keys, external USB-Serial Match-on-Chip modules (R503/R307/ZW101/AS608), Windows Hello, Linux `fprintd`, and signed challenge-response bridges.
- `crates/wire-pass-ipc`: Ephemeral X25519 ECDH session framing with 6-digit SAS verification, replay protection, OS peer credential inspection, and multi-domain harvesting rate-limiter circuit breaker.
- `crates/wire-pass-daemon` (`wire-passd`): 3-tier unlock state machine (`Locked` / `Warm` with `Critical` dropped to TTL=0 / JIT single-entry decrypt), AI Secret Broker (`run` + real-time redactor + `allowed_hosts` HTTP proxy), HITL approver, hash-chained audit log, and OS process memory hardening.
- `crates/wire-pass-cli` (`wire-pass`): CLI, Native Messaging Host (`wire-pass nmh`), and MCP JSON-RPC 2.0 server (`wire-pass mcp`).
- `crates/wire-pass-ffi`: C-ABI library for iOS and Android clients unlocking only the enrolled `daily` compartment without a master password.
- `apps/desktop`: React + Vite + Tauri v2 desktop console.
- `apps/browser-extension`: Unified Manifest V3 extension building for Chrome, Edge, Firefox, and Safari (plus Safari Swift `NSExtensionRequestHandling` handler).
- `apps/mobile`: Zero-MasterPass iOS (SwiftUI + Secure Enclave + `ASCredentialProviderViewController`) and Android (Kotlin + StrongBox + `AutofillService` + zero `INTERNET` permission).

## Threat Model Matrix

| Threat | Defense in wire-pass |
| --- | --- |
| OneDrive storage breach | Root key requires offline 256-bit `SecretKey` (+ optional hardware factor); per-entry files use opaque UUID names and 1024-byte bucket padding |
| Master password captured on mobile or via keylogger | Offline `SecretKey` is never synced; mobile devices never accept master password and only receive `daily` CMK wrapped to Secure Enclave / StrongBox |
| Local malware spoofing browser extension channel | Ephemeral RAM-only `chrome.storage.session` keys, explicit user gesture tokens, exact origin verification, no bulk-export IPC API, >3 domains/5s circuit breaker auto-locks daemon |
| AI agent leaking secrets to LLM context or Prompt Injection | `wire-pass run` scrubs raw, Base64, and URL-encoded secrets from stdout/stderr; `wire-pass proxy` enforces per-entry `allowed_hosts` allowlists; `critical` compartment is hard-blocked |
| Cloud rollback or file swapping | Manifest signed by Ed25519 with monotonic `manifest_seq`; every entry AEAD binds `vault_id \|\| compartment \|\| entry_id \|\| revision` in AAD |
