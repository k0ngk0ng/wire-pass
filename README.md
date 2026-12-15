# wire-pass

Zero-trust, cross-platform password manager for **Windows, macOS, Linux**, major browsers (**Chrome, Edge, Firefox, Safari**), **AI Agents (CLI / Proxy / MCP)**, and **Zero-MasterPass Mobile (iOS / Android)** — synced over your own **OneDrive** (or any file-sync folder).

## Key Capabilities

- **OneDrive Sharded Zero-Conflict Sync**: Per-entry XChaCha20-Poly1305 AEAD files (`<uuid>.<hlc-rev>.enc`) with 1024-byte bucket padding, Ed25519 signed manifest with anti-rollback sequence numbers, and blind HMAC domain indexing.
- **Breaks "Master Password + Cloud File = Total Breach"**: Root key derives from `Argon2id(MasterPassword) + Offline 256-bit Secret Key (never synced to OneDrive) + optional Hardware FIDO2 factor`.
- **Three Cryptographic Compartments**:
  - `daily`: Routine websites & apps (Warm TTL, JIT single-entry decrypt, mobile-enrollable).
  - `critical`: Banking, primary email, root keys (**TTL = 0** in warm daemon, never enrolled on mobile, strictly forbidden for AI).
  - `agent`: Dev API tokens & staging credentials exposed only via the **AI Secret Broker**.
- **AI Secret Broker (`wire-pass run`, `wire-pass proxy`, `wire-pass mcp`)**:
  - Zero-exposure subprocess env injection with real-time raw/Base64/URL-encoded output redaction.
  - Domain-pinned HTTP proxy (`allowed_hosts`) blocking Prompt Injection exfiltration.
  - Out-of-band human confirmation (HITL) and revocable time-boxed session leases.
- **Cross-Platform & macOS External Fingerprint Unlock (`wire-pass-bio`)**:
  - **macOS**: Built-in Touch ID, Apple Magic Keyboard with Touch ID, **External USB FIDO2 Biometric Keys** (YubiKey Bio, Feitian BioPass, Token2 Bio via CTAP2 `hmac-secret`), **External USB-Serial Match-on-Chip modules** (R503 / R307 / ZW101 / FPM383C / AS608), and custom Ed25519 signed biometric bridges.
  - **Windows**: Windows Hello (built-in & external WBF USB fingerprint dongles) + FIDO2 HID + USB-Serial MoC.
  - **Linux**: `fprintd` + TPM2 + FIDO2 HID + USB-Serial MoC.
- **Hardened Browser Extension (Chrome / Edge / Firefox / Safari MV3)**:
  - Ephemeral RAM-only session keys (`chrome.storage.session`, zero disk keys), explicit user gesture required, strict origin binding, no bulk-export IPC API, and automatic anti-harvesting circuit breaker (>3 distinct domains in 5s locks vault immediately).
- **Zero-MasterPass, Zero-Network Mobile Clients**:
  - Phone generates an X25519 keypair inside iOS Secure Enclave / Android StrongBox; desktop authorizes ONLY `daily` compartment via QR code. Master Password is never typed on the phone.
  - Android client declares **no `INTERNET` permission** and reads OneDrive via SAF `DocumentsProvider`.
- **KeePassXC Migration**: Native KDBX 3.1 & **KDBX 4.0** (Argon2d/Argon2id + AES-256-CBC/ChaCha20 + HMAC-SHA256 blocks + Keyfile) importer (`wire-pass import-kdbx` & Desktop Import tab).
- **OpenSSH Agent & Concealed Clipboard**: Native `SSH_AUTH_SOCK` Ed25519 agent (`wire-passd --ssh-agent-socket ...`) with HITL signing confirmation and audit trail; concealed clipboard copy with automatic 20-second clear.

## Quick Start

```bash
cargo build --workspace
npm install
npm run lint
npm run build:ext
npm run build:desktop
npm run test:e2e
```

### Initialize a OneDrive-Synced Vault

```bash
export WP_MASTER="your-strong-master-passphrase"
cargo run -p wire-pass-cli -- init \
  --vault "$HOME/OneDrive/wire-pass-vault" \
  --device "$(hostname)" \
  --master-password-env WP_MASTER \
  --secret-key-out "$HOME/.config/wire-pass/local-secret.key" \
  --emergency-kit-out "$HOME/.config/wire-pass/emergency-kit.json"
```

### Run the Security Daemon, External Fingerprint Unlock & AI Secret Broker

```bash
cargo run -p wire-pass-daemon -- \
  --vault "$HOME/OneDrive/wire-pass-vault" \
  --ssh-agent-socket "$HOME/.local/share/wire-pass/ssh-agent.sock"

wire-pass bio list
wire-pass bio enroll --vault "$HOME/OneDrive/wire-pass-vault" --slot-id ext-bio --label "External Fingerprint" --provider fido2-hid --device-path "<hid-path>" --device-secret-file "$HOME/.config/wire-pass/bio.key" --secret-key-file "$HOME/.config/wire-pass/local-secret.key" --master-password-env WP_MASTER
wire-pass bio unlock --vault "$HOME/OneDrive/wire-pass-vault" --slot-id ext-bio --provider fido2-hid --device-path "<hid-path>" --device-secret-file "$HOME/.config/wire-pass/bio.key"
wire-pass import-kdbx --vault "$HOME/OneDrive/wire-pass-vault" --kdbx "$HOME/OneDrive/passwords.kdbx" --secret-key-file "$HOME/.config/wire-pass/local-secret.key" --vault-password-env WP_MASTER --kdbx-password-env KDBX_PASS
wire-pass install-nmh --browser chrome --extension-id "<extension-id>" --auto
wire-pass genpass --passphrase --words 6
wire-pass run --env DB_PASS=vault://agent/staging-db -- psql "postgres://app:$DB_PASS@staging/db"
wire-pass proxy --handle vault://agent/github-api --method GET --url https://api.github.com/user
wire-pass mcp
```

## Documentation

- [Architecture & Threat Model](docs/ARCHITECTURE.md)
- [macOS External Fingerprint Guide](docs/MACOS-EXTERNAL-FINGERPRINT.md)
