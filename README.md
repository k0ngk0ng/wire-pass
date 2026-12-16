# WirePass (`wire-pass`)

Cross-platform, zero-trust password manager built on the **100% standard KeePass `.kdbx` (KDBX 4.0 / 3.1) format** — fully bidirectionally interoperable with **KeePassXC**, synced over your own **OneDrive**, with **AI CLI + `SKILL.md` (zero MCP)**, **1-click GUI installers** for browsers & CLI, **macOS Touch ID & external USB fingerprint Quick Unlock**, and **zero-network open-source iOS & Android apps**.

## Key Capabilities

- **100% Standard KeePass `.kdbx` Format (NO Custom Vault Format)**:
  - Reads KDBX 3.1 & KDBX 4.0, writes standard KDBX 4.0 (`AES-256-CBC` / `ChaCha20`, `Argon2id` / `Argon2d`, 1 MiB `HMAC-SHA256` integrity blocks, `ChaCha20` inner random stream, full nested groups, Entry History, Recycle Bin, TOTP, custom attributes).
  - Supports standard KeePassXC `.keyx` v2 XML keyfiles (kept locally off OneDrive as the 1Password Secret Key equivalent so OneDrive + Master Password alone cannot decrypt your database).
  - Atomic save (temp file + `sync_all` + `.old.kdbx` backup + atomic rename) and automatic **3-way UUID/timestamp merge** for conflict-free OneDrive sync.
- **Authoritative Security (Modeled Directly on KeePassXC)**:
  - Global zero-on-free allocator (`ZeroingSystemAlloc`), `mlock`, `PT_DENY_ATTACH` / `PR_SET_DUMPABLE=0` / `RLIMIT_CORE=0`.
  - Anti-screen-capture window protection (`NSWindowSharingNone` on macOS, `WDA_EXCLUDEFROMCAPTURE` on Windows).
  - KeePassXC-style **Quick Unlock**: encrypted `CompositeKey` in RAM only (never written to disk), sealed behind macOS Touch ID, external USB FIDO2 biometric keys (`hmac-secret`), USB-Serial Match-on-Chip modules, Windows Hello, or Linux `fprintd`.
  - Concealed + SHA-256 hash-verified clipboard auto-clear (`org.nspasteboard.ConcealedType` / Windows Clipboard History exclusion; clears immediately on lock and only if clipboard hash still matches).
  - Native OS-wide idle auto-lock (`IOHIDSystem HIDIdleTime` on macOS) + screen lock / sleep auto-lock.
- **`wirepass` CLI + `SKILL.md` for AI Agents (Zero MCP)**:
  - The desktop app ships a dual-mode binary with the full `wirepass` CLI built in — install to `PATH` and install `skills/wirepass/SKILL.md` with **1 click in Settings → CLI 与 Skill**.
  - `wirepass list --ai-only` exposes metadata & `wp://Group/Title` references only (zero plaintext).
  - `wirepass run` injects secrets into child process env vars with real-time raw/Base64/URL-encoded stdout/stderr redaction.
  - `wirepass proxy` injects credentials directly into outbound HTTP requests pinned to `allowed_hosts`.
- **1-Click GUI Browser Integration (Chrome / Edge / Firefox / Brave / Vivaldi / Chromium)**:
  - Toggle switches in **Settings → 浏览器** (and the 2-step setup wizard) automatically write/remove Native Messaging Host manifests (and Windows Registry keys) — zero terminal commands required.
  - Ephemeral RAM-only extension keys, strict exact-origin binding, explicit user gesture requirement, and anti-harvesting circuit breaker (>3 distinct domains in 5s locks immediately).
- **Zero-Network Open-Source Mobile Clients (iOS & Android)**:
  - Directly open & decrypt your OneDrive `.kdbx` (+ optional local `.keyx`) via Rust FFI (`wire-pass-ffi`), with Secure Enclave / StrongBox Quick Unlock and **zero `INTERNET` permission** in Android.

## Quick Start

```bash
cargo build --workspace
npm install
npm run lint
npm run build:ext
npm run build:desktop
npm run test:e2e
```

### CLI Usage

```bash
wirepass init --db "$HOME/OneDrive/WirePass.kdbx" --keyfile "$HOME/.config/wire-pass/local.keyx" --generate-keyfile
wirepass status
wirepass unlock --db "$HOME/OneDrive/WirePass.kdbx" --keyfile "$HOME/.config/wire-pass/local.keyx"
wirepass list --ai-only
wirepass run --env OPENAI_API_KEY="wp://AI 凭证/OpenAI" -- curl https://api.openai.com/v1/models
wirepass proxy --entry "wp://AI 凭证/OpenAI" --method GET --url https://api.openai.com/v1/models
wirepass totp "wp://日常网站/GitHub"
wirepass merge
wirepass skill
```

## Documentation

- [AI Agent Skill (`skills/wirepass/SKILL.md`)](skills/wirepass/SKILL.md)
- [Architecture & Threat Model](docs/ARCHITECTURE.md)
- [macOS External Fingerprint Guide](docs/MACOS-EXTERNAL-FINGERPRINT.md)
