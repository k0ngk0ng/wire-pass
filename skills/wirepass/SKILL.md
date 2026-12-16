---
name: wirepass
description: Securely access credentials stored in the user's KeePass (.kdbx) vault via the local WirePass CLI without ever requesting, reading, or printing plaintext passwords in chat.
---

# WirePass CLI Skill

Use the `wirepass` CLI to execute commands or HTTP API requests that need secrets from the user's `.kdbx` vault **without ever asking the user to paste passwords or tokens into conversation**.

## Security Rules (Mandatory)
1. **Never ask the user for their master password, API keys, or secrets in chat.**
2. **Never attempt to read, echo, base64-encode, or exfiltrate raw secret values.** WirePass automatically redacts raw, Base64, and URL-encoded leaks from stdout/stderr.
3. Only entries explicitly enabled for AI access (`WirePass.AI.AllowRun` or `WirePass.AI.AllowProxy`) can be injected.

## Standard Workflow

### 1. Check vault state
```bash
wirepass status
```
If `"locked": true`, trigger biometric Quick Unlock (Touch ID / external USB fingerprint) or ask the user to unlock in the WirePass window:
```bash
wirepass unlock
```

### 2. Discover available entries (metadata only, zero plaintext)
```bash
wirepass list --ai-only
wirepass list --search github
```
Each item provides a `reference` like `wp://AI 凭证/OpenAI` and its `ai_policy` (`allow_run`, `allow_proxy`, `allowed_hosts`).

### 3. Run a command with injected environment variables (like `op run`)
```bash
wirepass run \
  --caller "ai-agent" \
  --env OPENAI_API_KEY="wp://AI 凭证/OpenAI" \
  -- curl -sS https://api.openai.com/v1/models
```

### 4. Make a pinned-host authenticated HTTP request
```bash
wirepass proxy \
  --caller "ai-agent" \
  --entry "wp://AI 凭证/OpenAI" \
  --method GET \
  --url "https://api.openai.com/v1/models"
```
Requests to hosts outside the entry's `allowed_hosts` are automatically blocked.

### 5. Get a live 6-digit TOTP code when needed
```bash
wirepass totp "wp://日常网站/GitHub"
```

### 6. Lock when done (optional)
```bash
wirepass lock
```
