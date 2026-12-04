# Vault Sentinel

**Zero-knowledge AI password protection, leak detection, and automated rotation agent.**

Vault Sentinel detects compromised, weak, and reused passwords and automates rotating them through real web forms—while ensuring **the LLM never sees your passwords, usernames, or master passphrase**.

## Key Features

- **Blind-LLM Security Boundary**: The reasoning agent operates strictly on opaque handles (`cred_...`), masked usernames (`d***@example.com`), pinned domains, and scrubbed page metadata. Plaintext credentials are injected directly into Playwright `fill()` calls inside the trusted `SecretBroker` layer.
- **Argon2id + AES-256-GCM Encrypted Vault**: Local encrypted vault (`0o600` permissions, atomic `fsync` + replace, thread-safe `RLock`, nested `batch_write()`, and master passphrase `rekey`) with Chrome/Google Password Manager/Bitwarden/Firefox CSV import (`--shred-source` secure deletion) and pluggable adapters for **KeePassXC** and **Bitwarden**.
- **Multi-Source Leak Detection**:
  - **HIBP k-Anonymity API**: Sends only the first 5 characters of an uppercase SHA-1 hash prefix (with `Add-Padding: true`, bounded retries, and concurrent unique-prefix prefetch).
  - **Blind Hygiene Audit**: Detects reused passwords via keyed HMAC-SHA-256 fingerprints, short passwords, low Shannon entropy, predictable keyboard/sequential patterns, and stale credentials.
  - **Google Alert / Breach Email Parser**: Parses exported `.eml` / `.mbox` alerts (or optional read-only IMAP) locally, extracting affected domains while stripping recipient addresses and message bodies.
- **Anti-Phishing & Two-Phase Rotation**: Enforces HTTPS and exact/subdomain pinning on `allowed_domains`, verifies re-login (including two-step login flows) in a clean browser context before committing rotation, and preserves `password_history` / `abandoned_candidates` to prevent lockouts.
- **Human-in-the-Loop (HITL) for 2FA & CAPTCHA**: Automatically pauses and notifies the user when MFA, OTP, or CAPTCHA challenges appear—never attempts to bypass security gates.
- **Pluggable LLM Backends**:
  - **Gemini Interactions API** (`gemini-4-hydrogen`, `store=False`, stateless `thought` signature continuity)
  - **Local OpenAI-compatible** (Ollama / LM Studio / vLLM — 100% offline)
  - **Deterministic Rule Planner** (zero-API-key offline fallback & E2E verification)
- **Hardened Local-Only Web Dashboard & Background Daemon**: Loopback-bound FastAPI UI with strict `Content-Security-Policy` (`script-src 'self'`), cross-site `Origin`/`Sec-Fetch-Site` blocking, per-session `X-Sentinel-Token` auth, live rotation progress & automatic HITL prompts, write-only credential CRUD/import modals, and tamper-evident hash-chained audit logs.

## Architecture

See [SECURITY.md](SECURITY.md) for the complete cryptographic specification, trust boundary diagram, and anti-exfiltration controls.

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
python3 -m playwright install chromium

# Optional: enable Gemini Interactions API provider
pip install -e ".[gemini]"
```

## Quickstart

### 1. Initialize your encrypted vault, manage entries, & check status

```bash
vault-sentinel init --vault ~/.vault-sentinel/default.vault
vault-sentinel import-csv ~/Downloads/passwords.csv --vault ~/.vault-sentinel/default.vault --shred-source
vault-sentinel list --vault ~/.vault-sentinel/default.vault --filter compromised
vault-sentinel edit cred_0123456789ab --site "Example Portal" --vault ~/.vault-sentinel/default.vault
vault-sentinel rekey --vault ~/.vault-sentinel/default.vault
vault-sentinel status --vault ~/.vault-sentinel/default.vault
```

### 2. Scan for leaks, reuse, and breach alerts

```bash
# Run HIBP k-anonymity + blind hygiene audit (+ optional local .eml alerts folder)
vault-sentinel scan --vault ~/.vault-sentinel/default.vault --alerts-dir ~/alerts-eml/

# Parse a single exported Google Security / Password Checkup .eml file
vault-sentinel parse-alert ~/alerts-eml/alert.eml --vault ~/.vault-sentinel/default.vault
```

### 3. Rotate a compromised credential (Blind Agent)

```bash
# Offline deterministic planner (no external API needed)
vault-sentinel rotate cred_0123456789ab --vault ~/.vault-sentinel/default.vault --provider deterministic --verify-hibp

# Gemini Interactions API (requires GEMINI_API_KEY, uses store=False)
export GEMINI_API_KEY="your-key"
vault-sentinel rotate cred_0123456789ab --vault ~/.vault-sentinel/default.vault --provider gemini

# 100% local LLM via Ollama
vault-sentinel rotate cred_0123456789ab --vault ~/.vault-sentinel/default.vault --provider local --base-url http://127.0.0.1:11434/v1 --model qwen2.5:14b
```

### 4. Launch the Local-Only Dashboard & Monitoring Daemon

```bash
vault-sentinel dashboard --vault ~/.vault-sentinel/default.vault --port 8765 --provider deterministic
# Opens exclusively on http://127.0.0.1:8765/ (session token embedded via meta tag)

# Or run background scanning / generate a systemd user unit
vault-sentinel daemon --vault ~/.vault-sentinel/default.vault --interval 3600
vault-sentinel systemd-unit --interval 3600
```

### 5. Verify Audit Log Integrity

```bash
vault-sentinel verify-audit --audit-log ~/.vault-sentinel/audit.jsonl
```

## Verification & Privacy Guard

Run the repository privacy scanner and full test suite (including real headless Playwright E2E and adversarial zero-knowledge exfiltration assertions):

```bash
python3 scripts/check_no_pii.py
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
