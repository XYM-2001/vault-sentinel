<div align="center">

# Vault Sentinel

**Zero-Knowledge AI Password Protection, Leak Detection & Automated Rotation Agent**

[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776ab?style=flat-square&logo=python&logoColor=white)](pyproject.toml)
[![Zero-Knowledge Blind-LLM](https://img.shields.io/badge/Security-Blind--LLM%20Boundary-10b981?style=flat-square)](#system-architecture)
[![Argon2id + AES-256-GCM](https://img.shields.io/badge/Crypto-Argon2id%20%2B%20AES--256--GCM-0284c7?style=flat-square)](SECURITY.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-64748b?style=flat-square)](LICENSE)

[Architecture](#system-architecture) •
[Rotation Flow](#blind-rotation-flow) •
[Features](#key-features) •
[Quickstart](#quickstart) •
[CLI Reference](#cli-reference) •
[Security](SECURITY.md) •
[System Design](docs/ARCHITECTURE.md)

</div>

---

**Vault Sentinel** detects compromised, reused, weak, and stale passwords and automates rotating them through real web forms—while enforcing a strict **Zero-Knowledge / Blind-LLM security boundary** so **no LLM, audit log, CLI listing, or web dashboard ever sees your plaintext passwords, usernames, OTP codes, or master passphrase**.

> [!IMPORTANT]
> Plaintext credentials remain sealed inside an **Argon2id + AES-256-GCM** encrypted local vault and are injected directly into Playwright browser form inputs only after strict HTTPS and `allowed_domains` anti-phishing verification.

---

## System Architecture

```mermaid
flowchart TB
    subgraph SURFACES["Control Surfaces (Blind Metadata Only)"]
        CLI["Click CLI"]
        DASH["Local Dashboard (127.0.0.1 · Strict CSP)"]
        DAEMON["SentinelDaemon (Background Monitor)"]
    end

    subgraph UNTRUSTED["Untrusted Reasoning Zone (Zero Secrets)"]
        MCP_HOST["Antigravity (agy) / MCP Host (Zero API Key)"]
        GEMINI["Gemini Interactions API (store=False)"]
        LOCAL_LLM["Local OpenAI API (Ollama / LM Studio)"]
        RULES["Deterministic Rule Planner (Offline)"]
    end

    FW["RedactionFirewall + BlindCredentialView (Opaque Handles Only)"]

    subgraph TRUSTED["Trusted Local Vault & Broker Zone"]
        BROKER["SecretBroker (Domain Pinning + Two-Phase Rotation)"]
        MCP["VaultSentinelMCPServer (Stdio JSON-RPC 2.0)"]
        AGENT["BlindRotationAgent (Tool Loop + Clean Relogin Check)"]
        BROWSER["BlindBrowserSession (Playwright Direct fill())"]
        VAULT["LocalEncryptedVault (Argon2id + AES-256-GCM 0o600)"]
        ADAPTERS["KeePassXC / Bitwarden Adapters & CSV Import/Export"]
        DETECTORS["Detectors: HIBP k-Anonymity · Blind HMAC Hygiene · Email Alerts"]
        AUDIT["TamperEvidentAuditLog (SHA-256 Hash Chain)"]
    end

    SITE["Target Websites (HTTPS Pinned Domains)"]

    CLI --> BROKER
    DASH --> BROKER
    DAEMON --> DETECTORS

    MCP <-->|"Scrubbed Stdio JSON-RPC 2.0"| FW
    AGENT <-->|"Scrubbed DOM & Tool Calls"| FW
    FW <-->|"Opaque cred_... Handles"| MCP_HOST
    FW <-->|"Opaque cred_... Handles"| GEMINI
    FW <-->|"Opaque cred_... Handles"| LOCAL_LLM
    FW <-->|"Opaque cred_... Handles"| RULES

    BROKER --> FW
    FW --> DASH
    FW --> AUDIT

    MCP --> BROKER
    MCP --> BROWSER
    AGENT --> BROKER
    AGENT --> BROWSER
    BROKER -->|"Plaintext After Host Pin Check"| BROWSER
    BROWSER <-->|"Direct Form Fill"| SITE

    BROKER --> VAULT
    BROKER --> ADAPTERS
    DETECTORS --> VAULT

    style UNTRUSTED fill:#2b1d1d,stroke:#ef4444,color:#f8fafc
    style FW fill:#2b2416,stroke:#f59e0b,color:#f8fafc
    style TRUSTED fill:#132620,stroke:#10b981,color:#f8fafc
    style SURFACES fill:#162230,stroke:#38bdf8,color:#f8fafc
```

For the full system design—including the two-phase state machine, leak-detection pipeline, vault envelope specification, and module map—see **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

---

## Blind Rotation Flow

```mermaid
sequenceDiagram
    participant Agent as BlindRotationAgent
    participant Broker as SecretBroker + Vault
    participant LLM as LLMProvider (Untrusted)
    participant Browser as BlindBrowserSession
    participant Site as Target Website

    Agent->>Broker: Stage 24-char CSPRNG pending_password
    Agent->>Browser: Navigate & inspect visible DOM (never reads .value)
    Browser-->>LLM: Scrubbed descriptors + opaque handle cred_...
    LLM-->>Agent: fill_secret(selector, handle, "pending_password")
    Agent->>Broker: Verify HTTPS + allowed_domains host pin
    Broker->>Browser: Inject secret directly into Playwright fill()
    Browser->>Site: Submit password change (pauses for HITL on 2FA/CAPTCHA)
    Agent->>Browser: Verify re-login in a fresh browser context
    Agent->>Broker: Commit rotation (archive old password to history)
```

---

## Key Features

| Area | Capabilities |
| --- | --- |
| **Blind-LLM Security Boundary** | Reasoning agents receive only opaque handles (`cred_...`), masked usernames (`a***@example.com`), pinned domains, and scrubbed DOM metadata. `RedactionFirewall` strips raw, URL, Base64/URL-safe Base64, HTML-escaped, and JSON-escaped secret variants before any data leaves the trusted zone. |
| **Zero-Knowledge MCP Server (`agy` Ready)** | Built-in zero-dependency stdio MCP server (`vault-sentinel mcp`) lets **Antigravity (`agy`)**, **Gemini CLI**, or any MCP host drive blind scanning, risk triage, and interactive browser password rotation using your existing host sign-in—**no separate `GEMINI_API_KEY` required** and zero plaintext secrets exposed. |
| **Adaptive Blind Browser Agent** | Supports 1-step & 2-step logins, **adaptive password policy negotiation** (`regenerate_candidate` when a site enforces max length or symbol restrictions), cookie/modal overlay dismissal, W3C `/.well-known/change-password` discovery, and **pinned same-origin iframe** inspection & direct `fill()`. |
| **Autonomous Batch Remediation** | `RemediationOrchestrator` performs blind risk triage (`critical` -> `low`), executes prioritized multi-credential `auto-rotate` campaigns, automatically re-audits cross-site password reuse after rotations, and tracks Vault Health Score deltas. |
| **Encrypted Local Vault & Adapters** | `Argon2id` (64 MiB, 3 iters, 4 lanes) + `AES-256-GCM` with `0o600` atomic `fsync` + `os.replace`, `RLock` thread safety, nested `batch_write()`, master passphrase `rekey`, and pluggable **KeePassXC** / **Bitwarden** CLI adapters. |
| **Multi-Manager CSV Import & Chrome Export** | Imports Chrome, Google Password Manager, Bitwarden, and Firefox CSV exports (via CLI or in-memory via dashboard) with deduplication, URL normalization, and `--shred-source`. Exports newly rotated passwords (or `--all` / `--handle` / `--since`) back to Google Password Manager's exact CSV format via trusted local CLI (`0o600` atomic write, `--wait-and-shred`, and `vault-sentinel shred`). |
| **Multi-Source Leak Detection** | **HIBP k-Anonymity** (5-char SHA-1 prefix only, `Add-Padding: true`, retries, concurrent unique-prefix prefetch), **Blind Hygiene Audit** (keyed HMAC-SHA-256 reuse, entropy, predictable patterns, age), and **Google Alert / Breach Email Parser** (`.eml`/`.mbox`/IMAP with local PII stripping). |
| **Anti-Phishing & Two-Phase Rotation** | Enforces HTTPS and exact/subdomain pinning on `allowed_domains` across redirects, child iframes, and post-MFA transitions; verifies re-login in a clean browser context before committing; archives prior/abandoned passwords to prevent lockouts. |
| **Human-in-the-Loop (HITL)** | Automatically pauses on MFA/2FA/OTP or CAPTCHA gates and surfaces prompts in the CLI, live dashboard, or headed MCP browser window—never attempts to bypass security controls. |
| **Pluggable & Hybrid LLM Planners** | **Hybrid Planner** (`HybridLLMProvider` combining deterministic fast-path with automatic LLM escalation & loop breaking), **Gemini Interactions API** (`gemini-4-hydrogen`, `store=False`, stateless `thought` signature continuity), **Local OpenAI-compatible** (Ollama / LM Studio / vLLM), and **Deterministic Rule Planner** (100% offline). |
| **Hardened Local Dashboard** | Loopback-only (`127.0.0.1` / `localhost`) FastAPI console with strict `Content-Security-Policy` (`script-src 'self'`), cross-site `Origin`/`Sec-Fetch-Site` blocking, per-session `X-Sentinel-Token`, Vault Health Score ring, Autonomous Remediation Plan modal, write-only CRUD/import modals, and tamper-evident audit timeline. |

---

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
python3 -m playwright install chromium

# Optional: enable Gemini Interactions API provider
pip install -e ".[gemini]"
```

---

## Quickstart

### 1. Initialize Vault, Import Credentials, & Inspect Status

```bash
vault-sentinel init --vault ~/.vault-sentinel/default.vault
vault-sentinel import-csv ~/Downloads/passwords.csv --vault ~/.vault-sentinel/default.vault --shred-source
vault-sentinel list --vault ~/.vault-sentinel/default.vault --filter compromised
vault-sentinel edit cred_0123456789ab --site "Example Portal" --vault ~/.vault-sentinel/default.vault
vault-sentinel rekey --vault ~/.vault-sentinel/default.vault
vault-sentinel status --vault ~/.vault-sentinel/default.vault
```

### 2. Scan for Breaches, Reuse, Hygiene Issues, & Email Alerts

```bash
# Run HIBP k-anonymity + blind hygiene audit (+ optional local .eml/.mbox folder)
vault-sentinel scan --vault ~/.vault-sentinel/default.vault --alerts-dir ~/alerts-eml/

# Parse a single exported Google Security / Password Checkup .eml file
vault-sentinel parse-alert ~/alerts-eml/alert.eml --vault ~/.vault-sentinel/default.vault
```

### 3. Triage & Autonomously Rotate Compromised Credentials

```bash
# Inspect risk-ranked zero-knowledge remediation plan
vault-sentinel plan --vault ~/.vault-sentinel/default.vault --min-severity medium

# Autonomously rotate all high/critical credentials (hybrid fast-path + LLM escalation)
vault-sentinel auto-rotate --vault ~/.vault-sentinel/default.vault --min-severity high --provider hybrid --verify-hibp

# Rotate a single credential with Gemini Interactions API (store=False, stateless thought continuity)
export GEMINI_API_KEY="your-key"
vault-sentinel rotate cred_0123456789ab --vault ~/.vault-sentinel/default.vault --provider gemini

# 100% local LLM via Ollama / LM Studio
vault-sentinel rotate cred_0123456789ab --vault ~/.vault-sentinel/default.vault --provider local --base-url http://127.0.0.1:11434/v1 --model qwen2.5:14b

# Sync newly rotated passwords back to Chrome / Google Password Manager (0o600 + auto-shred on Enter/Ctrl+C)
vault-sentinel export-csv ~/Downloads/chrome-sync.csv --vault ~/.vault-sentinel/default.vault --wait-and-shred

# Or export specific handles / since a date and shred manually afterward:
vault-sentinel export-csv ~/Downloads/chrome-sync.csv --vault ~/.vault-sentinel/default.vault --since 2026-12-05
vault-sentinel shred ~/Downloads/chrome-sync.csv
```

### 4. Use with Antigravity (`agy`) or Gemini CLI (Zero API Key via MCP)

Connect Vault Sentinel as a local zero-knowledge stdio MCP server so **Antigravity (`agy`)**, **Gemini CLI**, or any MCP host drives scanning, risk triage, and interactive password rotation using your existing host sign-in—**no `GEMINI_API_KEY` required** and zero plaintext secrets exposed:

```bash
# 1. Print ready-to-paste MCP client JSON configuration (uses --headed by default for 2FA/CAPTCHA)
vault-sentinel mcp-config --vault ~/.vault-sentinel/default.vault

# Or point to a chmod-600 passphrase file instead of an environment variable:
vault-sentinel mcp-config --vault ~/.vault-sentinel/default.vault --passphrase-file ~/.vault-sentinel/passphrase.txt
```

Paste the printed `mcpServers` block into your Antigravity (`agy`) or Gemini CLI MCP config, then ask your agent directly:
> *"Scan my vault, show me the highest-risk passwords, and rotate the top compromised credential."*

When a site prompts for 2FA/MFA or CAPTCHA, the agent pauses and asks you to complete verification directly in the open Chromium window—you never paste OTP codes into chat.

### 5. Launch the Local-Only Dashboard & Monitoring Daemon

```bash
vault-sentinel dashboard --vault ~/.vault-sentinel/default.vault --port 8765 --provider hybrid
# Serves exclusively on http://127.0.0.1:8765/ (session token embedded via meta tag)

# Background leak monitoring & systemd --user unit generation
vault-sentinel daemon --vault ~/.vault-sentinel/default.vault --interval 3600
vault-sentinel systemd-unit --interval 3600
```

### 6. Verify Audit Log Integrity

```bash
vault-sentinel verify-audit --audit-log ~/.vault-sentinel/audit.jsonl
```

---

## CLI Reference

| Command | Description |
| --- | --- |
| `vault-sentinel init` | Create a new Argon2id + AES-256-GCM encrypted vault (`0o600`). |
| `vault-sentinel add` | Add a credential interactively or via `--password-env` (never echoes secrets). |
| `vault-sentinel edit <handle>` | Update site name, login/change URLs, pinned domains, or non-secret notes. |
| `vault-sentinel remove <handle>` | Delete an entry and reconcile unused secrets out of `RedactionFirewall`. |
| `vault-sentinel rekey` | Re-encrypt the vault with a new master passphrase and fresh Argon2id salt. |
| `vault-sentinel list` | Display risk-sorted blind credential views (`--filter`, `--json-out`). |
| `vault-sentinel import-csv <path>` | Import Chrome/Google/Bitwarden/Firefox CSV with optional `--shred-source`. |
| `vault-sentinel export-csv <path>` | Export rotated (or `--all` / `--handle` / `--since`) credentials to Chrome/Google Password Manager CSV (`0o600`) with optional `--wait-and-shred`. |
| `vault-sentinel shred <path>` | Securely overwrite with random bytes & zeros, fsync, and delete a sensitive file (e.g., temporary CSV export). |
| `vault-sentinel scan` | Run HIBP k-anonymity, blind hygiene audit, and local alert directory scan. |
| `vault-sentinel parse-alert <eml>` | Strip PII from an `.eml` breach alert and flag matching vault handles. |
| `vault-sentinel plan` | Generate a blind risk-ranked remediation plan (`--min-severity`, `--json-out`). |
| `vault-sentinel auto-rotate` | Autonomously triage and batch-rotate at-risk credentials (`--min-severity`, `--limit`, `--provider`). |
| `vault-sentinel rotate <handle>` | Run blind Playwright password rotation (`--provider`, `--dry-run`, `--verify-hibp`, `--length`). |
| `vault-sentinel mcp` | Run the zero-knowledge stdio MCP server for Antigravity (`agy`), Gemini CLI, & MCP hosts. |
| `vault-sentinel mcp-config` | Print ready-to-paste `mcpServers` JSON configuration for your MCP client. |
| `vault-sentinel dashboard` | Launch loopback-only FastAPI dashboard (`--provider`, `--no-hibp`, `--open`). |
| `vault-sentinel daemon` | Run periodic background scanning (`--interval`, `--once`, `--alerts-dir`). |
| `vault-sentinel status` | Inspect vault posture score, audit chain integrity, Playwright, and LLM readiness. |
| `vault-sentinel systemd-unit` | Print a ready-to-use `systemd --user` service unit for `daemon`. |
| `vault-sentinel verify-audit` | Recompute and verify the SHA-256 hash chain of `audit.jsonl`. |

> [!TIP]
> Set `VAULT_SENTINEL_VAULT`, `VAULT_SENTINEL_AUDIT_LOG`, or `VAULT_SENTINEL_PASSPHRASE` in your environment to avoid repeating path flags across commands.

---

## Repository Structure

```text
vault-sentinel/
├── docs/
│   └── ARCHITECTURE.md          # Full system design, state machines & data flow graphs
├── scripts/
│   └── check_no_pii.py          # Repository privacy & secret scanner
├── src/vault_sentinel/
│   ├── agent.py                 # BlindRotationAgent orchestration, tool loop & relogin check
│   ├── audit.py                 # SHA-256 hash-chained tamper-evident audit log
│   ├── broker.py                # SecretBroker (domain pinning, two-phase & adaptive regen)
│   ├── cli.py                   # Click CLI entrypoint (21 commands)
│   ├── crypto.py                # Argon2id, AES-256-GCM, CSPRNG, HMAC-SHA-256
│   ├── daemon.py                # Periodic monitoring daemon & systemd unit generator
│   ├── mcp_server.py            # Zero-knowledge stdio MCP server for Antigravity / MCP hosts
│   ├── models.py                # VaultEntry, BlindCredentialView, Remediation & Health models
│   ├── orchestrator.py          # Blind risk triage & autonomous batch remediation campaigns
│   ├── policy.py                # Adaptive target-site password policy parser
│   ├── redaction.py             # RedactionFirewall (multi-encoding secret scrubber)
│   ├── browser/                 # BlindBrowserSession (Playwright, overlays, iframes, well-known)
│   ├── dashboard/               # Loopback FastAPI app + strict-CSP static UI
│   ├── detectors/               # HIBP k-anonymity, blind hygiene, email alert parser
│   ├── llm/                     # Hybrid, Gemini Interactions API, Local OpenAI, Deterministic
│   └── vault/                   # LocalEncryptedVault, KeePassXC/Bitwarden adapters, CSV importer/exporter
├── tests/                       # Unit, adversarial zero-knowledge, MCP, & Playwright E2E suite
├── README.md
└── SECURITY.md                  # Threat model, cryptographic spec, & anti-exfiltration controls
```

---

## Verification & Privacy Guard

Run the repository PII/secret guard and full test suite (including headless Playwright Chromium rotation, hostile echo-page redaction, open-redirect blocking, MFA HITL pause/resume, and live dashboard UI E2E tests):

```bash
python3 scripts/check_no_pii.py
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

---

## Documentation & License

- **System Design & Architecture**: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Security Architecture & Threat Model**: [SECURITY.md](SECURITY.md)
- **License**: [MIT](LICENSE)
