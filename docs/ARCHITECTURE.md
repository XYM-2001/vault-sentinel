# Vault Sentinel — System Design & Architecture

**[Back to README](../README.md)** • **[Security & Threat Model](../SECURITY.md)**

> [!IMPORTANT]
> **Core Security Invariant:** Neither cloud LLMs, local LLMs, audit logs, CLI list views, nor the local web dashboard ever receive plaintext passwords, unmasked usernames, one-time MFA codes, or the master passphrase.

This document covers Vault Sentinel's trust boundaries, rotation sequence, state machine, leak-detection pipeline, storage format, local dashboard security, and module map. For the formal threat model and cryptographic parameters, see **[SECURITY.md](../SECURITY.md)**.

---

## Table of Contents

1. [System Architecture & Trust Boundaries](#1-system-architecture--trust-boundaries)
2. [Blind Password Rotation Workflow](#2-blind-password-rotation-workflow)
3. [Two-Phase Rotation State Machine](#3-two-phase-rotation-state-machine)
4. [Multi-Source Leak Detection Pipeline](#4-multi-source-leak-detection-pipeline)
5. [Encrypted Vault & Hash-Chained Audit Storage](#5-encrypted-vault--hash-chained-audit-storage)
6. [Hardened Local Dashboard & HITL Architecture](#6-hardened-local-dashboard--hitl-architecture)
7. [Module & Trust Zone Map](#7-module--trust-zone-map)

---

## 1. System Architecture & Trust Boundaries

Vault Sentinel separates execution into a **Trusted Local Vault & Broker Zone** (in-process Python holding decrypted secrets in memory) and an **Untrusted Reasoning & Presentation Zone** (AI planners, dashboard UI, CLI views, and audit logs that only ever observe opaque handles and scrubbed metadata).

```mermaid
flowchart TB
    subgraph SURFACES["User Control Surfaces (Blind Metadata Only)"]
        CLI["Click CLI — vault-sentinel"]
        UI["Local Web Dashboard — 127.0.0.1 Only"]
        DAEMON["SentinelDaemon — Periodic Monitor"]
    end

    subgraph UNTRUSTED["Untrusted Reasoning Zone (Zero Plaintext Access)"]
        MCP_HOST["Antigravity (agy) / MCP Host — Zero API Key"]
        GEMINI["GeminiProvider — Interactions API store=False"]
        LOCAL_LLM["OpenAICompatibleProvider — Ollama / LM Studio / vLLM"]
        RULES["DeterministicRuleProvider — Offline State Machine"]
    end

    subgraph FIREWALL["Zero-Knowledge Security Boundary"]
        REDACT["RedactionFirewall — Raw, URL, Base64, HTML, JSON Scrubbing"]
        BLIND_VIEW["BlindCredentialView — Opaque Handles & Masked Usernames"]
    end

    subgraph TRUSTED["Trusted Local Vault & Broker Zone (In-Process Python)"]
        BROKER["SecretBroker — Domain Pinning & Two-Phase Orchestration"]
        MCP["VaultSentinelMCPServer — Stdio JSON-RPC 2.0 (30 Blind Tools)"]
        AGENT["BlindRotationAgent — Tool Loop & Relogin Verification"]
        BROWSER["BlindBrowserSession — Playwright Chromium Direct fill()"]

        subgraph STORAGE["Encrypted Storage & Audit"]
            VAULT["LocalEncryptedVault — Argon2id + AES-256-GCM 0o600"]
            ADAPTERS["External Adapters — KeePassXC & Bitwarden CLI"]
            CSV_SYNC["ChromeCSVImporter & ChromeCSVExporter — CSV Sync + Shred"]
            AUDIT["TamperEvidentAuditLog — SHA-256 Hash Chain"]
        end

        subgraph DETECTORS["Local & K-Anonymity Detectors"]
            HIBP["HIBPKAnonymityDetector — 5-Char SHA-1 Prefix Only"]
            HYGIENE["PasswordHygieneAuditor — Sealed HMAC-SHA-256"]
            ALERTS["GoogleAlertEmailParser — Local .eml / .mbox / IMAP"]
        end
    end

    subgraph EXTERNAL["External Systems"]
        SITE["Target Websites — HTTPS Pinned Domains"]
        HIBP_API["HIBP Range API — api.pwnedpasswords.com"]
    end

    CLI --> BROKER
    UI --> BROKER
    DAEMON --> BROKER

    MCP <-->|"Scrubbed Stdio JSON-RPC 2.0"| REDACT
    AGENT <-->|"Sanitized DOM Metadata & Tool Calls"| REDACT
    REDACT <-->|"Opaque Handles Only"| MCP_HOST
    REDACT <-->|"Opaque Handles Only"| GEMINI
    REDACT <-->|"Opaque Handles Only"| LOCAL_LLM
    REDACT <-->|"Opaque Handles Only"| RULES

    BROKER --> BLIND_VIEW --> REDACT
    REDACT --> UI
    REDACT --> CLI
    REDACT --> AUDIT

    MCP --> BROKER
    MCP --> BROWSER
    AGENT --> BROKER
    AGENT --> BROWSER
    BROKER -->|"Plaintext After Host Pin Check"| BROWSER
    BROWSER <-->|"Direct Form fill() & Navigation"| SITE

    BROKER --> VAULT
    BROKER --> ADAPTERS
    CSV_SYNC --> VAULT
    DAEMON --> HIBP
    DAEMON --> HYGIENE
    DAEMON --> ALERTS
    HIBP -->|"5-Char Prefix + Add-Padding"| HIBP_API
    HIBP --> VAULT
    HYGIENE --> VAULT
    ALERTS --> VAULT

    style UNTRUSTED fill:#2b1d1d,stroke:#ef4444,color:#f8fafc
    style FIREWALL fill:#2b2416,stroke:#f59e0b,color:#f8fafc
    style TRUSTED fill:#132620,stroke:#10b981,color:#f8fafc
    style SURFACES fill:#162230,stroke:#38bdf8,color:#f8fafc
    style EXTERNAL fill:#1e2430,stroke:#64748b,color:#f8fafc
```

### Boundary Guarantees

| Crossing | Permitted Data | Strictly Blocked |
| --- | --- | --- |
| **Trusted → LLM Providers** | Opaque handle (`cred_...`), masked user (`a***@example.com`), pinned domains, visible DOM descriptors (`has_value: bool`), `thought` signatures | Plaintext passwords, usernames, OTP codes, `.value` attributes, raw emails |
| **Trusted → Dashboard / CLI** | `BlindCredentialView`, `ScanReport`, health score, active rotation stage, scrubbed audit entries | Any registered secret or encoded variant (URL, Base64, HTML, JSON) |
| **Trusted → HIBP API** | 5-character uppercase SHA-1 prefix + `Add-Padding: true` header | Full SHA-1 hash, plaintext password, usernames, site URLs |
| **Trusted → Target Website** | Plaintext credential injected directly into Playwright `locator.fill()` only when scheme + host satisfy `allowed_domains` | Injection on non-HTTPS remote hosts or open-redirected domains |
| **Trusted Local CLI → Export CSV** | `vault-sentinel export-csv` writes rotated credentials atomically (`0o600`) to a local file, zeroes keys before `--wait-and-shred`, and logs blind metadata only | Plaintext export over MCP, web dashboard HTTP APIs, CLI stdout, or `audit.jsonl` |

---

## 2. Blind Password Rotation Workflow

During rotation, the LLM acts strictly as a **blind UI navigator**: it chooses *which* selector to interact with and *which slot* (`username`, `current_password`, `pending_password`) to inject, while `SecretBroker` and `BlindBrowserSession` resolve and fill secrets inside trusted memory.

```mermaid
sequenceDiagram
    autonumber
    actor User as "User / Dashboard"
    participant Agent as "BlindRotationAgent"
    participant Broker as "SecretBroker"
    participant Vault as "LocalEncryptedVault"
    participant Browser as "BlindBrowserSession"
    participant FW as "RedactionFirewall"
    participant LLM as "LLMProvider (Untrusted)"
    participant Site as "Target Website"

    User->>Agent: rotate_credential(handle)
    Agent->>Broker: assert_url_allowed + prepare_rotation(handle)
    Broker->>Vault: stage pending_password (CSPRNG 24+ chars)
    Agent->>Browser: navigate(login_url, handle)
    Browser->>Site: GET login_url (verify post-redirect host pin)
    Browser->>FW: scrub_obj(visible DOM metadata, never .value)
    FW-->>Agent: sanitized page snapshot

    loop Blind Planning Loop (up to max_steps)
        Agent->>LLM: next_action(sanitized messages, BLIND_TOOLS)
        LLM-->>Agent: ToolCall fill_secret(selector, handle, slot)
        Agent->>Browser: fill_secret(selector, handle, slot)
        Browser->>Broker: resolve_secret_for_browser(handle, slot, page.url)
        Note over Broker: Enforces HTTPS + exact/subdomain host pinning
        Broker-->>Browser: plaintext secret (in-process only)
        Browser->>Site: locator(selector).fill(secret)
        Browser-->>Agent: scrubbed result filled=true
    end

    opt MFA / 2FA or CAPTCHA Detected
        Agent->>User: HitlPrompt via Dashboard fast-poll or CLI
        User-->>Browser: approve or direct otp:XXXXXX (registered in Firewall)
        Browser->>Site: fill OTP directly + verify post-MFA host pin
    end

    LLM-->>Agent: complete_rotation(success=true)

    rect rgb(22, 42, 36)
        Note over Agent,Site: Fresh-Context Re-Login Verification (1-Step and 2-Step Login)
        Agent->>Browser: new_clean_page() and login with username + pending_password
        Browser->>Site: POST login credentials
        Site-->>Browser: Authenticated session confirmed
    end

    alt Verification Succeeded
        Agent->>Broker: commit_rotation(handle)
        Broker->>Vault: promote pending to current, archive old to password_history
        Agent-->>User: RotationResult status=rotated, verified_relogin=true
    else Verification Failed or Aborted
        Agent->>Broker: abort_rotation(handle)
        Broker->>Vault: move pending to abandoned_candidates, keep current_password
        Agent-->>User: RotationResult status=aborted, old password preserved
    end
```

- **Adaptive Policy Negotiation**: If a site rejects the generated candidate (e.g., max length or disallowed symbols), `BlindRotationAgent` calls `regenerate_candidate` using `parse_site_password_policy()` without exposing any password text.
- **Anti-Phishing Re-Checks**: Every navigation, click, child iframe fill, and post-MFA redirect re-validates HTTPS and `allowed_domains`.

---

## 3. Two-Phase Rotation State Machine

To prevent account lockouts from partial submissions, network drops, or failed re-login checks, every rotation follows a **two-phase staging protocol** backed by atomic vault writes.

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Prepared: prepare_rotation stages pending_password
    Prepared --> DryRunDone: dry_run validates pinning and aborts cleanly
    DryRunDone --> Idle

    Prepared --> Navigating: Launch headless or headed Playwright
    Navigating --> PlanningLoop: Initial pinned page loaded

    PlanningLoop --> HitlWaiting: MFA, OTP, or CAPTCHA detected
    HitlWaiting --> PlanningLoop: User approves or submits OTP
    HitlWaiting --> Aborted: User aborts or no HITL handler

    PlanningLoop --> VerifyingRelogin: complete_rotation with success=true
    PlanningLoop --> Aborted: Error banner, failure, or max_steps

    VerifyingRelogin --> Committed: Clean-context login succeeded
    VerifyingRelogin --> Aborted: Clean-context login failed

    Committed --> [*]: Old password archived and flags cleared
    Aborted --> [*]: Pending candidate abandoned and current password preserved
```

- **Safe Recovery**: Both `password_history` and `abandoned_candidates` stay encrypted inside the vault, so even an aborted mid-flight rotation never loses access to the working credential.

---

## 4. Multi-Source Leak Detection Pipeline

`SentinelDaemon` runs three independent, privacy-preserving detectors and merges their findings into a scrubbed `ScanReport` and `0–100` **Vault Health Score**. Network errors in HIBP or IMAP degrade into sanitized `warnings` so local hygiene and `.eml` scans always complete.

```mermaid
flowchart LR
    VAULT["LocalEncryptedVault (Trusted Snapshot)"]

    subgraph HIBP_LANE["1. HIBP K-Anonymity"]
        SHA1["SHA-1 Hash Locally"]
        PREFIX["Unique 5-Char Prefixes (ThreadPoolExecutor)"]
        RANGE["HIBP Range API (Add-Padding + Retries)"]
        MATCH_H["Local Suffix Match (Exposures > 0)"]
    end

    subgraph HYGIENE_LANE["2. Blind Hygiene Audit"]
        HMAC["Keyed HMAC-SHA-256 (Sealed audit_key)"]
        ENTROPY["Length, Complexity & Shannon Entropy"]
        PATTERN["Predictable Pattern & Age Check"]
    end

    subgraph ALERT_LANE["3. Breach Alert Parser"]
        EML["Local .eml / .mbox / Read-Only IMAP"]
        STRIP["Strip Recipient Emails & Raw Bodies"]
        DOM_MATCH["Bidirectional Domain / Subdomain Match"]
    end

    BATCH["vault.batch_write() — Single Atomic Flush"]
    REPORT["Scrubbed ScanReport + Warnings + Health Score"]
    AUDIT["TamperEvidentAuditLog"]

    VAULT --> SHA1 --> PREFIX --> RANGE --> MATCH_H --> BATCH
    VAULT --> HMAC --> BATCH
    VAULT --> ENTROPY --> BATCH
    VAULT --> PATTERN --> BATCH
    EML --> STRIP --> DOM_MATCH --> BATCH
    VAULT -.-> DOM_MATCH

    BATCH --> REPORT
    BATCH --> AUDIT
```

---

## 5. Encrypted Vault & Hash-Chained Audit Storage

### Vault Persistence Architecture

```mermaid
flowchart LR
    PASS["Master Passphrase"] --> KDF["Argon2id (64 MiB, 3 iters, 4 lanes, 16B salt)"]
    KDF --> KEY["256-Bit Key (bytearray, zeroed on lock)"]
    DATA["Vault JSON Payload (entries + 32B audit_key)"] --> GCM["AES-256-GCM (Fresh 12B Nonce + AAD)"]
    KEY --> GCM
    GCM --> TMP["Sibling Temp File (0o600)"]
    TMP --> FSYNC["os.fsync() + os.replace()"]
    FSYNC --> DISK["default.vault (0o600 Atomic)"]
```

- **Thread Safety & Batching**: `LocalEncryptedVault` guards all mutations with a re-entrant `threading.RLock`. Multi-entry operations (CSV imports, HIBP scans, hygiene audits, alert matching) wrap updates in `with vault.batch_write():` so the vault is encrypted and flushed once.
- **Rekeying**: `change_master_passphrase()` derives a fresh key with a new 16-byte random salt, writes atomically, zeroes the previous key buffer via `zero_bytearray()`, and reconciles secrets in `RedactionFirewall`.

### Tamper-Evident Audit Chain

```mermaid
flowchart LR
    G["GENESIS_HASH (64 zeros)"] --> E1["Seq 1 · prev_hash=GENESIS · entry_hash=H1"]
    E1 --> E2["Seq 2 · prev_hash=H1 · entry_hash=H2"]
    E2 --> E3["Seq N · prev_hash=H(N-1) · entry_hash=HN"]
```

Every audit record passes through `RedactionFirewall.scrub_obj()` *before* canonical JSON serialization, `SHA-256` hashing, and `0o600` append-only `os.fsync()` persistence. `vault-sentinel verify-audit` and `/api/audit` recompute the full chain to detect deletion, reordering, or tampering.

---

## 6. Hardened Local Dashboard & HITL Architecture

The FastAPI dashboard ([`dashboard/app.py`](../src/vault_sentinel/dashboard/app.py)) serves static vanilla HTML/CSS/JS strictly on loopback (`127.0.0.1`, `localhost`, `::1`) with defense-in-depth middleware:

```mermaid
flowchart LR
    BROWSER_UI["Local Browser Tab (styles.css + app.js)"]

    subgraph MIDDLEWARE["FastAPI Security Middleware"]
        LOOP["Loopback Host & Client Check"]
        CSRF["Sec-Fetch-Site & Loopback Origin Guard"]
        HEADERS["CSP script-src 'self' · X-Frame-Options DENY · no-store"]
        TOKEN["Constant-Time X-Sentinel-Token Check"]
    end

    subgraph ENDPOINTS["Blind API Endpoints"]
        STATUS["GET /api/status — Health Score, Counts, Active Rotations"]
        CRUD["GET / POST / PATCH / DELETE /api/credentials"]
        IMPORT["POST /api/import/csv & /api/alerts/parse"]
        SCAN["POST /api/scan — Daemon Run"]
        ROTATE["POST /api/rotate/{handle} — 409 Concurrency Guard"]
        HITL["GET /api/hitl & POST /api/hitl/{id}/respond"]
        AUDIT_API["GET /api/audit — Hash Chain Verification"]
    end

    BROWSER_UI --> LOOP --> CSRF --> HEADERS --> TOKEN
    TOKEN --> STATUS
    TOKEN --> CRUD
    TOKEN --> IMPORT
    TOKEN --> SCAN
    TOKEN --> ROTATE
    TOKEN --> HITL
    TOKEN --> AUDIT_API
```

- **Zero Inline Scripts & Zero External Requests**: `index.html` embeds the ephemeral 32-byte token in a `<meta name="sentinel-token">` tag (never relying on query strings) and loads only `/static/styles.css` and `/static/app.js`.
- **Automatic HITL Surfacing**: While any rotation is active, `app.js` fast-polls `/api/hitl` and `/api/rotations/active` every `750ms` so MFA/CAPTCHA prompts appear immediately with a masked OTP input and Approve/Abort controls.

---

## 7. Module & Trust Zone Map

| Module | Trust Zone | Key Components & Responsibility |
| --- | --- | --- |
| [`models.py`](../src/vault_sentinel/models.py) | `Boundary` | Separates trusted `VaultEntry` / `IdentityProfile` from `BlindCredentialView` / `BlindIdentityProfile`, `ScanReport`, `IdentityProtectionPlan`, and health score calculators. |
| [`redaction.py`](../src/vault_sentinel/redaction.py) | `Boundary` | `RedactionFirewall` scrubbing raw, URL, Base64/URL-safe Base64, HTML-escaped, and JSON-escaped credential and identity PII variants with interception telemetry. |
| [`audit.py`](../src/vault_sentinel/audit.py) | `Boundary` | `TamperEvidentAuditLog` with `SHA-256` hash chaining, `0o600` `fsync` writes, and full-chain verification. |
| [`mcp_server.py`](../src/vault_sentinel/mcp_server.py) | `Boundary` | Zero-dependency stdio JSON-RPC 2.0 MCP server (`VaultSentinelMCPServer`) exposing **30 blind tools** across unified briefings, metadata updates, Playwright rotation, assisted rotation, and Identity Shield / broker opt-outs. |
| [`briefing.py`](../src/vault_sentinel/briefing.py) | `Boundary` | `SecurityBriefingService` computing the weighted Combined Security Score (Vault + Identity + Audit), Quick Wins, deduplicated top-priority queue, and `run_environment_doctor()` diagnostics. |
| [`config.py`](../src/vault_sentinel/config.py) | `Boundary` | `SentinelConfig` local non-secret preference store (`~/.vault-sentinel/config.json`, `0o600`) with strict secret-key rejection. |
| [`identity.py`](../src/vault_sentinel/identity.py) | `Trusted` | `IdentityShieldService`, `IdentityAlertParser`, curated 14-broker opt-out catalog, vault PII/breach correlation, spam-call triage, 90-day rechecks, and `0o600` CCPA/GDPR deletion letter generator. |
| [`clipboard.py`](../src/vault_sentinel/clipboard.py) | `Trusted` | `EphemeralClipboard` cross-platform OS clipboard with `SHA-256`-guarded auto-clear TTL for zero-knowledge assisted rotation, dashboard 1-click copy, and data-broker opt-outs. |
| [`crypto.py`](../src/vault_sentinel/crypto.py) | `Trusted` | `Argon2id`, `AES-256-GCM`, `zero_bytearray()`, CSPRNG password generator, `blind_hmac_fingerprint()`, and entropy estimator. |
| [`vault/local.py`](../src/vault_sentinel/vault/local.py) | `Trusted` | `LocalEncryptedVault` with `RLock`, nested `batch_write()`, atomic save, metadata CRUD, encrypted `IdentityState`, two-phase rotation, and `rekey`. |
| [`vault/adapters.py`](../src/vault_sentinel/vault/adapters.py) | `Trusted` | `KeePassXCAdapter` and `BitwardenAdapter` passing secrets strictly via stdin/env (never CLI argv). |
| [`vault/importers.py`](../src/vault_sentinel/vault/importers.py) | `Trusted` | `ChromeCSVImporter` supporting Chrome, Google Password Manager, Bitwarden, and Firefox CSVs plus `secure_shred_file()`. |
| [`vault/exporters.py`](../src/vault_sentinel/vault/exporters.py) | `Trusted` | `ChromeCSVExporter` exporting rotated (or filtered) entries to Chrome CSV with atomic `0o600` writes and blind `ExportSummary` reporting. |
| [`broker.py`](../src/vault_sentinel/broker.py) | `Trusted` | `SecretBroker` enforcing HTTPS & `allowed_domains` pinning (`is_url_allowed`), candidate generation, adaptive `regenerate_candidate()`, PII firewall syncing, and browser secret release. |
| [`policy.py`](../src/vault_sentinel/policy.py) | `Trusted` | `parse_site_password_policy()` & `is_password_policy_rejection()` adapting candidate length and symbol pools to strict target-site rules. |
| [`browser/blind_browser.py`](../src/vault_sentinel/browser/blind_browser.py) | `Trusted` | `BlindBrowserSession` using Playwright Chromium with open Shadow DOM traversal (`host >> inner`), visible-only selectors, pinned iframe inspection & `fill()`, overlay dismissal, W3C `/.well-known/change-password` probing, and HITL/CAPTCHA assisted-fallback hints. |
| [`detectors/`](../src/vault_sentinel/detectors/) | `Trusted` | `HIBPKAnonymityDetector`, `PasswordHygieneAuditor`, and `GoogleAlertEmailParser` / `LocalImapAlertSource`. |
| [`daemon.py`](../src/vault_sentinel/daemon.py) | `Trusted` | `SentinelDaemon` periodic unified scanning (HIBP + Hygiene + Alerts + Identity Shield) with offline warning resilience and `generate_systemd_unit()`. |
| [`agent.py`](../src/vault_sentinel/agent.py) | `Orchestrator` | `BlindRotationAgent` running the sanitized 12-tool blind loop, `thought_steps` forwarding, loop warnings, progress callbacks, automatic `change_password_url` learning, and 1-step/2-step re-login checks. |
| [`orchestrator.py`](../src/vault_sentinel/orchestrator.py) | `Orchestrator` | `RemediationOrchestrator` performing blind risk scoring/triage (`RemediationPlan`), autonomous batch campaigns (`BatchRemediationReport`), and post-rotation reuse re-audits. |
| [`llm/hybrid.py`](../src/vault_sentinel/llm/hybrid.py) | `Untrusted` | `HybridLLMProvider` combining deterministic fast-path with automatic LLM escalation and duplicate-action loop recovery. |
| [`llm/gemini.py`](../src/vault_sentinel/llm/gemini.py) | `Untrusted` | `GeminiProvider` using `google-genai` Interactions API (`gemini-4-hydrogen`, `store=False`, stateless `thought` signature replay, retries). |
| [`llm/local_openai.py`](../src/vault_sentinel/llm/local_openai.py) | `Untrusted` | `OpenAICompatibleProvider` for 100% offline Ollama / LM Studio / vLLM inference with defensive tool argument parsing. |
| [`llm/deterministic.py`](../src/vault_sentinel/llm/deterministic.py) | `Untrusted` | `DeterministicRuleProvider` zero-API-key rule planner supporting 1-step & 2-step logins, overlays, adaptive policy negotiation, well-known discovery, HITL, and fast error abort. |
| [`dashboard/`](../src/vault_sentinel/dashboard/) | `Presentation` | Loopback-only FastAPI app + strict-CSP vanilla HTML/CSS/JS console with View Tabs, Unified Priorities (`/api/briefing`), Assisted Rotation modal, 1-click local clipboard copy, keyboard shortcuts, and Identity Shield. |
| [`cli.py`](../src/vault_sentinel/cli.py) | `Presentation` | Click CLI (`quickstart`, `briefing`, `doctor`, `config`, `init`, `add`, `edit`, `remove`, `rekey`, `list`, `import-csv`, `export-csv`, `shred`, `scan`, `parse-alert`, `plan`, `auto-rotate`, `rotate`, `rotate-assisted`, `identity ...`, `mcp`, `mcp-config`, `daemon`, `dashboard`, `status`, `systemd-unit`, `verify-audit`, `install-cli`, `uninstall-cli`). |
| [`launcher.py`](../src/vault_sentinel/launcher.py) | `Presentation` | Cross-platform zero-venv `vault-sentinel` launcher shim installer/uninstaller (`%LOCALAPPDATA%\vault-sentinel\bin` / `~/.local/bin`). |
