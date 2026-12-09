# Security Architecture & Threat Model

> [!IMPORTANT]
> Vault Sentinel enforces a strict **Zero-Knowledge / Blind-LLM** boundary: no cloud LLM, local LLM, audit log, CLI listing, or web dashboard ever receives plaintext passwords, full usernames, one-time MFA codes, or the master passphrase.

For full component diagrams, rotation state machines, and module internals, see **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** and **[README.md](README.md)**.

[Who Can See What?](#who-can-see-what) •
[Trust Boundaries](#trust-boundaries) •
[Cryptographic Specification](#cryptographic-specification) •
[Defense-in-Depth Controls](#defense-in-depth-controls) •
[Threat-to-Mitigation Matrix](#threat-to-mitigation-matrix) •
[Repository Hygiene](#repository-hygiene)

---

## Who Can See What?

| Component | Plaintext Passwords | Full Usernames | 2FA / OTP Codes | Master Passphrase |
| --- | --- | --- | --- | --- |
| **Local Encrypted Vault & `SecretBroker`** | ✅ Encrypted at rest / in-memory | ✅ Encrypted at rest / in-memory | — *(never stored)* | ✅ Key derivation only, zeroed on lock |
| **Target Website (HTTPS + Pinned Domain)** | ✅ Direct Playwright `fill()` only | ✅ Direct Playwright `fill()` only | ✅ User-entered or HITL `otp:` only | ❌ Never |
| **Local CLI `export-csv` File (`0o600`)** | ✅ Rotated entries only, auto-shredded | ✅ Exported entries only | ❌ Never | ❌ Never |
| **Local `EphemeralClipboard` (Assisted Mode)** | ✅ Single copied slot, SHA-256-guarded auto-clear | ✅ Only if user copies `username` slot | ❌ Never | ❌ Never |
| **AI / LLM Planners & MCP Host** | ❌ Never *(opaque `cred_...` handles)* | ❌ Never *(masked `a***@example.com`)* | ❌ Never | ❌ Never |
| **Local Web Dashboard & CLI Output** | ❌ Never | ❌ Never *(masked only)* | ❌ Never *(write-only HITL input)* | ❌ Never |
| **Audit Log (`audit.jsonl`)** | ❌ Never *(scrubbed by firewall)* | ❌ Never *(scrubbed by firewall)* | ❌ Never | ❌ Never |

---

## Trust Boundaries

```mermaid
flowchart TB
    subgraph UNTRUSTED["Untrusted Reasoning & Presentation Zone"]
        LLM["LLM Planners — Gemini store=False · Local OpenAI · Rules"]
        UI["Local Web Dashboard & CLI Output"]
        LOG["Tamper-Evident Audit Log (audit.jsonl)"]
    end

    subgraph BOUNDARY["Enforced Zero-Knowledge Boundary"]
        FW["RedactionFirewall — Raw, URL, Base64, HTML & JSON Scrubbing"]
        VIEW["BlindCredentialView — Opaque Handles & Masked Usernames Only"]
    end

    subgraph TRUSTED["Trusted Local Vault & Broker Zone (In-Process Python)"]
        VAULT["LocalEncryptedVault — Argon2id + AES-256-GCM (0o600)"]
        ADAPTERS["External Adapters — KeePassXC & Bitwarden CLI"]
        BROKER["SecretBroker — Domain Pinning & Two-Phase Rotation"]
        BROWSER["BlindBrowserSession — Direct Playwright fill() (No .value Reads)"]
        DETECT["Detectors — HIBP 5-Char Prefix · Blind HMAC · Local Alert Parser"]
    end

    VAULT --> BROKER
    ADAPTERS --> BROKER
    DETECT --> VAULT
    BROKER --> VIEW
    VIEW --> FW
    FW --> UI
    FW --> LOG
    FW <-->|"Opaque Handles Only"| LLM
    LLM -.->|"Tool Calls With Handles Only"| BROKER
    BROKER -->|"Plaintext After HTTPS + Host Pin Check"| BROWSER

    style UNTRUSTED fill:#2b1d1d,stroke:#ef4444,color:#f8fafc
    style BOUNDARY fill:#2b2416,stroke:#f59e0b,color:#f8fafc
    style TRUSTED fill:#132620,stroke:#10b981,color:#f8fafc
```

---

## Cryptographic Specification

| Control | Primitive & Parameters | Security Property |
| --- | --- | --- |
| **Key Derivation** | `Argon2id` (`memory_cost=65536` KiB / 64 MiB, `iterations=3`, `lanes=4`, `length=32` B, fresh 16-byte salt) | Memory-hard resistance to GPU/ASIC offline cracking; fresh salt on `init` and `rekey`. |
| **Authenticated Encryption** | `AES-256-GCM` with fresh 12-byte CSPRNG nonce (`os.urandom(12)`) and `AAD = b"vault-sentinel:v1"` | Confidentiality, integrity, and context binding; tampering raises `VaultAuthError`. |
| **File Permissions & Atomicity** | `os.open(..., 0o600)` → sibling temp file → `os.fsync()` → atomic `os.replace()` | Prevents world-readable vaults and half-written corruption; `batch_write()` coalesces bulk updates. |
| **Memory Scrubbing** | `zero_bytearray()` overwrites derived key buffers in place on `lock()` and `rekey` | Minimizes key residence window in process memory. |
| **Password Generation** | `secrets.choice` + `secrets.SystemRandom().shuffle` across mixed character classes (default 24 chars, optional HIBP check) | Cryptographically unpredictable candidates free of known breaches and vault history. |
| **Blind Reuse Detection** | `HMAC-SHA256(audit_key, password)` with a random 32-byte `audit_key` sealed inside the vault | Detects cross-site reuse without storing unsalted hashes or exposing plaintext. |
| **Audit Chain Integrity** | Append-only JSONL with canonical JSON `SHA-256` chaining (`seq`, `prev_hash`, `entry_hash`), cross-process OS file lock (`flock`/`msvcrt`), and live tail sync | Prevents multi-process chain forks (MCP + CLI + dashboard) and detects tampering, deletion, or reordering via `vault-sentinel verify-audit` and `/api/audit`. |

---

## Defense-in-Depth Controls

1. **Multi-Encoding `RedactionFirewall`** — Registers `current_password`, `pending_password`, `password_history`, `abandoned_candidates`, `username`, `master_passphrase`, and OTP codes along with URL-encoded, form-encoded, Base64/URL-safe Base64 (padded and unpadded), HTML-escaped, and JSON-escaped variants. Every DOM snapshot, LLM message, tool result, audit detail, and dashboard response is scrubbed via `RedactionFirewall.scrub_obj(...)`, logging `security.redaction_triggered` on any interception.
2. **DOM Snapshot Hardening** — `BlindBrowserSession.inspect_page()` reads only visible, non-hidden form descriptors (`tag`, `type`, `name`, `id`, `label`, `placeholder`, `autocomplete`, `has_value: bool`) with unique CSS selectors and **never reads `.value`** on input fields.
3. **Anti-Phishing Domain Pinning** — `SecretBroker.resolve_secret_for_browser(...)` rejects any page whose scheme is non-HTTPS (outside loopback) or whose host does not exact-match or strictly subdomain-match `entry.allowed_domains`. Navigation, clicks, open redirects, child iframes, and post-MFA transitions re-verify `assert_url_allowed()`.
4. **Two-Phase Rotation with Lockout Prevention** — New passwords are staged in `pending_password` first. `current_password` moves to `password_history` **only after** rotation succeeds and optional clean-context re-login verification passes; failures move `pending_password` to `abandoned_candidates` and keep `current_password` intact.
5. **Human-in-the-Loop (HITL) Gate Policy** — `BlindBrowserSession` detects 2FA/MFA/OTP challenges and CAPTCHA gates and pauses for user completion. Vault Sentinel never attempts to solve or bypass CAPTCHAs or MFA controls.
6. **Zero Server-Side LLM Retention** — `GeminiProvider` defaults to `store=False` on the Gemini Interactions API (replaying encrypted `thought` signatures across stateless turns), and `OpenAICompatibleProvider` supports 100% offline local inference (Ollama / LM Studio / vLLM).
7. **Loopback-Only Hardened Dashboard** — Binds strictly to `127.0.0.1` / `localhost` / `::1`, blocks `Sec-Fetch-Site: cross-site` and non-loopback `Origin` headers with `HTTP 403`, enforces strict CSP (`script-src 'self'`), `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, and constant-time per-session `X-Sentinel-Token` authentication.
8. **Minimized Plaintext CSV Export & Guaranteed Shredding** — `vault-sentinel export-csv` runs strictly inside the trusted local CLI (never exposed via MCP tools or the dashboard), defaults to **rotated-only** entries, writes atomically with `0o600` permissions, locks and zeroes derived vault keys before pausing in `--wait-and-shred` mode, and shreds the CSV (random bytes + zeros + `fsync` + `unlink`) on completion or `Ctrl+C`.
9. **Ephemeral Hash-Guarded Local Clipboard (Assisted Rotation, Dashboard & Identity Opt-Out)** — For sites that block automated browsers (strict CAPTCHAs, hardware passkeys, banking/SSO, people-search opt-out portals), CLI, MCP, and local dashboard assisted endpoints copy secrets or encrypted PII fields directly from local Python to the OS clipboard without returning plaintext over HTTP, argv, or MCP stdout. `EphemeralClipboard` tracks only the value's `SHA-256` digest, auto-clears after a bounded TTL (default 45s) only if unchanged, and clears immediately on commit, update, abort, or shutdown.
10. **Encrypted Identity Profile & Multi-Variant PII Firewall** — Personal identity assets (`full_name`, aliases, phone numbers, email addresses, street address, postal code) live inside the same `Argon2id` + `AES-256-GCM` vault envelope, are scrubbed from memory on `lock()`, and register all common phone/name case and formatting variants (`(555) 014-8921`, `555-014-8921`, `+15550148921`, etc.) in `RedactionFirewall`. Formal CCPA/GDPR deletion request letters are written only to local `0o600` files or `EphemeralClipboard` — never returned to LLMs or MCP hosts.
11. **Strict Non-Secret Local Configuration (`config.json`)** — `~/.vault-sentinel/config.json` (`0o600`) stores only non-secret defaults (`vault`, `audit_log`, `passphrase_file` path, `browser_channel`, `provider`, `alerts_dir`, `clipboard_ttl`) and raises `ValueError` if any secret key (`passphrase`, `password`, `api_key`, `token`, etc.) is ever passed to `update_config()`.

---

## Threat-to-Mitigation Matrix

| Threat | Attack Vector | Vault Sentinel Mitigation |
| --- | --- | --- |
| **LLM Credential & PII Exfiltration** | Model echoes or logs secrets/PII from prompts or tool outputs | Blind-LLM boundary + opaque handles + masked PII views + `RedactionFirewall` + E2E transcript assertions |
| **Hostile-Page Prompt Injection** | Page injects instructions or echoes typed secrets into DOM text | `BlindBrowserSession` never reads `.value` (including open Shadow DOM); `RedactionFirewall` scrubs raw/encoded echoes |
| **Open-Redirect / Phishing** | Site redirects login or post-MFA flow to an attacker domain | `assert_url_allowed()` enforces HTTPS + `allowed_domains` pinning on every action and learned `change_password_url` |
| **Account Lockout Mid-Rotation** | Browser crash or silent rejection after generating candidate | Two-phase `pending_password` + clean-context re-login check + history preservation |
| **Cross-Site Dashboard Hijack** | Malicious tab sends cross-origin `fetch` to `127.0.0.1:8765` | Loopback-only binding + `Sec-Fetch-Site`/`Origin` `403` + `X-Sentinel-Token` + strict CSP (`style-src 'self'`, `script-src 'self'`) |
| **Offline Vault Theft / Tampering** | Unauthorized read or ciphertext modification of `default.vault` | `0o600` file permissions + `Argon2id` (64 MiB) + `AES-256-GCM` with `AAD` |
| **Audit Log Forgery** | Attacker alters or deletes records in `audit.jsonl` | `SHA-256` hash-chained JSONL verified by `verify-audit` and `/api/audit` |
| **Accidental PII Commit to Repo** | Developer commits `.vault`, `.csv`, `.eml`, keys, or real emails | `scripts/check_no_pii.py` guard enforced in unit tests and CI |
| **Lingering Plaintext Export CSV** | Temporary Chrome sync CSV left on disk after import | Rotated-only default + `0o600` atomic write + `--wait-and-shred` + `vault-sentinel shred` |
| **Lingering Clipboard Secret / PII** | Assisted-mode password or opt-out PII left in OS clipboard | `EphemeralClipboard` SHA-256-guarded auto-clear TTL (45s) + immediate wipe on finish/update/shutdown |
| **Name+Phone Spam & SIM-Swap Targeting** | People-search brokers & breached telecom/retail sites leak name + phone | `IdentityShieldService` correlates exposures, prioritizes SIM-lock/DNC/Tier-1 batch opt-outs & 90-day rechecks |
| **Accidental Secret in Local Config** | User or script attempts to write passphrase/API key to `config.json` | `config.py` whitelist (`ALLOWED_CONFIG_KEYS`) & explicit `FORBIDDEN_SECRET_KEYS` rejection + `vault-sentinel doctor` permission audit |

---

## Repository Hygiene

> [!CAUTION]
> Never commit `.vault`, `.kdbx`, `.csv`, `.eml`, `.mbox`, `.env`, or private key files to version control. Always run `python scripts/check_no_pii.py` before pushing changes.
