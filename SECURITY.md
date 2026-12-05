# Security Architecture & Threat Model

> [!IMPORTANT]
> `vault-sentinel` enforces a strict **Zero-Knowledge / Blind-LLM** architecture. Neither cloud LLMs, local LLMs, audit logs, CLI list outputs, nor the local web dashboard ever receive plaintext passwords, unmasked usernames, one-time MFA codes, or master passphrases.

For full component diagrams, sequence diagrams, and state machines, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Trust Boundaries & Data Classification

```mermaid
flowchart TB
    subgraph UNTRUSTED["Untrusted Reasoning & Presentation Zone"]
        LLM["LLM Planners — Gemini store=False · Local OpenAI · Rules"]
        UI["Local Web Dashboard & CLI Output"]
        LOG["Tamper-Evident Audit Log (audit.jsonl)"]
    end

    subgraph BOUNDARY["Enforced Zero-Knowledge Boundary"]
        FW["RedactionFirewall — Scrubs Raw, URL, Base64, HTML & JSON Variants"]
        VIEW["BlindCredentialView — Opaque Handles & Masked Usernames Only"]
    end

    subgraph TRUSTED["Trusted Local Vault & Broker Zone (In-Process Python)"]
        VAULT["LocalEncryptedVault — Argon2id + AES-256-GCM (0o600 Atomic)"]
        ADAPTERS["External Vault Adapters — KeePassXC CLI & Bitwarden CLI"]
        BROKER["SecretBroker — Domain Pinning & Two-Phase Rotation"]
        BROWSER["BlindBrowserSession — Direct Playwright fill() (Never Reads .value)"]
        DETECT["Detectors — HIBP 5-Char Prefix · Blind HMAC · Local Alert Parser"]
    end

    TRUSTED --> VIEW --> FW --> UNTRUSTED
    LLM -.->|"Tool Calls With Opaque Handles Only"| BROKER
    BROKER -->|"Plaintext Only After HTTPS + Host Pin Verification"| BROWSER
    TRUSTED --> VAULT
    TRUSTED --> ADAPTERS
    TRUSTED --> DETECT

    style UNTRUSTED fill:#2b1d1d,stroke:#ef4444,color:#f8fafc
    style BOUNDARY fill:#2b2416,stroke:#f59e0b,color:#f8fafc
    style TRUSTED fill:#132620,stroke:#10b981,color:#f8fafc
```

---

## Cryptographic Specification

| Control | Primitive & Parameters | Security Property |
| --- | --- | --- |
| **Key Derivation** | `Argon2id` (`memory_cost=65536` KiB / 64 MiB, `iterations=3`, `lanes=4`, `length=32` B, fresh 16-byte random salt) | Memory-hard resistance to GPU/ASIC offline cracking; fresh salt generated on `init` and `rekey`. |
| **Authenticated Encryption** | `AES-256-GCM` with fresh 12-byte CSPRNG nonce (`os.urandom(12)`) per save and `AAD = b"vault-sentinel:v1"` | Confidentiality + integrity + version/context binding; any tampering triggers `VaultAuthError`. |
| **File Permissions & Atomicity** | `os.open(..., 0o600)` -> sibling temp file -> `os.fsync()` -> atomic `os.replace()` (with cleanup on failure) | Prevents world-readable vaults and half-written corruption across crashes; `batch_write()` coalesces bulk updates. |
| **Memory Scrubbing** | `zero_bytearray()` overwrites derived key buffers in place on `lock()` and `rekey` | Minimizes key residence window in process memory. |
| **Password Generation** | `secrets.choice` + `secrets.SystemRandom().shuffle` enforcing mixed character classes (default 24 chars, optional HIBP pre-check) | Cryptographically unpredictable candidates free of known breaches and prior vault history. |
| **Blind Reuse Detection** | `HMAC-SHA256(audit_key, password)` using a random 32-byte `audit_key` sealed inside the encrypted vault | Detects cross-site password reuse by comparing keyed digests without storing unsalted hashes or exposing plaintext. |
| **Audit Chain Integrity** | Append-only JSONL with canonical JSON `SHA-256` hash chaining (`seq`, `prev_hash`, `entry_hash`) | Detects tampering, deletion, or reordering via `vault-sentinel verify-audit` and `/api/audit`. |

---

## Anti-Exfiltration & Prompt-Injection Defenses

1. **Multi-Encoding `RedactionFirewall`**
   - Registers `current_password`, `pending_password`, `password_history`, `abandoned_candidates`, `username`, `master_passphrase`, and any user-supplied OTP codes along with URL-encoded, form-encoded, Base64/URL-safe Base64 (padded and unpadded), HTML-escaped, and JSON-escaped variants.
   - Every DOM inspection payload, LLM message, tool response, audit detail dictionary, and dashboard HTTP response passes through `RedactionFirewall.scrub_obj(...)`, replacing matches with `[REDACTED_SECRET]` and logging a `security.redaction_triggered` audit event.

2. **DOM Snapshot Hardening**
   - `BlindBrowserSession.inspect_page()` inspects only visible, non-hidden form descriptors (`tag`, `type`, `name`, `id`, `label`, `placeholder`, `autocomplete`, `has_value: bool`) with unique CSS selectors and **never reads `.value`** on input fields.

3. **Anti-Phishing Domain Pinning**
   - `SecretBroker.resolve_secret_for_browser(...)` parses the active browser URL and refuses to supply any credential if the host does not exactly match or strictly subdomain-match `entry.allowed_domains`, or if a non-loopback page uses insecure `http://`.
   - Navigation, clicks, open redirects, and post-MFA transitions re-verify `assert_url_allowed()` before continuing.

4. **Two-Phase Rotation with Lockout Prevention**
   - Newly generated passwords are staged in `pending_password` before browser automation begins.
   - `current_password` is archived to `password_history` **only after** the target site confirms rotation and optional fresh-context re-login verification succeeds.
   - If rotation fails or aborts, `pending_password` moves to `abandoned_candidates` while `current_password` remains untouched.

5. **Human-in-the-Loop (HITL) Gate Policy**
   - `BlindBrowserSession` detects 2FA/MFA/OTP challenges and CAPTCHA/anti-bot gates and pauses via `hitl_handler` for human action. Vault Sentinel never attempts to solve or bypass CAPTCHAs or MFA controls.

6. **Zero Server-Side LLM Retention**
   - `GeminiProvider` defaults to `store=False` on the Gemini Interactions API so transcripts are not stored server-side, while replaying encrypted `thought` signatures across stateless turns.
   - `OpenAICompatibleProvider` supports 100% offline local inference (Ollama / LM Studio / vLLM).

7. **Loopback-Only Hardened Dashboard**
   - Rejects non-loopback bind hosts (`127.0.0.1` / `localhost` / `::1` only).
   - Middleware blocks `Sec-Fetch-Site: cross-site` and non-loopback `Origin` headers with `HTTP 403`.
   - Enforces `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`.
   - Protects all `/api/*` routes with a random 32-byte per-session `X-Sentinel-Token` verified in constant time.

8. **Minimized Plaintext CSV Export & Guaranteed Shredding**
   - `vault-sentinel export-csv` executes strictly inside the trusted local CLI (never exposed via MCP tools or the local web dashboard) and never prints plaintext passwords to stdout or audit logs.
   - Defaults to **rotated-only** credentials, writes atomically with `0o600` permissions, locks and zeroes derived vault key buffers before pausing in `--wait-and-shred` mode, and shreds the temporary CSV (random bytes + zeros + `fsync` + `unlink`) on completion or Ctrl+C abort.

---

## Threat-to-Mitigation Matrix

| Threat | Attack Vector | Vault Sentinel Mitigation |
| --- | --- | --- |
| **LLM Credential Exfiltration** | Cloud or local model echoes/logs passwords from prompts or tool outputs | Blind-LLM architecture + opaque handles + `RedactionFirewall` + adversarial E2E transcript assertions |
| **Prompt Injection via Hostile Page** | Target page renders injected instructions or echoes typed secrets into DOM text | `BlindBrowserSession` never reads `.value`; `RedactionFirewall` scrubs echoed secrets in raw/URL/Base64/HTML forms |
| **Open-Redirect / Phishing Injection** | Site redirects login or post-MFA flow to an attacker domain | `SecretBroker.assert_url_allowed()` enforces HTTPS + exact/subdomain `allowed_domains` pinning on every navigation & fill |
| **Account Lockout Mid-Rotation** | Browser crashes or site rejects change after candidate generation | Two-phase `pending_password` + clean-context re-login verification + `password_history` & `abandoned_candidates` preservation |
| **Cross-Site Local Dashboard Hijack** | Malicious website sends cross-origin `fetch` to `http://127.0.0.1:8765` | Loopback-only binding + `Sec-Fetch-Site` / `Origin` 403 rejection + per-session `X-Sentinel-Token` + strict CSP |
| **Offline Vault Theft / Tampering** | Unauthorized local read or ciphertext modification of `default.vault` | `0o600` file permissions + Argon2id (64 MiB) + AES-256-GCM authenticated encryption with AAD |
| **Audit Log Forgery** | Attacker alters or deletes past security events in `audit.jsonl` | SHA-256 hash-chained JSONL verified by `vault-sentinel verify-audit` and `/api/audit` |
| **Accidental PII Commit to Repo** | Developer commits `.vault`, `.csv`, `.eml`, keys, or real email addresses | `scripts/check_no_pii.py` guard enforced in unit tests and CI |
| **Lingering Plaintext Export CSV** | Temporary Chrome sync CSV left on disk after importing rotated passwords | `export-csv` defaults to rotated-only + `0o600` atomic writes + `--wait-and-shred` (`finally:` shred on Enter/Ctrl+C) + standalone `vault-sentinel shred` |

> [!CAUTION]
> Never commit `.vault`, `.kdbx`, `.csv`, `.eml`, `.mbox`, `.env`, or private key files to version control. Always run `python3 scripts/check_no_pii.py` before pushing changes.
