# Security Architecture & Threat Model

`vault-sentinel` is built around a strict **Zero-Knowledge / Blind-LLM** architecture. Neither cloud LLMs, local LLMs, audit logs, CLI list outputs, nor the local web dashboard ever receive plaintext passwords or master passphrases.

## Trust Boundaries

```
+-----------------------------------------------------------------------+
| UNTRUSTED / REASONING ZONE                                            |
|                                                                       |
|  * LLM Providers (Gemini Interactions API / Local OpenAI / Rules)     |
|  * Only sees opaque handles (`cred_7f3a...`), masked usernames        |
|    (`d***@example.com`), allowed domains, and scrubbed DOM metadata   |
|  * Physically cannot query plaintext secrets from SecretBroker        |
+-----------------------------------+-----------------------------------+
                                    ^
                                    | RedactionFirewall + Blind Views
+-----------------------------------+-----------------------------------+
| TRUSTED LOCAL VAULT & BROKER ZONE (In-Process Python Boundary)        |
|                                                                       |
|  * LocalEncryptedVault (Argon2id + AES-256-GCM, 0o600 atomic writes)  |
|  * Pluggable adapters (KeePassXC CLI / Bitwarden CLI)                 |
|  * SecretBroker (domain pinning + two-phase pending/commit rotation)  |
|  * BlindBrowserSession (Playwright fill() directly inside browser)    |
|  * HIBPKAnonymityDetector (5-char SHA-1 prefix only)                  |
|  * PasswordHygieneAuditor (blind HMAC-SHA-256 reuse fingerprints)     |
|  * GoogleAlertEmailParser (strips recipients & raw bodies locally)    |
+-----------------------------------------------------------------------+
```

## Cryptographic Specification

1. **Key Derivation**: `Argon2id` (`cryptography.hazmat.primitives.kdf.argon2.Argon2id`)
   - Default interactive profile: `memory_cost=65536` KiB (64 MiB), `iterations=3`, `lanes=4`, `length=32` bytes (256-bit key), fresh 16-byte random salt per vault.
2. **Authenticated Encryption**: `AES-256-GCM`
   - Fresh 12-byte CSPRNG nonce (`os.urandom(12)`) on every vault save.
   - Associated Authenticated Data (`AAD`): `b"vault-sentinel:v1"` binding envelope metadata and preventing version/context tampering.
3. **File Permissions & Atomicity**:
   - Written via `os.open(..., 0o600)` to a temporary sibling file, `flush()`, `os.fsync()`, and atomic `os.replace()`.
   - `lock()` overwrites derived key buffers in place (`zero_bytearray`) and drops decrypted state.
4. **Password Generation**:
   - Generated via `secrets.choice` and `secrets.SystemRandom().shuffle` enforcing mixed character classes (default 24 characters).
   - Optional pre-flight check against HIBP k-anonymity before committing to rotation.
5. **Blind Reuse Detection**:
   - Uses a random 32-byte `audit_key` sealed inside the encrypted vault to compute `HMAC-SHA256(audit_key, password)`. Reuse is detected by grouping equal HMAC tags without exposing passwords or unsalted hashes.

## Anti-Exfiltration & Prompt-Injection Defenses

1. **RedactionFirewall**:
   - Every loaded secret (`current_password`, `pending_password`, `master_passphrase`, `username`) is registered in `RedactionFirewall` along with URL-encoded, form-encoded, base64/urlsafe-base64 (padded and unpadded), HTML-escaped, and JSON-escaped variants.
   - Every tool response, DOM inspection payload, LLM message, audit detail dict, and dashboard HTTP payload passes through `RedactionFirewall.scrub_obj(...)`, replacing matches with `[REDACTED_SECRET]` and logging a `security.redaction_triggered` audit event.
2. **DOM Snapshot Hardening**:
   - `BlindBrowserSession.inspect_page()` inspects only visible, non-hidden form element metadata (`tag`, `type`, `name`, `id`, `label`, `placeholder`, `autocomplete`, `has_value: bool`) with unique CSS selectors and **never reads `.value`** on input fields.
3. **Anti-Phishing Domain Pinning**:
   - `SecretBroker.resolve_secret_for_browser(...)` parses the active browser URL and refuses to supply any credential if the host does not exactly match or strictly subdomain-match `entry.allowed_domains`, or if a non-loopback page uses insecure `http://`. Post-redirect and post-MFA URLs are re-verified.
4. **Two-Phase Rotation with Rollback**:
   - New credentials start in `pending_password`.
   - `current_password` is archived to `password_history` **only after** rotation (and optional fresh-context re-login verification) succeeds.
   - If rotation fails or aborts, `pending_password` is moved to `abandoned_candidates` and `current_password` remains untouched so the user is never locked out.
5. **Human-in-the-Loop (HITL) Policy**:
   - `BlindBrowserSession` detects 2FA/MFA/OTP challenges and CAPTCHA/anti-bot gates and immediately pauses via `hitl_handler` for human action. The agent never attempts to solve or bypass CAPTCHAs or 2FA controls.
6. **Zero Server-Side LLM Retention**:
   - `GeminiProvider` defaults to `store=False` on the Gemini Interactions API so interaction transcripts are not persisted server-side, while replaying encrypted `thought` signatures across stateless turns.
   - `OpenAICompatibleProvider` supports 100% offline local inference (e.g., Ollama / LM Studio).
7. **Loopback-Only Hardened Dashboard**:
   - The FastAPI dashboard explicitly rejects non-loopback hosts (`127.0.0.1` / `localhost` only), enforces `Sec-Fetch-Site` and loopback `Origin` checks, serves strict `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'` headers, and requires a random 32-byte per-session `X-Sentinel-Token` header on all `/api/*` endpoints.
