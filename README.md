<div align="center">

# Vault Sentinel

**Zero-knowledge password leak detection & automated browser rotation — without ever letting an AI see your secrets.**

[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776ab?style=flat-square&logo=python&logoColor=white)](pyproject.toml)
[![Zero-Knowledge Blind-LLM](https://img.shields.io/badge/Security-Blind--LLM%20Boundary-10b981?style=flat-square)](#how-it-works)
[![Argon2id + AES-256-GCM](https://img.shields.io/badge/Crypto-Argon2id%20%2B%20AES--256--GCM-0284c7?style=flat-square)](SECURITY.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-64748b?style=flat-square)](LICENSE)

[How It Works](#how-it-works) •
[Quickstart](#quickstart) •
[Chrome Sync](#syncing-with-chrome--google-password-manager) •
[MCP Setup](#use-with-antigravity-or-gemini-cli-mcp) •
[CLI Reference](#cli-reference) •
[Architecture](docs/ARCHITECTURE.md) •
[Security](SECURITY.md)

</div>

---

**Vault Sentinel** finds breached, reused, weak, and stale passwords in your vault and rotates them automatically through real websites. Its **Zero-Knowledge / Blind-LLM** boundary ensures plaintext passwords stay encrypted on your machine while AI planners only ever see opaque handles and masked usernames.

> [!IMPORTANT]
> No AI model, audit log, CLI listing, or web dashboard ever sees your plaintext passwords, full usernames, 2FA codes, or master passphrase. Secrets are injected directly into Playwright form inputs only after verifying HTTPS and `allowed_domains` pinning.

---

## How It Works

```mermaid
flowchart LR
    A["1. Import Vault"] --> B["2. Scan for Leaks"]
    B --> C["3. Rotate Blindly"]
    C --> D["4. Sync Back"]

    style A fill:#162230,stroke:#38bdf8,color:#f8fafc
    style B fill:#2b2416,stroke:#f59e0b,color:#f8fafc
    style C fill:#132620,stroke:#10b981,color:#f8fafc
    style D fill:#162230,stroke:#38bdf8,color:#f8fafc
```

1. **Import Vault** — Import a Chrome, Google Password Manager, Bitwarden, or Firefox CSV (with optional secure shredding) into a local `Argon2id` + `AES-256-GCM` vault, or connect KeePassXC / Bitwarden directly.
2. **Scan for Leaks** — Check passwords against Have I Been Pwned (5-character SHA-1 prefix k-anonymity), detect cross-site reuse via keyed `HMAC-SHA-256`, audit length/entropy/age, and parse local `.eml` / `.mbox` breach alerts.
3. **Rotate Blindly** — "Rotating" replaces a risky password with a fresh, randomly generated 24+ character password through the website's real change-password form. Vault Sentinel pauses for you on 2FA/CAPTCHA and tests logging in with the new password in a clean browser session before saving.
4. **Sync Back** — Export only your newly rotated passwords in Chrome CSV format (`0o600`), import them into Google Password Manager, and auto-shred the temporary file—or let Bitwarden / KeePassXC adapters update automatically.

For component diagrams, state machines, and trust boundaries, see **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

---

## Key Capabilities

| Area | What You Get |
| --- | --- |
| **Zero-Knowledge AI & MCP** | `RedactionFirewall` strips raw, URL, Base64, HTML, and JSON secret & PII variants before any data leaves local memory. Built-in stdio MCP server (`vault-sentinel mcp`, **30 blind tools**) lets **Antigravity (`agy`)** or **Gemini CLI** run unified briefings, metadata updates, rotation, and Identity Shield workflows with zero API key. |
| **Smart Browser & Assisted Rotation** | Handles 1-step & 2-step logins, **open Shadow DOM** web components, adaptive password-policy regeneration, cookie/modal dismissal, W3C `/.well-known/change-password`, **automatic `change_password_url` learning**, pinned iframes, official `--browser-channel chrome\|msedge`, HITL 2FA/CAPTCHA pauses (with automatic assisted-fallback hints), and **zero-knowledge assisted system-browser rotation** (auto-clearing local clipboard). |
| **Multi-Source Leak Detection & Unified Briefing** | Combines **HIBP k-anonymity** (`Add-Padding: true`), **Blind Hygiene Audit** (HMAC reuse, entropy, patterns, age), local **Breach Alert Email Parsing** (`.eml` / `.mbox` / read-only IMAP), and **Identity Shield** scanning into a unified **Combined Security Score (`0–100`)** and `vault-sentinel briefing`. |
| **Zero-Friction Local UX & Diagnostics** | Interactive `vault-sentinel quickstart` onboarding wizard, `vault-sentinel config set` (`~/.vault-sentinel/config.json`, strictly forbidding raw secrets) so you never repeat `--passphrase-file` or `--browser-channel`, and `vault-sentinel doctor` environment & permission diagnostics. |
| **Lockout-Safe Vault Storage** | `Argon2id` (64 MiB, 3 iters, 4 lanes) + `AES-256-GCM` with `0o600` atomic `os.fsync()` + `os.replace()`. Two-phase `pending_password` staging verifies re-login before archiving the old password. |
| **Chrome, Bitwarden & KeePassXC Sync** | Imports multi-manager CSVs with deduplication and `--shred-source`. Exports rotated entries via `export-csv --wait-and-shred`, or updates **Bitwarden** and **KeePassXC** vaults directly. |
| **Identity Shield & Anti-Spam Defense** | Stores your encrypted identity profile (name, phones, emails, address) inside `default.vault`, registers all PII formatting variants in `RedactionFirewall`, correlates breached high-PII accounts & dark-web/broker alerts, prioritizes carrier SIM-swap/DNC/credit-freeze defenses, runs single or **batch Tier-1 data-broker opt-out campaigns** (14 curated brokers with 90-day rechecks), and generates `0o600` CCPA/GDPR deletion letters locally. |
| **Local-Only Dashboard & Audit Trail** | Loopback-only (`127.0.0.1`) FastAPI UI with strict CSP, view tabs (`All`, `Priorities`, `Credentials`, `Identity Shield`, `Audit Log`), keyboard shortcuts (`/` search, `r` refresh, `Esc`), 1-click zero-knowledge local clipboard copy, **Assisted Rotation modal**, live HITL prompts, and a tamper-evident `SHA-256` hash-chained `audit.jsonl`. |

---

## Quickstart

### 1. Install (Zero-Venv Setup — Recommended)

Run the one-command installer once. It creates an isolated `.venv`, installs Playwright Chromium, and registers a global `vault-sentinel` launcher so you **never have to activate `.venv` again**:

```powershell
# Windows PowerShell
.\scripts\install.ps1
```

```bash
# macOS / Linux
./scripts/install.sh
```

<details>
<summary><strong>Alternative: pipx / uv tool or Manual Virtualenv + install-cli</strong></summary>

```bash
# Option A: Install globally via pipx or uv
pipx install . && playwright install chromium
# or: uv tool install . && playwright install chromium

# Option B: Manual virtualenv + built-in global shim
python -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python -m playwright install chromium
vault-sentinel install-cli       # Adds global launcher (no venv activation needed afterward)

# Optional: enable direct Gemini Interactions API planner
pip install -e ".[gemini]"
```

</details>

### 2. One-Command Onboarding, Config & Diagnostics

```bash
# Guided 1-command onboarding (vault, chmod-600 passphrase file, config.json, Identity Shield, CLI shim)
vault-sentinel quickstart

# Or save non-secret defaults manually so you never repeat --passphrase-file or --browser-channel:
vault-sentinel config set --passphrase-file ~/.vault-sentinel/passphrase.txt --browser-channel chrome
vault-sentinel doctor

# Import an existing password manager CSV (with optional secure shredding)
vault-sentinel import-csv ~/Downloads/passwords.csv --shred-source
```

> [!TIP]
> By default, Vault Sentinel stores your encrypted vault at `~/.vault-sentinel/default.vault`, audit log at `~/.vault-sentinel/audit.jsonl`, and non-secret preferences at `~/.vault-sentinel/config.json` (`0o600`, strictly rejecting raw passphrases or API keys). Override anytime via CLI flags or environment variables (`VAULT_SENTINEL_VAULT`, `VAULT_SENTINEL_AUDIT_LOG`, `VAULT_SENTINEL_PASSPHRASE`, `VAULT_SENTINEL_PASSPHRASE_FILE`).

### 3. Unified Briefing, Scan & Triage

```bash
# Run unified HIBP k-anonymity + blind hygiene + Identity Shield + local .eml/.mbox scan
vault-sentinel scan --alerts-dir ~/alerts-eml/

# View your executive Combined Security Score, Quick Wins & top priorities (Vault + Identity + Audit)
vault-sentinel briefing

# Or view a credential-only risk-ranked remediation plan
vault-sentinel plan --min-severity medium
```

### 4. Rotate At-Risk Passwords

```bash
# Rotate a single credential handle (Playwright blind browser; auto-learns change_password_url)
vault-sentinel rotate cred_0123456789ab

# Assisted system-browser rotation for strict CAPTCHA / passkey / banking / SSO sites
vault-sentinel rotate-assisted cred_0123456789ab

# Autonomously rotate all high/critical credentials (hybrid fast-path + LLM escalation)
vault-sentinel auto-rotate --min-severity high --provider hybrid --verify-hibp
```

<details>
<summary><strong>Using Gemini API or Local Ollama / LM Studio</strong></summary>

```bash
# Gemini Interactions API (gemini-4-hydrogen, store=False, stateless thought continuity)
export GEMINI_API_KEY="your-key"
vault-sentinel rotate cred_0123456789ab --provider gemini

# 100% offline local LLM via Ollama / LM Studio / vLLM
vault-sentinel rotate cred_0123456789ab --provider local --base-url http://127.0.0.1:11434/v1 --model qwen2.5:14b
```

</details>

### 5. Launch the Local Dashboard or Background Daemon

```bash
# Serves exclusively on http://127.0.0.1:8765/ (with View Tabs, Priorities, Assisted Modal & local clipboard)
vault-sentinel dashboard --port 8765 --provider hybrid --open

# Periodic background monitoring (Vault + Identity Shield) & audit-chain verification
vault-sentinel daemon --interval 3600
vault-sentinel verify-audit
```

---

## Syncing with Chrome / Google Password Manager

Google Password Manager does not offer a public API for external tools to push password updates. Vault Sentinel bridges this safely with a **rotated-only CSV export** and automatic shredding:

```bash
vault-sentinel export-csv ~/Downloads/chrome-sync.csv --wait-and-shred
```

1. **Export safely** — Writes only newly rotated passwords (with `0o600` permissions) and immediately locks and zeroes the vault key in memory.
2. **Import into Chrome** — Open `chrome://password-manager/settings` (or `https://passwords.google.com/options`) → **Import passwords** → select `chrome-sync.csv`.
3. **Auto-shred** — Press **Enter** (or **Ctrl+C**) in your terminal and Vault Sentinel overwrites the temporary CSV with random bytes + zeros, `fsync`s, and deletes it.

You can also filter exports with `--since 2026-12-05`, target specific entries with `--handle <handle>`, export everything with `--all`, wipe any leftover CSV manually with `vault-sentinel shred <path>`, or pull Chrome-generated updates back into Vault Sentinel with `vault-sentinel import-csv <path> --update-existing --shred-source`.

> [!TIP]
> Prefer fully automatic sync with no CSV step? Use the built-in **Bitwarden** or **KeePassXC** vault adapters instead.

---

## Use with Antigravity or Gemini CLI (MCP)

Connect Vault Sentinel as a local stdio MCP server so **Antigravity (`agy`)**, **Gemini CLI**, or any MCP host acts as the planner using your existing sign-in—with **no `GEMINI_API_KEY` required** and zero plaintext leakage:

```bash
# Print ready-to-paste MCP client JSON (automatically reads ~/.vault-sentinel/config.json defaults)
vault-sentinel mcp-config

# Or pass an explicit chmod-600 passphrase file and browser channel:
vault-sentinel mcp-config --passphrase-file ~/.vault-sentinel/passphrase.txt --browser-channel chrome
```

Paste the printed `mcpServers` block into your MCP client config and prompt in plain English:
> *"Run a unified security briefing, show my Combined Score and Quick Wins, and rotate the highest-risk credential."*
> *"I've been getting spam calls that know my name and phone number — log this incident, scan my identity exposures, and guide me through locking down my phone and opting out of the top data brokers."*

When a site requires 2FA/MFA or a CAPTCHA, the browser pauses so you can complete verification directly in the open Chromium window—never paste OTP codes into chat. If a site blocks automated browsers altogether (such as strict Cloudflare Turnstile, hardware passkeys, or banking portals), `browser_inspect` flags `recommended_fallback: "assisted"` and the MCP server switches cleanly to **assisted system-browser rotation** (`rotation_assisted_start` / `rotation_assisted_copy`), copying your newly generated password directly to your local auto-clearing clipboard and opening the site in your regular browser—still with zero plaintext exposed to the AI.

---

## Identity Shield & Anti-Spam-Call Defense

Getting spam calls where callers already know your **name and phone number** usually traces back to **people-search data brokers** (Whitepages, TruePeopleSearch, FastPeopleSearch, USPhoneBook, Spokeo, BeenVerified, Intelius) and **breached telecom/retail/delivery accounts**. Vault Sentinel's zero-knowledge **Identity Shield** protects your personal identity without ever sharing raw PII with an LLM:

```bash
# 1. Encrypt your identity profile locally (registers all name/phone/email/address variants in RedactionFirewall)
vault-sentinel identity setup

# 2. Log spam calls & scan breached high-PII accounts + dark-web/broker alert emails
vault-sentinel identity log-spam --knew full_name --knew phone_number --impersonated carrier
vault-sentinel identity scan --alerts-dir ~/alerts-eml/

# 3. Get a prioritized action plan (SIM-swap lock, spam filter, National DNC, Tier-1 broker opt-outs, credit freezes)
vault-sentinel identity plan

# 4. Run a guided batch opt-out campaign across all Tier-1 (critical) people-search brokers with live score tracking
vault-sentinel identity opt-out-batch --tier critical

# 5. Or opt out of a single broker or write a local 0o600 CCPA/CPRA or GDPR Art. 17 deletion letter
vault-sentinel identity opt-out whitepages
vault-sentinel identity deletion-letter whitepages ~/Downloads/whitepages-ccpa.txt --framework ccpa
```

---

## Blind Rotation Flow

```mermaid
sequenceDiagram
    participant Agent as "BlindRotationAgent"
    participant Broker as "SecretBroker + Vault"
    participant LLM as "AI Planner (Blind)"
    participant Browser as "BlindBrowserSession"
    participant Site as "Target Website"

    Agent->>Broker: Stage 24-char CSPRNG pending_password
    Agent->>Browser: Navigate & inspect visible DOM + Shadow DOM (never reads .value)
    Browser-->>LLM: Scrubbed descriptors + opaque handle cred_...
    LLM-->>Agent: fill_secret(selector, handle, "pending_password")
    Agent->>Broker: Verify HTTPS + allowed_domains host pin
    Broker->>Browser: Inject secret directly into Playwright fill()
    Browser->>Site: Submit password change (pauses for HITL on 2FA/CAPTCHA)
    Agent->>Browser: Verify re-login in a fresh browser context
    Agent->>Broker: Commit rotation (archive old password & auto-learn change_password_url)
```

---

## CLI Reference

### Onboarding, Config & Unified Posture
| Command | Description |
| --- | --- |
| `vault-sentinel quickstart` | Interactive 1-command onboarding wizard (vault, chmod-600 passphrase file, `config.json`, Identity Shield, CLI shim). |
| `vault-sentinel briefing` | Unified zero-knowledge Security Posture Briefing (Combined Score, Vault Health, Identity Shield, Audit, Quick Wins & Top Priorities). |
| `vault-sentinel doctor` | Verify Python, vault/passphrase file permissions, audit chain, `config.json`, global CLI shim, Playwright, and MCP/AI readiness. |
| `vault-sentinel config show\|set\|reset` | Manage non-secret local defaults (`~/.vault-sentinel/config.json`; strictly rejects raw passphrases/secrets). |

### Vault Management
| Command | Description |
| --- | --- |
| `vault-sentinel init` | Create a new `Argon2id` + `AES-256-GCM` encrypted vault (`0o600`). |
| `vault-sentinel add` | Add a credential interactively or via `--password-env` (never echoes secrets). |
| `vault-sentinel edit <handle>` | Update site name, login/change URLs, pinned domains, or non-secret notes. |
| `vault-sentinel remove <handle>...` | Delete one or more entries, re-audit reuse, and reconcile unused secrets out of `RedactionFirewall`. |
| `vault-sentinel rekey` | Re-encrypt the vault with a new master passphrase and fresh `Argon2id` salt. |
| `vault-sentinel list` | Display risk-sorted blind credential views (`--filter`, `--json-out`). |
| `vault-sentinel status` | Inspect Vault Health Score, audit chain integrity, Playwright, and LLM readiness. |

### Import, Export & Shredding
| Command | Description |
| --- | --- |
| `vault-sentinel import-csv <path>` | Import Chrome, Google Password Manager, Bitwarden, or Firefox CSV (`--shred-source`, `--update-existing`). |
| `vault-sentinel export-csv <path>` | Export rotated (or `--all` / `--handle` / `--since`) entries to Chrome CSV (`0o600`, `--wait-and-shred`). |
| `vault-sentinel shred <path>` | Securely overwrite with random bytes & zeros, `fsync`, and delete a sensitive file. |

### Leak Detection & Triage
| Command | Description |
| --- | --- |
| `vault-sentinel scan` | Run HIBP k-anonymity, blind hygiene audit, Identity Shield correlation, and local `.eml`/`.mbox` alert scan. |
| `vault-sentinel parse-alert <eml>` | Strip PII from an `.eml` breach alert and flag matching vault handles. |
| `vault-sentinel plan` | Generate a blind risk-ranked remediation plan (`--min-severity`, `--json-out`). |

### Identity Shield & Anti-Spam-Call Defense
| Command | Description |
| --- | --- |
| `vault-sentinel identity setup` | Encrypt your local Identity Profile (name, phones, emails, address) and register PII variants in `RedactionFirewall`. |
| `vault-sentinel identity status` | Show blind Identity Protection Score (`0–100`), masked profile, active defenses, and broker opt-out counts. |
| `vault-sentinel identity scan` | Correlate breached high-PII vault accounts, PII blast radius, alert emails, and 90-day broker rechecks. |
| `vault-sentinel identity plan` | Generate a prioritized spam-call & identity-hardening plan (SIM-swap lock, DNC, Tier-1 opt-outs, credit freezes). |
| `vault-sentinel identity log-spam` | Record a spam call / smishing incident (what PII caller knew) to immediately escalate defenses and opt-outs. |
| `vault-sentinel identity brokers` | List the 14 curated data-broker removal targets and your current opt-out status (`--tier`). |
| `vault-sentinel identity opt-out <broker_id>` | Guided zero-knowledge opt-out in your system browser using an auto-clearing local clipboard. |
| `vault-sentinel identity opt-out-batch` | Guided batch opt-out campaign across un-removed brokers (`--tier critical\|high\|all`) with live score progress. |
| `vault-sentinel identity deletion-letter <broker_id> <out>` | Write a `0o600` CCPA/CPRA or GDPR Art. 17 deletion letter locally (zero stdout PII). |
| `vault-sentinel identity defense` | Inspect, toggle, or open official portals for SIM-swap lock, carrier filtering, National DNC, and credit freezes. |

### Password Rotation
| Command | Description |
| --- | --- |
| `vault-sentinel rotate <handle>` | Run blind Playwright rotation (`--provider`, `--browser-channel`, `--dry-run`, `--verify-hibp`, `--length`). |
| `vault-sentinel rotate-assisted <handle>` | Rotate in your real system browser with an auto-clearing local clipboard (`--clipboard-ttl`, `--custom-password`). |
| `vault-sentinel auto-rotate` | Autonomously triage and batch-rotate at-risk credentials (`--min-severity`, `--limit`, `--provider`, `--browser-channel`). |

### MCP, Dashboard, Daemon & Audit
| Command | Description |
| --- | --- |
| `vault-sentinel mcp` | Run the zero-knowledge stdio MCP server (**30 blind tools** across briefing, credentials, metadata, rotation & Identity Shield) for Antigravity (`agy`) and Gemini CLI. |
| `vault-sentinel mcp-config` | Print ready-to-paste `mcpServers` JSON configuration for your MCP client. |
| `vault-sentinel dashboard` | Launch loopback-only FastAPI dashboard (`--provider`, `--no-hibp`, `--open`). |
| `vault-sentinel daemon` | Run periodic background scanning across credentials & Identity Shield (`--interval`, `--once`, `--alerts-dir`). |
| `vault-sentinel systemd-unit` | Print a `systemd --user` service unit template for `daemon`. |
| `vault-sentinel install-cli` | Install a global `vault-sentinel` launcher shim so you never need to activate `.venv`. |
| `vault-sentinel uninstall-cli` | Remove the managed global `vault-sentinel` launcher shim. |
| `vault-sentinel verify-audit` | Recompute and verify the `SHA-256` hash chain of `audit.jsonl` (`--repair` archives a backup & re-chains concurrent-writer forks while refusing tampered records). |

---

<details>
<summary><strong>Repository Structure</strong></summary>

```text
vault-sentinel/
├── docs/
│   └── ARCHITECTURE.md          # System design, state machines & data-flow graphs
├── scripts/
│   ├── check_no_pii.py          # Repository privacy & secret scanner
│   ├── install.ps1              # One-command Windows installer + global CLI shim
│   └── install.sh               # One-command macOS/Linux installer + global CLI shim
├── src/vault_sentinel/
│   ├── agent.py                 # BlindRotationAgent orchestration, tool loop, relogin check & URL learning
│   ├── audit.py                 # SHA-256 hash-chained tamper-evident audit log
│   ├── briefing.py              # Unified SecurityBriefingService (Combined Score) & environment doctor
│   ├── broker.py                # SecretBroker (domain pinning, two-phase & adaptive regen)
│   ├── cli.py                   # Click CLI entrypoint (quickstart, briefing, doctor, config, vault, MCP & identity)
│   ├── clipboard.py             # EphemeralClipboard (SHA-256-guarded auto-clearing local clipboard)
│   ├── config.py                # Non-secret local preferences (~/.vault-sentinel/config.json, 0o600)
│   ├── crypto.py                # Argon2id, AES-256-GCM, CSPRNG, HMAC-SHA-256
│   ├── daemon.py                # Unified Vault + Identity monitoring daemon & systemd unit generator
│   ├── identity.py              # Zero-knowledge Identity Shield, broker catalog & CCPA/GDPR letters
│   ├── launcher.py              # Zero-venv cross-platform global CLI shim installer
│   ├── mcp_server.py            # Zero-knowledge stdio MCP server (30 blind tools) for agy / MCP hosts
│   ├── models.py                # VaultEntry, IdentityProfile, Blind views, Remediation & Health models
│   ├── orchestrator.py          # Blind risk triage & autonomous batch remediation campaigns
│   ├── policy.py                # Adaptive target-site password policy parser
│   ├── redaction.py             # RedactionFirewall (multi-encoding secret & PII scrubber)
│   ├── browser/                 # BlindBrowserSession (Playwright, Shadow DOM, overlays, iframes, well-known)
│   ├── dashboard/               # Loopback FastAPI app + strict-CSP UI (Priorities, Assisted Modal, Identity Shield)
│   ├── detectors/               # HIBP k-anonymity, blind hygiene, email alert parser
│   ├── llm/                     # Hybrid, Gemini Interactions API, Local OpenAI, Deterministic
│   └── vault/                   # LocalEncryptedVault, KeePassXC/Bitwarden adapters, CSV importer/exporter
├── tests/                       # Unit, adversarial zero-knowledge, Identity Shield, MCP, Shadow DOM & E2E suite
├── README.md
└── SECURITY.md                  # Trust model, cryptographic spec & anti-exfiltration controls
```

</details>

<details>
<summary><strong>Running Tests & Privacy Guard</strong></summary>

```bash
# macOS / Linux
python scripts/check_no_pii.py
PYTHONPATH=src python -m unittest discover -s tests -v
```

```powershell
# Windows PowerShell
$env:PYTHONPATH="src"
python scripts/check_no_pii.py
python -m unittest discover -s tests -v
```

</details>

---

## Learn More & License

| Document | Focus |
| --- | --- |
| **[README.md](README.md)** | Quickstart, Chrome sync workflow, MCP setup, and CLI reference |
| **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** | Component diagrams, rotation state machine, leak pipeline, and module map |
| **[SECURITY.md](SECURITY.md)** | Data-visibility matrix, cryptographic spec, and threat-to-mitigation controls |

Released under the **[MIT License](LICENSE)**.
