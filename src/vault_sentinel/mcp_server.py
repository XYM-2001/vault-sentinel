"""Zero-knowledge Model Context Protocol (MCP) stdio server for Vault Sentinel.

Allows external AI agents — such as Antigravity (agy), Gemini CLI, or any
MCP-compatible host — to act as the agentic reasoning brain for scanning,
risk triage, and interactive password rotation WITHOUT a separate Gemini API
key and WITHOUT ever receiving plaintext passwords, unmasked usernames, OTP
codes, or vault master passphrases.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import json
import pathlib
import secrets
import shutil
import sys
from typing import Any, Callable, Literal, Optional, TextIO
from urllib.parse import urlparse
import webbrowser

from . import __version__
from .agent import (
    detect_change_password_url,
    persist_learned_change_url,
    verify_relogin_detailed,
)
from .briefing import SecurityBriefingService
from .broker import DomainPinningError, SecretBroker
from .browser.blind_browser import BlindBrowserSession
from .clipboard import (
    ClipboardError,
    DEFAULT_CLIPBOARD_TTL_SECONDS,
    EphemeralClipboard,
)
from .daemon import SentinelDaemon
from .detectors.hygiene import PasswordHygieneAuditor
from .identity import (
    DEFENSE_PORTALS,
    IdentityShieldService,
    assert_broker_url_allowed,
    get_broker_entry,
)
from .llm.deterministic import DeterministicRuleProvider
from .models import (
    BrokerOptOutStatus,
    PasswordPolicy,
    PiiFieldType,
    compute_vault_health_score,
    utc_now_iso,
)
from .orchestrator import RemediationOrchestrator, SeverityLevel, score_credential_risk
from .redaction import SecretLeakDetectedError


SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2025-03-26"
MAX_REGENERATIONS_PER_SESSION = 4

MCP_SERVER_INSTRUCTIONS = """Vault Sentinel Zero-Knowledge MCP Server.

Security Boundary:
- You NEVER see plaintext passwords, unmasked usernames, OTP codes, master passphrases, or raw
  personal identity PII (full name, phone numbers, email addresses, street address).
- You receive only opaque credential handles (`cred_...`), masked labels (`J*** D***`, `***-***-4567`,
  `a***@example.com`), pinned domains, risk triage scores, and scrubbed page descriptors.
- All outputs pass through `RedactionFirewall` before leaving the local trusted process.
- NEVER ask the user to type raw passwords, OTP codes, full phone numbers, or home addresses into chat.
  To configure or update their encrypted Identity Profile, direct them to run `vault-sentinel identity setup`
  in their local terminal (or use the loopback dashboard).

Recommended First Step (Unified Posture):
- Call `sentinel_briefing` for a single executive snapshot combining Vault Health Score, Identity
  Protection Score, audit-chain status, quick wins, and a deduplicated top-priority action queue.

Recommended Credential Rotation Workflow:
1. Triage: Call `sentinel_briefing`, `vault_scan` (optional), and `vault_plan` or `vault_list` to find at-risk handles.
   Use `vault_edit_metadata` to safely save a known `change_password_url` or add a user-approved sibling auth domain
   (`add_allowed_domain`) without ever touching secrets.
2. Start rotation: Call `rotation_start(handle=...)` to stage a CSPRNG `pending_password` inside
   the encrypted vault and open the pinned login page in Playwright.
3. Drive the form blindly:
   - Use `browser_fill_secret(session_id, selector, slot)` with `slot` in
     {"username", "current_password", "pending_password"} to inject secrets directly inside Playwright.
   - Use `browser_click`, `browser_navigate`, `browser_dismiss_overlays`,
     `browser_probe_well_known`, `browser_press_key`, `browser_scroll`, `browser_wait`, and
     `browser_inspect` to navigate through login and change-password flows (supports open Shadow DOM
     components and pinned same-domain iframes).
   - If the site rejects the generated password due to length or character restrictions, call
     `rotation_regenerate_candidate` with the adapted constraints and retry.
4. Human-in-the-Loop (2FA / MFA / CAPTCHA) & Assisted Fallback:
   - If `hitl_blocker` is `"mfa_required"` or `"captcha_detected"`, STOP and ask the user to
     complete verification directly in the open browser window (never ask the user to paste OTP
     codes into chat and never attempt to bypass CAPTCHAs). Once the user confirms, call
     `browser_inspect` and continue.
   - If `recommended_fallback` is `"assisted"` or a site rejects Playwright's automated browser
     (e.g., strict Cloudflare Turnstile, hardware passkeys, banking/SSO gates), abort the Playwright
     session cleanly with `rotation_finish(session_id, success=false)` and call
     `rotation_assisted_start(handle=...)`. This stages a strong `pending_password`, copies it
     directly to the user's local OS clipboard (with auto-clear), and opens the site in their
     real system browser — still with ZERO plaintext exposed to you. Use
     `rotation_assisted_copy(session_id, slot=...)` if the user needs their current password,
     username, or new password re-copied locally.
5. Finish safely:
   - Call `rotation_finish(session_id, success=true, summary=...)` once the site confirms the
     password change. For Playwright sessions, Vault Sentinel verifies re-login in a fresh
     browser context before committing the new password, archiving the old password, and
     automatically remembering any newly discovered `change_password_url`. If fresh-context
     re-login hits a CAPTCHA/MFA gate (`status="relogin_hitl_blocked"`), the session stays open —
     confirm with the user that the site showed password change success, then re-call
     `rotation_finish(session_id, success=true, verify_relogin=false)`.
   - If blocked or canceled, call `rotation_finish(session_id, success=false, summary=...)` to
     abort cleanly, clear the clipboard, and close the browser while keeping the old password intact.

Recommended Identity Shield & Anti-Spam-Call Workflow:
1. Diagnose: If the user reports spam calls/smishing (e.g., callers knowing their name & phone),
   call `identity_log_spam`, `identity_scan`, and `identity_plan`.
2. Protect immediately: Guide the user through top priorities (Carrier SIM-swap/port-out lock,
   Carrier spam call filtering, FTC National Do Not Call Registry, breached telecom/retail account
   rotations, and credit freezes) using `identity_defense_update(open_portal=true)` to open official
   portals and track completed defenses.
3. Remove data-broker listings blindly: Call `identity_optout_start(broker_id=...)` to open the
   verified official opt-out URL in the user's system browser and copy a selected PII field locally
   to their auto-clearing clipboard. Use `identity_optout_copy(broker_id=..., field=...)` to copy
   additional fields (`full_name`, `phone_number`, `email_address`, `street_address`, `ccpa_letter`,
   `gdpr_letter`) locally without ever exposing PII to you, then record completion via
   `identity_optout_update(broker_id=..., status="removed"|"verification_pending"|"not_listed")`."""


def _tool_spec(
    name: str,
    description: str,
    properties: dict[str, Any],
    required: Optional[list[str]] = None,
    *,
    read_only: bool = False,
    destructive: bool = False,
    idempotent: bool = False,
    open_world: bool = False,
) -> dict[str, Any]:
    return {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required or [],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": destructive,
            "idempotentHint": idempotent,
            "openWorldHint": open_world,
        },
    }


MCP_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    _tool_spec(
        "sentinel_briefing",
        "Return a unified zero-knowledge Security Posture Briefing combining Vault Health Score, Identity Protection Score, audit-chain status, quick wins, and a deduplicated top-priority action queue across credentials and Identity Shield.",
        {
            "max_actions": {
                "type": "integer",
                "minimum": 1,
                "maximum": 30,
                "description": "Maximum number of unified priority actions to return (defaults to 12).",
            },
        },
        read_only=True,
        idempotent=True,
    ),
    _tool_spec(
        "vault_list",
        "List blind credential metadata (opaque handles, masked usernames, pinned domains, compromise & hygiene flags) and overall Vault Health Score.",
        {
            "filter": {
                "type": "string",
                "enum": ["all", "compromised", "hygiene", "at_risk", "pending", "healthy"],
                "description": "Optional status filter (defaults to 'all').",
            },
        },
        read_only=True,
        idempotent=True,
    ),
    _tool_spec(
        "vault_get",
        "Get blind metadata and computed risk priority score for a single credential handle.",
        {
            "handle": {"type": "string", "description": "Opaque credential handle (e.g. cred_...)."},
        },
        required=["handle"],
        read_only=True,
        idempotent=True,
    ),
    _tool_spec(
        "vault_edit_metadata",
        "Update non-secret metadata for an existing credential handle (site_name, login_url, change_password_url, add_allowed_domain, notes_redacted). Never reads, returns, or modifies passwords or usernames.",
        {
            "handle": {"type": "string", "description": "Opaque credential handle (e.g. cred_...)."},
            "site_name": {"type": "string", "description": "Optional updated display name."},
            "login_url": {"type": "string", "description": "Optional updated http(s) login URL."},
            "change_password_url": {
                "type": "string",
                "description": "Optional updated http(s) change-password URL (pass empty string to clear).",
            },
            "add_allowed_domain": {
                "type": "string",
                "description": "Optional user-approved sibling auth/SSO hostname to append to allowed_domains (e.g. 'id.example.com').",
            },
            "notes_redacted": {"type": "string", "description": "Optional non-secret note."},
        },
        required=["handle"],
        read_only=False,
        idempotent=True,
    ),
    _tool_spec(
        "vault_scan",
        "Run HIBP k-anonymity breach check (5-char SHA-1 prefix only), local blind HMAC hygiene audit, and configured local email alert scan.",
        {
            "hibp_enabled": {
                "type": "boolean",
                "description": "Enable or disable online HIBP k-anonymity lookup for this scan.",
            },
        },
        read_only=False,
        idempotent=True,
        open_world=True,
    ),
    _tool_spec(
        "vault_plan",
        "Generate a blind risk-ranked remediation plan ordered by severity and priority score.",
        {
            "min_severity": {
                "type": "string",
                "enum": ["critical", "high", "medium", "low"],
                "description": "Minimum severity threshold (defaults to 'medium').",
            },
            "include_healthy": {
                "type": "boolean",
                "description": "Include credentials with no active risk signals (defaults to false).",
            },
        },
        read_only=True,
        idempotent=True,
    ),
    _tool_spec(
        "audit_verify",
        "Verify the SHA-256 hash chain integrity of the tamper-evident audit log and return recent sanitized events.",
        {
            "limit": {
                "type": "integer",
                "minimum": 0,
                "maximum": 200,
                "description": "Number of most recent audit events to include (defaults to 20).",
            },
        },
        read_only=True,
        idempotent=True,
    ),
    _tool_spec(
        "rotation_start",
        "Stage a CSPRNG pending_password inside the vault, enforce domain pinning, launch a blind Playwright browser session, and open the target login page.",
        {
            "handle": {"type": "string", "description": "Opaque credential handle to rotate."},
            "length": {
                "type": "integer",
                "minimum": 8,
                "maximum": 128,
                "description": "Initial generated password length (defaults to 24).",
            },
            "include_symbols": {
                "type": "boolean",
                "description": "Include symbols in initial generated password (defaults to true).",
            },
            "verify_hibp": {
                "type": "boolean",
                "description": "Verify generated candidate against HIBP k-anonymity (defaults to false).",
            },
            "dry_run": {
                "type": "boolean",
                "description": "Validate domain pinning and candidate generation without launching a browser (defaults to false).",
            },
        },
        required=["handle"],
        read_only=False,
        open_world=True,
    ),
    _tool_spec(
        "browser_inspect",
        "Inspect sanitized page notices, password policy hints, visible form inputs (zero .value reads), clickable actions, pinned same-origin iframes, and HITL blockers.",
        {
            "session_id": {"type": "string", "description": "Active rotation session ID returned by rotation_start."},
        },
        required=["session_id"],
        read_only=True,
        open_world=True,
    ),
    _tool_spec(
        "browser_navigate",
        "Navigate the active blind browser session to a pinned HTTPS URL (verifies domain pinning before and after redirects).",
        {
            "session_id": {"type": "string", "description": "Active rotation session ID."},
            "url": {"type": "string", "description": "Target URL within the credential's allowed_domains."},
        },
        required=["session_id", "url"],
        read_only=False,
        open_world=True,
    ),
    _tool_spec(
        "browser_fill_secret",
        "Inject a vault secret directly into a form input inside Playwright without ever exposing plaintext to the LLM (enforces domain pinning on main frame and child iframes).",
        {
            "session_id": {"type": "string", "description": "Active rotation session ID."},
            "selector": {"type": "string", "description": "CSS selector returned by browser_inspect."},
            "slot": {
                "type": "string",
                "enum": ["username", "current_password", "pending_password"],
                "description": "Which secret slot from the active credential handle to inject.",
            },
        },
        required=["session_id", "selector", "slot"],
        read_only=False,
        open_world=True,
    ),
    _tool_spec(
        "browser_click",
        "Click a button or link selector (main frame or pinned child iframe), re-verify domain pinning, and return the updated sanitized page state.",
        {
            "session_id": {"type": "string", "description": "Active rotation session ID."},
            "selector": {"type": "string", "description": "CSS selector returned by browser_inspect."},
        },
        required=["session_id", "selector"],
        read_only=False,
        open_world=True,
    ),
    _tool_spec(
        "browser_dismiss_overlays",
        "Safely dismiss visible cookie banners or non-authentication modal overlays (never touches dialogs containing password inputs).",
        {
            "session_id": {"type": "string", "description": "Active rotation session ID."},
        },
        required=["session_id"],
        read_only=False,
        open_world=True,
    ),
    _tool_spec(
        "browser_probe_well_known",
        "Probe the W3C /.well-known/change-password endpoint on the active pinned origin and restore the prior page if unavailable.",
        {
            "session_id": {"type": "string", "description": "Active rotation session ID."},
        },
        required=["session_id"],
        read_only=False,
        open_world=True,
    ),
    _tool_spec(
        "browser_press_key",
        "Press a safe navigation or form-submission key and return the updated sanitized page state.",
        {
            "session_id": {"type": "string", "description": "Active rotation session ID."},
            "key": {
                "type": "string",
                "enum": ["Enter", "Escape", "Tab", "Space", "ArrowDown", "ArrowUp"],
                "description": "Allowed safe keyboard key.",
            },
        },
        required=["session_id", "key"],
        read_only=False,
        open_world=True,
    ),
    _tool_spec(
        "browser_scroll",
        "Scroll the browser viewport up or down to reveal off-screen controls and return updated page descriptors.",
        {
            "session_id": {"type": "string", "description": "Active rotation session ID."},
            "direction": {
                "type": "string",
                "enum": ["down", "up"],
                "description": "Scroll direction (defaults to 'down').",
            },
        },
        required=["session_id"],
        read_only=False,
        open_world=True,
    ),
    _tool_spec(
        "browser_wait",
        "Wait briefly for SPA/XHR transitions to settle, re-verify domain pinning, and return updated page descriptors.",
        {
            "session_id": {"type": "string", "description": "Active rotation session ID."},
            "timeout_ms": {
                "type": "integer",
                "minimum": 100,
                "maximum": 8000,
                "description": "Wait timeout in milliseconds (defaults to 2000).",
            },
        },
        required=["session_id"],
        read_only=True,
        open_world=True,
    ),
    _tool_spec(
        "rotation_regenerate_candidate",
        "Adaptively regenerate the staged pending_password inside the vault to satisfy target-site length or character restrictions (capped at 4 regenerations per session).",
        {
            "session_id": {"type": "string", "description": "Active rotation session ID."},
            "length": {
                "type": "integer",
                "minimum": 8,
                "maximum": 128,
                "description": "Adapted password length.",
            },
            "include_symbols": {
                "type": "boolean",
                "description": "Whether to include symbols in the adapted password.",
            },
            "allowed_symbols": {
                "type": "string",
                "description": "Optional explicit subset of allowed symbol characters.",
            },
            "reason": {
                "type": "string",
                "description": "Short non-secret description of the site policy constraint.",
            },
        },
        required=["session_id", "length", "include_symbols"],
        read_only=False,
    ),
    _tool_spec(
        "rotation_assisted_start",
        "Start a zero-knowledge assisted rotation in the user's real default system browser (ideal for strict CAPTCHA/Turnstile, passkey, banking, or SSO sites). Stages a CSPRNG pending_password inside the vault, copies it directly to the local OS clipboard with auto-clear, and opens the site locally without ever exposing plaintext to the LLM.",
        {
            "handle": {"type": "string", "description": "Opaque credential handle to rotate."},
            "length": {
                "type": "integer",
                "minimum": 8,
                "maximum": 128,
                "description": "Initial generated password length (defaults to 24).",
            },
            "include_symbols": {
                "type": "boolean",
                "description": "Include symbols in initial generated password (defaults to true).",
            },
            "verify_hibp": {
                "type": "boolean",
                "description": "Verify generated candidate against HIBP k-anonymity (defaults to false).",
            },
            "copy_to_clipboard": {
                "type": "boolean",
                "description": "Copy staged pending_password to local OS clipboard with auto-clear (defaults to true).",
            },
            "clipboard_ttl_seconds": {
                "type": "integer",
                "minimum": 5,
                "maximum": 300,
                "description": "Seconds before local clipboard auto-clears if unchanged (defaults to 45).",
            },
            "open_browser": {
                "type": "boolean",
                "description": "Open the pinned change-password or login URL in the user's default system browser (defaults to true).",
            },
        },
        required=["handle"],
        read_only=False,
        open_world=True,
    ),
    _tool_spec(
        "rotation_assisted_copy",
        "Copy a secret slot (pending_password, current_password, or username) from an active rotation session directly to the user's local OS clipboard with auto-clear — never returns plaintext to the LLM.",
        {
            "session_id": {"type": "string", "description": "Active rotation session ID."},
            "slot": {
                "type": "string",
                "enum": ["pending_password", "current_password", "username"],
                "description": "Secret slot to copy locally (defaults to 'pending_password').",
            },
            "clipboard_ttl_seconds": {
                "type": "integer",
                "minimum": 5,
                "maximum": 300,
                "description": "Seconds before local clipboard auto-clears if unchanged (defaults to 45).",
            },
        },
        required=["session_id"],
        read_only=True,
    ),
    _tool_spec(
        "rotation_finish",
        "Finish a blind or assisted rotation session. When success=true, verifies re-login in a fresh browser context for Playwright sessions (unless verify_relogin=false), commits the new password, archives the old password, re-audits password reuse, clears the ephemeral clipboard, and closes the browser. If fresh-context re-login hits a CAPTCHA/MFA gate, keeps the session open and returns status='relogin_hitl_blocked'. When success=false, aborts cleanly and preserves the old password.",
        {
            "session_id": {"type": "string", "description": "Active rotation session ID."},
            "success": {
                "type": "boolean",
                "description": "True if the target site confirmed the password change; false to abort.",
            },
            "summary": {
                "type": "string",
                "description": "Short non-secret summary of the rotation outcome.",
            },
            "verify_relogin": {
                "type": "boolean",
                "description": "Verify username + pending_password in a clean browser context before committing (defaults to true for Playwright sessions; ignored for assisted sessions).",
            },
        },
        required=["session_id", "success"],
        read_only=False,
        open_world=True,
    ),
    _tool_spec(
        "identity_status",
        "Return blind Identity Shield status: masked identity profile, 0-100 Identity Protection Score, open exposures, spam call log summary, defense checklist, and data-broker opt-out tracker (zero raw PII).",
        {},
        read_only=True,
        idempotent=True,
    ),
    _tool_spec(
        "identity_scan",
        "Run a zero-knowledge Identity Exposure Scan correlating compromised high-PII vault accounts, PII reuse blast radius, configured local dark-web/breach alert emails, and 90-day data-broker recheck timers.",
        {},
        read_only=False,
        idempotent=True,
    ),
    _tool_spec(
        "identity_plan",
        "Generate a prioritized Identity Protection & Anti-Spam-Call Action Plan (carrier SIM-swap lock, spam filters, FTC Do Not Call, breached high-PII account rotations, Tier-1 people-search opt-outs, credit freezes, and aliasing).",
        {
            "max_actions": {
                "type": "integer",
                "minimum": 1,
                "maximum": 40,
                "description": "Maximum number of prioritized actions to return (defaults to 20).",
            },
        },
        read_only=True,
        idempotent=True,
    ),
    _tool_spec(
        "identity_log_spam",
        "Log a blind spam call, smishing text, or phishing contact (which PII classes the caller knew, impersonated org, optional caller last-4 digits) to immediately escalate relevant anti-spam defenses and people-search opt-outs.",
        {
            "channel": {
                "type": "string",
                "enum": ["phone_call", "sms_smishing", "voicemail", "email_phishing"],
                "description": "Contact channel (defaults to 'phone_call').",
            },
            "caller_known_pii": {
                "type": "array",
                "items": {
                    "type": "string",
                    "enum": [
                        "full_name",
                        "phone_number",
                        "email_address",
                        "home_address",
                        "date_of_birth",
                        "ssn",
                        "financial",
                    ],
                },
                "description": "PII categories the spammer/caller appeared to know (defaults to ['full_name', 'phone_number']).",
            },
            "impersonated_org": {
                "type": "string",
                "description": "Optional non-PII organization or scam category impersonated (e.g. 'bank', 'carrier', 'delivery').",
            },
            "caller_last4": {
                "type": "string",
                "description": "Optional last 4 digits of spoofed caller ID only (never full personal numbers).",
            },
            "notes": {
                "type": "string",
                "description": "Optional short non-PII note about the incident.",
            },
        },
        read_only=False,
    ),
    _tool_spec(
        "identity_parse_alert",
        "Parse a pasted dark-web monitoring alert, data-broker notice, or identity breach notification locally; detects exposed PII categories, strips ALL raw PII, and records an anonymized IdentityExposure.",
        {
            "alert_text": {
                "type": "string",
                "description": "Raw alert text or email body to analyze locally and strip of PII.",
            },
            "subject": {
                "type": "string",
                "description": "Optional subject line of the alert.",
            },
        },
        required=["alert_text"],
        read_only=False,
    ),
    _tool_spec(
        "identity_optout_start",
        "Start a zero-knowledge assisted data-broker opt-out: validates the official pinned broker removal URL, opens it in the user's real system browser, optionally copies one encrypted PII field locally to the auto-clearing clipboard, and tracks opt-out status.",
        {
            "broker_id": {
                "type": "string",
                "description": "Catalog broker ID (e.g. 'whitepages', 'truepeoplesearch', 'fastpeoplesearch', 'usphonebook', 'spokeo', 'beenverified', 'intelius', 'radaris', 'peoplefinders', 'nuwber', 'cyberbackgroundchecks', 'mylife', 'lexisnexis', 'acxiom').",
            },
            "copy_field": {
                "type": "string",
                "enum": [
                    "none",
                    "full_name",
                    "phone_number",
                    "email_address",
                    "street_address",
                    "city_state_zip",
                    "ccpa_letter",
                    "gdpr_letter",
                ],
                "description": "Optional encrypted PII field or legal deletion letter to copy locally to the auto-clearing clipboard (defaults to 'full_name' if profile is configured, else 'none').",
            },
            "clipboard_ttl_seconds": {
                "type": "integer",
                "minimum": 5,
                "maximum": 300,
                "description": "Seconds before the local clipboard auto-clears (defaults to 45).",
            },
            "open_browser": {
                "type": "boolean",
                "description": "Open the verified official broker opt-out URL in the user's default system browser (defaults to true).",
            },
        },
        required=["broker_id"],
        read_only=False,
        open_world=True,
    ),
    _tool_spec(
        "identity_optout_copy",
        "Copy an encrypted identity profile field or locally rendered CCPA/GDPR deletion letter directly to the user's local auto-clearing OS clipboard (zero PII returned to the LLM).",
        {
            "field": {
                "type": "string",
                "enum": [
                    "full_name",
                    "phone_number",
                    "email_address",
                    "street_address",
                    "city_state_zip",
                    "ccpa_letter",
                    "gdpr_letter",
                ],
                "description": "Which encrypted identity field or legal deletion letter to copy locally.",
            },
            "broker_id": {
                "type": "string",
                "description": "Required when field is 'ccpa_letter' or 'gdpr_letter'; optional context otherwise.",
            },
            "clipboard_ttl_seconds": {
                "type": "integer",
                "minimum": 5,
                "maximum": 300,
                "description": "Seconds before local clipboard auto-clears (defaults to 45).",
            },
        },
        required=["field"],
        read_only=False,
    ),
    _tool_spec(
        "identity_optout_update",
        "Update a data broker's opt-out status, schedule a 90-day re-scrape recheck when marked removed, clear the local clipboard, and return the updated Identity Protection Score.",
        {
            "broker_id": {"type": "string", "description": "Catalog broker ID."},
            "status": {
                "type": "string",
                "enum": [
                    "unverified",
                    "listed",
                    "opt_out_in_progress",
                    "verification_pending",
                    "removed",
                    "recheck_due",
                    "not_listed",
                ],
                "description": "Updated broker opt-out status.",
            },
            "notes": {"type": "string", "description": "Optional short non-PII note (e.g. confirmation date)."},
        },
        required=["broker_id", "status"],
        read_only=False,
    ),
    _tool_spec(
        "identity_defense_update",
        "Update Spam-Call & Identity Hardening checklist flags (SIM-swap lock, carrier spam filter, National DNC, Equifax/Experian/TransUnion credit freezes, phone/email aliasing) and optionally open an official defense portal in the system browser.",
        {
            "national_dnc_registered": {"type": "boolean"},
            "carrier_spam_filter_enabled": {"type": "boolean"},
            "carrier_sim_lock_enabled": {"type": "boolean"},
            "credit_freeze_equifax": {"type": "boolean"},
            "credit_freeze_experian": {"type": "boolean"},
            "credit_freeze_transunion": {"type": "boolean"},
            "phone_aliasing_enabled": {"type": "boolean"},
            "email_aliasing_enabled": {"type": "boolean"},
            "open_portal": {
                "type": "string",
                "enum": [
                    "national_dnc_registered",
                    "carrier_spam_filter_enabled",
                    "carrier_sim_lock_enabled",
                    "credit_freeze_equifax",
                    "credit_freeze_experian",
                    "credit_freeze_transunion",
                ],
                "description": "Optional official defense portal key to open in the user's system browser.",
            },
        },
        read_only=False,
        open_world=True,
    ),
]


@dataclass
class ActiveRotationSession:
    session_id: str
    handle: str
    browser: Optional[BlindBrowserSession]
    policy: PasswordPolicy
    mode: Literal["playwright", "assisted"] = "playwright"
    verify_hibp: bool = False
    regeneration_count: int = 0
    steps: int = 0
    clipboard_ttl_seconds: int = DEFAULT_CLIPBOARD_TTL_SECONDS
    learned_change_url: Optional[str] = None
    started_at: str = field(default_factory=utc_now_iso)


class VaultSentinelMCPServer:
    """Zero-knowledge MCP JSON-RPC 2.0 server backed by SecretBroker & Playwright."""

    def __init__(
        self,
        broker: SecretBroker,
        *,
        headless: bool = True,
        browser_channel: Optional[str] = None,
        default_hibp_enabled: bool = True,
        alerts_dir: Optional[str | pathlib.Path] = None,
        hygiene: Optional[PasswordHygieneAuditor] = None,
        clipboard: Optional[EphemeralClipboard] = None,
        system_browser_opener: Optional[Callable[[str], Any]] = None,
    ) -> None:
        self.broker = broker
        self.headless = headless
        self.browser_channel = browser_channel
        self.default_hibp_enabled = default_hibp_enabled
        self.alerts_dir = pathlib.Path(alerts_dir) if alerts_dir else None
        self.hygiene = hygiene or PasswordHygieneAuditor()
        self.identity = IdentityShieldService(broker)
        self.briefing = SecurityBriefingService(broker)
        self.clipboard = clipboard or EphemeralClipboard()
        self._system_browser_opener: Callable[[str], Any] = system_browser_opener or webbrowser.open_new_tab
        self._sessions: dict[str, ActiveRotationSession] = {}
        self._handle_to_session: dict[str, str] = {}
        self._tool_names = {t["name"] for t in MCP_TOOL_DEFINITIONS}

    @property
    def active_session_ids(self) -> list[str]:
        return list(self._sessions.keys())

    def list_tools(self) -> list[dict[str, Any]]:
        return list(MCP_TOOL_DEFINITIONS)

    def _get_session(self, session_id: str) -> ActiveRotationSession:
        sid = str(session_id or "").strip()
        session = self._sessions.get(sid)
        if session is None:
            raise ValueError(f"Unknown or closed rotation session_id '{sid}'.")
        return session

    def _track_change_url(self, session: ActiveRotationSession, page: Any) -> None:
        try:
            view = self.broker.get_credential_view(session.handle)
        except Exception:
            return
        cand = detect_change_password_url(page, view.login_url)
        if cand:
            session.learned_change_url = cand

    @staticmethod
    def _require_browser(session: ActiveRotationSession) -> BlindBrowserSession:
        if session.browser is None:
            raise ValueError(
                f"Session '{session.session_id}' is running in assisted system-browser mode (no Playwright tab). "
                "Use rotation_assisted_copy, rotation_regenerate_candidate, or rotation_finish."
            )
        return session.browser

    def _copy_slot_to_clipboard(
        self,
        handle: str,
        slot: Literal["pending_password", "current_password", "username"],
        ttl_seconds: int,
    ) -> tuple[bool, int, Optional[str]]:
        entry = self.broker.vault.get_trusted_entry(handle)
        if slot == "pending_password":
            secret_value = entry.pending_password or ""
            if not secret_value:
                raise ValueError(f"No pending_password is staged for handle {handle}.")
        elif slot == "current_password":
            secret_value = entry.current_password
        elif slot == "username":
            secret_value = entry.username
        else:
            raise ValueError(f"Unsupported clipboard slot '{slot}'.")
        try:
            effective_ttl = self.clipboard.copy_ephemeral(secret_value, ttl_seconds=ttl_seconds)
            return True, effective_ttl, None
        except ClipboardError as exc:
            return False, ttl_seconds, str(exc)

    async def _close_session(self, session_id: str, *, abort_reason: Optional[str] = None) -> None:
        session = self._sessions.pop(session_id, None)
        if session is None:
            return
        if self._handle_to_session.get(session.handle) == session_id:
            self._handle_to_session.pop(session.handle, None)
        self.clipboard.clear_if_matching()
        if session.browser is not None:
            try:
                await session.browser.__aexit__(None, None, None)
            except Exception:
                pass
        if abort_reason is not None:
            try:
                self.broker.abort_rotation(session.handle, reason=abort_reason)
            except Exception:
                pass

    async def close(self) -> None:
        """Abort any uncommitted active sessions, clear clipboard, and shut down Playwright."""
        for sid in list(self._sessions.keys()):
            await self._close_session(sid, abort_reason="mcp_server_shutdown")
        self.clipboard.close()

    async def call_tool(self, name: str, arguments: Optional[dict[str, Any]] = None) -> tuple[dict[str, Any], bool]:
        """Execute a blind MCP tool and return (sanitized_payload, is_error)."""
        args = arguments if isinstance(arguments, dict) else {}
        try:
            payload = await self._dispatch_tool(name, args)
            scrubbed = self.broker.sanitize_for_llm(payload, context=f"mcp.tool:{name}")
            return (scrubbed if isinstance(scrubbed, dict) else {"result": scrubbed}), False
        except (DomainPinningError, SecretLeakDetectedError) as sec_exc:
            safe_msg = str(
                self.broker.sanitize_for_llm(
                    f"{type(sec_exc).__name__}: {sec_exc}",
                    context=f"mcp.security_error:{name}",
                )
            )
            return {"error": safe_msg, "error_type": type(sec_exc).__name__}, True
        except Exception as exc:
            safe_msg = str(
                self.broker.sanitize_for_llm(
                    f"{type(exc).__name__}: {exc}",
                    context=f"mcp.error:{name}",
                )
            )
            return {"error": safe_msg, "error_type": type(exc).__name__}, True

    async def _dispatch_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "sentinel_briefing":
            max_actions = max(1, min(int(args.get("max_actions", 12)), 30))
            briefing = self.briefing.build_briefing(max_actions=max_actions)
            return briefing.model_dump()

        if name == "vault_list":
            filt = str(args.get("filter") or "all").lower()
            all_views = self.broker.list_credentials()
            health_score = compute_vault_health_score(all_views)
            if filt == "compromised":
                views = [v for v in all_views if v.compromised]
            elif filt == "hygiene":
                views = [v for v in all_views if v.hygiene_issues]
            elif filt == "at_risk":
                views = [v for v in all_views if v.compromised or v.hygiene_issues]
            elif filt == "pending":
                views = [v for v in all_views if v.has_pending_rotation]
            elif filt == "healthy":
                views = [v for v in all_views if not v.compromised and not v.hygiene_issues]
            else:
                views = all_views
            views.sort(key=lambda v: (not v.compromised, -v.breach_count, v.site_name.lower()))
            return {
                "filter": filt,
                "health_score": health_score,
                "total_credentials": len(all_views),
                "returned_count": len(views),
                "credentials": [v.model_dump() for v in views],
            }

        if name == "vault_get":
            handle = str(args["handle"])
            view = self.broker.get_credential_view(handle)
            risk = score_credential_risk(view)
            return {
                "credential": view.model_dump(),
                "risk": risk.model_dump(),
            }

        if name == "vault_edit_metadata":
            handle = str(args["handle"])
            current_view = self.broker.get_credential_view(handle)
            kwargs: dict[str, Any] = {}
            if "site_name" in args and args["site_name"] is not None:
                sn = str(args["site_name"]).strip()
                if not sn:
                    raise ValueError("site_name cannot be empty.")
                kwargs["site_name"] = sn
            if "login_url" in args and args["login_url"] is not None:
                lu = str(args["login_url"]).strip()
                parsed_lu = urlparse(lu)
                if parsed_lu.scheme.lower() not in ("http", "https") or not parsed_lu.hostname:
                    raise ValueError("login_url must be a valid http:// or https:// URL.")
                kwargs["login_url"] = lu
            if "change_password_url" in args:
                raw_cp = args["change_password_url"]
                cp = str(raw_cp).strip() if raw_cp is not None else ""
                if cp:
                    parsed_cp = urlparse(cp)
                    if parsed_cp.scheme.lower() not in ("http", "https") or not parsed_cp.hostname:
                        raise ValueError("change_password_url must be a valid http:// or https:// URL.")
                    kwargs["change_password_url"] = cp
                else:
                    kwargs["change_password_url"] = None
            if "add_allowed_domain" in args and args["add_allowed_domain"] is not None:
                raw_dom = str(args["add_allowed_domain"]).strip()
                if "://" in raw_dom:
                    dom = (urlparse(raw_dom).hostname or "").lower().strip(".")
                else:
                    dom = raw_dom.lower().strip(".")
                if not dom or "/" in dom or any(ch.isspace() for ch in dom):
                    raise ValueError(f"Invalid hostname for add_allowed_domain: '{raw_dom}'.")
                domains = list(current_view.allowed_domains)
                if dom not in domains:
                    domains.append(dom)
                kwargs["allowed_domains"] = domains
            if "notes_redacted" in args and args["notes_redacted"] is not None:
                kwargs["notes_redacted"] = str(
                    self.broker.sanitize_for_llm(str(args["notes_redacted"]), context="mcp.edit_notes")
                )
            if not kwargs:
                raise ValueError("Provide at least one metadata field to update.")

            updated_view = self.broker.vault.update_entry(handle, **kwargs)
            self.broker.audit_log.log_event(
                "vault.entry_updated",
                handle=handle,
                details={"fields": sorted(kwargs.keys()), "via": "mcp"},
            )
            return {
                "updated_fields": sorted(kwargs.keys()),
                "credential": updated_view.model_dump(),
            }

        if name == "vault_scan":
            hibp_enabled = (
                bool(args["hibp_enabled"])
                if "hibp_enabled" in args and args["hibp_enabled"] is not None
                else self.default_hibp_enabled
            )
            daemon = SentinelDaemon(
                self.broker,
                hygiene=self.hygiene,
                alerts_dir=self.alerts_dir,
                hibp_enabled=hibp_enabled,
            )
            report = await asyncio.to_thread(daemon.run_once)
            views = self.broker.list_credentials()
            return {
                "scan_report": report.model_dump(),
                "health_score": compute_vault_health_score(views),
            }

        if name == "vault_plan":
            min_sev_raw = str(args.get("min_severity") or "medium").lower()
            if min_sev_raw not in ("critical", "high", "medium", "low"):
                raise ValueError(f"Unsupported min_severity '{min_sev_raw}'.")
            min_sev: SeverityLevel = min_sev_raw  # type: ignore[assignment]
            include_healthy = bool(args.get("include_healthy", False))
            orchestrator = RemediationOrchestrator(
                self.broker,
                lambda: DeterministicRuleProvider(),
                hygiene=self.hygiene,
            )
            plan = orchestrator.plan_remediation(
                min_severity=min_sev,
                include_healthy=include_healthy,
            )
            return plan.model_dump()

        if name == "audit_verify":
            limit = int(args.get("limit", 20))
            limit = max(0, min(limit, 200))
            valid, errors = self.broker.audit_log.verify_chain()
            events = self.broker.audit_log.recent(limit=limit) if limit > 0 else []
            return {
                "valid": valid,
                "errors": errors,
                "recent_events": events,
            }

        if name == "rotation_start":
            handle = str(args["handle"])
            if handle in self._handle_to_session:
                existing_sid = self._handle_to_session[handle]
                raise ValueError(
                    f"Rotation session '{existing_sid}' is already active for handle {handle}. "
                    "Finish or abort it before starting another."
                )

            view = self.broker.get_credential_view(handle)
            policy = PasswordPolicy(
                length=int(args.get("length", 24)),
                include_symbols=bool(args.get("include_symbols", True)),
            )
            verify_hibp = bool(args.get("verify_hibp", False))
            dry_run = bool(args.get("dry_run", False))
            target_url = view.login_url or (view.change_password_url or "")

            self.broker.assert_url_allowed(handle, target_url)
            prep = self.broker.prepare_rotation(handle, policy, verify_hibp=verify_hibp)

            if dry_run:
                self.broker.abort_rotation(handle, reason="mcp_dry_run")
                self.broker.audit_log.log_event(
                    "rotation.dry_run",
                    handle=handle,
                    details={"target_url": target_url, "via": "mcp"},
                )
                return {
                    "status": "dry_run",
                    "handle": handle,
                    "credential": view.model_dump(),
                    "policy": policy.model_dump(),
                    "prepared": prep,
                    "message": f"Dry-run validated domain pinning and candidate generation for {handle}.",
                }

            browser = BlindBrowserSession(
                self.broker,
                headless=self.headless,
                browser_channel=self.browser_channel,
            )
            started_browser = False
            try:
                await browser.__aenter__()
                started_browser = True
                initial_page = await browser.navigate(target_url, handle)
            except Exception as exc:
                if started_browser:
                    try:
                        await browser.__aexit__(type(exc), exc, exc.__traceback__)
                    except Exception:
                        pass
                self.broker.abort_rotation(handle, reason=f"mcp_start_failed:{type(exc).__name__}")
                raise

            session_id = f"rot_{secrets.token_hex(6)}"
            new_session = ActiveRotationSession(
                session_id=session_id,
                handle=handle,
                browser=browser,
                policy=policy,
                verify_hibp=verify_hibp,
            )
            self._track_change_url(new_session, initial_page)
            self._sessions[session_id] = new_session
            self._handle_to_session[handle] = session_id
            self.broker.audit_log.log_event(
                "mcp.rotation_started",
                handle=handle,
                details={"session_id": session_id, "headless": self.headless},
            )
            return {
                "session_id": session_id,
                "status": "active",
                "credential": view.model_dump(),
                "policy": policy.model_dump(),
                "prepared": prep,
                "page": initial_page,
            }

        if name == "rotation_assisted_start":
            handle = str(args["handle"])
            if handle in self._handle_to_session:
                existing_sid = self._handle_to_session[handle]
                raise ValueError(
                    f"Rotation session '{existing_sid}' is already active for handle {handle}. "
                    "Finish or abort it before starting another."
                )

            view = self.broker.get_credential_view(handle)
            policy = PasswordPolicy(
                length=int(args.get("length", 24)),
                include_symbols=bool(args.get("include_symbols", True)),
            )
            verify_hibp = bool(args.get("verify_hibp", False))
            copy_to_clipboard = bool(args.get("copy_to_clipboard", True))
            ttl_req = int(args.get("clipboard_ttl_seconds", DEFAULT_CLIPBOARD_TTL_SECONDS))
            open_browser = bool(args.get("open_browser", True))
            target_url = view.change_password_url or view.login_url

            self.broker.assert_url_allowed(handle, target_url)
            prep = self.broker.prepare_rotation(handle, policy, verify_hibp=verify_hibp)

            clipboard_loaded = False
            effective_ttl = ttl_req
            clipboard_warning: Optional[str] = None
            if copy_to_clipboard:
                clipboard_loaded, effective_ttl, clipboard_warning = self._copy_slot_to_clipboard(
                    handle, "pending_password", ttl_req
                )

            browser_opened = False
            if open_browser:
                try:
                    browser_opened = bool(self._system_browser_opener(target_url))
                except Exception:
                    browser_opened = False

            session_id = f"rot_{secrets.token_hex(6)}"
            self._sessions[session_id] = ActiveRotationSession(
                session_id=session_id,
                handle=handle,
                browser=None,
                policy=policy,
                mode="assisted",
                verify_hibp=verify_hibp,
                clipboard_ttl_seconds=effective_ttl,
            )
            self._handle_to_session[handle] = session_id
            self.broker.audit_log.log_event(
                "mcp.assisted_rotation_started",
                handle=handle,
                details={
                    "session_id": session_id,
                    "opened_browser": browser_opened,
                    "clipboard_loaded": clipboard_loaded,
                    "clipboard_ttl_seconds": effective_ttl if clipboard_loaded else 0,
                },
            )
            result: dict[str, Any] = {
                "session_id": session_id,
                "mode": "assisted",
                "status": "active",
                "credential": view.model_dump(),
                "policy": policy.model_dump(),
                "prepared": prep,
                "opened_url": target_url,
                "browser_opened": browser_opened,
                "clipboard_loaded": clipboard_loaded,
                "clipboard_ttl_seconds": effective_ttl if clipboard_loaded else 0,
                "next_steps": (
                    "Sign in and change the password in your regular system browser using the new password "
                    "copied to your clipboard, then confirm so Vault Sentinel can commit it and clear the clipboard. "
                    "Use rotation_assisted_copy if you need your current password, username, or new password re-copied."
                ),
            }
            if clipboard_warning:
                result["clipboard_warning"] = clipboard_warning
            return result

        if name == "rotation_assisted_copy":
            session = self._get_session(str(args["session_id"]))
            slot_raw = str(args.get("slot") or "pending_password")
            if slot_raw not in ("pending_password", "current_password", "username"):
                raise ValueError(f"Unsupported clipboard slot '{slot_raw}'.")
            slot_typed: Literal["pending_password", "current_password", "username"] = slot_raw  # type: ignore[assignment]
            ttl_req = int(args.get("clipboard_ttl_seconds", session.clipboard_ttl_seconds))
            loaded, effective_ttl, warning = self._copy_slot_to_clipboard(
                session.handle, slot_typed, ttl_req
            )
            self.broker.audit_log.log_event(
                "mcp.assisted_clipboard_copied",
                handle=session.handle,
                details={
                    "session_id": session.session_id,
                    "slot": slot_typed,
                    "clipboard_loaded": loaded,
                    "clipboard_ttl_seconds": effective_ttl if loaded else 0,
                },
            )
            out: dict[str, Any] = {
                "session_id": session.session_id,
                "handle": session.handle,
                "slot": slot_typed,
                "clipboard_loaded": loaded,
                "clipboard_ttl_seconds": effective_ttl if loaded else 0,
            }
            if warning:
                out["clipboard_warning"] = warning
            return out

        if name == "browser_inspect":
            session = self._get_session(str(args["session_id"]))
            browser = self._require_browser(session)
            # Re-verify domain pinning even after manual user interactions (e.g. post-MFA redirects).
            self.broker.assert_url_allowed(session.handle, browser.page.url)
            page = await browser.inspect_page(handle=session.handle)
            self._track_change_url(session, page)
            return {"session_id": session.session_id, "handle": session.handle, "page": page}

        if name == "browser_navigate":
            session = self._get_session(str(args["session_id"]))
            browser = self._require_browser(session)
            session.steps += 1
            page = await browser.navigate(str(args["url"]), session.handle)
            self._track_change_url(session, page)
            return {"session_id": session.session_id, "handle": session.handle, "page": page}

        if name == "browser_fill_secret":
            session = self._get_session(str(args["session_id"]))
            browser = self._require_browser(session)
            slot_raw = str(args["slot"])
            if slot_raw not in ("username", "current_password", "pending_password"):
                raise ValueError(f"Unsupported secret slot '{slot_raw}'.")
            slot: Literal["username", "current_password", "pending_password"] = slot_raw  # type: ignore[assignment]
            session.steps += 1
            res = await browser.fill_secret(str(args["selector"]), session.handle, slot)
            return {"session_id": session.session_id, "handle": session.handle, **res}

        if name == "browser_click":
            session = self._get_session(str(args["session_id"]))
            browser = self._require_browser(session)
            session.steps += 1
            page = await browser.click(str(args["selector"]), handle=session.handle)
            self._track_change_url(session, page)
            return {"session_id": session.session_id, "handle": session.handle, "page": page}

        if name == "browser_dismiss_overlays":
            session = self._get_session(str(args["session_id"]))
            browser = self._require_browser(session)
            session.steps += 1
            page = await browser.dismiss_overlays(handle=session.handle)
            self._track_change_url(session, page)
            return {"session_id": session.session_id, "handle": session.handle, "page": page}

        if name == "browser_probe_well_known":
            session = self._get_session(str(args["session_id"]))
            browser = self._require_browser(session)
            session.steps += 1
            page = await browser.probe_well_known_change_password(session.handle)
            self._track_change_url(session, page)
            return {"session_id": session.session_id, "handle": session.handle, "page": page}

        if name == "browser_press_key":
            session = self._get_session(str(args["session_id"]))
            browser = self._require_browser(session)
            session.steps += 1
            page = await browser.press_key(str(args["key"]), handle=session.handle)
            self._track_change_url(session, page)
            return {"session_id": session.session_id, "handle": session.handle, "page": page}

        if name == "browser_scroll":
            session = self._get_session(str(args["session_id"]))
            browser = self._require_browser(session)
            direction: Literal["down", "up"] = (
                "up" if str(args.get("direction", "down")).lower() == "up" else "down"
            )
            session.steps += 1
            page = await browser.scroll(direction, handle=session.handle)
            self._track_change_url(session, page)
            return {"session_id": session.session_id, "handle": session.handle, "page": page}

        if name == "browser_wait":
            session = self._get_session(str(args["session_id"]))
            browser = self._require_browser(session)
            timeout_ms = int(args.get("timeout_ms", 2000))
            page = await browser.wait_for_change(timeout_ms, handle=session.handle)
            self._track_change_url(session, page)
            return {"session_id": session.session_id, "handle": session.handle, "page": page}

        if name == "rotation_regenerate_candidate":
            session = self._get_session(str(args["session_id"]))
            if session.regeneration_count >= MAX_REGENERATIONS_PER_SESSION:
                raise ValueError(
                    f"Maximum adaptive candidate regenerations ({MAX_REGENERATIONS_PER_SESSION}) reached for this session."
                )
            session.regeneration_count += 1
            new_policy = PasswordPolicy(
                length=int(args["length"]),
                include_symbols=bool(args["include_symbols"]),
                exclude_ambiguous=session.policy.exclude_ambiguous,
                allowed_symbols=args.get("allowed_symbols"),
            )
            res = self.broker.regenerate_candidate(
                session.handle,
                new_policy,
                reason=str(args.get("reason") or "mcp_site_policy_adaptation"),
                verify_hibp=session.verify_hibp,
            )
            session.policy = new_policy
            regen_payload: dict[str, Any] = {
                "session_id": session.session_id,
                "regeneration_count": session.regeneration_count,
                "allowed_symbols": new_policy.allowed_symbols,
                **res,
            }
            if session.mode == "assisted":
                loaded, effective_ttl, warning = self._copy_slot_to_clipboard(
                    session.handle, "pending_password", session.clipboard_ttl_seconds
                )
                regen_payload["clipboard_refreshed"] = loaded
                regen_payload["clipboard_ttl_seconds"] = effective_ttl if loaded else 0
                if warning:
                    regen_payload["clipboard_warning"] = warning
            return regen_payload

        if name == "rotation_finish":
            session = self._get_session(str(args["session_id"]))
            success = bool(args.get("success", False))
            summary = str(args.get("summary") or "")
            verify_relogin = bool(args.get("verify_relogin", True))
            handle = session.handle
            steps_taken = session.steps
            should_close = True

            try:
                self.clipboard.clear_if_matching()
                if success:
                    view = self.broker.get_credential_view(handle)
                    if session.mode == "assisted" or session.browser is None:
                        committed_view = self.broker.commit_rotation(handle)
                        self.hygiene.audit_vault(self.broker.vault)
                        views_after = self.broker.list_credentials()
                        return {
                            "session_id": session.session_id,
                            "mode": "assisted",
                            "handle": handle,
                            "status": "rotated",
                            "steps_taken": steps_taken,
                            "verified_relogin": False,
                            "health_score_after": compute_vault_health_score(views_after),
                            "credential": committed_view.model_dump(),
                            "message": summary or "Password rotated via assisted system-browser flow and committed.",
                        }

                    relogin_verified = False
                    if verify_relogin:
                        relogin_res = await verify_relogin_detailed(
                            self.broker,
                            session.browser,
                            handle,
                            view.login_url,
                        )
                        if relogin_res.status == "blocked_hitl":
                            should_close = False
                            return {
                                "session_id": session.session_id,
                                "mode": session.mode,
                                "handle": handle,
                                "status": "relogin_hitl_blocked",
                                "blocker": relogin_res.blocker,
                                "steps_taken": steps_taken,
                                "verified_relogin": False,
                                "message": (
                                    f"Clean-context re-login verification hit '{relogin_res.blocker}', "
                                    "so automatic login verification could not complete. Your staged new password "
                                    "remains preserved. Confirm with the user that the site confirmed the password "
                                    "change, then call rotation_finish(session_id, success=true, verify_relogin=false) "
                                    "to commit — or success=false to abort."
                                ),
                            }
                        if relogin_res.status != "verified":
                            self.broker.abort_rotation(handle, reason="relogin_verification_failed")
                            return {
                                "session_id": session.session_id,
                                "mode": session.mode,
                                "handle": handle,
                                "status": "aborted",
                                "steps_taken": steps_taken,
                                "verified_relogin": False,
                                "message": relogin_res.reason
                                or "Re-login verification with candidate password failed; previous password preserved.",
                            }
                        relogin_verified = True

                    committed_view = self.broker.commit_rotation(handle)
                    learned_url = persist_learned_change_url(
                        self.broker, handle, session.learned_change_url
                    )
                    if learned_url:
                        committed_view = self.broker.get_credential_view(handle)
                    self.hygiene.audit_vault(self.broker.vault)
                    views_after = self.broker.list_credentials()
                    finish_payload: dict[str, Any] = {
                        "session_id": session.session_id,
                        "mode": session.mode,
                        "handle": handle,
                        "status": "rotated",
                        "steps_taken": steps_taken,
                        "verified_relogin": relogin_verified,
                        "health_score_after": compute_vault_health_score(views_after),
                        "credential": committed_view.model_dump(),
                        "message": summary or "Password rotated and verified.",
                    }
                    if learned_url:
                        finish_payload["learned_change_password_url"] = learned_url
                    return finish_payload

                self.broker.abort_rotation(handle, reason="mcp_agent_aborted")
                return {
                    "session_id": session.session_id,
                    "mode": session.mode,
                    "handle": handle,
                    "status": "aborted",
                    "steps_taken": steps_taken,
                    "verified_relogin": False,
                    "message": summary or "Rotation aborted; previous password preserved.",
                }
            finally:
                if should_close:
                    await self._close_session(session.session_id, abort_reason=None)

        if name == "identity_status":
            return self.identity.get_blind_status()

        if name == "identity_scan":
            report = await asyncio.to_thread(
                lambda: self.identity.scan_identity(alerts_dir=self.alerts_dir)
            )
            return report.model_dump()

        if name == "identity_plan":
            max_actions = max(1, min(int(args.get("max_actions", 20)), 40))
            plan = self.identity.build_protection_plan(max_actions=max_actions)
            return plan.model_dump()

        if name == "identity_log_spam":
            ch_raw = str(args.get("channel") or "phone_call").lower()
            if ch_raw not in ("phone_call", "sms_smishing", "voicemail", "email_phishing"):
                raise ValueError(f"Unsupported spam channel '{ch_raw}'.")
            channel: Literal["phone_call", "sms_smishing", "voicemail", "email_phishing"] = ch_raw  # type: ignore[assignment]
            raw_known = args.get("caller_known_pii")
            known_fields: Optional[list[PiiFieldType]] = None
            if isinstance(raw_known, list) and raw_known:
                valid_pii = {
                    "full_name",
                    "phone_number",
                    "email_address",
                    "home_address",
                    "date_of_birth",
                    "ssn",
                    "financial",
                    "credentials",
                }
                known_fields = [f for f in (str(x) for x in raw_known) if f in valid_pii]  # type: ignore[misc]
            return self.identity.log_spam_incident(
                channel=channel,
                caller_known_pii=known_fields,
                impersonated_org=str(args.get("impersonated_org") or ""),
                caller_last4=str(args.get("caller_last4") or ""),
                notes=str(args.get("notes") or ""),
            )

        if name == "identity_parse_alert":
            alert_text = str(args["alert_text"])
            subject = str(args.get("subject") or "")
            return self.identity.parse_and_record_alert(alert_text, subject=subject)

        if name == "identity_optout_start":
            broker_entry = get_broker_entry(str(args["broker_id"]))
            assert_broker_url_allowed(broker_entry, broker_entry.opt_out_url)
            ttl_req = int(args.get("clipboard_ttl_seconds", DEFAULT_CLIPBOARD_TTL_SECONDS))
            open_browser = bool(args.get("open_browser", True))

            profile_view = self.broker.get_blind_identity_profile()
            copy_field_raw = args.get("copy_field")
            if copy_field_raw is None:
                copy_field = "full_name" if profile_view.configured and profile_view.full_name_masked else "none"
            else:
                copy_field = str(copy_field_raw)

            clipboard_loaded = False
            effective_ttl = ttl_req
            clipboard_warning: Optional[str] = None
            copied_label = ""
            if copy_field != "none":
                try:
                    secret_val, copied_label = self.identity.resolve_profile_field_for_clipboard(
                        copy_field,  # type: ignore[arg-type]
                        broker_id=broker_entry.broker_id,
                    )
                    effective_ttl = self.clipboard.copy_ephemeral(secret_val, ttl_seconds=ttl_req)
                    clipboard_loaded = True
                except (ValueError, ClipboardError) as exc:
                    clipboard_warning = str(exc)

            browser_opened = False
            if open_browser:
                try:
                    browser_opened = bool(self._system_browser_opener(broker_entry.opt_out_url))
                except Exception:
                    browser_opened = False

            updated = self.identity.update_broker_status(
                broker_entry.broker_id,
                "opt_out_in_progress",
            )
            self.broker.audit_log.log_event(
                "identity.optout_started",
                details={
                    "broker_id": broker_entry.broker_id,
                    "opened_browser": browser_opened,
                    "copy_field": copy_field,
                    "clipboard_loaded": clipboard_loaded,
                },
            )
            out: dict[str, Any] = {
                "broker_id": broker_entry.broker_id,
                "broker_name": broker_entry.name,
                "opt_out_url": broker_entry.opt_out_url,
                "verification_method": broker_entry.verification_method,
                "estimated_days": broker_entry.estimated_days,
                "browser_opened": browser_opened,
                "clipboard_loaded": clipboard_loaded,
                "copied_field": copy_field if clipboard_loaded else None,
                "copied_label": copied_label if clipboard_loaded else None,
                "clipboard_ttl_seconds": effective_ttl if clipboard_loaded else 0,
                "broker_status": updated["broker"]["status"],
                "identity_score": updated["identity_score"],
                "next_steps": (
                    f"Complete the opt-out form on {broker_entry.name} in your system browser "
                    "(solve any CAPTCHA or email/phone verification directly in the browser). "
                    "Use identity_optout_copy to load phone_number, email_address, street_address, "
                    "or a CCPA/GDPR deletion letter onto your local auto-clearing clipboard, then "
                    "call identity_optout_update when done."
                ),
            }
            if clipboard_warning:
                out["clipboard_warning"] = clipboard_warning
            return out

        if name == "identity_optout_copy":
            field_raw = str(args["field"])
            broker_id_opt = str(args["broker_id"]) if args.get("broker_id") else None
            ttl_req = int(args.get("clipboard_ttl_seconds", DEFAULT_CLIPBOARD_TTL_SECONDS))
            secret_val, copied_label = self.identity.resolve_profile_field_for_clipboard(
                field_raw,  # type: ignore[arg-type]
                broker_id=broker_id_opt,
            )
            clipboard_loaded = False
            effective_ttl = ttl_req
            clipboard_warning = None
            try:
                effective_ttl = self.clipboard.copy_ephemeral(secret_val, ttl_seconds=ttl_req)
                clipboard_loaded = True
            except ClipboardError as exc:
                clipboard_warning = str(exc)

            self.broker.audit_log.log_event(
                "identity.optout_clipboard_copied",
                details={
                    "field": field_raw,
                    "broker_id": broker_id_opt,
                    "clipboard_loaded": clipboard_loaded,
                    "clipboard_ttl_seconds": effective_ttl if clipboard_loaded else 0,
                },
            )
            res_copy: dict[str, Any] = {
                "field": field_raw,
                "copied_label": copied_label,
                "broker_id": broker_id_opt,
                "clipboard_loaded": clipboard_loaded,
                "clipboard_ttl_seconds": effective_ttl if clipboard_loaded else 0,
            }
            if clipboard_warning:
                res_copy["clipboard_warning"] = clipboard_warning
            return res_copy

        if name == "identity_optout_update":
            self.clipboard.clear_if_matching()
            broker_id = str(args["broker_id"])
            status_raw = str(args["status"])
            valid_statuses = {
                "unverified",
                "listed",
                "opt_out_in_progress",
                "verification_pending",
                "removed",
                "recheck_due",
                "not_listed",
            }
            if status_raw not in valid_statuses:
                raise ValueError(f"Unsupported broker opt-out status '{status_raw}'.")
            status_typed: BrokerOptOutStatus = status_raw  # type: ignore[assignment]
            return self.identity.update_broker_status(
                broker_id,
                status_typed,
                notes=str(args.get("notes") or ""),
            )

        if name == "identity_defense_update":
            updates: dict[str, bool] = {}
            for key in DEFENSE_PORTALS:
                if key in args and args[key] is not None:
                    updates[key] = bool(args[key])
            res_def: dict[str, Any] = (
                self.identity.update_defenses(updates)
                if updates
                else {
                    "defenses": self.identity.get_blind_status()["defenses"],
                    "identity_score": self.identity.get_blind_status()["identity_score"],
                }
            )
            open_portal_key = str(args.get("open_portal") or "").strip()
            if open_portal_key:
                portal = DEFENSE_PORTALS.get(open_portal_key)
                if portal is None or not portal.portal_url:
                    raise ValueError(f"No browser portal available for '{open_portal_key}'.")
                opened = False
                try:
                    opened = bool(self._system_browser_opener(portal.portal_url))
                except Exception:
                    opened = False
                res_def["opened_portal"] = portal.portal_url
                res_def["browser_opened"] = opened
                res_def["guidance"] = portal.guidance
            return res_def

        raise KeyError(f"Unknown MCP tool: {name}")

    def _error_response(self, req_id: Any, code: int, message: str) -> dict[str, Any]:
        safe_msg = str(self.broker.sanitize_for_llm(message, context="mcp.rpc_error"))
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": safe_msg},
        }

    async def handle_message(self, message: Any) -> Optional[dict[str, Any]]:
        """Process one decoded JSON-RPC 2.0 request/notification dict."""
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return self._error_response(None, -32600, "Invalid Request: expected JSON-RPC 2.0 object.")

        has_id = "id" in message
        req_id = message.get("id")
        method = message.get("method")
        if not isinstance(method, str) or not method:
            if not has_id:
                return None
            return self._error_response(req_id, -32600, "Invalid Request: missing method.")

        # JSON-RPC notifications have no id and MUST NOT receive a response.
        if not has_id:
            return None

        params = message.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return self._error_response(req_id, -32602, "Invalid params: expected JSON object.")

        if method == "initialize":
            client_version = str(params.get("protocolVersion") or "")
            negotiated = (
                client_version
                if client_version in SUPPORTED_PROTOCOL_VERSIONS
                else DEFAULT_PROTOCOL_VERSION
            )
            client_name = ""
            client_info = params.get("clientInfo")
            if isinstance(client_info, dict):
                client_name = str(client_info.get("name", ""))[:80]
            self.broker.audit_log.log_event(
                "mcp.client_initialized",
                details={"protocol_version": negotiated, "client_name": client_name},
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {"listChanged": False},
                    },
                    "serverInfo": {
                        "name": "vault-sentinel",
                        "version": __version__,
                    },
                    "instructions": MCP_SERVER_INSTRUCTIONS,
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": self.list_tools()},
            }

        if method == "tools/call":
            tool_name = params.get("name")
            if not isinstance(tool_name, str) or tool_name not in self._tool_names:
                return self._error_response(req_id, -32602, f"Unknown tool: {tool_name}")
            raw_args = params.get("arguments")
            if raw_args is not None and not isinstance(raw_args, dict):
                return self._error_response(req_id, -32602, "Tool 'arguments' must be a JSON object.")
            payload, is_error = await self.call_tool(tool_name, raw_args or {})
            text = json.dumps(payload, ensure_ascii=True, indent=2)
            # Final defense-in-depth scrub before crossing stdout to the MCP client.
            safe_text = str(self.broker.sanitize_for_llm(text, context=f"mcp.stdout:{tool_name}"))
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": safe_text}],
                    "isError": is_error,
                },
            }

        return self._error_response(req_id, -32601, f"Method not found: {method}")

    async def serve_stdio(
        self,
        stdin: Optional[TextIO] = None,
        stdout: Optional[TextIO] = None,
    ) -> None:
        """Serve newline-delimited JSON-RPC 2.0 MCP messages over stdio."""
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout
        self.broker.audit_log.log_event(
            "mcp.server_started",
            details={"headless": self.headless, "hibp_enabled": self.default_hibp_enabled},
        )
        try:
            while True:
                raw_line = await asyncio.to_thread(in_stream.readline)
                if raw_line == "":
                    break
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError as exc:
                    resp = self._error_response(None, -32700, f"Parse error: {exc}")
                else:
                    resp = await self.handle_message(msg)

                if resp is not None:
                    safe_resp = self.broker.sanitize_for_llm(resp, context="mcp.response")
                    out_stream.write(json.dumps(safe_resp, ensure_ascii=True, separators=(",", ":")) + "\n")
                    out_stream.flush()
        finally:
            await self.close()
            self.broker.audit_log.log_event("mcp.server_stopped", details={})


def generate_mcp_client_config(
    *,
    vault_path: str,
    audit_log: str,
    passphrase_env: str = "VAULT_SENTINEL_PASSPHRASE",
    passphrase_file: Optional[str] = None,
    headed: bool = True,
    browser_channel: Optional[str] = None,
    command: Optional[str] = None,
    no_hibp: bool = False,
    alerts_dir: Optional[str] = None,
) -> dict[str, Any]:
    """Generate a ready-to-paste MCP client config snippet for Antigravity / Gemini CLI."""
    exe = command or shutil.which("vault-sentinel") or str(pathlib.Path(sys.executable).parent / "vault-sentinel")
    args = [
        "mcp",
        "--vault",
        str(vault_path),
        "--audit-log",
        str(audit_log),
    ]
    if passphrase_file:
        args.extend(["--passphrase-file", str(passphrase_file)])
    else:
        args.extend(["--passphrase-env", passphrase_env])

    args.append("--headed" if headed else "--headless")
    if browser_channel and browser_channel != "chromium":
        args.extend(["--browser-channel", browser_channel])
    if no_hibp:
        args.append("--no-hibp")
    if alerts_dir:
        args.extend(["--alerts-dir", str(alerts_dir)])

    server_entry: dict[str, Any] = {
        "command": exe,
        "args": args,
    }
    if not passphrase_file:
        server_entry["env"] = {
            passphrase_env: "${" + passphrase_env + "}",
        }

    return {
        "mcpServers": {
            "vault-sentinel": server_entry,
        }
    }
