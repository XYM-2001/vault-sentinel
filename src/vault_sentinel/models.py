"""Data models separating trusted vault entries from blind LLM/UI views."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal, Optional

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def mask_username(username: str) -> str:
    """Return a minimally identifying masked handle for display/LLM context."""
    value = username.strip()
    if not value:
        return "***"
    if "@" in value:
        local, domain = value.split("@", 1)
        prefix = local[0] if local else "*"
        return f"{prefix}***@{domain}"
    if len(value) <= 2:
        return value[0] + "***"
    return f"{value[0]}***{value[-1]}"


class ArchivedPassword(BaseModel):
    """Trusted internal record of a prior or abandoned password candidate."""

    password: str
    created_at: str
    archived_at: str = Field(default_factory=utc_now_iso)
    reason: str = "rotated"


class VaultEntry(BaseModel):
    """Trusted internal vault entry. NEVER expose to LLMs, logs, or dashboards."""

    handle: str
    site_name: str
    login_url: str
    change_password_url: Optional[str] = None
    allowed_domains: list[str] = Field(default_factory=list)
    username: str
    current_password: str
    pending_password: Optional[str] = None
    password_history: list[ArchivedPassword] = Field(default_factory=list)
    abandoned_candidates: list[ArchivedPassword] = Field(default_factory=list)
    compromised: bool = False
    breach_count: int = 0
    alert_sources: list[str] = Field(default_factory=list)
    hygiene_issues: list[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)
    last_rotated_at: Optional[str] = None
    last_scanned_at: Optional[str] = None
    notes_redacted: str = ""

    def to_blind_view(self) -> "BlindCredentialView":
        return BlindCredentialView(
            handle=self.handle,
            site_name=self.site_name,
            login_url=self.login_url,
            change_password_url=self.change_password_url,
            allowed_domains=list(self.allowed_domains),
            username_masked=mask_username(self.username),
            compromised=self.compromised,
            breach_count=self.breach_count,
            alert_sources=list(self.alert_sources),
            has_pending_rotation=self.pending_password is not None,
            last_rotated_at=self.last_rotated_at,
            last_scanned_at=self.last_scanned_at,
            hygiene_issues=list(self.hygiene_issues),
        )


class BlindCredentialView(BaseModel):
    """Safe metadata projection visible to LLMs, CLI list output, and dashboard."""

    handle: str
    site_name: str
    login_url: str
    change_password_url: Optional[str] = None
    allowed_domains: list[str] = Field(default_factory=list)
    username_masked: str
    compromised: bool = False
    breach_count: int = 0
    alert_sources: list[str] = Field(default_factory=list)
    has_pending_rotation: bool = False
    last_rotated_at: Optional[str] = None
    last_scanned_at: Optional[str] = None
    hygiene_issues: list[str] = Field(default_factory=list)


class PasswordPolicy(BaseModel):
    length: int = Field(default=24, ge=8, le=128)
    include_symbols: bool = True
    exclude_ambiguous: bool = True
    allowed_symbols: Optional[str] = None


class AlertEmailFinding(BaseModel):
    """Sanitized breach alert extracted locally from an email without PII."""

    alert_id_hash: str
    alert_type: str
    affected_domains: list[str] = Field(default_factory=list)
    received_at: Optional[str] = None


class LeakFinding(BaseModel):
    handle: str
    site_name: str
    source: Literal["hibp", "hygiene", "email_alert"]
    severity: Literal["critical", "high", "medium", "low"]
    summary: str
    breach_count: int = 0
    issues: list[str] = Field(default_factory=list)


class ScanReport(BaseModel):
    scanned_at: str = Field(default_factory=utc_now_iso)
    total_credentials: int
    compromised_count: int
    hygiene_flagged_count: int
    alerts_processed: int = 0
    findings: list[LeakFinding] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class RotationProgressEvent(BaseModel):
    handle: str
    stage: str
    step: int = 0
    max_steps: int = 0
    message: str
    timestamp: str = Field(default_factory=utc_now_iso)


class RotationResult(BaseModel):
    handle: str
    status: Literal["rotated", "dry_run", "aborted", "hitl_aborted", "failed"]
    steps_taken: int
    verified_relogin: bool = False
    message: str


class HitlPrompt(BaseModel):
    request_id: str
    handle: str
    reason: Literal["mfa_required", "captcha_detected", "email_verification", "manual_confirmation"]
    message: str
    current_url: str
    created_at: str = Field(default_factory=utc_now_iso)
    status: Literal["pending", "approved", "aborted"] = "pending"
    response_note: Optional[str] = None


class RemediationItem(BaseModel):
    """Blind, risk-ranked remediation target for autonomous triage."""

    handle: str
    site_name: str
    username_masked: str
    priority_score: int = Field(..., ge=0, le=100)
    severity: Literal["critical", "high", "medium", "low"]
    recommended_action: Literal["rotate_now", "rotate_soon", "review_manual"]
    reasons: list[str] = Field(default_factory=list)
    compromised: bool = False
    breach_count: int = 0
    has_change_url: bool = False


class RemediationPlan(BaseModel):
    generated_at: str = Field(default_factory=utc_now_iso)
    health_score_before: int
    total_credentials: int
    actionable_count: int
    items: list[RemediationItem] = Field(default_factory=list)


class BatchRemediationReport(BaseModel):
    started_at: str
    completed_at: str = Field(default_factory=utc_now_iso)
    health_score_before: int
    health_score_after: int
    attempted: int
    rotated: int = 0
    dry_run: int = 0
    aborted: int = 0
    failed: int = 0
    skipped: int = 0
    results: list[RotationResult] = Field(default_factory=list)


def compute_vault_health_score(views: list[BlindCredentialView]) -> int:
    """Compute an aggregate 0-100 posture score from blind credential views."""
    if not views:
        return 100
    total = len(views)
    total_penalty = 0.0
    for view in views:
        entry_penalty = 0.0
        if view.compromised:
            entry_penalty += 55.0
        issues = set(view.hygiene_issues or [])
        if "reused_password" in issues:
            entry_penalty += 22.0
        if "short_password" in issues or "predictable_pattern" in issues:
            entry_penalty += 18.0
        if "low_complexity" in issues or "low_entropy" in issues:
            entry_penalty += 14.0
        if "stale_password" in issues:
            entry_penalty += 10.0
        total_penalty += min(100.0, entry_penalty)
    avg_penalty = total_penalty / total
    score = round(100.0 - avg_penalty)
    return max(0, min(100, int(score)))


PiiFieldType = Literal[
    "full_name",
    "phone_number",
    "email_address",
    "home_address",
    "date_of_birth",
    "ssn",
    "financial",
    "credentials",
]

BrokerOptOutStatus = Literal[
    "unverified",
    "listed",
    "opt_out_in_progress",
    "verification_pending",
    "removed",
    "recheck_due",
    "not_listed",
]


def normalize_phone_digits(phone: str) -> str:
    """Extract ASCII digits from a phone string for comparison and redaction."""
    return "".join(ch for ch in str(phone or "") if ch.isdigit())


def phone_redaction_variants(phone: str) -> list[str]:
    """Generate common display variants of a phone number so RedactionFirewall scrubs all formats."""
    raw = str(phone or "").strip()
    digits = normalize_phone_digits(raw)
    variants: list[str] = []

    def _add(val: str) -> None:
        v = val.strip()
        if len(v) >= 4 and v not in variants:
            variants.append(v)

    if raw:
        _add(raw)
    if len(digits) >= 7:
        _add(digits)
    # 10-digit US/NANP formatting variants (also extract trailing 10 digits for 11-digit +1 numbers)
    ten = digits[-10:] if len(digits) == 11 and digits.startswith("1") else (digits if len(digits) == 10 else "")
    if len(ten) == 10:
        a, b, c = ten[:3], ten[3:6], ten[6:]
        for fmt in (
            ten,
            f"1{ten}",
            f"+1{ten}",
            f"+1 {a}-{b}-{c}",
            f"+1 ({a}) {b}-{c}",
            f"+1-{a}-{b}-{c}",
            f"1-{a}-{b}-{c}",
            f"({a}) {b}-{c}",
            f"({a}){b}-{c}",
            f"{a}-{b}-{c}",
            f"{a}.{b}.{c}",
            f"{a} {b} {c}",
        ):
            _add(fmt)
    elif len(digits) >= 7:
        _add(f"+{digits}")
    return variants


def mask_full_name(name: str) -> str:
    """Mask a personal name to initials (e.g. 'Jane Doe' -> 'J*** D***')."""
    parts = [p for p in str(name or "").strip().split() if p]
    if not parts:
        return ""
    return " ".join(f"{p[0]}***" for p in parts)


def mask_phone(phone: str) -> str:
    """Mask a phone number leaving only the last 4 digits (e.g. '***-***-4567')."""
    digits = normalize_phone_digits(phone)
    if len(digits) < 4:
        return "***"
    return f"***-***-{digits[-4:]}"


def mask_address(street: str = "", city: str = "", state_region: str = "", postal_code: str = "") -> str:
    """Mask street/postal address components without leaking exact home address."""
    tokens: list[str] = []
    if street.strip():
        parts = street.strip().split()
        tokens.append(" ".join(f"{p[0]}***" for p in parts[:2]))
    if city.strip():
        tokens.append(f"{city.strip()[0]}***")
    if state_region.strip():
        tokens.append(state_region.strip().upper()[:2])
    if postal_code.strip():
        pc = postal_code.strip()
        tokens.append(f"{pc[:2]}***" if len(pc) >= 3 else "***")
    return ", ".join(tokens)


class IdentityProfile(BaseModel):
    """TRUSTED ZONE ONLY: encrypted personal identity assets used for leak detection & opt-outs."""

    full_name: str = ""
    aliases: list[str] = Field(default_factory=list)
    phone_numbers: list[str] = Field(default_factory=list)
    email_addresses: list[str] = Field(default_factory=list)
    street_address: str = ""
    city: str = ""
    state_region: str = ""
    postal_code: str = ""
    country: str = "US"
    updated_at: str = Field(default_factory=utc_now_iso)

    def iter_sensitive_values(self) -> list[str]:
        """Return every PII string and formatting variant to register in RedactionFirewall."""
        secrets_out: list[str] = []

        def _add(val: str) -> None:
            v = val.strip()
            if len(v) >= 4 and v not in secrets_out:
                secrets_out.append(v)

        for raw_name in [self.full_name, *self.aliases]:
            n = raw_name.strip()
            if not n:
                continue
            for case_v in (n, n.lower(), n.upper(), n.title()):
                _add(case_v)
            parts = n.split()
            # Also protect distinctive last name (>= 4 chars) to block partial-name leaks.
            if len(parts) >= 2 and len(parts[-1]) >= 4:
                last = parts[-1]
                for case_v in (last, last.lower(), last.upper(), last.title()):
                    _add(case_v)

        for phone in self.phone_numbers:
            for variant in phone_redaction_variants(phone):
                _add(variant)

        for addr in self.email_addresses:
            a = addr.strip()
            if a:
                _add(a)
                _add(a.lower())

        if self.street_address.strip():
            s = self.street_address.strip()
            _add(s)
            _add(s.lower())

        if len(self.postal_code.strip()) >= 5:
            _add(self.postal_code.strip())

        return secrets_out

    def to_blind_view(self) -> "BlindIdentityProfile":
        configured = any(
            [
                bool(self.full_name.strip()),
                bool(self.phone_numbers),
                bool(self.email_addresses),
                bool(self.street_address.strip()),
            ]
        )
        return BlindIdentityProfile(
            configured=configured,
            full_name_masked=mask_full_name(self.full_name),
            aliases_count=len([a for a in self.aliases if a.strip()]),
            phones_masked=[mask_phone(p) for p in self.phone_numbers if p.strip()],
            emails_masked=[mask_username(e) for e in self.email_addresses if e.strip()],
            address_masked=mask_address(
                self.street_address,
                self.city,
                self.state_region,
                self.postal_code,
            ),
            country=self.country or "US",
            updated_at=self.updated_at,
        )


class BlindIdentityProfile(BaseModel):
    """Safe masked projection of IdentityProfile visible to LLMs, CLI, and dashboard."""

    configured: bool = False
    full_name_masked: str = ""
    aliases_count: int = 0
    phones_masked: list[str] = Field(default_factory=list)
    emails_masked: list[str] = Field(default_factory=list)
    address_masked: str = ""
    country: str = "US"
    updated_at: Optional[str] = None


class IdentityExposure(BaseModel):
    """Anonymized identity exposure finding (zero raw PII)."""

    exposure_id: str
    source_type: Literal[
        "data_broker",
        "credential_breach",
        "dark_web_alert",
        "spam_call_signal",
        "breach_email",
        "pii_blast_radius",
    ]
    source_name: str
    source_domain: Optional[str] = None
    broker_id: Optional[str] = None
    exposed_fields: list[PiiFieldType] = Field(default_factory=list)
    severity: Literal["critical", "high", "medium", "low"] = "high"
    status: Literal["open", "in_progress", "mitigated", "dismissed"] = "open"
    summary: str = ""
    related_handle: Optional[str] = None
    detected_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)


class BrokerOptOutRecord(BaseModel):
    """Tracks opt-out progress and 90-day re-scrape rechecks for a data broker."""

    broker_id: str
    broker_name: str
    status: BrokerOptOutStatus = "unverified"
    opt_out_url: str
    verification_method: str = ""
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    recheck_after: Optional[str] = None
    notes: str = ""


class SpamIncident(BaseModel):
    """Blind record of a spam call, smishing text, or social-engineering contact."""

    incident_id: str
    channel: Literal["phone_call", "sms_smishing", "voicemail", "email_phishing"] = "phone_call"
    caller_known_pii: list[PiiFieldType] = Field(default_factory=list)
    impersonated_org: str = ""
    caller_last4: str = ""
    reported_at: str = Field(default_factory=utc_now_iso)
    notes: str = ""


class IdentityDefenseChecklist(BaseModel):
    """Tracks anti-spam-call and identity-theft hardening protections."""

    national_dnc_registered: bool = False
    carrier_spam_filter_enabled: bool = False
    carrier_sim_lock_enabled: bool = False
    credit_freeze_equifax: bool = False
    credit_freeze_experian: bool = False
    credit_freeze_transunion: bool = False
    phone_aliasing_enabled: bool = False
    email_aliasing_enabled: bool = False
    updated_at: str = Field(default_factory=utc_now_iso)


class IdentityState(BaseModel):
    """Complete identity protection state persisted inside the encrypted vault."""

    profile: Optional[IdentityProfile] = None
    exposures: dict[str, IdentityExposure] = Field(default_factory=dict)
    broker_opt_outs: dict[str, BrokerOptOutRecord] = Field(default_factory=dict)
    spam_incidents: list[SpamIncident] = Field(default_factory=list)
    defenses: IdentityDefenseChecklist = Field(default_factory=IdentityDefenseChecklist)
    last_scanned_at: Optional[str] = None


class IdentityActionItem(BaseModel):
    """Prioritized blind action item for reducing spam calls and PII exposure."""

    action_id: str
    category: Literal[
        "spam_defense",
        "sim_swap_defense",
        "data_broker_optout",
        "credential_rotation",
        "credit_freeze",
        "aliasing",
        "profile_setup",
    ]
    priority_score: int = Field(..., ge=0, le=100)
    severity: Literal["critical", "high", "medium", "low"]
    title: str
    reason: str
    recommended_tool: str = ""
    broker_id: Optional[str] = None
    related_handle: Optional[str] = None
    portal_url: Optional[str] = None


class IdentityProtectionPlan(BaseModel):
    generated_at: str = Field(default_factory=utc_now_iso)
    identity_score: int
    open_exposures: int
    spam_incidents_count: int
    brokers_removed: int
    brokers_total: int
    actions: list[IdentityActionItem] = Field(default_factory=list)


class IdentityScanReport(BaseModel):
    scanned_at: str = Field(default_factory=utc_now_iso)
    identity_score: int
    profile_configured: bool
    open_exposures: int
    new_exposures: int
    recheck_due_brokers: int = 0
    spam_incidents_count: int = 0
    exposures: list[IdentityExposure] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


def compute_identity_health_score(
    state: IdentityState,
    *,
    tier1_broker_ids: Optional[list[str]] = None,
) -> int:
    """Compute a 0-100 Identity Protection & Anti-Spam Score from blind state."""
    score = 100.0
    defenses = state.defenses

    # Core spam-call & identity hardening defenses (up to -42 pts if none enabled)
    defense_penalties = [
        (defenses.national_dnc_registered, 6.0),
        (defenses.carrier_spam_filter_enabled, 7.0),
        (defenses.carrier_sim_lock_enabled, 9.0),
        (defenses.credit_freeze_equifax, 4.0),
        (defenses.credit_freeze_experian, 4.0),
        (defenses.credit_freeze_transunion, 4.0),
        (defenses.phone_aliasing_enabled, 4.0),
        (defenses.email_aliasing_enabled, 4.0),
    ]
    for enabled, penalty in defense_penalties:
        if not enabled:
            score -= penalty

    # Open identity exposures (breaches, dark-web alerts, broker listings)
    open_exposures = [e for e in state.exposures.values() if e.status in ("open", "in_progress")]
    exp_penalty = 0.0
    for exp in open_exposures:
        if exp.severity == "critical":
            exp_penalty += 12.0
        elif exp.severity == "high":
            exp_penalty += 7.0
        elif exp.severity == "medium":
            exp_penalty += 4.0
        else:
            exp_penalty += 1.5
    score -= min(36.0, exp_penalty)

    # Unaddressed Tier-1 people-search brokers (especially impactful when spam calls occur)
    if tier1_broker_ids:
        t1_cleared = sum(
            1
            for bid in tier1_broker_ids
            if bid in state.broker_opt_outs
            and state.broker_opt_outs[bid].status in ("removed", "not_listed")
        )
        t1_pending = len(tier1_broker_ids) - t1_cleared
        if t1_pending > 0:
            per_broker = 16.0 / max(1, len(tier1_broker_ids))
            score -= t1_pending * per_broker

    # Active spam incidents where caller knew name/phone/address indicate live exposure
    pii_spam = [
        s
        for s in state.spam_incidents
        if any(f in s.caller_known_pii for f in ("full_name", "phone_number", "home_address"))
    ]
    if pii_spam and not (defenses.carrier_sim_lock_enabled and defenses.carrier_spam_filter_enabled):
        score -= min(10.0, 4.0 * len(pii_spam))

    # Bonus credit (+4) once encrypted profile is configured so scanner can correlate PII
    if state.profile is None or not state.profile.to_blind_view().configured:
        score -= 4.0

    return max(0, min(100, int(round(score))))
