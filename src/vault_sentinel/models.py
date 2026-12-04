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
