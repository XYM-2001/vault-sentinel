"""Zero-knowledge risk triage and autonomous batch remediation orchestrator."""

from __future__ import annotations

from typing import Callable, Literal, Optional

from .agent import BlindRotationAgent
from .broker import SecretBroker
from .browser.blind_browser import HitlHandler
from .detectors.hygiene import PasswordHygieneAuditor
from .llm.base import LLMProvider
from .models import (
    BatchRemediationReport,
    BlindCredentialView,
    PasswordPolicy,
    RemediationItem,
    RemediationPlan,
    RotationProgressEvent,
    RotationResult,
    compute_vault_health_score,
    utc_now_iso,
)


SeverityLevel = Literal["critical", "high", "medium", "low"]
_SEVERITY_RANK: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def score_credential_risk(view: BlindCredentialView) -> RemediationItem:
    """Compute a deterministic 0-100 risk priority score from blind metadata only."""
    score = 0
    reasons: list[str] = []

    if view.compromised:
        score += 55
        if view.breach_count >= 10:
            score += 20
            reasons.append(f"Breached in HIBP corpus ({view.breach_count} exposures)")
        elif view.breach_count > 0:
            score += 12
            reasons.append(f"Breached in HIBP corpus ({view.breach_count} exposures)")
        if any(src.startswith("email_alert:") for src in view.alert_sources):
            score += 18
            reasons.append("Flagged by security/breach email alert")
        elif not view.breach_count:
            reasons.append("Marked compromised")

    issues = set(view.hygiene_issues or [])
    if "reused_password" in issues:
        score += 24
        reasons.append("Password reused across multiple accounts")
    if "short_password" in issues:
        score += 18
        reasons.append("Password shorter than minimum policy")
    if "predictable_pattern" in issues:
        score += 18
        reasons.append("Contains predictable sequence or weak pattern")
    if "low_complexity" in issues:
        score += 12
        reasons.append("Insufficient character-class diversity")
    if "low_entropy" in issues:
        score += 12
        reasons.append("Low estimated Shannon entropy")
    if "stale_password" in issues:
        score += 10
        reasons.append("Password exceeds rotation age threshold")

    if score > 0 and view.change_password_url:
        score = min(100, score + 3)

    score = max(0, min(100, score))
    if score >= 70:
        severity: SeverityLevel = "critical"
        action: Literal["rotate_now", "rotate_soon", "review_manual"] = "rotate_now"
    elif score >= 40:
        severity = "high"
        action = "rotate_now"
    elif score >= 15:
        severity = "medium"
        action = "rotate_soon"
    else:
        severity = "low"
        action = "review_manual"

    if not reasons:
        reasons.append("No active risk signals")

    return RemediationItem(
        handle=view.handle,
        site_name=view.site_name,
        username_masked=view.username_masked,
        priority_score=score,
        severity=severity,
        recommended_action=action,
        reasons=reasons,
        compromised=view.compromised,
        breach_count=view.breach_count,
        has_change_url=bool(view.change_password_url),
    )


class RemediationOrchestrator:
    """Triages vault posture and executes autonomous multi-credential rotation campaigns."""

    def __init__(
        self,
        broker: SecretBroker,
        llm_factory: Callable[[], LLMProvider],
        *,
        hygiene: Optional[PasswordHygieneAuditor] = None,
        headless: bool = True,
        hitl_handler: Optional[HitlHandler] = None,
        browser_channel: Optional[str] = None,
    ) -> None:
        self.broker = broker
        self.llm_factory = llm_factory
        self.hygiene = hygiene or PasswordHygieneAuditor()
        self.headless = headless
        self.hitl_handler = hitl_handler
        self.browser_channel = browser_channel

    def plan_remediation(
        self,
        *,
        min_severity: SeverityLevel = "medium",
        include_healthy: bool = False,
    ) -> RemediationPlan:
        views = self.broker.list_credentials()
        health_before = compute_vault_health_score(views)
        threshold = _SEVERITY_RANK[min_severity]

        scored = [score_credential_risk(v) for v in views]
        scored.sort(key=lambda it: (-it.priority_score, -it.breach_count, it.site_name.lower()))

        actionable = [
            it
            for it in scored
            if (include_healthy or it.priority_score > 0) and _SEVERITY_RANK[it.severity] >= threshold
        ]
        plan = RemediationPlan(
            health_score_before=health_before,
            total_credentials=len(views),
            actionable_count=len(actionable),
            items=actionable,
        )
        scrubbed = self.broker.sanitize_for_llm(plan.model_dump(), context="orchestrator.plan")
        return RemediationPlan.model_validate(scrubbed)

    async def execute_plan(
        self,
        *,
        handles: Optional[list[str]] = None,
        min_severity: SeverityLevel = "high",
        limit: Optional[int] = None,
        policy: Optional[PasswordPolicy] = None,
        dry_run: bool = False,
        verify_relogin: bool = True,
        verify_hibp: bool = False,
        max_steps: int = 20,
        stop_on_error: bool = False,
        on_progress: Optional[Callable[[RotationProgressEvent], None]] = None,
    ) -> BatchRemediationReport:
        started_at = utc_now_iso()
        views_before = self.broker.list_credentials()
        health_before = compute_vault_health_score(views_before)

        if handles is not None:
            target_handles = list(dict.fromkeys(handles))
        else:
            plan = self.plan_remediation(min_severity=min_severity)
            target_handles = [item.handle for item in plan.items]

        skipped = 0
        if limit is not None and limit >= 0 and len(target_handles) > limit:
            skipped = len(target_handles) - limit
            target_handles = target_handles[:limit]

        self.broker.audit_log.log_event(
            "orchestrator.campaign_started",
            details={
                "target_count": len(target_handles),
                "min_severity": min_severity,
                "dry_run": dry_run,
                "health_score_before": health_before,
            },
        )

        results: list[RotationResult] = []
        rotated = 0
        dry_run_cnt = 0
        aborted = 0
        failed = 0

        for idx, handle in enumerate(target_handles):
            agent = BlindRotationAgent(
                self.broker,
                self.llm_factory(),
                headless=self.headless,
                hitl_handler=self.hitl_handler,
                browser_channel=self.browser_channel,
            )
            res = await agent.rotate_credential(
                handle,
                policy=policy,
                max_steps=max_steps,
                dry_run=dry_run,
                verify_relogin=verify_relogin,
                verify_hibp=verify_hibp,
                on_progress=on_progress,
            )
            results.append(res)
            if res.status == "rotated":
                rotated += 1
            elif res.status == "dry_run":
                dry_run_cnt += 1
            elif res.status in ("aborted", "hitl_aborted"):
                aborted += 1
                if stop_on_error:
                    skipped += len(target_handles) - idx - 1
                    break
            else:
                failed += 1
                if stop_on_error:
                    skipped += len(target_handles) - idx - 1
                    break

        # Refresh blind hygiene/reuse flags across the vault when any rotation committed
        if rotated > 0 and not dry_run:
            self.hygiene.audit_vault(self.broker.vault)

        views_after = self.broker.list_credentials()
        health_after = compute_vault_health_score(views_after)

        report = BatchRemediationReport(
            started_at=started_at,
            health_score_before=health_before,
            health_score_after=health_after,
            attempted=len(results),
            rotated=rotated,
            dry_run=dry_run_cnt,
            aborted=aborted,
            failed=failed,
            skipped=skipped,
            results=results,
        )
        scrubbed = self.broker.sanitize_for_llm(report.model_dump(), context="orchestrator.report")
        clean_report = BatchRemediationReport.model_validate(scrubbed)

        self.broker.audit_log.log_event(
            "orchestrator.campaign_completed",
            details={
                "attempted": clean_report.attempted,
                "rotated": clean_report.rotated,
                "dry_run": clean_report.dry_run,
                "aborted": clean_report.aborted,
                "failed": clean_report.failed,
                "skipped": clean_report.skipped,
                "health_score_before": clean_report.health_score_before,
                "health_score_after": clean_report.health_score_after,
            },
        )
        return clean_report
