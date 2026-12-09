"""Unified zero-knowledge Security Posture Briefing and environment diagnostics (`doctor`).

Combines Vault Health Score (credentials), Identity Protection Score (spam calls,
PII exposure, data-broker opt-outs), and tamper-evident audit integrity into a
single prioritized next-step queue for the CLI, MCP host (`agy`), and dashboard.
"""

from __future__ import annotations

import os
import pathlib
import shutil
import stat
import sys
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

from .audit import TamperEvidentAuditLog
from .broker import SecretBroker
from .config import default_config_path, load_config
from .identity import IdentityShieldService
from .llm.deterministic import DeterministicRuleProvider
from .models import compute_vault_health_score, utc_now_iso
from .orchestrator import RemediationOrchestrator


class UnifiedPriorityAction(BaseModel):
    """A single blind, prioritized next step across credentials & identity protection."""

    action_id: str
    domain: Literal["credential", "identity"]
    category: str
    priority_score: int = Field(..., ge=0, le=100)
    severity: Literal["critical", "high", "medium", "low"]
    quick_win: bool = False
    title: str
    reason: str
    recommended_action: str
    handle: Optional[str] = None
    broker_id: Optional[str] = None
    portal_url: Optional[str] = None


class SecurityBriefing(BaseModel):
    """Unified blind security posture summary (zero secrets, zero raw PII)."""

    generated_at: str = Field(default_factory=utc_now_iso)
    combined_score: int = Field(..., ge=0, le=100)
    vault_health_score: int = Field(..., ge=0, le=100)
    identity_score: int = Field(..., ge=0, le=100)
    audit_chain_valid: bool = True
    total_credentials: int = 0
    compromised_credentials: int = 0
    reused_credentials: int = 0
    weak_credentials: int = 0
    open_identity_exposures: int = 0
    spam_incidents_count: int = 0
    brokers_removed: int = 0
    brokers_total: int = 0
    identity_profile_configured: bool = False
    quick_wins: list[UnifiedPriorityAction] = Field(default_factory=list)
    top_actions: list[UnifiedPriorityAction] = Field(default_factory=list)


class SecurityBriefingService:
    """Computes a unified blind security briefing across credentials and Identity Shield."""

    def __init__(self, broker: SecretBroker) -> None:
        self.broker = broker
        self.identity = IdentityShieldService(broker)

    def build_briefing(self, *, max_actions: int = 12) -> SecurityBriefing:
        views = self.broker.list_credentials()
        vault_score = compute_vault_health_score(views)
        chain_valid, _ = self.broker.audit_log.verify_chain()

        id_status = self.identity.get_blind_status()
        identity_score = int(id_status["identity_score"])
        id_plan = self.identity.build_protection_plan(max_actions=20)

        orch = RemediationOrchestrator(self.broker, lambda: DeterministicRuleProvider())
        cred_plan = orch.plan_remediation(min_severity="medium", include_healthy=False)

        # Weighted blend: 55% credential security, 45% identity shield, minus 15 if audit tampered
        combined = round(vault_score * 0.55 + identity_score * 0.45)
        if not chain_valid:
            combined = max(0, combined - 15)
        combined = max(0, min(100, int(combined)))

        merged: list[UnifiedPriorityAction] = []
        seen_handles: set[str] = set()

        for item in cred_plan.items:
            seen_handles.add(item.handle)
            merged.append(
                UnifiedPriorityAction(
                    action_id=f"cred_{item.handle}",
                    domain="credential",
                    category="credential_rotation",
                    priority_score=item.priority_score,
                    severity=item.severity,
                    quick_win=bool(item.has_change_url or not item.compromised),
                    title=f"Rotate {item.site_name} ({item.username_masked})",
                    reason="; ".join(item.reasons),
                    recommended_action=f"vault-sentinel rotate {item.handle} (or MCP rotation_start)",
                    handle=item.handle,
                )
            )

        for act in id_plan.actions:
            # Avoid duplicating a credential rotation action already in cred_plan
            if act.related_handle and act.related_handle in seen_handles:
                continue
            is_quick = act.category in ("spam_defense", "sim_swap_defense", "profile_setup", "credit_freeze")
            merged.append(
                UnifiedPriorityAction(
                    action_id=act.action_id,
                    domain="identity",
                    category=act.category,
                    priority_score=act.priority_score,
                    severity=act.severity,
                    quick_win=is_quick,
                    title=act.title,
                    reason=act.reason,
                    recommended_action=act.recommended_tool,
                    handle=act.related_handle,
                    broker_id=act.broker_id,
                    portal_url=act.portal_url,
                )
            )

        merged.sort(key=lambda a: (-a.priority_score, a.domain, a.title.lower()))
        quick_wins = [a for a in merged if a.quick_win][:4]

        compromised_cnt = sum(1 for v in views if v.compromised)
        reused_cnt = sum(1 for v in views if "reused_password" in v.hygiene_issues)
        weak_cnt = sum(
            1
            for v in views
            if any(
                iss in v.hygiene_issues
                for iss in ("short_password", "low_complexity", "low_entropy", "predictable_pattern", "stale_password")
            )
        )

        briefing = SecurityBriefing(
            combined_score=combined,
            vault_health_score=vault_score,
            identity_score=identity_score,
            audit_chain_valid=chain_valid,
            total_credentials=len(views),
            compromised_credentials=compromised_cnt,
            reused_credentials=reused_cnt,
            weak_credentials=weak_cnt,
            open_identity_exposures=int(id_status["open_exposures"]),
            spam_incidents_count=int(id_status["spam_incidents_count"]),
            brokers_removed=int(id_status["brokers_removed"]),
            brokers_total=int(id_status["brokers_total"]),
            identity_profile_configured=bool(id_status["profile"].get("configured")),
            quick_wins=quick_wins,
            top_actions=merged[: max(1, max_actions)],
        )
        scrubbed = self.broker.sanitize_for_llm(briefing.model_dump(), context="briefing.unified")
        return SecurityBriefing.model_validate(scrubbed)


def run_environment_doctor(
    *,
    vault_path: str | pathlib.Path,
    audit_log_path: str | pathlib.Path,
    passphrase_file: Optional[str | pathlib.Path] = None,
) -> dict[str, Any]:
    """Run local zero-knowledge environment and security-hygiene diagnostics."""
    checks: list[dict[str, Any]] = []

    def _add(name: str, status: Literal["ok", "warn", "fail"], detail: str, fix: str = "") -> None:
        checks.append({"name": name, "status": status, "detail": detail, "fix": fix})

    # 1. Python version
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    if sys.version_info >= (3, 12):
        _add("python", "ok", f"Python {py_ver}")
    else:
        _add("python", "fail", f"Python {py_ver} (< 3.12)", "Install Python 3.12+.")

    # 2. Vault file existence & POSIX permissions
    vpath = pathlib.Path(vault_path).expanduser()
    if vpath.exists():
        perm_ok = True
        if os.name != "nt":
            try:
                mode = stat.S_IMODE(vpath.stat().st_mode)
                if mode & 0o077:
                    perm_ok = False
                    _add(
                        "vault_file",
                        "warn",
                        f"{vpath} has overly permissive mode {oct(mode)}",
                        f"chmod 600 '{vpath}'",
                    )
            except OSError:
                pass
        if perm_ok:
            _add("vault_file", "ok", f"Encrypted vault present at {vpath}")
    else:
        _add("vault_file", "warn", f"No vault found at {vpath}", "Run 'vault-sentinel init' or 'vault-sentinel quickstart'.")

    # 3. Audit log chain integrity
    apath = pathlib.Path(audit_log_path).expanduser()
    if apath.exists():
        diag = TamperEvidentAuditLog(apath).diagnose_chain()
        if diag["valid"]:
            _add("audit_chain", "ok", f"SHA-256 hash chain verified ({apath})")
        elif diag["concurrent_fork_only"]:
            _add(
                "audit_chain",
                "fail",
                f"Audit chain forked by concurrent writers ({diag['link_mismatches']} link mismatch(es), 0 tampered records)",
                "Run 'vault-sentinel verify-audit --repair' to archive a backup and re-chain cleanly.",
            )
        else:
            _add(
                "audit_chain",
                "fail",
                f"Audit chain integrity failed ({diag['tampered_records']} tampered record(s), {len(diag['errors'])} total error(s))",
                "Run 'vault-sentinel verify-audit' to inspect audit.jsonl for tampering.",
            )
    else:
        _add("audit_chain", "ok", f"Audit log not yet created ({apath})")

    # 4. Passphrase file hygiene (if configured)
    cfg = load_config()
    eff_pass_file = passphrase_file or os.environ.get("VAULT_SENTINEL_PASSPHRASE_FILE") or cfg.passphrase_file
    if eff_pass_file:
        pf = pathlib.Path(eff_pass_file).expanduser()
        if not pf.exists():
            _add("passphrase_file", "warn", f"Configured passphrase file missing: {pf}", "Update with 'vault-sentinel config set --passphrase-file ...'.")
        elif os.name != "nt" and (stat.S_IMODE(pf.stat().st_mode) & 0o077):
            _add(
                "passphrase_file",
                "warn",
                f"Passphrase file {pf} is readable by group/others",
                f"chmod 600 '{pf}'",
            )
        else:
            _add("passphrase_file", "ok", f"Configured passphrase file present ({pf})")
    else:
        _add(
            "passphrase_file",
            "ok",
            "No passphrase file configured (interactive prompt or env var will be used)",
            "Optional: run 'vault-sentinel config set --passphrase-file <path>' to skip repeated prompts.",
        )

    # 5. Local config.json
    cfg_path = default_config_path()
    if cfg_path.exists():
        _add("local_config", "ok", f"Saved non-secret preferences at {cfg_path}")
    else:
        _add("local_config", "ok", "Using default paths (no config.json yet)", "Optional: 'vault-sentinel config set --browser-channel chrome'")

    # 6. Global CLI launcher
    cli_on_path = shutil.which("vault-sentinel")
    if cli_on_path:
        _add("cli_launcher", "ok", f"Global CLI on PATH: {cli_on_path}")
    else:
        _add("cli_launcher", "warn", "vault-sentinel not found on global PATH", "Run 'vault-sentinel install-cli' so you never need to activate .venv.")

    # 7. Playwright & browser readiness
    try:
        import playwright  # noqa: F401
        _add("playwright", "ok", "Playwright Python package installed")
    except Exception:
        _add("playwright", "fail", "Playwright is not installed", "pip install playwright && python -m playwright install chromium")

    # 8. AI Planner / MCP readiness
    if os.environ.get("GEMINI_API_KEY"):
        _add("ai_planner", "ok", "GEMINI_API_KEY configured (hybrid + gemini ready)")
    elif os.environ.get("VAULT_SENTINEL_LOCAL_LLM_URL"):
        _add("ai_planner", "ok", f"Local OpenAI LLM configured ({os.environ['VAULT_SENTINEL_LOCAL_LLM_URL']})")
    else:
        _add(
            "ai_planner",
            "ok",
            "Zero-API-key mode active (Antigravity MCP + deterministic planner ready)",
            "Connect local agy with 'vault-sentinel mcp-config' or configure Ollama for local dashboard escalation.",
        )

    overall = (
        "fail"
        if any(c["status"] == "fail" for c in checks)
        else ("warn" if any(c["status"] == "warn" for c in checks) else "ok")
    )
    return {
        "overall": overall,
        "checks": checks,
        "config": cfg.model_dump(),
    }
