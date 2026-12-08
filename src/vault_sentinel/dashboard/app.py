"""Loopback-only FastAPI dashboard with ephemeral per-session token auth."""

from __future__ import annotations

import asyncio
import pathlib
import secrets
from typing import Any, Awaitable, Callable, Literal, Optional
from urllib.parse import urlparse

import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from ..agent import BlindRotationAgent
from ..briefing import SecurityBriefingService
from ..broker import DomainPinningError, SecretBroker
from ..clipboard import ClipboardError, DEFAULT_CLIPBOARD_TTL_SECONDS, EphemeralClipboard
from ..crypto import generate_secure_password
from ..daemon import SentinelDaemon
from ..detectors.email_alerts import GoogleAlertEmailParser, match_alerts_to_vault
from ..detectors.hygiene import PasswordHygieneAuditor
from ..identity import IdentityCopyField, IdentityShieldService
from ..llm.base import LLMProvider
from ..llm.deterministic import DeterministicRuleProvider
from ..models import (
    BrokerOptOutStatus,
    HitlPrompt,
    IdentityProfile,
    PasswordPolicy,
    PiiFieldType,
    RotationProgressEvent,
    RotationResult,
    compute_vault_health_score,
)
from ..orchestrator import RemediationOrchestrator, SeverityLevel
from ..vault.base import CredentialNotFoundError, VaultError
from ..vault.importers import ChromeCSVImporter


LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
ALLOWED_CLIENT_HOSTS = {"127.0.0.1", "::1", "localhost", "testclient"}
STATIC_DIR = pathlib.Path(__file__).resolve().parent / "static"
STATIC_INDEX = STATIC_DIR / "index.html"
STATIC_CSS = STATIC_DIR / "styles.css"
STATIC_JS = STATIC_DIR / "app.js"

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'self'"
)


def assert_loopback_host(host: str) -> None:
    """Enforce that the local dashboard NEVER binds to a non-loopback interface."""
    normalized = host.strip().lower()
    if normalized not in LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing to bind dashboard to non-loopback host '{host}'. "
            f"Allowed hosts: {sorted(LOOPBACK_HOSTS)}."
        )


def _assert_loopback_client(request: Request) -> None:
    client_host = request.client.host if request.client else "127.0.0.1"
    if client_host not in ALLOWED_CLIENT_HOSTS:
        raise HTTPException(status_code=403, detail="Loopback clients only.")


class RotateRequest(BaseModel):
    dry_run: bool = False
    verify_relogin: bool = True
    verify_hibp: bool = False


class RemediationRunRequest(BaseModel):
    min_severity: SeverityLevel = "high"
    limit: Optional[int] = Field(default=None, ge=1, le=50)
    handles: Optional[list[str]] = None
    dry_run: bool = False
    verify_relogin: bool = True
    verify_hibp: bool = False
    max_steps: int = Field(default=20, ge=4, le=50)
    stop_on_error: bool = False
    password_length: int = Field(default=24, ge=8, le=128)
    include_symbols: bool = True


class HitlDecisionRequest(BaseModel):
    decision: Literal["approve", "abort"]
    otp: Optional[str] = None


class AddCredentialRequest(BaseModel):
    site_name: str = Field(..., min_length=1, max_length=120)
    login_url: str = Field(..., min_length=1, max_length=500)
    username: str = Field(default="", max_length=256)
    password: Optional[str] = None
    generate_password: bool = False
    password_length: int = Field(default=24, ge=12, le=128)
    include_symbols: bool = True
    change_password_url: Optional[str] = None
    allowed_domains: Optional[list[str]] = None
    notes_redacted: str = Field(default="", max_length=500)


class UpdateCredentialRequest(BaseModel):
    site_name: Optional[str] = None
    login_url: Optional[str] = None
    change_password_url: Optional[str] = None
    allowed_domains: Optional[list[str]] = None
    notes_redacted: Optional[str] = None


class CsvImportRequest(BaseModel):
    csv_text: str = Field(..., min_length=1)
    update_existing: bool = False


class ParseAlertRequest(BaseModel):
    eml_text: str = Field(..., min_length=1)


class IdentityProfileRequest(BaseModel):
    full_name: str = ""
    aliases: list[str] = Field(default_factory=list)
    phone_numbers: list[str] = Field(default_factory=list)
    email_addresses: list[str] = Field(default_factory=list)
    street_address: str = ""
    city: str = ""
    state_region: str = ""
    postal_code: str = ""
    country: str = "US"


class SpamIncidentRequest(BaseModel):
    channel: Literal["phone_call", "sms_smishing", "voicemail", "email_phishing"] = "phone_call"
    caller_known_pii: list[PiiFieldType] = Field(default_factory=lambda: ["full_name", "phone_number"])
    impersonated_org: str = ""
    caller_last4: str = ""
    notes: str = ""


class DefenseUpdateRequest(BaseModel):
    updates: dict[str, bool]


class BrokerStatusRequest(BaseModel):
    status: BrokerOptOutStatus
    notes: str = ""


class IdentityClipboardCopyRequest(BaseModel):
    field: IdentityCopyField
    broker_id: Optional[str] = None
    ttl_seconds: int = Field(default=DEFAULT_CLIPBOARD_TTL_SECONDS, ge=5, le=300)


class AssistedStartRequest(BaseModel):
    length: int = Field(default=24, ge=8, le=128)
    include_symbols: bool = True
    verify_hibp: bool = False
    copy_to_clipboard: bool = True
    clipboard_ttl_seconds: int = Field(default=DEFAULT_CLIPBOARD_TTL_SECONDS, ge=5, le=300)


class AssistedCopyRequest(BaseModel):
    slot: Literal["pending_password", "current_password", "username"] = "pending_password"
    regenerate: bool = False
    clipboard_ttl_seconds: int = Field(default=DEFAULT_CLIPBOARD_TTL_SECONDS, ge=5, le=300)


class AssistedFinishRequest(BaseModel):
    success: bool


class HitlCoordinator:
    """Coordinates paused Playwright rotations with dashboard approvals."""

    def __init__(self) -> None:
        self._pending: dict[str, HitlPrompt] = {}
        self._waiters: dict[str, asyncio.Future[str]] = {}

    def list_pending(self) -> list[HitlPrompt]:
        return [p for p in self._pending.values() if p.status == "pending"]

    async def handle_prompt(self, prompt: HitlPrompt) -> str:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[str] = loop.create_future()
        self._pending[prompt.request_id] = prompt
        self._waiters[prompt.request_id] = fut
        try:
            return await fut
        finally:
            self._waiters.pop(prompt.request_id, None)

    def resolve(self, request_id: str, decision: Literal["approve", "abort"], otp: Optional[str] = None) -> HitlPrompt:
        prompt = self._pending.get(request_id)
        if prompt is None:
            raise KeyError(f"Unknown HITL request: {request_id}")
        fut = self._waiters.get(request_id)
        if decision == "abort":
            prompt.status = "aborted"
            value = "abort"
        else:
            prompt.status = "approved"
            value = f"otp:{otp.strip()}" if otp and otp.strip() else "approved"
        if fut is not None and not fut.done():
            fut.set_result(value)
        return prompt


def create_dashboard_app(
    broker: SecretBroker,
    daemon: SentinelDaemon,
    *,
    auth_token: Optional[str] = None,
    rotation_runner: Optional[Callable[[str, bool, bool], Awaitable[RotationResult]]] = None,
    hitl_coordinator: Optional[HitlCoordinator] = None,
    llm_factory: Optional[Callable[[], LLMProvider]] = None,
    provider_name: str = "deterministic",
    headless: bool = True,
    clipboard: Optional[EphemeralClipboard] = None,
) -> FastAPI:
    token = auth_token or secrets.token_urlsafe(32)
    coordinator = hitl_coordinator or HitlCoordinator()
    active_rotations: dict[str, dict[str, Any]] = {}
    assisted_sessions: dict[str, dict[str, Any]] = {}
    ephemeral_clip = clipboard or EphemeralClipboard()

    app = FastAPI(title="Vault Sentinel Local Dashboard", docs_url=None, redoc_url=None)
    app.state.auth_token = token
    app.state.hitl_coordinator = coordinator
    app.state.active_rotations = active_rotations
    app.state.assisted_sessions = assisted_sessions
    app.state.clipboard = ephemeral_clip
    app.state.provider_name = provider_name

    @app.middleware("http")
    async def security_guard_middleware(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
        if sec_fetch_site == "cross-site":
            return JSONResponse(
                status_code=403,
                content={"detail": "Cross-site requests are blocked."},
            )

        origin = (request.headers.get("origin") or "").strip()
        if origin:
            parsed_origin = urlparse(origin)
            origin_host = (parsed_origin.hostname or "").lower().strip(".")
            if origin.lower() == "null" or origin_host not in LOOPBACK_HOSTS:
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Non-loopback Origin header rejected."},
                )

        response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP_POLICY
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    def require_token(x_sentinel_token: Optional[str] = Header(default=None)) -> None:
        if not x_sentinel_token or not secrets.compare_digest(x_sentinel_token, token):
            raise HTTPException(status_code=401, detail="Invalid or missing X-Sentinel-Token.")

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request) -> HTMLResponse:
        _assert_loopback_client(request)
        html_content = STATIC_INDEX.read_text(encoding="utf-8")
        rendered = html_content.replace("__SENTINEL_TOKEN__", token)
        return HTMLResponse(
            content=rendered,
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/static/styles.css")
    async def static_styles(request: Request) -> Response:
        _assert_loopback_client(request)
        return Response(
            content=STATIC_CSS.read_text(encoding="utf-8"),
            media_type="text/css; charset=utf-8",
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/static/app.js")
    async def static_js(request: Request) -> Response:
        _assert_loopback_client(request)
        return Response(
            content=STATIC_JS.read_text(encoding="utf-8"),
            media_type="application/javascript; charset=utf-8",
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/api/status", dependencies=[Depends(require_token)])
    async def api_status() -> dict[str, Any]:
        views = broker.list_credentials()
        chain_valid, chain_errors = broker.audit_log.verify_chain()
        healthy_count = sum(1 for v in views if not v.compromised and not v.hygiene_issues)
        payload = {
            "total_credentials": len(views),
            "compromised_count": sum(1 for v in views if v.compromised),
            "reused_count": sum(1 for v in views if "reused_password" in v.hygiene_issues),
            "weak_count": sum(
                1
                for v in views
                if any(
                    iss in v.hygiene_issues
                    for iss in (
                        "short_password",
                        "low_complexity",
                        "low_entropy",
                        "predictable_pattern",
                        "stale_password",
                    )
                )
            ),
            "healthy_count": healthy_count,
            "health_score": compute_vault_health_score(views),
            "pending_rotations": sum(1 for v in views if v.has_pending_rotation),
            "redaction_interceptions": broker.firewall.total_interceptions,
            "audit_chain_valid": chain_valid,
            "audit_errors_count": len(chain_errors),
            "pending_hitl_count": len(coordinator.list_pending()),
            "provider_name": provider_name,
            "hibp_enabled": daemon.hibp_enabled,
            "last_scanned_at": daemon.last_report.scanned_at if daemon.last_report else None,
            "active_rotations": list(active_rotations.values()),
            "warnings": list(daemon.last_report.warnings) if daemon.last_report else [],
        }
        return broker.sanitize_for_llm(payload, context="dashboard.status")

    @app.get("/api/credentials", dependencies=[Depends(require_token)])
    async def api_credentials() -> list[dict[str, Any]]:
        views = broker.list_credentials()
        return broker.sanitize_for_llm(
            [v.model_dump() for v in views],
            context="dashboard.credentials",
        )

    @app.post("/api/credentials", dependencies=[Depends(require_token)])
    async def api_add_credential(body: AddCredentialRequest) -> dict[str, Any]:
        parsed = urlparse(body.login_url.strip())
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise HTTPException(status_code=400, detail="login_url must be a valid http:// or https:// URL.")
        if body.change_password_url:
            cp_parsed = urlparse(body.change_password_url.strip())
            if cp_parsed.scheme.lower() not in ("http", "https") or not cp_parsed.hostname:
                raise HTTPException(status_code=400, detail="change_password_url must be a valid http:// or https:// URL.")

        if body.generate_password:
            pw = generate_secure_password(
                length=body.password_length,
                include_symbols=body.include_symbols,
            )
        else:
            pw = body.password or ""
            if not pw:
                raise HTTPException(status_code=400, detail="Password is required unless generate_password is true.")

        broker.firewall.register(pw)
        broker.firewall.register(body.username)
        safe_notes = broker.sanitize_for_llm(body.notes_redacted, context="dashboard.add_notes")
        view = broker.vault.add_entry(
            site_name=body.site_name.strip(),
            login_url=body.login_url.strip(),
            change_password_url=body.change_password_url.strip() if body.change_password_url else None,
            username=body.username.strip(),
            password=pw,
            allowed_domains=body.allowed_domains,
            notes_redacted=str(safe_notes),
        )
        broker.audit_log.log_event(
            "vault.entry_added",
            handle=view.handle,
            details={"site_name": view.site_name, "domains": view.allowed_domains, "generated": body.generate_password},
        )
        return broker.sanitize_for_llm(view.model_dump(), context="dashboard.add_credential")

    @app.patch("/api/credentials/{handle}", dependencies=[Depends(require_token)])
    async def api_update_credential(handle: str, body: UpdateCredentialRequest) -> dict[str, Any]:
        if body.login_url is not None:
            parsed = urlparse(body.login_url.strip())
            if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
                raise HTTPException(status_code=400, detail="login_url must be a valid http:// or https:// URL.")
        if "change_password_url" in body.model_fields_set and body.change_password_url:
            cp_parsed = urlparse(body.change_password_url.strip())
            if cp_parsed.scheme.lower() not in ("http", "https") or not cp_parsed.hostname:
                raise HTTPException(status_code=400, detail="change_password_url must be a valid http:// or https:// URL.")

        kwargs: dict[str, Any] = {}
        if body.site_name is not None:
            kwargs["site_name"] = body.site_name
        if body.login_url is not None:
            kwargs["login_url"] = body.login_url
        if "change_password_url" in body.model_fields_set:
            kwargs["change_password_url"] = body.change_password_url
        if body.allowed_domains is not None:
            kwargs["allowed_domains"] = body.allowed_domains
        if body.notes_redacted is not None:
            kwargs["notes_redacted"] = str(
                broker.sanitize_for_llm(body.notes_redacted, context="dashboard.edit_notes")
            )

        try:
            updated = broker.vault.update_entry(handle, **kwargs)
        except CredentialNotFoundError as exc:
            raise HTTPException(status_code=404, detail=f"Credential handle not found: {handle}") from exc
        except (VaultError, NotImplementedError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        broker.audit_log.log_event(
            "vault.entry_updated",
            handle=handle,
            details={"fields": sorted(kwargs.keys())},
        )
        return broker.sanitize_for_llm(updated.model_dump(), context="dashboard.update_credential")

    @app.delete("/api/credentials/{handle}", dependencies=[Depends(require_token)])
    async def api_delete_credential(handle: str) -> dict[str, Any]:
        if handle in active_rotations:
            raise HTTPException(status_code=409, detail=f"Cannot delete {handle} while rotation is in progress.")
        try:
            removed = broker.vault.delete_entry(handle)
        except CredentialNotFoundError as exc:
            raise HTTPException(status_code=404, detail=f"Credential handle not found: {handle}") from exc
        except (VaultError, NotImplementedError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        broker.audit_log.log_event(
            "vault.entry_deleted",
            handle=handle,
            details={"site_name": removed.site_name},
        )
        return broker.sanitize_for_llm(
            {"deleted": True, "entry": removed.model_dump()},
            context="dashboard.delete_credential",
        )

    @app.post("/api/import/csv", dependencies=[Depends(require_token)])
    async def api_import_csv(body: CsvImportRequest) -> dict[str, Any]:
        try:
            summary = await asyncio.to_thread(
                lambda: ChromeCSVImporter.import_csv_text(
                    body.csv_text,
                    broker.vault,
                    update_existing=body.update_existing,
                )
            )
        except ValueError as exc:
            safe_err = broker.sanitize_for_llm(str(exc), context="dashboard.import_csv_error")
            raise HTTPException(status_code=400, detail=str(safe_err)) from exc
        if summary.updated_count > 0:
            await asyncio.to_thread(PasswordHygieneAuditor().audit_vault, broker.vault)
        broker.sync_firewall()
        broker.audit_log.log_event(
            "vault.csv_imported",
            details={
                "imported": summary.imported_count,
                "updated": summary.updated_count,
                "duplicates": summary.skipped_duplicates,
                "invalid": summary.skipped_invalid,
                "shredded": False,
                "update_existing": body.update_existing,
                "source": "dashboard",
            },
        )
        return broker.sanitize_for_llm(summary.model_dump(), context="dashboard.import_csv")

    @app.post("/api/alerts/parse", dependencies=[Depends(require_token)])
    async def api_parse_alert(body: ParseAlertRequest) -> dict[str, Any]:
        finding = GoogleAlertEmailParser.parse_eml_bytes(body.eml_text.encode("utf-8"))
        if finding is None:
            return {"detected": False, "alert": None, "matched_findings": []}
        matched = match_alerts_to_vault([finding], broker.vault)
        broker.audit_log.log_event(
            "alerts.eml_parsed",
            details={
                "alert_id_hash": finding.alert_id_hash,
                "alert_type": finding.alert_type,
                "matched_handles": [m.handle for m in matched],
                "source": "dashboard",
            },
        )
        return broker.sanitize_for_llm(
            {
                "detected": True,
                "alert": finding.model_dump(),
                "matched_findings": [m.model_dump() for m in matched],
            },
            context="dashboard.parse_alert",
        )

    @app.post("/api/scan", dependencies=[Depends(require_token)])
    async def api_scan() -> dict[str, Any]:
        report = await asyncio.to_thread(daemon.run_once)
        return broker.sanitize_for_llm(report.model_dump(), context="dashboard.scan")

    @app.get("/api/rotations/active", dependencies=[Depends(require_token)])
    async def api_active_rotations() -> list[dict[str, Any]]:
        return broker.sanitize_for_llm(
            list(active_rotations.values()),
            context="dashboard.active_rotations",
        )

    @app.post("/api/rotate/{handle}", dependencies=[Depends(require_token)])
    async def api_rotate(handle: str, body: Optional[RotateRequest] = None) -> dict[str, Any]:
        req = body or RotateRequest()
        try:
            view = broker.get_credential_view(handle)
        except Exception as exc:
            raise HTTPException(status_code=404, detail=f"Credential handle not found: {handle}") from exc

        if handle in active_rotations:
            raise HTTPException(status_code=409, detail=f"Rotation already in progress for {handle}.")

        active_rotations[handle] = RotationProgressEvent(
            handle=handle,
            stage="starting",
            step=0,
            max_steps=15,
            message=f"Starting {'dry-run' if req.dry_run else 'blind rotation'} for {view.site_name}...",
        ).model_dump()

        def on_progress(ev: RotationProgressEvent) -> None:
            active_rotations[handle] = ev.model_dump()

        try:
            if rotation_runner is not None:
                result = await rotation_runner(handle, req.dry_run, req.verify_relogin)
            else:
                llm = llm_factory() if llm_factory is not None else DeterministicRuleProvider()
                agent = BlindRotationAgent(
                    broker,
                    llm,
                    headless=headless,
                    hitl_handler=coordinator.handle_prompt,
                )
                result = await agent.rotate_credential(
                    handle,
                    dry_run=req.dry_run,
                    verify_relogin=req.verify_relogin,
                    verify_hibp=req.verify_hibp,
                    on_progress=on_progress,
                )
            return broker.sanitize_for_llm(result.model_dump(), context="dashboard.rotate")
        finally:
            active_rotations.pop(handle, None)

    @app.get("/api/remediation/plan", dependencies=[Depends(require_token)])
    async def api_remediation_plan(
        min_severity: SeverityLevel = "medium",
        include_healthy: bool = False,
    ) -> dict[str, Any]:
        orchestrator = RemediationOrchestrator(
            broker,
            llm_factory or DeterministicRuleProvider,
            headless=headless,
            hitl_handler=coordinator.handle_prompt,
        )
        plan = orchestrator.plan_remediation(
            min_severity=min_severity,
            include_healthy=include_healthy,
        )
        return broker.sanitize_for_llm(plan.model_dump(), context="dashboard.remediation_plan")

    @app.post("/api/remediation/run", dependencies=[Depends(require_token)])
    async def api_remediation_run(body: Optional[RemediationRunRequest] = None) -> dict[str, Any]:
        req = body or RemediationRunRequest()
        if active_rotations:
            raise HTTPException(status_code=409, detail="A rotation or remediation campaign is already active.")

        campaign_key = "__campaign__"
        active_rotations[campaign_key] = RotationProgressEvent(
            handle=campaign_key,
            stage="campaign_starting",
            step=0,
            max_steps=0,
            message=f"Starting autonomous {'dry-run' if req.dry_run else 'remediation'} campaign (min_severity={req.min_severity})...",
        ).model_dump()

        def on_progress(ev: RotationProgressEvent) -> None:
            active_rotations[campaign_key] = ev.model_dump()

        try:
            orchestrator = RemediationOrchestrator(
                broker,
                llm_factory or DeterministicRuleProvider,
                headless=headless,
                hitl_handler=coordinator.handle_prompt,
            )
            policy = PasswordPolicy(length=req.password_length, include_symbols=req.include_symbols)
            report = await orchestrator.execute_plan(
                handles=req.handles,
                min_severity=req.min_severity,
                limit=req.limit,
                policy=policy,
                dry_run=req.dry_run,
                verify_relogin=req.verify_relogin,
                verify_hibp=req.verify_hibp,
                max_steps=req.max_steps,
                stop_on_error=req.stop_on_error,
                on_progress=on_progress,
            )
            return broker.sanitize_for_llm(report.model_dump(), context="dashboard.remediation_run")
        finally:
            active_rotations.pop(campaign_key, None)

    @app.get("/api/hitl", dependencies=[Depends(require_token)])
    async def api_hitl() -> list[dict[str, Any]]:
        items = [p.model_dump() for p in coordinator.list_pending()]
        return broker.sanitize_for_llm(items, context="dashboard.hitl")

    @app.post("/api/hitl/{request_id}/respond", dependencies=[Depends(require_token)])
    async def api_hitl_respond(request_id: str, body: HitlDecisionRequest) -> dict[str, Any]:
        if body.otp:
            broker.firewall.register(body.otp.strip())
        try:
            updated = coordinator.resolve(request_id, body.decision, otp=body.otp)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return broker.sanitize_for_llm(updated.model_dump(), context="dashboard.hitl_respond")

    @app.get("/api/audit", dependencies=[Depends(require_token)])
    async def api_audit(limit: int = 100) -> dict[str, Any]:
        chain_valid, errors = broker.audit_log.verify_chain()
        entries = broker.audit_log.recent(limit=max(1, min(limit, 500)))
        return broker.sanitize_for_llm(
            {
                "chain_valid": chain_valid,
                "errors": errors,
                "entries": entries,
            },
            context="dashboard.audit",
        )

    identity_service = IdentityShieldService(broker)

    @app.get("/api/identity/status", dependencies=[Depends(require_token)])
    async def api_identity_status() -> dict[str, Any]:
        return identity_service.get_blind_status()

    @app.post("/api/identity/profile", dependencies=[Depends(require_token)])
    async def api_identity_profile(body: IdentityProfileRequest) -> dict[str, Any]:
        profile = IdentityProfile(
            full_name=body.full_name.strip(),
            aliases=[a.strip() for a in body.aliases if a.strip()],
            phone_numbers=[p.strip() for p in body.phone_numbers if p.strip()],
            email_addresses=[e.strip() for e in body.email_addresses if e.strip()],
            street_address=body.street_address.strip(),
            city=body.city.strip(),
            state_region=body.state_region.strip(),
            postal_code=body.postal_code.strip(),
            country=body.country.strip() or "US",
        )
        view = identity_service.set_profile(profile)
        return broker.sanitize_for_llm(
            {"profile": view.model_dump(), "status": identity_service.get_blind_status()},
            context="dashboard.identity_profile",
        )

    @app.post("/api/identity/scan", dependencies=[Depends(require_token)])
    async def api_identity_scan() -> dict[str, Any]:
        report = await asyncio.to_thread(
            lambda: identity_service.scan_identity(alerts_dir=daemon.alerts_dir)
        )
        return report.model_dump()

    @app.get("/api/identity/plan", dependencies=[Depends(require_token)])
    async def api_identity_plan(max_actions: int = 20) -> dict[str, Any]:
        plan = identity_service.build_protection_plan(max_actions=max(1, min(max_actions, 40)))
        return plan.model_dump()

    @app.post("/api/identity/spam", dependencies=[Depends(require_token)])
    async def api_identity_spam(body: SpamIncidentRequest) -> dict[str, Any]:
        return identity_service.log_spam_incident(
            channel=body.channel,
            caller_known_pii=body.caller_known_pii,
            impersonated_org=body.impersonated_org,
            caller_last4=body.caller_last4,
            notes=body.notes,
        )

    @app.patch("/api/identity/defenses", dependencies=[Depends(require_token)])
    async def api_identity_defenses(body: DefenseUpdateRequest) -> dict[str, Any]:
        try:
            return identity_service.update_defenses(body.updates)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.patch("/api/identity/brokers/{broker_id}", dependencies=[Depends(require_token)])
    async def api_identity_broker(broker_id: str, body: BrokerStatusRequest) -> dict[str, Any]:
        try:
            return identity_service.update_broker_status(broker_id, body.status, notes=body.notes)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    briefing_service = SecurityBriefingService(broker)

    @app.get("/api/briefing", dependencies=[Depends(require_token)])
    async def api_briefing(max_actions: int = 12) -> dict[str, Any]:
        briefing = briefing_service.build_briefing(max_actions=max(1, min(max_actions, 30)))
        return briefing.model_dump()

    @app.post("/api/identity/clipboard/copy", dependencies=[Depends(require_token)])
    async def api_identity_clipboard_copy(body: IdentityClipboardCopyRequest) -> dict[str, Any]:
        try:
            secret_val, label = identity_service.resolve_profile_field_for_clipboard(
                body.field,
                broker_id=body.broker_id,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        loaded = False
        effective_ttl = body.ttl_seconds
        warning: Optional[str] = None
        try:
            effective_ttl = ephemeral_clip.copy_ephemeral(secret_val, ttl_seconds=body.ttl_seconds)
            loaded = True
        except ClipboardError as exc:
            warning = str(exc)

        broker.audit_log.log_event(
            "identity.optout_clipboard_copied",
            details={
                "field": body.field,
                "broker_id": body.broker_id,
                "clipboard_loaded": loaded,
                "clipboard_ttl_seconds": effective_ttl if loaded else 0,
                "via": "dashboard",
            },
        )
        payload: dict[str, Any] = {
            "field": body.field,
            "copied_label": label,
            "broker_id": body.broker_id,
            "clipboard_loaded": loaded,
            "clipboard_ttl_seconds": effective_ttl if loaded else 0,
        }
        if warning:
            payload["clipboard_warning"] = warning
        return broker.sanitize_for_llm(payload, context="dashboard.identity_clipboard")

    def _copy_credential_slot_local(
        handle: str,
        slot: Literal["pending_password", "current_password", "username"],
        ttl_seconds: int,
    ) -> tuple[bool, int, Optional[str]]:
        entry = broker.vault.get_trusted_entry(handle)
        if slot == "pending_password":
            val = entry.pending_password or ""
            if not val:
                raise HTTPException(status_code=400, detail=f"No pending_password staged for {handle}.")
        elif slot == "current_password":
            val = entry.current_password
        else:
            val = entry.username
        try:
            eff = ephemeral_clip.copy_ephemeral(val, ttl_seconds=ttl_seconds)
            return True, eff, None
        except ClipboardError as exc:
            return False, ttl_seconds, str(exc)

    @app.post("/api/credentials/{handle}/assisted/start", dependencies=[Depends(require_token)])
    async def api_assisted_start(
        handle: str,
        body: Optional[AssistedStartRequest] = None,
    ) -> dict[str, Any]:
        req = body or AssistedStartRequest()
        try:
            view = broker.get_credential_view(handle)
        except Exception as exc:
            raise HTTPException(status_code=404, detail=f"Credential handle not found: {handle}") from exc
        if handle in active_rotations:
            raise HTTPException(status_code=409, detail=f"Rotation already in progress for {handle}.")

        target_url = view.change_password_url or view.login_url
        try:
            broker.assert_url_allowed(handle, target_url)
        except DomainPinningError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        policy = PasswordPolicy(length=req.length, include_symbols=req.include_symbols)
        if handle not in assisted_sessions:
            broker.prepare_rotation(handle, policy, verify_hibp=req.verify_hibp)
        else:
            broker.regenerate_candidate(
                handle, policy, reason="dashboard_assisted_restart", verify_hibp=req.verify_hibp
            )

        assisted_sessions[handle] = {
            "policy": policy,
            "verify_hibp": req.verify_hibp,
            "ttl_seconds": req.clipboard_ttl_seconds,
            "target_url": target_url,
        }

        loaded = False
        eff_ttl = req.clipboard_ttl_seconds
        warning: Optional[str] = None
        if req.copy_to_clipboard:
            loaded, eff_ttl, warning = _copy_credential_slot_local(
                handle, "pending_password", req.clipboard_ttl_seconds
            )

        broker.audit_log.log_event(
            "rotation.assisted_started",
            handle=handle,
            details={
                "via": "dashboard",
                "clipboard_loaded": loaded,
                "clipboard_ttl_seconds": eff_ttl if loaded else 0,
            },
        )
        out: dict[str, Any] = {
            "handle": handle,
            "site_name": view.site_name,
            "username_masked": view.username_masked,
            "target_url": target_url,
            "clipboard_loaded": loaded,
            "clipboard_ttl_seconds": eff_ttl if loaded else 0,
        }
        if warning:
            out["clipboard_warning"] = warning
        return broker.sanitize_for_llm(out, context="dashboard.assisted_start")

    @app.post("/api/credentials/{handle}/assisted/copy", dependencies=[Depends(require_token)])
    async def api_assisted_copy(handle: str, body: AssistedCopyRequest) -> dict[str, Any]:
        sess = assisted_sessions.get(handle)
        if sess is None:
            raise HTTPException(status_code=404, detail=f"No active assisted rotation for {handle}.")
        slot: Literal["pending_password", "current_password", "username"] = body.slot
        regenerated = False
        if body.regenerate:
            broker.regenerate_candidate(
                handle,
                sess["policy"],
                reason="dashboard_assisted_regenerate",
                verify_hibp=sess["verify_hibp"],
            )
            slot = "pending_password"
            regenerated = True

        loaded, eff_ttl, warning = _copy_credential_slot_local(
            handle, slot, body.clipboard_ttl_seconds
        )
        broker.audit_log.log_event(
            "rotation.assisted_clipboard_copied",
            handle=handle,
            details={
                "via": "dashboard",
                "slot": slot,
                "regenerated": regenerated,
                "clipboard_loaded": loaded,
                "clipboard_ttl_seconds": eff_ttl if loaded else 0,
            },
        )
        out: dict[str, Any] = {
            "handle": handle,
            "slot": slot,
            "regenerated": regenerated,
            "clipboard_loaded": loaded,
            "clipboard_ttl_seconds": eff_ttl if loaded else 0,
        }
        if warning:
            out["clipboard_warning"] = warning
        return broker.sanitize_for_llm(out, context="dashboard.assisted_copy")

    @app.post("/api/credentials/{handle}/assisted/finish", dependencies=[Depends(require_token)])
    async def api_assisted_finish(handle: str, body: AssistedFinishRequest) -> dict[str, Any]:
        sess = assisted_sessions.pop(handle, None)
        if sess is None:
            raise HTTPException(status_code=404, detail=f"No active assisted rotation for {handle}.")
        ephemeral_clip.clear_if_matching()
        if body.success:
            committed = broker.commit_rotation(handle)
            PasswordHygieneAuditor().audit_vault(broker.vault)
            views_after = broker.list_credentials()
            return broker.sanitize_for_llm(
                {
                    "status": "rotated",
                    "handle": handle,
                    "health_score_after": compute_vault_health_score(views_after),
                    "credential": committed.model_dump(),
                },
                context="dashboard.assisted_finish",
            )
        broker.abort_rotation(handle, reason="dashboard_assisted_aborted")
        return broker.sanitize_for_llm(
            {"status": "aborted", "handle": handle},
            context="dashboard.assisted_finish",
        )

    return app


def run_dashboard(
    app: FastAPI,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
) -> None:
    assert_loopback_host(host)
    uvicorn.run(app, host=host, port=port, log_level="info")
