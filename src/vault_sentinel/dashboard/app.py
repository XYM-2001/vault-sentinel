"""Loopback-only FastAPI dashboard with ephemeral per-session token auth."""

from __future__ import annotations

import asyncio
import pathlib
import secrets
from typing import Any, Awaitable, Callable, Literal, Optional

import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from ..agent import BlindRotationAgent
from ..broker import SecretBroker
from ..daemon import SentinelDaemon
from ..llm.deterministic import DeterministicRuleProvider
from ..models import HitlPrompt, RotationResult


LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
STATIC_INDEX = pathlib.Path(__file__).resolve().parent / "static" / "index.html"


def assert_loopback_host(host: str) -> None:
    """Enforce that the local dashboard NEVER binds to a non-loopback interface."""
    normalized = host.strip().lower()
    if normalized not in LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing to bind dashboard to non-loopback host '{host}'. "
            f"Allowed hosts: {sorted(LOOPBACK_HOSTS)}."
        )


class RotateRequest(BaseModel):
    dry_run: bool = False
    verify_relogin: bool = True


class HitlDecisionRequest(BaseModel):
    decision: Literal["approve", "abort"]
    otp: Optional[str] = None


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
) -> FastAPI:
    token = auth_token or secrets.token_urlsafe(32)
    coordinator = hitl_coordinator or HitlCoordinator()

    app = FastAPI(title="Vault Sentinel Local Dashboard", docs_url=None, redoc_url=None)
    app.state.auth_token = token
    app.state.hitl_coordinator = coordinator

    def require_token(x_sentinel_token: Optional[str] = Header(default=None)) -> None:
        if not x_sentinel_token or not secrets.compare_digest(x_sentinel_token, token):
            raise HTTPException(status_code=401, detail="Invalid or missing X-Sentinel-Token.")

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request) -> HTMLResponse:
        client_host = request.client.host if request.client else "127.0.0.1"
        if client_host not in {"127.0.0.1", "::1", "localhost", "testclient"}:
            raise HTTPException(status_code=403, detail="Loopback clients only.")
        html_content = STATIC_INDEX.read_text(encoding="utf-8")
        rendered = html_content.replace("__SENTINEL_TOKEN__", token)
        return HTMLResponse(
            content=rendered,
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/api/status", dependencies=[Depends(require_token)])
    async def api_status() -> dict[str, Any]:
        views = broker.list_credentials()
        chain_valid, chain_errors = broker.audit_log.verify_chain()
        payload = {
            "total_credentials": len(views),
            "compromised_count": sum(1 for v in views if v.compromised),
            "reused_count": sum(1 for v in views if "reused_password" in v.hygiene_issues),
            "weak_count": sum(
                1
                for v in views
                if any(
                    iss in v.hygiene_issues
                    for iss in ("short_password", "low_complexity", "low_entropy", "stale_password")
                )
            ),
            "pending_rotations": sum(1 for v in views if v.has_pending_rotation),
            "redaction_interceptions": broker.firewall.total_interceptions,
            "audit_chain_valid": chain_valid,
            "audit_errors_count": len(chain_errors),
            "pending_hitl_count": len(coordinator.list_pending()),
        }
        return broker.sanitize_for_llm(payload, context="dashboard.status")

    @app.get("/api/credentials", dependencies=[Depends(require_token)])
    async def api_credentials() -> list[dict[str, Any]]:
        views = broker.list_credentials()
        return broker.sanitize_for_llm(
            [v.model_dump() for v in views],
            context="dashboard.credentials",
        )

    @app.post("/api/scan", dependencies=[Depends(require_token)])
    async def api_scan() -> dict[str, Any]:
        report = await asyncio.to_thread(daemon.run_once)
        return broker.sanitize_for_llm(report.model_dump(), context="dashboard.scan")

    @app.post("/api/rotate/{handle}", dependencies=[Depends(require_token)])
    async def api_rotate(handle: str, body: Optional[RotateRequest] = None) -> dict[str, Any]:
        req = body or RotateRequest()
        try:
            broker.get_credential_view(handle)
        except Exception as exc:
            raise HTTPException(status_code=404, detail=f"Credential handle not found: {handle}") from exc

        if rotation_runner is not None:
            result = await rotation_runner(handle, req.dry_run, req.verify_relogin)
        else:
            agent = BlindRotationAgent(
                broker,
                DeterministicRuleProvider(),
                headless=True,
                hitl_handler=coordinator.handle_prompt,
            )
            result = await agent.rotate_credential(
                handle,
                dry_run=req.dry_run,
                verify_relogin=req.verify_relogin,
            )
        return broker.sanitize_for_llm(result.model_dump(), context="dashboard.rotate")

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

    return app


def run_dashboard(
    app: FastAPI,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
) -> None:
    assert_loopback_host(host)
    uvicorn.run(app, host=host, port=port, log_level="info")
