"""BlindRotationAgent orchestrating password rotation without LLM access to secrets."""

from __future__ import annotations

import json
from typing import Any, Callable, Optional

from .broker import DomainPinningError, SecretBroker
from .browser.blind_browser import BlindBrowserSession, HitlHandler
from .llm.base import LLMProvider
from .models import PasswordPolicy, RotationProgressEvent, RotationResult
from .redaction import SecretLeakDetectedError


BLIND_SYSTEM_INSTRUCTION = """You are Vault Sentinel's blind browser automation planner.
You NEVER have access to plaintext passwords, usernames, or vault passphrases.
You receive only opaque credential handles (`cred_...`), masked usernames, allowed domains,
and redacted page structure (`inspect_page` metadata).
Use `fill_secret(selector, handle, slot)` with `slot` in {"username", "current_password", "pending_password"}
to inject credentials directly inside the trusted browser boundary.
If MFA/2FA or a CAPTCHA appears, you MUST call `request_human_intervention` immediately and never attempt to bypass it.
Call `complete_rotation` once the page confirms the password has been updated (or `success=false` if blocked)."""

BLIND_TOOLS: list[dict[str, Any]] = [
    {
        "name": "navigate",
        "description": "Navigate the browser to a pinned URL for the given credential handle.",
        "parameters": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "handle": {"type": "string"},
            },
            "required": ["url", "handle"],
        },
    },
    {
        "name": "inspect_page",
        "description": "Inspect sanitized page notices, form input descriptors, and clickable actions.",
        "parameters": {"type": "object", "properties": {}},
    },
    {
        "name": "click",
        "description": "Click a button or link selector and return the updated sanitized page state.",
        "parameters": {
            "type": "object",
            "properties": {
                "selector": {"type": "string"},
                "handle": {"type": "string"},
            },
            "required": ["selector", "handle"],
        },
    },
    {
        "name": "fill_secret",
        "description": "Inject a vault secret directly into a form input without exposing it to the LLM.",
        "parameters": {
            "type": "object",
            "properties": {
                "selector": {"type": "string"},
                "handle": {"type": "string"},
                "slot": {
                    "type": "string",
                    "enum": ["username", "current_password", "pending_password"],
                },
            },
            "required": ["selector", "handle", "slot"],
        },
    },
    {
        "name": "request_human_intervention",
        "description": "Pause automation and request human intervention for MFA/2FA, CAPTCHA, or confirmation.",
        "parameters": {
            "type": "object",
            "properties": {
                "handle": {"type": "string"},
                "reason": {
                    "type": "string",
                    "enum": [
                        "mfa_required",
                        "captcha_detected",
                        "email_verification",
                        "manual_confirmation",
                    ],
                },
                "message": {"type": "string"},
            },
            "required": ["handle", "reason", "message"],
        },
    },
    {
        "name": "complete_rotation",
        "description": "Finish the rotation workflow after verifying confirmation on the target site.",
        "parameters": {
            "type": "object",
            "properties": {
                "handle": {"type": "string"},
                "success": {"type": "boolean"},
                "summary": {"type": "string"},
            },
            "required": ["handle", "success", "summary"],
        },
    },
]


class BlindRotationAgent:
    """Coordinates SecretBroker, BlindBrowserSession, and an LLMProvider."""

    def __init__(
        self,
        broker: SecretBroker,
        llm: LLMProvider,
        *,
        headless: bool = True,
        hitl_handler: Optional[HitlHandler] = None,
    ) -> None:
        self.broker = broker
        self.llm = llm
        self.headless = headless
        self.hitl_handler = hitl_handler

    def _emit(
        self,
        on_progress: Optional[Callable[[RotationProgressEvent], None]],
        handle: str,
        stage: str,
        message: str,
        *,
        step: int = 0,
        max_steps: int = 0,
    ) -> None:
        if on_progress is None:
            return
        safe_msg = str(self.broker.sanitize_for_llm(message, context="agent.progress"))
        on_progress(
            RotationProgressEvent(
                handle=handle,
                stage=stage,
                step=step,
                max_steps=max_steps,
                message=safe_msg,
            )
        )

    async def _verify_relogin(
        self,
        browser: BlindBrowserSession,
        handle: str,
        login_url: str,
    ) -> bool:
        """Verify in a fresh browser context that username + pending_password succeed."""
        ctx, page = await browser.new_clean_page()
        try:
            page_summary = await browser.navigate(login_url, handle, target_page=page)
            inputs = [i for i in page_summary.get("inputs", []) if not i.get("disabled")]
            pw_inp = next((i for i in inputs if i.get("type") == "password"), None)
            user_inp = next((i for i in inputs if i.get("type") in ("email", "text", "tel")), None)

            # Support two-step login pages during re-login verification
            if pw_inp is None and user_inp is not None:
                await browser.fill_secret(user_inp["selector"], handle, "username", target_page=page)
                step1_submit = None
                for act in page_summary.get("actions", []):
                    txt = str(act.get("text", "")).lower()
                    if act.get("type") == "submit" or (
                        act.get("tag") == "button"
                        and any(w in txt for w in ("next", "continue", "sign in", "log in", "submit"))
                    ):
                        step1_submit = act["selector"]
                        break
                if not step1_submit:
                    return False
                page_summary = await browser.click(step1_submit, handle=handle, target_page=page)
                inputs = [i for i in page_summary.get("inputs", []) if not i.get("disabled")]
                pw_inp = next((i for i in inputs if i.get("type") == "password"), None)
                user_inp = next((i for i in inputs if i.get("type") in ("email", "text", "tel")), None)

            if pw_inp is None:
                return False

            if user_inp is not None and not user_inp.get("has_value"):
                await browser.fill_secret(user_inp["selector"], handle, "username", target_page=page)
            await browser.fill_secret(pw_inp["selector"], handle, "pending_password", target_page=page)

            submit_sel = None
            for act in page_summary.get("actions", []):
                if act.get("type") == "submit" or act.get("tag") == "button":
                    submit_sel = act["selector"]
                    break
            if not submit_sel:
                return False

            after = await browser.click(submit_sel, handle=handle, target_page=page)
            notices = " ".join(after.get("notices", [])).lower()
            if any(bad in notices for bad in ("invalid credentials", "incorrect password", "login failed", "wrong password")):
                return False
            # If the page moved off the login URL or no longer has a login password input, login succeeded.
            has_login_pw = any(i.get("type") == "password" for i in after.get("inputs", []))
            moved = after.get("url", "").rstrip("/") != login_url.rstrip("/")
            if moved or not has_login_pw:
                self.broker.audit_log.log_event(
                    "rotation.relogin_verified",
                    handle=handle,
                    details={"url": after.get("url", "")},
                )
                return True
            return False
        finally:
            await ctx.close()

    async def rotate_credential(
        self,
        handle: str,
        *,
        policy: Optional[PasswordPolicy] = None,
        max_steps: int = 15,
        dry_run: bool = False,
        verify_relogin: bool = True,
        verify_hibp: bool = False,
        on_progress: Optional[Callable[[RotationProgressEvent], None]] = None,
    ) -> RotationResult:
        view = self.broker.get_credential_view(handle)
        target_url = view.login_url or (view.change_password_url or "")
        self._emit(on_progress, handle, "preparing", f"Checking domain pinning and policy for {view.site_name}", max_steps=max_steps)
        self.broker.assert_url_allowed(handle, target_url)
        self.broker.prepare_rotation(handle, policy, verify_hibp=verify_hibp)

        if dry_run:
            self.broker.abort_rotation(handle, reason="dry_run")
            self.broker.audit_log.log_event(
                "rotation.dry_run",
                handle=handle,
                details={"target_url": target_url},
            )
            self._emit(on_progress, handle, "dry_run", "Dry-run validated domain pinning and candidate generation.", max_steps=max_steps)
            return RotationResult(
                handle=handle,
                status="dry_run",
                steps_taken=0,
                verified_relogin=False,
                message=f"Dry-run validated domain pinning and candidate generation for {handle}.",
            )

        steps_taken = 0
        try:
            async with BlindBrowserSession(
                self.broker,
                headless=self.headless,
                hitl_handler=self.hitl_handler,
            ) as browser:
                self._emit(on_progress, handle, "navigating", f"Opening {view.site_name} in blind browser", max_steps=max_steps)
                initial_page = await browser.navigate(target_url, handle)
                messages: list[dict[str, Any]] = [
                    {
                        "role": "user",
                        "content": json.dumps(
                            {
                                "task": "Rotate compromised password safely using blind tools.",
                                "credential": view.model_dump(),
                                "initial_page": initial_page,
                            },
                            ensure_ascii=True,
                        ),
                    }
                ]

                completed_success: Optional[bool] = None
                completed_summary = ""

                while steps_taken < max_steps:
                    safe_messages = self.broker.sanitize_for_llm(
                        messages,
                        context="agent.llm_prompt",
                    )
                    llm_resp = await self.llm.next_action(
                        BLIND_SYSTEM_INSTRUCTION,
                        safe_messages,
                        BLIND_TOOLS,
                    )
                    if not llm_resp.tool_calls:
                        break

                    scrubbed_thoughts: list[dict[str, Any]] = []
                    for ts in getattr(llm_resp, "thought_steps", []) or []:
                        if isinstance(ts, dict):
                            ts_copy = dict(ts)
                            if "summary" in ts_copy:
                                ts_copy["summary"] = self.broker.sanitize_for_llm(
                                    ts_copy["summary"], context="agent.llm_thought"
                                )
                            scrubbed_thoughts.append(ts_copy)

                    assistant_msg: dict[str, Any] = {
                        "role": "assistant",
                        "content": self.broker.sanitize_for_llm(llm_resp.text, context="agent.llm_text"),
                        "tool_calls": [
                            {
                                "id": tc.id,
                                "name": tc.name,
                                "arguments": self.broker.sanitize_for_llm(tc.arguments),
                            }
                            for tc in llm_resp.tool_calls
                        ],
                    }
                    if scrubbed_thoughts:
                        assistant_msg["thought_steps"] = scrubbed_thoughts
                    messages.append(assistant_msg)

                    for tc in llm_resp.tool_calls:
                        steps_taken += 1
                        args = tc.arguments
                        self._emit(
                            on_progress,
                            handle,
                            "tool_call",
                            f"Step {steps_taken}/{max_steps}: {tc.name}",
                            step=steps_taken,
                            max_steps=max_steps,
                        )
                        try:
                            if tc.name == "navigate":
                                res = await browser.navigate(str(args["url"]), str(args.get("handle") or handle))
                            elif tc.name == "inspect_page":
                                res = await browser.inspect_page()
                            elif tc.name == "click":
                                res = await browser.click(str(args["selector"]), handle=str(args.get("handle") or handle))
                            elif tc.name == "fill_secret":
                                res = await browser.fill_secret(
                                    str(args["selector"]),
                                    str(args.get("handle") or handle),
                                    args["slot"],
                                )
                            elif tc.name == "request_human_intervention":
                                self._emit(
                                    on_progress,
                                    handle,
                                    "hitl_waiting",
                                    str(args.get("message", "Waiting for human verification...")),
                                    step=steps_taken,
                                    max_steps=max_steps,
                                )
                                res = await browser.request_human_intervention(
                                    str(args.get("handle") or handle),
                                    args.get("reason", "manual_confirmation"),
                                    str(args.get("message", "Human verification required.")),
                                )
                                if res.get("status") == "aborted":
                                    self.broker.abort_rotation(handle, reason="hitl_aborted")
                                    self._emit(
                                        on_progress,
                                        handle,
                                        "aborted",
                                        "Rotation aborted during human intervention.",
                                        step=steps_taken,
                                        max_steps=max_steps,
                                    )
                                    return RotationResult(
                                        handle=handle,
                                        status="hitl_aborted",
                                        steps_taken=steps_taken,
                                        verified_relogin=False,
                                        message="Rotation aborted during human intervention.",
                                    )
                            elif tc.name == "complete_rotation":
                                completed_success = bool(args.get("success", False))
                                completed_summary = str(args.get("summary", ""))
                                res = {"acknowledged": True, "success": completed_success}
                            else:
                                res = {"error": f"Unknown tool: {tc.name}"}
                        except (DomainPinningError, SecretLeakDetectedError):
                            raise
                        except Exception as tool_exc:
                            safe_tool_err = self.broker.sanitize_for_llm(
                                f"{type(tool_exc).__name__}: {tool_exc}",
                                context=f"tool_error:{tc.name}",
                            )
                            res = {"error": str(safe_tool_err)}

                        safe_res = self.broker.sanitize_for_llm(res, context=f"tool:{tc.name}")
                        messages.append(
                            {
                                "role": "tool",
                                "call_id": tc.id,
                                "name": tc.name,
                                "content": json.dumps(safe_res, ensure_ascii=True),
                            }
                        )

                        if completed_success is not None or steps_taken >= max_steps:
                            break

                    if completed_success is not None:
                        break

                if completed_success is True:
                    relogin_ok = True
                    if verify_relogin:
                        self._emit(
                            on_progress,
                            handle,
                            "verifying_relogin",
                            "Verifying new password in a clean browser context",
                            step=steps_taken,
                            max_steps=max_steps,
                        )
                        relogin_ok = await self._verify_relogin(browser, handle, view.login_url)
                    if relogin_ok:
                        self.broker.commit_rotation(handle)
                        self._emit(
                            on_progress,
                            handle,
                            "committed",
                            completed_summary or "Password rotated and verified.",
                            step=steps_taken,
                            max_steps=max_steps,
                        )
                        return RotationResult(
                            handle=handle,
                            status="rotated",
                            steps_taken=steps_taken,
                            verified_relogin=verify_relogin,
                            message=completed_summary or "Password rotated and verified.",
                        )
                    self.broker.abort_rotation(handle, reason="relogin_verification_failed")
                    self._emit(
                        on_progress,
                        handle,
                        "aborted",
                        "Re-login verification failed; previous password preserved.",
                        step=steps_taken,
                        max_steps=max_steps,
                    )
                    return RotationResult(
                        handle=handle,
                        status="aborted",
                        steps_taken=steps_taken,
                        verified_relogin=False,
                        message="Re-login verification with candidate password failed; old password preserved.",
                    )

                reason = "agent_reported_failure" if completed_success is False else "max_steps_exceeded"
                self.broker.abort_rotation(handle, reason=reason)
                self._emit(
                    on_progress,
                    handle,
                    "aborted",
                    completed_summary or f"Rotation aborted ({reason}).",
                    step=steps_taken,
                    max_steps=max_steps,
                )
                return RotationResult(
                    handle=handle,
                    status="aborted",
                    steps_taken=steps_taken,
                    verified_relogin=False,
                    message=completed_summary or f"Rotation aborted ({reason}).",
                )
        except Exception as exc:
            self.broker.abort_rotation(handle, reason=type(exc).__name__)
            safe_err = self.broker.sanitize_for_llm(str(exc), context="agent.exception")
            self._emit(
                on_progress,
                handle,
                "failed",
                f"Rotation failed: {safe_err}",
                step=steps_taken,
                max_steps=max_steps,
            )
            return RotationResult(
                handle=handle,
                status="failed",
                steps_taken=steps_taken,
                verified_relogin=False,
                message=f"Rotation failed: {safe_err}",
            )
