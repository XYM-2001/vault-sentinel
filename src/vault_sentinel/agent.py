"""BlindRotationAgent orchestrating password rotation without LLM access to secrets."""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any, Callable, Literal, Optional

from .broker import DomainPinningError, SecretBroker, is_url_allowed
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
If a cookie banner or non-auth modal blocks the form, call `dismiss_overlays`.
If logged in without a known change-password URL, inspect security links or call `probe_well_known_change_password`.
If the target site rejects the new password due to length or character restrictions, call `regenerate_candidate`
with the adapted constraints (length, include_symbols, allowed_symbols) and retry the change-password form.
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
        "description": "Inspect sanitized page notices, password hints, visible form descriptors, and clickable actions.",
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
        "name": "regenerate_candidate",
        "description": "Adaptively regenerate the staged pending_password inside the vault to satisfy site length or character rules.",
        "parameters": {
            "type": "object",
            "properties": {
                "handle": {"type": "string"},
                "length": {"type": "integer", "minimum": 8, "maximum": 128},
                "include_symbols": {"type": "boolean"},
                "allowed_symbols": {"type": "string"},
                "reason": {"type": "string"},
            },
            "required": ["handle", "length", "include_symbols"],
        },
    },
    {
        "name": "dismiss_overlays",
        "description": "Safely dismiss visible cookie banners or non-authentication modal overlays.",
        "parameters": {
            "type": "object",
            "properties": {"handle": {"type": "string"}},
            "required": ["handle"],
        },
    },
    {
        "name": "probe_well_known_change_password",
        "description": "Probe the W3C /.well-known/change-password endpoint on the active pinned origin.",
        "parameters": {
            "type": "object",
            "properties": {"handle": {"type": "string"}},
            "required": ["handle"],
        },
    },
    {
        "name": "press_key",
        "description": "Press a safe navigation/submission key (Enter, Escape, Tab, Space, ArrowDown, ArrowUp).",
        "parameters": {
            "type": "object",
            "properties": {
                "key": {
                    "type": "string",
                    "enum": ["Enter", "Escape", "Tab", "Space", "ArrowDown", "ArrowUp"],
                },
                "handle": {"type": "string"},
            },
            "required": ["key", "handle"],
        },
    },
    {
        "name": "scroll",
        "description": "Scroll the viewport up or down to reveal off-screen controls.",
        "parameters": {
            "type": "object",
            "properties": {
                "direction": {"type": "string", "enum": ["down", "up"]},
                "handle": {"type": "string"},
            },
            "required": ["direction", "handle"],
        },
    },
    {
        "name": "wait_for_change",
        "description": "Wait briefly for SPA/XHR state updates to settle and inspect the page.",
        "parameters": {
            "type": "object",
            "properties": {
                "timeout_ms": {"type": "integer", "minimum": 100, "maximum": 8000},
                "handle": {"type": "string"},
            },
            "required": ["handle"],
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


@dataclass
class ReloginVerificationResult:
    status: Literal["verified", "blocked_hitl", "failed"]
    blocker: Optional[str] = None
    url: str = ""
    reason: str = ""


def _pick_login_username_input(inputs: list[dict[str, Any]]) -> Optional[dict[str, Any]]:
    """Select the most likely username/email field while skipping navbar search boxes."""
    best: Optional[dict[str, Any]] = None
    best_score = -10_000
    for inp in inputs:
        if inp.get("disabled"):
            continue
        itype = str(inp.get("type") or "").lower()
        if itype in ("password", "hidden", "checkbox", "radio", "submit", "button", "file", "search"):
            continue
        meta = " ".join(
            [
                str(inp.get("name") or ""),
                str(inp.get("id") or ""),
                str(inp.get("label") or ""),
                str(inp.get("placeholder") or ""),
                str(inp.get("autocomplete") or ""),
                str(inp.get("selector") or ""),
            ]
        ).lower()
        if any(bad in meta for bad in ("search", "query", "filter", "lookup", "coupon", "promo")):
            continue
        score = 0
        if itype == "email":
            score += 60
        elif itype in ("text", "tel", "input"):
            score += 10
        else:
            continue
        auto = str(inp.get("autocomplete") or "").lower()
        if "username" in auto or "email" in auto:
            score += 50
        if any(tok in meta for tok in ("email", "e-mail", "username", "user", "login", "account", "identifier")):
            score += 35
        if score > best_score:
            best_score = score
            best = inp
    return best


def _pick_login_submit_action(actions: list[dict[str, Any]]) -> Optional[dict[str, Any]]:
    """Select the most likely enabled login submit button, ignoring navbar/non-auth controls."""
    best: Optional[dict[str, Any]] = None
    best_score = -10_000
    for act in actions:
        if act.get("disabled"):
            continue
        tag = str(act.get("tag") or "").lower()
        atype = str(act.get("type") or "").lower()
        if tag == "a":
            continue
        txt = str(act.get("text") or "").strip().lower()
        sel = str(act.get("selector") or "").lower()
        combined = f"{txt} {sel}"
        if any(
            bad in combined
            for bad in (
                "sign up",
                "signup",
                "register",
                "create account",
                "forgot",
                "reset",
                "cancel",
                "close",
                "interview",
                "store",
                "menu",
                "search",
                "help",
            )
        ):
            continue
        score = 0
        if atype == "submit":
            score += 50
        elif tag in ("button", "input"):
            score += 10
        if any(good in combined for good in ("sign in", "signin", "log in", "login", "continue", "next", "submit")):
            score += 45
        if score > best_score:
            best_score = score
            best = act
    return best


async def verify_relogin_detailed(
    broker: SecretBroker,
    browser: BlindBrowserSession,
    handle: str,
    login_url: str,
) -> ReloginVerificationResult:
    """Verify in a fresh browser context that username + pending_password succeed.

    Distinguishes verified login, HITL-blocked login (CAPTCHA/MFA on fresh login),
    and genuine authentication failure so completed password changes are never
    silently discarded because of a CAPTCHA or 2FA gate on re-login.
    """
    ctx, page = await browser.new_clean_page()
    try:
        page_summary = await browser.navigate(login_url, handle, target_page=page)
        if page_summary.get("overlay_detected"):
            page_summary = await browser.dismiss_overlays(handle=handle, target_page=page)

        initial_blocker = page_summary.get("hitl_blocker")
        if initial_blocker in ("captcha_detected", "mfa_required"):
            broker.audit_log.log_event(
                "rotation.relogin_hitl_blocked",
                handle=handle,
                details={"blocker": initial_blocker, "url": page_summary.get("url", "")},
            )
            return ReloginVerificationResult(
                status="blocked_hitl",
                blocker=str(initial_blocker),
                url=str(page_summary.get("url", "")),
                reason=f"Fresh-context re-login encountered {initial_blocker}.",
            )

        inputs = [i for i in page_summary.get("inputs", []) if not i.get("disabled")]
        pw_inp = next((i for i in inputs if i.get("type") == "password"), None)
        user_inp = _pick_login_username_input(inputs)

        # Support two-step login pages during re-login verification
        if pw_inp is None and user_inp is not None:
            await browser.fill_secret(user_inp["selector"], handle, "username", target_page=page)
            step1_act = _pick_login_submit_action(page_summary.get("actions", []))
            if step1_act is None:
                return ReloginVerificationResult(
                    status="failed",
                    url=str(page_summary.get("url", "")),
                    reason="No enabled step-1 submit button found during re-login verification.",
                )
            page_summary = await browser.click(step1_act["selector"], handle=handle, target_page=page)
            step1_blocker = page_summary.get("hitl_blocker")
            if step1_blocker in ("captcha_detected", "mfa_required"):
                broker.audit_log.log_event(
                    "rotation.relogin_hitl_blocked",
                    handle=handle,
                    details={"blocker": step1_blocker, "url": page_summary.get("url", "")},
                )
                return ReloginVerificationResult(
                    status="blocked_hitl",
                    blocker=str(step1_blocker),
                    url=str(page_summary.get("url", "")),
                    reason=f"Fresh-context re-login encountered {step1_blocker} after step 1.",
                )
            inputs = [i for i in page_summary.get("inputs", []) if not i.get("disabled")]
            pw_inp = next((i for i in inputs if i.get("type") == "password"), None)
            user_inp = _pick_login_username_input(inputs)

        if pw_inp is None:
            return ReloginVerificationResult(
                status="failed",
                url=str(page_summary.get("url", "")),
                reason="No password input found on login page during re-login verification.",
            )

        if user_inp is not None and not user_inp.get("has_value"):
            await browser.fill_secret(user_inp["selector"], handle, "username", target_page=page)
        await browser.fill_secret(pw_inp["selector"], handle, "pending_password", target_page=page)

        submit_act = _pick_login_submit_action(page_summary.get("actions", []))
        if submit_act is None:
            return ReloginVerificationResult(
                status="failed",
                url=str(page_summary.get("url", "")),
                reason="No enabled login submit button found during re-login verification.",
            )

        after = await browser.click(submit_act["selector"], handle=handle, target_page=page)
        notices = " ".join(after.get("notices", [])).lower()
        if any(
            bad in notices
            for bad in (
                "invalid credentials",
                "incorrect password",
                "login failed",
                "wrong password",
                "invalid password",
                "authentication failed",
            )
        ):
            return ReloginVerificationResult(
                status="failed",
                url=str(after.get("url", "")),
                reason="Site reported invalid credentials during re-login verification.",
            )

        after_blocker = after.get("hitl_blocker")
        if after_blocker in ("captcha_detected", "mfa_required"):
            broker.audit_log.log_event(
                "rotation.relogin_hitl_blocked",
                handle=handle,
                details={"blocker": after_blocker, "url": after.get("url", "")},
            )
            return ReloginVerificationResult(
                status="blocked_hitl",
                blocker=str(after_blocker),
                url=str(after.get("url", "")),
                reason=f"Fresh-context re-login encountered {after_blocker} after submitting password.",
            )

        # If the page moved off the login URL or no longer has a login password input, login succeeded.
        has_login_pw = any(i.get("type") == "password" for i in after.get("inputs", []))
        moved = after.get("url", "").rstrip("/") != login_url.rstrip("/")
        if moved or not has_login_pw:
            broker.audit_log.log_event(
                "rotation.relogin_verified",
                handle=handle,
                details={"url": after.get("url", "")},
            )
            return ReloginVerificationResult(
                status="verified",
                url=str(after.get("url", "")),
                reason="Clean-context re-login succeeded.",
            )
        return ReloginVerificationResult(
            status="failed",
            url=str(after.get("url", "")),
            reason="Login page did not advance after submitting candidate password.",
        )
    finally:
        await ctx.close()


async def verify_relogin_with_pending(
    broker: SecretBroker,
    browser: BlindBrowserSession,
    handle: str,
    login_url: str,
) -> bool:
    """Verify in a fresh browser context that username + pending_password succeed."""
    result = await verify_relogin_detailed(broker, browser, handle, login_url)
    return result.status == "verified"


def detect_change_password_url(
    page_summary: Any,
    login_url: str,
) -> Optional[str]:
    """Identify a discovered change-password page URL from a sanitized page summary."""
    if not isinstance(page_summary, dict):
        return None
    url = str(page_summary.get("url") or "").strip()
    if not url.startswith(("http://", "https://")):
        return None
    if url.rstrip("/") == (login_url or "").strip().rstrip("/"):
        return None
    inputs = page_summary.get("inputs")
    if not isinstance(inputs, list):
        return None
    pw_inputs = [
        i
        for i in inputs
        if isinstance(i, dict) and i.get("type") == "password" and not i.get("disabled")
    ]
    if len(pw_inputs) >= 2:
        return url
    if len(pw_inputs) == 1:
        inp = pw_inputs[0]
        auto = str(inp.get("autocomplete") or "").lower()
        meta = " ".join(
            [
                str(inp.get("name") or ""),
                str(inp.get("id") or ""),
                str(inp.get("label") or ""),
                str(inp.get("placeholder") or ""),
            ]
        ).lower()
        if "new-password" in auto or "new password" in meta or "new_password" in meta:
            return url
    return None


def persist_learned_change_url(
    broker: SecretBroker,
    handle: str,
    learned_url: Optional[str],
) -> Optional[str]:
    """Persist an auto-discovered change_password_url if unset and allowed by domain pinning."""
    if not learned_url:
        return None
    clean_url = learned_url.strip()
    view = broker.get_credential_view(handle)
    if view.change_password_url:
        return None
    if clean_url.rstrip("/") == (view.login_url or "").strip().rstrip("/"):
        return None
    if not is_url_allowed(clean_url, view.allowed_domains, allow_localhost=broker.allow_localhost):
        return None
    try:
        broker.vault.update_entry(handle, change_password_url=clean_url)
    except (NotImplementedError, Exception):
        return None
    broker.audit_log.log_event(
        "rotation.change_url_learned",
        handle=handle,
        details={"change_password_url": clean_url},
    )
    return clean_url


class BlindRotationAgent:
    """Coordinates SecretBroker, BlindBrowserSession, and an LLMProvider."""

    def __init__(
        self,
        broker: SecretBroker,
        llm: LLMProvider,
        *,
        headless: bool = True,
        hitl_handler: Optional[HitlHandler] = None,
        browser_channel: Optional[str] = None,
    ) -> None:
        self.broker = broker
        self.llm = llm
        self.headless = headless
        self.hitl_handler = hitl_handler
        self.browser_channel = browser_channel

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
        return await verify_relogin_with_pending(self.broker, browser, handle, login_url)

    async def rotate_credential(
        self,
        handle: str,
        *,
        policy: Optional[PasswordPolicy] = None,
        max_steps: int = 20,
        dry_run: bool = False,
        verify_relogin: bool = True,
        verify_hibp: bool = False,
        on_progress: Optional[Callable[[RotationProgressEvent], None]] = None,
    ) -> RotationResult:
        view = self.broker.get_credential_view(handle)
        active_policy = policy or PasswordPolicy()
        target_url = view.login_url or (view.change_password_url or "")
        self._emit(on_progress, handle, "preparing", f"Checking domain pinning and policy for {view.site_name}", max_steps=max_steps)
        self.broker.assert_url_allowed(handle, target_url)
        self.broker.prepare_rotation(handle, active_policy, verify_hibp=verify_hibp)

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
        regeneration_count = 0
        last_action_sig = ""
        repeat_count = 0
        learned_change_url: Optional[str] = None
        try:
            async with BlindBrowserSession(
                self.broker,
                headless=self.headless,
                hitl_handler=self.hitl_handler,
                browser_channel=self.browser_channel,
            ) as browser:
                self._emit(on_progress, handle, "navigating", f"Opening {view.site_name} in blind browser", max_steps=max_steps)
                initial_page = await browser.navigate(target_url, handle)
                cand_url = detect_change_password_url(initial_page, view.login_url)
                if cand_url:
                    learned_change_url = cand_url
                messages: list[dict[str, Any]] = [
                    {
                        "role": "user",
                        "content": json.dumps(
                            {
                                "task": "Rotate compromised password safely using blind tools.",
                                "credential": view.model_dump(),
                                "policy": active_policy.model_dump(),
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
                                res = await browser.inspect_page(handle=handle)
                            elif tc.name == "click":
                                res = await browser.click(str(args["selector"]), handle=str(args.get("handle") or handle))
                            elif tc.name == "fill_secret":
                                res = await browser.fill_secret(
                                    str(args["selector"]),
                                    str(args.get("handle") or handle),
                                    args["slot"],
                                )
                            elif tc.name == "regenerate_candidate":
                                if regeneration_count >= 4:
                                    res = {"error": "Maximum adaptive candidate regenerations reached."}
                                else:
                                    regeneration_count += 1
                                    active_policy = PasswordPolicy(
                                        length=int(args.get("length", active_policy.length)),
                                        include_symbols=bool(args.get("include_symbols", active_policy.include_symbols)),
                                        exclude_ambiguous=active_policy.exclude_ambiguous,
                                        allowed_symbols=args.get("allowed_symbols"),
                                    )
                                    res = self.broker.regenerate_candidate(
                                        handle,
                                        active_policy,
                                        reason=str(args.get("reason", "site_policy_adaptation")),
                                        verify_hibp=verify_hibp,
                                    )
                                    res["allowed_symbols"] = active_policy.allowed_symbols
                                    self._emit(
                                        on_progress,
                                        handle,
                                        "policy_adapted",
                                        f"Adapted candidate password policy (length={active_policy.length}, symbols={active_policy.include_symbols})",
                                        step=steps_taken,
                                        max_steps=max_steps,
                                    )
                            elif tc.name == "dismiss_overlays":
                                res = await browser.dismiss_overlays(handle=str(args.get("handle") or handle))
                            elif tc.name == "probe_well_known_change_password":
                                res = await browser.probe_well_known_change_password(str(args.get("handle") or handle))
                            elif tc.name == "press_key":
                                res = await browser.press_key(str(args["key"]), handle=str(args.get("handle") or handle))
                            elif tc.name == "scroll":
                                direction = "up" if str(args.get("direction", "down")).lower() == "up" else "down"
                                res = await browser.scroll(direction, handle=str(args.get("handle") or handle))
                            elif tc.name == "wait_for_change":
                                res = await browser.wait_for_change(
                                    int(args.get("timeout_ms", 2000)),
                                    handle=str(args.get("handle") or handle),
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

                        action_sig = json.dumps(
                            {"name": tc.name, "args": args, "url": res.get("url", "") if isinstance(res, dict) else ""},
                            sort_keys=True,
                            default=str,
                        )
                        if action_sig == last_action_sig:
                            repeat_count += 1
                            if repeat_count >= 2 and isinstance(res, dict):
                                res["loop_warning"] = (
                                    "Repeated identical action with unchanged URL; try a different selector, "
                                    "dismiss_overlays, regenerate_candidate, probe_well_known_change_password, or abort."
                                )
                        else:
                            last_action_sig = action_sig
                            repeat_count = 0

                        safe_res = self.broker.sanitize_for_llm(res, context=f"tool:{tc.name}")
                        if isinstance(safe_res, dict):
                            page_payload = safe_res.get("page") if isinstance(safe_res.get("page"), dict) else safe_res
                            cand_url = detect_change_password_url(page_payload, view.login_url)
                            if cand_url:
                                learned_change_url = cand_url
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
                    verified_flag = False
                    if verify_relogin:
                        self._emit(
                            on_progress,
                            handle,
                            "verifying_relogin",
                            "Verifying new password in a clean browser context",
                            step=steps_taken,
                            max_steps=max_steps,
                        )
                        relogin_res = await verify_relogin_detailed(self.broker, browser, handle, view.login_url)
                        if relogin_res.status == "verified":
                            relogin_ok = True
                            verified_flag = True
                        elif relogin_res.status == "blocked_hitl" and self.hitl_handler is not None:
                            hitl_confirm = await browser.request_human_intervention(
                                handle,
                                "manual_confirmation",
                                f"Site confirmed password change, but clean re-login hit {relogin_res.blocker}. "
                                "Approve to save the new password in your vault, or abort to preserve the old one.",
                            )
                            relogin_ok = hitl_confirm.get("status") == "resumed"
                            verified_flag = False
                        else:
                            relogin_ok = False
                            verified_flag = False
                    if relogin_ok:
                        self.broker.commit_rotation(handle)
                        persist_learned_change_url(self.broker, handle, learned_change_url)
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
                            verified_relogin=verified_flag,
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
