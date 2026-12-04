"""Deterministic offline rule-based blind planner (zero API key required)."""

from __future__ import annotations

import json
from typing import Any, Optional

from .base import LLMResponse, ToolCall


def _input_meta(inp: dict[str, Any]) -> str:
    return " ".join(
        [
            str(inp.get("name", "")),
            str(inp.get("id", "")),
            str(inp.get("label", "")),
            str(inp.get("placeholder", "")),
            str(inp.get("autocomplete", "")),
        ]
    ).lower()


def _find_submit_selector(page: dict[str, Any], preferred_words: tuple[str, ...]) -> Optional[str]:
    actions = page.get("actions", [])
    for act in actions:
        text = str(act.get("text", "")).lower()
        if act.get("tag") in ("button", "input") and any(w in text for w in preferred_words):
            return str(act["selector"])
    for act in actions:
        if act.get("type") == "submit":
            return str(act["selector"])
    for act in actions:
        if act.get("tag") == "button":
            return str(act["selector"])
    return None


class DeterministicRuleProvider:
    """Stateless blind state-machine planner inspecting only scrubbed page metadata."""

    def __init__(self) -> None:
        self._call_counter = 0

    def _next_id(self) -> str:
        self._call_counter += 1
        return f"det_{self._call_counter}"

    @staticmethod
    def _extract_context(messages: list[dict[str, Any]]) -> tuple[dict[str, Any], Optional[dict[str, Any]], set[str], bool]:
        meta: dict[str, Any] = {}
        latest_page: Optional[dict[str, Any]] = None
        filled_slots_on_url: set[str] = set()
        hitl_done = False

        if messages and messages[0].get("role") == "user":
            try:
                parsed = json.loads(str(messages[0].get("content", "{}")))
                if isinstance(parsed, dict):
                    meta = parsed.get("credential", parsed)
                    if "initial_page" in parsed:
                        latest_page = parsed["initial_page"]
            except json.JSONDecodeError:
                pass

        for msg in messages:
            if msg.get("role") != "tool":
                continue
            name = msg.get("name")
            raw = msg.get("content")
            data = json.loads(raw) if isinstance(raw, str) else raw
            if not isinstance(data, dict):
                continue

            if name in ("inspect_page", "navigate", "click"):
                latest_page = data
                filled_slots_on_url.clear()
                hitl_done = False
            elif name == "request_human_intervention":
                hitl_done = True
                if isinstance(data.get("page"), dict):
                    latest_page = data["page"]
            elif name == "fill_secret" and data.get("filled"):
                slot = str(data.get("slot", ""))
                sel = str(data.get("selector", ""))
                filled_slots_on_url.add(f"{slot}:{sel}")

        return meta, latest_page, filled_slots_on_url, hitl_done

    async def next_action(
        self,
        system_instruction: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LLMResponse:
        del system_instruction, tools
        cred, page, filled_pairs, hitl_done = self._extract_context(messages)
        handle = str(cred.get("handle", ""))
        change_url = cred.get("change_password_url")

        if page is None:
            return LLMResponse(
                tool_calls=[ToolCall(id=self._next_id(), name="inspect_page", arguments={})]
            )

        blocker = page.get("hitl_blocker")
        if blocker and not hitl_done:
            reason = "captcha_detected" if blocker == "captcha_detected" else "mfa_required"
            return LLMResponse(
                tool_calls=[
                    ToolCall(
                        id=self._next_id(),
                        name="request_human_intervention",
                        arguments={
                            "handle": handle,
                            "reason": reason,
                            "message": f"Detected {reason} on {page.get('url', '')}; human input required.",
                        },
                    )
                ]
            )

        notices = " ".join(page.get("notices", [])).lower()
        if any(
            phrase in notices
            for phrase in (
                "password updated",
                "password changed",
                "password has been updated",
                "successfully changed",
                "successfully updated",
            )
        ):
            return LLMResponse(
                tool_calls=[
                    ToolCall(
                        id=self._next_id(),
                        name="complete_rotation",
                        arguments={
                            "handle": handle,
                            "success": True,
                            "summary": "Target site confirmed password update.",
                        },
                    )
                ]
            )

        if any(
            err_phrase in notices
            for err_phrase in (
                "invalid credentials",
                "incorrect password",
                "current password incorrect",
                "password mismatch",
                "wrong password",
                "invalid mfa code",
            )
        ):
            return LLMResponse(
                tool_calls=[
                    ToolCall(
                        id=self._next_id(),
                        name="complete_rotation",
                        arguments={
                            "handle": handle,
                            "success": False,
                            "summary": "Target site rejected submitted credentials or form input.",
                        },
                    )
                ]
            )

        inputs = [inp for inp in page.get("inputs", []) if not inp.get("disabled")]
        pw_inputs = [inp for inp in inputs if inp.get("type") == "password"]

        has_user_input = any(inp.get("type") in ("email", "text", "tel") for inp in inputs)
        is_change_form = len(pw_inputs) >= 2 or (
            not has_user_input
            and any(any(tok in _input_meta(inp) for tok in ("new", "confirm")) for inp in pw_inputs)
        )

        if is_change_form and pw_inputs:
            current_inp: Optional[dict[str, Any]] = None
            new_inp: Optional[dict[str, Any]] = None
            confirm_inp: Optional[dict[str, Any]] = None

            for inp in pw_inputs:
                meta = _input_meta(inp)
                if any(tok in meta for tok in ("confirm", "repeat", "retype", "verify", "again")):
                    confirm_inp = inp
                elif any(tok in meta for tok in ("current", "old", "existing")):
                    current_inp = inp
                elif "new" in meta:
                    if new_inp is None:
                        new_inp = inp
                    elif confirm_inp is None:
                        confirm_inp = inp

            if current_inp is None and len(pw_inputs) >= 3:
                current_inp = pw_inputs[0]
            if new_inp is None:
                remaining = [i for i in pw_inputs if i is not current_inp and i is not confirm_inp]
                if remaining:
                    new_inp = remaining[0]
            if confirm_inp is None:
                remaining = [i for i in pw_inputs if i is not current_inp and i is not new_inp]
                if remaining:
                    confirm_inp = remaining[0]

            for slot, target in (
                ("current_password", current_inp),
                ("pending_password", new_inp),
                ("pending_password", confirm_inp),
            ):
                if target is None:
                    continue
                sel = str(target["selector"])
                if not target.get("has_value") and f"{slot}:{sel}" not in filled_pairs:
                    return LLMResponse(
                        tool_calls=[
                            ToolCall(
                                id=self._next_id(),
                                name="fill_secret",
                                arguments={"selector": sel, "handle": handle, "slot": slot},
                            )
                        ]
                    )

            submit_sel = _find_submit_selector(page, ("update", "change", "save", "submit", "confirm"))
            if submit_sel:
                return LLMResponse(
                    tool_calls=[
                        ToolCall(
                            id=self._next_id(),
                            name="click",
                            arguments={"selector": submit_sel, "handle": handle},
                        )
                    ]
                )

        if pw_inputs:
            # Login form
            user_inp = next(
                (
                    inp
                    for inp in inputs
                    if inp.get("type") in ("email", "text", "tel")
                    and any(
                        tok in _input_meta(inp)
                        for tok in ("user", "email", "login", "account", "name")
                    )
                ),
                next((inp for inp in inputs if inp.get("type") in ("email", "text")), None),
            )
            pass_inp = pw_inputs[0]

            if user_inp is not None:
                sel = str(user_inp["selector"])
                if not user_inp.get("has_value") and f"username:{sel}" not in filled_pairs:
                    return LLMResponse(
                        tool_calls=[
                            ToolCall(
                                id=self._next_id(),
                                name="fill_secret",
                                arguments={"selector": sel, "handle": handle, "slot": "username"},
                            )
                        ]
                    )

            sel_pw = str(pass_inp["selector"])
            if not pass_inp.get("has_value") and f"current_password:{sel_pw}" not in filled_pairs:
                return LLMResponse(
                    tool_calls=[
                        ToolCall(
                            id=self._next_id(),
                            name="fill_secret",
                            arguments={
                                "selector": sel_pw,
                                "handle": handle,
                                "slot": "current_password",
                            },
                        )
                    ]
                )

            submit_sel = _find_submit_selector(page, ("sign in", "log in", "login", "submit", "continue"))
            if submit_sel:
                return LLMResponse(
                    tool_calls=[
                        ToolCall(
                            id=self._next_id(),
                            name="click",
                            arguments={"selector": submit_sel, "handle": handle},
                        )
                    ]
                )

        # Two-step login step 1: identifier/username page before password input is rendered
        has_security_nav = any(
            any(w in f"{act.get('text', '')} {act.get('href', '')}".lower() for w in ("security", "password", "change-password", "settings"))
            for act in page.get("actions", [])
        )
        step1_user = next(
            (
                inp
                for inp in inputs
                if (
                    inp.get("type") == "email"
                    or (
                        inp.get("type") in ("text", "tel")
                        and any(tok in _input_meta(inp) for tok in ("user", "email", "login", "account", "identifier"))
                    )
                )
            ),
            None,
        )
        if step1_user is not None and not has_security_nav:
            sel = str(step1_user["selector"])
            if not step1_user.get("has_value") and f"username:{sel}" not in filled_pairs:
                return LLMResponse(
                    tool_calls=[
                        ToolCall(
                            id=self._next_id(),
                            name="fill_secret",
                            arguments={"selector": sel, "handle": handle, "slot": "username"},
                        )
                    ]
                )
            submit_sel = _find_submit_selector(page, ("next", "continue", "sign in", "log in", "login", "submit"))
            if submit_sel:
                return LLMResponse(
                    tool_calls=[
                        ToolCall(
                            id=self._next_id(),
                            name="click",
                            arguments={"selector": submit_sel, "handle": handle},
                        )
                    ]
                )

        # Logged-in intermediate page without password inputs yet
        if change_url and str(page.get("url", "")).rstrip("/") != str(change_url).rstrip("/"):
            return LLMResponse(
                tool_calls=[
                    ToolCall(
                        id=self._next_id(),
                        name="navigate",
                        arguments={"url": change_url, "handle": handle},
                    )
                ]
            )

        for act in page.get("actions", []):
            txt = str(act.get("text", "")).lower()
            href = str(act.get("href", "")).lower()
            if any(w in f"{txt} {href}" for w in ("security", "password", "change-password", "settings")):
                return LLMResponse(
                    tool_calls=[
                        ToolCall(
                            id=self._next_id(),
                            name="click",
                            arguments={"selector": act["selector"], "handle": handle},
                        )
                    ]
                )

        return LLMResponse(
            tool_calls=[
                ToolCall(
                    id=self._next_id(),
                    name="complete_rotation",
                    arguments={
                        "handle": handle,
                        "success": False,
                        "summary": "Could not locate password change controls on page.",
                    },
                )
            ]
        )
