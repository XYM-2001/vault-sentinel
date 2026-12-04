"""Hybrid blind planner combining deterministic fast-path with LLM escalation and loop recovery."""

from __future__ import annotations

import json
from typing import Any, Literal, Optional

from .base import LLMProvider, LLMResponse
from .deterministic import DeterministicRuleProvider


class HybridLLMProvider:
    """Combines fast deterministic planning with full LLM reasoning and loop-breaking fallback.

    Modes:
      - `fast_deterministic` (default): Runs `DeterministicRuleProvider` first for zero-latency
        standard flows (login, 2-step login, overlays, MFA HITL, policy adaptation, change forms)
        and automatically escalates to `llm_provider` whenever deterministic cannot confidently
        proceed or detects a stall.
      - `llm_primary`: Runs `llm_provider` first and falls back to `DeterministicRuleProvider` if
        the LLM errors, returns no tool calls, or repeats the exact same tool call on the same page.
    """

    def __init__(
        self,
        llm_provider: Optional[LLMProvider] = None,
        *,
        deterministic: Optional[DeterministicRuleProvider] = None,
        mode: Literal["fast_deterministic", "llm_primary"] = "fast_deterministic",
    ) -> None:
        self.llm_provider = llm_provider
        self.deterministic = deterministic or DeterministicRuleProvider()
        self.mode = mode
        self._last_signatures: list[str] = []
        self.escalations: int = 0

    @staticmethod
    def _call_signature(resp: LLMResponse, messages: list[dict[str, Any]]) -> str:
        last_tool_url = ""
        for msg in reversed(messages):
            if msg.get("role") == "tool":
                try:
                    data = json.loads(str(msg.get("content", "{}")))
                    if isinstance(data, dict) and data.get("url"):
                        last_tool_url = str(data["url"])
                        break
                except Exception:
                    break
        calls = [(tc.name, tc.arguments) for tc in resp.tool_calls]
        return json.dumps({"url": last_tool_url, "calls": calls}, sort_keys=True, default=str)

    @staticmethod
    def _is_give_up(resp: LLMResponse) -> bool:
        if not resp.tool_calls:
            return True
        if len(resp.tool_calls) == 1:
            tc = resp.tool_calls[0]
            if tc.name == "complete_rotation" and not tc.arguments.get("success", False):
                summary = str(tc.arguments.get("summary", "")).lower()
                if "could not locate" in summary:
                    return True
        return False

    def _record_and_is_loop(self, sig: str) -> bool:
        repeated = len(self._last_signatures) >= 2 and self._last_signatures[-1] == sig and self._last_signatures[-2] == sig
        self._last_signatures.append(sig)
        if len(self._last_signatures) > 8:
            self._last_signatures.pop(0)
        return repeated

    async def next_action(
        self,
        system_instruction: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LLMResponse:
        if self.llm_provider is None:
            return await self.deterministic.next_action(system_instruction, messages, tools)

        if self.mode == "fast_deterministic":
            det_resp = await self.deterministic.next_action(system_instruction, messages, tools)
            sig = self._call_signature(det_resp, messages)
            if not self._is_give_up(det_resp) and not self._record_and_is_loop(sig):
                return det_resp
            self.escalations += 1
            return await self.llm_provider.next_action(system_instruction, messages, tools)

        # llm_primary mode: try LLM first, recover with deterministic on error/empty/loop
        try:
            llm_resp = await self.llm_provider.next_action(system_instruction, messages, tools)
            sig = self._call_signature(llm_resp, messages)
            if llm_resp.tool_calls and not self._record_and_is_loop(sig):
                return llm_resp
        except Exception:
            pass
        self.escalations += 1
        return await self.deterministic.next_action(system_instruction, messages, tools)
