"""Gemini Interactions API provider using google-genai >= 3.5.0 with store=False."""

from __future__ import annotations

import asyncio
import json
from typing import Any, Optional

from .base import LLMResponse, ToolCall


DEFAULT_GEMINI_MODEL = "gemini-4-hydrogen"


class GeminiProvider:
    """Blind planner backed by Gemini Interactions API (`client.interactions.create`)."""

    def __init__(
        self,
        *,
        model: str = DEFAULT_GEMINI_MODEL,
        api_key: Optional[str] = None,
        store: bool = False,
        client: Optional[Any] = None,
    ) -> None:
        self.model = model
        self.store = store
        if client is not None:
            self._client = client
        else:
            try:
                from google import genai
            except ImportError as exc:
                raise RuntimeError(
                    "google-genai>=3.5.0 is required for GeminiProvider. "
                    "Install with `pip install 'vault-sentinel[gemini]'`."
                ) from exc
            self._client = genai.Client(api_key=api_key) if api_key else genai.Client()

    @staticmethod
    def _serialize_summary(summary: Any) -> Any:
        if summary is None:
            return None
        if isinstance(summary, list):
            items = []
            for item in summary:
                if hasattr(item, "model_dump") and callable(item.model_dump):
                    items.append(item.model_dump())
                elif isinstance(item, dict):
                    items.append(dict(item))
                else:
                    block: dict[str, Any] = {"type": str(getattr(item, "type", "text"))}
                    if getattr(item, "text", None) is not None:
                        block["text"] = str(getattr(item, "text"))
                    items.append(block)
            return items
        if hasattr(summary, "model_dump") and callable(summary.model_dump):
            return summary.model_dump()
        return summary

    @staticmethod
    def _build_steps_input(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        steps: list[dict[str, Any]] = []
        for msg in messages:
            role = msg.get("role")
            if role == "user":
                steps.append(
                    {
                        "type": "user_input",
                        "content": [{"type": "text", "text": str(msg.get("content", ""))}],
                    }
                )
            elif role == "assistant":
                for thought_step in msg.get("thought_steps") or []:
                    if isinstance(thought_step, dict):
                        steps.append(dict(thought_step))
                text = msg.get("content")
                if text:
                    steps.append(
                        {
                            "type": "model_output",
                            "content": [{"type": "text", "text": str(text)}],
                        }
                    )
                for tc in msg.get("tool_calls", []):
                    steps.append(
                        {
                            "type": "function_call",
                            "id": str(tc["id"]),
                            "name": str(tc["name"]),
                            "arguments": dict(tc.get("arguments") or {}),
                        }
                    )
            elif role == "tool":
                result_val = msg.get("content")
                if not isinstance(result_val, str):
                    result_val = json.dumps(result_val, ensure_ascii=True)
                steps.append(
                    {
                        "type": "function_result",
                        "call_id": str(msg["call_id"]),
                        "name": str(msg["name"]),
                        "result": result_val,
                    }
                )
        return steps

    @staticmethod
    def _build_tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {
                "type": "function",
                "name": t["name"],
                "description": t.get("description", ""),
                "parameters": t.get("parameters", {"type": "object", "properties": {}}),
            }
            for t in tools
        ]

    @classmethod
    def _parse_interaction(cls, interaction: Any) -> LLMResponse:
        tool_calls: list[ToolCall] = []
        text_parts: list[str] = []
        thought_steps: list[dict[str, Any]] = []

        for step in getattr(interaction, "steps", []) or []:
            step_type = getattr(step, "type", None)
            if step_type == "thought":
                thought_obj: dict[str, Any] = {"type": "thought"}
                sig = getattr(step, "signature", None)
                if sig is not None:
                    thought_obj["signature"] = sig
                summary = cls._serialize_summary(getattr(step, "summary", None))
                if summary is not None:
                    thought_obj["summary"] = summary
                thought_steps.append(thought_obj)
            elif step_type == "function_call":
                args = getattr(step, "arguments", None) or {}
                tool_calls.append(
                    ToolCall(
                        id=str(getattr(step, "id")),
                        name=str(getattr(step, "name")),
                        arguments=dict(args),
                    )
                )
            elif step_type == "model_output":
                for block in getattr(step, "content", []) or []:
                    if getattr(block, "type", None) == "text":
                        txt = getattr(block, "text", None)
                        if txt:
                            text_parts.append(str(txt))

        if not text_parts and getattr(interaction, "output_text", None):
            text_parts.append(str(interaction.output_text))

        return LLMResponse(
            tool_calls=tool_calls,
            text="\n".join(text_parts),
            done=(len(tool_calls) == 0),
            thought_steps=thought_steps,
        )

    @staticmethod
    def _is_retryable(exc: Exception) -> bool:
        if isinstance(exc, (TimeoutError, ConnectionError, OSError)):
            return True
        status = getattr(exc, "status_code", None) or getattr(exc, "code", None)
        if status in (429, 500, 502, 503, 504):
            return True
        msg = str(exc).lower()
        return any(tok in msg for tok in ("429", "500", "502", "503", "504", "rate limit", "temporarily unavailable", "timeout"))

    async def next_action(
        self,
        system_instruction: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LLMResponse:
        steps_input = self._build_steps_input(messages)
        gemini_tools = self._build_tools(tools)

        last_exc: Optional[Exception] = None
        for attempt, delay in enumerate((0.5, 1.5, 0.0)):
            try:
                interaction = await asyncio.to_thread(
                    self._client.interactions.create,
                    model=self.model,
                    input=steps_input,
                    system_instruction=system_instruction,
                    tools=gemini_tools,
                    store=self.store,
                )
                return self._parse_interaction(interaction)
            except Exception as exc:
                last_exc = exc
                if attempt == 2 or not self._is_retryable(exc):
                    raise
                await asyncio.sleep(delay)
        assert last_exc is not None
        raise last_exc
