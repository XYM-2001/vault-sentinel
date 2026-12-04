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

    @staticmethod
    def _parse_interaction(interaction: Any) -> LLMResponse:
        tool_calls: list[ToolCall] = []
        text_parts: list[str] = []

        for step in getattr(interaction, "steps", []) or []:
            step_type = getattr(step, "type", None)
            if step_type == "function_call":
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
        )

    async def next_action(
        self,
        system_instruction: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LLMResponse:
        steps_input = self._build_steps_input(messages)
        gemini_tools = self._build_tools(tools)

        interaction = await asyncio.to_thread(
            self._client.interactions.create,
            model=self.model,
            input=steps_input,
            system_instruction=system_instruction,
            tools=gemini_tools,
            store=self.store,
        )
        return self._parse_interaction(interaction)
