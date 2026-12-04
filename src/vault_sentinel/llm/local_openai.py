"""100% local OpenAI-compatible LLM provider (Ollama, LM Studio, vLLM)."""

from __future__ import annotations

import asyncio
import json
import urllib.request
from typing import Any, Optional

from .base import LLMResponse, ToolCall


class OpenAICompatibleProvider:
    """Calls a local OpenAI-compatible `/v1/chat/completions` endpoint using stdlib urllib."""

    def __init__(
        self,
        *,
        base_url: str = "http://127.0.0.1:11434/v1",
        model: str = "qwen2.5:14b",
        api_key: Optional[str] = None,
        timeout: float = 60.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout = timeout

    @staticmethod
    def _build_messages(
        system_instruction: str,
        messages: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = [{"role": "system", "content": system_instruction}]
        for msg in messages:
            role = msg.get("role")
            if role == "user":
                out.append({"role": "user", "content": str(msg.get("content", ""))})
            elif role == "assistant":
                entry: dict[str, Any] = {
                    "role": "assistant",
                    "content": msg.get("content") or None,
                }
                tcs = msg.get("tool_calls") or []
                if tcs:
                    entry["tool_calls"] = [
                        {
                            "id": str(tc["id"]),
                            "type": "function",
                            "function": {
                                "name": str(tc["name"]),
                                "arguments": json.dumps(tc.get("arguments") or {}),
                            },
                        }
                        for tc in tcs
                    ]
                out.append(entry)
            elif role == "tool":
                content = msg.get("content")
                if not isinstance(content, str):
                    content = json.dumps(content, ensure_ascii=True)
                out.append(
                    {
                        "role": "tool",
                        "tool_call_id": str(msg["call_id"]),
                        "name": str(msg["name"]),
                        "content": content,
                    }
                )
        return out

    @staticmethod
    def _build_tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": t["name"],
                    "description": t.get("description", ""),
                    "parameters": t.get("parameters", {"type": "object", "properties": {}}),
                },
            }
            for t in tools
        ]

    def _post_sync(self, payload: dict[str, Any]) -> dict[str, Any]:
        url = f"{self.base_url}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    async def next_action(
        self,
        system_instruction: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LLMResponse:
        payload = {
            "model": self.model,
            "messages": self._build_messages(system_instruction, messages),
            "tools": self._build_tools(tools),
            "tool_choice": "auto",
            "temperature": 0.0,
        }
        data = await asyncio.to_thread(self._post_sync, payload)
        choice = (data.get("choices") or [{}])[0]
        message = choice.get("message") or {}

        tool_calls: list[ToolCall] = []
        for idx, tc in enumerate(message.get("tool_calls") or []):
            fn = tc.get("function") or {}
            raw_args = fn.get("arguments") or "{}"
            args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
            tool_calls.append(
                ToolCall(
                    id=str(tc.get("id") or f"call_{idx}"),
                    name=str(fn.get("name", "")),
                    arguments=args,
                )
            )

        return LLMResponse(
            tool_calls=tool_calls,
            text=str(message.get("content") or ""),
            done=(len(tool_calls) == 0),
        )
