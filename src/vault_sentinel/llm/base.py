"""Base protocol and types for pluggable blind LLM planners."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any] = field(default_factory=dict)


@dataclass
class LLMResponse:
    tool_calls: list[ToolCall] = field(default_factory=list)
    text: str = ""
    done: bool = False
    thought_steps: list[dict[str, Any]] = field(default_factory=list)


class LLMProvider(Protocol):
    async def next_action(
        self,
        system_instruction: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LLMResponse:
        """Choose the next blind tool call(s) given sanitized conversation history."""
        ...
