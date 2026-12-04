"""RedactionFirewall for preventing secret leakage to LLMs, logs, and UIs."""

from __future__ import annotations

import base64
import json
import threading
import urllib.parse
from typing import Any, Callable


REDACTED_TOKEN = "[REDACTED_SECRET]"


class SecretLeakDetectedError(RuntimeError):
    """Raised by strict assertion checks when an unredacted secret is found."""


class RedactionFirewall:
    """Scrubs registered secrets and their encoded forms from any outgoing text/data."""

    def __init__(self, on_redaction: Callable[[int, str], None] | None = None) -> None:
        self._lock = threading.Lock()
        self._secrets: set[str] = set()
        self._variants: list[str] = []
        self._on_redaction = on_redaction
        self.total_interceptions: int = 0

    def set_callback(self, on_redaction: Callable[[int, str], None] | None) -> None:
        with self._lock:
            self._on_redaction = on_redaction

    def register(self, secret: str | None) -> None:
        if not secret or len(secret) < 4:
            return
        with self._lock:
            if secret not in self._secrets:
                self._secrets.add(secret)
                self._rebuild_variants_locked()

    def unregister(self, secret: str | None) -> None:
        if not secret:
            return
        with self._lock:
            if secret in self._secrets:
                self._secrets.remove(secret)
                self._rebuild_variants_locked()

    def clear(self) -> None:
        with self._lock:
            self._secrets.clear()
            self._variants = []

    def _rebuild_variants_locked(self) -> None:
        variants: set[str] = set()
        for s in self._secrets:
            candidates = [
                s,
                urllib.parse.quote(s, safe=""),
                urllib.parse.quote_plus(s),
                base64.b64encode(s.encode("utf-8")).decode("ascii"),
                base64.b64encode(s.encode("utf-8")).decode("ascii").rstrip("="),
                base64.urlsafe_b64encode(s.encode("utf-8")).decode("ascii"),
                json.dumps(s)[1:-1],
            ]
            for cand in candidates:
                if cand and len(cand) >= 4:
                    variants.add(cand)
        self._variants = sorted(variants, key=len, reverse=True)

    def scrub_text(
        self,
        text: str,
        *,
        context: str = "text",
        emit_callback: bool = True,
    ) -> tuple[str, int]:
        if not text:
            return text, 0
        with self._lock:
            variants = list(self._variants)
            cb = self._on_redaction

        count = 0
        out = text
        for variant in variants:
            if variant in out:
                occurrences = out.count(variant)
                out = out.replace(variant, REDACTED_TOKEN)
                count += occurrences

        if count > 0:
            with self._lock:
                self.total_interceptions += count
            if emit_callback and cb is not None:
                cb(count, context)
        return out, count

    def scrub_obj(
        self,
        obj: Any,
        *,
        context: str = "object",
        emit_callback: bool = True,
    ) -> Any:
        sanitized, count = self._scrub_obj_recursive(obj)
        if count > 0:
            with self._lock:
                self.total_interceptions += count
                cb = self._on_redaction
            if emit_callback and cb is not None:
                cb(count, context)
        return sanitized

    def _scrub_obj_recursive(self, obj: Any) -> tuple[Any, int]:
        if isinstance(obj, str):
            return self.scrub_text(obj, emit_callback=False)
        if isinstance(obj, dict):
            total = 0
            new_dict: dict[Any, Any] = {}
            for k, v in obj.items():
                sk, ck = self._scrub_obj_recursive(k)
                sv, cv = self._scrub_obj_recursive(v)
                total += ck + cv
                new_dict[sk] = sv
            return new_dict, total
        if isinstance(obj, list):
            total = 0
            new_list = []
            for item in obj:
                si, ci = self._scrub_obj_recursive(item)
                total += ci
                new_list.append(si)
            return new_list, total
        if isinstance(obj, tuple):
            total = 0
            new_items = []
            for item in obj:
                si, ci = self._scrub_obj_recursive(item)
                total += ci
                new_items.append(si)
            return tuple(new_items), total
        if hasattr(obj, "model_dump") and callable(obj.model_dump):
            return self._scrub_obj_recursive(obj.model_dump())
        return obj, 0

    def assert_no_secrets(self, payload: Any) -> None:
        """Raise SecretLeakDetectedError if any registered secret variant appears in payload."""
        with self._lock:
            variants = list(self._variants)
        serialized = payload if isinstance(payload, str) else json.dumps(payload, default=str)
        for variant in variants:
            if variant in serialized:
                raise SecretLeakDetectedError(
                    "Detected unredacted secret material in untrusted payload."
                )
