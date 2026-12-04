"""Tamper-evident hash-chained JSONL audit log."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import threading
from datetime import datetime, timezone
from typing import Any

from .redaction import RedactionFirewall


GENESIS_HASH = "0" * 64


def _canonical_json(data: dict[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _compute_entry_hash(record_without_hash: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(record_without_hash).encode("utf-8")).hexdigest()


class TamperEvidentAuditLog:
    """Append-only SHA-256 hash-chained audit trail with automatic redaction."""

    def __init__(
        self,
        path: str | pathlib.Path,
        firewall: RedactionFirewall | None = None,
    ) -> None:
        self.path = pathlib.Path(path)
        self.firewall = firewall
        self._lock = threading.Lock()
        self._seq = 0
        self._prev_hash = GENESIS_HASH
        self._init_state()

    def _init_state(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            fd = os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600)
            os.close(fd)
            return
        os.chmod(self.path, 0o600)
        lines = self.path.read_text(encoding="utf-8").splitlines()
        non_empty = [line for line in lines if line.strip()]
        if non_empty:
            try:
                last = json.loads(non_empty[-1])
                self._seq = int(last["seq"])
                self._prev_hash = str(last["entry_hash"])
            except Exception:
                # Keep defaults; verify_chain() will report corruption cleanly.
                self._seq = len(non_empty)

    def log_event(
        self,
        event_type: str,
        *,
        handle: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        safe_details = details or {}
        if self.firewall is not None:
            safe_details = self.firewall.scrub_obj(
                safe_details,
                context=f"audit:{event_type}",
                emit_callback=False,
            )

        with self._lock:
            next_seq = self._seq + 1
            record_body: dict[str, Any] = {
                "seq": next_seq,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event_type": event_type,
                "handle": handle,
                "details": safe_details,
                "prev_hash": self._prev_hash,
            }
            entry_hash = _compute_entry_hash(record_body)
            record = {**record_body, "entry_hash": entry_hash}
            line = _canonical_json(record) + "\n"

            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                os.write(fd, line.encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)

            self._seq = next_seq
            self._prev_hash = entry_hash
            return record

    def verify_chain(self) -> tuple[bool, list[str]]:
        errors: list[str] = []
        if not self.path.exists():
            return True, []

        expected_seq = 1
        expected_prev = GENESIS_HASH
        lines = self.path.read_text(encoding="utf-8").splitlines()
        for idx, line in enumerate(lines, start=1):
            if not line.strip():
                errors.append(f"Line {idx}: unexpected blank line.")
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"Line {idx}: invalid JSON ({exc}).")
                continue

            if record.get("seq") != expected_seq:
                errors.append(
                    f"Line {idx}: expected seq={expected_seq}, got seq={record.get('seq')}."
                )
            if record.get("prev_hash") != expected_prev:
                errors.append(f"Line {idx}: prev_hash mismatch.")

            body = {k: v for k, v in record.items() if k != "entry_hash"}
            recomputed = _compute_entry_hash(body)
            if record.get("entry_hash") != recomputed:
                errors.append(f"Line {idx}: entry_hash mismatch (tampered record).")

            expected_seq += 1
            expected_prev = str(record.get("entry_hash", ""))

        return len(errors) == 0, errors

    def recent(self, limit: int = 100) -> list[dict[str, Any]]:
        if not self.path.exists() or limit <= 0:
            return []
        lines = [line for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]
        entries: list[dict[str, Any]] = []
        for line in lines[-limit:]:
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return entries
