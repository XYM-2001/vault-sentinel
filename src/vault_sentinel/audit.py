"""Tamper-evident hash-chained JSONL audit log (thread-safe & multi-process safe)."""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
import pathlib
import secrets
import threading
import time
from datetime import datetime, timezone
from typing import Any, Iterator

from .redaction import RedactionFirewall

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - Windows
    _fcntl = None  # type: ignore[assignment]

try:
    import msvcrt as _msvcrt
except ImportError:  # pragma: no cover - POSIX
    _msvcrt = None  # type: ignore[assignment]


GENESIS_HASH = "0" * 64


def _canonical_json(data: dict[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _compute_entry_hash(record_without_hash: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(record_without_hash).encode("utf-8")).hexdigest()


def _safe_chmod_600(path: pathlib.Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


class TamperEvidentAuditLog:
    """Append-only SHA-256 hash-chained audit trail with automatic redaction.

    Synchronizes sequence numbers and previous hashes directly from disk under
    an inter-process OS file lock so concurrent processes (e.g., long-running
    MCP server + CLI commands + local dashboard) never fork the hash chain.
    """

    def __init__(
        self,
        path: str | pathlib.Path,
        firewall: RedactionFirewall | None = None,
    ) -> None:
        self.path = pathlib.Path(path)
        self._lock_path = self.path.with_name(f"{self.path.name}.lock")
        self.firewall = firewall
        self._lock = threading.RLock()
        self._seq = 0
        self._prev_hash = GENESIS_HASH
        self._init_state()

    @contextmanager
    def _interprocess_lock(self, timeout_seconds: float = 5.0) -> Iterator[None]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self._lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        _safe_chmod_600(self._lock_path)
        locked = False
        try:
            if _fcntl is not None:
                _fcntl.flock(fd, _fcntl.LOCK_EX)
                locked = True
            elif _msvcrt is not None:  # pragma: no cover - Windows
                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"0")
                deadline = time.monotonic() + timeout_seconds
                while True:
                    os.lseek(fd, 0, os.SEEK_SET)
                    try:
                        _msvcrt.locking(fd, _msvcrt.LK_NBLCK, 1)
                        locked = True
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"Timed out waiting for audit log lock: {self._lock_path}")
                        time.sleep(0.01)
            yield
        finally:
            if locked:
                try:
                    if _fcntl is not None:
                        _fcntl.flock(fd, _fcntl.LOCK_UN)
                    elif _msvcrt is not None:  # pragma: no cover - Windows
                        os.lseek(fd, 0, os.SEEK_SET)
                        _msvcrt.locking(fd, _msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            os.close(fd)

    def _read_last_non_empty_line(self) -> str | None:
        if not self.path.exists():
            return None
        size = self.path.stat().st_size
        if size == 0:
            return None
        # Fast reverse-chunk read for large logs; falls back to full read if last line > chunk.
        chunk_size = 65536
        if size <= chunk_size:
            raw = self.path.read_bytes()
        else:
            with self.path.open("rb") as fh:
                fh.seek(max(0, size - chunk_size))
                raw = fh.read()
            lines_check = [ln for ln in raw.splitlines() if ln.strip()]
            if len(lines_check) <= 1:
                raw = self.path.read_bytes()
        for line in reversed(raw.decode("utf-8", errors="replace").splitlines()):
            if line.strip():
                return line
        return None

    def _sync_tail_from_disk(self) -> None:
        last_line = self._read_last_non_empty_line()
        if last_line is None:
            self._seq = 0
            self._prev_hash = GENESIS_HASH
            return
        try:
            last = json.loads(last_line)
            self._seq = int(last["seq"])
            self._prev_hash = str(last["entry_hash"])
        except Exception:
            # Keep deterministic fallback; verify_chain() will report corruption cleanly.
            lines = self.path.read_text(encoding="utf-8", errors="replace").splitlines()
            self._seq = len([ln for ln in lines if ln.strip()])

    def _init_state(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, self._interprocess_lock():
            if not self.path.exists():
                fd = os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600)
                os.close(fd)
                _safe_chmod_600(self.path)
                return
            _safe_chmod_600(self.path)
            self._sync_tail_from_disk()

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

        with self._lock, self._interprocess_lock():
            # Always re-sync from the live on-disk tail so concurrent processes
            # (MCP server + CLI + dashboard) chain seamlessly without seq forks.
            self._sync_tail_from_disk()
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
            _safe_chmod_600(self.path)

            self._seq = next_seq
            self._prev_hash = entry_hash
            return record

    def _diagnose_chain_unlocked(self) -> dict[str, Any]:
        errors: list[str] = []
        total_records = 0
        tampered_records = 0
        link_mismatches = 0
        blank_lines = 0

        if not self.path.exists():
            return {
                "valid": True,
                "total_records": 0,
                "tampered_records": 0,
                "link_mismatches": 0,
                "blank_lines": 0,
                "concurrent_fork_only": False,
                "errors": [],
            }

        expected_seq = 1
        expected_prev = GENESIS_HASH
        lines = self.path.read_text(encoding="utf-8").splitlines()
        for idx, line in enumerate(lines, start=1):
            if not line.strip():
                blank_lines += 1
                errors.append(f"Line {idx}: unexpected blank line.")
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                tampered_records += 1
                errors.append(f"Line {idx}: invalid JSON ({exc}).")
                continue

            if not isinstance(record, dict):
                tampered_records += 1
                errors.append(f"Line {idx}: expected JSON object record.")
                continue

            total_records += 1
            link_bad = False
            if record.get("seq") != expected_seq:
                link_bad = True
                errors.append(
                    f"Line {idx}: expected seq={expected_seq}, got seq={record.get('seq')}."
                )
            if record.get("prev_hash") != expected_prev:
                link_bad = True
                errors.append(f"Line {idx}: prev_hash mismatch.")

            body = {k: v for k, v in record.items() if k != "entry_hash"}
            recomputed = _compute_entry_hash(body)
            if record.get("entry_hash") != recomputed:
                tampered_records += 1
                errors.append(f"Line {idx}: entry_hash mismatch (tampered record).")
            elif link_bad:
                link_mismatches += 1

            expected_seq += 1
            expected_prev = str(record.get("entry_hash", ""))

        valid = len(errors) == 0
        concurrent_fork_only = (
            not valid and tampered_records == 0 and (link_mismatches > 0 or blank_lines > 0)
        )
        return {
            "valid": valid,
            "total_records": total_records,
            "tampered_records": tampered_records,
            "link_mismatches": link_mismatches,
            "blank_lines": blank_lines,
            "concurrent_fork_only": concurrent_fork_only,
            "errors": errors,
        }

    def diagnose_chain(self) -> dict[str, Any]:
        """Inspect hash-chain health, distinguishing tampered records from concurrent-writer forks."""
        with self._lock, self._interprocess_lock():
            return self._diagnose_chain_unlocked()

    def verify_chain(self) -> tuple[bool, list[str]]:
        diag = self.diagnose_chain()
        return bool(diag["valid"]), list(diag["errors"])

    def repair_concurrent_chain(self) -> dict[str, Any]:
        """Safely archive a backup and re-chain an audit log forked by concurrent writers.

        Strictly REFUSES to repair if ANY record failed its own SHA-256 `entry_hash`
        or JSON integrity check, so genuine tampering is never concealed.
        """
        with self._lock, self._interprocess_lock():
            diag = self._diagnose_chain_unlocked()
            if diag["valid"]:
                return {
                    "repaired": False,
                    "reason": "already_valid",
                    "total_records": diag["total_records"],
                    "backup_path": None,
                }
            if diag["tampered_records"] > 0:
                raise ValueError(
                    f"Refusing to repair audit log: {diag['tampered_records']} record(s) failed "
                    "entry_hash or JSON integrity (possible tampering). Inspect lines manually."
                )

            raw_bytes = self.path.read_bytes()
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            backup_path = self.path.with_name(f"{self.path.name}.bak.{stamp}")
            if backup_path.exists():
                backup_path = self.path.with_name(f"{self.path.name}.bak.{stamp}.{secrets.token_hex(3)}")

            bak_fd = os.open(backup_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(bak_fd, raw_bytes)
                os.fsync(bak_fd)
            finally:
                os.close(bak_fd)
            _safe_chmod_600(backup_path)

            parsed_records: list[tuple[str, int, dict[str, Any]]] = []
            for idx, line in enumerate(raw_bytes.decode("utf-8").splitlines()):
                if not line.strip():
                    continue
                rec = json.loads(line)
                parsed_records.append((str(rec.get("timestamp") or ""), idx, rec))

            # Preserve chronological order stably across interleaved concurrent writers.
            parsed_records.sort(key=lambda item: (item[0], item[1]))

            out_lines: list[str] = []
            prev_hash = GENESIS_HASH
            seq = 0
            for _, _, rec in parsed_records:
                seq += 1
                body: dict[str, Any] = {
                    "seq": seq,
                    "timestamp": rec.get("timestamp") or datetime.now(timezone.utc).isoformat(),
                    "event_type": rec.get("event_type", "unknown"),
                    "handle": rec.get("handle"),
                    "details": rec.get("details") if isinstance(rec.get("details"), dict) else {},
                    "prev_hash": prev_hash,
                }
                entry_hash = _compute_entry_hash(body)
                out_lines.append(_canonical_json({**body, "entry_hash": entry_hash}))
                prev_hash = entry_hash

            # Append a transparent audit record documenting the repair itself.
            seq += 1
            repair_body: dict[str, Any] = {
                "seq": seq,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event_type": "audit.chain_repaired",
                "handle": None,
                "details": {
                    "reason": "concurrent_writer_fork",
                    "records_rechained": len(parsed_records),
                    "prior_link_mismatches": diag["link_mismatches"],
                    "backup_file": backup_path.name,
                },
                "prev_hash": prev_hash,
            }
            repair_hash = _compute_entry_hash(repair_body)
            out_lines.append(_canonical_json({**repair_body, "entry_hash": repair_hash}))
            prev_hash = repair_hash

            tmp_path = self.path.with_name(f".{self.path.name}.{secrets.token_hex(6)}.tmp")
            payload = ("\n".join(out_lines) + "\n").encode("utf-8")
            tmp_fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(tmp_fd, payload)
                os.fsync(tmp_fd)
            finally:
                os.close(tmp_fd)
            os.replace(tmp_path, self.path)
            _safe_chmod_600(self.path)

            self._seq = seq
            self._prev_hash = prev_hash

            post_diag = self._diagnose_chain_unlocked()
            return {
                "repaired": True,
                "valid_after": post_diag["valid"],
                "records_rechained": len(parsed_records),
                "prior_link_mismatches": diag["link_mismatches"],
                "backup_path": str(backup_path),
            }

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
