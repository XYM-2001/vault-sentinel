"""Chrome / Google Password Manager CSV exporter with 0o600 atomic writes."""

from __future__ import annotations

import csv
import io
import os
import pathlib
import secrets
from datetime import datetime, timezone
from typing import Iterable, Optional

from pydantic import BaseModel, Field

from ..models import BlindCredentialView, VaultEntry
from .base import VaultBackend
from .importers import secure_shred_file


CHROME_CSV_HEADERS = ("name", "url", "username", "password", "note")


class ExportSummary(BaseModel):
    """Blind export report (never contains plaintext passwords or raw usernames)."""

    exported_count: int
    skipped_count: int = 0
    output_path: Optional[str] = None
    shredded: bool = False
    blind_views: list[BlindCredentialView] = Field(default_factory=list)


def _parse_iso_timestamp(raw: str) -> datetime:
    value = raw.strip()
    if not value:
        raise ValueError("Timestamp cannot be empty.")
    if value.endswith(("Z", "z")):
        value = value[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(
            f"Invalid ISO-8601 timestamp '{raw}'. Use e.g. '2026-12-05' or '2026-12-05T00:00:00Z'."
        ) from exc
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _write_file_atomic_0600(dest: pathlib.Path, data: bytes) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest.with_name(f".{dest.name}.{secrets.token_hex(6)}.tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        try:
            view = memoryview(data)
            written = 0
            while written < len(data):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, dest)
        os.chmod(dest, 0o600)
    except Exception:
        if tmp_path.exists():
            try:
                secure_shred_file(tmp_path)
            except OSError:
                pass
        raise


class ChromeCSVExporter:
    """Exports vault credentials in Chrome / Google Password Manager CSV format.

    Security note: Operates strictly inside the trusted local Python boundary.
    Returned ``ExportSummary`` objects contain only blind metadata views.
    """

    @staticmethod
    def select_entries(
        vault: VaultBackend,
        *,
        rotated_only: bool = True,
        handles: Optional[Iterable[str]] = None,
        since: Optional[str] = None,
    ) -> tuple[list[VaultEntry], int]:
        """Select trusted vault entries matching export filters."""
        since_dt = _parse_iso_timestamp(since) if since is not None else None
        require_rotated = rotated_only or (since_dt is not None)

        if handles is not None:
            deduped_handles: list[str] = []
            seen: set[str] = set()
            for raw_handle in handles:
                h = raw_handle.strip()
                if h and h not in seen:
                    seen.add(h)
                    deduped_handles.append(h)
            candidates = [vault.get_trusted_entry(h) for h in deduped_handles]
        else:
            candidates = list(vault.iter_trusted_entries())

        selected: list[VaultEntry] = []
        skipped = 0

        for entry in candidates:
            if require_rotated:
                if not entry.last_rotated_at:
                    skipped += 1
                    continue
                if since_dt is not None:
                    try:
                        rotated_dt = _parse_iso_timestamp(entry.last_rotated_at)
                    except ValueError:
                        skipped += 1
                        continue
                    if rotated_dt < since_dt:
                        skipped += 1
                        continue

            if not entry.login_url.strip() or not entry.current_password:
                skipped += 1
                continue

            selected.append(entry)

        selected.sort(key=lambda e: (e.site_name.lower(), e.login_url.lower(), e.handle))
        return selected, skipped

    @staticmethod
    def format_csv_text(entries: Iterable[VaultEntry]) -> str:
        """Render trusted entries in Google Password Manager CSV format."""
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(CHROME_CSV_HEADERS)
        for entry in entries:
            writer.writerow(
                [
                    entry.site_name,
                    entry.login_url,
                    entry.username,
                    entry.current_password,
                    entry.notes_redacted,
                ]
            )
        return buf.getvalue()

    @classmethod
    def export_csv(
        cls,
        output_path: str | pathlib.Path,
        vault: VaultBackend,
        *,
        rotated_only: bool = True,
        handles: Optional[Iterable[str]] = None,
        since: Optional[str] = None,
        overwrite: bool = False,
    ) -> ExportSummary:
        """Write selected credentials to a 0o600 Chrome-compatible CSV file."""
        dest = pathlib.Path(output_path)
        if dest.exists():
            if dest.is_dir():
                raise ValueError(f"Output path is a directory: {dest}")
            if not overwrite:
                raise ValueError(
                    f"Output file already exists: {dest}. Pass --overwrite to replace it."
                )

        selected, skipped = cls.select_entries(
            vault,
            rotated_only=rotated_only,
            handles=handles,
            since=since,
        )
        if not selected:
            return ExportSummary(
                exported_count=0,
                skipped_count=skipped,
                output_path=None,
                shredded=False,
                blind_views=[],
            )

        csv_text = cls.format_csv_text(selected)
        _write_file_atomic_0600(dest, csv_text.encode("utf-8"))
        return ExportSummary(
            exported_count=len(selected),
            skipped_count=skipped,
            output_path=str(dest),
            shredded=False,
            blind_views=[entry.to_blind_view() for entry in selected],
        )
