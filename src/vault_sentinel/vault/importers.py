"""Chrome / Google Password Manager CSV importer with optional secure shredding."""

from __future__ import annotations

import csv
import os
import pathlib
from typing import Optional
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from ..models import BlindCredentialView
from .base import VaultBackend, derive_domains_from_urls


class ImportSummary(BaseModel):
    imported_count: int
    skipped_duplicates: int
    skipped_invalid: int
    shredded_source: bool = False
    blind_views: list[BlindCredentialView] = Field(default_factory=list)


def secure_shred_file(path: pathlib.Path) -> None:
    """Overwrite a file with random bytes and zeros, fsync, and unlink."""
    if not path.exists() or not path.is_file():
        return
    size = path.stat().st_size
    if size > 0:
        with open(path, "r+b", buffering=0) as fh:
            fh.seek(0)
            fh.write(os.urandom(size))
            fh.flush()
            os.fsync(fh.fileno())
            fh.seek(0)
            fh.write(b"\x00" * size)
            fh.flush()
            os.fsync(fh.fileno())
    path.unlink()


class ChromeCSVImporter:
    """Imports Google Password Manager / Chrome exported CSVs directly into a VaultBackend."""

    @staticmethod
    def import_csv(
        csv_path: str | pathlib.Path,
        vault: VaultBackend,
        *,
        shred_source: bool = False,
    ) -> ImportSummary:
        src = pathlib.Path(csv_path)
        existing_keys: set[tuple[str, str]] = set()
        for entry in vault.iter_trusted_entries():
            for domain in entry.allowed_domains or derive_domains_from_urls(entry.login_url):
                existing_keys.add((domain.lower(), entry.username.lower()))

        imported: list[BlindCredentialView] = []
        skipped_duplicates = 0
        skipped_invalid = 0

        with open(src, "r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            if not reader.fieldnames:
                raise ValueError("CSV file is empty or missing headers.")
            norm_map = {col.strip().lower(): col for col in reader.fieldnames}

            for row in reader:
                url_col = norm_map.get("url")
                user_col = norm_map.get("username")
                pass_col = norm_map.get("password")
                name_col = norm_map.get("name") or norm_map.get("title")
                note_col = norm_map.get("note") or norm_map.get("notes")

                login_url = (row.get(url_col, "") if url_col else "").strip()
                username = (row.get(user_col, "") if user_col else "").strip()
                password = (row.get(pass_col, "") if pass_col else "")
                site_name = (row.get(name_col, "") if name_col else "").strip()
                notes: Optional[str] = (row.get(note_col, "") if note_col else "").strip()

                if not login_url or not password:
                    skipped_invalid += 1
                    continue

                parsed = urlparse(login_url)
                host = (parsed.hostname or "").lower().strip(".")
                if not host:
                    skipped_invalid += 1
                    continue
                if not site_name:
                    site_name = host

                dedup_key = (host, username.lower())
                if dedup_key in existing_keys:
                    skipped_duplicates += 1
                    continue
                existing_keys.add(dedup_key)

                # Never import raw notes verbatim if they might echo secrets; keep short safe label.
                safe_note = ""
                if notes and password not in notes:
                    safe_note = notes[:200]

                view = vault.add_entry(
                    site_name=site_name,
                    login_url=login_url,
                    username=username,
                    password=password,
                    allowed_domains=derive_domains_from_urls(login_url),
                    notes_redacted=safe_note,
                )
                imported.append(view)

        shredded = False
        if shred_source:
            secure_shred_file(src)
            shredded = True

        return ImportSummary(
            imported_count=len(imported),
            skipped_duplicates=skipped_duplicates,
            skipped_invalid=skipped_invalid,
            shredded_source=shredded,
            blind_views=imported,
        )
