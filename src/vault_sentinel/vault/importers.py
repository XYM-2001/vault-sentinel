"""Chrome / Google Password Manager CSV importer with optional secure shredding."""

from __future__ import annotations

import csv
import io
import os
import pathlib
from typing import Optional
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from ..models import BlindCredentialView
from .base import VaultBackend, derive_domains_from_urls


class ImportSummary(BaseModel):
    imported_count: int
    updated_count: int = 0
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


def _normalize_import_url(raw_url: str) -> str:
    url = raw_url.strip()
    if not url:
        return ""
    lowered = url.lower()
    if lowered.startswith(("android://", "chrome://", "about:", "javascript:", "data:")):
        return ""
    if "://" not in url:
        if lowered.startswith(("localhost", "127.0.0.1")):
            url = f"http://{url}"
        elif "." in url.split("/", 1)[0]:
            url = f"https://{url}"
        else:
            return ""
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return ""
    return url


def _pick_col(norm_map: dict[str, str], *candidates: str) -> Optional[str]:
    for cand in candidates:
        if cand in norm_map:
            return norm_map[cand]
    return None


class ChromeCSVImporter:
    """Imports Google Password Manager / Chrome / Bitwarden / Firefox CSVs into a VaultBackend."""

    @staticmethod
    def import_csv_text(
        csv_text: str,
        vault: VaultBackend,
        *,
        update_existing: bool = False,
    ) -> ImportSummary:
        cleaned_text = csv_text.lstrip("\ufeff")
        existing_by_key: dict[tuple[str, str], str] = {}
        for entry in vault.iter_trusted_entries():
            for domain in entry.allowed_domains or derive_domains_from_urls(entry.login_url):
                existing_by_key[(domain.lower(), entry.username.lower())] = entry.handle

        imported: list[BlindCredentialView] = []
        imported_count = 0
        updated_count = 0
        skipped_duplicates = 0
        skipped_invalid = 0

        reader = csv.DictReader(io.StringIO(cleaned_text))
        if not reader.fieldnames:
            raise ValueError("CSV file is empty or missing headers.")
        norm_map = {col.strip().lower(): col for col in reader.fieldnames if col}

        url_col = _pick_col(norm_map, "url", "login_uri", "website", "origin", "hostname")
        user_col = _pick_col(norm_map, "username", "login_username", "user")
        pass_col = _pick_col(norm_map, "password", "login_password")
        name_col = _pick_col(norm_map, "name", "title", "site")
        note_col = _pick_col(norm_map, "note", "notes", "extra")

        if not url_col or not pass_col:
            raise ValueError("CSV must contain URL and password columns.")

        with vault.batch_write():
            for row in reader:
                raw_url = (row.get(url_col, "") or "").strip()
                username = (row.get(user_col, "") if user_col else "") or ""
                username = username.strip()
                password = (row.get(pass_col, "") or "")
                site_name = ((row.get(name_col, "") if name_col else "") or "").strip()
                notes: Optional[str] = ((row.get(note_col, "") if note_col else "") or "").strip()

                login_url = _normalize_import_url(raw_url)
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
                existing_handle = existing_by_key.get(dedup_key)
                if existing_handle is not None:
                    if not update_existing:
                        skipped_duplicates += 1
                        continue
                    existing_entry = vault.get_trusted_entry(existing_handle)
                    if existing_entry.current_password == password:
                        skipped_duplicates += 1
                        continue
                    vault.prepare_pending_password(existing_handle, password)
                    updated_view = vault.commit_rotation(existing_handle)
                    imported.append(updated_view)
                    updated_count += 1
                    continue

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
                existing_by_key[dedup_key] = view.handle
                imported.append(view)
                imported_count += 1

        return ImportSummary(
            imported_count=imported_count,
            updated_count=updated_count,
            skipped_duplicates=skipped_duplicates,
            skipped_invalid=skipped_invalid,
            shredded_source=False,
            blind_views=imported,
        )

    @classmethod
    def import_csv(
        cls,
        csv_path: str | pathlib.Path,
        vault: VaultBackend,
        *,
        shred_source: bool = False,
        update_existing: bool = False,
    ) -> ImportSummary:
        src = pathlib.Path(csv_path)
        csv_text = src.read_text(encoding="utf-8-sig")
        summary = cls.import_csv_text(csv_text, vault, update_existing=update_existing)
        if shred_source:
            secure_shred_file(src)
            summary.shredded_source = True
        return summary
