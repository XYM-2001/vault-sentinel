"""Pluggable third-party password manager adapters (KeePassXC and Bitwarden CLI)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import pathlib
import subprocess
from typing import Any, Callable, Iterator, Optional

from ..models import ArchivedPassword, BlindCredentialView, VaultEntry, utc_now_iso
from ..redaction import RedactionFirewall
from .base import CredentialNotFoundError, VaultBackend, VaultError, derive_domains_from_urls


RunnerFn = Callable[..., subprocess.CompletedProcess[str]]


def _default_runner(
    cmd: list[str],
    *,
    input_text: Optional[str] = None,
    env: Optional[dict[str, str]] = None,
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(
        cmd,
        input=input_text,
        text=True,
        capture_output=True,
        check=False,
        env=merged_env,
    )


def _stable_handle(prefix: str, key: str) -> str:
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]
    return f"{prefix}_{digest}"


class KeePassXCAdapter(VaultBackend):
    """VaultBackend adapter delegating encrypted storage to keepassxc-cli."""

    def __init__(
        self,
        kdbx_path: str | pathlib.Path,
        master_passphrase: str,
        *,
        cli_bin: str = "keepassxc-cli",
        firewall: Optional[RedactionFirewall] = None,
        runner: RunnerFn = _default_runner,
    ) -> None:
        self.kdbx_path = str(kdbx_path)
        self._passphrase = master_passphrase
        self._cli_bin = cli_bin
        self._firewall = firewall
        self._runner = runner
        self._audit_key = os.urandom(32)
        self._meta: dict[str, dict[str, Any]] = {}
        self._pending: dict[str, str] = {}
        self._path_map: dict[str, str] = {}
        if firewall is not None:
            firewall.register(master_passphrase)

    def _exec(self, args: list[str], *, extra_stdin: str = "") -> str:
        stdin_payload = self._passphrase + "\n" + extra_stdin
        proc = self._runner([self._cli_bin, *args], input_text=stdin_payload)
        if proc.returncode != 0:
            raise VaultError(f"keepassxc-cli failed ({proc.returncode}): {proc.stderr.strip()}")
        return proc.stdout

    def _refresh_index(self) -> None:
        out = self._exec(["ls", "-R", "-f", self.kdbx_path])
        self._path_map.clear()
        for line in out.splitlines():
            item = line.strip()
            if not item or item.endswith("/"):
                continue
            handle = _stable_handle("kpx", item)
            self._path_map[handle] = item

    def _fetch_entry(self, handle: str, item_path: str) -> VaultEntry:
        out = self._exec(
            [
                "show",
                "-s",
                "-a",
                "Title",
                "-a",
                "URL",
                "-a",
                "UserName",
                "-a",
                "Password",
                self.kdbx_path,
                item_path,
            ]
        )
        lines = out.splitlines()
        title = lines[0] if len(lines) > 0 else item_path.rsplit("/", 1)[-1]
        url = lines[1] if len(lines) > 1 else ""
        username = lines[2] if len(lines) > 2 else ""
        password = lines[3] if len(lines) > 3 else ""
        if self._firewall is not None:
            self._firewall.register(password)
            self._firewall.register(username)
        meta = self._meta.get(handle, {})
        domains = derive_domains_from_urls(url)
        return VaultEntry(
            handle=handle,
            site_name=title or (domains[0] if domains else item_path),
            login_url=url,
            allowed_domains=domains,
            username=username,
            current_password=password,
            pending_password=self._pending.get(handle),
            compromised=bool(meta.get("compromised", False)),
            breach_count=int(meta.get("breach_count", 0)),
            alert_sources=list(meta.get("alert_sources", [])),
            hygiene_issues=list(meta.get("hygiene_issues", [])),
            last_rotated_at=meta.get("last_rotated_at"),
            last_scanned_at=meta.get("last_scanned_at"),
        )

    def list_blind_views(self) -> list[BlindCredentialView]:
        self._refresh_index()
        return [self._fetch_entry(h, p).to_blind_view() for h, p in self._path_map.items()]

    def get_blind_view(self, handle: str) -> BlindCredentialView:
        return self.get_trusted_entry(handle).to_blind_view()

    def add_entry(
        self,
        *,
        site_name: str,
        login_url: str,
        username: str,
        password: str,
        change_password_url: Optional[str] = None,
        allowed_domains: Optional[list[str]] = None,
        notes_redacted: str = "",
    ) -> BlindCredentialView:
        entry_path = f"/{site_name}"
        self._exec(
            ["add", "-u", username, "--url", login_url, "-p", self.kdbx_path, entry_path],
            extra_stdin=password + "\n",
        )
        if self._firewall is not None:
            self._firewall.register(password)
            self._firewall.register(username)
        handle = _stable_handle("kpx", entry_path)
        self._path_map[handle] = entry_path
        return self.get_blind_view(handle)

    def get_trusted_entry(self, handle: str) -> VaultEntry:
        if handle not in self._path_map:
            self._refresh_index()
        item_path = self._path_map.get(handle)
        if not item_path:
            raise CredentialNotFoundError(f"Unknown KeePassXC handle: {handle}")
        return self._fetch_entry(handle, item_path)

    def iter_trusted_entries(self) -> Iterator[VaultEntry]:
        self._refresh_index()
        for h, p in list(self._path_map.items()):
            yield self._fetch_entry(h, p)

    def prepare_pending_password(self, handle: str, new_password: str) -> None:
        if handle not in self._path_map:
            self._refresh_index()
        if handle not in self._path_map:
            raise CredentialNotFoundError(f"Unknown KeePassXC handle: {handle}")
        self._pending[handle] = new_password
        if self._firewall is not None:
            self._firewall.register(new_password)

    def commit_rotation(self, handle: str) -> BlindCredentialView:
        pending = self._pending.get(handle)
        if not pending:
            raise VaultError(f"No pending password staged for {handle}")
        item_path = self._path_map.get(handle)
        if not item_path:
            raise CredentialNotFoundError(f"Unknown KeePassXC handle: {handle}")
        self._exec(["edit", "-p", self.kdbx_path, item_path], extra_stdin=pending + "\n")
        del self._pending[handle]
        meta = self._meta.setdefault(handle, {})
        meta["compromised"] = False
        meta["breach_count"] = 0
        meta["alert_sources"] = []
        meta["hygiene_issues"] = []
        meta["last_rotated_at"] = utc_now_iso()
        return self.get_blind_view(handle)

    def abort_rotation(self, handle: str, reason: str = "aborted") -> BlindCredentialView:
        self._pending.pop(handle, None)
        return self.get_blind_view(handle)

    def update_scan_status(
        self,
        handle: str,
        *,
        compromised: Optional[bool] = None,
        breach_count: Optional[int] = None,
        alert_source: Optional[str] = None,
        remove_alert_source: Optional[str] = None,
        hygiene_issues: Optional[list[str]] = None,
        scanned_at: Optional[str] = None,
    ) -> BlindCredentialView:
        meta = self._meta.setdefault(handle, {})
        if compromised is not None:
            meta["compromised"] = compromised
        if breach_count is not None:
            meta["breach_count"] = breach_count
        if remove_alert_source:
            meta["alert_sources"] = [
                s for s in meta.get("alert_sources", []) if s != remove_alert_source
            ]
        if alert_source:
            sources = list(meta.get("alert_sources", []))
            if alert_source not in sources:
                sources.append(alert_source)
            meta["alert_sources"] = sources
        if hygiene_issues is not None:
            meta["hygiene_issues"] = list(hygiene_issues)
        meta["last_scanned_at"] = scanned_at or utc_now_iso()
        return self.get_blind_view(handle)

    def get_audit_key(self) -> bytes:
        return self._audit_key

    def lock(self) -> None:
        self._passphrase = ""
        self._pending.clear()
        self._path_map.clear()


class BitwardenAdapter(VaultBackend):
    """VaultBackend adapter delegating encrypted storage to Bitwarden CLI (`bw`)."""

    def __init__(
        self,
        session_token: str,
        *,
        cli_bin: str = "bw",
        firewall: Optional[RedactionFirewall] = None,
        runner: RunnerFn = _default_runner,
    ) -> None:
        self._session_token = session_token
        self._cli_bin = cli_bin
        self._firewall = firewall
        self._runner = runner
        self._audit_key = os.urandom(32)
        self._meta: dict[str, dict[str, Any]] = {}
        self._pending: dict[str, str] = {}
        self._items_by_handle: dict[str, dict[str, Any]] = {}
        if firewall is not None:
            firewall.register(session_token)

    def _exec(self, args: list[str], *, input_text: Optional[str] = None) -> str:
        proc = self._runner(
            [self._cli_bin, *args],
            input_text=input_text,
            env={"BW_SESSION": self._session_token},
        )
        if proc.returncode != 0:
            raise VaultError(f"bw CLI failed ({proc.returncode}): {proc.stderr.strip()}")
        return proc.stdout

    def _refresh_items(self) -> None:
        out = self._exec(["list", "items"])
        items = json.loads(out or "[]")
        self._items_by_handle.clear()
        for item in items:
            if item.get("type") != 1:
                continue
            item_id = str(item["id"])
            handle = _stable_handle("bw", item_id)
            self._items_by_handle[handle] = item

    def _item_to_entry(self, handle: str, item: dict[str, Any]) -> VaultEntry:
        login = item.get("login") or {}
        uris = [u.get("uri", "") for u in login.get("uris", []) if u.get("uri")]
        login_url = uris[0] if uris else ""
        username = str(login.get("username") or "")
        password = str(login.get("password") or "")
        if self._firewall is not None:
            self._firewall.register(password)
            self._firewall.register(username)
        domains = derive_domains_from_urls(*uris)
        meta = self._meta.get(handle, {})
        return VaultEntry(
            handle=handle,
            site_name=str(item.get("name") or (domains[0] if domains else handle)),
            login_url=login_url,
            allowed_domains=domains,
            username=username,
            current_password=password,
            pending_password=self._pending.get(handle),
            compromised=bool(meta.get("compromised", False)),
            breach_count=int(meta.get("breach_count", 0)),
            alert_sources=list(meta.get("alert_sources", [])),
            hygiene_issues=list(meta.get("hygiene_issues", [])),
            last_rotated_at=meta.get("last_rotated_at"),
            last_scanned_at=meta.get("last_scanned_at"),
        )

    def list_blind_views(self) -> list[BlindCredentialView]:
        self._refresh_items()
        return [
            self._item_to_entry(h, item).to_blind_view()
            for h, item in self._items_by_handle.items()
        ]

    def get_blind_view(self, handle: str) -> BlindCredentialView:
        return self.get_trusted_entry(handle).to_blind_view()

    def add_entry(
        self,
        *,
        site_name: str,
        login_url: str,
        username: str,
        password: str,
        change_password_url: Optional[str] = None,
        allowed_domains: Optional[list[str]] = None,
        notes_redacted: str = "",
    ) -> BlindCredentialView:
        payload = {
            "type": 1,
            "name": site_name,
            "notes": notes_redacted,
            "login": {
                "username": username,
                "password": password,
                "uris": [{"uri": login_url}],
            },
        }
        encoded = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
        out = self._exec(["create", "item"], input_text=encoded)
        created = json.loads(out)
        handle = _stable_handle("bw", str(created["id"]))
        self._items_by_handle[handle] = created
        return self._item_to_entry(handle, created).to_blind_view()

    def get_trusted_entry(self, handle: str) -> VaultEntry:
        if handle not in self._items_by_handle:
            self._refresh_items()
        item = self._items_by_handle.get(handle)
        if item is None:
            raise CredentialNotFoundError(f"Unknown Bitwarden handle: {handle}")
        return self._item_to_entry(handle, item)

    def iter_trusted_entries(self) -> Iterator[VaultEntry]:
        self._refresh_items()
        for h, item in list(self._items_by_handle.items()):
            yield self._item_to_entry(h, item)

    def prepare_pending_password(self, handle: str, new_password: str) -> None:
        if handle not in self._items_by_handle:
            self._refresh_items()
        if handle not in self._items_by_handle:
            raise CredentialNotFoundError(f"Unknown Bitwarden handle: {handle}")
        self._pending[handle] = new_password
        if self._firewall is not None:
            self._firewall.register(new_password)

    def commit_rotation(self, handle: str) -> BlindCredentialView:
        pending = self._pending.get(handle)
        if not pending:
            raise VaultError(f"No pending password staged for {handle}")
        item = self._items_by_handle.get(handle)
        if item is None:
            raise CredentialNotFoundError(f"Unknown Bitwarden handle: {handle}")
        updated = json.loads(json.dumps(item))
        updated.setdefault("login", {})["password"] = pending
        encoded = base64.b64encode(json.dumps(updated).encode("utf-8")).decode("ascii")
        self._exec(["edit", "item", str(updated["id"])], input_text=encoded)
        self._items_by_handle[handle] = updated
        del self._pending[handle]
        meta = self._meta.setdefault(handle, {})
        meta["compromised"] = False
        meta["breach_count"] = 0
        meta["alert_sources"] = []
        meta["hygiene_issues"] = []
        meta["last_rotated_at"] = utc_now_iso()
        return self._item_to_entry(handle, updated).to_blind_view()

    def abort_rotation(self, handle: str, reason: str = "aborted") -> BlindCredentialView:
        self._pending.pop(handle, None)
        return self.get_blind_view(handle)

    def update_scan_status(
        self,
        handle: str,
        *,
        compromised: Optional[bool] = None,
        breach_count: Optional[int] = None,
        alert_source: Optional[str] = None,
        remove_alert_source: Optional[str] = None,
        hygiene_issues: Optional[list[str]] = None,
        scanned_at: Optional[str] = None,
    ) -> BlindCredentialView:
        meta = self._meta.setdefault(handle, {})
        if compromised is not None:
            meta["compromised"] = compromised
        if breach_count is not None:
            meta["breach_count"] = breach_count
        if remove_alert_source:
            meta["alert_sources"] = [
                s for s in meta.get("alert_sources", []) if s != remove_alert_source
            ]
        if alert_source:
            sources = list(meta.get("alert_sources", []))
            if alert_source not in sources:
                sources.append(alert_source)
            meta["alert_sources"] = sources
        if hygiene_issues is not None:
            meta["hygiene_issues"] = list(hygiene_issues)
        meta["last_scanned_at"] = scanned_at or utc_now_iso()
        return self.get_blind_view(handle)

    def get_audit_key(self) -> bytes:
        return self._audit_key

    def lock(self) -> None:
        self._session_token = ""
        self._pending.clear()
        self._items_by_handle.clear()
