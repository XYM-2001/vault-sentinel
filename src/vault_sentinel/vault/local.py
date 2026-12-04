"""Argon2id + AES-256-GCM local encrypted vault implementation."""

from __future__ import annotations

import json
import os
import pathlib
import secrets
from typing import Any, Iterator, Optional

from ..crypto import (
    DEFAULT_KDF,
    KdfParams,
    VaultAuthError,
    b64u_decode,
    b64u_encode,
    decrypt_envelope,
    derive_key,
    encrypt_envelope,
    zero_bytearray,
)
from ..models import ArchivedPassword, BlindCredentialView, VaultEntry, utc_now_iso
from ..redaction import RedactionFirewall
from .base import (
    CredentialNotFoundError,
    VaultBackend,
    VaultError,
    VaultLockedError,
    derive_domains_from_urls,
)


VAULT_AAD = b"vault-sentinel:v1"
VAULT_VERSION = 1


class LocalEncryptedVault(VaultBackend):
    """Local JSON-envelope encrypted vault protected by Argon2id + AES-256-GCM."""

    def __init__(
        self,
        path: pathlib.Path,
        *,
        key: bytearray,
        salt: bytes,
        kdf_params: KdfParams,
        audit_key: bytes,
        entries: dict[str, VaultEntry],
        firewall: Optional[RedactionFirewall] = None,
        master_passphrase_hint: Optional[str] = None,
    ) -> None:
        self.path = path
        self._key: Optional[bytearray] = key
        self._salt = salt
        self._kdf_params = kdf_params
        self._audit_key = audit_key
        self._entries: dict[str, VaultEntry] = entries
        self._firewall = firewall
        self._locked = False
        self._registered_secrets: set[str] = set()
        if master_passphrase_hint:
            self._register_secret(master_passphrase_hint)
        self._register_all_entries()

    @classmethod
    def create(
        cls,
        path: str | pathlib.Path,
        passphrase: str,
        *,
        kdf_params: KdfParams = DEFAULT_KDF,
        firewall: Optional[RedactionFirewall] = None,
        overwrite: bool = False,
    ) -> "LocalEncryptedVault":
        vault_path = pathlib.Path(path)
        if vault_path.exists() and not overwrite:
            raise VaultError(f"Vault already exists at {vault_path}")
        vault_path.parent.mkdir(parents=True, exist_ok=True)
        salt = os.urandom(16)
        raw_key = derive_key(passphrase, salt, kdf_params)
        audit_key = os.urandom(32)
        vault = cls(
            vault_path,
            key=bytearray(raw_key),
            salt=salt,
            kdf_params=kdf_params,
            audit_key=audit_key,
            entries={},
            firewall=firewall,
            master_passphrase_hint=passphrase,
        )
        vault.save()
        return vault

    @classmethod
    def open(
        cls,
        path: str | pathlib.Path,
        passphrase: str,
        *,
        firewall: Optional[RedactionFirewall] = None,
    ) -> "LocalEncryptedVault":
        vault_path = pathlib.Path(path)
        if not vault_path.exists():
            raise VaultError(f"Vault file not found: {vault_path}")
        os.chmod(vault_path, 0o600)
        try:
            outer = json.loads(vault_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise VaultAuthError("Malformed encrypted vault file.") from exc

        if outer.get("version") != VAULT_VERSION or outer.get("kdf") != "argon2id":
            raise VaultAuthError("Unsupported vault format or KDF.")

        salt = b64u_decode(str(outer["salt"]))
        kdf_params = KdfParams.from_dict(outer["kdf_params"])
        raw_key = derive_key(passphrase, salt, kdf_params)
        plaintext = decrypt_envelope(outer["envelope"], raw_key, VAULT_AAD)

        try:
            payload = json.loads(plaintext.decode("utf-8"))
        except Exception as exc:
            raise VaultAuthError("Corrupted vault inner payload.") from exc

        audit_key = b64u_decode(str(payload["audit_key"]))
        raw_entries = payload.get("entries", {})
        entries = {
            handle: VaultEntry.model_validate(entry_data)
            for handle, entry_data in raw_entries.items()
        }
        return cls(
            vault_path,
            key=bytearray(raw_key),
            salt=salt,
            kdf_params=kdf_params,
            audit_key=audit_key,
            entries=entries,
            firewall=firewall,
            master_passphrase_hint=passphrase,
        )

    def _require_unlocked(self) -> bytearray:
        if self._locked or self._key is None:
            raise VaultLockedError("Vault is locked.")
        return self._key

    def _register_secret(self, secret: Optional[str]) -> None:
        if secret and self._firewall is not None:
            self._firewall.register(secret)
            self._registered_secrets.add(secret)

    def _register_entry_secrets(self, entry: VaultEntry) -> None:
        self._register_secret(entry.current_password)
        self._register_secret(entry.pending_password)
        self._register_secret(entry.username)
        for archived in entry.password_history:
            self._register_secret(archived.password)
        for abandoned in entry.abandoned_candidates:
            self._register_secret(abandoned.password)

    def _register_all_entries(self) -> None:
        for entry in self._entries.values():
            self._register_entry_secrets(entry)

    def attach_firewall(self, firewall: RedactionFirewall) -> None:
        self._firewall = firewall
        for secret in list(self._registered_secrets):
            firewall.register(secret)
        self._register_all_entries()

    def save(self) -> None:
        key_buf = self._require_unlocked()
        payload = {
            "version": VAULT_VERSION,
            "audit_key": b64u_encode(self._audit_key),
            "entries": {h: e.model_dump() for h, e in self._entries.items()},
        }
        plaintext = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        envelope = encrypt_envelope(plaintext, bytes(key_buf), VAULT_AAD)
        outer = {
            "version": VAULT_VERSION,
            "kdf": "argon2id",
            "kdf_params": self._kdf_params.to_dict(),
            "salt": b64u_encode(self._salt),
            "envelope": envelope,
        }
        serialized = (json.dumps(outer, indent=2, ensure_ascii=True) + "\n").encode("utf-8")

        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.path.with_name(f".{self.path.name}.{secrets.token_hex(6)}.tmp")
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            view = memoryview(serialized)
            written = 0
            while written < len(serialized):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, self.path)
        os.chmod(self.path, 0o600)

    def _get_entry(self, handle: str) -> VaultEntry:
        self._require_unlocked()
        entry = self._entries.get(handle)
        if entry is None:
            raise CredentialNotFoundError(f"Unknown credential handle: {handle}")
        return entry

    def _new_handle(self) -> str:
        while True:
            cand = f"cred_{secrets.token_hex(6)}"
            if cand not in self._entries:
                return cand

    def list_blind_views(self) -> list[BlindCredentialView]:
        self._require_unlocked()
        return [entry.to_blind_view() for entry in self._entries.values()]

    def get_blind_view(self, handle: str) -> BlindCredentialView:
        return self._get_entry(handle).to_blind_view()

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
        self._require_unlocked()
        domains = (
            [d.lower().strip(".") for d in allowed_domains if d.strip()]
            if allowed_domains
            else derive_domains_from_urls(login_url, change_password_url)
        )
        handle = self._new_handle()
        now = utc_now_iso()
        entry = VaultEntry(
            handle=handle,
            site_name=site_name,
            login_url=login_url,
            change_password_url=change_password_url,
            allowed_domains=domains,
            username=username,
            current_password=password,
            created_at=now,
            updated_at=now,
            notes_redacted=notes_redacted,
        )
        self._entries[handle] = entry
        self._register_entry_secrets(entry)
        self.save()
        return entry.to_blind_view()

    def get_trusted_entry(self, handle: str) -> VaultEntry:
        return self._get_entry(handle).model_copy(deep=True)

    def iter_trusted_entries(self) -> Iterator[VaultEntry]:
        self._require_unlocked()
        for entry in list(self._entries.values()):
            yield entry.model_copy(deep=True)

    def prepare_pending_password(self, handle: str, new_password: str) -> None:
        entry = self._get_entry(handle)
        if entry.pending_password:
            entry.abandoned_candidates.append(
                ArchivedPassword(
                    password=entry.pending_password,
                    created_at=entry.updated_at,
                    reason="superseded_pending",
                )
            )
        entry.pending_password = new_password
        entry.updated_at = utc_now_iso()
        self._register_entry_secrets(entry)
        self.save()

    def commit_rotation(self, handle: str) -> BlindCredentialView:
        entry = self._get_entry(handle)
        if not entry.pending_password:
            raise VaultError(f"No pending rotation password staged for {handle}")

        now = utc_now_iso()
        entry.password_history.append(
            ArchivedPassword(
                password=entry.current_password,
                created_at=entry.last_rotated_at or entry.created_at,
                archived_at=now,
                reason="rotated",
            )
        )
        entry.current_password = entry.pending_password
        entry.pending_password = None
        entry.compromised = False
        entry.breach_count = 0
        entry.alert_sources = []
        entry.hygiene_issues = []
        entry.last_rotated_at = now
        entry.updated_at = now
        self._register_entry_secrets(entry)
        self.save()
        return entry.to_blind_view()

    def abort_rotation(self, handle: str, reason: str = "aborted") -> BlindCredentialView:
        entry = self._get_entry(handle)
        if entry.pending_password:
            entry.abandoned_candidates.append(
                ArchivedPassword(
                    password=entry.pending_password,
                    created_at=entry.updated_at,
                    reason=reason,
                )
            )
            entry.pending_password = None
            entry.updated_at = utc_now_iso()
            self.save()
        return entry.to_blind_view()

    def update_scan_status(
        self,
        handle: str,
        *,
        compromised: Optional[bool] = None,
        breach_count: Optional[int] = None,
        alert_source: Optional[str] = None,
        hygiene_issues: Optional[list[str]] = None,
        scanned_at: Optional[str] = None,
    ) -> BlindCredentialView:
        entry = self._get_entry(handle)
        if compromised is not None:
            entry.compromised = compromised
        if breach_count is not None:
            entry.breach_count = breach_count
        if alert_source and alert_source not in entry.alert_sources:
            entry.alert_sources.append(alert_source)
        if hygiene_issues is not None:
            entry.hygiene_issues = list(hygiene_issues)
        entry.last_scanned_at = scanned_at or utc_now_iso()
        entry.updated_at = utc_now_iso()
        self.save()
        return entry.to_blind_view()

    def get_audit_key(self) -> bytes:
        self._require_unlocked()
        return self._audit_key

    def lock(self) -> None:
        if self._locked:
            return
        zero_bytearray(self._key)
        self._key = None
        if self._firewall is not None:
            for secret in self._registered_secrets:
                self._firewall.unregister(secret)
        self._registered_secrets.clear()
        self._entries.clear()
        self._audit_key = b""
        self._locked = True
