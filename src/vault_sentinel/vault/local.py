"""Argon2id + AES-256-GCM local encrypted vault implementation."""

from __future__ import annotations

import contextlib
import json
import os
import pathlib
import secrets
import threading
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
from ..models import (
    ArchivedPassword,
    BlindCredentialView,
    BlindIdentityProfile,
    IdentityProfile,
    IdentityState,
    VaultEntry,
    utc_now_iso,
)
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
_UNSET: Any = object()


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
        identity_state: Optional[IdentityState] = None,
        firewall: Optional[RedactionFirewall] = None,
        master_passphrase_hint: Optional[str] = None,
    ) -> None:
        self.path = path
        self._lock = threading.RLock()
        self._key: Optional[bytearray] = key
        self._salt = salt
        self._kdf_params = kdf_params
        self._audit_key = audit_key
        self._entries: dict[str, VaultEntry] = entries
        self._identity: IdentityState = identity_state or IdentityState()
        self._firewall = firewall
        self._locked = False
        self._batch_depth = 0
        self._batch_dirty = False
        self._master_passphrase_hint: Optional[str] = master_passphrase_hint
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
            identity_state=IdentityState(),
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
        raw_identity = payload.get("identity")
        identity_state = (
            IdentityState.model_validate(raw_identity)
            if isinstance(raw_identity, dict)
            else IdentityState()
        )
        return cls(
            vault_path,
            key=bytearray(raw_key),
            salt=salt,
            kdf_params=kdf_params,
            audit_key=audit_key,
            entries=entries,
            identity_state=identity_state,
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

    def _collect_active_secrets(self) -> set[str]:
        active: set[str] = set()
        if self._master_passphrase_hint:
            active.add(self._master_passphrase_hint)
        for entry in self._entries.values():
            for cand in (entry.current_password, entry.pending_password, entry.username):
                if cand:
                    active.add(cand)
            for archived in entry.password_history:
                if archived.password:
                    active.add(archived.password)
            for abandoned in entry.abandoned_candidates:
                if abandoned.password:
                    active.add(abandoned.password)
        if self._identity.profile is not None:
            for pii_val in self._identity.profile.iter_sensitive_values():
                active.add(pii_val)
        return active

    def _reconcile_firewall_secrets(self) -> None:
        if self._firewall is None:
            return
        still_used = self._collect_active_secrets()
        stale = self._registered_secrets - still_used
        for secret in stale:
            self._firewall.unregister(secret)
            self._registered_secrets.discard(secret)

    def _register_entry_secrets(self, entry: VaultEntry) -> None:
        self._register_secret(entry.current_password)
        self._register_secret(entry.pending_password)
        self._register_secret(entry.username)
        for archived in entry.password_history:
            self._register_secret(archived.password)
        for abandoned in entry.abandoned_candidates:
            self._register_secret(abandoned.password)

    def _register_identity_secrets(self) -> None:
        if self._identity.profile is not None:
            for pii_val in self._identity.profile.iter_sensitive_values():
                self._register_secret(pii_val)

    def _register_all_entries(self) -> None:
        for entry in self._entries.values():
            self._register_entry_secrets(entry)
        self._register_identity_secrets()

    def attach_firewall(self, firewall: RedactionFirewall) -> None:
        with self._lock:
            self._firewall = firewall
            if self._master_passphrase_hint:
                self._register_secret(self._master_passphrase_hint)
            for secret in list(self._registered_secrets):
                firewall.register(secret)
            self._register_all_entries()

    @contextlib.contextmanager
    def batch_write(self) -> Iterator[None]:
        """Defer disk writes across multiple vault updates and flush once atomically."""
        with self._lock:
            self._require_unlocked()
            self._batch_depth += 1
        try:
            yield
        finally:
            with self._lock:
                self._batch_depth = max(0, self._batch_depth - 1)
                should_flush = self._batch_depth == 0 and self._batch_dirty and not self._locked
                if should_flush:
                    self._batch_dirty = False
                    self._write_atomic_unlocked()

    def save(self) -> None:
        with self._lock:
            self._require_unlocked()
            if self._batch_depth > 0:
                self._batch_dirty = True
                return
            self._write_atomic_unlocked()

    def _write_atomic_unlocked(self) -> None:
        key_buf = self._require_unlocked()
        payload: dict[str, Any] = {
            "version": VAULT_VERSION,
            "audit_key": b64u_encode(self._audit_key),
            "entries": {h: e.model_dump() for h, e in self._entries.items()},
            "identity": self._identity.model_dump(),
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
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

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
        with self._lock:
            self._require_unlocked()
            return [entry.to_blind_view() for entry in self._entries.values()]

    def get_blind_view(self, handle: str) -> BlindCredentialView:
        with self._lock:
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
        with self._lock:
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

    def update_entry(
        self,
        handle: str,
        *,
        site_name: Optional[str] = None,
        login_url: Optional[str] = None,
        change_password_url: Any = _UNSET,
        allowed_domains: Optional[list[str]] = None,
        notes_redacted: Optional[str] = None,
    ) -> BlindCredentialView:
        with self._lock:
            entry = self._get_entry(handle)
            login_changed = False
            change_url_changed = False

            if site_name is not None:
                cleaned_site = site_name.strip()
                if not cleaned_site:
                    raise VaultError("site_name cannot be empty.")
                entry.site_name = cleaned_site

            if login_url is not None:
                cleaned_login = login_url.strip()
                if not cleaned_login:
                    raise VaultError("login_url cannot be empty.")
                if cleaned_login != entry.login_url:
                    entry.login_url = cleaned_login
                    login_changed = True

            if change_password_url is not _UNSET:
                cleaned_change = (
                    change_password_url.strip() if isinstance(change_password_url, str) else None
                )
                normalized_change = cleaned_change or None
                if normalized_change != entry.change_password_url:
                    entry.change_password_url = normalized_change
                    change_url_changed = True

            if allowed_domains is not None:
                entry.allowed_domains = [
                    d.lower().strip(".") for d in allowed_domains if d and d.strip()
                ]
            elif login_changed:
                entry.allowed_domains = derive_domains_from_urls(
                    entry.login_url, entry.change_password_url
                )
            elif change_url_changed and entry.change_password_url:
                for dom in derive_domains_from_urls(entry.change_password_url):
                    if dom not in entry.allowed_domains:
                        entry.allowed_domains.append(dom)

            if notes_redacted is not None:
                entry.notes_redacted = notes_redacted[:500]

            entry.updated_at = utc_now_iso()
            self.save()
            return entry.to_blind_view()

    def delete_entry(self, handle: str) -> BlindCredentialView:
        with self._lock:
            entry = self._get_entry(handle)
            view = entry.to_blind_view()
            del self._entries[handle]
            self.save()
            self._reconcile_firewall_secrets()
            return view

    def change_master_passphrase(
        self,
        new_passphrase: str,
        *,
        kdf_params: Optional[KdfParams] = None,
    ) -> None:
        with self._lock:
            old_key = self._require_unlocked()
            if not new_passphrase:
                raise VaultAuthError("New master passphrase must not be empty.")
            target_kdf = kdf_params or self._kdf_params
            new_salt = os.urandom(16)
            raw_new_key = derive_key(new_passphrase, new_salt, target_kdf)

            old_hint = self._master_passphrase_hint
            self._key = bytearray(raw_new_key)
            self._salt = new_salt
            self._kdf_params = target_kdf
            self._master_passphrase_hint = new_passphrase
            self._register_secret(new_passphrase)

            try:
                self._write_atomic_unlocked()
            except Exception:
                # Roll back key state cleanly if persistence fails
                zero_bytearray(self._key)
                self._key = old_key
                self._master_passphrase_hint = old_hint
                self._reconcile_firewall_secrets()
                raise

            zero_bytearray(old_key)
            self._batch_dirty = False
            self._reconcile_firewall_secrets()

    def get_trusted_entry(self, handle: str) -> VaultEntry:
        with self._lock:
            return self._get_entry(handle).model_copy(deep=True)

    def iter_trusted_entries(self) -> Iterator[VaultEntry]:
        with self._lock:
            self._require_unlocked()
            snapshots = [entry.model_copy(deep=True) for entry in self._entries.values()]
        for entry in snapshots:
            yield entry

    def prepare_pending_password(self, handle: str, new_password: str) -> None:
        with self._lock:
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
        with self._lock:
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
        with self._lock:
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
        remove_alert_source: Optional[str] = None,
        hygiene_issues: Optional[list[str]] = None,
        scanned_at: Optional[str] = None,
    ) -> BlindCredentialView:
        with self._lock:
            entry = self._get_entry(handle)
            if compromised is not None:
                entry.compromised = compromised
            if breach_count is not None:
                entry.breach_count = breach_count
            if remove_alert_source and remove_alert_source in entry.alert_sources:
                entry.alert_sources = [s for s in entry.alert_sources if s != remove_alert_source]
            if alert_source and alert_source not in entry.alert_sources:
                entry.alert_sources.append(alert_source)
            if hygiene_issues is not None:
                entry.hygiene_issues = list(hygiene_issues)
            entry.last_scanned_at = scanned_at or utc_now_iso()
            entry.updated_at = utc_now_iso()
            self.save()
            return entry.to_blind_view()

    def get_audit_key(self) -> bytes:
        with self._lock:
            self._require_unlocked()
            return self._audit_key

    def get_identity_state(self) -> IdentityState:
        with self._lock:
            self._require_unlocked()
            return self._identity.model_copy(deep=True)

    def save_identity_state(self, state: IdentityState) -> None:
        with self._lock:
            self._require_unlocked()
            self._identity = state.model_copy(deep=True)
            self._register_identity_secrets()
            self._reconcile_firewall_secrets()
            self.save()

    def set_identity_profile(self, profile: IdentityProfile) -> BlindIdentityProfile:
        with self._lock:
            self._require_unlocked()
            updated = profile.model_copy(deep=True)
            updated.updated_at = utc_now_iso()
            self._identity.profile = updated
            self._register_identity_secrets()
            self._reconcile_firewall_secrets()
            self.save()
            return updated.to_blind_view()

    def lock(self) -> None:
        with self._lock:
            if self._locked:
                return
            zero_bytearray(self._key)
            self._key = None
            self._master_passphrase_hint = None
            if self._firewall is not None:
                for secret in list(self._registered_secrets):
                    self._firewall.unregister(secret)
            self._registered_secrets.clear()
            self._entries.clear()
            self._identity = IdentityState()
            self._audit_key = b""
            self._batch_depth = 0
            self._batch_dirty = False
            self._locked = True
