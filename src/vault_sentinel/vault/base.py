"""Abstract VaultBackend contract separating trusted entries from blind views."""

from __future__ import annotations

from abc import ABC, abstractmethod
from contextlib import nullcontext
from typing import ContextManager, Iterator, Optional
from urllib.parse import urlparse

from ..models import (
    BlindCredentialView,
    BlindIdentityProfile,
    IdentityProfile,
    IdentityState,
    VaultEntry,
)


class VaultError(Exception):
    """Base error for vault operations."""


class CredentialNotFoundError(VaultError):
    """Raised when an opaque credential handle does not exist in the vault."""


class VaultLockedError(VaultError):
    """Raised when attempting to access a locked vault."""


def derive_domains_from_urls(*urls: str | None) -> list[str]:
    """Extract normalized, deduplicated hostnames from URLs."""
    domains: list[str] = []
    for raw in urls:
        if not raw:
            continue
        parsed = urlparse(raw)
        host = (parsed.hostname or "").lower().strip(".")
        if host and host not in domains:
            domains.append(host)
    return domains


class VaultBackend(ABC):
    """Abstract vault interface enforcing the blind-LLM credential boundary."""

    def batch_write(self) -> ContextManager[None]:
        """Defer persistence until the outermost batch completes, when supported."""
        return nullcontext()

    @abstractmethod
    def list_blind_views(self) -> list[BlindCredentialView]:
        """Return safe metadata projections (never plaintext secrets)."""

    @abstractmethod
    def get_blind_view(self, handle: str) -> BlindCredentialView:
        """Return safe metadata for a single opaque handle."""

    @abstractmethod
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
        """Store a new credential and return only its blind view."""

    def update_entry(
        self,
        handle: str,
        *,
        site_name: Optional[str] = None,
        login_url: Optional[str] = None,
        change_password_url: Optional[str] = None,
        allowed_domains: Optional[list[str]] = None,
        notes_redacted: Optional[str] = None,
    ) -> BlindCredentialView:
        """Update non-secret metadata for an existing credential."""
        del handle, site_name, login_url, change_password_url, allowed_domains, notes_redacted
        raise NotImplementedError("Backend does not support updating entry metadata.")

    def delete_entry(self, handle: str) -> BlindCredentialView:
        """Delete an entry from the vault and return its final blind view."""
        del handle
        raise NotImplementedError("Backend does not support deleting entries.")

    @abstractmethod
    def get_trusted_entry(self, handle: str) -> VaultEntry:
        """TRUSTED ZONE ONLY: return full VaultEntry including plaintext secret."""

    @abstractmethod
    def iter_trusted_entries(self) -> Iterator[VaultEntry]:
        """TRUSTED ZONE ONLY: iterate all full VaultEntry objects."""

    @abstractmethod
    def prepare_pending_password(self, handle: str, new_password: str) -> None:
        """Stage a newly generated candidate password in the pending slot."""

    @abstractmethod
    def commit_rotation(self, handle: str) -> BlindCredentialView:
        """Promote pending_password to current_password and archive old password."""

    @abstractmethod
    def abort_rotation(self, handle: str, reason: str = "aborted") -> BlindCredentialView:
        """Move pending_password to abandoned_candidates without altering current_password."""

    @abstractmethod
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
        """Update compromise / hygiene status flags for an entry."""

    @abstractmethod
    def get_audit_key(self) -> bytes:
        """Return 32-byte key used for blind HMAC reuse fingerprinting."""

    def get_identity_state(self) -> "IdentityState":
        """TRUSTED ZONE ONLY: return the persisted IdentityState (defaults to empty)."""
        from ..models import IdentityState

        return IdentityState()

    def save_identity_state(self, state: "IdentityState") -> None:
        """Persist updated IdentityState inside the encrypted vault."""
        del state
        raise NotImplementedError("Backend does not support encrypted identity protection storage.")

    def get_trusted_identity_profile(self) -> Optional["IdentityProfile"]:
        """TRUSTED ZONE ONLY: return encrypted IdentityProfile with raw PII."""
        return self.get_identity_state().profile

    def get_blind_identity_profile(self) -> "BlindIdentityProfile":
        """Return safe masked identity profile projection (zero raw PII)."""
        from ..models import BlindIdentityProfile

        prof = self.get_trusted_identity_profile()
        return prof.to_blind_view() if prof is not None else BlindIdentityProfile()

    def set_identity_profile(self, profile: "IdentityProfile") -> "BlindIdentityProfile":
        """Encrypt and save IdentityProfile, returning only its masked blind view."""
        state = self.get_identity_state()
        state.profile = profile
        self.save_identity_state(state)
        return profile.to_blind_view()

    @abstractmethod
    def lock(self) -> None:
        """Scrub key material and decrypted state from memory."""
