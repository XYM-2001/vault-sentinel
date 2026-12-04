"""Abstract VaultBackend contract separating trusted entries from blind views."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Iterator, Optional
from urllib.parse import urlparse

from ..models import BlindCredentialView, VaultEntry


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
        hygiene_issues: Optional[list[str]] = None,
        scanned_at: Optional[str] = None,
    ) -> BlindCredentialView:
        """Update compromise / hygiene status flags for an entry."""

    @abstractmethod
    def get_audit_key(self) -> bytes:
        """Return 32-byte key used for blind HMAC reuse fingerprinting."""

    @abstractmethod
    def lock(self) -> None:
        """Scrub key material and decrypted state from memory."""
