"""Pluggable encrypted vault backends and credential importers."""

from .adapters import BitwardenAdapter, KeePassXCAdapter
from .base import (
    CredentialNotFoundError,
    VaultBackend,
    VaultError,
    VaultLockedError,
    derive_domains_from_urls,
)
from .importers import ChromeCSVImporter, ImportSummary
from .local import LocalEncryptedVault

__all__ = [
    "BitwardenAdapter",
    "ChromeCSVImporter",
    "CredentialNotFoundError",
    "ImportSummary",
    "KeePassXCAdapter",
    "LocalEncryptedVault",
    "VaultBackend",
    "VaultError",
    "VaultLockedError",
    "derive_domains_from_urls",
]
