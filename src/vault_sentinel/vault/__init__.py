"""Pluggable encrypted vault backends and credential importers/exporters."""

from .adapters import BitwardenAdapter, KeePassXCAdapter
from .base import (
    CredentialNotFoundError,
    VaultBackend,
    VaultError,
    VaultLockedError,
    derive_domains_from_urls,
)
from .exporters import ChromeCSVExporter, ExportSummary
from .importers import ChromeCSVImporter, ImportSummary, secure_shred_file
from .local import LocalEncryptedVault

__all__ = [
    "BitwardenAdapter",
    "ChromeCSVExporter",
    "ChromeCSVImporter",
    "CredentialNotFoundError",
    "ExportSummary",
    "ImportSummary",
    "KeePassXCAdapter",
    "LocalEncryptedVault",
    "VaultBackend",
    "VaultError",
    "VaultLockedError",
    "derive_domains_from_urls",
    "secure_shred_file",
]
