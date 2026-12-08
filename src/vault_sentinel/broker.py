"""Trusted SecretBroker enforcing domain pinning, redaction, and two-phase rotation."""

from __future__ import annotations

from typing import Any, Literal, Optional
from urllib.parse import urlparse

from .audit import TamperEvidentAuditLog
from .crypto import generate_secure_password
from .detectors.hibp import HIBPKAnonymityDetector
from .models import BlindCredentialView, PasswordPolicy
from .redaction import RedactionFirewall
from .vault.base import VaultBackend, VaultError


class DomainPinningError(VaultError):
    """Raised when a browser URL violates credential allowed_domains or HTTPS policy."""


_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def is_url_allowed(
    url: str,
    allowed_domains: list[str],
    *,
    allow_localhost: bool = True,
) -> bool:
    """Validate scheme and strict exact/subdomain host pinning."""
    if not url or not allowed_domains:
        return False
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower().strip(".")
    if not host:
        return False

    if scheme == "https":
        pass
    elif scheme == "http" and allow_localhost and host in _LOOPBACK_HOSTS:
        pass
    else:
        return False

    for raw_domain in allowed_domains:
        domain = raw_domain.lower().strip(".")
        if not domain:
            continue
        if host == domain:
            return True
        if domain not in _LOOPBACK_HOSTS and host.endswith("." + domain):
            return True
    return False


class SecretBroker:
    """Gatekeeper between the encrypted vault and any untrusted LLM/browser/UI surface."""

    def __init__(
        self,
        vault: VaultBackend,
        firewall: RedactionFirewall,
        audit_log: TamperEvidentAuditLog,
        *,
        hibp: Optional[HIBPKAnonymityDetector] = None,
        allow_localhost: bool = True,
    ) -> None:
        self.vault = vault
        self.firewall = firewall
        self.audit_log = audit_log
        self.hibp = hibp
        self.allow_localhost = allow_localhost

        def _on_redaction(count: int, context: str) -> None:
            self.audit_log.log_event(
                "security.redaction_triggered",
                details={"count": count, "context": context},
            )

        self.firewall.set_callback(_on_redaction)
        if hasattr(self.vault, "attach_firewall"):
            getattr(self.vault, "attach_firewall")(self.firewall)
        self.sync_firewall()

    def sync_firewall(self) -> None:
        """Ensure every secret and identity PII variant in the vault is registered in RedactionFirewall."""
        for entry in self.vault.iter_trusted_entries():
            self.firewall.register(entry.username)
            self.firewall.register(entry.current_password)
            self.firewall.register(entry.pending_password)
            for arch in entry.password_history:
                self.firewall.register(arch.password)
            for ab in entry.abandoned_candidates:
                self.firewall.register(ab.password)
        profile = self.vault.get_trusted_identity_profile()
        if profile is not None:
            for pii_val in profile.iter_sensitive_values():
                self.firewall.register(pii_val)

    def sanitize_for_llm(self, payload: Any, *, context: str = "llm_boundary") -> Any:
        """Scrub all registered secrets from any payload crossing to LLM, logs, or UI."""
        return self.firewall.scrub_obj(payload, context=context, emit_callback=True)

    def get_blind_identity_profile(self) -> Any:
        """Return scrubbed masked identity profile metadata (zero raw PII)."""
        from .models import BlindIdentityProfile

        view = self.vault.get_blind_identity_profile()
        return BlindIdentityProfile.model_validate(
            self.sanitize_for_llm(view.model_dump(), context="broker.identity_profile")
        )

    def list_credentials(self) -> list[BlindCredentialView]:
        views = self.vault.list_blind_views()
        return [BlindCredentialView.model_validate(self.sanitize_for_llm(v.model_dump())) for v in views]

    def get_credential_view(self, handle: str) -> BlindCredentialView:
        view = self.vault.get_blind_view(handle)
        return BlindCredentialView.model_validate(self.sanitize_for_llm(view.model_dump()))

    def assert_url_allowed(self, handle: str, url: str) -> None:
        view = self.vault.get_blind_view(handle)
        if not is_url_allowed(url, view.allowed_domains, allow_localhost=self.allow_localhost):
            host = urlparse(url).hostname or ""
            self.audit_log.log_event(
                "security.domain_pinning_blocked",
                handle=handle,
                details={"blocked_host": host, "allowed_domains": view.allowed_domains},
            )
            hint = ""
            if host:
                hint = (
                    f" If '{host}' is a legitimate sibling domain for this account, add it via "
                    f"'vault-sentinel edit {handle} --allowed-domain {host}' or use assisted system-browser rotation."
                )
            raise DomainPinningError(
                f"URL '{url}' is outside pinned domains {view.allowed_domains} for {handle}.{hint}"
            )

    def prepare_rotation(
        self,
        handle: str,
        policy: Optional[PasswordPolicy] = None,
        *,
        verify_hibp: bool = False,
    ) -> dict[str, Any]:
        pol = policy or PasswordPolicy()
        entry = self.vault.get_trusted_entry(handle)
        forbidden = {entry.current_password}
        if entry.pending_password:
            forbidden.add(entry.pending_password)
        forbidden.update(a.password for a in entry.password_history)
        forbidden.update(a.password for a in entry.abandoned_candidates)

        new_password = ""
        hibp_checked = False
        for _ in range(8):
            candidate = generate_secure_password(
                length=pol.length,
                include_symbols=pol.include_symbols,
                exclude_ambiguous=pol.exclude_ambiguous,
                allowed_symbols=pol.allowed_symbols,
            )
            if candidate in forbidden:
                continue
            if verify_hibp and self.hibp is not None:
                hibp_checked = True
                if self.hibp.is_password_pwned(candidate) > 0:
                    continue
            new_password = candidate
            break

        if not new_password:
            raise VaultError("Failed to generate a clean candidate password satisfying policy.")

        self.firewall.register(new_password)
        self.vault.prepare_pending_password(handle, new_password)
        self.audit_log.log_event(
            "rotation.prepared",
            handle=handle,
            details={
                "length": len(new_password),
                "include_symbols": pol.include_symbols,
                "hibp_verified": hibp_checked,
            },
        )
        return {
            "handle": handle,
            "pending_ready": True,
            "length": len(new_password),
            "include_symbols": pol.include_symbols,
            "hibp_verified": hibp_checked,
        }

    def regenerate_candidate(
        self,
        handle: str,
        policy: PasswordPolicy,
        *,
        reason: str = "site_policy_adaptation",
        verify_hibp: bool = False,
    ) -> dict[str, Any]:
        """Regenerate pending_password with adapted site constraints without exposing plaintext."""
        meta = self.prepare_rotation(handle, policy, verify_hibp=verify_hibp)
        safe_reason = str(self.sanitize_for_llm(reason, context="broker.regenerate_reason"))[:120]
        self.audit_log.log_event(
            "rotation.candidate_regenerated",
            handle=handle,
            details={
                "reason": safe_reason,
                "length": meta["length"],
                "include_symbols": policy.include_symbols,
                "restricted_symbols": bool(policy.allowed_symbols),
            },
        )
        return {
            **meta,
            "regenerated": True,
            "reason": safe_reason,
        }

    def resolve_secret_for_browser(
        self,
        handle: str,
        slot: Literal["username", "current_password", "pending_password"],
        current_url: str,
    ) -> str:
        """TRUSTED BROWSER INJECTION ONLY: enforces domain pinning before returning secret."""
        entry = self.vault.get_trusted_entry(handle)
        if not is_url_allowed(
            current_url,
            entry.allowed_domains,
            allow_localhost=self.allow_localhost,
        ):
            host = urlparse(current_url).hostname or ""
            self.audit_log.log_event(
                "security.domain_pinning_blocked",
                handle=handle,
                details={
                    "slot": slot,
                    "blocked_host": host,
                    "allowed_domains": entry.allowed_domains,
                },
            )
            raise DomainPinningError(
                f"Refused to release '{slot}' to unpinned URL '{current_url}'."
            )

        if slot == "username":
            secret_value = entry.username
        elif slot == "current_password":
            secret_value = entry.current_password
        elif slot == "pending_password":
            if not entry.pending_password:
                raise VaultError(f"No pending_password staged for handle {handle}.")
            secret_value = entry.pending_password
        else:
            raise ValueError(f"Unsupported secret slot: {slot}")

        self.firewall.register(secret_value)
        return secret_value

    def commit_rotation(self, handle: str) -> BlindCredentialView:
        view = self.vault.commit_rotation(handle)
        self.audit_log.log_event(
            "rotation.committed",
            handle=handle,
            details={"site_name": view.site_name},
        )
        return view

    def abort_rotation(self, handle: str, *, reason: str = "aborted") -> BlindCredentialView:
        view = self.vault.abort_rotation(handle, reason=reason)
        self.audit_log.log_event(
            "rotation.aborted",
            handle=handle,
            details={"reason": reason, "site_name": view.site_name},
        )
        return view
