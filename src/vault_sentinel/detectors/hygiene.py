"""Local blind password hygiene and HMAC reuse auditor."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Optional

from ..crypto import blind_hmac_fingerprint, estimate_entropy_bits
from ..models import LeakFinding, utc_now_iso
from ..vault.base import VaultBackend


def _parse_iso(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


class PasswordHygieneAuditor:
    """Audits password strength, staleness, and cross-site reuse without exposing plaintext."""

    def __init__(
        self,
        *,
        min_length: int = 14,
        min_entropy_bits: float = 60.0,
        max_age_days: int = 365,
    ) -> None:
        self.min_length = min_length
        self.min_entropy_bits = min_entropy_bits
        self.max_age_days = max_age_days

    def audit_vault(
        self,
        vault: VaultBackend,
        *,
        now: Optional[datetime] = None,
    ) -> tuple[dict[str, list[str]], list[LeakFinding]]:
        """Run blind hygiene checks across all entries and persist sanitized issue tags."""
        current_time = now or datetime.now(timezone.utc)
        audit_key = vault.get_audit_key()
        entries = list(vault.iter_trusted_entries())

        reuse_groups: dict[str, list[str]] = defaultdict(list)
        for entry in entries:
            fp = blind_hmac_fingerprint(entry.current_password, audit_key)
            reuse_groups[fp].append(entry.handle)

        reused_sizes: dict[str, int] = {}
        for handles in reuse_groups.values():
            if len(handles) >= 2:
                for h in handles:
                    reused_sizes[h] = len(handles)

        issues_by_handle: dict[str, list[str]] = {}
        findings: list[LeakFinding] = []
        scanned_at = utc_now_iso()

        for entry in entries:
            pw = entry.current_password
            issues: list[str] = []

            if entry.handle in reused_sizes:
                issues.append("reused_password")
            if len(pw) < self.min_length:
                issues.append("short_password")

            classes = sum(
                [
                    any(c.islower() for c in pw),
                    any(c.isupper() for c in pw),
                    any(c.isdigit() for c in pw),
                    any(not c.isalnum() for c in pw),
                ]
            )
            if classes < 3:
                issues.append("low_complexity")

            if estimate_entropy_bits(pw) < self.min_entropy_bits:
                issues.append("low_entropy")

            ref_dt = _parse_iso(entry.last_rotated_at) or _parse_iso(entry.created_at)
            if ref_dt is not None and (current_time - ref_dt) > timedelta(days=self.max_age_days):
                issues.append("stale_password")

            issues_by_handle[entry.handle] = issues
            vault.update_scan_status(
                entry.handle,
                hygiene_issues=issues,
                scanned_at=scanned_at,
            )

            if issues:
                severity = "high" if "reused_password" in issues or "short_password" in issues else "medium"
                summary_parts = [f"issues={','.join(issues)}"]
                if entry.handle in reused_sizes:
                    summary_parts.append(f"reuse_group_size={reused_sizes[entry.handle]}")
                findings.append(
                    LeakFinding(
                        handle=entry.handle,
                        site_name=entry.site_name,
                        source="hygiene",
                        severity=severity,
                        summary="; ".join(summary_parts),
                        issues=issues,
                    )
                )

        return issues_by_handle, findings
