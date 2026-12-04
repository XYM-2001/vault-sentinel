"""Have I Been Pwned k-anonymity detector (5-char SHA-1 prefix only)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import time
import urllib.error
import urllib.request
from typing import Callable, Optional

from ..models import LeakFinding, utc_now_iso
from ..vault.base import VaultBackend


HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"


def default_hibp_fetcher(prefix: str, timeout: float = 10.0) -> str:
    """Query HIBP Pwned Passwords range API with ONLY a 5-character SHA-1 prefix."""
    if len(prefix) != 5:
        raise ValueError("HIBP k-anonymity prefix must be exactly 5 hex characters.")
    url = HIBP_RANGE_URL.format(prefix=prefix.upper())
    req = urllib.request.Request(
        url,
        headers={
            "Add-Padding": "true",
            "User-Agent": "vault-sentinel/0.1",
        },
        method="GET",
    )
    max_attempts = 3
    for attempt in range(max_attempts):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            retryable = exc.code in (429, 500, 502, 503, 504)
            if not retryable or attempt == max_attempts - 1:
                raise
            retry_after = exc.headers.get("Retry-After") if exc.headers else None
            delay = 0.4 * (2**attempt)
            if retry_after:
                try:
                    delay = min(3.0, max(0.1, float(retry_after)))
                except ValueError:
                    pass
            time.sleep(delay)
        except (urllib.error.URLError, TimeoutError):
            if attempt == max_attempts - 1:
                raise
            time.sleep(0.4 * (2**attempt))
    raise RuntimeError("Unreachable HIBP retry exit.")


class HIBPKAnonymityDetector:
    """Checks passwords against HIBP via 5-char SHA-1 k-anonymity without revealing secrets."""

    def __init__(
        self,
        fetcher: Optional[Callable[[str], str]] = None,
    ) -> None:
        self._fetcher: Callable[[str], str] = fetcher or default_hibp_fetcher

    def is_password_pwned(
        self,
        password: str,
        *,
        _prefix_cache: Optional[dict[str, str]] = None,
    ) -> int:
        """Return breach exposure count for a password (0 if not found)."""
        if not password:
            return 0
        sha1_hex = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        prefix = sha1_hex[:5]
        suffix = sha1_hex[5:]

        if _prefix_cache is not None and prefix in _prefix_cache:
            body = _prefix_cache[prefix]
        else:
            body = self._fetcher(prefix)
            if _prefix_cache is not None:
                _prefix_cache[prefix] = body

        for raw_line in body.splitlines():
            line = raw_line.strip()
            if not line or ":" not in line:
                continue
            cand_suffix, count_str = line.split(":", 1)
            if cand_suffix.strip().upper() == suffix:
                try:
                    count = int(count_str.strip())
                except ValueError:
                    return 0
                # Ignore HIBP Add-Padding zero entries
                return count if count > 0 else 0
        return 0

    def scan_vault(self, vault: VaultBackend) -> list[LeakFinding]:
        """Scan all vault entries in the trusted zone and update blind status flags."""
        findings: list[LeakFinding] = []
        prefix_cache: dict[str, str] = {}
        now = utc_now_iso()
        entries = list(vault.iter_trusted_entries())

        unique_prefixes: list[str] = []
        seen_prefixes: set[str] = set()
        for entry in entries:
            if not entry.current_password:
                continue
            prefix = hashlib.sha1(entry.current_password.encode("utf-8")).hexdigest().upper()[:5]
            if prefix not in seen_prefixes:
                seen_prefixes.add(prefix)
                unique_prefixes.append(prefix)

        if len(unique_prefixes) > 1:
            workers = min(6, len(unique_prefixes))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                bodies = list(pool.map(self._fetcher, unique_prefixes))
            for prefix, body in zip(unique_prefixes, bodies):
                prefix_cache[prefix] = body

        with vault.batch_write():
            for entry in entries:
                count = self.is_password_pwned(entry.current_password, _prefix_cache=prefix_cache)
                if count > 0:
                    vault.update_scan_status(
                        entry.handle,
                        compromised=True,
                        breach_count=count,
                        alert_source="hibp_k_anonymity",
                        scanned_at=now,
                    )
                    findings.append(
                        LeakFinding(
                            handle=entry.handle,
                            site_name=entry.site_name,
                            source="hibp",
                            severity="critical" if count >= 10 else "high",
                            summary=f"Password hash suffix matched HIBP breach corpus ({count} exposures).",
                            breach_count=count,
                            issues=["pwned_password"],
                        )
                    )
                else:
                    other_sources = [s for s in entry.alert_sources if s != "hibp_k_anonymity"]
                    vault.update_scan_status(
                        entry.handle,
                        compromised=bool(other_sources and entry.compromised),
                        breach_count=0,
                        remove_alert_source="hibp_k_anonymity",
                        scanned_at=now,
                    )
        return findings
