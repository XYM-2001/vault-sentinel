"""Background leak-monitoring daemon and systemd user service generator."""

from __future__ import annotations

import asyncio
import imaplib
import pathlib
from typing import Callable, Optional
import urllib.error

from .broker import SecretBroker
from .detectors.email_alerts import (
    GoogleAlertEmailParser,
    LocalImapAlertSource,
    match_alerts_to_vault,
)
from .detectors.hibp import HIBPKAnonymityDetector
from .detectors.hygiene import PasswordHygieneAuditor
from .models import LeakFinding, ScanReport


class SentinelDaemon:
    """Runs periodic zero-knowledge HIBP, hygiene, and alert scans."""

    def __init__(
        self,
        broker: SecretBroker,
        *,
        hibp: Optional[HIBPKAnonymityDetector] = None,
        hygiene: Optional[PasswordHygieneAuditor] = None,
        alerts_dir: Optional[str | pathlib.Path] = None,
        imap_source: Optional[LocalImapAlertSource] = None,
        scan_interval_seconds: int = 3600,
        hibp_enabled: bool = True,
        on_findings: Optional[Callable[[ScanReport], None]] = None,
    ) -> None:
        self.broker = broker
        self.hibp = hibp or HIBPKAnonymityDetector()
        self.hygiene = hygiene or PasswordHygieneAuditor()
        self.alerts_dir = pathlib.Path(alerts_dir) if alerts_dir else None
        self.imap_source = imap_source
        self.scan_interval_seconds = max(5, int(scan_interval_seconds))
        self.hibp_enabled = hibp_enabled
        self.on_findings = on_findings
        self._stop_event = asyncio.Event()
        self.last_report: Optional[ScanReport] = None

    def run_once(self) -> ScanReport:
        findings: list[LeakFinding] = []
        warnings: list[str] = []
        alerts_processed = 0

        if self.hibp_enabled:
            try:
                findings.extend(self.hibp.scan_vault(self.broker.vault))
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                safe_msg = self.broker.sanitize_for_llm(
                    f"HIBP k-anonymity lookup skipped ({type(exc).__name__}: {exc})",
                    context="daemon.hibp_warning",
                )
                warnings.append(str(safe_msg))
                self.broker.audit_log.log_event(
                    "daemon.scan_warning",
                    details={"source": "hibp", "warning": str(safe_msg)},
                )

        _, hygiene_findings = self.hygiene.audit_vault(self.broker.vault)
        findings.extend(hygiene_findings)

        email_alerts = []
        if self.alerts_dir is not None and self.alerts_dir.exists():
            parsed_dir = GoogleAlertEmailParser.scan_directory(self.alerts_dir)
            email_alerts.extend(parsed_dir)
        if self.imap_source is not None:
            try:
                email_alerts.extend(self.imap_source.fetch_alert_findings())
            except (imaplib.IMAP4.error, OSError, TimeoutError) as exc:
                safe_msg = self.broker.sanitize_for_llm(
                    f"IMAP alert fetch failed ({type(exc).__name__}: {exc})",
                    context="daemon.imap_warning",
                )
                warnings.append(str(safe_msg))
                self.broker.audit_log.log_event(
                    "daemon.scan_warning",
                    details={"source": "imap", "warning": str(safe_msg)},
                )

        if email_alerts:
            alerts_processed = len(email_alerts)
            findings.extend(match_alerts_to_vault(email_alerts, self.broker.vault))

        identity_exposures_found = 0
        identity_rechecks_due = 0
        try:
            from .identity import IdentityShieldService

            id_report = IdentityShieldService(self.broker).scan_identity(alerts_dir=self.alerts_dir)
            identity_exposures_found = int(id_report.new_exposures)
            identity_rechecks_due = int(id_report.recheck_due_brokers)
        except NotImplementedError:
            pass
        except Exception as exc:
            safe_msg = self.broker.sanitize_for_llm(
                f"Identity Shield scan warning ({type(exc).__name__}: {exc})",
                context="daemon.identity_warning",
            )
            warnings.append(str(safe_msg))
            self.broker.audit_log.log_event(
                "daemon.scan_warning",
                details={"source": "identity", "warning": str(safe_msg)},
            )

        views = self.broker.list_credentials()
        compromised_count = sum(1 for v in views if v.compromised)
        hygiene_flagged_count = sum(1 for v in views if v.hygiene_issues)

        raw_report = ScanReport(
            total_credentials=len(views),
            compromised_count=compromised_count,
            hygiene_flagged_count=hygiene_flagged_count,
            alerts_processed=alerts_processed,
            findings=findings,
            warnings=warnings,
        )
        sanitized_dict = self.broker.sanitize_for_llm(
            raw_report.model_dump(),
            context="daemon.scan_report",
        )
        report = ScanReport.model_validate(sanitized_dict)
        self.last_report = report

        self.broker.audit_log.log_event(
            "daemon.scan_completed",
            details={
                "total_credentials": report.total_credentials,
                "compromised_count": report.compromised_count,
                "hygiene_flagged_count": report.hygiene_flagged_count,
                "alerts_processed": report.alerts_processed,
                "findings_count": len(report.findings),
                "warnings_count": len(report.warnings),
                "identity_new_exposures": identity_exposures_found,
                "identity_rechecks_due": identity_rechecks_due,
            },
        )
        if report.findings and self.on_findings is not None:
            self.on_findings(report)
        return report

    def stop(self) -> None:
        self._stop_event.set()

    async def start(self, *, max_cycles: Optional[int] = None) -> None:
        self._stop_event.clear()
        cycles = 0
        while not self._stop_event.is_set():
            await asyncio.to_thread(self.run_once)
            cycles += 1
            if max_cycles is not None and cycles >= max_cycles:
                break
            try:
                await asyncio.wait_for(
                    self._stop_event.wait(),
                    timeout=float(self.scan_interval_seconds),
                )
            except asyncio.TimeoutError:
                continue


def generate_systemd_unit(
    *,
    vault_path: str = "%h/.vault-sentinel/default.vault",
    audit_log: str = "%h/.vault-sentinel/audit.jsonl",
    passphrase_env: str = "VAULT_SENTINEL_PASSPHRASE",
    interval_seconds: int = 3600,
) -> str:
    """Return a systemd --user unit template for background monitoring."""
    return f"""[Unit]
Description=Vault Sentinel Zero-Knowledge Leak Monitoring Daemon
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/env vault-sentinel daemon --vault {vault_path} --audit-log {audit_log} --passphrase-env {passphrase_env} --interval {interval_seconds}
Restart=on-failure
RestartSec=30

[Install]
WantedBy=default.target
"""
