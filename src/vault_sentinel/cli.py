"""Click CLI entrypoint for Vault Sentinel."""

from __future__ import annotations

import asyncio
import json
import os
import pathlib
from typing import Optional

import click

from .agent import BlindRotationAgent
from .audit import TamperEvidentAuditLog
from .broker import SecretBroker
from .crypto import DEFAULT_KDF, FAST_TEST_KDF
from .daemon import SentinelDaemon
from .dashboard.app import assert_loopback_host, create_dashboard_app, run_dashboard
from .detectors.email_alerts import GoogleAlertEmailParser, match_alerts_to_vault
from .llm.deterministic import DeterministicRuleProvider
from .llm.gemini import DEFAULT_GEMINI_MODEL, GeminiProvider
from .llm.local_openai import OpenAICompatibleProvider
from .models import HitlPrompt
from .redaction import RedactionFirewall
from .vault.importers import ChromeCSVImporter
from .vault.local import LocalEncryptedVault


def _default_dir() -> pathlib.Path:
    return pathlib.Path.home() / ".vault-sentinel"


def _default_vault() -> str:
    return str(_default_dir() / "default.vault")


def _default_audit() -> str:
    return str(_default_dir() / "audit.jsonl")


def _resolve_passphrase(passphrase_env: Optional[str], *, confirm: bool = False) -> str:
    if passphrase_env:
        val = os.environ.get(passphrase_env, "")
        if val:
            return val
    return click.prompt("Master passphrase", hide_input=True, confirmation_prompt=confirm)


def _open_broker(
    vault_path: str,
    audit_log_path: str,
    passphrase_env: Optional[str],
) -> tuple[LocalEncryptedVault, SecretBroker]:
    passphrase = _resolve_passphrase(passphrase_env, confirm=False)
    firewall = RedactionFirewall()
    audit_log = TamperEvidentAuditLog(audit_log_path, firewall=firewall)
    vault = LocalEncryptedVault.open(vault_path, passphrase, firewall=firewall)
    broker = SecretBroker(vault, firewall, audit_log)
    return vault, broker


async def _terminal_hitl_handler(prompt: HitlPrompt) -> str:
    click.echo(f"\n[HITL REQUIRED] Handle={prompt.handle} Reason={prompt.reason}")
    click.echo(f"URL: {prompt.current_url}")
    click.echo(f"Message: {prompt.message}")
    choice = click.prompt(
        "Type 'approve', 'abort', or paste a one-time code",
        default="approve",
    ).strip()
    if choice.lower() in {"approve", "approved", "resume", "abort", "cancel"}:
        return choice
    return f"otp:{choice}"


@click.group()
def main() -> None:
    """Vault Sentinel — zero-knowledge password leak detector & rotation agent."""


@main.command()
@click.option("--vault", default=_default_vault, show_default=True, help="Path to encrypted vault file.")
@click.option("--audit-log", default=_default_audit, show_default=True, help="Path to audit JSONL file.")
@click.option("--passphrase-env", default=None, help="Read master passphrase from environment variable.")
@click.option("--overwrite", is_flag=True, help="Overwrite an existing vault file.")
def init(vault: str, audit_log: str, passphrase_env: Optional[str], overwrite: bool) -> None:
    """Create a new Argon2id + AES-256-GCM encrypted vault."""
    passphrase = _resolve_passphrase(passphrase_env, confirm=True)
    use_fast = os.environ.get("VAULT_SENTINEL_FAST_KDF") == "1"
    kdf = FAST_TEST_KDF if use_fast else DEFAULT_KDF
    firewall = RedactionFirewall()
    audit = TamperEvidentAuditLog(audit_log, firewall=firewall)
    enc_vault = LocalEncryptedVault.create(
        vault,
        passphrase,
        kdf_params=kdf,
        firewall=firewall,
        overwrite=overwrite,
    )
    audit.log_event("vault.initialized", details={"vault_path": str(vault)})
    enc_vault.lock()
    click.echo(f"Initialized encrypted vault at {vault}")


@main.command()
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--site", required=True, help="Display name for site.")
@click.option("--login-url", required=True, help="Pinned login URL.")
@click.option("--change-url", default=None, help="Optional password change URL.")
@click.option("--username", required=True, help="Account username or email.")
@click.option("--password-env", default=None, help="Optional env var holding entry password.")
def add(
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    site: str,
    login_url: str,
    change_url: Optional[str],
    username: str,
    password_env: Optional[str],
) -> None:
    """Add a credential to the encrypted vault (never echoes plaintext password)."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env)
    try:
        pw = (
            os.environ[password_env]
            if password_env and os.environ.get(password_env)
            else click.prompt("Account password", hide_input=True)
        )
        view = enc_vault.add_entry(
            site_name=site,
            login_url=login_url,
            change_password_url=change_url,
            username=username,
            password=pw,
        )
        broker.audit_log.log_event(
            "vault.entry_added",
            handle=view.handle,
            details={"site_name": view.site_name, "domains": view.allowed_domains},
        )
        click.echo(f"Added handle={view.handle} site={view.site_name} user={view.username_masked}")
    finally:
        enc_vault.lock()


@main.command("list")
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--json-out", is_flag=True, help="Print blind views as JSON.")
def list_cmd(vault: str, audit_log: str, passphrase_env: Optional[str], json_out: bool) -> None:
    """List vault credentials as blind metadata handles (never passwords)."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env)
    try:
        views = broker.list_credentials()
        if json_out:
            click.echo(json.dumps([v.model_dump() for v in views], indent=2))
            return
        if not views:
            click.echo("Vault is empty.")
            return
        for v in views:
            flags = []
            if v.compromised:
                flags.append(f"COMPROMISED({v.breach_count or 'alert'})")
            flags.extend(v.hygiene_issues)
            status = ",".join(flags) if flags else "OK"
            click.echo(f"{v.handle}  {v.site_name:<20}  {v.username_masked:<24}  [{status}]")
    finally:
        enc_vault.lock()


@main.command("import-csv")
@click.argument("csv_path", type=click.Path(exists=True, dir_okay=False))
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--shred-source", is_flag=True, help="Securely overwrite and delete CSV after import.")
def import_csv(
    csv_path: str,
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    shred_source: bool,
) -> None:
    """Import Chrome / Google Password Manager CSV export into the encrypted vault."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env)
    try:
        summary = ChromeCSVImporter.import_csv(csv_path, enc_vault, shred_source=shred_source)
        broker.audit_log.log_event(
            "vault.csv_imported",
            details={
                "imported": summary.imported_count,
                "duplicates": summary.skipped_duplicates,
                "invalid": summary.skipped_invalid,
                "shredded": summary.shredded_source,
            },
        )
        click.echo(
            f"Imported {summary.imported_count} credential(s) "
            f"(skipped duplicates={summary.skipped_duplicates}, invalid={summary.skipped_invalid}, "
            f"shredded={summary.shredded_source})."
        )
    finally:
        enc_vault.lock()


@main.command()
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--alerts-dir", default=None, help="Directory of exported .eml / .mbox alerts.")
@click.option("--no-hibp", is_flag=True, help="Disable online HIBP k-anonymity lookup.")
@click.option("--json-out", is_flag=True, help="Output ScanReport JSON.")
def scan(
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    alerts_dir: Optional[str],
    no_hibp: bool,
    json_out: bool,
) -> None:
    """Run HIBP k-anonymity, blind hygiene audit, and optional local alert scanning."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env)
    try:
        daemon = SentinelDaemon(
            broker,
            alerts_dir=alerts_dir,
            hibp_enabled=not no_hibp,
        )
        report = daemon.run_once()
        if json_out:
            click.echo(json.dumps(report.model_dump(), indent=2))
            return
        click.echo(
            f"Scanned {report.total_credentials} credential(s): "
            f"compromised={report.compromised_count}, hygiene_flagged={report.hygiene_flagged_count}, "
            f"alerts_processed={report.alerts_processed}"
        )
        for f in report.findings:
            click.echo(f"  - [{f.severity.upper()}] {f.handle} ({f.site_name}) [{f.source}]: {f.summary}")
    finally:
        enc_vault.lock()


@main.command("parse-alert")
@click.argument("eml_path", type=click.Path(exists=True, dir_okay=False))
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
def parse_alert(
    eml_path: str,
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
) -> None:
    """Parse an alert .eml file locally, strip PII, and flag matching vault handles."""
    finding = GoogleAlertEmailParser.parse_eml_file(eml_path)
    if finding is None:
        click.echo("No security/breach alert detected in email.")
        return
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env)
    try:
        matched = match_alerts_to_vault([finding], enc_vault)
        broker.audit_log.log_event(
            "alerts.eml_parsed",
            details={
                "alert_id_hash": finding.alert_id_hash,
                "alert_type": finding.alert_type,
                "matched_handles": [m.handle for m in matched],
            },
        )
        click.echo(
            f"Alert {finding.alert_id_hash} ({finding.alert_type}) "
            f"domains={finding.affected_domains} matched_handles={[m.handle for m in matched]}"
        )
    finally:
        enc_vault.lock()


@main.command()
@click.argument("handle")
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option(
    "--provider",
    type=click.Choice(["deterministic", "gemini", "local"]),
    default="deterministic",
    show_default=True,
)
@click.option("--model", default=None, help="Model name for gemini or local provider.")
@click.option("--base-url", default="http://127.0.0.1:11434/v1", help="Base URL for local OpenAI provider.")
@click.option("--headless/--headed", default=True, show_default=True)
@click.option("--dry-run", is_flag=True)
@click.option("--no-verify-relogin", is_flag=True)
def rotate(
    handle: str,
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    provider: str,
    model: Optional[str],
    base_url: str,
    headless: bool,
    dry_run: bool,
    no_verify_relogin: bool,
) -> None:
    """Rotate a credential using the blind browser agent."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env)
    try:
        if provider == "gemini":
            llm = GeminiProvider(model=model or DEFAULT_GEMINI_MODEL)
        elif provider == "local":
            llm = OpenAICompatibleProvider(base_url=base_url, model=model or "qwen2.5:14b")
        else:
            llm = DeterministicRuleProvider()

        agent = BlindRotationAgent(
            broker,
            llm,
            headless=headless,
            hitl_handler=_terminal_hitl_handler,
        )
        result = asyncio.run(
            agent.rotate_credential(
                handle,
                dry_run=dry_run,
                verify_relogin=not no_verify_relogin,
            )
        )
        click.echo(json.dumps(result.model_dump(), indent=2))
    finally:
        enc_vault.lock()


@main.command()
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--interval", default=3600, show_default=True, type=int)
@click.option("--alerts-dir", default=None)
@click.option("--once", is_flag=True, help="Run one scan cycle and exit.")
@click.option("--no-hibp", is_flag=True)
def daemon(
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    interval: int,
    alerts_dir: Optional[str],
    once: bool,
    no_hibp: bool,
) -> None:
    """Run periodic background leak monitoring."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env)
    try:
        svc = SentinelDaemon(
            broker,
            alerts_dir=alerts_dir,
            scan_interval_seconds=interval,
            hibp_enabled=not no_hibp,
            on_findings=lambda rep: click.echo(
                f"[ALERT] {len(rep.findings)} leak/hygiene finding(s) detected."
            ),
        )
        if once:
            rep = svc.run_once()
            click.echo(f"Completed scan: {len(rep.findings)} finding(s).")
        else:
            asyncio.run(svc.start())
    finally:
        enc_vault.lock()


@main.command()
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8765, show_default=True, type=int)
def dashboard(
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    host: str,
    port: int,
) -> None:
    """Launch the local-only web dashboard (refuses non-loopback hosts)."""
    assert_loopback_host(host)
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env)
    try:
        svc = SentinelDaemon(broker)
        app = create_dashboard_app(broker, svc)
        click.echo(f"Vault Sentinel Dashboard: http://{host}:{port}/?token={app.state.auth_token}")
        run_dashboard(app, host=host, port=port)
    finally:
        enc_vault.lock()


@main.command("verify-audit")
@click.option("--audit-log", default=_default_audit, show_default=True)
def verify_audit(audit_log: str) -> None:
    """Verify the SHA-256 hash chain of the audit log."""
    log = TamperEvidentAuditLog(audit_log)
    valid, errors = log.verify_chain()
    if valid:
        click.echo(f"Audit log verified OK: {audit_log}")
        return
    for err in errors:
        click.echo(f"ERROR: {err}", err=True)
    raise SystemExit(1)
