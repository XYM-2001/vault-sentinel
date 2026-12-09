"""Click CLI entrypoint for Vault Sentinel."""

from __future__ import annotations

import asyncio
import functools
import json
import os
import pathlib
import stat
from typing import Any, Callable, Optional, TypeVar

import click

from .agent import BlindRotationAgent
from .audit import TamperEvidentAuditLog
from .briefing import SecurityBriefingService, run_environment_doctor
from .broker import DomainPinningError, SecretBroker
from .clipboard import ClipboardError, EphemeralClipboard
from .config import default_config_path, load_config, reset_config, update_config
from .crypto import DEFAULT_KDF, FAST_TEST_KDF, VaultAuthError
from .daemon import SentinelDaemon, generate_systemd_unit
from .dashboard.app import assert_loopback_host, create_dashboard_app, run_dashboard
from .detectors.email_alerts import GoogleAlertEmailParser, match_alerts_to_vault
from .detectors.hygiene import PasswordHygieneAuditor
from .identity import (
    DEFENSE_PORTALS,
    IdentityShieldService,
    assert_broker_url_allowed,
    generate_deletion_request_letter,
    get_broker_entry,
)
from .launcher import install_cli_shim, uninstall_cli_shim
from .llm.base import LLMProvider
from .llm.deterministic import DeterministicRuleProvider
from .llm.gemini import DEFAULT_GEMINI_MODEL, GeminiProvider
from .llm.hybrid import HybridLLMProvider
from .llm.local_openai import OpenAICompatibleProvider
from .mcp_server import VaultSentinelMCPServer, generate_mcp_client_config
from .models import (
    HitlPrompt,
    IdentityProfile,
    PasswordPolicy,
    PiiFieldType,
    RotationProgressEvent,
    compute_vault_health_score,
)
from .orchestrator import RemediationOrchestrator, SeverityLevel
from .redaction import RedactionFirewall
from .vault.base import CredentialNotFoundError, VaultError, VaultLockedError
from .vault.exporters import ChromeCSVExporter
from .vault.importers import ChromeCSVImporter, secure_shred_file
from .vault.local import LocalEncryptedVault


F = TypeVar("F", bound=Callable[..., Any])


def _default_dir() -> pathlib.Path:
    return pathlib.Path.home() / ".vault-sentinel"


def _default_vault() -> str:
    return (
        os.environ.get("VAULT_SENTINEL_VAULT")
        or load_config().vault
        or str(_default_dir() / "default.vault")
    )


def _default_audit() -> str:
    return (
        os.environ.get("VAULT_SENTINEL_AUDIT_LOG")
        or load_config().audit_log
        or str(_default_dir() / "audit.jsonl")
    )


def _default_provider() -> str:
    return load_config().provider or "hybrid"


def _default_alerts_dir() -> Optional[str]:
    return load_config().alerts_dir


def _default_browser_channel() -> Optional[str]:
    return load_config().browser_channel


def _default_clipboard_ttl() -> int:
    return load_config().clipboard_ttl or 45


def _handle_cli_errors(fn: F) -> F:
    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except click.ClickException:
            raise
        except (
            VaultAuthError,
            CredentialNotFoundError,
            VaultLockedError,
            DomainPinningError,
            VaultError,
            ValueError,
            RuntimeError,
        ) as exc:
            raise click.ClickException(str(exc)) from exc
        except KeyboardInterrupt:
            click.echo("\nInterrupted.", err=True)
            raise SystemExit(130)

    return wrapper  # type: ignore[return-value]


def _read_passphrase_file(path_str: str) -> str:
    p = pathlib.Path(path_str).expanduser()
    if not p.exists():
        raise click.ClickException(f"Passphrase file not found: {p}")
    try:
        mode = stat.S_IMODE(p.stat().st_mode)
        if os.name != "nt" and (mode & 0o077):
            click.echo(
                f"Warning: passphrase file {p} has overly permissive mode {oct(mode)}; recommend chmod 600.",
                err=True,
            )
    except OSError:
        pass
    val = p.read_text(encoding="utf-8").rstrip("\r\n")
    if not val:
        raise click.ClickException(f"Passphrase file is empty: {p}")
    return val


def _resolve_passphrase(
    passphrase_env: Optional[str],
    *,
    passphrase_file: Optional[str] = None,
    confirm: bool = False,
    prompt_text: str = "Master passphrase",
) -> str:
    if passphrase_file:
        return _read_passphrase_file(passphrase_file)
    if passphrase_env:
        val = os.environ.get(passphrase_env, "")
        if val:
            return val
    elif not confirm:
        default_env_val = os.environ.get("VAULT_SENTINEL_PASSPHRASE", "")
        if default_env_val:
            return default_env_val
        default_file_val = os.environ.get("VAULT_SENTINEL_PASSPHRASE_FILE", "")
        if default_file_val:
            return _read_passphrase_file(default_file_val)
        cfg_file_val = load_config().passphrase_file
        if cfg_file_val:
            return _read_passphrase_file(cfg_file_val)
    return click.prompt(prompt_text, hide_input=True, confirmation_prompt=confirm)


def _open_broker(
    vault_path: str,
    audit_log_path: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str] = None,
) -> tuple[LocalEncryptedVault, SecretBroker]:
    passphrase = _resolve_passphrase(passphrase_env, passphrase_file=passphrase_file, confirm=False)
    firewall = RedactionFirewall()
    audit_log = TamperEvidentAuditLog(audit_log_path, firewall=firewall)
    vault = LocalEncryptedVault.open(vault_path, passphrase, firewall=firewall)
    broker = SecretBroker(vault, firewall, audit_log)
    return vault, broker


def _make_llm_factory(
    provider: str,
    model: Optional[str],
    base_url: str,
) -> Callable[[], LLMProvider]:
    if provider == "gemini":
        return lambda: GeminiProvider(model=model or DEFAULT_GEMINI_MODEL)
    if provider == "local":
        return lambda: OpenAICompatibleProvider(base_url=base_url, model=model or "qwen2.5:14b")
    if provider == "hybrid":
        def _build_hybrid() -> LLMProvider:
            escalate: Optional[LLMProvider] = None
            if os.environ.get("GEMINI_API_KEY"):
                try:
                    escalate = GeminiProvider(model=model or DEFAULT_GEMINI_MODEL)
                except RuntimeError:
                    escalate = None
            elif os.environ.get("VAULT_SENTINEL_LOCAL_LLM_URL"):
                escalate = OpenAICompatibleProvider(
                    base_url=os.environ["VAULT_SENTINEL_LOCAL_LLM_URL"],
                    model=model or "qwen2.5:14b",
                )
            return HybridLLMProvider(llm_provider=escalate, mode="fast_deterministic")

        return _build_hybrid
    return lambda: DeterministicRuleProvider()


async def _terminal_hitl_handler(prompt: HitlPrompt) -> str:
    click.echo(f"\n[HITL REQUIRED] Handle={prompt.handle} Reason={prompt.reason}", err=True)
    click.echo(f"URL: {prompt.current_url}", err=True)
    click.echo(f"Message: {prompt.message}", err=True)
    choice = click.prompt(
        "Type 'approve', 'abort', or 'otp' to enter a one-time code",
        default="approve",
    ).strip()
    lowered = choice.lower()
    if lowered in {"approve", "approved", "resume", "abort", "cancel"}:
        return choice
    if lowered == "otp":
        code = click.prompt("One-time verification code", hide_input=True).strip()
        return f"otp:{code}"
    return f"otp:{choice}"


@click.group()
def main() -> None:
    """Vault Sentinel — zero-knowledge password leak detector & rotation agent."""


@main.command()
@click.option("--vault", default=_default_vault, show_default=True, help="Path to encrypted vault file.")
@click.option("--audit-log", default=_default_audit, show_default=True, help="Path to audit JSONL file.")
@click.option("--passphrase-env", default=None, help="Read master passphrase from environment variable.")
@click.option("--overwrite", is_flag=True, help="Overwrite an existing vault file.")
@_handle_cli_errors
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
    click.secho(f"Initialized encrypted vault at {vault}", fg="green")


@main.command()
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--site", required=True, help="Display name for site.")
@click.option("--login-url", required=True, help="Pinned login URL.")
@click.option("--change-url", default=None, help="Optional password change URL.")
@click.option("--username", required=True, help="Account username or email.")
@click.option("--password-env", default=None, help="Optional env var holding entry password.")
@_handle_cli_errors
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


@main.command()
@click.argument("handle")
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--site", default=None, help="Updated display name.")
@click.option("--login-url", default=None, help="Updated login URL.")
@click.option("--change-url", default=None, help="Updated password change URL.")
@click.option("--clear-change-url", is_flag=True, help="Remove existing password change URL.")
@click.option("--allowed-domain", "allowed_domains", multiple=True, help="Explicit pinned domain (repeatable).")
@click.option("--notes", default=None, help="Updated non-secret note.")
@_handle_cli_errors
def edit(
    handle: str,
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    site: Optional[str],
    login_url: Optional[str],
    change_url: Optional[str],
    clear_change_url: bool,
    allowed_domains: tuple[str, ...],
    notes: Optional[str],
) -> None:
    """Update non-secret metadata for an existing vault handle."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env)
    try:
        kwargs: dict[str, Any] = {}
        if site is not None:
            kwargs["site_name"] = site
        if login_url is not None:
            kwargs["login_url"] = login_url
        if clear_change_url:
            kwargs["change_password_url"] = None
        elif change_url is not None:
            kwargs["change_password_url"] = change_url
        if allowed_domains:
            kwargs["allowed_domains"] = list(allowed_domains)
        if notes is not None:
            kwargs["notes_redacted"] = str(broker.sanitize_for_llm(notes, context="cli.edit_notes"))
        if not kwargs:
            raise click.ClickException("Provide at least one field to update.")
        updated = enc_vault.update_entry(handle, **kwargs)
        broker.audit_log.log_event(
            "vault.entry_updated",
            handle=handle,
            details={"fields": sorted(kwargs.keys())},
        )
        click.echo(
            f"Updated handle={updated.handle} site={updated.site_name} "
            f"domains={','.join(updated.allowed_domains)}"
        )
    finally:
        enc_vault.lock()


@main.command()
@click.argument("handles", nargs=-1, required=True)
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--passphrase-file", default=None, help="Read master passphrase from a chmod-600 file (or VAULT_SENTINEL_PASSPHRASE_FILE).")
@click.option("--yes", is_flag=True, help="Skip confirmation prompt.")
@_handle_cli_errors
def remove(
    handles: tuple[str, ...],
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
    yes: bool,
) -> None:
    """Remove one or more credentials from the encrypted vault."""
    unique_handles = list(dict.fromkeys(h.strip() for h in handles if h and h.strip()))
    if not unique_handles:
        raise click.ClickException("Provide at least one credential handle to remove.")

    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env, passphrase_file)
    try:
        views = [broker.get_credential_view(h) for h in unique_handles]
        if not yes:
            if len(views) == 1:
                v = views[0]
                prompt_msg = f"Delete {v.handle} ({v.site_name}, {v.username_masked}) from vault?"
            else:
                listing = ", ".join(f"{v.handle} ({v.site_name})" for v in views)
                prompt_msg = f"Delete {len(views)} credentials from vault: {listing}?"
            click.confirm(prompt_msg, abort=True)

        removed_views = []
        with enc_vault.batch_write():
            for h in unique_handles:
                removed = enc_vault.delete_entry(h)
                removed_views.append(removed)
                broker.audit_log.log_event(
                    "vault.entry_deleted",
                    handle=h,
                    details={"site_name": removed.site_name},
                )

        if enc_vault.list_blind_views():
            PasswordHygieneAuditor().audit_vault(enc_vault)

        for removed in removed_views:
            click.echo(f"Removed handle={removed.handle} site={removed.site_name}")

        remaining = broker.list_credentials()
        score = compute_vault_health_score(remaining)
        click.echo(f"Vault Health: {score}/100 ({len(remaining)} credential(s) remaining)")
    finally:
        enc_vault.lock()


@main.command("rekey")
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None, help="Env var holding current master passphrase.")
@click.option("--new-passphrase-env", default=None, help="Env var holding new master passphrase.")
@_handle_cli_errors
def rekey(
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    new_passphrase_env: Optional[str],
) -> None:
    """Re-encrypt the vault with a new master passphrase and fresh Argon2id salt."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env)
    try:
        new_passphrase = _resolve_passphrase(
            new_passphrase_env,
            confirm=True,
            prompt_text="New master passphrase",
        )
        enc_vault.change_master_passphrase(new_passphrase)
        broker.audit_log.log_event("vault.rekeyed", details={"vault_path": str(vault)})
        click.secho("Vault master passphrase updated and re-encrypted cleanly.", fg="green")
    finally:
        enc_vault.lock()


@main.command("list")
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--passphrase-file", default=None, help="Read master passphrase from a chmod-600 file (or VAULT_SENTINEL_PASSPHRASE_FILE).")
@click.option(
    "--filter",
    "status_filter",
    type=click.Choice(["all", "compromised", "reused", "weak", "healthy"]),
    default="all",
    show_default=True,
)
@click.option("--json-out", is_flag=True, help="Print blind views as JSON.")
@_handle_cli_errors
def list_cmd(
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
    status_filter: str,
    json_out: bool,
) -> None:
    """List vault credentials as blind metadata handles (never passwords)."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env, passphrase_file)
    try:
        views = broker.list_credentials()

        def _risk_key(v: Any) -> tuple[int, str]:
            if v.compromised:
                return (0, v.site_name.lower())
            if "reused_password" in v.hygiene_issues:
                return (1, v.site_name.lower())
            if v.hygiene_issues:
                return (2, v.site_name.lower())
            return (3, v.site_name.lower())

        views.sort(key=_risk_key)

        if status_filter == "compromised":
            filtered = [v for v in views if v.compromised]
        elif status_filter == "reused":
            filtered = [v for v in views if "reused_password" in v.hygiene_issues]
        elif status_filter == "weak":
            filtered = [
                v
                for v in views
                if any(
                    i in v.hygiene_issues
                    for i in (
                        "short_password",
                        "low_complexity",
                        "low_entropy",
                        "predictable_pattern",
                        "stale_password",
                    )
                )
            ]
        elif status_filter == "healthy":
            filtered = [v for v in views if not v.compromised and not v.hygiene_issues]
        else:
            filtered = views

        if json_out:
            click.echo(json.dumps([v.model_dump() for v in filtered], indent=2))
            return
        if not views:
            click.echo("Vault is empty.")
            return

        score = compute_vault_health_score(views)
        comp_cnt = sum(1 for v in views if v.compromised)
        flag_cnt = sum(1 for v in views if v.hygiene_issues)
        click.echo(
            f"Vault Health: {score}/100 ({len(views)} total, compromised={comp_cnt}, hygiene_flagged={flag_cnt})"
        )
        if not filtered:
            click.echo(f"No credentials match filter '{status_filter}'.")
            return
        for v in filtered:
            flags = []
            if v.compromised:
                flags.append(f"COMPROMISED({v.breach_count or 'alert'})")
            flags.extend(v.hygiene_issues)
            status = ",".join(flags) if flags else "OK"
            color = "red" if v.compromised else ("yellow" if flags else "green")
            badge = click.style(f"[{status}]", fg=color)
            click.echo(f"{v.handle}  {v.site_name:<20}  {v.username_masked:<24}  {badge}")
    finally:
        enc_vault.lock()


@main.command("import-csv")
@click.argument("csv_path", type=click.Path(exists=True, dir_okay=False))
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--passphrase-file", default=None, help="Read master passphrase from a chmod-600 file (or VAULT_SENTINEL_PASSPHRASE_FILE).")
@click.option("--shred-source", is_flag=True, help="Securely overwrite and delete CSV after import.")
@click.option(
    "--update-existing",
    is_flag=True,
    help="Rotate existing matching (domain, username) entries when the CSV has a newer password.",
)
@_handle_cli_errors
def import_csv(
    csv_path: str,
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
    shred_source: bool,
    update_existing: bool,
) -> None:
    """Import Chrome / Google Password Manager / Bitwarden / Firefox CSV export."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env, passphrase_file)
    try:
        summary = ChromeCSVImporter.import_csv(
            csv_path,
            enc_vault,
            shred_source=shred_source,
            update_existing=update_existing,
        )
        if summary.updated_count > 0:
            PasswordHygieneAuditor().audit_vault(enc_vault)
        broker.audit_log.log_event(
            "vault.csv_imported",
            details={
                "imported": summary.imported_count,
                "updated": summary.updated_count,
                "duplicates": summary.skipped_duplicates,
                "invalid": summary.skipped_invalid,
                "shredded": summary.shredded_source,
                "update_existing": update_existing,
            },
        )
        click.echo(
            f"Imported {summary.imported_count} credential(s), updated {summary.updated_count} "
            f"(skipped duplicates={summary.skipped_duplicates}, invalid={summary.skipped_invalid}, "
            f"shredded={summary.shredded_source})."
        )
    finally:
        enc_vault.lock()


@main.command("export-csv")
@click.argument("output_path", type=click.Path(dir_okay=False))
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--passphrase-file", default=None, help="Read master passphrase from a chmod-600 file (or VAULT_SENTINEL_PASSPHRASE_FILE).")
@click.option(
    "--all",
    "export_all",
    is_flag=True,
    help="Export all vault credentials instead of only rotated ones.",
)
@click.option(
    "--handle",
    "handles",
    multiple=True,
    help="Export specific credential handle(s) (repeatable).",
)
@click.option(
    "--since",
    default=None,
    help="Only export credentials rotated on or after this ISO-8601 UTC date/timestamp.",
)
@click.option("--overwrite", is_flag=True, help="Overwrite output CSV if it already exists.")
@click.option(
    "--wait-and-shred",
    is_flag=True,
    help="Pause while you import into Chrome / Google Password Manager, then securely shred the CSV.",
)
@click.option("--json-out", is_flag=True, help="Output blind ExportSummary JSON (never contains passwords).")
@_handle_cli_errors
def export_csv(
    output_path: str,
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
    export_all: bool,
    handles: tuple[str, ...],
    since: Optional[str],
    overwrite: bool,
    wait_and_shred: bool,
    json_out: bool,
) -> None:
    """Export credentials to Chrome / Google Password Manager CSV format (0600, rotated-only by default)."""
    if export_all and handles:
        raise click.ClickException("Cannot combine --all with --handle.")
    if export_all and since:
        raise click.ClickException("Cannot combine --all with --since.")

    rotated_only = not export_all and not handles
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env, passphrase_file)
    audit = broker.audit_log
    try:
        summary = ChromeCSVExporter.export_csv(
            output_path,
            enc_vault,
            rotated_only=rotated_only,
            handles=list(handles) if handles else None,
            since=since,
            overwrite=overwrite,
        )
    finally:
        # Lock and zero derived key buffers immediately before any interactive wait.
        enc_vault.lock()

    if summary.exported_count == 0:
        if json_out:
            click.echo(json.dumps(summary.model_dump(), indent=2))
            return
        click.echo(
            f"No matching credentials to export (skipped={summary.skipped_count}). "
            "Rotate an account first, or pass --all or --handle <handle>."
        )
        return

    dest = pathlib.Path(output_path)
    exported_handles = [v.handle for v in summary.blind_views]
    audit.log_event(
        "vault.csv_exported",
        details={
            "exported_count": summary.exported_count,
            "skipped_count": summary.skipped_count,
            "rotated_only": rotated_only,
            "since": since,
            "handles": exported_handles,
            "output_filename": dest.name,
        },
    )

    if wait_and_shred:
        msg_err = json_out
        click.secho(
            f"Exported {summary.exported_count} credential(s) to {dest} (mode 0600).",
            fg="green",
            err=msg_err,
        )
        click.echo(
            "1. Open Chrome -> chrome://password-manager/settings -> Import passwords\n"
            f"   (or https://passwords.google.com/options) and select: {dest}\n"
            "2. Press Enter here once imported to securely shred the temporary CSV.",
            err=msg_err,
        )
        try:
            click.prompt(
                "Press Enter when finished to shred CSV",
                default="",
                show_default=False,
                err=msg_err,
            )
        finally:
            if dest.exists():
                secure_shred_file(dest)
                summary.shredded = True
                audit.log_event(
                    "vault.csv_shredded",
                    details={
                        "output_filename": dest.name,
                        "handles": exported_handles,
                    },
                )
        if json_out:
            click.echo(json.dumps(summary.model_dump(), indent=2))
            return
        click.secho(f"Securely shredded temporary CSV: {dest}", fg="green")
        return

    if json_out:
        click.echo(json.dumps(summary.model_dump(), indent=2))
        return

    click.secho(
        f"Exported {summary.exported_count} credential(s) to {dest} "
        f"(skipped={summary.skipped_count}, mode 0600).",
        fg="green",
    )
    click.echo(
        "Next steps:\n"
        f"  1. In Chrome, open chrome://password-manager/settings -> Import passwords -> select {dest}\n"
        f"  2. Securely wipe the plaintext CSV afterward: vault-sentinel shred \"{dest}\""
    )


@main.command("shred")
@click.argument("file_path", type=click.Path(exists=True, dir_okay=False))
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--yes", is_flag=True, help="Skip confirmation prompt.")
@_handle_cli_errors
def shred_cmd(file_path: str, audit_log: str, yes: bool) -> None:
    """Securely overwrite with random bytes & zeros, fsync, and delete a sensitive file (e.g., CSV export)."""
    target = pathlib.Path(file_path)
    if not yes:
        click.confirm(f"Permanently shred and delete {target}?", abort=True)
    secure_shred_file(target)
    TamperEvidentAuditLog(audit_log).log_event(
        "vault.file_shredded",
        details={"filename": target.name},
    )
    click.secho(f"Securely shredded {target}", fg="green")


@main.command()
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--passphrase-file", default=None, help="Read master passphrase from a chmod-600 file (or VAULT_SENTINEL_PASSPHRASE_FILE).")
@click.option("--alerts-dir", default=_default_alerts_dir, help="Directory of exported .eml / .mbox alerts.")
@click.option("--no-hibp", is_flag=True, help="Disable online HIBP k-anonymity lookup.")
@click.option("--json-out", is_flag=True, help="Output ScanReport JSON.")
@_handle_cli_errors
def scan(
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
    alerts_dir: Optional[str],
    no_hibp: bool,
    json_out: bool,
) -> None:
    """Run HIBP k-anonymity, blind hygiene audit, and optional local alert scanning."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env, passphrase_file)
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
        for warning in report.warnings:
            click.secho(f"  [WARNING] {warning}", fg="yellow")
        for f in report.findings:
            sev_color = "red" if f.severity in ("critical", "high") else ("yellow" if f.severity == "medium" else "cyan")
            sev_badge = click.style(f"[{f.severity.upper()}]", fg=sev_color)
            click.echo(f"  - {sev_badge} {f.handle} ({f.site_name}) [{f.source}]: {f.summary}")
        if report.compromised_count > 0:
            first_comp = next((f.handle for f in report.findings if f.source in ("hibp", "email_alert")), "<handle>")
            click.echo(f"Next step: run 'vault-sentinel rotate {first_comp}' to rotate compromised credentials.")
    finally:
        enc_vault.lock()


@main.command("parse-alert")
@click.argument("eml_path", type=click.Path(exists=True, dir_okay=False))
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@_handle_cli_errors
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
@click.option("--passphrase-file", default=None, help="Read master passphrase from a chmod-600 file (or VAULT_SENTINEL_PASSPHRASE_FILE).")
@click.option(
    "--provider",
    type=click.Choice(["hybrid", "deterministic", "gemini", "local"]),
    default=_default_provider,
    show_default=True,
)
@click.option("--model", default=None, help="Model name for gemini or local provider.")
@click.option("--base-url", default="http://127.0.0.1:11434/v1", help="Base URL for local OpenAI provider.")
@click.option("--headless/--headed", default=True, show_default=True)
@click.option(
    "--browser-channel",
    type=click.Choice(["chromium", "chrome", "msedge"]),
    default=_default_browser_channel,
    help="Playwright browser channel (defaults to bundled Chromium or VAULT_SENTINEL_BROWSER_CHANNEL).",
)
@click.option("--dry-run", is_flag=True)
@click.option("--no-verify-relogin", is_flag=True)
@click.option("--verify-hibp", is_flag=True, help="Check generated candidate against HIBP k-anonymity.")
@click.option("--length", default=24, show_default=True, type=click.IntRange(8, 128), help="Generated password length.")
@click.option("--no-symbols", is_flag=True, help="Exclude symbols when generating candidate password.")
@click.option("--max-steps", default=20, show_default=True, type=click.IntRange(4, 50), help="Maximum agent steps.")
@click.option("--json-out", is_flag=True, help="Print RotationResult JSON only.")
@_handle_cli_errors
def rotate(
    handle: str,
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
    provider: str,
    model: Optional[str],
    base_url: str,
    headless: bool,
    browser_channel: Optional[str],
    dry_run: bool,
    no_verify_relogin: bool,
    verify_hibp: bool,
    length: int,
    no_symbols: bool,
    max_steps: int,
    json_out: bool,
) -> None:
    """Rotate a credential using the blind browser agent."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env, passphrase_file)
    try:
        llm = _make_llm_factory(provider, model, base_url)()
        agent = BlindRotationAgent(
            broker,
            llm,
            headless=headless,
            hitl_handler=_terminal_hitl_handler,
            browser_channel=browser_channel,
        )
        policy = PasswordPolicy(length=length, include_symbols=not no_symbols)

        def _print_progress(ev: RotationProgressEvent) -> None:
            if not json_out:
                step_tag = f"[{ev.step}/{ev.max_steps}] " if ev.max_steps else ""
                click.echo(f"  {step_tag}{ev.stage}: {ev.message}", err=True)

        result = asyncio.run(
            agent.rotate_credential(
                handle,
                policy=policy,
                max_steps=max_steps,
                dry_run=dry_run,
                verify_relogin=not no_verify_relogin,
                verify_hibp=verify_hibp,
                on_progress=_print_progress,
            )
        )
        if json_out:
            click.echo(json.dumps(result.model_dump(), indent=2))
            return
        color = "green" if result.status in ("rotated", "dry_run") else "red"
        click.secho(
            f"Rotation {result.status.upper()} for {result.handle} "
            f"(steps={result.steps_taken}, verified_relogin={result.verified_relogin}): {result.message}",
            fg=color,
        )
    finally:
        enc_vault.lock()


@main.command("rotate-assisted")
@click.argument("handle")
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--passphrase-file", default=None, help="Read master passphrase from a chmod-600 file (or VAULT_SENTINEL_PASSPHRASE_FILE).")
@click.option("--length", default=24, show_default=True, type=click.IntRange(8, 128), help="Generated password length.")
@click.option("--no-symbols", is_flag=True, help="Exclude symbols when generating candidate password.")
@click.option("--verify-hibp", is_flag=True, help="Check generated candidate against HIBP k-anonymity.")
@click.option(
    "--clipboard-ttl",
    default=_default_clipboard_ttl,
    show_default=True,
    type=click.IntRange(5, 300),
    help="Seconds before local clipboard auto-clears if unchanged.",
)
@click.option("--no-open", is_flag=True, help="Do not launch the default system browser automatically.")
@click.option(
    "--custom-password",
    is_flag=True,
    help="Enter a custom new password (hidden prompt) instead of generating one (e.g., generated by Chrome).",
)
@_handle_cli_errors
def rotate_assisted(
    handle: str,
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
    length: int,
    no_symbols: bool,
    verify_hibp: bool,
    clipboard_ttl: int,
    no_open: bool,
    custom_password: bool,
) -> None:
    """Rotate a credential in your real system browser with an auto-clearing local clipboard."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env, passphrase_file)
    clipboard = EphemeralClipboard()
    staged = False
    finished = False
    try:
        view = broker.get_credential_view(handle)
        target_url = view.change_password_url or view.login_url
        broker.assert_url_allowed(handle, target_url)
        policy = PasswordPolicy(length=length, include_symbols=not no_symbols)

        if custom_password:
            new_pw = click.prompt("New password to record", hide_input=True, confirmation_prompt=True)
            if not new_pw:
                raise click.ClickException("New password cannot be empty.")
            broker.firewall.register(new_pw)
            enc_vault.prepare_pending_password(handle, new_pw)
            broker.audit_log.log_event(
                "rotation.prepared",
                handle=handle,
                details={"length": len(new_pw), "custom": True, "mode": "assisted"},
            )
            staged = True
        else:
            broker.prepare_rotation(handle, policy, verify_hibp=verify_hibp)
            staged = True

        def _copy_slot(slot: str) -> None:
            entry = enc_vault.get_trusted_entry(handle)
            if slot == "new":
                val = entry.pending_password or ""
                label = "new password"
            elif slot == "old":
                val = entry.current_password
                label = "current password"
            else:
                val = entry.username
                label = "username"
            try:
                eff = clipboard.copy_ephemeral(val, ttl_seconds=clipboard_ttl)
                click.secho(f"Copied {label} to local clipboard (auto-clears in {eff}s).", fg="cyan")
            except ClipboardError as exc:
                click.secho(f"Clipboard unavailable: {exc}", fg="yellow")

        click.echo(f"Assisted rotation for {view.handle} ({view.site_name}, user={view.username_masked})")
        click.echo(f"Target URL: {target_url}")
        if not no_open:
            click.launch(target_url)
        if not custom_password:
            _copy_slot("new")

        if custom_password:
            if click.confirm("Commit this new password to your encrypted vault now?", default=True):
                broker.commit_rotation(handle)
                PasswordHygieneAuditor().audit_vault(enc_vault)
                score = compute_vault_health_score(broker.list_credentials())
                finished = True
                click.secho(
                    f"Committed custom rotation for {handle} (old password archived). Vault Health: {score}/100.",
                    fg="green",
                )
            else:
                broker.abort_rotation(handle, reason="assisted_cli_aborted")
                finished = True
                click.secho(f"Aborted rotation for {handle}; previous password preserved.", fg="yellow")
            return

        while True:
            action = click.prompt(
                "Action: [n]ew pw copy, [o]ld pw copy, [u]sername copy, [r]egenerate, [d]one (save), [a]bort",
                default="d",
            ).strip().lower()
            if action in ("n", "new"):
                _copy_slot("new")
            elif action in ("o", "old"):
                _copy_slot("old")
            elif action in ("u", "user", "username"):
                _copy_slot("user")
            elif action in ("r", "regen", "regenerate"):
                broker.regenerate_candidate(handle, policy, reason="assisted_cli_regenerate", verify_hibp=verify_hibp)
                _copy_slot("new")
            elif action in ("d", "done", "save", "commit"):
                broker.commit_rotation(handle)
                PasswordHygieneAuditor().audit_vault(enc_vault)
                score = compute_vault_health_score(broker.list_credentials())
                finished = True
                click.secho(
                    f"Committed rotation for {handle} (old password archived). Vault Health: {score}/100.",
                    fg="green",
                )
                break
            elif action in ("a", "abort", "cancel"):
                broker.abort_rotation(handle, reason="assisted_cli_aborted")
                finished = True
                click.secho(f"Aborted rotation for {handle}; previous password preserved.", fg="yellow")
                break
            else:
                click.echo("Choose n, o, u, r, d, or a.")
    finally:
        clipboard.close()
        if staged and not finished:
            try:
                broker.abort_rotation(handle, reason="assisted_cli_interrupted")
            except Exception:
                pass
        enc_vault.lock()


@main.command("plan")
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--passphrase-file", default=None, help="Read master passphrase from a chmod-600 file (or VAULT_SENTINEL_PASSPHRASE_FILE).")
@click.option(
    "--min-severity",
    type=click.Choice(["critical", "high", "medium", "low"]),
    default="medium",
    show_default=True,
)
@click.option("--include-healthy", is_flag=True, help="Include healthy credentials in plan output.")
@click.option("--json-out", is_flag=True, help="Print RemediationPlan JSON.")
@_handle_cli_errors
def plan_cmd(
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
    min_severity: SeverityLevel,
    include_healthy: bool,
    json_out: bool,
) -> None:
    """Generate a blind risk-ranked remediation plan across the vault."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env, passphrase_file)
    try:
        orchestrator = RemediationOrchestrator(broker, lambda: DeterministicRuleProvider())
        plan = orchestrator.plan_remediation(
            min_severity=min_severity,
            include_healthy=include_healthy,
        )
        if json_out:
            click.echo(json.dumps(plan.model_dump(), indent=2))
            return
        click.echo(
            f"Remediation Plan — Vault Health: {plan.health_score_before}/100 "
            f"({plan.actionable_count} actionable of {plan.total_credentials} credential(s))"
        )
        if not plan.items:
            click.secho("No credentials meet the selected severity threshold.", fg="green")
            return
        for item in plan.items:
            sev_color = "red" if item.severity in ("critical", "high") else ("yellow" if item.severity == "medium" else "cyan")
            sev_badge = click.style(f"[{item.severity.upper()} {item.priority_score:>3}]", fg=sev_color)
            click.echo(
                f"  {sev_badge} {item.handle}  {item.site_name:<18}  {item.username_masked:<22}  "
                f"({item.recommended_action}) — {'; '.join(item.reasons)}"
            )
    finally:
        enc_vault.lock()


@main.command("auto-rotate")
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--passphrase-file", default=None, help="Read master passphrase from a chmod-600 file (or VAULT_SENTINEL_PASSPHRASE_FILE).")
@click.option(
    "--min-severity",
    type=click.Choice(["critical", "high", "medium", "low"]),
    default="high",
    show_default=True,
)
@click.option("--limit", default=None, type=int, help="Maximum number of credentials to rotate in this campaign.")
@click.option(
    "--provider",
    type=click.Choice(["hybrid", "deterministic", "gemini", "local"]),
    default=_default_provider,
    show_default=True,
)
@click.option("--model", default=None, help="Model name for gemini or local provider.")
@click.option("--base-url", default="http://127.0.0.1:11434/v1", help="Base URL for local OpenAI provider.")
@click.option("--headless/--headed", default=True, show_default=True)
@click.option(
    "--browser-channel",
    type=click.Choice(["chromium", "chrome", "msedge"]),
    default=_default_browser_channel,
    help="Playwright browser channel (defaults to bundled Chromium or VAULT_SENTINEL_BROWSER_CHANNEL).",
)
@click.option("--dry-run", is_flag=True)
@click.option("--no-verify-relogin", is_flag=True)
@click.option("--verify-hibp", is_flag=True, help="Check generated candidates against HIBP k-anonymity.")
@click.option("--length", default=24, show_default=True, type=click.IntRange(8, 128))
@click.option("--no-symbols", is_flag=True)
@click.option("--max-steps", default=20, show_default=True, type=click.IntRange(4, 50))
@click.option("--stop-on-error", is_flag=True, help="Stop campaign after the first aborted/failed credential.")
@click.option("--json-out", is_flag=True, help="Print BatchRemediationReport JSON only.")
@_handle_cli_errors
def auto_rotate(
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
    min_severity: SeverityLevel,
    limit: Optional[int],
    provider: str,
    model: Optional[str],
    base_url: str,
    headless: bool,
    browser_channel: Optional[str],
    dry_run: bool,
    no_verify_relogin: bool,
    verify_hibp: bool,
    length: int,
    no_symbols: bool,
    max_steps: int,
    stop_on_error: bool,
    json_out: bool,
) -> None:
    """Autonomously triage and rotate at-risk credentials in priority order."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env, passphrase_file)
    try:
        llm_factory = _make_llm_factory(provider, model, base_url)
        orchestrator = RemediationOrchestrator(
            broker,
            llm_factory,
            headless=headless,
            hitl_handler=_terminal_hitl_handler,
            browser_channel=browser_channel,
        )
        policy = PasswordPolicy(length=length, include_symbols=not no_symbols)

        def _print_progress(ev: RotationProgressEvent) -> None:
            if not json_out:
                step_tag = f"[{ev.step}/{ev.max_steps}] " if ev.max_steps else ""
                click.echo(f"  {ev.handle} {step_tag}{ev.stage}: {ev.message}", err=True)

        report = asyncio.run(
            orchestrator.execute_plan(
                min_severity=min_severity,
                limit=limit,
                policy=policy,
                dry_run=dry_run,
                verify_relogin=not no_verify_relogin,
                verify_hibp=verify_hibp,
                max_steps=max_steps,
                stop_on_error=stop_on_error,
                on_progress=_print_progress,
            )
        )
        if json_out:
            click.echo(json.dumps(report.model_dump(), indent=2))
            return
        click.secho(
            f"Campaign complete: attempted={report.attempted}, rotated={report.rotated}, "
            f"dry_run={report.dry_run}, aborted={report.aborted}, failed={report.failed}, "
            f"skipped={report.skipped} | Health Score: {report.health_score_before} -> {report.health_score_after}",
            fg="green" if report.failed == 0 else "yellow",
        )
    finally:
        enc_vault.lock()


@main.command()
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--passphrase-file", default=None, help="Read master passphrase from a chmod-600 file (or VAULT_SENTINEL_PASSPHRASE_FILE).")
@click.option("--interval", default=3600, show_default=True, type=int)
@click.option("--alerts-dir", default=_default_alerts_dir)
@click.option("--once", is_flag=True, help="Run one scan cycle and exit.")
@click.option("--no-hibp", is_flag=True)
@_handle_cli_errors
def daemon(
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
    interval: int,
    alerts_dir: Optional[str],
    once: bool,
    no_hibp: bool,
) -> None:
    """Run periodic background leak monitoring."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env, passphrase_file)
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
@click.option("--passphrase-file", default=None, help="Read master passphrase from a chmod-600 file (or VAULT_SENTINEL_PASSPHRASE_FILE).")
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8765, show_default=True, type=int)
@click.option(
    "--provider",
    type=click.Choice(["hybrid", "deterministic", "gemini", "local"]),
    default=_default_provider,
    show_default=True,
)
@click.option("--model", default=None, help="Model name for gemini or local provider.")
@click.option("--base-url", default="http://127.0.0.1:11434/v1", help="Base URL for local OpenAI provider.")
@click.option("--alerts-dir", default=_default_alerts_dir, help="Directory of exported .eml / .mbox alerts.")
@click.option("--no-hibp", is_flag=True, help="Disable online HIBP k-anonymity lookup in dashboard scans.")
@click.option("--headless/--headed", default=True, show_default=True)
@click.option("--open", "open_browser", is_flag=True, help="Open the dashboard URL in your default browser.")
@_handle_cli_errors
def dashboard(
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
    host: str,
    port: int,
    provider: str,
    model: Optional[str],
    base_url: str,
    alerts_dir: Optional[str],
    no_hibp: bool,
    headless: bool,
    open_browser: bool,
) -> None:
    """Launch the local-only web dashboard (refuses non-loopback hosts)."""
    assert_loopback_host(host)
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env, passphrase_file)
    try:
        svc = SentinelDaemon(
            broker,
            alerts_dir=alerts_dir,
            hibp_enabled=not no_hibp,
        )
        llm_factory = _make_llm_factory(provider, model, base_url)
        app = create_dashboard_app(
            broker,
            svc,
            llm_factory=llm_factory,
            provider_name=provider,
            headless=headless,
        )
        url = f"http://{host}:{port}/"
        click.echo(f"Vault Sentinel Dashboard ({provider}): {url}")
        click.echo("Session authentication token is embedded directly in the loopback page.")
        if open_browser:
            click.launch(url)
        run_dashboard(app, host=host, port=port)
    finally:
        enc_vault.lock()


@main.command("status")
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--passphrase-file", default=None, help="Read master passphrase from a chmod-600 file (or VAULT_SENTINEL_PASSPHRASE_FILE).")
@click.option("--json-out", is_flag=True, help="Print diagnostics as JSON.")
@_handle_cli_errors
def status_cmd(
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
    json_out: bool,
) -> None:
    """Inspect vault posture, audit integrity, Playwright browser, and LLM readiness."""
    vault_path = pathlib.Path(vault)
    audit_path = pathlib.Path(audit_log)
    log = TamperEvidentAuditLog(audit_path) if audit_path.exists() else None
    chain_valid, chain_errors = log.verify_chain() if log is not None else (True, [])

    playwright_ready = False
    try:
        import playwright  # noqa: F401
        playwright_ready = True
    except Exception:
        playwright_ready = False

    pass_env_val = (
        os.environ.get(passphrase_env, "")
        if passphrase_env
        else os.environ.get("VAULT_SENTINEL_PASSPHRASE", "")
    )
    pass_file_val = (
        passphrase_file
        or os.environ.get("VAULT_SENTINEL_PASSPHRASE_FILE", "")
        or load_config().passphrase_file
        or ""
    )
    vault_info: dict[str, Any] = {
        "exists": vault_path.exists(),
        "unlocked": False,
        "health_score": None,
        "total_credentials": None,
        "compromised_count": None,
    }
    if vault_path.exists() and (pass_env_val or pass_file_val):
        enc_vault, broker = _open_broker(vault, audit_log, passphrase_env, passphrase_file)
        try:
            views = broker.list_credentials()
            vault_info = {
                "exists": True,
                "unlocked": True,
                "health_score": compute_vault_health_score(views),
                "total_credentials": len(views),
                "compromised_count": sum(1 for v in views if v.compromised),
                "hygiene_flagged_count": sum(1 for v in views if v.hygiene_issues),
            }
        finally:
            enc_vault.lock()

    payload = {
        "vault_path": str(vault_path),
        "vault": vault_info,
        "audit_log_exists": audit_path.exists(),
        "audit_chain_valid": chain_valid,
        "audit_errors_count": len(chain_errors),
        "playwright_installed": playwright_ready,
        "gemini_api_key_configured": bool(os.environ.get("GEMINI_API_KEY")),
    }
    if json_out:
        click.echo(json.dumps(payload, indent=2))
        return

    click.echo(f"Vault file       : {vault_path} ({'present' if vault_info['exists'] else 'not initialized'})")
    if vault_info["unlocked"]:
        click.echo(
            f"Vault posture    : {vault_info['health_score']}/100 "
            f"(credentials={vault_info['total_credentials']}, compromised={vault_info['compromised_count']})"
        )
    elif vault_info["exists"]:
        click.echo("Vault posture    : locked (set --passphrase-env or VAULT_SENTINEL_PASSPHRASE to inspect)")
    audit_state = "OK" if chain_valid else f"TAMPERED ({len(chain_errors)} errors)"
    click.echo(f"Audit log        : {audit_path} ({audit_state})")
    click.echo(f"Playwright       : {'ready' if playwright_ready else 'missing'}")
    click.echo(
        f"Gemini API key   : {'configured' if payload['gemini_api_key_configured'] else 'not set (MCP/deterministic/local ready)'}"
    )


def _resolve_mcp_passphrase(
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
) -> str:
    """Resolve vault passphrase non-interactively without touching stdio JSON-RPC."""
    effective_file = (
        passphrase_file
        or os.environ.get("VAULT_SENTINEL_PASSPHRASE_FILE", "")
        or load_config().passphrase_file
        or ""
    )
    if effective_file:
        return _read_passphrase_file(effective_file)

    env_name = passphrase_env or "VAULT_SENTINEL_PASSPHRASE"
    val = os.environ.get(env_name, "")
    if val:
        return val
    raise click.ClickException(
        f"MCP stdio server cannot prompt on stdin. Set environment variable {env_name} "
        "or pass --passphrase-file <path> (chmod 600)."
    )


@main.command("mcp")
@click.option("--vault", default=_default_vault, show_default=True, help="Path to encrypted vault file.")
@click.option("--audit-log", default=_default_audit, show_default=True, help="Path to audit JSONL file.")
@click.option(
    "--passphrase-env",
    default="VAULT_SENTINEL_PASSPHRASE",
    show_default=True,
    help="Environment variable holding the vault master passphrase.",
)
@click.option(
    "--passphrase-file",
    default=None,
    help="Optional chmod-600 file holding the vault master passphrase.",
)
@click.option("--alerts-dir", default=_default_alerts_dir, help="Optional directory of exported .eml / .mbox alerts.")
@click.option("--no-hibp", is_flag=True, help="Disable online HIBP k-anonymity lookup by default in vault_scan.")
@click.option("--headless/--headed", default=False, show_default=True, help="Run Playwright headed (recommended for 2FA/CAPTCHA) or headless.")
@click.option(
    "--browser-channel",
    type=click.Choice(["chromium", "chrome", "msedge"]),
    default=_default_browser_channel,
    help="Playwright browser channel (defaults to bundled Chromium or VAULT_SENTINEL_BROWSER_CHANNEL).",
)
@_handle_cli_errors
def mcp_cmd(
    vault: str,
    audit_log: str,
    passphrase_env: str,
    passphrase_file: Optional[str],
    alerts_dir: Optional[str],
    no_hibp: bool,
    headless: bool,
    browser_channel: Optional[str],
) -> None:
    """Run the zero-knowledge MCP stdio server for Antigravity (agy) and MCP clients."""
    passphrase = _resolve_mcp_passphrase(passphrase_env, passphrase_file)
    firewall = RedactionFirewall()
    audit = TamperEvidentAuditLog(audit_log, firewall=firewall)
    enc_vault = LocalEncryptedVault.open(vault, passphrase, firewall=firewall)
    broker = SecretBroker(enc_vault, firewall, audit)
    server = VaultSentinelMCPServer(
        broker,
        headless=headless,
        browser_channel=browser_channel,
        default_hibp_enabled=not no_hibp,
        alerts_dir=alerts_dir,
    )
    try:
        asyncio.run(server.serve_stdio())
    finally:
        enc_vault.lock()


@main.command("mcp-config")
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default="VAULT_SENTINEL_PASSPHRASE", show_default=True)
@click.option("--passphrase-file", default=None, help="Use a chmod-600 passphrase file instead of env.")
@click.option("--headed/--headless", default=True, show_default=True)
@click.option(
    "--browser-channel",
    type=click.Choice(["chromium", "chrome", "msedge"]),
    default=_default_browser_channel,
    help="Optional Playwright browser channel (e.g., chrome or msedge).",
)
@click.option("--no-hibp", is_flag=True)
@click.option("--alerts-dir", default=_default_alerts_dir)
def mcp_config_cmd(
    vault: str,
    audit_log: str,
    passphrase_env: str,
    passphrase_file: Optional[str],
    headed: bool,
    browser_channel: Optional[str],
    no_hibp: bool,
    alerts_dir: Optional[str],
) -> None:
    """Print ready-to-paste MCP client JSON configuration for Antigravity / Gemini CLI."""
    effective_pass_file = passphrase_file or load_config().passphrase_file
    cfg = generate_mcp_client_config(
        vault_path=vault,
        audit_log=audit_log,
        passphrase_env=passphrase_env,
        passphrase_file=effective_pass_file,
        headed=headed,
        browser_channel=browser_channel,
        no_hibp=no_hibp,
        alerts_dir=alerts_dir,
    )
    click.echo(json.dumps(cfg, indent=2))


@main.command("systemd-unit")
@click.option("--vault", default="%h/.vault-sentinel/default.vault", show_default=True)
@click.option("--audit-log", default="%h/.vault-sentinel/audit.jsonl", show_default=True)
@click.option("--passphrase-env", default="VAULT_SENTINEL_PASSPHRASE", show_default=True)
@click.option("--interval", default=3600, show_default=True, type=int)
def systemd_unit(
    vault: str,
    audit_log: str,
    passphrase_env: str,
    interval: int,
) -> None:
    """Print a systemd --user unit template for background leak monitoring."""
    click.echo(
        generate_systemd_unit(
            vault_path=vault,
            audit_log=audit_log,
            passphrase_env=passphrase_env,
            interval_seconds=interval,
        )
    )


@main.command("verify-audit")
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option(
    "--repair",
    is_flag=True,
    help="Archive a forensic backup and re-chain if ONLY concurrent-writer seq/prev_hash forks occurred (refuses tampered records).",
)
@_handle_cli_errors
def verify_audit(audit_log: str, repair: bool) -> None:
    """Verify the SHA-256 hash chain of the audit log (and optionally repair concurrent-writer forks)."""
    log = TamperEvidentAuditLog(audit_log)
    if repair:
        res = log.repair_concurrent_chain()
        if not res["repaired"]:
            click.secho(f"Audit log already verified OK ({res['total_records']} record(s)): {audit_log}", fg="green")
            return
        click.secho(
            f"Repaired concurrent-writer fork cleanly ({res['records_rechained']} record(s) re-chained, "
            f"chain valid={res['valid_after']}).",
            fg="green",
        )
        click.echo(f"Forensic backup saved to: {res['backup_path']}")
        return

    diag = log.diagnose_chain()
    if diag["valid"]:
        click.secho(f"Audit log verified OK ({diag['total_records']} record(s)): {audit_log}", fg="green")
        return
    for err in diag["errors"]:
        click.echo(f"ERROR: {err}", err=True)
    if diag["concurrent_fork_only"]:
        click.secho(
            f"\nAll {diag['total_records']} individual record hashes are intact (0 tampered records). "
            "This was caused by concurrent writers (e.g., MCP server + CLI) before multi-process locking.\n"
            "Fix safely with: vault-sentinel verify-audit --repair",
            fg="yellow",
            err=True,
        )
    raise SystemExit(1)


@main.command("install-cli")
@click.option("--bin-dir", default=None, help="Directory to place the global launcher shim.")
@click.option("--target", default=None, help="Explicit path to venv vault-sentinel executable.")
@click.option("--no-path", is_flag=True, help="Do not modify User PATH (Windows).")
@_handle_cli_errors
def install_cli_cmd(
    bin_dir: Optional[str],
    target: Optional[str],
    no_path: bool,
) -> None:
    """Install a global 'vault-sentinel' launcher so you never need to activate .venv."""
    res = install_cli_shim(
        bin_dir=bin_dir,
        target=target,
        update_path=not no_path,
    )
    click.secho(f"Installed global CLI launcher: {res.shim_path}", fg="green")
    click.echo(f"Target executable : {res.target}")
    if res.path_updated:
        click.secho(
            f"Added {res.bin_dir} to your User PATH. Open a new terminal and run 'vault-sentinel --help'.",
            fg="green",
        )
    elif res.already_on_path:
        click.echo(f"PATH status       : {res.bin_dir} is already on PATH.")
    elif res.shell_hint:
        click.echo(f"Add to your shell profile (~/.zshrc or ~/.bashrc):\n  {res.shell_hint}")


@main.command("uninstall-cli")
@click.option("--bin-dir", default=None, help="Directory containing the launcher shim.")
@click.option("--keep-path", is_flag=True, help="Keep bin directory in User PATH.")
@_handle_cli_errors
def uninstall_cli_cmd(
    bin_dir: Optional[str],
    keep_path: bool,
) -> None:
    """Remove the global 'vault-sentinel' launcher shim."""
    res = uninstall_cli_shim(
        bin_dir=bin_dir,
        update_path=not keep_path,
    )
    if res.removed:
        click.secho(f"Removed {res.shim_path}", fg="green")
        if res.path_updated:
            click.echo("Removed launcher directory from User PATH.")
    else:
        click.echo(res.reason)


@main.group("identity")
def identity_group() -> None:
    """Zero-knowledge Identity Shield: spam-call defense, PII breach correlation & broker opt-outs."""


@identity_group.command("setup")
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--passphrase-file", default=None, help="Read master passphrase from a chmod-600 file (or VAULT_SENTINEL_PASSPHRASE_FILE).")
@click.option("--full-name", default=None, help="Full legal name to protect (encrypted locally).")
@click.option("--alias", "aliases", multiple=True, help="Optional alias / maiden name (repeatable).")
@click.option("--phone", "phones", multiple=True, help="Phone number to protect (repeatable).")
@click.option("--email", "emails", multiple=True, help="Email address to protect (repeatable).")
@click.option("--street", default=None, help="Optional street address.")
@click.option("--city", default=None, help="Optional city.")
@click.option("--state", "state_region", default=None, help="Optional state/region (e.g. CA).")
@click.option("--postal-code", default=None, help="Optional ZIP/postal code.")
@click.option("--country", default="US", show_default=True)
@click.option("--non-interactive", is_flag=True, help="Do not prompt for omitted fields.")
@_handle_cli_errors
def identity_setup_cmd(
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
    full_name: Optional[str],
    aliases: tuple[str, ...],
    phones: tuple[str, ...],
    emails: tuple[str, ...],
    street: Optional[str],
    city: Optional[str],
    state_region: Optional[str],
    postal_code: Optional[str],
    country: str,
    non_interactive: bool,
) -> None:
    """Configure your encrypted local Identity Profile (stored inside Argon2id/AES-256-GCM vault)."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env, passphrase_file)
    try:
        existing = enc_vault.get_trusted_identity_profile() or IdentityProfile()
        if not non_interactive and full_name is None and not phones and not emails:
            click.echo(
                "Configuring encrypted local Identity Profile (protected by RedactionFirewall; never sent to any LLM)."
            )
            full_name = click.prompt("Full name", default=existing.full_name, show_default=False)
            raw_phones = click.prompt(
                "Phone number(s), comma-separated",
                default=",".join(existing.phone_numbers),
                show_default=False,
            )
            phones = tuple(p.strip() for p in raw_phones.split(",") if p.strip())
            raw_emails = click.prompt(
                "Email address(es), comma-separated",
                default=",".join(existing.email_addresses),
                show_default=False,
            )
            emails = tuple(e.strip() for e in raw_emails.split(",") if e.strip())
            if street is None:
                street = click.prompt("Street address (optional, Enter to skip)", default=existing.street_address, show_default=False)
            if city is None:
                city = click.prompt("City (optional, Enter to skip)", default=existing.city, show_default=False)
            if state_region is None:
                state_region = click.prompt("State/Region (optional, Enter to skip)", default=existing.state_region, show_default=False)
            if postal_code is None:
                postal_code = click.prompt("ZIP / Postal code (optional, Enter to skip)", default=existing.postal_code, show_default=False)

        profile = IdentityProfile(
            full_name=(full_name if full_name is not None else existing.full_name).strip(),
            aliases=list(aliases) if aliases else list(existing.aliases),
            phone_numbers=[p.strip() for p in phones if p.strip()] if phones else list(existing.phone_numbers),
            email_addresses=[e.strip() for e in emails if e.strip()] if emails else list(existing.email_addresses),
            street_address=(street if street is not None else existing.street_address).strip(),
            city=(city if city is not None else existing.city).strip(),
            state_region=(state_region if state_region is not None else existing.state_region).strip(),
            postal_code=(postal_code if postal_code is not None else existing.postal_code).strip(),
            country=country.strip() or existing.country or "US",
        )
        svc = IdentityShieldService(broker)
        view = svc.set_profile(profile)
        click.secho("Encrypted Identity Profile saved (all PII variants registered in RedactionFirewall).", fg="green")
        click.echo(
            f"  Name   : {view.full_name_masked or '(not set)'}\n"
            f"  Phones : {', '.join(view.phones_masked) or '(none)'}\n"
            f"  Emails : {', '.join(view.emails_masked) or '(none)'}\n"
            f"  Address: {view.address_masked or '(not set)'}"
        )
    finally:
        enc_vault.lock()


@identity_group.command("status")
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--passphrase-file", default=None, help="Read master passphrase from a chmod-600 file (or VAULT_SENTINEL_PASSPHRASE_FILE).")
@click.option("--json-out", is_flag=True, help="Print blind Identity Shield status JSON.")
@_handle_cli_errors
def identity_status_cmd(
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
    json_out: bool,
) -> None:
    """Show blind Identity Protection Score, masked profile, defenses, and broker opt-out summary."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env, passphrase_file)
    try:
        st = IdentityShieldService(broker).get_blind_status()
        if json_out:
            click.echo(json.dumps(st, indent=2))
            return
        prof = st["profile"]
        click.echo(f"Identity Protection Score : {st['identity_score']}/100")
        click.echo(
            f"Protected Profile         : "
            f"{prof['full_name_masked'] or 'not configured'} | "
            f"phones={prof['phones_masked']} | emails={prof['emails_masked']}"
        )
        click.echo(
            f"Exposures / Spam / Brokers: open_exposures={st['open_exposures']}, "
            f"spam_incidents={st['spam_incidents_count']}, "
            f"brokers_cleared={st['brokers_removed']}/{st['brokers_total']}"
        )
        enabled_defs = [d["key"] for d in st["defense_items"] if d["enabled"]]
        click.echo(f"Active Defenses ({len(enabled_defs)}/{len(st['defense_items'])})    : {', '.join(enabled_defs) or 'none yet'}")
    finally:
        enc_vault.lock()


@identity_group.command("scan")
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--passphrase-file", default=None, help="Read master passphrase from a chmod-600 file (or VAULT_SENTINEL_PASSPHRASE_FILE).")
@click.option("--alerts-dir", default=_default_alerts_dir, help="Optional folder of dark-web / breach / broker .eml or .mbox alerts.")
@click.option("--json-out", is_flag=True, help="Print IdentityScanReport JSON.")
@_handle_cli_errors
def identity_scan_cmd(
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
    alerts_dir: Optional[str],
    json_out: bool,
) -> None:
    """Correlate vault breaches, PII blast radius, dark-web/breach alerts, and broker rechecks."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env, passphrase_file)
    try:
        rep = IdentityShieldService(broker).scan_identity(alerts_dir=alerts_dir)
        if json_out:
            click.echo(json.dumps(rep.model_dump(), indent=2))
            return
        click.echo(
            f"Identity Scan Complete — Score: {rep.identity_score}/100 | "
            f"open_exposures={rep.open_exposures}, new={rep.new_exposures}, "
            f"recheck_due={rep.recheck_due_brokers}, spam_incidents={rep.spam_incidents_count}"
        )
        for w in rep.warnings:
            click.secho(f"  [WARNING] {w}", fg="yellow")
        for exp in rep.exposures:
            if exp.status not in ("open", "in_progress"):
                continue
            color = "red" if exp.severity in ("critical", "high") else "yellow"
            badge = click.style(f"[{exp.severity.upper()}]", fg=color)
            click.echo(f"  - {badge} {exp.source_name}: {exp.summary}")
    finally:
        enc_vault.lock()


@identity_group.command("plan")
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--passphrase-file", default=None, help="Read master passphrase from a chmod-600 file (or VAULT_SENTINEL_PASSPHRASE_FILE).")
@click.option("--max-actions", default=15, show_default=True, type=click.IntRange(1, 40))
@click.option("--json-out", is_flag=True)
@_handle_cli_errors
def identity_plan_cmd(
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
    max_actions: int,
    json_out: bool,
) -> None:
    """Generate a prioritized Identity Protection & Anti-Spam-Call Action Plan."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env, passphrase_file)
    try:
        plan = IdentityShieldService(broker).build_protection_plan(max_actions=max_actions)
        if json_out:
            click.echo(json.dumps(plan.model_dump(), indent=2))
            return
        click.echo(
            f"Identity Protection Plan — Score: {plan.identity_score}/100 | "
            f"open_exposures={plan.open_exposures}, spam_incidents={plan.spam_incidents_count}, "
            f"brokers_cleared={plan.brokers_removed}/{plan.brokers_total}"
        )
        for idx, act in enumerate(plan.actions, start=1):
            color = "red" if act.severity in ("critical", "high") else "yellow"
            badge = click.style(f"[{act.severity.upper()} {act.priority_score:>3}]", fg=color)
            click.echo(f"  {idx:>2}. {badge} {act.title}")
            click.echo(f"      {act.reason}")
            if act.recommended_tool:
                click.echo(f"      Next: {act.recommended_tool}")
    finally:
        enc_vault.lock()


@identity_group.command("log-spam")
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--passphrase-file", default=None, help="Read master passphrase from a chmod-600 file (or VAULT_SENTINEL_PASSPHRASE_FILE).")
@click.option(
    "--channel",
    type=click.Choice(["phone_call", "sms_smishing", "voicemail", "email_phishing"]),
    default="phone_call",
    show_default=True,
)
@click.option(
    "--knew",
    "known_pii",
    multiple=True,
    type=click.Choice(["full_name", "phone_number", "email_address", "home_address", "date_of_birth", "ssn", "financial"]),
    help="PII class the spammer knew (repeatable; defaults to full_name & phone_number).",
)
@click.option("--impersonated", default="", help="Impersonated org/category (e.g. bank, carrier, delivery).")
@click.option("--caller-last4", default="", help="Optional last 4 digits of spoofed caller ID.")
@click.option("--notes", default="", help="Optional short non-PII note.")
@_handle_cli_errors
def identity_log_spam_cmd(
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
    channel: str,
    known_pii: tuple[str, ...],
    impersonated: str,
    caller_last4: str,
    notes: str,
) -> None:
    """Log a spam call / smishing incident to escalate broker opt-outs & SIM-swap defenses."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env, passphrase_file)
    try:
        fields: Optional[list[PiiFieldType]] = list(known_pii) if known_pii else None  # type: ignore[assignment]
        res = IdentityShieldService(broker).log_spam_incident(
            channel=channel,  # type: ignore[arg-type]
            caller_known_pii=fields,
            impersonated_org=impersonated,
            caller_last4=caller_last4,
            notes=notes,
        )
        inc = res["incident"]
        click.secho(
            f"Logged {inc['incident_id']} ({inc['channel']}, known={inc['caller_known_pii']}). "
            f"Identity Score: {res['identity_score']}/100.",
            fg="yellow",
        )
        click.echo("Next: run 'vault-sentinel identity plan' to see prioritized spam-call defenses & opt-outs.")
    finally:
        enc_vault.lock()


@identity_group.command("brokers")
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--passphrase-file", default=None, help="Read master passphrase from a chmod-600 file (or VAULT_SENTINEL_PASSPHRASE_FILE).")
@click.option("--tier", type=click.Choice(["all", "critical", "high", "medium"]), default="all", show_default=True)
@click.option("--json-out", is_flag=True)
@_handle_cli_errors
def identity_brokers_cmd(
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
    tier: str,
    json_out: bool,
) -> None:
    """List curated data-broker opt-out targets and your removal status."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env, passphrase_file)
    try:
        brokers = IdentityShieldService(broker).get_blind_status()["brokers"]
        if tier != "all":
            brokers = [b for b in brokers if b["risk_tier"] == tier]
        if json_out:
            click.echo(json.dumps(brokers, indent=2))
            return
        for b in brokers:
            st = b["status"]
            color = "green" if st in ("removed", "not_listed") else ("red" if b["risk_tier"] == "critical" else "yellow")
            badge = click.style(f"[{st}]", fg=color)
            click.echo(f"  {b['broker_id']:<22} {b['name']:<26} ({b['risk_tier']:<8}) {badge}  {b['opt_out_url']}")
    finally:
        enc_vault.lock()


@identity_group.command("opt-out")
@click.argument("broker_id")
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--passphrase-file", default=None, help="Read master passphrase from a chmod-600 file (or VAULT_SENTINEL_PASSPHRASE_FILE).")
@click.option("--clipboard-ttl", default=_default_clipboard_ttl, show_default=True, type=click.IntRange(5, 300))
@click.option("--no-open", is_flag=True, help="Do not open the official opt-out portal automatically.")
@_handle_cli_errors
def identity_optout_cmd(
    broker_id: str,
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
    clipboard_ttl: int,
    no_open: bool,
) -> None:
    """Guided zero-knowledge data-broker opt-out in your system browser with auto-clearing clipboard."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env, passphrase_file)
    clipboard = EphemeralClipboard()
    try:
        entry = get_broker_entry(broker_id)
        assert_broker_url_allowed(entry, entry.opt_out_url)
        svc = IdentityShieldService(broker)
        svc.update_broker_status(entry.broker_id, "opt_out_in_progress")

        click.echo(f"Data-Broker Opt-Out: {entry.name} ({entry.broker_id})")
        click.echo(f"Official URL : {entry.opt_out_url}")
        click.echo(f"Verification : {entry.verification_method} (~{entry.estimated_days} days)")
        if not no_open:
            click.launch(entry.opt_out_url)

        def _copy(field_name: str) -> None:
            try:
                val, label = svc.resolve_profile_field_for_clipboard(
                    field_name,  # type: ignore[arg-type]
                    broker_id=entry.broker_id,
                )
                eff = clipboard.copy_ephemeral(val, ttl_seconds=clipboard_ttl)
                click.secho(f"Copied {label} to local clipboard (auto-clears in {eff}s).", fg="cyan")
            except (ValueError, ClipboardError) as exc:
                click.secho(f"Could not copy {field_name}: {exc}", fg="yellow")

        while True:
            act = click.prompt(
                "Action: [n]ame, [p]hone, [e]mail, [a]ddress, [l]etter (CCPA), [v]erification pending, [r]emoved, [x] not listed, [q]uit",
                default="v",
            ).strip().lower()
            if act in ("n", "name"):
                _copy("full_name")
            elif act in ("p", "phone"):
                _copy("phone_number")
            elif act in ("e", "email"):
                _copy("email_address")
            elif act in ("a", "address"):
                _copy("street_address")
            elif act in ("l", "letter", "ccpa"):
                _copy("ccpa_letter")
            elif act in ("v", "pending"):
                res = svc.update_broker_status(entry.broker_id, "verification_pending")
                click.secho(f"Marked {entry.name} as verification_pending. Identity Score: {res['identity_score']}/100.", fg="green")
                break
            elif act in ("r", "removed", "done"):
                res = svc.update_broker_status(entry.broker_id, "removed")
                click.secho(
                    f"Marked {entry.name} as removed (90-day recheck scheduled). Identity Score: {res['identity_score']}/100.",
                    fg="green",
                )
                break
            elif act in ("x", "not_listed"):
                res = svc.update_broker_status(entry.broker_id, "not_listed")
                click.secho(f"Marked {entry.name} as not_listed. Identity Score: {res['identity_score']}/100.", fg="green")
                break
            elif act in ("q", "quit"):
                break
            else:
                click.echo("Choose n, p, e, a, l, v, r, x, or q.")
    finally:
        clipboard.close()
        enc_vault.lock()


@identity_group.command("opt-out-batch")
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--passphrase-file", default=None, help="Read master passphrase from a chmod-600 file (or VAULT_SENTINEL_PASSPHRASE_FILE).")
@click.option("--tier", type=click.Choice(["critical", "high", "all"]), default="critical", show_default=True)
@click.option("--clipboard-ttl", default=_default_clipboard_ttl, show_default=True, type=click.IntRange(5, 300))
@click.option("--no-open", is_flag=True, help="Do not open official opt-out portals automatically.")
@_handle_cli_errors
def identity_optout_batch_cmd(
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
    tier: str,
    clipboard_ttl: int,
    no_open: bool,
) -> None:
    """Guided batch opt-out campaign through un-removed data brokers with live score tracking."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env, passphrase_file)
    clipboard = EphemeralClipboard()
    try:
        svc = IdentityShieldService(broker)
        st = svc.get_blind_status()
        score_before = int(st["identity_score"])
        targets = [
            b
            for b in st["brokers"]
            if b["status"] not in ("removed", "not_listed")
            and (tier == "all" or b["risk_tier"] == tier or (tier == "high" and b["risk_tier"] in ("critical", "high")))
        ]
        if not targets:
            click.secho(
                f"All data brokers in tier '{tier}' are already cleared! Identity Score: {score_before}/100.",
                fg="green",
            )
            return

        click.echo(f"Starting {tier.upper()} Data-Broker Opt-Out Campaign ({len(targets)} target(s), Score: {score_before}/100)")
        completed = 0
        quit_all = False

        for idx, b in enumerate(targets, start=1):
            if quit_all:
                break
            entry = get_broker_entry(b["broker_id"])
            assert_broker_url_allowed(entry, entry.opt_out_url)
            svc.update_broker_status(entry.broker_id, "opt_out_in_progress")
            click.echo(f"\n[{idx}/{len(targets)}] {entry.name} ({entry.broker_id}, tier={entry.risk_tier})")
            click.echo(f"  Official URL : {entry.opt_out_url}")
            click.echo(f"  Verification : {entry.verification_method} (~{entry.estimated_days} days)")
            if not no_open:
                click.launch(entry.opt_out_url)

            def _copy(field_name: str, bid: str = entry.broker_id) -> None:
                try:
                    val, label = svc.resolve_profile_field_for_clipboard(
                        field_name,  # type: ignore[arg-type]
                        broker_id=bid,
                    )
                    eff = clipboard.copy_ephemeral(val, ttl_seconds=clipboard_ttl)
                    click.secho(f"  Copied {label} to local clipboard (auto-clears in {eff}s).", fg="cyan")
                except (ValueError, ClipboardError) as exc:
                    click.secho(f"  Could not copy {field_name}: {exc}", fg="yellow")

            while True:
                act = click.prompt(
                    "  Action: [n]ame, [p]hone, [e]mail, [a]ddress, [l]etter, [v]erification pending, [r]emoved, [x] not listed, [s]kip, [q]uit",
                    default="v",
                ).strip().lower()
                if act in ("n", "name"):
                    _copy("full_name")
                elif act in ("p", "phone"):
                    _copy("phone_number")
                elif act in ("e", "email"):
                    _copy("email_address")
                elif act in ("a", "address"):
                    _copy("street_address")
                elif act in ("l", "letter", "ccpa"):
                    _copy("ccpa_letter")
                elif act in ("v", "pending"):
                    res = svc.update_broker_status(entry.broker_id, "verification_pending")
                    completed += 1
                    click.secho(f"  Marked verification_pending. Score: {res['identity_score']}/100.", fg="green")
                    break
                elif act in ("r", "removed", "done"):
                    res = svc.update_broker_status(entry.broker_id, "removed")
                    completed += 1
                    click.secho(f"  Marked removed (90-day recheck scheduled). Score: {res['identity_score']}/100.", fg="green")
                    break
                elif act in ("x", "not_listed"):
                    res = svc.update_broker_status(entry.broker_id, "not_listed")
                    completed += 1
                    click.secho(f"  Marked not_listed. Score: {res['identity_score']}/100.", fg="green")
                    break
                elif act in ("s", "skip"):
                    click.echo("  Skipped for now.")
                    break
                elif act in ("q", "quit"):
                    quit_all = True
                    break
                else:
                    click.echo("  Choose n, p, e, a, l, v, r, x, s, or q.")

        score_after = int(svc.get_blind_status()["identity_score"])
        click.secho(
            f"\nCampaign finished: updated {completed}/{len(targets)} broker(s) | Identity Score: {score_before} -> {score_after}/100.",
            fg="green",
        )
    finally:
        clipboard.close()
        enc_vault.lock()


@identity_group.command("deletion-letter")
@click.argument("broker_id")
@click.argument("output_path", type=click.Path(dir_okay=False))
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--passphrase-file", default=None, help="Read master passphrase from a chmod-600 file (or VAULT_SENTINEL_PASSPHRASE_FILE).")
@click.option("--framework", type=click.Choice(["ccpa", "gdpr"]), default="ccpa", show_default=True)
@_handle_cli_errors
def identity_deletion_letter_cmd(
    broker_id: str,
    output_path: str,
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
    framework: str,
) -> None:
    """Write a formal CCPA/CPRA or GDPR Art. 17 deletion request letter to a 0o600 local file (zero stdout PII)."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env, passphrase_file)
    try:
        profile = enc_vault.get_trusted_identity_profile()
        if profile is None:
            raise click.ClickException("Identity profile is not configured. Run 'vault-sentinel identity setup' first.")
        entry = get_broker_entry(broker_id)
        _, summary = generate_deletion_request_letter(
            profile,
            entry,
            framework=framework,  # type: ignore[arg-type]
            output_path=output_path,
        )
        broker.audit_log.log_event(
            "identity.deletion_letter_generated",
            details={
                "broker_id": entry.broker_id,
                "framework": framework,
                "included_fields": summary["included_fields"],
                "filename": pathlib.Path(output_path).name,
            },
        )
        click.secho(
            f"Wrote {framework.upper()} deletion request for {entry.name} to {output_path} (mode 0600, fields={summary['included_fields']}).",
            fg="green",
        )
        click.echo(f"Remember to shred it once sent: vault-sentinel shred \"{output_path}\"")
    finally:
        enc_vault.lock()


@identity_group.command("defense")
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--passphrase-file", default=None, help="Read master passphrase from a chmod-600 file (or VAULT_SENTINEL_PASSPHRASE_FILE).")
@click.option("--enable", "enable_keys", multiple=True, type=click.Choice(sorted(DEFENSE_PORTALS.keys())))
@click.option("--disable", "disable_keys", multiple=True, type=click.Choice(sorted(DEFENSE_PORTALS.keys())))
@click.option("--open-portal", default=None, type=click.Choice(sorted(k for k, p in DEFENSE_PORTALS.items() if p.portal_url)))
@_handle_cli_errors
def identity_defense_cmd(
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
    enable_keys: tuple[str, ...],
    disable_keys: tuple[str, ...],
    open_portal: Optional[str],
) -> None:
    """View or update anti-spam-call, SIM-swap lock, and credit-freeze defenses."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env, passphrase_file)
    try:
        svc = IdentityShieldService(broker)
        updates: dict[str, bool] = {}
        for k in enable_keys:
            updates[k] = True
        for k in disable_keys:
            updates[k] = False
        if updates:
            res = svc.update_defenses(updates)
            click.secho(f"Updated defenses. Identity Protection Score: {res['identity_score']}/100.", fg="green")
        if open_portal:
            portal = DEFENSE_PORTALS[open_portal]
            if portal.portal_url:
                click.echo(f"Opening {portal.title}: {portal.portal_url}")
                click.launch(portal.portal_url)
        st = svc.get_blind_status()
        for item in st["defense_items"]:
            mark = click.style("[ON ]", fg="green") if item["enabled"] else click.style("[OFF]", fg="yellow")
            click.echo(f"  {mark} {item['key']:<30} {item['title']}")
    finally:
        enc_vault.lock()


@main.group("config")
def config_group() -> None:
    """Manage non-secret local defaults (~/.vault-sentinel/config.json)."""


@config_group.command("show")
@click.option("--json-out", is_flag=True, help="Print config JSON.")
@_handle_cli_errors
def config_show_cmd(json_out: bool) -> None:
    """Show saved non-secret local preferences."""
    cfg_path = default_config_path()
    cfg = load_config(cfg_path)
    payload = {"config_path": str(cfg_path), "exists": cfg_path.exists(), "settings": cfg.model_dump()}
    if json_out:
        click.echo(json.dumps(payload, indent=2))
        return
    click.echo(f"Config path : {cfg_path} ({'present' if cfg_path.exists() else 'defaults only'})")
    for k, v in cfg.model_dump().items():
        click.echo(f"  {k:<18}: {v if v is not None else '(default)'}")


@config_group.command("set")
@click.option("--vault", default=None, help="Default encrypted vault path.")
@click.option("--audit-log", default=None, help="Default tamper-evident audit JSONL path.")
@click.option("--passphrase-file", default=None, help="Default chmod-600 passphrase file path (never stores raw passphrase).")
@click.option("--browser-channel", type=click.Choice(["chromium", "chrome", "msedge"]), default=None)
@click.option("--provider", type=click.Choice(["hybrid", "deterministic", "gemini", "local"]), default=None)
@click.option("--alerts-dir", default=None, help="Default folder of exported .eml/.mbox breach alerts.")
@click.option("--clipboard-ttl", default=None, type=click.IntRange(5, 300), help="Default ephemeral clipboard TTL (seconds).")
@_handle_cli_errors
def config_set_cmd(
    vault: Optional[str],
    audit_log: Optional[str],
    passphrase_file: Optional[str],
    browser_channel: Optional[str],
    provider: Optional[str],
    alerts_dir: Optional[str],
    clipboard_ttl: Optional[int],
) -> None:
    """Save non-secret default CLI/MCP preferences so you stop repeating flags."""
    updates: dict[str, Any] = {}
    if vault is not None:
        updates["vault"] = str(pathlib.Path(vault).expanduser())
    if audit_log is not None:
        updates["audit_log"] = str(pathlib.Path(audit_log).expanduser())
    if passphrase_file is not None:
        updates["passphrase_file"] = str(pathlib.Path(passphrase_file).expanduser())
    if browser_channel is not None:
        updates["browser_channel"] = browser_channel
    if provider is not None:
        updates["provider"] = provider
    if alerts_dir is not None:
        updates["alerts_dir"] = str(pathlib.Path(alerts_dir).expanduser())
    if clipboard_ttl is not None:
        updates["clipboard_ttl"] = clipboard_ttl
    if not updates:
        raise click.ClickException("Specify at least one preference flag to set (e.g. --passphrase-file, --browser-channel).")

    cfg, saved_path = update_config(updates)
    click.secho(f"Saved non-secret preferences to {saved_path} (mode 0600).", fg="green")
    for k in sorted(updates.keys()):
        click.echo(f"  {k:<18}: {getattr(cfg, k)}")


@config_group.command("reset")
@_handle_cli_errors
def config_reset_cmd() -> None:
    """Delete ~/.vault-sentinel/config.json and revert to built-in defaults."""
    removed = reset_config()
    if removed:
        click.secho("Removed local config.json and reverted to defaults.", fg="green")
    else:
        click.echo("No config.json file found; already using defaults.")


@main.command("briefing")
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-env", default=None)
@click.option("--passphrase-file", default=None, help="Read master passphrase from a chmod-600 file (or VAULT_SENTINEL_PASSPHRASE_FILE).")
@click.option("--max-actions", default=12, show_default=True, type=click.IntRange(1, 30))
@click.option("--json-out", is_flag=True, help="Print unified SecurityBriefing JSON.")
@_handle_cli_errors
def briefing_cmd(
    vault: str,
    audit_log: str,
    passphrase_env: Optional[str],
    passphrase_file: Optional[str],
    max_actions: int,
    json_out: bool,
) -> None:
    """Unified zero-knowledge Security Posture Briefing (Vault + Identity Shield + Audit)."""
    enc_vault, broker = _open_broker(vault, audit_log, passphrase_env, passphrase_file)
    try:
        brief = SecurityBriefingService(broker).build_briefing(max_actions=max_actions)
        if json_out:
            click.echo(json.dumps(brief.model_dump(), indent=2))
            return
        score_color = "green" if brief.combined_score >= 80 else ("yellow" if brief.combined_score >= 55 else "red")
        click.secho(
            f"=== Vault Sentinel Security Briefing — Combined Score: {brief.combined_score}/100 ===",
            fg=score_color,
            bold=True,
        )
        click.echo(
            f"  Vault Health    : {brief.vault_health_score}/100 "
            f"(total={brief.total_credentials}, compromised={brief.compromised_credentials}, "
            f"reused={brief.reused_credentials}, weak={brief.weak_credentials})"
        )
        click.echo(
            f"  Identity Shield : {brief.identity_score}/100 "
            f"(profile={'configured' if brief.identity_profile_configured else 'not set'}, "
            f"open_exposures={brief.open_identity_exposures}, spam_logs={brief.spam_incidents_count}, "
            f"brokers_cleared={brief.brokers_removed}/{brief.brokers_total})"
        )
        audit_badge = click.style("OK", fg="green") if brief.audit_chain_valid else click.style("TAMPERED", fg="red")
        click.echo(f"  Audit Chain     : {audit_badge}")

        if brief.quick_wins:
            click.echo("\nQuick Wins (fastest score impact):")
            for qw in brief.quick_wins:
                click.echo(f"  * [{qw.domain.upper()}] {qw.title}")
                click.echo(f"    Next: {qw.recommended_action}")

        if not brief.top_actions:
            click.secho("\nAll clear! No urgent credential or identity actions pending.", fg="green")
            return
        click.echo(f"\nTop {len(brief.top_actions)} Priority Actions:")
        for idx, act in enumerate(brief.top_actions, start=1):
            sev_color = "red" if act.severity in ("critical", "high") else ("yellow" if act.severity == "medium" else "cyan")
            badge = click.style(f"[{act.severity.upper()} {act.priority_score:>3}]", fg=sev_color)
            dom_tag = "[CRED]" if act.domain == "credential" else "[ID]  "
            click.echo(f"  {idx:>2}. {badge} {dom_tag} {act.title}")
            click.echo(f"      {act.reason}")
            click.echo(f"      Next: {act.recommended_action}")
    finally:
        enc_vault.lock()


@main.command("doctor")
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@click.option("--passphrase-file", default=None)
@click.option("--json-out", is_flag=True, help="Print diagnostics JSON.")
@_handle_cli_errors
def doctor_cmd(
    vault: str,
    audit_log: str,
    passphrase_file: Optional[str],
    json_out: bool,
) -> None:
    """Verify local setup, file permissions, audit chain, Playwright, and MCP readiness."""
    res = run_environment_doctor(
        vault_path=vault,
        audit_log_path=audit_log,
        passphrase_file=passphrase_file,
    )
    if json_out:
        click.echo(json.dumps(res, indent=2))
        return
    overall_color = "green" if res["overall"] == "ok" else ("yellow" if res["overall"] == "warn" else "red")
    click.secho(f"Vault Sentinel Doctor — Overall: {res['overall'].upper()}", fg=overall_color, bold=True)
    for chk in res["checks"]:
        color = "green" if chk["status"] == "ok" else ("yellow" if chk["status"] == "warn" else "red")
        tag = click.style(f"[{chk['status'].upper():<4}]", fg=color)
        click.echo(f"  {tag} {chk['name']:<16} {chk['detail']}")
        if chk["fix"] and chk["status"] != "ok":
            click.echo(f"         Fix: {chk['fix']}")


@main.command("quickstart")
@click.option("--vault", default=_default_vault, show_default=True)
@click.option("--audit-log", default=_default_audit, show_default=True)
@_handle_cli_errors
def quickstart_cmd(vault: str, audit_log: str) -> None:
    """Guided 1-command onboarding wizard (vault, passphrase file, config, Identity Shield, CLI shim)."""
    click.secho("Welcome to Vault Sentinel Quickstart (Zero-Knowledge Local Setup)", fg="cyan", bold=True)
    vpath = pathlib.Path(vault).expanduser()
    apath = pathlib.Path(audit_log).expanduser()
    vpath.parent.mkdir(parents=True, exist_ok=True)
    apath.parent.mkdir(parents=True, exist_ok=True)

    passphrase = ""
    if not vpath.exists():
        click.echo(f"\n1. Creating a new Argon2id + AES-256-GCM encrypted vault at {vpath}")
        passphrase = click.prompt("Choose a strong master passphrase", hide_input=True, confirmation_prompt=True)
        use_fast = os.environ.get("VAULT_SENTINEL_FAST_KDF") == "1"
        kdf = FAST_TEST_KDF if use_fast else DEFAULT_KDF
        fw = RedactionFirewall()
        audit = TamperEvidentAuditLog(apath, firewall=fw)
        enc = LocalEncryptedVault.create(vpath, passphrase, kdf_params=kdf, firewall=fw)
        audit.log_event("vault.initialized", details={"vault_path": str(vpath), "via": "quickstart"})
        enc.lock()
        click.secho(f"   Initialized encrypted vault at {vpath}", fg="green")
    else:
        click.echo(f"\n1. Found existing encrypted vault at {vpath}")
        passphrase = _resolve_passphrase(None, confirm=False)

    cfg_updates: dict[str, Any] = {
        "vault": str(vpath),
        "audit_log": str(apath),
    }

    default_pf = _default_dir() / "passphrase.txt"
    if click.confirm(
        f"\n2. Save passphrase to chmod-600 file ({default_pf}) so CLI & MCP work without re-typing?",
        default=True,
    ):
        default_pf.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(default_pf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, (passphrase + "\n").encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.chmod(default_pf, 0o600)
        except OSError:
            pass
        cfg_updates["passphrase_file"] = str(default_pf)
        click.secho(f"   Saved chmod-600 passphrase file: {default_pf}", fg="green")

    channel = click.prompt(
        "\n3. Preferred Playwright browser channel (chromium, chrome, or msedge)",
        type=click.Choice(["chromium", "chrome", "msedge"]),
        default=load_config().browser_channel or "chromium",
    )
    if channel != "chromium":
        cfg_updates["browser_channel"] = channel

    _, cfg_path = update_config(cfg_updates)
    click.secho(f"   Saved non-secret preferences to {cfg_path}", fg="green")

    if click.confirm("\n4. Set up encrypted Identity Shield profile now (name/phone/email for anti-spam protection)?", default=True):
        fw = RedactionFirewall()
        audit = TamperEvidentAuditLog(apath, firewall=fw)
        enc = LocalEncryptedVault.open(vpath, passphrase, firewall=fw)
        try:
            broker = SecretBroker(enc, fw, audit)
            full_name = click.prompt("   Full name", default="", show_default=False).strip()
            raw_phones = click.prompt("   Phone number(s), comma-separated", default="", show_default=False)
            raw_emails = click.prompt("   Email address(es), comma-separated", default="", show_default=False)
            profile = IdentityProfile(
                full_name=full_name,
                phone_numbers=[p.strip() for p in raw_phones.split(",") if p.strip()],
                email_addresses=[e.strip() for e in raw_emails.split(",") if e.strip()],
            )
            view = IdentityShieldService(broker).set_profile(profile)
            click.secho(
                f"   Encrypted Identity Profile saved ({view.full_name_masked or 'configured'}).",
                fg="green",
            )
        finally:
            enc.lock()

    if click.confirm("\n5. Install global 'vault-sentinel' launcher shim (run without activating .venv)?", default=False):
        shim_res = install_cli_shim()
        click.secho(f"   Installed global launcher: {shim_res.shim_path}", fg="green")

    click.secho("\nQuickstart complete! Recommended next commands:", fg="cyan", bold=True)
    click.echo("  vault-sentinel doctor            # Verify setup & permissions")
    click.echo("  vault-sentinel briefing          # View unified Vault + Identity score & top priorities")
    click.echo("  vault-sentinel dashboard --open  # Launch local loopback web UI")
    click.echo("  vault-sentinel mcp-config        # Print ready-to-paste Antigravity (agy) MCP JSON")

