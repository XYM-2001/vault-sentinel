"""Tests for local-only FastAPI dashboard, SentinelDaemon, and Click CLI."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import socket
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

import uvicorn
from click.testing import CliRunner

from vault_sentinel.audit import TamperEvidentAuditLog
from vault_sentinel.broker import SecretBroker
from vault_sentinel.cli import main as cli_main
from vault_sentinel.crypto import FAST_TEST_KDF
from vault_sentinel.daemon import SentinelDaemon
from vault_sentinel.dashboard import (
    HitlCoordinator,
    assert_loopback_host,
    create_dashboard_app,
)
from vault_sentinel.detectors import HIBPKAnonymityDetector
from vault_sentinel.models import HitlPrompt
from vault_sentinel.redaction import RedactionFirewall
from vault_sentinel.vault import LocalEncryptedVault


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _http_json(url: str, *, method: str = "GET", headers: dict | None = None, body: dict | None = None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req_headers = dict(headers or {})
    if data is not None:
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


class DashboardDaemonAndCliTests(unittest.TestCase):
    def test_dashboard_refuses_non_loopback_host(self) -> None:
        with self.assertRaises(ValueError):
            assert_loopback_host("0.0.0.0")
        with self.assertRaises(ValueError):
            assert_loopback_host("192.168.1.50")
        assert_loopback_host("127.0.0.1")
        assert_loopback_host("localhost")

    def test_dashboard_auth_blind_endpoints_daemon_and_hitl(self) -> None:
        pwned_pw = "LeakedDashPass!2025"
        pwned_sha1 = hashlib.sha1(pwned_pw.encode("utf-8")).hexdigest().upper()

        def fake_hibp(prefix: str) -> str:
            if prefix == pwned_sha1[:5]:
                return f"{pwned_sha1[5:]}:19\n"
            return ""

        with tempfile.TemporaryDirectory() as tmp:
            vpath = pathlib.Path(tmp) / "dash.vault"
            apath = pathlib.Path(tmp) / "audit.jsonl"
            alerts_dir = pathlib.Path(tmp) / "alerts"
            alerts_dir.mkdir()

            fw = RedactionFirewall()
            audit = TamperEvidentAuditLog(apath, firewall=fw)
            vault = LocalEncryptedVault.create(
                vpath,
                "DashMaster!123",
                kdf_params=FAST_TEST_KDF,
                firewall=fw,
            )
            view = vault.add_entry(
                site_name="DashTarget",
                login_url="https://target.example.test/login",
                username="dashuser@example.com",
                password=pwned_pw,
            )
            broker = SecretBroker(vault, fw, audit)
            notified_reports = []
            daemon = SentinelDaemon(
                broker,
                hibp=HIBPKAnonymityDetector(fetcher=fake_hibp),
                alerts_dir=alerts_dir,
                on_findings=lambda r: notified_reports.append(r),
            )
            coordinator = HitlCoordinator()
            app = create_dashboard_app(
                broker,
                daemon,
                auth_token="test-session-token-xyz",
                hitl_coordinator=coordinator,
            )

            port = _free_port()
            server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
            thread = threading.Thread(target=server.run, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{port}"
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    try:
                        with urllib.request.urlopen(f"{base}/", timeout=0.5) as resp:
                            if resp.status == 200:
                                break
                    except Exception:
                        time.sleep(0.05)

                # Unauthorized call must return 401
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    _http_json(f"{base}/api/credentials")
                self.assertEqual(ctx.exception.code, 401)

                headers = {"X-Sentinel-Token": "test-session-token-xyz"}

                # Trigger scan via dashboard API
                st_code, scan_data = _http_json(f"{base}/api/scan", method="POST", headers=headers)
                self.assertEqual(st_code, 200)
                self.assertEqual(scan_data["compromised_count"], 1)
                self.assertEqual(len(notified_reports), 1)

                # Verify status, credentials, audit, and dry-run rotation contain ZERO secrets
                _, status_data = _http_json(f"{base}/api/status", headers=headers)
                self.assertEqual(status_data["compromised_count"], 1)
                self.assertTrue(status_data["audit_chain_valid"])

                _, creds_data = _http_json(f"{base}/api/credentials", headers=headers)
                self.assertEqual(len(creds_data), 1)
                self.assertEqual(creds_data[0]["username_masked"], "d***@example.com")

                _, rot_data = _http_json(
                    f"{base}/api/rotate/{view.handle}",
                    method="POST",
                    headers=headers,
                    body={"dry_run": True},
                )
                self.assertEqual(rot_data["status"], "dry_run")

                _, audit_data = _http_json(f"{base}/api/audit", headers=headers)
                self.assertTrue(audit_data["chain_valid"])

                combined_responses = json.dumps([scan_data, status_data, creds_data, rot_data, audit_data])
                self.assertNotIn(pwned_pw, combined_responses)
                self.assertNotIn("DashMaster!123", combined_responses)
                self.assertNotIn("dashuser@example.com", combined_responses)
            finally:
                server.should_exit = True
                thread.join(timeout=3.0)

    def test_cli_init_add_list_scan_and_verify_audit(self) -> None:
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as tmp:
            vpath = str(pathlib.Path(tmp) / "cli.vault")
            apath = str(pathlib.Path(tmp) / "cli_audit.jsonl")
            env = {
                **os.environ,
                "VS_TEST_MASTER": "CliMaster!2026",
                "VS_TEST_ENTRY_PW": "CliEntryPass!1",
                "VAULT_SENTINEL_FAST_KDF": "1",
            }

            r_init = runner.invoke(
                cli_main,
                ["init", "--vault", vpath, "--audit-log", apath, "--passphrase-env", "VS_TEST_MASTER"],
                env=env,
            )
            self.assertEqual(r_init.exit_code, 0, msg=r_init.output)

            r_add = runner.invoke(
                cli_main,
                [
                    "add",
                    "--vault",
                    vpath,
                    "--audit-log",
                    apath,
                    "--passphrase-env",
                    "VS_TEST_MASTER",
                    "--site",
                    "CliSite",
                    "--login-url",
                    "https://cli.example.test/login",
                    "--username",
                    "cli_user@example.com",
                    "--password-env",
                    "VS_TEST_ENTRY_PW",
                ],
                env=env,
            )
            self.assertEqual(r_add.exit_code, 0, msg=r_add.output)
            self.assertNotIn("CliEntryPass!1", r_add.output)

            r_list = runner.invoke(
                cli_main,
                ["list", "--vault", vpath, "--audit-log", apath, "--passphrase-env", "VS_TEST_MASTER"],
                env=env,
            )
            self.assertEqual(r_list.exit_code, 0, msg=r_list.output)
            self.assertIn("CliSite", r_list.output)
            self.assertIn("c***@example.com", r_list.output)
            self.assertNotIn("CliEntryPass!1", r_list.output)

            r_scan = runner.invoke(
                cli_main,
                ["scan", "--vault", vpath, "--audit-log", apath, "--passphrase-env", "VS_TEST_MASTER", "--no-hibp"],
                env=env,
            )
            self.assertEqual(r_scan.exit_code, 0, msg=r_scan.output)

            r_ver = runner.invoke(cli_main, ["verify-audit", "--audit-log", apath], env=env)
            self.assertEqual(r_ver.exit_code, 0, msg=r_ver.output)
            self.assertIn("verified OK", r_ver.output)

    def test_cli_export_csv_wait_and_shred_and_audit(self) -> None:
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as tmp:
            vpath = pathlib.Path(tmp) / "exp.vault"
            apath = pathlib.Path(tmp) / "exp_audit.jsonl"
            env = {
                **os.environ,
                "VS_TEST_MASTER": "ExportMaster!2026",
                "VAULT_SENTINEL_FAST_KDF": "1",
            }
            vault = LocalEncryptedVault.create(
                vpath,
                "ExportMaster!2026",
                kdf_params=FAST_TEST_KDF,
            )
            unrot = vault.add_entry(
                site_name="KeepLocal",
                login_url="https://keeplocal.example.test/login",
                username="local_only@example.com",
                password="LocalOnlyPass!11",
            )
            rot = vault.add_entry(
                site_name="SyncGoogle",
                login_url="https://syncgoogle.example.test/login",
                username="sync_user@example.com",
                password="OldSyncPass!11",
            )
            vault.prepare_pending_password(rot.handle, "NewRotatedSync!99")
            vault.commit_rotation(rot.handle)
            vault.lock()

            # Default export-csv exports only rotated credentials and never echoes secrets
            out1 = pathlib.Path(tmp) / "rotated.csv"
            r_exp = runner.invoke(
                cli_main,
                [
                    "export-csv",
                    str(out1),
                    "--vault",
                    str(vpath),
                    "--audit-log",
                    str(apath),
                    "--passphrase-env",
                    "VS_TEST_MASTER",
                ],
                env=env,
            )
            self.assertEqual(r_exp.exit_code, 0, msg=r_exp.output)
            self.assertNotIn("NewRotatedSync!99", r_exp.output)
            self.assertNotIn("sync_user@example.com", r_exp.output)
            self.assertTrue(out1.exists())
            csv_content = out1.read_text(encoding="utf-8")
            self.assertIn("NewRotatedSync!99", csv_content)
            self.assertNotIn("LocalOnlyPass!11", csv_content)

            # Shred command removes the exported CSV securely
            r_shred = runner.invoke(
                cli_main,
                ["shred", str(out1), "--audit-log", str(apath), "--yes"],
                env=env,
            )
            self.assertEqual(r_shred.exit_code, 0, msg=r_shred.output)
            self.assertFalse(out1.exists())

            # --all --wait-and-shred --json-out exports both, shreds on Enter, never leaks secrets
            out2 = pathlib.Path(tmp) / "all_sync.csv"
            r_wait = runner.invoke(
                cli_main,
                [
                    "export-csv",
                    str(out2),
                    "--vault",
                    str(vpath),
                    "--audit-log",
                    str(apath),
                    "--passphrase-env",
                    "VS_TEST_MASTER",
                    "--all",
                    "--wait-and-shred",
                    "--json-out",
                ],
                input="\n",
                env=env,
            )
            self.assertEqual(r_wait.exit_code, 0, msg=r_wait.output)
            self.assertFalse(out2.exists())
            self.assertNotIn("NewRotatedSync!99", r_wait.output)
            self.assertNotIn("LocalOnlyPass!11", r_wait.output)
            self.assertNotIn("sync_user@example.com", r_wait.output)
            # Extract JSON block from stdout (prompt messages go to stderr when --json-out is set)
            json_start = r_wait.output.find("{")
            summary_data = json.loads(r_wait.output[json_start:])
            self.assertEqual(summary_data["exported_count"], 2)
            self.assertTrue(summary_data["shredded"])

            # Conflicting flags fail cleanly
            r_conflict = runner.invoke(
                cli_main,
                [
                    "export-csv",
                    str(out2),
                    "--vault",
                    str(vpath),
                    "--passphrase-env",
                    "VS_TEST_MASTER",
                    "--all",
                    "--handle",
                    unrot.handle,
                ],
                env=env,
            )
            self.assertNotEqual(r_conflict.exit_code, 0)

            # Audit log chain remains valid and contains zero plaintext secrets
            audit_text = apath.read_text(encoding="utf-8")
            self.assertNotIn("NewRotatedSync!99", audit_text)
            self.assertNotIn("LocalOnlyPass!11", audit_text)
            self.assertNotIn("sync_user@example.com", audit_text)
            self.assertIn("vault.csv_exported", audit_text)
            self.assertIn("vault.csv_shredded", audit_text)
            self.assertIn("vault.file_shredded", audit_text)

            r_ver = runner.invoke(cli_main, ["verify-audit", "--audit-log", str(apath)], env=env)
            self.assertEqual(r_ver.exit_code, 0, msg=r_ver.output)
            self.assertIn("verified OK", r_ver.output)

    def test_dashboard_hitl_queue_and_respond(self) -> None:
        from vault_sentinel.models import RotationResult

        with tempfile.TemporaryDirectory() as tmp:
            vpath = pathlib.Path(tmp) / "hitl.vault"
            apath = pathlib.Path(tmp) / "hitl_audit.jsonl"
            fw = RedactionFirewall()
            audit = TamperEvidentAuditLog(apath, firewall=fw)
            vault = LocalEncryptedVault.create(
                vpath,
                "HitlMaster!123",
                kdf_params=FAST_TEST_KDF,
                firewall=fw,
            )
            view = vault.add_entry(
                site_name="HitlTarget",
                login_url="https://hitl.example.test/login",
                username="hitl_user@example.com",
                password="HitlOldPass!2025",
            )
            broker = SecretBroker(vault, fw, audit)
            daemon = SentinelDaemon(broker, hibp_enabled=False)
            coordinator = HitlCoordinator()

            async def fake_runner(handle: str, dry_run: bool, verify_relogin: bool) -> RotationResult:
                del dry_run, verify_relogin
                resp = await coordinator.handle_prompt(
                    HitlPrompt(
                        request_id="hitl_req_1",
                        handle=handle,
                        reason="mfa_required",
                        message="Enter authenticator code",
                        current_url="https://hitl.example.test/mfa",
                    )
                )
                return RotationResult(
                    handle=handle,
                    status="rotated" if resp.startswith("otp:") else "aborted",
                    steps_taken=1,
                    verified_relogin=False,
                    message="HITL flow resolved",
                )

            app = create_dashboard_app(
                broker,
                daemon,
                auth_token="hitl-token-123",
                rotation_runner=fake_runner,
                hitl_coordinator=coordinator,
            )
            port = _free_port()
            server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
            thread = threading.Thread(target=server.run, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{port}"
            headers = {"X-Sentinel-Token": "hitl-token-123"}
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    try:
                        with urllib.request.urlopen(f"{base}/", timeout=0.5) as resp:
                            if resp.status == 200:
                                break
                    except Exception:
                        time.sleep(0.05)

                rotate_result_holder: dict = {}

                def run_rotate_call() -> None:
                    _, data = _http_json(
                        f"{base}/api/rotate/{view.handle}",
                        method="POST",
                        headers=headers,
                        body={"dry_run": False},
                    )
                    rotate_result_holder["data"] = data

                rot_thread = threading.Thread(target=run_rotate_call, daemon=True)
                rot_thread.start()

                pending_items = []
                wait_deadline = time.monotonic() + 5.0
                while time.monotonic() < wait_deadline:
                    _, pending_items = _http_json(f"{base}/api/hitl", headers=headers)
                    if pending_items:
                        break
                    time.sleep(0.05)

                self.assertEqual(len(pending_items), 1)
                self.assertEqual(pending_items[0]["request_id"], "hitl_req_1")

                _, reply = _http_json(
                    f"{base}/api/hitl/hitl_req_1/respond",
                    method="POST",
                    headers=headers,
                    body={"decision": "approve", "otp": "778899"},
                )
                self.assertEqual(reply["status"], "approved")

                rot_thread.join(timeout=5.0)
                self.assertEqual(rotate_result_holder["data"]["status"], "rotated")
                self.assertNotIn("778899", json.dumps(reply))
                self.assertNotIn("778899", json.dumps(rotate_result_holder))
            finally:
                server.should_exit = True
                thread.join(timeout=3.0)

    def test_dashboard_security_headers_origin_guard_and_crud_import_alert_apis(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vpath = pathlib.Path(tmp) / "api.vault"
            apath = pathlib.Path(tmp) / "api_audit.jsonl"
            fw = RedactionFirewall()
            audit = TamperEvidentAuditLog(apath, firewall=fw)
            vault = LocalEncryptedVault.create(
                vpath,
                "ApiMaster!2026",
                kdf_params=FAST_TEST_KDF,
                firewall=fw,
            )
            broker = SecretBroker(vault, fw, audit)
            daemon = SentinelDaemon(broker, hibp_enabled=False)
            app = create_dashboard_app(broker, daemon, auth_token="api-token-sec")

            port = _free_port()
            server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
            thread = threading.Thread(target=server.run, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{port}"
            headers = {"X-Sentinel-Token": "api-token-sec"}
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    try:
                        with urllib.request.urlopen(f"{base}/", timeout=0.5) as resp:
                            if resp.status == 200:
                                self.assertIn("script-src 'self'", resp.headers.get("Content-Security-Policy", ""))
                                self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
                                self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
                                self.assertEqual(resp.headers.get("Referrer-Policy"), "no-referrer")
                                break
                    except Exception:
                        time.sleep(0.05)

                # Static CSS/JS served cleanly
                with urllib.request.urlopen(f"{base}/static/styles.css", timeout=2.0) as css_resp:
                    self.assertEqual(css_resp.status, 200)
                with urllib.request.urlopen(f"{base}/static/app.js", timeout=2.0) as js_resp:
                    self.assertEqual(js_resp.status, 200)

                # Reject cross-site Sec-Fetch-Site and non-loopback Origin
                with self.assertRaises(urllib.error.HTTPError) as sec_ctx:
                    _http_json(
                        f"{base}/api/status",
                        headers={**headers, "Sec-Fetch-Site": "cross-site"},
                    )
                self.assertEqual(sec_ctx.exception.code, 403)

                with self.assertRaises(urllib.error.HTTPError) as orig_ctx:
                    _http_json(
                        f"{base}/api/status",
                        headers={**headers, "Origin": "https://evil.example.test"},
                    )
                self.assertEqual(orig_ctx.exception.code, 403)

                # Write-only credential creation (manual & generated)
                _, created = _http_json(
                    f"{base}/api/credentials",
                    method="POST",
                    headers=headers,
                    body={
                        "site_name": "PortalOne",
                        "login_url": "https://portal.example.test/login",
                        "username": "portal_user@example.com",
                        "password": "ManualSecret!2026",
                        "generate_password": False,
                    },
                )
                h1 = created["handle"]
                self.assertNotIn("ManualSecret!2026", json.dumps(created))
                self.assertNotIn("portal_user@example.com", json.dumps(created))

                _, created_gen = _http_json(
                    f"{base}/api/credentials",
                    method="POST",
                    headers=headers,
                    body={
                        "site_name": "GenPortal",
                        "login_url": "https://gen.example.test/login",
                        "username": "gen_user@example.com",
                        "generate_password": True,
                    },
                )
                h2 = created_gen["handle"]

                # PATCH metadata
                _, patched = _http_json(
                    f"{base}/api/credentials/{h1}",
                    method="PATCH",
                    headers=headers,
                    body={"site_name": "PortalUpdated", "change_password_url": "https://portal.example.test/pw"},
                )
                self.assertEqual(patched["site_name"], "PortalUpdated")

                # CSV import
                _, imp = _http_json(
                    f"{base}/api/import/csv",
                    method="POST",
                    headers=headers,
                    body={
                        "csv_text": "name,url,username,password,note\nShop,https://shop.example.test/login,shopper@example.com,ShopCsvPass!123,ok\n"
                    },
                )
                self.assertEqual(imp["imported_count"], 1)
                self.assertNotIn("ShopCsvPass!123", json.dumps(imp))

                # Breach alert parse
                google_sender = "no-reply@" + "accounts.google.com"
                eml = (
                    f"From: Google <{google_sender}>\r\n"
                    "Subject: Security alert: compromised password found in a data breach\r\n"
                    "Message-ID: <dash-alert@example.test>\r\n\r\n"
                    "Exposed password on https://shop.example.test/login.\r\n"
                )
                _, parsed_alert = _http_json(
                    f"{base}/api/alerts/parse",
                    method="POST",
                    headers=headers,
                    body={"eml_text": eml},
                )
                self.assertTrue(parsed_alert["detected"])
                self.assertEqual(len(parsed_alert["matched_findings"]), 1)

                # Status reflects health score and counts
                _, st = _http_json(f"{base}/api/status", headers=headers)
                self.assertEqual(st["total_credentials"], 3)
                self.assertEqual(st["compromised_count"], 1)
                self.assertLess(st["health_score"], 100)

                # Delete entry
                _, deleted = _http_json(
                    f"{base}/api/credentials/{h2}",
                    method="DELETE",
                    headers=headers,
                )
                self.assertTrue(deleted["deleted"])
            finally:
                server.should_exit = True
                thread.join(timeout=3.0)

    def test_cli_edit_remove_rekey_status_systemd_and_clean_errors(self) -> None:
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as tmp:
            vpath = str(pathlib.Path(tmp) / "cli2.vault")
            apath = str(pathlib.Path(tmp) / "cli2_audit.jsonl")
            env = {
                **os.environ,
                "VS_MASTER_1": "CliMasterOne!1",
                "VS_MASTER_2": "CliMasterTwo!2",
                "VS_ENTRY_PW": "EntrySecret!99",
                "VAULT_SENTINEL_FAST_KDF": "1",
            }
            self.assertEqual(
                runner.invoke(
                    cli_main,
                    ["init", "--vault", vpath, "--audit-log", apath, "--passphrase-env", "VS_MASTER_1"],
                    env=env,
                ).exit_code,
                0,
            )
            r_add = runner.invoke(
                cli_main,
                [
                    "add",
                    "--vault", vpath,
                    "--audit-log", apath,
                    "--passphrase-env", "VS_MASTER_1",
                    "--site", "OldSite",
                    "--login-url", "https://old.example.test/login",
                    "--username", "alice@example.com",
                    "--password-env", "VS_ENTRY_PW",
                ],
                env=env,
            )
            self.assertEqual(r_add.exit_code, 0)
            handle = [tok.split("=", 1)[1] for tok in r_add.output.split() if tok.startswith("handle=")][0]

            # Wrong passphrase produces clean ClickException error (no Python traceback)
            r_bad = runner.invoke(
                cli_main,
                ["list", "--vault", vpath, "--audit-log", apath, "--passphrase-env", "VS_MASTER_2"],
                env=env,
            )
            self.assertNotEqual(r_bad.exit_code, 0)
            self.assertNotIn("Traceback", r_bad.output)

            # Edit
            r_edit = runner.invoke(
                cli_main,
                [
                    "edit", handle,
                    "--vault", vpath,
                    "--audit-log", apath,
                    "--passphrase-env", "VS_MASTER_1",
                    "--site", "NewSite",
                    "--change-url", "https://old.example.test/pw",
                ],
                env=env,
            )
            self.assertEqual(r_edit.exit_code, 0, msg=r_edit.output)
            self.assertIn("NewSite", r_edit.output)

            # Rekey
            r_rekey = runner.invoke(
                cli_main,
                [
                    "rekey",
                    "--vault", vpath,
                    "--audit-log", apath,
                    "--passphrase-env", "VS_MASTER_1",
                    "--new-passphrase-env", "VS_MASTER_2",
                ],
                env=env,
            )
            self.assertEqual(r_rekey.exit_code, 0, msg=r_rekey.output)

            # Status with new passphrase
            r_status = runner.invoke(
                cli_main,
                ["status", "--vault", vpath, "--audit-log", apath, "--passphrase-env", "VS_MASTER_2", "--json-out"],
                env=env,
            )
            self.assertEqual(r_status.exit_code, 0, msg=r_status.output)
            status_json = json.loads(r_status.output)
            self.assertTrue(status_json["vault"]["unlocked"])
            self.assertEqual(status_json["vault"]["total_credentials"], 1)

            # Remove
            r_rm = runner.invoke(
                cli_main,
                ["remove", handle, "--vault", vpath, "--audit-log", apath, "--passphrase-env", "VS_MASTER_2", "--yes"],
                env=env,
            )
            self.assertEqual(r_rm.exit_code, 0, msg=r_rm.output)

            # Systemd unit generator
            r_unit = runner.invoke(cli_main, ["systemd-unit", "--interval", "1800"], env=env)
            self.assertEqual(r_unit.exit_code, 0)
            self.assertIn("--interval 1800", r_unit.output)

    def test_dashboard_playwright_ui_e2e(self) -> None:
        from playwright.sync_api import sync_playwright
        from vault_sentinel.browser.blind_browser import _ensure_playwright_browsers_path
        from vault_sentinel.models import RotationProgressEvent, RotationResult

        _ensure_playwright_browsers_path()
        with tempfile.TemporaryDirectory() as tmp:
            vpath = pathlib.Path(tmp) / "ui_e2e.vault"
            apath = pathlib.Path(tmp) / "ui_e2e_audit.jsonl"
            fw = RedactionFirewall()
            audit = TamperEvidentAuditLog(apath, firewall=fw)
            vault = LocalEncryptedVault.create(
                vpath,
                "UiMaster!2026",
                kdf_params=FAST_TEST_KDF,
                firewall=fw,
            )
            broker = SecretBroker(vault, fw, audit)
            daemon = SentinelDaemon(broker, hibp_enabled=False)
            coordinator = HitlCoordinator()

            app = None

            async def ui_runner(handle: str, dry_run: bool, verify_relogin: bool) -> RotationResult:
                del dry_run, verify_relogin
                app.state.active_rotations[handle] = RotationProgressEvent(
                    handle=handle,
                    stage="hitl_waiting",
                    step=2,
                    max_steps=15,
                    message="Waiting for MFA code via dashboard...",
                ).model_dump()
                reply = await coordinator.handle_prompt(
                    HitlPrompt(
                        request_id="hitl_ui_1",
                        handle=handle,
                        reason="mfa_required",
                        message="Enter authenticator code for UI Portal",
                        current_url="https://ui.example.test/mfa",
                    )
                )
                if reply == "otp:991122":
                    broker.prepare_rotation(handle)
                    broker.commit_rotation(handle)
                    return RotationResult(
                        handle=handle,
                        status="rotated",
                        steps_taken=3,
                        verified_relogin=True,
                        message="Rotated via Playwright UI HITL flow",
                    )
                return RotationResult(
                    handle=handle,
                    status="aborted",
                    steps_taken=2,
                    verified_relogin=False,
                    message="Aborted",
                )

            app = create_dashboard_app(
                broker,
                daemon,
                auth_token="ui-e2e-token-123",
                rotation_runner=ui_runner,
                hitl_coordinator=coordinator,
            )
            port = _free_port()
            server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
            thread = threading.Thread(target=server.run, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{port}"
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    try:
                        with urllib.request.urlopen(f"{base}/", timeout=0.5) as resp:
                            if resp.status == 200:
                                break
                    except Exception:
                        time.sleep(0.05)

                console_errors: list[str] = []
                page_errors: list[str] = []
                external_requests: list[str] = []

                with sync_playwright() as p:
                    browser = p.chromium.launch(headless=True)
                    page = browser.new_page()
                    page.on(
                        "console",
                        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
                    )
                    page.on("pageerror", lambda exc: page_errors.append(str(exc)))
                    page.on(
                        "request",
                        lambda req: external_requests.append(req.url)
                        if not req.url.startswith(base)
                        else None,
                    )

                    page.goto(f"{base}/", wait_until="networkidle")
                    page.locator("#empty-add-btn").wait_for(state="visible", timeout=5000)

                    # Add credential via UI modal (manual password, write-only)
                    page.click("#empty-add-btn")
                    page.fill("#cred-site-name", "UI Portal")
                    page.fill("#cred-login-url", "https://ui.example.test/login")
                    page.fill("#cred-username", "ui_user@example.com")
                    page.uncheck("#cred-gen-pw")
                    page.fill("#cred-password", "UiSecretPass!2025")
                    page.click("#cred-modal-submit")

                    row = page.locator("#cred-rows tr").first
                    row.wait_for(state="visible", timeout=5000)
                    self.assertIn("UI Portal", row.inner_text())
                    self.assertIn("u***@example.com", row.inner_text())

                    # Trigger rotation and confirm HITL banner surfaces automatically via fast polling (no Refresh click)
                    row.locator('button[data-cred-action="rotate"]').click()
                    otp_input = page.locator("#otp-hitl_ui_1")
                    otp_input.wait_for(state="visible", timeout=5000)
                    otp_input.fill("991122")
                    page.locator('button[data-hitl-action="approve"][data-request-id="hitl_ui_1"]').click()

                    page.wait_for_function(
                        "() => document.getElementById('toast').textContent.includes('rotated')",
                        timeout=5000,
                    )

                    dom_html = page.content()
                    dom_text = page.locator("body").inner_text()
                    for secret in ("UiMaster!2026", "UiSecretPass!2025", "ui_user@example.com", "991122"):
                        self.assertNotIn(secret, dom_html)
                        self.assertNotIn(secret, dom_text)

                    browser.close()

                self.assertEqual(console_errors, [], msg=f"Console errors: {console_errors}")
                self.assertEqual(page_errors, [], msg=f"Page errors: {page_errors}")
                self.assertEqual(external_requests, [], msg=f"External requests: {external_requests}")
            finally:
                server.should_exit = True
                thread.join(timeout=3.0)

    def test_remediation_api_and_cli_plan_auto_rotate(self) -> None:
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as tmp:
            vpath = pathlib.Path(tmp) / "rem.vault"
            apath = pathlib.Path(tmp) / "rem_audit.jsonl"
            env = {
                **os.environ,
                "VS_REM_MASTER": "RemMaster!2026",
                "VS_REM_PW": "short1",
                "VAULT_SENTINEL_FAST_KDF": "1",
            }
            self.assertEqual(
                runner.invoke(
                    cli_main,
                    ["init", "--vault", str(vpath), "--audit-log", str(apath), "--passphrase-env", "VS_REM_MASTER"],
                    env=env,
                ).exit_code,
                0,
            )
            self.assertEqual(
                runner.invoke(
                    cli_main,
                    [
                        "add",
                        "--vault", str(vpath),
                        "--audit-log", str(apath),
                        "--passphrase-env", "VS_REM_MASTER",
                        "--site", "WeakPortal",
                        "--login-url", "https://weak.example.test/login",
                        "--username", "weak@example.com",
                        "--password-env", "VS_REM_PW",
                    ],
                    env=env,
                ).exit_code,
                0,
            )
            self.assertEqual(
                runner.invoke(
                    cli_main,
                    ["scan", "--vault", str(vpath), "--audit-log", str(apath), "--passphrase-env", "VS_REM_MASTER", "--no-hibp"],
                    env=env,
                ).exit_code,
                0,
            )

            r_plan = runner.invoke(
                cli_main,
                ["plan", "--vault", str(vpath), "--audit-log", str(apath), "--passphrase-env", "VS_REM_MASTER", "--min-severity", "medium", "--json-out"],
                env=env,
            )
            self.assertEqual(r_plan.exit_code, 0, msg=r_plan.output)
            plan_json = json.loads(r_plan.output)
            self.assertEqual(plan_json["actionable_count"], 1)
            self.assertEqual(plan_json["items"][0]["site_name"], "WeakPortal")

            r_auto = runner.invoke(
                cli_main,
                ["auto-rotate", "--vault", str(vpath), "--audit-log", str(apath), "--passphrase-env", "VS_REM_MASTER", "--min-severity", "medium", "--dry-run", "--json-out"],
                env=env,
            )
            self.assertEqual(r_auto.exit_code, 0, msg=r_auto.output)
            auto_json = json.loads(r_auto.output)
            self.assertEqual(auto_json["dry_run"], 1)
            self.assertNotIn("short1", r_auto.output)

            # Verify dashboard remediation endpoints too
            fw = RedactionFirewall()
            audit = TamperEvidentAuditLog(apath, firewall=fw)
            vault = LocalEncryptedVault.open(vpath, "RemMaster!2026", firewall=fw)
            broker = SecretBroker(vault, fw, audit)
            daemon = SentinelDaemon(broker, hibp_enabled=False)
            app = create_dashboard_app(broker, daemon, auth_token="rem-token-123")
            port = _free_port()
            server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
            thread = threading.Thread(target=server.run, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{port}"
            headers = {"X-Sentinel-Token": "rem-token-123"}
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    try:
                        with urllib.request.urlopen(f"{base}/", timeout=0.5) as resp:
                            if resp.status == 200:
                                break
                    except Exception:
                        time.sleep(0.05)

                _, dash_plan = _http_json(f"{base}/api/remediation/plan?min_severity=medium", headers=headers)
                self.assertEqual(dash_plan["actionable_count"], 1)

                _, dash_run = _http_json(
                    f"{base}/api/remediation/run",
                    method="POST",
                    headers=headers,
                    body={"min_severity": "medium", "dry_run": True},
                )
                self.assertEqual(dash_run["dry_run"], 1)
                self.assertNotIn("short1", json.dumps([dash_plan, dash_run]))
            finally:
                server.should_exit = True
                thread.join(timeout=3.0)
                vault.lock()

