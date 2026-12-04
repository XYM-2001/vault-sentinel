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

