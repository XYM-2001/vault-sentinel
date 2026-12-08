"""Comprehensive tests for Zero-Friction Config, Unified Briefing & Doctor,
Shadow DOM & Self-Learning Rotation URLs, 30 MCP Tools, Batch Broker Opt-Outs,
Unified Daemon Scanning, and Dashboard Clipboard/Assisted Rotation UX.
"""

from __future__ import annotations

import asyncio
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import pathlib
import socket
import stat
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

from click.testing import CliRunner
import uvicorn

from vault_sentinel.audit import TamperEvidentAuditLog
from vault_sentinel.briefing import SecurityBriefingService, run_environment_doctor
from vault_sentinel.broker import SecretBroker
from vault_sentinel.browser.blind_browser import BlindBrowserSession
from vault_sentinel.cli import main as cli_main
from vault_sentinel.clipboard import EphemeralClipboard
from vault_sentinel.config import load_config, reset_config, update_config
from vault_sentinel.crypto import FAST_TEST_KDF
from vault_sentinel.daemon import SentinelDaemon
from vault_sentinel.dashboard.app import create_dashboard_app
from vault_sentinel.identity import IdentityShieldService
from vault_sentinel.mcp_server import VaultSentinelMCPServer
from vault_sentinel.models import IdentityProfile, PasswordPolicy
from vault_sentinel.redaction import RedactionFirewall
from vault_sentinel.vault.local import LocalEncryptedVault


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _FakeClipboardBackend:
    """In-memory clipboard backend for zero-knowledge local copy tests."""

    def __init__(self) -> None:
        self.value = ""
        self.writes: list[str] = []

    def write(self, text: str) -> None:
        self.value = text
        self.writes.append(text)

    def read(self) -> str:
        return self.value


class _ShadowAndCaptchaSite:
    """Local HTTP test site serving Shadow DOM password form, CAPTCHA gate, and simple change flow."""

    def __init__(self) -> None:
        self.port = _free_port()
        self.last_submitted: dict[str, str] = {}
        site = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                del fmt, args

            def _send(self, code: int, html: str) -> None:
                body = html.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                if self.path == "/login":
                    self._send(
                        200,
                        """<!doctype html><html><head><title>Demo Login</title></head><body>
                        <h1>Sign In</h1>
                        <form action="/security/change-password" method="get">
                          <label for="u">Username</label><input id="u" name="username" type="email" />
                          <label for="p">Password</label><input id="p" name="password" type="password" />
                          <button id="login-btn" type="submit">Sign In</button>
                        </form>
                        </body></html>""",
                    )
                    return

                if self.path.startswith("/security/change-password"):
                    self._send(
                        200,
                        """<!doctype html><html><head><title>Update Password</title></head><body>
                        <h1>Change Your Password</h1>
                        <form action="/changed" method="post">
                          <label for="cur">Current Password</label>
                          <input id="cur" name="current_password" type="password" autocomplete="current-password" />
                          <label for="npw">New Password</label>
                          <input id="npw" name="new_password" type="password" autocomplete="new-password" />
                          <button id="save-btn" type="submit">Update Password</button>
                        </form>
                        </body></html>""",
                    )
                    return

                if self.path == "/shadow-change":
                    self._send(
                        200,
                        """<!doctype html><html><head><title>Shadow DOM Password Form</title></head><body>
                        <h1>Web Component Security Settings</h1>
                        <sentinel-pw-form id="pw-host"></sentinel-pw-form>
                        <script>
                          const host = document.getElementById('pw-host');
                          const root = host.attachShadow({ mode: 'open' });
                          root.innerHTML = `
                            <form id="shadow-form">
                              <label for="shadow-cur">Current Password</label>
                              <input id="shadow-cur" name="current_password" type="password" />
                              <label for="shadow-new">New Password</label>
                              <input id="shadow-new" name="new_password" type="password" autocomplete="new-password" />
                              <label for="shadow-confirm">Confirm Password</label>
                              <input id="shadow-confirm" name="confirm_password" type="password" autocomplete="new-password" />
                              <button id="shadow-save" type="button">Save Password</button>
                            </form>
                          `;
                        </script>
                        </body></html>""",
                    )
                    return

                if self.path == "/captcha-gate":
                    self._send(
                        200,
                        """<!doctype html><html><head><title>Security Check</title></head><body>
                        <h1>Please verify you are human</h1>
                        <div class="cf-turnstile" data-sitekey="demo-sitekey"></div>
                        <input id="u" type="email" name="email" />
                        <input id="p" type="password" name="password" />
                        </body></html>""",
                    )
                    return

                self._send(404, "<h1>Not Found</h1>")

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8", errors="ignore")
                site.last_submitted["raw"] = raw
                self._send(
                    200,
                    "<!doctype html><html><head><title>Done</title></head><body><h1>Password updated successfully</h1></body></html>",
                )

        self._server = HTTPServer(("127.0.0.1", self.port), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


class EnhancementsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.vault_path = self.root / "test.vault"
        self.audit_path = self.root / "audit.jsonl"
        self.config_path = self.root / "config.json"
        self.pass_file = self.root / "passphrase.txt"
        self.passphrase = "Enhance-Master-Pass-2026!"
        self.pass_file.write_text(self.passphrase + "\n", encoding="utf-8")
        os.chmod(self.pass_file, 0o600)

        self.firewall = RedactionFirewall()
        self.audit = TamperEvidentAuditLog(self.audit_path, firewall=self.firewall)
        self.vault = LocalEncryptedVault.create(
            self.vault_path,
            self.passphrase,
            kdf_params=FAST_TEST_KDF,
            firewall=self.firewall,
        )
        self.broker = SecretBroker(self.vault, self.firewall, self.audit, allow_localhost=True)

    def tearDown(self) -> None:
        self.vault.lock()
        self.tmp.cleanup()

    def _seed_sample_data(self) -> tuple[str, str]:
        v1 = self.vault.add_entry(
            site_name="T-Mobile Wireless",
            login_url="https://account.example.com/login",
            username="casey.tester@example.com",
            password="ReusedWeakPassword1!",
        )
        self.vault.update_scan_status(
            v1.handle,
            compromised=True,
            breach_count=12,
            alert_source="hibp",
            hygiene_issues=["reused_password"],
        )
        v2 = self.vault.add_entry(
            site_name="Shop Example",
            login_url="https://shop.example.org/signin",
            username="casey.tester@example.com",
            password="ReusedWeakPassword1!",
        )
        self.vault.update_scan_status(
            v2.handle,
            compromised=False,
            hygiene_issues=["reused_password", "short_password"],
        )
        id_svc = IdentityShieldService(self.broker)
        id_svc.set_profile(
            IdentityProfile(
                full_name="Casey Tester",
                phone_numbers=["555-019-2837"],
                email_addresses=["casey.tester@example.com"],
                street_address="742 Evergreen Terrace",
                city="Springfield",
                state_region="CA",
                postal_code="90001",
            )
        )
        id_svc.log_spam_incident(
            channel="phone_call",
            caller_known_pii=["full_name", "phone_number"],
            impersonated_org="carrier",
            caller_last4="2837",
        )
        id_svc.scan_identity()
        return v1.handle, v2.handle

    def test_config_persistence_and_secret_rejection(self) -> None:
        cfg, saved = update_config(
            {
                "vault": str(self.vault_path),
                "audit_log": str(self.audit_path),
                "passphrase_file": str(self.pass_file),
                "browser_channel": "chrome",
                "provider": "deterministic",
                "clipboard_ttl": 30,
            },
            path=self.config_path,
        )
        self.assertEqual(saved, self.config_path)
        self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o600)
        reloaded = load_config(self.config_path)
        self.assertEqual(reloaded.vault, str(self.vault_path))
        self.assertEqual(reloaded.browser_channel, "chrome")
        self.assertEqual(reloaded.clipboard_ttl, 30)

        for forbidden in ("passphrase", "master_passphrase", "password", "api_key", "gemini_api_key", "token"):
            with self.assertRaises(ValueError):
                update_config({forbidden: "should-never-save"}, path=self.config_path)

        self.assertTrue(reset_config(self.config_path))
        self.assertFalse(self.config_path.exists())
        self.assertIsNone(load_config(self.config_path).vault)

    def test_cli_config_eliminates_repeated_flags(self) -> None:
        self._seed_sample_data()
        runner = CliRunner()
        env = {
            "VAULT_SENTINEL_CONFIG": str(self.config_path),
            "VAULT_SENTINEL_VAULT": "",
            "VAULT_SENTINEL_AUDIT_LOG": "",
            "VAULT_SENTINEL_PASSPHRASE": "",
            "VAULT_SENTINEL_PASSPHRASE_FILE": "",
        }
        r_set = runner.invoke(
            cli_main,
            [
                "config",
                "set",
                "--vault",
                str(self.vault_path),
                "--audit-log",
                str(self.audit_path),
                "--passphrase-file",
                str(self.pass_file),
                "--browser-channel",
                "chrome",
                "--clipboard-ttl",
                "30",
            ],
            env=env,
        )
        self.assertEqual(r_set.exit_code, 0, r_set.output)

        # Now run list, briefing, doctor, and mcp-config with ZERO repeated path/passphrase flags!
        r_list = runner.invoke(cli_main, ["list"], env=env)
        self.assertEqual(r_list.exit_code, 0, r_list.output)
        self.assertIn("T-Mobile Wireless", r_list.output)
        self.assertNotIn("ReusedWeakPassword1!", r_list.output)

        r_brief = runner.invoke(cli_main, ["briefing", "--json-out"], env=env)
        self.assertEqual(r_brief.exit_code, 0, r_brief.output)
        brief_json = json.loads(r_brief.output)
        self.assertIn("combined_score", brief_json)
        self.assertNotIn("Casey Tester", r_brief.output)
        self.assertNotIn("555-019-2837", r_brief.output)

        r_mcp = runner.invoke(cli_main, ["mcp-config"], env=env)
        self.assertEqual(r_mcp.exit_code, 0, r_mcp.output)
        mcp_json = json.loads(r_mcp.output)
        args = mcp_json["mcpServers"]["vault-sentinel"]["args"]
        self.assertIn("--passphrase-file", args)
        self.assertIn("--browser-channel", args)
        self.assertIn("chrome", args)

        r_reset = runner.invoke(cli_main, ["config", "reset"], env=env)
        self.assertEqual(r_reset.exit_code, 0, r_reset.output)

    def test_unified_briefing_and_environment_doctor(self) -> None:
        h1, _ = self._seed_sample_data()
        brief = SecurityBriefingService(self.broker).build_briefing(max_actions=15)
        self.assertGreaterEqual(brief.combined_score, 0)
        self.assertLessEqual(brief.combined_score, 100)
        self.assertTrue(brief.audit_chain_valid)
        self.assertEqual(brief.compromised_credentials, 1)
        self.assertTrue(brief.identity_profile_configured)
        self.assertGreater(len(brief.quick_wins), 0)

        domains = {a.domain for a in brief.top_actions}
        self.assertEqual(domains, {"credential", "identity"})

        # Verify no duplicate handles across merged credential + identity actions
        handles_seen = [a.handle for a in brief.top_actions if a.handle]
        self.assertEqual(len(handles_seen), len(set(handles_seen)))
        self.assertIn(h1, handles_seen)

        # Strict zero-knowledge check
        dumped = json.dumps(brief.model_dump())
        for secret in ("ReusedWeakPassword1!", "Casey Tester", "555-019-2837", "casey.tester@example.com", "742 Evergreen"):
            self.assertNotIn(secret, dumped)

        # Doctor diagnostics & permissive passphrase file warning
        os.chmod(self.pass_file, 0o644)
        doc = run_environment_doctor(
            vault_path=self.vault_path,
            audit_log_path=self.audit_path,
            passphrase_file=self.pass_file,
        )
        by_name = {c["name"]: c for c in doc["checks"]}
        self.assertEqual(by_name["python"]["status"], "ok")
        self.assertEqual(by_name["vault_file"]["status"], "ok")
        self.assertEqual(by_name["audit_chain"]["status"], "ok")
        self.assertEqual(by_name["passphrase_file"]["status"], "warn")
        self.assertEqual(by_name["playwright"]["status"], "ok")

        runner = CliRunner()
        r_doc = runner.invoke(
            cli_main,
            ["doctor", "--vault", str(self.vault_path), "--audit-log", str(self.audit_path), "--json-out"],
            env={"VAULT_SENTINEL_CONFIG": str(self.config_path)},
        )
        self.assertEqual(r_doc.exit_code, 0, r_doc.output)
        self.assertIn("checks", json.loads(r_doc.output))

    def test_shadow_dom_inspection_fill_and_captcha_assisted_fallback_playwright(self) -> None:
        site = _ShadowAndCaptchaSite()
        site.start()
        try:
            view = self.vault.add_entry(
                site_name="Shadow Demo",
                login_url=f"{site.base_url}/shadow-change",
                username="shadow.user@example.com",
                password="ShadowOldPassword!99",
            )
            self.broker.prepare_rotation(view.handle, PasswordPolicy(length=20, include_symbols=True))
            staged_pw = self.vault.get_trusted_entry(view.handle).pending_password or ""
            self.assertTrue(len(staged_pw) == 20)

            async def _run() -> tuple[dict, dict, str]:
                async with BlindBrowserSession(self.broker, headless=True) as browser:
                    shadow_summary = await browser.navigate(f"{site.base_url}/shadow-change", view.handle)
                    pw_inputs = [i for i in shadow_summary["inputs"] if i["type"] == "password"]
                    self.assertTrue(shadow_summary.get("shadow_dom_detected"))
                    self.assertEqual(len(pw_inputs), 3)
                    new_pw_inp = next(i for i in pw_inputs if "shadow-new" in i["selector"])
                    self.assertIn(">>", new_pw_inp["selector"])

                    fill_res = await browser.fill_secret(new_pw_inp["selector"], view.handle, "pending_password")
                    self.assertTrue(fill_res["filled"])
                    self.assertNotIn(staged_pw, json.dumps(fill_res))

                    dom_val = await browser.page.evaluate(
                        "() => document.getElementById('pw-host').shadowRoot.getElementById('shadow-new').value"
                    )

                    captcha_summary = await browser.navigate(f"{site.base_url}/captcha-gate", view.handle)
                    return shadow_summary, captcha_summary, dom_val

            shadow_sum, captcha_sum, dom_val = asyncio.run(_run())
            self.assertEqual(dom_val, staged_pw)
            self.assertNotIn(staged_pw, json.dumps(shadow_sum))
            self.assertEqual(captcha_sum.get("hitl_blocker"), "captcha_detected")
            self.assertEqual(captcha_sum.get("recommended_fallback"), "assisted")
        finally:
            site.stop()

    def test_mcp_30_tools_briefing_edit_metadata_and_auto_learn_change_url(self) -> None:
        site = _ShadowAndCaptchaSite()
        site.start()
        try:
            self._seed_sample_data()
            demo_view = self.vault.add_entry(
                site_name="LearnURL App",
                login_url=f"{site.base_url}/login",
                username="learner@example.com",
                password="LearnOldPassword!42",
            )
            self.assertIsNone(demo_view.change_password_url)

            server = VaultSentinelMCPServer(self.broker, headless=True, default_hibp_enabled=False)
            self.assertEqual(len(server.list_tools()), 30)

            async def _run_mcp() -> None:
                try:
                    # 1. sentinel_briefing
                    brief_res, is_err = await server.call_tool("sentinel_briefing", {"max_actions": 10})
                    self.assertFalse(is_err, brief_res)
                    self.assertIn("combined_score", brief_res)
                    self.assertNotIn("Casey Tester", json.dumps(brief_res))
                    self.assertNotIn("LearnOldPassword!42", json.dumps(brief_res))

                    # 2. vault_edit_metadata (add sibling domain + note)
                    edit_res, is_err = await server.call_tool(
                        "vault_edit_metadata",
                        {
                            "handle": demo_view.handle,
                            "add_allowed_domain": "sso.example.com",
                            "notes_redacted": "Added SSO domain",
                        },
                    )
                    self.assertFalse(is_err, edit_res)
                    self.assertIn("sso.example.com", edit_res["credential"]["allowed_domains"])
                    self.assertIn("127.0.0.1", edit_res["credential"]["allowed_domains"])

                    # 3. Auto-learn change_password_url during Playwright MCP rotation commit
                    start_res, is_err = await server.call_tool("rotation_start", {"handle": demo_view.handle})
                    self.assertFalse(is_err, start_res)
                    sid = start_res["session_id"]

                    nav_res, is_err = await server.call_tool(
                        "browser_navigate",
                        {"session_id": sid, "url": f"{site.base_url}/security/change-password"},
                    )
                    self.assertFalse(is_err, nav_res)

                    fin_res, is_err = await server.call_tool(
                        "rotation_finish",
                        {"session_id": sid, "success": True, "verify_relogin": False, "summary": "Changed via MCP"},
                    )
                    self.assertFalse(is_err, fin_res)
                    self.assertEqual(fin_res["status"], "rotated")
                    expected_url = f"{site.base_url}/security/change-password"
                    self.assertEqual(fin_res.get("learned_change_password_url"), expected_url)
                    self.assertEqual(
                        self.vault.get_blind_view(demo_view.handle).change_password_url,
                        expected_url,
                    )
                finally:
                    await server.close()

            asyncio.run(_run_mcp())
            events = [e["event_type"] for e in self.audit.recent(limit=50)]
            self.assertIn("rotation.change_url_learned", events)
        finally:
            site.stop()

    def test_cli_identity_optout_batch_and_unified_daemon_scan(self) -> None:
        self._seed_sample_data()
        alerts_dir = self.root / "alerts"
        alerts_dir.mkdir()
        (alerts_dir / "breach.eml").write_text(
            "From: security@example.com\n"
            "Subject: Dark Web Breach Alert\n\n"
            "Your phone number 555-019-2837 and home address were exposed in a data broker breach.\n",
            encoding="utf-8",
        )

        # Unified daemon scan should also run Identity Shield scan
        daemon = SentinelDaemon(self.broker, alerts_dir=alerts_dir, hibp_enabled=False)
        daemon.run_once()
        events = self.audit.recent(limit=30)
        daemon_ev = next(e for e in reversed(events) if e["event_type"] == "daemon.scan_completed")
        self.assertIn("identity_new_exposures", daemon_ev["details"])
        self.assertIn("identity_rechecks_due", daemon_ev["details"])

        # CLI batch opt-out campaign across critical brokers
        runner = CliRunner()
        res = runner.invoke(
            cli_main,
            [
                "identity",
                "opt-out-batch",
                "--vault",
                str(self.vault_path),
                "--audit-log",
                str(self.audit_path),
                "--passphrase-file",
                str(self.pass_file),
                "--tier",
                "critical",
                "--no-open",
            ],
            input="r\nv\nq\n",
            env={"VAULT_SENTINEL_CONFIG": str(self.config_path)},
        )
        self.assertEqual(res.exit_code, 0, res.output)
        self.assertIn("Campaign finished: updated 2/", res.output)
        self.assertNotIn("Casey Tester", res.output)
        self.assertNotIn("555-019-2837", res.output)

    def test_dashboard_briefing_clipboard_and_assisted_endpoints(self) -> None:
        h1, _ = self._seed_sample_data()
        fake_backend = _FakeClipboardBackend()
        fake_clip = EphemeralClipboard(writer=fake_backend.write, reader=fake_backend.read)
        daemon = SentinelDaemon(self.broker, hibp_enabled=False)
        token = "test-enhance-token-123"
        app = create_dashboard_app(
            self.broker,
            daemon,
            auth_token=token,
            clipboard=fake_clip,
        )
        port = _free_port()
        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()

        base = f"http://127.0.0.1:{port}"
        for _ in range(40):
            try:
                req = urllib.request.Request(f"{base}/api/status", headers={"X-Sentinel-Token": token})
                with urllib.request.urlopen(req, timeout=1) as resp:
                    if resp.status == 200:
                        break
            except Exception:
                time.sleep(0.05)

        def _req(method: str, path: str, body: dict | None = None) -> dict:
            data = json.dumps(body).encode("utf-8") if body is not None else None
            headers = {"X-Sentinel-Token": token}
            if data is not None:
                headers["Content-Type"] = "application/json"
            req = urllib.request.Request(f"{base}{path}", data=data, headers=headers, method=method)
            with urllib.request.urlopen(req, timeout=5) as resp:
                return json.loads(resp.read().decode("utf-8"))

        try:
            # 1. GET /api/briefing
            brief = _req("GET", "/api/briefing")
            self.assertIn("combined_score", brief)
            self.assertGreater(len(brief["top_actions"]), 0)
            self.assertNotIn("Casey Tester", json.dumps(brief))
            self.assertNotIn("ReusedWeakPassword1!", json.dumps(brief))

            # 2. POST /api/identity/clipboard/copy (zero PII over HTTP; raw value written only to local clipboard)
            clip_phone = _req("POST", "/api/identity/clipboard/copy", {"field": "phone_number"})
            self.assertTrue(clip_phone["clipboard_loaded"])
            self.assertNotIn("555-019-2837", json.dumps(clip_phone))
            self.assertEqual(fake_backend.value, "555-019-2837")

            clip_ccpa = _req(
                "POST",
                "/api/identity/clipboard/copy",
                {"field": "ccpa_letter", "broker_id": "whitepages"},
            )
            self.assertTrue(clip_ccpa["clipboard_loaded"])
            self.assertNotIn("Casey Tester", json.dumps(clip_ccpa))
            self.assertIn("Casey Tester", fake_backend.value)
            self.assertIn("Whitepages", fake_backend.value)

            # 3. Assisted rotation flow via dashboard endpoints
            old_pw = self.vault.get_trusted_entry(h1).current_password
            ast_start = _req("POST", f"/api/credentials/{h1}/assisted/start", {"copy_to_clipboard": True})
            self.assertTrue(ast_start["clipboard_loaded"])
            staged_pw = self.vault.get_trusted_entry(h1).pending_password or ""
            self.assertEqual(fake_backend.value, staged_pw)
            self.assertNotIn(staged_pw, json.dumps(ast_start))
            self.assertNotIn(old_pw, json.dumps(ast_start))

            ast_old = _req("POST", f"/api/credentials/{h1}/assisted/copy", {"slot": "current_password"})
            self.assertTrue(ast_old["clipboard_loaded"])
            self.assertEqual(fake_backend.value, old_pw)
            self.assertNotIn(old_pw, json.dumps(ast_old))

            ast_regen = _req("POST", f"/api/credentials/{h1}/assisted/copy", {"regenerate": True})
            self.assertTrue(ast_regen["regenerated"])
            regen_pw = self.vault.get_trusted_entry(h1).pending_password or ""
            self.assertNotEqual(regen_pw, staged_pw)
            self.assertEqual(fake_backend.value, regen_pw)
            self.assertNotIn(regen_pw, json.dumps(ast_regen))

            ast_fin = _req("POST", f"/api/credentials/{h1}/assisted/finish", {"success": True})
            self.assertEqual(ast_fin["status"], "rotated")
            self.assertEqual(self.vault.get_trusted_entry(h1).current_password, regen_pw)
            self.assertEqual(fake_backend.value, "")
        finally:
            fake_clip.close()
            server.should_exit = True
            thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
