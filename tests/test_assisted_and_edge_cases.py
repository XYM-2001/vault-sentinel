"""Tests for EphemeralClipboard, assisted system-browser rotation, smart re-login, and CSV --update-existing."""

from __future__ import annotations

import json
import os
import pathlib
import tempfile
import time
import unittest
from unittest.mock import patch

from click.testing import CliRunner

from vault_sentinel.agent import (
    _pick_login_submit_action,
    _pick_login_username_input,
    verify_relogin_detailed,
)
from vault_sentinel.audit import TamperEvidentAuditLog
from vault_sentinel.broker import DomainPinningError, SecretBroker
from vault_sentinel.browser.blind_browser import normalize_browser_channel
from vault_sentinel.cli import main as cli_main
from vault_sentinel.clipboard import EphemeralClipboard
from vault_sentinel.crypto import FAST_TEST_KDF
from vault_sentinel.mcp_server import VaultSentinelMCPServer, generate_mcp_client_config
from vault_sentinel.redaction import RedactionFirewall
from vault_sentinel.vault.importers import ChromeCSVImporter
from vault_sentinel.vault.local import LocalEncryptedVault


class _FakeCtx:
    async def close(self) -> None:
        return None


class _FakeBrowserForRelogin:
    """Minimal BlindBrowserSession stub to exercise verify_relogin_detailed edge cases."""

    def __init__(self, navigate_summary: dict, click_summary: dict | None = None) -> None:
        self._navigate_summary = navigate_summary
        self._click_summary = click_summary or navigate_summary
        self.filled: list[tuple[str, str]] = []
        self.clicked: list[str] = []

    async def new_clean_page(self) -> tuple[_FakeCtx, object]:
        return _FakeCtx(), object()

    async def navigate(self, url: str, handle: str, *, target_page: object = None) -> dict:
        del url, handle, target_page
        return dict(self._navigate_summary)

    async def dismiss_overlays(self, *, handle: str | None = None, target_page: object = None) -> dict:
        del handle, target_page
        return dict(self._navigate_summary)

    async def fill_secret(self, selector: str, handle: str, slot: str, *, target_page: object = None) -> dict:
        del handle, target_page
        self.filled.append((selector, slot))
        return {"filled": True}

    async def click(self, selector: str, *, handle: str | None = None, target_page: object = None) -> dict:
        del handle, target_page
        self.clicked.append(selector)
        return dict(self._click_summary)

    async def __aexit__(self, exc_type, exc, tb) -> None:
        return None


class AssistedAndEdgeCaseTests(unittest.IsolatedAsyncioTestCase):
    def test_ephemeral_clipboard_hash_guarded_clear_and_ttl(self) -> None:
        store = {"val": ""}
        clip = EphemeralClipboard(
            reader=lambda: store["val"],
            writer=lambda v: store.__setitem__("val", v),
        )
        try:
            eff = clip.copy_ephemeral("SuperSecret!Clip1", ttl_seconds=60)
            self.assertEqual(eff, 60)
            self.assertEqual(store["val"], "SuperSecret!Clip1")
            # Clears when unchanged
            self.assertTrue(clip.clear_if_matching())
            self.assertEqual(store["val"], "")

            # Does NOT clobber unrelated text copied by the user afterward
            clip.copy_ephemeral("SuperSecret!Clip2", ttl_seconds=60)
            store["val"] = "UserCopiedSomethingElse"
            self.assertFalse(clip.clear_if_matching())
            self.assertEqual(store["val"], "UserCopiedSomethingElse")

            # Verify TTL clamping bounds
            self.assertEqual(clip.copy_ephemeral("TempSecret!3", ttl_seconds=1), 5)
            self.assertEqual(clip.copy_ephemeral("TempSecret!4", ttl_seconds=999), 300)
            self.assertTrue(clip.clear_if_matching())
            self.assertEqual(store["val"], "")
        finally:
            clip.close()

    async def test_mcp_assisted_rotation_copy_regen_commit_abort_and_zero_knowledge(self) -> None:
        master = "AssistedMaster!2026"
        username = "assisted_user@example.com"
        old_pw = "BreachedOldPass!99"
        clip_store = {"val": ""}
        opened_urls: list[str] = []

        clip = EphemeralClipboard(
            reader=lambda: clip_store["val"],
            writer=lambda v: clip_store.__setitem__("val", v),
        )

        with tempfile.TemporaryDirectory() as td:
            vpath = pathlib.Path(td) / "assisted.vault"
            apath = pathlib.Path(td) / "audit.jsonl"
            fw = RedactionFirewall()
            audit = TamperEvidentAuditLog(apath, firewall=fw)
            vault = LocalEncryptedVault.create(vpath, master, kdf_params=FAST_TEST_KDF, firewall=fw)
            e1 = vault.add_entry(
                site_name="StrictSite",
                login_url="https://strict.example.com/accounts/login/",
                change_password_url="https://strict.example.com/accounts/password/change/",
                username=username,
                password=old_pw,
            )
            e2 = vault.add_entry(
                site_name="OtherSite",
                login_url="https://other.example.org/login",
                username="other@example.org",
                password=old_pw,
            )
            vault.update_scan_status(e1.handle, compromised=True, breach_count=138890, alert_source="hibp")
            broker = SecretBroker(vault, fw, audit)
            server = VaultSentinelMCPServer(
                broker,
                headless=True,
                default_hibp_enabled=False,
                clipboard=clip,
                system_browser_opener=lambda u: opened_urls.append(u) or True,
            )

            try:
                # 1. Start assisted rotation
                start_resp = await server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "rotation_assisted_start",
                            "arguments": {"handle": e1.handle, "clipboard_ttl_seconds": 30},
                        },
                    }
                )
                assert start_resp is not None
                self.assertFalse(start_resp["result"]["isError"])
                start_data = json.loads(start_resp["result"]["content"][0]["text"])
                sid = start_data["session_id"]
                self.assertEqual(start_data["mode"], "assisted")
                self.assertTrue(start_data["browser_opened"])
                self.assertTrue(start_data["clipboard_loaded"])
                self.assertEqual(opened_urls, ["https://strict.example.com/accounts/password/change/"])

                staged_pw = vault.get_trusted_entry(e1.handle).pending_password
                assert staged_pw is not None
                self.assertEqual(clip_store["val"], staged_pw)

                # Browser tools refuse assisted sessions cleanly
                bad_click = await server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "browser_click", "arguments": {"session_id": sid, "selector": "#btn"}},
                    }
                )
                assert bad_click is not None
                self.assertTrue(bad_click["result"]["isError"])

                # 2. Copy current_password & username locally to clipboard without exposing via MCP
                copy_old = await server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "rotation_assisted_copy",
                            "arguments": {"session_id": sid, "slot": "current_password"},
                        },
                    }
                )
                assert copy_old is not None
                self.assertFalse(copy_old["result"]["isError"])
                self.assertEqual(clip_store["val"], old_pw)

                copy_user = await server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "rotation_assisted_copy",
                            "arguments": {"session_id": sid, "slot": "username"},
                        },
                    }
                )
                assert copy_user is not None
                self.assertEqual(clip_store["val"], username)

                # 3. Regenerate candidate automatically refreshes clipboard with adapted password
                regen_resp = await server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {
                            "name": "rotation_regenerate_candidate",
                            "arguments": {
                                "session_id": sid,
                                "length": 16,
                                "include_symbols": False,
                                "reason": "site disallows symbols",
                            },
                        },
                    }
                )
                assert regen_resp is not None
                regen_data = json.loads(regen_resp["result"]["content"][0]["text"])
                self.assertTrue(regen_data["clipboard_refreshed"])
                adapted_pw = vault.get_trusted_entry(e1.handle).pending_password
                assert adapted_pw is not None
                self.assertEqual(len(adapted_pw), 16)
                self.assertTrue(adapted_pw.isalnum())
                self.assertEqual(clip_store["val"], adapted_pw)

                # 4. Finish commits rotation, clears clipboard, archives old password, clears compromised
                finish_resp = await server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 6,
                        "method": "tools/call",
                        "params": {
                            "name": "rotation_finish",
                            "arguments": {
                                "session_id": sid,
                                "success": True,
                                "summary": "User updated password in Chrome",
                            },
                        },
                    }
                )
                assert finish_resp is not None
                finish_data = json.loads(finish_resp["result"]["content"][0]["text"])
                self.assertEqual(finish_data["status"], "rotated")
                self.assertEqual(finish_data["mode"], "assisted")
                self.assertEqual(clip_store["val"], "")

                trusted_after = vault.get_trusted_entry(e1.handle)
                self.assertEqual(trusted_after.current_password, adapted_pw)
                self.assertFalse(trusted_after.compromised)
                self.assertEqual(trusted_after.password_history[-1].password, old_pw)

                # 5. Start and abort assisted rotation on e2 preserves password and clears clipboard
                start2 = await server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 7,
                        "method": "tools/call",
                        "params": {
                            "name": "rotation_assisted_start",
                            "arguments": {"handle": e2.handle, "open_browser": False},
                        },
                    }
                )
                assert start2 is not None
                sid2 = json.loads(start2["result"]["content"][0]["text"])["session_id"]
                self.assertNotEqual(clip_store["val"], "")
                abort2 = await server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 8,
                        "method": "tools/call",
                        "params": {"name": "rotation_finish", "arguments": {"session_id": sid2, "success": False}},
                    }
                )
                assert abort2 is not None
                self.assertEqual(json.loads(abort2["result"]["content"][0]["text"])["status"], "aborted")
                self.assertEqual(clip_store["val"], "")
                self.assertEqual(vault.get_trusted_entry(e2.handle).current_password, old_pw)

                # 6. Zero-knowledge assertion across ALL MCP outputs and audit log
                transcript = json.dumps(
                    [start_resp, copy_old, copy_user, regen_resp, finish_resp, start2, abort2]
                )
                audit_text = apath.read_text(encoding="utf-8")
                for secret in (master, username, old_pw, staged_pw, adapted_pw):
                    self.assertNotIn(secret, transcript)
                    self.assertNotIn(secret, audit_text)
            finally:
                await server.close()
                vault.lock()

    async def test_smart_relogin_selection_and_mcp_relogin_hitl_blocked_preserves_session(self) -> None:
        # 1. Verify selector helpers skip navbar search boxes, navbar dropdowns, and disabled buttons
        inputs = [
            {"selector": "#nav-search", "type": "input", "placeholder": "Search", "name": "", "id": "", "disabled": False},
            {"selector": "#id_login", "type": "text", "placeholder": "Username or E-mail", "name": "username", "autocomplete": "username", "disabled": False},
            {"selector": "#id_password", "type": "password", "placeholder": "Password", "disabled": False},
        ]
        picked_user = _pick_login_username_input(inputs)
        assert picked_user is not None
        self.assertEqual(picked_user["selector"], "#id_login")

        actions_disabled = [
            {"selector": "#nav-interview", "tag": "button", "type": "button", "text": "Interview", "disabled": False},
            {"selector": "#nav-store", "tag": "button", "type": "button", "text": "Store", "disabled": False},
            {"selector": "#signin_btn", "tag": "button", "type": "button", "text": "Sign In", "disabled": True},
        ]
        self.assertIsNone(_pick_login_submit_action(actions_disabled))

        actions_enabled = [
            {"selector": "#nav-interview", "tag": "button", "type": "button", "text": "Interview", "disabled": False},
            {"selector": "#signin_btn", "tag": "button", "type": "button", "text": "Sign In", "disabled": False},
        ]
        picked_btn = _pick_login_submit_action(actions_enabled)
        assert picked_btn is not None
        self.assertEqual(picked_btn["selector"], "#signin_btn")

        # 2. Verify verify_relogin_detailed returns blocked_hitl on CAPTCHA & MCP keeps session open
        with tempfile.TemporaryDirectory() as td:
            vpath = pathlib.Path(td) / "relogin.vault"
            apath = pathlib.Path(td) / "audit.jsonl"
            fw = RedactionFirewall()
            audit = TamperEvidentAuditLog(apath, firewall=fw)
            vault = LocalEncryptedVault.create(vpath, "ReloginMaster!1", kdf_params=FAST_TEST_KDF, firewall=fw)
            view = vault.add_entry(
                site_name="TurnstileSite",
                login_url="https://turnstile.example.com/login",
                username="user@example.com",
                password="OldPassword!123",
            )
            broker = SecretBroker(vault, fw, audit)
            broker.prepare_rotation(view.handle)
            staged = vault.get_trusted_entry(view.handle).pending_password
            assert staged is not None

            fake_browser = _FakeBrowserForRelogin(
                {
                    "url": "https://turnstile.example.com/login",
                    "inputs": inputs,
                    "actions": actions_disabled,
                    "notices": ["Sign In"],
                    "hitl_blocker": "captcha_detected",
                }
            )
            res = await verify_relogin_detailed(broker, fake_browser, view.handle, view.login_url)  # type: ignore[arg-type]
            self.assertEqual(res.status, "blocked_hitl")
            self.assertEqual(res.blocker, "captcha_detected")

            # Now verify MCP rotation_finish preserves session on relogin_hitl_blocked
            server = VaultSentinelMCPServer(broker, headless=True, default_hibp_enabled=False)
            from vault_sentinel.mcp_server import ActiveRotationSession
            from vault_sentinel.models import PasswordPolicy

            sid = "rot_test_hitl"
            server._sessions[sid] = ActiveRotationSession(
                session_id=sid,
                handle=view.handle,
                browser=fake_browser,  # type: ignore[arg-type]
                policy=PasswordPolicy(),
                mode="playwright",
            )
            server._handle_to_session[view.handle] = sid

            r1 = await server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "rotation_finish",
                        "arguments": {"session_id": sid, "success": True, "verify_relogin": True},
                    },
                }
            )
            assert r1 is not None
            d1 = json.loads(r1["result"]["content"][0]["text"])
            self.assertEqual(d1["status"], "relogin_hitl_blocked")
            self.assertEqual(d1["blocker"], "captcha_detected")
            # Session is still open and pending_password is STILL staged!
            self.assertIn(sid, server.active_session_ids)
            self.assertEqual(vault.get_trusted_entry(view.handle).pending_password, staged)

            # Confirm commit with verify_relogin=False
            r2 = await server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "rotation_finish",
                        "arguments": {"session_id": sid, "success": True, "verify_relogin": False},
                    },
                }
            )
            assert r2 is not None
            d2 = json.loads(r2["result"]["content"][0]["text"])
            self.assertEqual(d2["status"], "rotated")
            self.assertNotIn(sid, server.active_session_ids)
            self.assertEqual(vault.get_trusted_entry(view.handle).current_password, staged)
            vault.lock()

    def test_csv_import_update_existing_rotates_changed_and_skips_unchanged(self) -> None:
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as td:
            vpath = pathlib.Path(td) / "sync.vault"
            apath = pathlib.Path(td) / "audit.jsonl"
            csv_path = pathlib.Path(td) / "chrome_updated.csv"

            vault = LocalEncryptedVault.create(vpath, "SyncMaster!2026", kdf_params=FAST_TEST_KDF)
            e1 = vault.add_entry(
                site_name="LeetCode",
                login_url="https://leetcode.example.test/accounts/login/",
                username="coder@example.com",
                password="OldBreachedPass!1",
            )
            e2 = vault.add_entry(
                site_name="SameSite",
                login_url="https://same.example.test/login",
                username="coder@example.com",
                password="OldBreachedPass!1",
            )
            vault.update_scan_status(e1.handle, compromised=True, breach_count=100, alert_source="hibp")
            vault.lock()

            csv_path.write_text(
                "name,url,username,password,note\n"
                "LeetCode,https://leetcode.example.test/accounts/login/,coder@example.com,BrandNewChromeStrong!999,\n"
                "SameSite,https://same.example.test/login,coder@example.com,OldBreachedPass!1,\n"
                "BrandNew,https://new.example.test/login,coder@example.com,FreshNewSitePass!777,\n",
                encoding="utf-8",
            )

            env = {**os.environ, "VS_TEST_MASTER": "SyncMaster!2026", "VAULT_SENTINEL_FAST_KDF": "1"}
            res = runner.invoke(
                cli_main,
                [
                    "import-csv",
                    str(csv_path),
                    "--vault",
                    str(vpath),
                    "--audit-log",
                    str(apath),
                    "--passphrase-env",
                    "VS_TEST_MASTER",
                    "--update-existing",
                ],
                env=env,
            )
            self.assertEqual(res.exit_code, 0, msg=res.output)
            self.assertIn("Imported 1 credential(s), updated 1", res.output)
            self.assertNotIn("BrandNewChromeStrong!999", res.output)

            reopened = LocalEncryptedVault.open(vpath, "SyncMaster!2026")
            t1 = reopened.get_trusted_entry(e1.handle)
            self.assertEqual(t1.current_password, "BrandNewChromeStrong!999")
            self.assertFalse(t1.compromised)
            self.assertIsNotNone(t1.last_rotated_at)
            self.assertEqual(t1.password_history[-1].password, "OldBreachedPass!1")
            # Reuse flag cleared because e1 and e2 no longer share a password
            self.assertNotIn("reused_password", t1.hygiene_issues)
            self.assertNotIn("reused_password", reopened.get_trusted_entry(e2.handle).hygiene_issues)
            reopened.lock()

    def test_cli_rotate_assisted_generated_custom_abort_and_mcp_config_channel(self) -> None:
        runner = CliRunner()
        clip_store = {"val": ""}

        def _fake_clip() -> EphemeralClipboard:
            return EphemeralClipboard(
                reader=lambda: clip_store["val"],
                writer=lambda v: clip_store.__setitem__("val", v),
            )

        with tempfile.TemporaryDirectory() as td:
            vpath = pathlib.Path(td) / "cli_assist.vault"
            apath = pathlib.Path(td) / "audit.jsonl"
            vault = LocalEncryptedVault.create(vpath, "CliAssist!2026", kdf_params=FAST_TEST_KDF)
            v1 = vault.add_entry(
                site_name="BankPortal",
                login_url="https://bank.example.test/login",
                username="alice@example.com",
                password="OldBankPassword!1",
            )
            v2 = vault.add_entry(
                site_name="CustomPortal",
                login_url="https://custom.example.test/login",
                username="bob@example.com",
                password="OldCustomPass!1",
            )
            vault.lock()

            env = {**os.environ, "VS_TEST_MASTER": "CliAssist!2026", "VAULT_SENTINEL_FAST_KDF": "1"}

            with patch("vault_sentinel.cli.EphemeralClipboard", side_effect=_fake_clip):
                # 1. Generated assisted rotation: copy old, regenerate, commit
                r1 = runner.invoke(
                    cli_main,
                    [
                        "rotate-assisted",
                        v1.handle,
                        "--vault",
                        str(vpath),
                        "--audit-log",
                        str(apath),
                        "--passphrase-env",
                        "VS_TEST_MASTER",
                        "--no-open",
                    ],
                    input="o\nr\nd\n",
                    env=env,
                )
                self.assertEqual(r1.exit_code, 0, msg=r1.output)
                self.assertIn("Committed rotation", r1.output)
                self.assertEqual(clip_store["val"], "")

                # 2. Custom password assisted rotation (e.g. Chrome-generated password)
                r2 = runner.invoke(
                    cli_main,
                    [
                        "rotate-assisted",
                        v2.handle,
                        "--vault",
                        str(vpath),
                        "--audit-log",
                        str(apath),
                        "--passphrase-env",
                        "VS_TEST_MASTER",
                        "--no-open",
                        "--custom-password",
                    ],
                    input="ChromeGeneratedStrong!2026\nChromeGeneratedStrong!2026\ny\n",
                    env=env,
                )
                self.assertEqual(r2.exit_code, 0, msg=r2.output)
                self.assertIn("Committed custom rotation", r2.output)
                self.assertNotIn("ChromeGeneratedStrong!2026", r2.output)

            reopened = LocalEncryptedVault.open(vpath, "CliAssist!2026")
            self.assertNotEqual(reopened.get_trusted_entry(v1.handle).current_password, "OldBankPassword!1")
            self.assertEqual(reopened.get_trusted_entry(v2.handle).current_password, "ChromeGeneratedStrong!2026")
            self.assertNotIn("ChromeGeneratedStrong!2026", apath.read_text(encoding="utf-8"))
            reopened.lock()

            # 3. mcp-config includes --browser-channel chrome when specified
            cfg = generate_mcp_client_config(
                vault_path=str(vpath),
                audit_log=str(apath),
                browser_channel="chrome",
            )
            args = cfg["mcpServers"]["vault-sentinel"]["args"]
            self.assertIn("--browser-channel", args)
            self.assertIn("chrome", args)

    def test_browser_channel_normalization_and_domain_pinning_hint(self) -> None:
        self.assertIsNone(normalize_browser_channel(None))
        self.assertIsNone(normalize_browser_channel("chromium"))
        self.assertEqual(normalize_browser_channel("chrome"), "chrome")
        self.assertEqual(normalize_browser_channel("msedge"), "msedge")
        with self.assertRaises(ValueError):
            normalize_browser_channel("firefox")

        with tempfile.TemporaryDirectory() as td:
            vpath = pathlib.Path(td) / "pin.vault"
            apath = pathlib.Path(td) / "audit.jsonl"
            fw = RedactionFirewall()
            audit = TamperEvidentAuditLog(apath, firewall=fw)
            vault = LocalEncryptedVault.create(vpath, "PinMaster!1", kdf_params=FAST_TEST_KDF, firewall=fw)
            v = vault.add_entry(
                site_name="Google",
                login_url="https://accounts.google.example.test/login",
                username="user@example.com",
                password="SecretPinPass!1",
            )
            broker = SecretBroker(vault, fw, audit)
            with self.assertRaises(DomainPinningError) as ctx:
                broker.assert_url_allowed(v.handle, "https://myaccount.google.example.test/security")
            self.assertIn("--allowed-domain myaccount.google.example.test", str(ctx.exception))
            self.assertIn("assisted system-browser rotation", str(ctx.exception))
            vault.lock()


if __name__ == "__main__":
    unittest.main()
