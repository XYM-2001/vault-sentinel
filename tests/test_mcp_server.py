"""End-to-end and protocol tests for the Vault Sentinel zero-knowledge MCP stdio server."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

from click.testing import CliRunner

from vault_sentinel.audit import TamperEvidentAuditLog
from vault_sentinel.broker import SecretBroker
from vault_sentinel.cli import main as cli_main
from vault_sentinel.crypto import FAST_TEST_KDF
from vault_sentinel.mcp_server import VaultSentinelMCPServer, generate_mcp_client_config
from vault_sentinel.redaction import RedactionFirewall
from vault_sentinel.vault.local import LocalEncryptedVault

from tests.mock_site import MockTargetServer


class MCPServerTests(unittest.IsolatedAsyncioTestCase):
    async def test_mcp_protocol_handshake_errors_and_triage_tools(self) -> None:
        master = "MCP-Master-Passphrase#2026"
        username = "mcp_triage@example.com"
        password = "ReusedWeakPassword!42"

        with tempfile.TemporaryDirectory() as td:
            vault_path = pathlib.Path(td) / "vault.enc"
            audit_path = pathlib.Path(td) / "audit.jsonl"
            fw = RedactionFirewall()
            audit = TamperEvidentAuditLog(audit_path, firewall=fw)
            vault = LocalEncryptedVault.create(vault_path, master, kdf_params=FAST_TEST_KDF, firewall=fw)
            e1 = vault.add_entry(
                site_name="Alpha Portal",
                login_url="https://alpha.example.com/login",
                username=username,
                password=password,
            )
            e2 = vault.add_entry(
                site_name="Beta Portal",
                login_url="https://beta.example.org/login",
                username="second@example.org",
                password=password,
            )
            vault.update_scan_status(e1.handle, compromised=True, breach_count=12, alert_source="hibp")
            broker = SecretBroker(vault, fw, audit)
            server = VaultSentinelMCPServer(broker, headless=True, default_hibp_enabled=False)

            try:
                # 1. Initialize handshake
                init_resp = await server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-03-26",
                            "clientInfo": {"name": "antigravity-test", "version": "1.0"},
                        },
                    }
                )
                assert init_resp is not None
                self.assertEqual(init_resp["result"]["protocolVersion"], "2025-03-26")
                self.assertEqual(init_resp["result"]["serverInfo"]["name"], "vault-sentinel")
                self.assertIn("Zero-Knowledge", init_resp["result"]["instructions"])

                # 2. Notifications must produce no response
                notif_resp = await server.handle_message(
                    {"jsonrpc": "2.0", "method": "notifications/initialized"}
                )
                self.assertIsNone(notif_resp)

                # 3. Ping & tools/list
                ping_resp = await server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
                assert ping_resp is not None
                self.assertEqual(ping_resp["result"], {})

                list_tools_resp = await server.handle_message(
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/list"}
                )
                assert list_tools_resp is not None
                tool_names = {t["name"] for t in list_tools_resp["result"]["tools"]}
                self.assertTrue(
                    {
                        "vault_list",
                        "vault_get",
                        "vault_scan",
                        "vault_plan",
                        "audit_verify",
                        "rotation_start",
                        "browser_inspect",
                        "browser_fill_secret",
                        "browser_click",
                        "browser_dismiss_overlays",
                        "browser_probe_well_known",
                        "rotation_regenerate_candidate",
                        "rotation_finish",
                    }.issubset(tool_names)
                )

                # 4. Unknown method and unknown tool JSON-RPC errors
                bad_method = await server.handle_message(
                    {"jsonrpc": "2.0", "id": 4, "method": "unknown/method"}
                )
                assert bad_method is not None
                self.assertEqual(bad_method["error"]["code"], -32601)

                bad_tool = await server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {"name": "dump_plaintext_passwords", "arguments": {}},
                    }
                )
                assert bad_tool is not None
                self.assertEqual(bad_tool["error"]["code"], -32602)

                # 5. Blind scan, plan, list, get, audit_verify
                scan_resp = await server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 6,
                        "method": "tools/call",
                        "params": {"name": "vault_scan", "arguments": {"hibp_enabled": False}},
                    }
                )
                assert scan_resp is not None
                self.assertFalse(scan_resp["result"]["isError"])
                scan_data = json.loads(scan_resp["result"]["content"][0]["text"])
                self.assertEqual(scan_data["scan_report"]["total_credentials"], 2)
                self.assertGreaterEqual(scan_data["scan_report"]["hygiene_flagged_count"], 2)

                plan_resp = await server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 7,
                        "method": "tools/call",
                        "params": {"name": "vault_plan", "arguments": {"min_severity": "medium"}},
                    }
                )
                assert plan_resp is not None
                plan_data = json.loads(plan_resp["result"]["content"][0]["text"])
                self.assertEqual(plan_data["items"][0]["handle"], e1.handle)
                self.assertEqual(plan_data["items"][0]["severity"], "critical")

                get_resp = await server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 8,
                        "method": "tools/call",
                        "params": {"name": "vault_get", "arguments": {"handle": e2.handle}},
                    }
                )
                assert get_resp is not None
                get_data = json.loads(get_resp["result"]["content"][0]["text"])
                self.assertEqual(get_data["credential"]["handle"], e2.handle)
                self.assertIn("reused_password", get_data["credential"]["hygiene_issues"])

                audit_resp = await server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 9,
                        "method": "tools/call",
                        "params": {"name": "audit_verify", "arguments": {"limit": 10}},
                    }
                )
                assert audit_resp is not None
                audit_data = json.loads(audit_resp["result"]["content"][0]["text"])
                self.assertTrue(audit_data["valid"])

                # Zero-knowledge assertion across every serialized MCP response
                all_wire = json.dumps([init_resp, scan_resp, plan_resp, get_resp, audit_resp])
                self.assertNotIn(password, all_wire)
                self.assertNotIn(username, all_wire)
                self.assertNotIn(master, all_wire)
            finally:
                await server.close()
                vault.lock()

    async def test_mcp_e2e_blind_rotation_with_overlay_well_known_iframe_strict_policy_and_zero_knowledge(self) -> None:
        """Simulate an external MCP host (like Antigravity) driving a full complex rotation with zero secrets."""
        username = "mcp_agent@example.com"
        old_pw = "SharedLegacyPass!88"
        master = "MCP-E2E-Master#2026"

        with MockTargetServer(username=username, initial_password=old_pw) as site, tempfile.TemporaryDirectory() as td:
            vault_path = pathlib.Path(td) / "vault.enc"
            audit_path = pathlib.Path(td) / "audit.jsonl"
            fw = RedactionFirewall()
            audit = TamperEvidentAuditLog(audit_path, firewall=fw)
            vault = LocalEncryptedVault.create(vault_path, master, kdf_params=FAST_TEST_KDF, firewall=fw)
            view = vault.add_entry(
                site_name="MCP Test Portal",
                login_url=f"{site.base_url}/login?overlay=1&well_known=1&iframe_change=1&strict_policy=1&echo_bug=1",
                change_password_url=None,
                username=username,
                password=old_pw,
            )
            # Add a second entry reusing the same password to verify post-rotation re-audit clears reuse
            sibling = vault.add_entry(
                site_name="Sibling Portal",
                login_url="https://sibling.example.net/login",
                username="sibling@example.net",
                password=old_pw,
            )
            vault.update_scan_status(view.handle, compromised=True, breach_count=7, alert_source="hibp")
            broker = SecretBroker(vault, fw, audit)
            server = VaultSentinelMCPServer(broker, headless=True, default_hibp_enabled=False)

            transcript: list[dict] = []

            async def call(tool_name: str, arguments: dict) -> tuple[dict, bool]:
                resp = await server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": len(transcript) + 1,
                        "method": "tools/call",
                        "params": {"name": tool_name, "arguments": arguments},
                    }
                )
                assert resp is not None
                transcript.append(resp)
                is_err = bool(resp["result"]["isError"])
                data = json.loads(resp["result"]["content"][0]["text"])
                return data, is_err

            try:
                # Scan first so both entries are flagged with reused_password
                await call("vault_scan", {"hibp_enabled": False})
                self.assertIn("reused_password", vault.get_blind_view(sibling.handle).hygiene_issues)

                # Start blind rotation session
                start_data, start_err = await call(
                    "rotation_start",
                    {"handle": view.handle, "length": 24, "include_symbols": True},
                )
                self.assertFalse(start_err)
                sid = start_data["session_id"]
                self.assertTrue(start_data["page"]["overlay_detected"])
                initial_candidate = vault.get_trusted_entry(view.handle).pending_password
                assert initial_candidate is not None

                # Anti-phishing pinning test: attempting to navigate to unpinned domain must fail
                evil_data, evil_err = await call(
                    "browser_navigate",
                    {"session_id": sid, "url": "https://evil.example.net/phish"},
                )
                self.assertTrue(evil_err)
                self.assertEqual(evil_data["error_type"], "DomainPinningError")

                # Dismiss cookie overlay, fill login credentials blindly, and submit
                dismiss_data, err = await call("browser_dismiss_overlays", {"session_id": sid})
                self.assertFalse(err)
                self.assertTrue(dismiss_data["page"]["overlay_dismissed"])

                _, err = await call(
                    "browser_fill_secret",
                    {"session_id": sid, "selector": "#username", "slot": "username"},
                )
                self.assertFalse(err)
                _, err = await call(
                    "browser_fill_secret",
                    {"session_id": sid, "selector": "#password", "slot": "current_password"},
                )
                self.assertFalse(err)
                after_login, err = await call(
                    "browser_click",
                    {"session_id": sid, "selector": "#login-submit"},
                )
                self.assertFalse(err)
                self.assertIn("/home", after_login["page"]["url"])

                # Discover /.well-known/change-password -> lands on iframe security page
                wk_data, err = await call("browser_probe_well_known", {"session_id": sid})
                self.assertFalse(err)
                self.assertTrue(wk_data["page"]["well_known_found"])
                self.assertTrue(wk_data["page"].get("iframe_active"))

                # Fill 24-char candidate inside pinned iframe -> site rejects strict_policy (max 16 chars)
                await call("browser_fill_secret", {"session_id": sid, "selector": "#iframe-current", "slot": "current_password"})
                await call("browser_fill_secret", {"session_id": sid, "selector": "#iframe-new", "slot": "pending_password"})
                await call("browser_fill_secret", {"session_id": sid, "selector": "#iframe-confirm", "slot": "pending_password"})
                rejected_page, err = await call("browser_click", {"session_id": sid, "selector": "#iframe-submit"})
                self.assertFalse(err)
                self.assertTrue(
                    any("16 characters" in n for n in rejected_page["page"].get("notices", [])),
                    f"Expected strict policy notice, got {rejected_page['page'].get('notices')}",
                )

                # Adaptively regenerate candidate inside vault (length=16, allowed_symbols="!@#$%^&*")
                regen_data, err = await call(
                    "rotation_regenerate_candidate",
                    {
                        "session_id": sid,
                        "length": 16,
                        "include_symbols": True,
                        "allowed_symbols": "!@#$%^&*",
                        "reason": "Site allows max 16 chars and limited symbols",
                    },
                )
                self.assertFalse(err)
                self.assertTrue(regen_data["regenerated"])
                self.assertEqual(regen_data["length"], 16)
                adapted_candidate = vault.get_trusted_entry(view.handle).pending_password
                assert adapted_candidate is not None
                self.assertNotEqual(adapted_candidate, initial_candidate)

                # Retry using the live form selectors returned by browser_click (just as an MCP host agent does)
                pw_inputs = [
                    inp["selector"]
                    for inp in rejected_page["page"].get("inputs", [])
                    if inp.get("type") == "password"
                ]
                submit_btn = next(
                    act["selector"]
                    for act in rejected_page["page"].get("actions", [])
                    if act.get("type") == "submit" or act.get("tag") == "button"
                )
                self.assertEqual(len(pw_inputs), 3)
                _, err = await call("browser_fill_secret", {"session_id": sid, "selector": pw_inputs[0], "slot": "current_password"})
                self.assertFalse(err)
                _, err = await call("browser_fill_secret", {"session_id": sid, "selector": pw_inputs[1], "slot": "pending_password"})
                self.assertFalse(err)
                _, err = await call("browser_fill_secret", {"session_id": sid, "selector": pw_inputs[2], "slot": "pending_password"})
                self.assertFalse(err)
                ok_page, err = await call("browser_click", {"session_id": sid, "selector": submit_btn})
                self.assertFalse(err, ok_page)
                self.assertTrue(
                    any("updated successfully" in n.lower() for n in ok_page["page"].get("notices", [])),
                    f"Expected update success notice, got {ok_page}",
                )

                # Finish rotation (runs clean-context re-login verification + commits + re-audits reuse!)
                fin_data, err = await call(
                    "rotation_finish",
                    {
                        "session_id": sid,
                        "success": True,
                        "summary": "Rotated password via MCP with overlay, well-known, iframe, and adaptive policy.",
                        "verify_relogin": True,
                    },
                )
                self.assertFalse(err)
                self.assertEqual(fin_data["status"], "rotated")
                self.assertTrue(fin_data["verified_relogin"])
                self.assertEqual(server.active_session_ids, [])

                # Verify vault & mock site state
                trusted_after = vault.get_trusted_entry(view.handle)
                self.assertEqual(trusted_after.current_password, adapted_candidate)
                self.assertEqual(site.current_password, adapted_candidate)
                self.assertFalse(trusted_after.compromised)
                self.assertEqual(len(trusted_after.password_history), 1)
                self.assertEqual(trusted_after.password_history[0].password, old_pw)
                # Sibling entry's stale reused_password flag should now be cleared!
                self.assertNotIn("reused_password", vault.get_blind_view(sibling.handle).hygiene_issues)

                # STRICT ZERO-KNOWLEDGE CHECK: zero secrets in any MCP wire message or audit log!
                wire_dump = json.dumps(transcript)
                audit_dump = audit_path.read_text(encoding="utf-8")
                for secret in (username, old_pw, initial_candidate, adapted_candidate, master):
                    self.assertNotIn(secret, wire_dump)
                    self.assertNotIn(secret, audit_dump)

                valid_chain, chain_errors = audit.verify_chain()
                self.assertTrue(valid_chain, f"Audit chain broken: {chain_errors}")
            finally:
                await server.close()
                vault.lock()

    async def test_mcp_rotation_abort_preserves_old_password_and_closes_browser(self) -> None:
        username = "abort_test@example.com"
        old_pw = "KeepOriginalPass!99"
        master = "Abort-Master#2026"

        with MockTargetServer(username=username, initial_password=old_pw) as site, tempfile.TemporaryDirectory() as td:
            vault_path = pathlib.Path(td) / "vault.enc"
            audit_path = pathlib.Path(td) / "audit.jsonl"
            fw = RedactionFirewall()
            audit = TamperEvidentAuditLog(audit_path, firewall=fw)
            vault = LocalEncryptedVault.create(vault_path, master, kdf_params=FAST_TEST_KDF, firewall=fw)
            view = vault.add_entry(
                site_name="Abort Portal",
                login_url=f"{site.base_url}/login",
                username=username,
                password=old_pw,
            )
            broker = SecretBroker(vault, fw, audit)
            server = VaultSentinelMCPServer(broker, headless=True, default_hibp_enabled=False)

            try:
                start_payload, is_err = await server.call_tool("rotation_start", {"handle": view.handle})
                self.assertFalse(is_err)
                sid = start_payload["session_id"]
                self.assertEqual(len(server.active_session_ids), 1)

                # Confirm vault_list(filter="pending") sees the active staged rotation
                pending_list, pending_err = await server.call_tool("vault_list", {"filter": "pending"})
                self.assertFalse(pending_err)
                self.assertEqual(pending_list["returned_count"], 1)
                self.assertEqual(pending_list["credentials"][0]["handle"], view.handle)

                # Reject duplicate session for the same handle
                dup_payload, dup_err = await server.call_tool("rotation_start", {"handle": view.handle})
                self.assertTrue(dup_err)
                self.assertIn("already active", dup_payload["error"])

                # Abort via rotation_finish(success=False)
                abort_payload, abort_err = await server.call_tool(
                    "rotation_finish",
                    {"session_id": sid, "success": False, "summary": "User canceled rotation."},
                )
                self.assertFalse(abort_err)
                self.assertEqual(abort_payload["status"], "aborted")
                self.assertEqual(server.active_session_ids, [])

                trusted = vault.get_trusted_entry(view.handle)
                self.assertEqual(trusted.current_password, old_pw)
                self.assertIsNone(trusted.pending_password)
                self.assertFalse(vault.get_blind_view(view.handle).has_pending_rotation)
            finally:
                await server.close()
                vault.lock()


class MCPStdioSubprocessAndCliTests(unittest.TestCase):
    def test_mcp_stdio_subprocess_roundtrip_and_cli_mcp_config(self) -> None:
        master = "Subprocess-MCP-Pass#2026"
        secret_pw = "SubprocessSecret!77"
        with tempfile.TemporaryDirectory() as td:
            vault_path = pathlib.Path(td) / "mcp.vault"
            audit_path = pathlib.Path(td) / "audit.jsonl"
            pass_file = pathlib.Path(td) / "passphrase.txt"
            pass_file.write_text(master + "\n", encoding="utf-8")
            os.chmod(pass_file, 0o600)

            vault = LocalEncryptedVault.create(vault_path, master, kdf_params=FAST_TEST_KDF)
            entry = vault.add_entry(
                site_name="CLI MCP Portal",
                login_url="https://portal.example.com/login",
                username="cli_mcp@example.com",
                password=secret_pw,
            )
            vault.lock()

            # Test `vault-sentinel mcp-config` CLI command
            runner = CliRunner()
            cfg_res = runner.invoke(
                cli_main,
                [
                    "mcp-config",
                    "--vault",
                    str(vault_path),
                    "--audit-log",
                    str(audit_path),
                    "--passphrase-file",
                    str(pass_file),
                    "--headed",
                ],
            )
            self.assertEqual(cfg_res.exit_code, 0, cfg_res.output)
            cfg = json.loads(cfg_res.output)
            self.assertIn("vault-sentinel", cfg["mcpServers"])
            self.assertIn("--passphrase-file", cfg["mcpServers"]["vault-sentinel"]["args"])
            self.assertIn("--headed", cfg["mcpServers"]["vault-sentinel"]["args"])
            self.assertNotIn("env", cfg["mcpServers"]["vault-sentinel"])

            # Also verify env-based config helper
            env_cfg = generate_mcp_client_config(
                vault_path=str(vault_path),
                audit_log=str(audit_path),
                headed=False,
            )
            self.assertIn("--headless", env_cfg["mcpServers"]["vault-sentinel"]["args"])
            self.assertIn("VAULT_SENTINEL_PASSPHRASE", env_cfg["mcpServers"]["vault-sentinel"]["env"])

            # Spawn real stdio subprocess talking newline-delimited JSON-RPC 2.0
            repo_src = str(pathlib.Path(__file__).resolve().parent.parent / "src")
            env = {**os.environ, "PYTHONPATH": repo_src}
            env.pop("VAULT_SENTINEL_PASSPHRASE", None)
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    "from vault_sentinel.cli import main; main()",
                    "mcp",
                    "--vault",
                    str(vault_path),
                    "--audit-log",
                    str(audit_path),
                    "--passphrase-file",
                    str(pass_file),
                    "--headless",
                    "--no-hibp",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            )
            messages = [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-03-26", "clientInfo": {"name": "agy"}},
                },
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "vault_list", "arguments": {}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "rotation_start",
                        "arguments": {"handle": entry.handle, "dry_run": True},
                    },
                },
            ]
            stdin_payload = "\n".join(json.dumps(m) for m in messages) + "\n"
            stdout_data, stderr_data = proc.communicate(stdin_payload, timeout=20)
            self.assertEqual(proc.returncode, 0, f"stderr={stderr_data}")

            # Every line on stdout MUST be valid JSON-RPC 2.0 (zero stray print statements)
            lines = [ln for ln in stdout_data.splitlines() if ln.strip()]
            self.assertEqual(len(lines), 4, f"Expected 4 responses (notification skipped), got: {lines}")
            parsed = [json.loads(ln) for ln in lines]
            self.assertEqual([p["id"] for p in parsed], [1, 2, 3, 4])

            list_payload = json.loads(parsed[2]["result"]["content"][0]["text"])
            self.assertEqual(list_payload["total_credentials"], 1)
            self.assertEqual(list_payload["credentials"][0]["handle"], entry.handle)

            dry_payload = json.loads(parsed[3]["result"]["content"][0]["text"])
            self.assertEqual(dry_payload["status"], "dry_run")

            # Verify zero secret leakage on stdout OR stderr
            self.assertNotIn(secret_pw, stdout_data + stderr_data)
            self.assertNotIn("cli_mcp@example.com", stdout_data + stderr_data)
            self.assertNotIn(master, stdout_data + stderr_data)

            # Verify clean failure on stderr (and empty stdout) when passphrase is missing
            fail_res = runner.invoke(
                cli_main,
                ["mcp", "--vault", str(vault_path), "--audit-log", str(audit_path), "--passphrase-env", "NON_EXISTENT_ENV_VAR_XYZ"],
            )
            self.assertNotEqual(fail_res.exit_code, 0)
            self.assertIn("cannot prompt on stdin", fail_res.output)


if __name__ == "__main__":
    unittest.main()
