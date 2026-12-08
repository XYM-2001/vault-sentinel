"""Comprehensive zero-knowledge, MCP, CLI, and Dashboard tests for Identity Shield."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import json
import os
import pathlib
import socket
import stat
import tempfile
import threading
import time
import unittest
import urllib.parse
import urllib.request

from click.testing import CliRunner
import uvicorn

from vault_sentinel.audit import TamperEvidentAuditLog
from vault_sentinel.broker import SecretBroker
from vault_sentinel.cli import main as cli_main
from vault_sentinel.clipboard import EphemeralClipboard
from vault_sentinel.crypto import FAST_TEST_KDF
from vault_sentinel.daemon import SentinelDaemon
from vault_sentinel.dashboard.app import create_dashboard_app
from vault_sentinel.identity import (
    DATA_BROKERS_BY_ID,
    IdentityAlertParser,
    IdentityShieldService,
    generate_deletion_request_letter,
)
from vault_sentinel.mcp_server import VaultSentinelMCPServer
from vault_sentinel.models import IdentityProfile
from vault_sentinel.redaction import REDACTED_TOKEN, RedactionFirewall
from vault_sentinel.vault.local import LocalEncryptedVault


SYNTH_NAME = "Jordan Vance"
SYNTH_PHONE = "(555) 014-8921"
SYNTH_EMAIL = "jordan.vance@example.com"
SYNTH_STREET = "742 Evergreen Terrace"
SYNTH_POSTAL = "90210"
SYNTH_MASTER = "IdentityTest-Master#2026"


class IdentityShieldCoreAndFirewallTests(unittest.TestCase):
    def test_encrypted_identity_profile_persistence_and_multi_variant_firewall_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vpath = pathlib.Path(td) / "id.vault"
            apath = pathlib.Path(td) / "audit.jsonl"
            fw = RedactionFirewall()
            audit = TamperEvidentAuditLog(apath, firewall=fw)
            vault = LocalEncryptedVault.create(vpath, SYNTH_MASTER, kdf_params=FAST_TEST_KDF, firewall=fw)

            profile = IdentityProfile(
                full_name=SYNTH_NAME,
                aliases=["J. Vance"],
                phone_numbers=[SYNTH_PHONE],
                email_addresses=[SYNTH_EMAIL],
                street_address=SYNTH_STREET,
                city="Springfield",
                state_region="CA",
                postal_code=SYNTH_POSTAL,
            )
            blind = vault.set_identity_profile(profile)
            self.assertTrue(blind.configured)
            self.assertEqual(blind.full_name_masked, "J*** V***")
            self.assertEqual(blind.phones_masked, ["***-***-8921"])
            self.assertEqual(blind.emails_masked, ["j***@example.com"])
            self.assertNotIn("Vance", blind.model_dump_json())
            self.assertNotIn("014", blind.model_dump_json())
            self.assertNotIn("Evergreen", blind.model_dump_json())

            # Reopen encrypted vault from disk and confirm identity profile persists cleanly
            vault.lock()
            fw2 = RedactionFirewall()
            vault2 = LocalEncryptedVault.open(vpath, SYNTH_MASTER, firewall=fw2)
            broker = SecretBroker(vault2, fw2, audit)

            # Verify RedactionFirewall scrubs raw, formatted, URL-encoded, and Base64 PII variants
            leaked_blob = (
                f"Caller knew {SYNTH_NAME}, {SYNTH_NAME.lower()}, phone 555-014-8921, "
                f"+15550148921, 5550148921, {SYNTH_PHONE}, "
                f"{urllib.parse.quote(SYNTH_EMAIL, safe='')}, "
                f"{base64.b64encode(SYNTH_STREET.encode('utf-8')).decode('ascii')}, "
                f"and ZIP {SYNTH_POSTAL}."
            )
            scrubbed = broker.sanitize_for_llm(leaked_blob, context="test.identity_leak")
            self.assertIn(REDACTED_TOKEN, scrubbed)
            for forbidden in (
                "Jordan Vance",
                "jordan vance",
                "Vance",
                "555-014-8921",
                "5550148921",
                SYNTH_PHONE,
                SYNTH_EMAIL,
                SYNTH_STREET,
                SYNTH_POSTAL,
            ):
                self.assertNotIn(forbidden, scrubbed)
            vault2.lock()

    def test_identity_scanner_correlates_breaches_alerts_spam_and_90_day_rechecks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vpath = pathlib.Path(td) / "scan.vault"
            apath = pathlib.Path(td) / "audit.jsonl"
            alerts_dir = pathlib.Path(td) / "alerts"
            alerts_dir.mkdir()

            # Write a synthetic dark-web / people-search alert .eml containing raw PII
            eml_content = (
                "From: alerts@example.org\r\n"
                "To: jordan.vance@example.com\r\n"
                "Subject: Dark Web Report: Personal information found on Whitepages\r\n"
                "Message-ID: <id-alert-001@example.org>\r\n"
                "\r\n"
                f"We detected your full name ({SYNTH_NAME}), phone number ({SYNTH_PHONE}), "
                f"and home address ({SYNTH_STREET}) published on whitepages.com and in a data breach.\r\n"
            )
            (alerts_dir / "darkweb.eml").write_text(eml_content, encoding="utf-8")

            fw = RedactionFirewall()
            audit = TamperEvidentAuditLog(apath, firewall=fw)
            vault = LocalEncryptedVault.create(vpath, SYNTH_MASTER, kdf_params=FAST_TEST_KDF, firewall=fw)
            vault.set_identity_profile(
                IdentityProfile(
                    full_name=SYNTH_NAME,
                    phone_numbers=[SYNTH_PHONE],
                    email_addresses=[SYNTH_EMAIL],
                    street_address=SYNTH_STREET,
                    city="Springfield",
                    state_region="CA",
                    postal_code=SYNTH_POSTAL,
                )
            )
            # Add a breached telecom account using the user's phone number as username
            telco = vault.add_entry(
                site_name="Metro Wireless Telecom",
                login_url="https://wireless.example.com/login",
                username="5550148921",
                password="OldTelcoPass!12",
            )
            vault.update_scan_status(telco.handle, compromised=True, breach_count=15, alert_source="hibp")

            broker = SecretBroker(vault, fw, audit)
            svc = IdentityShieldService(broker)

            # Mark spokeo as removed 95 days ago so 90-day recheck triggers
            svc.update_broker_status("spokeo", "removed")
            st = vault.get_identity_state()
            st.broker_opt_outs["spokeo"].recheck_after = (
                datetime.now(timezone.utc) - timedelta(days=5)
            ).isoformat()
            vault.save_identity_state(st)

            # Log spam call where caller knew full name + phone number
            spam_res = svc.log_spam_incident(
                channel="phone_call",
                caller_known_pii=["full_name", "phone_number"],
                impersonated_org="carrier",
                caller_last4="5550199988",
            )
            self.assertEqual(spam_res["incident"]["caller_last4"], "9988")

            # Run full identity exposure scan
            report = svc.scan_identity(alerts_dir=alerts_dir)
            self.assertTrue(report.profile_configured)
            self.assertEqual(report.recheck_due_brokers, 1)
            self.assertGreaterEqual(report.open_exposures, 3)

            exp_types = {e.source_type for e in report.exposures}
            self.assertIn("credential_breach", exp_types)
            self.assertIn("data_broker", exp_types)
            self.assertIn("spam_call_signal", exp_types)

            # Plan should place Carrier SIM-swap lock and spam filtering at the top
            plan = svc.build_protection_plan()
            self.assertGreater(len(plan.actions), 5)
            top_ids = [a.action_id for a in plan.actions[:4]]
            self.assertIn("act_defense_sim_lock", top_ids)
            self.assertIn("act_defense_spam_filter", top_ids)

            # Verify zero PII leakage across report, plan, and audit log
            dump = json.dumps([report.model_dump(), plan.model_dump(), spam_res]) + audit.path.read_text(encoding="utf-8")
            for forbidden in (SYNTH_NAME, "Vance", "014-8921", "5550148921", SYNTH_EMAIL, SYNTH_STREET):
                self.assertNotIn(forbidden, dump)

            # Verify CCPA & GDPR deletion letters write atomically 0o600 locally without returning PII in summary
            letter_path = pathlib.Path(td) / "whitepages_ccpa.txt"
            trusted_text, blind_sum = generate_deletion_request_letter(
                vault.get_trusted_identity_profile(),  # type: ignore[arg-type]
                DATA_BROKERS_BY_ID["whitepages"],
                framework="ccpa",
                output_path=letter_path,
            )
            self.assertTrue(letter_path.exists())
            self.assertEqual(stat.S_IMODE(letter_path.stat().st_mode), 0o600)
            self.assertIn(SYNTH_NAME, trusted_text)
            self.assertIn(SYNTH_PHONE, trusted_text)
            self.assertIn("California Consumer Privacy Act", trusted_text)
            self.assertNotIn(SYNTH_NAME, json.dumps(blind_sum))
            self.assertNotIn(SYNTH_PHONE, json.dumps(blind_sum))

            valid_chain, errs = audit.verify_chain()
            self.assertTrue(valid_chain, f"Audit chain broken: {errs}")
            vault.lock()


class IdentityShieldMCPAndApiTests(unittest.IsolatedAsyncioTestCase):
    async def test_mcp_identity_shield_workflow_and_zero_pii_wire_guarantee(self) -> None:
        clip_store = {"value": ""}
        opened_urls: list[str] = []

        def fake_read() -> str:
            return clip_store["value"]

        def fake_write(val: str) -> None:
            clip_store["value"] = val

        def fake_open(url: str) -> bool:
            opened_urls.append(url)
            return True

        with tempfile.TemporaryDirectory() as td:
            vpath = pathlib.Path(td) / "mcp_id.vault"
            apath = pathlib.Path(td) / "audit.jsonl"
            fw = RedactionFirewall()
            audit = TamperEvidentAuditLog(apath, firewall=fw)
            vault = LocalEncryptedVault.create(vpath, SYNTH_MASTER, kdf_params=FAST_TEST_KDF, firewall=fw)
            vault.set_identity_profile(
                IdentityProfile(
                    full_name=SYNTH_NAME,
                    phone_numbers=[SYNTH_PHONE],
                    email_addresses=[SYNTH_EMAIL],
                    street_address=SYNTH_STREET,
                    city="Springfield",
                    state_region="CA",
                    postal_code=SYNTH_POSTAL,
                )
            )
            broker = SecretBroker(vault, fw, audit)
            clip = EphemeralClipboard(reader=fake_read, writer=fake_write)
            server = VaultSentinelMCPServer(
                broker,
                headless=True,
                default_hibp_enabled=False,
                clipboard=clip,
                system_browser_opener=fake_open,
            )

            wire_responses: list[dict] = []

            async def call(tool: str, args: dict) -> tuple[dict, bool]:
                resp = await server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": len(wire_responses) + 1,
                        "method": "tools/call",
                        "params": {"name": tool, "arguments": args},
                    }
                )
                assert resp is not None
                wire_responses.append(resp)
                return json.loads(resp["result"]["content"][0]["text"]), bool(resp["result"]["isError"])

            try:
                # Confirm all 9 identity_* MCP tools are advertised in tools/list
                list_resp = await server.handle_message({"jsonrpc": "2.0", "id": 999, "method": "tools/list"})
                assert list_resp is not None
                names = {t["name"] for t in list_resp["result"]["tools"]}
                self.assertTrue(
                    {
                        "identity_status",
                        "identity_scan",
                        "identity_plan",
                        "identity_log_spam",
                        "identity_parse_alert",
                        "identity_optout_start",
                        "identity_optout_copy",
                        "identity_optout_update",
                        "identity_defense_update",
                    }.issubset(names)
                )

                # 1. Log spam call + scan + plan
                spam_data, is_err = await call(
                    "identity_log_spam",
                    {"channel": "phone_call", "caller_known_pii": ["full_name", "phone_number"], "impersonated_org": "bank"},
                )
                self.assertFalse(is_err)
                score_initial = spam_data["identity_score"]

                scan_data, is_err = await call("identity_scan", {})
                self.assertFalse(is_err)
                self.assertTrue(scan_data["profile_configured"])

                plan_data, is_err = await call("identity_plan", {"max_actions": 10})
                self.assertFalse(is_err)
                self.assertGreater(len(plan_data["actions"]), 0)

                # 2. Parse a pasted dark-web alert containing raw PII -> stripped before return
                alert_data, is_err = await call(
                    "identity_parse_alert",
                    {
                        "subject": "Breach Alert",
                        "alert_text": f"Personal information for {SYNTH_NAME} ({SYNTH_PHONE}) appeared on TruePeopleSearch.",
                    },
                )
                self.assertFalse(is_err)
                self.assertTrue(alert_data["detected"])
                self.assertEqual(alert_data["exposure"]["broker_id"], "truepeoplesearch")

                # 3. Start assisted opt-out on Whitepages -> opens official URL & copies full_name to local clipboard
                opt_data, is_err = await call(
                    "identity_optout_start",
                    {"broker_id": "whitepages", "copy_field": "full_name", "open_browser": True},
                )
                self.assertFalse(is_err)
                self.assertTrue(opt_data["browser_opened"])
                self.assertTrue(opt_data["clipboard_loaded"])
                self.assertEqual(clip_store["value"], SYNTH_NAME)
                self.assertIn("https://www.whitepages.com/suppression-requests", opened_urls)

                # 4. Copy phone_number and CCPA deletion letter locally to clipboard without leaking on MCP wire
                copy_phone, is_err = await call("identity_optout_copy", {"field": "phone_number"})
                self.assertFalse(is_err)
                self.assertEqual(clip_store["value"], SYNTH_PHONE)

                copy_ccpa, is_err = await call(
                    "identity_optout_copy",
                    {"field": "ccpa_letter", "broker_id": "whitepages"},
                )
                self.assertFalse(is_err)
                self.assertIn(SYNTH_NAME, clip_store["value"])
                self.assertIn("CCPA/CPRA", clip_store["value"])

                # 5. Mark Whitepages removed -> clears clipboard and raises Identity Score!
                upd_data, is_err = await call(
                    "identity_optout_update",
                    {"broker_id": "whitepages", "status": "removed", "notes": "Verified phone PIN"},
                )
                self.assertFalse(is_err)
                self.assertEqual(clip_store["value"], "")
                self.assertIsNotNone(upd_data["broker"]["recheck_after"])

                # 6. Enable anti-spam defenses + open FTC DNC portal
                def_data, is_err = await call(
                    "identity_defense_update",
                    {
                        "carrier_sim_lock_enabled": True,
                        "carrier_spam_filter_enabled": True,
                        "national_dnc_registered": True,
                        "open_portal": "national_dnc_registered",
                    },
                )
                self.assertFalse(is_err)
                self.assertGreater(def_data["identity_score"], score_initial)
                self.assertIn("https://www.donotcall.gov/register.html", opened_urls)

                # STRICT ZERO-KNOWLEDGE WIRE CHECK: Zero raw PII anywhere in MCP responses or audit log!
                wire_blob = json.dumps(wire_responses)
                audit_blob = apath.read_text(encoding="utf-8")
                for secret in (SYNTH_NAME, "Vance", SYNTH_PHONE, "5550148921", SYNTH_EMAIL, SYNTH_STREET, SYNTH_POSTAL, SYNTH_MASTER):
                    self.assertNotIn(secret, wire_blob)
                    self.assertNotIn(secret, audit_blob)
            finally:
                await server.close()
                vault.lock()


class IdentityShieldCliAndDashboardTests(unittest.TestCase):
    def test_cli_identity_commands_and_dashboard_identity_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vpath = pathlib.Path(td) / "cli_id.vault"
            apath = pathlib.Path(td) / "audit.jsonl"
            pass_file = pathlib.Path(td) / "pass.txt"
            pass_file.write_text(SYNTH_MASTER + "\n", encoding="utf-8")
            os.chmod(pass_file, 0o600)

            vault = LocalEncryptedVault.create(vpath, SYNTH_MASTER, kdf_params=FAST_TEST_KDF)
            vault.lock()

            runner = CliRunner()
            common = ["--vault", str(vpath), "--audit-log", str(apath), "--passphrase-file", str(pass_file)]

            # 1. CLI identity setup (zero raw PII echoed back to stdout)
            res_setup = runner.invoke(
                cli_main,
                [
                    "identity",
                    "setup",
                    *common,
                    "--non-interactive",
                    "--full-name",
                    SYNTH_NAME,
                    "--phone",
                    SYNTH_PHONE,
                    "--email",
                    SYNTH_EMAIL,
                    "--street",
                    SYNTH_STREET,
                    "--city",
                    "Springfield",
                    "--state",
                    "CA",
                    "--postal-code",
                    SYNTH_POSTAL,
                ],
            )
            self.assertEqual(res_setup.exit_code, 0, res_setup.output)
            self.assertIn("J*** V***", res_setup.output)
            self.assertIn("***-***-8921", res_setup.output)
            self.assertNotIn(SYNTH_NAME, res_setup.output)
            self.assertNotIn("014-8921", res_setup.output)

            # 2. CLI log-spam, scan, plan, brokers, defense, deletion-letter
            res_spam = runner.invoke(
                cli_main,
                ["identity", "log-spam", *common, "--knew", "full_name", "--knew", "phone_number", "--impersonated", "carrier"],
            )
            self.assertEqual(res_spam.exit_code, 0, res_spam.output)

            res_scan = runner.invoke(cli_main, ["identity", "scan", *common, "--json-out"])
            self.assertEqual(res_scan.exit_code, 0, res_scan.output)
            self.assertNotIn(SYNTH_NAME, res_scan.output)

            res_plan = runner.invoke(cli_main, ["identity", "plan", *common])
            self.assertEqual(res_plan.exit_code, 0, res_plan.output)
            self.assertIn("SIM-Swap", res_plan.output)

            res_def = runner.invoke(
                cli_main,
                ["identity", "defense", *common, "--enable", "national_dnc_registered", "--enable", "carrier_sim_lock_enabled"],
            )
            self.assertEqual(res_def.exit_code, 0, res_def.output)

            letter_file = pathlib.Path(td) / "spokeo_gdpr.txt"
            res_letter = runner.invoke(
                cli_main,
                ["identity", "deletion-letter", "spokeo", str(letter_file), *common, "--framework", "gdpr"],
            )
            self.assertEqual(res_letter.exit_code, 0, res_letter.output)
            self.assertNotIn(SYNTH_NAME, res_letter.output)
            self.assertTrue(letter_file.exists())
            self.assertIn("GDPR Article 17", letter_file.read_text(encoding="utf-8"))

            # 3. Dashboard /api/identity/* endpoints over real loopback uvicorn (zero PII leaks)
            fw = RedactionFirewall()
            audit = TamperEvidentAuditLog(apath, firewall=fw)
            vault_open = LocalEncryptedVault.open(vpath, SYNTH_MASTER, firewall=fw)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            port = int(sock.getsockname()[1])
            sock.close()
            server: uvicorn.Server | None = None
            thread: threading.Thread | None = None
            try:
                broker = SecretBroker(vault_open, fw, audit)
                daemon = SentinelDaemon(broker, hibp_enabled=False)
                app = create_dashboard_app(broker, daemon, auth_token="test-identity-token")
                config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
                server = uvicorn.Server(config)
                thread = threading.Thread(target=server.run, daemon=True)
                thread.start()

                base = f"http://127.0.0.1:{port}"
                hdrs = {"X-Sentinel-Token": "test-identity-token"}

                def _req(path: str, method: str = "GET", body: dict | None = None) -> tuple[int, str]:
                    data = json.dumps(body).encode("utf-8") if body is not None else None
                    req_h = dict(hdrs)
                    if data is not None:
                        req_h["Content-Type"] = "application/json"
                    req = urllib.request.Request(f"{base}{path}", data=data, headers=req_h, method=method)
                    with urllib.request.urlopen(req, timeout=5.0) as resp:
                        return resp.status, resp.read().decode("utf-8")

                # Wait for uvicorn readiness
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    try:
                        st_code, st_text = _req("/api/identity/status")
                        if st_code == 200:
                            break
                    except Exception:
                        time.sleep(0.05)
                else:
                    self.fail("Dashboard server failed to start.")

                st_json = json.loads(st_text)
                self.assertTrue(st_json["profile"]["configured"])
                self.assertTrue(st_json["defenses"]["carrier_sim_lock_enabled"])

                brk_code, brk_text = _req("/api/identity/brokers/whitepages", method="PATCH", body={"status": "removed"})
                self.assertEqual(brk_code, 200)
                self.assertEqual(json.loads(brk_text)["broker"]["status"], "removed")

                scan_code, scan_text = _req("/api/identity/scan", method="POST")
                self.assertEqual(scan_code, 200)

                plan_code, plan_text = _req("/api/identity/plan")
                self.assertEqual(plan_code, 200)

                with urllib.request.urlopen(f"{base}/", timeout=5.0) as html_resp:
                    html_text = html_resp.read().decode("utf-8")
                    self.assertEqual(html_resp.status, 200)
                    self.assertIn("Identity Shield", html_text)

                all_api_text = st_text + brk_text + scan_text + plan_text
                for secret in (SYNTH_NAME, "Vance", SYNTH_PHONE, SYNTH_EMAIL, SYNTH_STREET):
                    self.assertNotIn(secret, all_api_text)
            finally:
                if server is not None:
                    server.should_exit = True
                if thread is not None:
                    thread.join(timeout=3.0)
                vault_open.lock()


if __name__ == "__main__":
    unittest.main()
