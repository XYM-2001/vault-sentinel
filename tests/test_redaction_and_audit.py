"""Tests for RedactionFirewall and TamperEvidentAuditLog."""

from __future__ import annotations

import base64
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
import urllib.parse

from click.testing import CliRunner

from vault_sentinel.audit import GENESIS_HASH, TamperEvidentAuditLog, _canonical_json, _compute_entry_hash
from vault_sentinel.cli import main as cli_main
from vault_sentinel.redaction import REDACTED_TOKEN, RedactionFirewall, SecretLeakDetectedError


class RedactionAndAuditTests(unittest.TestCase):
    def test_redaction_firewall_scrubs_raw_url_and_base64_variants(self) -> None:
        events: list[tuple[int, str]] = []
        fw = RedactionFirewall(on_redaction=lambda cnt, ctx: events.append((cnt, ctx)))
        secret = "Sup3r$ecret!Pass/2026"
        fw.register(secret)

        url_enc = urllib.parse.quote(secret, safe="")
        b64_enc = base64.b64encode(secret.encode("utf-8")).decode("ascii")
        b64_url_unpadded = base64.urlsafe_b64encode(secret.encode("utf-8")).decode("ascii").rstrip("=")

        payload = {
            "raw": f"leaked={secret}",
            "nested": [
                {"url": f"https://example.com/?p={url_enc}"},
                {"b64": f"token:{b64_enc}"},
            ],
            "set_vals": {f"u:{b64_url_unpadded}"},
        }
        scrubbed = fw.scrub_obj(payload, context="unit_test")
        self.assertEqual(scrubbed["raw"], f"leaked={REDACTED_TOKEN}")
        self.assertEqual(scrubbed["nested"][0]["url"], f"https://example.com/?p={REDACTED_TOKEN}")
        self.assertEqual(scrubbed["nested"][1]["b64"], f"token:{REDACTED_TOKEN}")
        self.assertEqual(scrubbed["set_vals"], {f"u:{REDACTED_TOKEN}"})
        self.assertEqual(fw.total_interceptions, 4)
        self.assertEqual(events, [(4, "unit_test")])

        # HTML-escaped secrets (e.g. from scraped HTML) are also scrubbed
        html_secret = 'Sec"ret&<Pass>!9'
        fw.register(html_secret)
        html_scrubbed, html_count = fw.scrub_text(
            '<div>Sec&quot;ret&amp;&lt;Pass&gt;!9</div>',
            context="html_test",
        )
        self.assertEqual(html_scrubbed, f"<div>{REDACTED_TOKEN}</div>")
        self.assertEqual(html_count, 1)

        fw.assert_no_secrets(scrubbed)
        with self.assertRaises(SecretLeakDetectedError):
            fw.assert_no_secrets({"bad": b64_enc})

    def test_tamper_evident_audit_log_detects_modification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = pathlib.Path(tmp) / "audit.jsonl"
            fw = RedactionFirewall()
            fw.register("DoNotLogMe!42")
            audit = TamperEvidentAuditLog(log_path, firewall=fw)

            audit.log_event("vault.initialized", details={"note": "DoNotLogMe!42"})
            audit.log_event("rotation.prepared", handle="cred_abc", details={"length": 24})
            audit.log_event("rotation.committed", handle="cred_abc", details={"ok": True})

            valid, errors = audit.verify_chain()
            self.assertTrue(valid, msg=f"Unexpected errors: {errors}")

            # Verify secret was scrubbed before hitting disk
            raw_text = log_path.read_text(encoding="utf-8")
            self.assertNotIn("DoNotLogMe!42", raw_text)
            self.assertIn(REDACTED_TOKEN, raw_text)

            # Tamper with second record on disk and verify chain fails immediately
            lines = log_path.read_text(encoding="utf-8").splitlines()
            rec2 = json.loads(lines[1])
            rec2["details"]["length"] = 999
            lines[1] = json.dumps(rec2)
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            valid_after, errors_after = audit.verify_chain()
            self.assertFalse(valid_after)
            self.assertTrue(any("entry_hash mismatch" in e for e in errors_after))

            # Repair MUST refuse tampered records
            diag = audit.diagnose_chain()
            self.assertEqual(diag["tampered_records"], 1)
            self.assertFalse(diag["concurrent_fork_only"])
            with self.assertRaises(ValueError):
                audit.repair_concurrent_chain()

    def test_concurrent_instances_and_subprocesses_preserve_valid_hash_chain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = pathlib.Path(tmp) / "audit.jsonl"
            # Two independent long-lived handles (simulating MCP server + CLI/dashboard)
            writer_a = TamperEvidentAuditLog(log_path)
            writer_b = TamperEvidentAuditLog(log_path)

            writer_a.log_event("mcp.started", details={"pid": 1})
            writer_b.log_event("cli.scan", details={"pid": 2})
            writer_a.log_event("mcp.tool_called", details={"step": 1})
            writer_b.log_event("cli.list", details={"step": 2})
            writer_a.log_event("mcp.tool_called", details={"step": 3})

            # Also spawn 2 real parallel OS subprocesses appending 10 events each
            env = dict(os.environ)
            src_dir = str(pathlib.Path(__file__).resolve().parents[1] / "src")
            env["PYTHONPATH"] = src_dir + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
            worker_code = (
                "import sys; from vault_sentinel.audit import TamperEvidentAuditLog; "
                "log = TamperEvidentAuditLog(sys.argv[1]); "
                "[log.log_event('worker.tick', details={'w': sys.argv[2], 'i': i}) for i in range(10)]"
            )
            p1 = subprocess.Popen([sys.executable, "-c", worker_code, str(log_path), "p1"], env=env)
            p2 = subprocess.Popen([sys.executable, "-c", worker_code, str(log_path), "p2"], env=env)
            self.assertEqual(p1.wait(timeout=15), 0)
            self.assertEqual(p2.wait(timeout=15), 0)

            valid, errors = writer_a.verify_chain()
            self.assertTrue(valid, msg=f"Concurrent chain errors: {errors}")
            entries = writer_a.recent(limit=50)
            self.assertEqual(len(entries), 25)
            self.assertEqual([e["seq"] for e in entries], list(range(1, 26)))

    def test_repair_concurrent_fork_preserves_backup_and_rechains_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = pathlib.Path(tmp) / "audit.jsonl"

            def _make_rec(seq: int, ts: str, ev: str, prev: str) -> dict:
                body = {
                    "seq": seq,
                    "timestamp": ts,
                    "event_type": ev,
                    "handle": None,
                    "details": {"src": ev},
                    "prev_hash": prev,
                }
                return {**body, "entry_hash": _compute_entry_hash(body)}

            # Simulate a pre-fix fork: r1 -> r2 (CLI) and r1 -> r2_stale (MCP)
            r1 = _make_rec(1, "2026-12-08T10:00:00+00:00", "vault.initialized", GENESIS_HASH)
            r2_cli = _make_rec(2, "2026-12-08T10:01:00+00:00", "daemon.scan_completed", r1["entry_hash"])
            r2_mcp = _make_rec(2, "2026-12-08T10:02:00+00:00", "mcp.client_initialized", r1["entry_hash"])
            r3_mcp = _make_rec(3, "2026-12-08T10:03:00+00:00", "mcp.rotation_started", r2_mcp["entry_hash"])
            log_path.write_text(
                "\n".join(_canonical_json(r) for r in (r1, r2_cli, r2_mcp, r3_mcp)) + "\n",
                encoding="utf-8",
            )

            audit = TamperEvidentAuditLog(log_path)
            diag = audit.diagnose_chain()
            self.assertFalse(diag["valid"])
            self.assertEqual(diag["tampered_records"], 0)
            self.assertTrue(diag["concurrent_fork_only"])

            runner = CliRunner()
            r_check = runner.invoke(cli_main, ["verify-audit", "--audit-log", str(log_path)])
            self.assertNotEqual(r_check.exit_code, 0)
            self.assertIn("verify-audit --repair", r_check.output)

            r_fix = runner.invoke(cli_main, ["verify-audit", "--audit-log", str(log_path), "--repair"])
            self.assertEqual(r_fix.exit_code, 0, r_fix.output)
            self.assertIn("Repaired concurrent-writer fork cleanly", r_fix.output)

            valid_after, errors_after = audit.verify_chain()
            self.assertTrue(valid_after, msg=f"Errors after repair: {errors_after}")
            entries = audit.recent(limit=20)
            self.assertEqual(len(entries), 5)  # 4 original + 1 audit.chain_repaired
            self.assertEqual(entries[-1]["event_type"], "audit.chain_repaired")
            backup_name = entries[-1]["details"]["backup_file"]
            self.assertTrue((pathlib.Path(tmp) / backup_name).exists())

