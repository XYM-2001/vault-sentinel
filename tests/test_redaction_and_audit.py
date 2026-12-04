"""Tests for RedactionFirewall and TamperEvidentAuditLog."""

from __future__ import annotations

import base64
import json
import pathlib
import tempfile
import unittest
import urllib.parse

from vault_sentinel.audit import TamperEvidentAuditLog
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
