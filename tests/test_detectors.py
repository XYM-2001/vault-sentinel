"""Tests for HIBP k-anonymity, blind hygiene audit, and Google alert email parser."""

from __future__ import annotations

import hashlib
import pathlib
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from vault_sentinel.crypto import FAST_TEST_KDF
from vault_sentinel.detectors import (
    GoogleAlertEmailParser,
    HIBPKAnonymityDetector,
    PasswordHygieneAuditor,
    match_alerts_to_vault,
)
from vault_sentinel.vault import LocalEncryptedVault


class DetectorsTests(unittest.TestCase):
    def test_hibp_k_anonymity_sends_only_5_char_prefix(self) -> None:
        seen_prefixes: list[str] = []
        pwned_pw = "PwnedExample!2024"
        clean_pw = "CleanUnseen!2026#99"
        pwned_sha1 = hashlib.sha1(pwned_pw.encode("utf-8")).hexdigest().upper()
        clean_sha1 = hashlib.sha1(clean_pw.encode("utf-8")).hexdigest().upper()

        def fake_fetcher(prefix: str) -> str:
            seen_prefixes.append(prefix)
            if prefix == pwned_sha1[:5]:
                return (
                    f"{pwned_sha1[5:]}:42\n"
                    f"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\n"
                )
            # Include a padded zero entry matching clean_sha1 suffix to verify padding=0 is ignored
            return f"{clean_sha1[5:]}:0\n"

        detector = HIBPKAnonymityDetector(fetcher=fake_fetcher)

        with tempfile.TemporaryDirectory() as tmp:
            vault = LocalEncryptedVault.create(
                pathlib.Path(tmp) / "hibp.vault",
                "VaultPass!123",
                kdf_params=FAST_TEST_KDF,
            )
            h_pwned = vault.add_entry(
                site_name="BreachedSite",
                login_url="https://breached.example.test/login",
                username="u1@example.com",
                password=pwned_pw,
            ).handle
            h_clean = vault.add_entry(
                site_name="CleanSite",
                login_url="https://clean.example.test/login",
                username="u2@example.com",
                password=clean_pw,
            ).handle

            findings = detector.scan_vault(vault)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].handle, h_pwned)
            self.assertEqual(findings[0].breach_count, 42)
            self.assertTrue(vault.get_blind_view(h_pwned).compromised)
            self.assertFalse(vault.get_blind_view(h_clean).compromised)

            for prefix in seen_prefixes:
                self.assertEqual(len(prefix), 5)
                self.assertNotIn(pwned_pw, prefix)
                self.assertNotEqual(prefix, pwned_sha1)

    def test_blind_hygiene_audit_detects_reuse_short_and_stale(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault = LocalEncryptedVault.create(
                pathlib.Path(tmp) / "hyg.vault",
                "VaultPass!123",
                kdf_params=FAST_TEST_KDF,
            )
            reused = "ReusedPass!2024"
            h1 = vault.add_entry(
                site_name="SiteA",
                login_url="https://a.example.test/login",
                username="user@example.com",
                password=reused,
            ).handle
            h2 = vault.add_entry(
                site_name="SiteB",
                login_url="https://b.example.test/login",
                username="user@example.com",
                password=reused,
            ).handle
            h_weak = vault.add_entry(
                site_name="WeakSite",
                login_url="https://weak.example.test/login",
                username="user@example.com",
                password="short1",
            ).handle

            auditor = PasswordHygieneAuditor(min_length=14, max_age_days=365)
            future_now = datetime.now(timezone.utc) + timedelta(days=400)
            issues_map, findings = auditor.audit_vault(vault, now=future_now)

            self.assertIn("reused_password", issues_map[h1])
            self.assertIn("reused_password", issues_map[h2])
            self.assertIn("stale_password", issues_map[h1])
            self.assertIn("short_password", issues_map[h_weak])
            self.assertIn("low_entropy", issues_map[h_weak])
            self.assertEqual(len(findings), 3)
            for f in findings:
                self.assertNotIn(reused, f.summary)
                self.assertNotIn("short1", f.summary)

    def test_google_alert_email_parser_strips_pii_and_matches_vault(self) -> None:
        google_sender = "no-reply@" + "accounts.google.com"
        synthetic_recipient = "victim-alias@example.com"
        raw_eml = (
            f"From: Google <{google_sender}>\r\n"
            f"To: {synthetic_recipient}\r\n"
            "Subject: Critical security alert: compromised password found in a data breach\r\n"
            "Message-ID: <alert-001@example.test>\r\n"
            "Date: Thu, 03 Dec 2026 10:00:00 -0800\r\n"
            "Content-Type: text/html; charset=utf-8\r\n\r\n"
            "<html><body>"
            "<p>Google Password Checkup detected that your saved password for "
            "<a href='https://shop.example.test/login'>shop.example.test</a> "
            f"(account {synthetic_recipient}) was exposed in a data breach.</p>"
            "<p>Review <a href='https://myaccount.google.com/security'>your account</a>.</p>"
            "</body></html>\r\n"
        ).encode("utf-8")

        finding = GoogleAlertEmailParser.parse_eml_bytes(raw_eml)
        self.assertIsNotNone(finding)
        assert finding is not None
        self.assertEqual(finding.alert_type, "google_password_alert")
        self.assertIn("shop.example.test", finding.affected_domains)
        self.assertNotIn("myaccount.google.com", finding.affected_domains)
        self.assertNotIn("example.com", finding.affected_domains)

        serialized = finding.model_dump_json()
        self.assertNotIn(synthetic_recipient, serialized)
        self.assertNotIn("Google Password Checkup detected", serialized)

        with tempfile.TemporaryDirectory() as tmp:
            vault = LocalEncryptedVault.create(
                pathlib.Path(tmp) / "alert.vault",
                "VaultPass!123",
                kdf_params=FAST_TEST_KDF,
            )
            h_shop = vault.add_entry(
                site_name="ShopExample",
                login_url="https://shop.example.test/login",
                username=synthetic_recipient,
                password="ShopPassword!123",
            ).handle
            matched = match_alerts_to_vault([finding], vault)
            self.assertEqual(len(matched), 1)
            self.assertEqual(matched[0].handle, h_shop)
            view = vault.get_blind_view(h_shop)
            self.assertTrue(view.compromised)
            self.assertIn("email_alert:google_password_alert", view.alert_sources)

    def test_hibp_preserves_other_alert_sources_when_clean_and_clears_hibp_tag(self) -> None:
        detector = HIBPKAnonymityDetector(fetcher=lambda _prefix: "")
        with tempfile.TemporaryDirectory() as tmp:
            vault = LocalEncryptedVault.create(
                pathlib.Path(tmp) / "preserve.vault",
                "VaultPass!123",
                kdf_params=FAST_TEST_KDF,
            )
            h = vault.add_entry(
                site_name="AlertedSite",
                login_url="https://login.shop.example.test/auth",
                username="u@example.com",
                password="UniqueCleanPassword!2026#X",
            ).handle
            vault.update_scan_status(h, compromised=True, alert_source="hibp_k_anonymity")
            vault.update_scan_status(h, compromised=True, alert_source="email_alert:google_password_alert")

            findings = detector.scan_vault(vault)
            self.assertEqual(findings, [])
            view = vault.get_blind_view(h)
            self.assertTrue(view.compromised)
            self.assertEqual(view.alert_sources, ["email_alert:google_password_alert"])

    def test_hygiene_predictable_pattern_and_bidirectional_alert_domain_match(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault = LocalEncryptedVault.create(
                pathlib.Path(tmp) / "patterns.vault",
                "VaultPass!123",
                kdf_params=FAST_TEST_KDF,
            )
            h = vault.add_entry(
                site_name="SubdomainPortal",
                login_url="https://login.shop.example.test/signin",
                username="u@example.com",
                password="Qwerty12345!@#Extra",
            ).handle

            auditor = PasswordHygieneAuditor()
            issues_map, findings = auditor.audit_vault(vault)
            self.assertIn("predictable_pattern", issues_map[h])
            self.assertNotIn("Qwerty12345", findings[0].summary)

            google_sender = "no-reply@" + "accounts.google.com"
            raw_eml = (
                f"From: Security <{google_sender}>\r\n"
                "Subject: Security alert: password found in a data breach\r\n"
                "Message-ID: <apex-match@example.test>\r\n\r\n"
                "Your password for https://shop.example.test was exposed.\r\n"
            ).encode("utf-8")
            alert = GoogleAlertEmailParser.parse_eml_bytes(raw_eml)
            assert alert is not None
            matched = match_alerts_to_vault([alert], vault)
            self.assertEqual(len(matched), 1)
            self.assertEqual(matched[0].handle, h)

    def test_daemon_survives_hibp_network_error_with_warning(self) -> None:
        import urllib.error
        from vault_sentinel.audit import TamperEvidentAuditLog
        from vault_sentinel.broker import SecretBroker
        from vault_sentinel.daemon import SentinelDaemon
        from vault_sentinel.redaction import RedactionFirewall

        def failing_fetcher(_prefix: str) -> str:
            raise urllib.error.URLError("offline test")

        with tempfile.TemporaryDirectory() as tmp:
            fw = RedactionFirewall()
            audit = TamperEvidentAuditLog(pathlib.Path(tmp) / "audit.jsonl", firewall=fw)
            vault = LocalEncryptedVault.create(
                pathlib.Path(tmp) / "offline.vault",
                "VaultPass!123",
                kdf_params=FAST_TEST_KDF,
                firewall=fw,
            )
            vault.add_entry(
                site_name="WeakOffline",
                login_url="https://offline.example.test/login",
                username="u@example.com",
                password="short",
            )
            broker = SecretBroker(vault, fw, audit)
            daemon = SentinelDaemon(broker, hibp=HIBPKAnonymityDetector(fetcher=failing_fetcher))
            report = daemon.run_once()
            self.assertEqual(len(report.warnings), 1)
            self.assertIn("HIBP", report.warnings[0])
            self.assertEqual(report.hygiene_flagged_count, 1)
