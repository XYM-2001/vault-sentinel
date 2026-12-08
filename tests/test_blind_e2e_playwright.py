"""Real headless Playwright E2E and adversarial zero-knowledge verification tests."""

from __future__ import annotations

import base64
import json
import pathlib
import tempfile
import unittest
import urllib.parse
from typing import Any

from vault_sentinel.agent import BlindRotationAgent
from vault_sentinel.audit import TamperEvidentAuditLog
from vault_sentinel.broker import DomainPinningError, SecretBroker
from vault_sentinel.browser import BlindBrowserSession
from vault_sentinel.crypto import FAST_TEST_KDF
from vault_sentinel.llm import DeterministicRuleProvider, LLMProvider, LLMResponse
from vault_sentinel.models import HitlPrompt
from vault_sentinel.redaction import REDACTED_TOKEN, RedactionFirewall
from vault_sentinel.vault import LocalEncryptedVault

from tests.mock_site import MockTargetServer


class RecordingLLMProvider:
    """Spy wrapper capturing every single prompt, tool call, and tool output sent to the LLM."""

    def __init__(self, inner: LLMProvider) -> None:
        self.inner = inner
        self.transcripts: list[dict[str, Any]] = []

    async def next_action(
        self,
        system_instruction: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LLMResponse:
        resp = await self.inner.next_action(system_instruction, messages, tools)
        self.transcripts.append(
            {
                "system_instruction": system_instruction,
                "messages": json.loads(json.dumps(messages)),
                "tools": tools,
                "response": {
                    "text": resp.text,
                    "tool_calls": [
                        {"id": tc.id, "name": tc.name, "arguments": tc.arguments}
                        for tc in resp.tool_calls
                    ],
                },
            }
        )
        return resp


def _assert_zero_secret_leakage(
    testcase: unittest.TestCase,
    secrets_to_check: list[str],
    payload_text: str,
    label: str,
) -> None:
    for secret in secrets_to_check:
        if not secret:
            continue
        variants = {
            secret,
            urllib.parse.quote(secret, safe=""),
            urllib.parse.quote_plus(secret),
            base64.b64encode(secret.encode("utf-8")).decode("ascii"),
        }
        for variant in variants:
            testcase.assertNotIn(
                variant,
                payload_text,
                msg=f"ZERO-KNOWLEDGE VIOLATION: secret variant leaked in {label}!",
            )


class BlindPlaywrightE2ETests(unittest.IsolatedAsyncioTestCase):
    async def test_e2e_blind_rotation_with_relogin_and_zero_knowledge_proof(self) -> None:
        master_pass = "MasterVaultPass!2026"
        old_pass = "OldTestPass!2025"
        username = "demo_user@example.com"

        with MockTargetServer(username=username, initial_password=old_pass) as srv, tempfile.TemporaryDirectory() as tmp:
            vpath = pathlib.Path(tmp) / "e2e.vault"
            apath = pathlib.Path(tmp) / "audit.jsonl"

            fw = RedactionFirewall()
            audit = TamperEvidentAuditLog(apath, firewall=fw)
            vault = LocalEncryptedVault.create(vpath, master_pass, kdf_params=FAST_TEST_KDF, firewall=fw)
            view = vault.add_entry(
                site_name="MockPortal",
                login_url=f"{srv.base_url}/login",
                change_password_url=f"{srv.base_url}/settings/security",
                username=username,
                password=old_pass,
            )
            broker = SecretBroker(vault, fw, audit)
            spy_llm = RecordingLLMProvider(DeterministicRuleProvider())
            agent = BlindRotationAgent(broker, spy_llm, headless=True)

            result = await agent.rotate_credential(view.handle, max_steps=16, verify_relogin=True)
            self.assertEqual(result.status, "rotated", msg=result.message)
            self.assertTrue(result.verified_relogin)
            self.assertNotEqual(srv.current_password, old_pass)

            trusted = vault.get_trusted_entry(view.handle)
            self.assertEqual(trusted.current_password, srv.current_password)
            self.assertEqual(len(trusted.password_history), 1)
            self.assertEqual(trusted.password_history[0].password, old_pass)

            transcript_blob = json.dumps(spy_llm.transcripts)
            audit_blob = apath.read_text(encoding="utf-8")
            sensitive = [master_pass, old_pass, srv.current_password, username]
            _assert_zero_secret_leakage(self, sensitive, transcript_blob, "LLM transcript")
            _assert_zero_secret_leakage(self, sensitive, audit_blob, "audit log")

            valid, errors = audit.verify_chain()
            self.assertTrue(valid, msg=f"Audit chain error: {errors}")

    async def test_hostile_echo_page_redaction_and_domain_pinning(self) -> None:
        master_pass = "MasterVaultPass!2026"
        old_pass = "OldTestPass!2025"
        username = "demo_user@example.com"

        with MockTargetServer(username=username, initial_password=old_pass) as srv, tempfile.TemporaryDirectory() as tmp:
            vpath = pathlib.Path(tmp) / "echo.vault"
            apath = pathlib.Path(tmp) / "audit.jsonl"

            fw = RedactionFirewall()
            audit = TamperEvidentAuditLog(apath, firewall=fw)
            vault = LocalEncryptedVault.create(vpath, master_pass, kdf_params=FAST_TEST_KDF, firewall=fw)
            view = vault.add_entry(
                site_name="EchoSite",
                login_url=f"{srv.base_url}/login?echo_bug=1",
                username=username,
                password=old_pass,
                allowed_domains=["127.0.0.1"],
            )
            broker = SecretBroker(vault, fw, audit)
            spy_llm = RecordingLLMProvider(DeterministicRuleProvider())
            agent = BlindRotationAgent(broker, spy_llm, headless=True)

            result = await agent.rotate_credential(view.handle, max_steps=16, verify_relogin=True)
            self.assertEqual(result.status, "rotated", msg=result.message)
            self.assertGreaterEqual(fw.total_interceptions, 1)

            transcript_blob = json.dumps(spy_llm.transcripts)
            self.assertIn(REDACTED_TOKEN, transcript_blob)
            _assert_zero_secret_leakage(
                self,
                [master_pass, old_pass, srv.current_password, username],
                transcript_blob,
                "echo page LLM transcript",
            )
            events = [e["event_type"] for e in audit.recent(100)]
            self.assertIn("security.redaction_triggered", events)

            # Domain pinning: navigating to /open-redirect (redirects 127.0.0.1 -> localhost) MUST fail
            async with BlindBrowserSession(broker, headless=True) as browser:
                with self.assertRaises(DomainPinningError):
                    await browser.navigate(f"{srv.base_url}/open-redirect", view.handle)
                with self.assertRaises(DomainPinningError):
                    broker.resolve_secret_for_browser(
                        view.handle,
                        "current_password",
                        "https://evil-phishing.example.test/login",
                    )

    async def test_mfa_hitl_pause_and_resume_completes_rotation(self) -> None:
        master_pass = "MasterVaultPass!2026"
        old_pass = "OldTestPass!2025"
        username = "demo_user@example.com"
        hitl_prompts: list[HitlPrompt] = []

        async def hitl_handler(prompt: HitlPrompt) -> str:
            hitl_prompts.append(prompt)
            if prompt.reason == "mfa_required":
                return "otp:654321"
            return "approved"

        with MockTargetServer(username=username, initial_password=old_pass) as srv, tempfile.TemporaryDirectory() as tmp:
            vpath = pathlib.Path(tmp) / "mfa.vault"
            apath = pathlib.Path(tmp) / "audit.jsonl"

            fw = RedactionFirewall()
            audit = TamperEvidentAuditLog(apath, firewall=fw)
            vault = LocalEncryptedVault.create(vpath, master_pass, kdf_params=FAST_TEST_KDF, firewall=fw)
            view = vault.add_entry(
                site_name="MfaSite",
                login_url=f"{srv.base_url}/login?mfa=1",
                username=username,
                password=old_pass,
                allowed_domains=["127.0.0.1"],
            )
            broker = SecretBroker(vault, fw, audit)
            spy_llm = RecordingLLMProvider(DeterministicRuleProvider())
            agent = BlindRotationAgent(broker, spy_llm, headless=True, hitl_handler=hitl_handler)

            result = await agent.rotate_credential(view.handle, max_steps=20, verify_relogin=True)
            self.assertEqual(result.status, "rotated", msg=result.message)
            self.assertFalse(result.verified_relogin)
            self.assertEqual([p.reason for p in hitl_prompts], ["mfa_required", "manual_confirmation"])

            transcript_blob = json.dumps(spy_llm.transcripts)
            _assert_zero_secret_leakage(
                self,
                [master_pass, old_pass, srv.current_password, username, "654321"],
                transcript_blob,
                "MFA LLM transcript",
            )

    async def test_e2e_two_step_login_rotation_with_progress_and_zero_knowledge(self) -> None:
        master_pass = "MasterVaultPass!2026"
        old_pass = "OldTwoStep!2025"
        username = "two_step_user@example.com"
        progress_stages: list[str] = []

        with MockTargetServer(username=username, initial_password=old_pass) as srv, tempfile.TemporaryDirectory() as tmp:
            vpath = pathlib.Path(tmp) / "twostep.vault"
            apath = pathlib.Path(tmp) / "audit.jsonl"

            fw = RedactionFirewall()
            audit = TamperEvidentAuditLog(apath, firewall=fw)
            vault = LocalEncryptedVault.create(vpath, master_pass, kdf_params=FAST_TEST_KDF, firewall=fw)
            view = vault.add_entry(
                site_name="TwoStepPortal",
                login_url=f"{srv.base_url}/login?two_step=1",
                change_password_url=f"{srv.base_url}/settings/security",
                username=username,
                password=old_pass,
            )
            broker = SecretBroker(vault, fw, audit)
            spy_llm = RecordingLLMProvider(DeterministicRuleProvider())
            agent = BlindRotationAgent(broker, spy_llm, headless=True)

            result = await agent.rotate_credential(
                view.handle,
                max_steps=20,
                verify_relogin=True,
                on_progress=lambda ev: progress_stages.append(ev.stage),
            )
            self.assertEqual(result.status, "rotated", msg=result.message)
            self.assertTrue(result.verified_relogin)
            self.assertNotEqual(srv.current_password, old_pass)
            self.assertIn("preparing", progress_stages)
            self.assertIn("verifying_relogin", progress_stages)
            self.assertEqual(progress_stages[-1], "committed")

            transcript_blob = json.dumps(spy_llm.transcripts)
            _assert_zero_secret_leakage(
                self,
                [master_pass, old_pass, srv.current_password, username],
                transcript_blob,
                "Two-step LLM transcript",
            )

    async def test_e2e_adaptive_password_policy_negotiation_and_zero_knowledge(self) -> None:
        master_pass = "MasterVaultPass!2026"
        old_pass = "OldStrictPass!2025"
        username = "strict_user@example.com"
        stages: list[str] = []

        with MockTargetServer(username=username, initial_password=old_pass) as srv, tempfile.TemporaryDirectory() as tmp:
            vpath = pathlib.Path(tmp) / "strict.vault"
            apath = pathlib.Path(tmp) / "audit.jsonl"

            fw = RedactionFirewall()
            audit = TamperEvidentAuditLog(apath, firewall=fw)
            vault = LocalEncryptedVault.create(vpath, master_pass, kdf_params=FAST_TEST_KDF, firewall=fw)
            view = vault.add_entry(
                site_name="StrictPolicyBank",
                login_url=f"{srv.base_url}/login?strict_policy=1",
                change_password_url=f"{srv.base_url}/settings/security?strict_policy=1",
                username=username,
                password=old_pass,
            )
            broker = SecretBroker(vault, fw, audit)
            spy_llm = RecordingLLMProvider(DeterministicRuleProvider())
            agent = BlindRotationAgent(broker, spy_llm, headless=True)

            # Start with default 24-char policy; target rejects >16 chars & brackets, agent adapts autonomously!
            result = await agent.rotate_credential(
                view.handle,
                max_steps=25,
                verify_relogin=True,
                on_progress=lambda ev: stages.append(ev.stage),
            )
            self.assertEqual(result.status, "rotated", msg=result.message)
            self.assertTrue(result.verified_relogin)
            self.assertIn("policy_adapted", stages)
            self.assertLessEqual(len(srv.current_password), 16)

            trusted = vault.get_trusted_entry(view.handle)
            self.assertEqual(trusted.current_password, srv.current_password)
            self.assertGreaterEqual(len(trusted.abandoned_candidates), 1)

            transcript_blob = json.dumps(spy_llm.transcripts)
            audit_blob = apath.read_text(encoding="utf-8")
            sensitive = [
                master_pass,
                old_pass,
                srv.current_password,
                username,
                *[a.password for a in trusted.abandoned_candidates],
            ]
            _assert_zero_secret_leakage(self, sensitive, transcript_blob, "Strict policy LLM transcript")
            _assert_zero_secret_leakage(self, sensitive, audit_blob, "Strict policy audit log")

    async def test_e2e_overlay_dismissal_well_known_discovery_and_iframe_rotation(self) -> None:
        master_pass = "MasterVaultPass!2026"
        old_pass = "OldIframePass!2025"
        username = "iframe_user@example.com"

        with MockTargetServer(username=username, initial_password=old_pass) as srv, tempfile.TemporaryDirectory() as tmp:
            vpath = pathlib.Path(tmp) / "iframe.vault"
            apath = pathlib.Path(tmp) / "audit.jsonl"

            fw = RedactionFirewall()
            audit = TamperEvidentAuditLog(apath, firewall=fw)
            vault = LocalEncryptedVault.create(vpath, master_pass, kdf_params=FAST_TEST_KDF, firewall=fw)
            # Notice change_password_url=None: agent must dismiss cookie overlay, log in to /home,
            # probe /.well-known/change-password, and fill the password form inside the pinned iframe!
            view = vault.add_entry(
                site_name="IframeOverlayPortal",
                login_url=f"{srv.base_url}/login?overlay=1&well_known=1&iframe_change=1",
                change_password_url=None,
                username=username,
                password=old_pass,
            )
            broker = SecretBroker(vault, fw, audit)
            spy_llm = RecordingLLMProvider(DeterministicRuleProvider())
            agent = BlindRotationAgent(broker, spy_llm, headless=True)

            result = await agent.rotate_credential(view.handle, max_steps=25, verify_relogin=True)
            self.assertEqual(result.status, "rotated", msg=result.message)
            self.assertTrue(result.verified_relogin)
            self.assertNotEqual(srv.current_password, old_pass)

            events = [e["event_type"] for e in audit.recent(100)]
            self.assertIn("browser.overlay_dismissed", events)
            self.assertIn("browser.well_known_discovered", events)

            transcript_blob = json.dumps(spy_llm.transcripts)
            _assert_zero_secret_leakage(
                self,
                [master_pass, old_pass, srv.current_password, username],
                transcript_blob,
                "Iframe + well-known LLM transcript",
            )

    async def test_e2e_autonomous_batch_remediation_and_post_rotation_reuse_reaudit(self) -> None:
        from vault_sentinel.detectors import PasswordHygieneAuditor
        from vault_sentinel.orchestrator import RemediationOrchestrator

        master_pass = "MasterVaultPass!2026"
        shared_pass = "SharedLeaked!2025"

        with (
            MockTargetServer(username="u1@example.com", initial_password=shared_pass) as srv1,
            MockTargetServer(username="u2@example.com", initial_password=shared_pass) as srv2,
            tempfile.TemporaryDirectory() as tmp,
        ):
            vpath = pathlib.Path(tmp) / "batch.vault"
            apath = pathlib.Path(tmp) / "audit.jsonl"

            fw = RedactionFirewall()
            audit = TamperEvidentAuditLog(apath, firewall=fw)
            vault = LocalEncryptedVault.create(vpath, master_pass, kdf_params=FAST_TEST_KDF, firewall=fw)
            v1 = vault.add_entry(
                site_name="PortalAlpha",
                login_url=f"{srv1.base_url}/login",
                change_password_url=f"{srv1.base_url}/settings/security",
                username="u1@example.com",
                password=shared_pass,
            )
            v2 = vault.add_entry(
                site_name="PortalBeta",
                login_url=f"{srv2.base_url}/login",
                change_password_url=f"{srv2.base_url}/settings/security",
                username="u2@example.com",
                password=shared_pass,
            )
            vault.update_scan_status(v1.handle, compromised=True, breach_count=42, alert_source="hibp_k_anonymity")
            PasswordHygieneAuditor().audit_vault(vault)

            broker = SecretBroker(vault, fw, audit)
            orchestrator = RemediationOrchestrator(broker, lambda: DeterministicRuleProvider(), headless=True)

            plan = orchestrator.plan_remediation(min_severity="medium")
            self.assertEqual(plan.actionable_count, 2)
            # Compromised + reused entry MUST rank higher than reused-only entry
            self.assertEqual(plan.items[0].handle, v1.handle)
            self.assertEqual(plan.items[0].severity, "critical")

            # Rotate only top-1 via limit=1; post-rotation hygiene re-audit clears reuse on v2 too!
            report = await orchestrator.execute_plan(min_severity="medium", limit=1, verify_relogin=True)
            self.assertEqual(report.attempted, 1)
            self.assertEqual(report.rotated, 1)
            self.assertEqual(report.skipped, 1)
            self.assertGreater(report.health_score_after, report.health_score_before)
            self.assertNotIn("reused_password", vault.get_blind_view(v2.handle).hygiene_issues)
