"""Tests for Argon2id/AES-256-GCM cryptography, LocalEncryptedVault, CSV import, and adapters."""

from __future__ import annotations

import json
import os
import pathlib
import stat
import subprocess
import tempfile
import unittest

from vault_sentinel.crypto import (
    FAST_TEST_KDF,
    VaultAuthError,
    blind_hmac_fingerprint,
    decrypt_envelope,
    derive_key,
    encrypt_envelope,
    generate_secure_password,
    zero_bytearray,
)
from vault_sentinel.redaction import RedactionFirewall
from vault_sentinel.vault import (
    BitwardenAdapter,
    ChromeCSVImporter,
    KeePassXCAdapter,
    LocalEncryptedVault,
    VaultLockedError,
)


class CryptoAndVaultTests(unittest.TestCase):
    def test_argon2id_and_aesgcm_roundtrip_and_tamper_detection(self) -> None:
        salt = os.urandom(16)
        key = derive_key("CorrectHorseBatteryStaple!", salt, FAST_TEST_KDF)
        aad = b"vault-sentinel:v1"
        env = encrypt_envelope(b'{"secret":"dummy"}', key, aad)
        self.assertEqual(decrypt_envelope(env, key, aad), b'{"secret":"dummy"}')

        wrong_key = derive_key("WrongPassphrase!", salt, FAST_TEST_KDF)
        with self.assertRaises(VaultAuthError):
            decrypt_envelope(env, wrong_key, aad)

        with self.assertRaises(VaultAuthError):
            decrypt_envelope(env, key, b"wrong-aad")

        tampered = dict(env)
        tampered["ciphertext"] = "A" + env["ciphertext"][1:]
        with self.assertRaises(VaultAuthError):
            decrypt_envelope(tampered, key, aad)

    def test_zero_bytearray_and_password_policy(self) -> None:
        buf = bytearray(b"sensitive-key-material")
        zero_bytearray(buf)
        self.assertEqual(bytes(buf), b"\x00" * len(buf))

        pw = generate_secure_password(length=28, include_symbols=True, exclude_ambiguous=True)
        self.assertEqual(len(pw), 28)
        self.assertTrue(any(c.islower() for c in pw))
        self.assertTrue(any(c.isupper() for c in pw))
        self.assertTrue(any(c.isdigit() for c in pw))
        self.assertTrue(any(not c.isalnum() for c in pw))
        for amb in "0O1Il":
            self.assertNotIn(amb, pw)

    def test_local_vault_permissions_two_phase_rotation_and_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vpath = pathlib.Path(tmp) / "test.vault"
            fw = RedactionFirewall()
            vault = LocalEncryptedVault.create(
                vpath,
                "MasterPass!1234",
                kdf_params=FAST_TEST_KDF,
                firewall=fw,
            )
            mode = stat.S_IMODE(vpath.stat().st_mode)
            self.assertEqual(mode, 0o600)

            view = vault.add_entry(
                site_name="Example",
                login_url="https://app.example.com/login",
                username="alice@example.com",
                password="InitialPassword!99",
            )
            self.assertEqual(view.username_masked, "a***@example.com")
            self.assertNotIn("password", view.model_dump())

            # Two-phase abort preserves current_password and records abandoned_candidates
            vault.prepare_pending_password(view.handle, "CandidateAborted!11")
            self.assertTrue(vault.get_blind_view(view.handle).has_pending_rotation)
            vault.abort_rotation(view.handle, reason="test_abort")
            trusted = vault.get_trusted_entry(view.handle)
            self.assertEqual(trusted.current_password, "InitialPassword!99")
            self.assertIsNone(trusted.pending_password)
            self.assertEqual(len(trusted.abandoned_candidates), 1)
            self.assertEqual(trusted.abandoned_candidates[0].password, "CandidateAborted!11")

            # Two-phase commit promotes pending_password and archives old password
            vault.prepare_pending_password(view.handle, "RotatedStrong!22")
            vault.commit_rotation(view.handle)
            trusted_after = vault.get_trusted_entry(view.handle)
            self.assertEqual(trusted_after.current_password, "RotatedStrong!22")
            self.assertEqual(len(trusted_after.password_history), 1)
            self.assertEqual(trusted_after.password_history[0].password, "InitialPassword!99")

            # Re-open from disk with same passphrase, reject wrong passphrase
            vault.lock()
            with self.assertRaises(VaultLockedError):
                vault.list_blind_views()

            with self.assertRaises(VaultAuthError):
                LocalEncryptedVault.open(vpath, "WrongPass!")

            reopened = LocalEncryptedVault.open(vpath, "MasterPass!1234")
            self.assertEqual(reopened.get_trusted_entry(view.handle).current_password, "RotatedStrong!22")
            self.assertEqual(
                blind_hmac_fingerprint("same", reopened.get_audit_key()),
                blind_hmac_fingerprint("same", reopened.get_audit_key()),
            )

    def test_chrome_csv_import_dedup_and_shred(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vpath = pathlib.Path(tmp) / "csv.vault"
            csv_path = pathlib.Path(tmp) / "export.csv"
            csv_path.write_text(
                "name,url,username,password,note\n"
                "Shop,https://shop.example.test/login,bob@example.com,ShopPass!123,primary\n"
                "Shop Dup,https://shop.example.test/signin,bob@example.com,ShopPass!123,dup\n"
                "Mail,https://mail.example.org/auth,bob@example.com,MailPass!456,\n"
                "Invalid,,bob@example.com,NoUrlPass!1,\n",
                encoding="utf-8",
            )
            vault = LocalEncryptedVault.create(vpath, "Master!CSV123", kdf_params=FAST_TEST_KDF)
            summary = ChromeCSVImporter.import_csv(csv_path, vault, shred_source=True)
            self.assertEqual(summary.imported_count, 2)
            self.assertEqual(summary.skipped_duplicates, 1)
            self.assertEqual(summary.skipped_invalid, 1)
            self.assertTrue(summary.shredded_source)
            self.assertFalse(csv_path.exists())

    def test_keepassxc_and_bitwarden_adapters_never_pass_secrets_in_args(self) -> None:
        recorded_cmds: list[tuple[list[str], str | None, dict[str, str] | None]] = []

        def fake_kpx_runner(cmd, *, input_text=None, env=None):
            recorded_cmds.append((cmd, input_text, env))
            if cmd[1] == "ls":
                return subprocess.CompletedProcess(cmd, 0, stdout="/Banking\n", stderr="")
            if cmd[1] == "show":
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout="Banking\nhttps://bank.example.test/login\nbanker@example.com\nBankSecret!77\n",
                    stderr="",
                )
            if cmd[1] == "edit":
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        fw = RedactionFirewall()
        kpx = KeePassXCAdapter("/tmp/mock.kdbx", "KpxMaster!9", firewall=fw, runner=fake_kpx_runner)
        views = kpx.list_blind_views()
        self.assertEqual(len(views), 1)
        self.assertEqual(views[0].username_masked, "b***@example.com")
        kpx.prepare_pending_password(views[0].handle, "KpxNewSecret!88")
        kpx.commit_rotation(views[0].handle)
        for cmd, stdin_txt, _ in recorded_cmds:
            joined = " ".join(cmd)
            self.assertNotIn("KpxMaster!9", joined)
            self.assertNotIn("KpxNewSecret!88", joined)
            self.assertIn("KpxMaster!9", stdin_txt or "")

        bw_cmds: list[tuple[list[str], str | None, dict[str, str] | None]] = []
        bw_items = [
            {
                "id": "item-1",
                "type": 1,
                "name": "Portal",
                "login": {
                    "username": "portal@example.com",
                    "password": "PortalOld!55",
                    "uris": [{"uri": "https://portal.example.test/login"}],
                },
            }
        ]

        def fake_bw_runner(cmd, *, input_text=None, env=None):
            bw_cmds.append((cmd, input_text, env))
            if cmd[1:3] == ["list", "items"]:
                return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(bw_items), stderr="")
            if cmd[1:3] == ["edit", "item"]:
                return subprocess.CompletedProcess(cmd, 0, stdout="{}", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="{}", stderr="")

        bw = BitwardenAdapter("bw-session-secret", firewall=fw, runner=fake_bw_runner)
        bw_views = bw.list_blind_views()
        self.assertEqual(len(bw_views), 1)
        bw.prepare_pending_password(bw_views[0].handle, "PortalNew!66")
        bw.commit_rotation(bw_views[0].handle)
        for cmd, _, env in bw_cmds:
            self.assertNotIn("bw-session-secret", " ".join(cmd))
            self.assertNotIn("PortalNew!66", " ".join(cmd))
            self.assertEqual((env or {}).get("BW_SESSION"), "bw-session-secret")
