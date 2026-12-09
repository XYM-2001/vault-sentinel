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
    ChromeCSVExporter,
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
        flipped_first = "B" if env["ciphertext"].startswith("A") else "A"
        tampered["ciphertext"] = flipped_first + env["ciphertext"][1:]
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

    def test_update_delete_rekey_batch_write_and_concurrency(self) -> None:
        from concurrent.futures import ThreadPoolExecutor

        with tempfile.TemporaryDirectory() as tmp:
            vpath = pathlib.Path(tmp) / "crud.vault"
            fw = RedactionFirewall()
            vault = LocalEncryptedVault.create(
                vpath,
                "OldMaster!2026",
                kdf_params=FAST_TEST_KDF,
                firewall=fw,
            )

            write_calls = 0
            orig_write = vault._write_atomic_unlocked

            def counting_write() -> None:
                nonlocal write_calls
                write_calls += 1
                orig_write()

            vault._write_atomic_unlocked = counting_write  # type: ignore[method-assign]

            handles: list[str] = []
            with vault.batch_write():
                for idx in range(5):
                    v = vault.add_entry(
                        site_name=f"Site{idx}",
                        login_url=f"https://s{idx}.example.test/login",
                        username=f"user{idx}@example.com",
                        password=f"BatchSecret!{idx}xyz",
                    )
                    handles.append(v.handle)
            self.assertEqual(write_calls, 1)

            # Update metadata and verify domain recomputation + change_password_url clearing
            updated = vault.update_entry(
                handles[0],
                site_name="RenamedSite",
                login_url="https://moved.example.org/signin",
                change_password_url="https://account.example.org/pw",
            )
            self.assertEqual(updated.site_name, "RenamedSite")
            self.assertEqual(updated.allowed_domains, ["moved.example.org", "account.example.org"])

            cleared = vault.update_entry(handles[0], change_password_url=None)
            self.assertIsNone(cleared.change_password_url)

            # Concurrent status updates under RLock
            def mark_status(h: str) -> None:
                vault.update_scan_status(h, hygiene_issues=["stale_password"])

            with ThreadPoolExecutor(max_workers=4) as pool:
                list(pool.map(mark_status, handles))
            for h in handles:
                self.assertEqual(vault.get_blind_view(h).hygiene_issues, ["stale_password"])

            # Delete removes entry and reconciles deleted secret out of firewall
            vault.delete_entry(handles[-1])
            self.assertEqual(len(vault.list_blind_views()), 4)
            scrubbed_deleted, cnt = fw.scrub_text("BatchSecret!4xyz")
            self.assertEqual(cnt, 0)
            self.assertEqual(scrubbed_deleted, "BatchSecret!4xyz")

            # Rekey changes master passphrase and rejects old passphrase
            vault.change_master_passphrase("NewMaster!2027")
            vault.lock()
            with self.assertRaises(VaultAuthError):
                LocalEncryptedVault.open(vpath, "OldMaster!2026")
            reopened = LocalEncryptedVault.open(vpath, "NewMaster!2027")
            self.assertEqual(reopened.get_blind_view(handles[0]).site_name, "RenamedSite")
            reopened.lock()

    def test_import_csv_text_supports_aliases_and_scheme_normalization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vpath = pathlib.Path(tmp) / "alias.vault"
            vault = LocalEncryptedVault.create(vpath, "Master!Alias1", kdf_params=FAST_TEST_KDF)
            bw_csv = (
                "\ufeffname,login_uri,login_username,login_password,notes\n"
                "Portal,portal.example.test/auth,alice@example.com,PortalPass!987,work\n"
                "Mobile,android://com.example.app,alice@example.com,AppPass!111,\n"
            )
            summary = ChromeCSVImporter.import_csv_text(bw_csv, vault)
            self.assertEqual(summary.imported_count, 1)
            self.assertEqual(summary.skipped_invalid, 1)
            self.assertEqual(summary.blind_views[0].login_url, "https://portal.example.test/auth")
            self.assertEqual(summary.blind_views[0].allowed_domains, ["portal.example.test"])

    def test_chrome_csv_export_rotated_only_since_handles_and_roundtrip(self) -> None:
        import csv as _csv

        with tempfile.TemporaryDirectory() as tmp:
            vpath = pathlib.Path(tmp) / "export_src.vault"
            vault = LocalEncryptedVault.create(vpath, "Master!Export123", kdf_params=FAST_TEST_KDF)

            unrotated = vault.add_entry(
                site_name="UnrotatedSite",
                login_url="https://unrotated.example.test/login",
                username="unrot@example.com",
                password="UnrotPass!111",
                notes_redacted="stay private",
            )
            rotated_a = vault.add_entry(
                site_name="AlphaSite",
                login_url="https://alpha.example.test/login",
                username="alpha@example.com",
                password="OldAlphaPass!1",
                notes_redacted="primary",
            )
            rotated_b = vault.add_entry(
                site_name="BetaSite",
                login_url="https://beta.example.test/signin",
                username="beta@example.com",
                password="OldBetaPass!2",
            )

            # Rotate Alpha (with special CSV chars in password) and Beta
            special_pw = '=+Rot,New"Alpha!99'
            vault.prepare_pending_password(rotated_a.handle, special_pw)
            vault.commit_rotation(rotated_a.handle)
            vault.prepare_pending_password(rotated_b.handle, "RotNewBeta!88")
            vault.commit_rotation(rotated_b.handle)

            out_csv = pathlib.Path(tmp) / "chrome_sync.csv"
            summary = ChromeCSVExporter.export_csv(out_csv, vault, rotated_only=True)
            self.assertEqual(summary.exported_count, 2)
            self.assertEqual(summary.skipped_count, 1)
            self.assertEqual(summary.output_path, str(out_csv))
            self.assertFalse(summary.shredded)

            # Blind summary must never contain plaintext passwords or raw usernames
            summary_json = json.dumps(summary.model_dump())
            self.assertNotIn(special_pw, summary_json)
            self.assertNotIn("RotNewBeta!88", summary_json)
            self.assertNotIn("alpha@example.com", summary_json)
            self.assertNotIn("beta@example.com", summary_json)

            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(out_csv.stat().st_mode), 0o600)

            # Verify exact Chrome / Google Password Manager schema and verbatim password
            with open(out_csv, encoding="utf-8", newline="") as fh:
                rows = list(_csv.reader(fh))
            self.assertEqual(rows[0], ["name", "url", "username", "password", "note"])
            self.assertEqual(len(rows), 3)
            self.assertEqual(
                rows[1],
                ["AlphaSite", "https://alpha.example.test/login", "alpha@example.com", special_pw, "primary"],
            )
            self.assertEqual(
                rows[2],
                ["BetaSite", "https://beta.example.test/signin", "beta@example.com", "RotNewBeta!88", ""],
            )

            # Refuses to overwrite existing file unless overwrite=True
            with self.assertRaises(ValueError):
                ChromeCSVExporter.export_csv(out_csv, vault, rotated_only=True, overwrite=False)

            # Future --since returns 0 and does not create a file
            future_csv = pathlib.Path(tmp) / "future.csv"
            empty_summary = ChromeCSVExporter.export_csv(
                future_csv,
                vault,
                rotated_only=True,
                since="2099-01-01T00:00:00Z",
            )
            self.assertEqual(empty_summary.exported_count, 0)
            self.assertIsNone(empty_summary.output_path)
            self.assertFalse(future_csv.exists())

            # Explicit handle export works even for unrotated entries
            single_csv = pathlib.Path(tmp) / "single.csv"
            single_summary = ChromeCSVExporter.export_csv(
                single_csv,
                vault,
                rotated_only=False,
                handles=[unrotated.handle],
            )
            self.assertEqual(single_summary.exported_count, 1)
            self.assertEqual(single_summary.blind_views[0].handle, unrotated.handle)

            # Round-trip import into a brand-new vault matches verbatim
            dst_vpath = pathlib.Path(tmp) / "roundtrip.vault"
            dst_vault = LocalEncryptedVault.create(dst_vpath, "Master!Dest456", kdf_params=FAST_TEST_KDF)
            imp_summary = ChromeCSVImporter.import_csv(out_csv, dst_vault, shred_source=True)
            self.assertEqual(imp_summary.imported_count, 2)
            self.assertFalse(out_csv.exists())
            reimported = {e.site_name: e for e in dst_vault.iter_trusted_entries()}
            self.assertEqual(reimported["AlphaSite"].current_password, special_pw)
            self.assertEqual(reimported["AlphaSite"].username, "alpha@example.com")
            self.assertEqual(reimported["BetaSite"].current_password, "RotNewBeta!88")
            vault.lock()
            dst_vault.lock()
