"""Tests for zero-venv global CLI launcher, --passphrase-file, and multi-handle remove."""

from __future__ import annotations

import os
import pathlib
import stat
import tempfile
import unittest

from click.testing import CliRunner

from vault_sentinel.cli import main as cli_main
from vault_sentinel.crypto import FAST_TEST_KDF
from vault_sentinel.launcher import (
    SHIM_MARKER,
    install_cli_shim,
    is_dir_on_path,
    uninstall_cli_shim,
)
from vault_sentinel.vault.local import LocalEncryptedVault


class LauncherAndUxTests(unittest.TestCase):
    def test_windows_and_posix_shim_install_uninstall_and_safety(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            win_bin = root / "win bin"
            posix_bin = root / "posix bin"
            fake_exe = root / "venv dir" / "vault-sentinel.exe"
            fake_exe.parent.mkdir(parents=True, exist_ok=True)
            fake_exe.write_text("", encoding="utf-8")

            # 1. Windows shim install & uninstall (never touches host registry)
            added_dirs: list[pathlib.Path] = []
            removed_dirs: list[pathlib.Path] = []
            res_win = install_cli_shim(
                bin_dir=win_bin,
                target=fake_exe,
                update_path=True,
                platform_name="nt",
                path_env=r"C:\Windows\System32",
                path_updater=lambda d: added_dirs.append(d) or True,
            )
            self.assertEqual(res_win.shim_path, win_bin / "vault-sentinel.cmd")
            self.assertTrue(res_win.shim_path.exists())
            self.assertTrue(res_win.path_updated)
            self.assertEqual(added_dirs, [win_bin.resolve()])
            cmd_text = res_win.shim_path.read_text(encoding="utf-8")
            self.assertIn(SHIM_MARKER, cmd_text)
            self.assertIn(f'"{fake_exe.resolve()}" %*', cmd_text)

            un_win = uninstall_cli_shim(
                bin_dir=win_bin,
                update_path=True,
                platform_name="nt",
                path_remover=lambda d: removed_dirs.append(d) or True,
            )
            self.assertTrue(un_win.removed)
            self.assertTrue(un_win.path_updated)
            self.assertFalse(res_win.shim_path.exists())
            self.assertEqual(removed_dirs, [win_bin.resolve()])

            # 2. POSIX shim install & uninstall (properly shell-quotes spaces)
            fake_py = root / "my venv" / "python"
            fake_py.parent.mkdir(parents=True, exist_ok=True)
            fake_py.write_text("", encoding="utf-8")
            res_posix = install_cli_shim(
                bin_dir=posix_bin,
                target=fake_py,
                update_path=True,
                platform_name="posix",
                path_env="/usr/local/bin:/usr/bin",
            )
            self.assertEqual(res_posix.shim_path, posix_bin / "vault-sentinel")
            self.assertTrue(res_posix.shim_path.exists())
            self.assertIsNotNone(res_posix.shell_hint)
            posix_text = res_posix.shim_path.read_text(encoding="utf-8")
            self.assertIn(SHIM_MARKER, posix_text)
            self.assertIn("-m vault_sentinel", posix_text)
            if os.name != "nt":
                self.assertTrue(stat.S_IMODE(res_posix.shim_path.stat().st_mode) & 0o100)

            un_posix = uninstall_cli_shim(bin_dir=posix_bin, platform_name="posix")
            self.assertTrue(un_posix.removed)
            self.assertFalse(res_posix.shim_path.exists())

            # 3. Refuses to remove an unmanaged file lacking SHIM_MARKER
            unmanaged = win_bin / "vault-sentinel.cmd"
            unmanaged.write_text("@echo off\r\necho custom\r\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                uninstall_cli_shim(bin_dir=win_bin, update_path=False, platform_name="nt")
            self.assertTrue(unmanaged.exists())

            # 4. PATH matching helper
            self.assertTrue(
                is_dir_on_path(
                    pathlib.Path(r"C:\Users\Alice\AppData\Local\vault-sentinel\bin"),
                    r"C:\Windows;c:/users/alice/appdata/local/vault-sentinel/bin/",
                    platform_name="nt",
                )
            )
            self.assertFalse(
                is_dir_on_path(
                    pathlib.Path("/home/alice/.local/bin"),
                    "/usr/local/bin:/usr/bin",
                    platform_name="posix",
                )
            )

    def test_cli_install_uninstall_multi_remove_and_passphrase_file(self) -> None:
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            vpath = root / "ux.vault"
            apath = root / "ux_audit.jsonl"
            pw_file = root / "passphrase.txt"
            bin_dir = root / "bin"
            master = "UxMasterPass!2026"
            pw_file.write_text(master + "\n", encoding="utf-8")

            # 1. install-cli / uninstall-cli via Click CLI
            r_inst = runner.invoke(
                cli_main,
                ["install-cli", "--bin-dir", str(bin_dir), "--no-path"],
            )
            self.assertEqual(r_inst.exit_code, 0, msg=r_inst.output)
            self.assertIn("Installed global CLI launcher", r_inst.output)

            r_uninst = runner.invoke(
                cli_main,
                ["uninstall-cli", "--bin-dir", str(bin_dir), "--keep-path"],
            )
            self.assertEqual(r_uninst.exit_code, 0, msg=r_uninst.output)
            self.assertIn("Removed", r_uninst.output)

            # 2. Create vault with 3 entries (e1 & e3 share a password, e2 is obsolete)
            vault = LocalEncryptedVault.create(vpath, master, kdf_params=FAST_TEST_KDF)
            e1 = vault.add_entry(
                site_name="OldSiteA",
                login_url="https://olda.example.test/login",
                username="a@example.com",
                password="SharedWeakPassword!1",
            )
            e2 = vault.add_entry(
                site_name="OldSiteB",
                login_url="https://oldb.example.test/login",
                username="b@example.com",
                password="AnotherOldPassword!2",
            )
            e3 = vault.add_entry(
                site_name="KeepSiteC",
                login_url="https://keepc.example.test/login",
                username="c@example.com",
                password="SharedWeakPassword!1",
            )
            vault.lock()

            # 3. Test --passphrase-file and VAULT_SENTINEL_PASSPHRASE_FILE without prompting
            env_no_pw = {**os.environ, "VAULT_SENTINEL_FAST_KDF": "1"}
            env_no_pw.pop("VAULT_SENTINEL_PASSPHRASE", None)

            r_scan = runner.invoke(
                cli_main,
                [
                    "scan",
                    "--vault",
                    str(vpath),
                    "--audit-log",
                    str(apath),
                    "--passphrase-file",
                    str(pw_file),
                    "--no-hibp",
                ],
                env=env_no_pw,
            )
            self.assertEqual(r_scan.exit_code, 0, msg=r_scan.output)

            env_with_file = {**env_no_pw, "VAULT_SENTINEL_PASSPHRASE_FILE": str(pw_file)}
            r_status = runner.invoke(
                cli_main,
                ["status", "--vault", str(vpath), "--audit-log", str(apath)],
                env=env_with_file,
            )
            self.assertEqual(r_status.exit_code, 0, msg=r_status.output)
            self.assertIn("credentials=3", r_status.output)

            # 4. Multi-handle remove clears e1 and e2 in one call and re-audits e3
            r_rem = runner.invoke(
                cli_main,
                [
                    "remove",
                    e1.handle,
                    e2.handle,
                    "--vault",
                    str(vpath),
                    "--audit-log",
                    str(apath),
                    "--passphrase-file",
                    str(pw_file),
                    "--yes",
                ],
                env=env_no_pw,
            )
            self.assertEqual(r_rem.exit_code, 0, msg=r_rem.output)
            self.assertIn(f"Removed handle={e1.handle}", r_rem.output)
            self.assertIn(f"Removed handle={e2.handle}", r_rem.output)
            self.assertIn("1 credential(s) remaining", r_rem.output)

            reopened = LocalEncryptedVault.open(vpath, master)
            remaining = reopened.list_blind_views()
            self.assertEqual([v.handle for v in remaining], [e3.handle])
            self.assertNotIn("reused_password", remaining[0].hygiene_issues)
            reopened.lock()

            # 5. Audit log chain valid and zero secrets leaked
            r_ver = runner.invoke(cli_main, ["verify-audit", "--audit-log", str(apath)], env=env_no_pw)
            self.assertEqual(r_ver.exit_code, 0, msg=r_ver.output)
            self.assertNotIn(master, r_rem.output)
            self.assertNotIn(master, apath.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
