"""Verify repository contains zero personal data, vaults, or secrets."""

from __future__ import annotations

import pathlib
import subprocess
import sys
import unittest


class RepoPrivacyTests(unittest.TestCase):
    def test_check_no_pii_script_passes(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parent.parent
        proc = subprocess.run(
            [sys.executable, str(repo_root / "scripts" / "check_no_pii.py")],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
