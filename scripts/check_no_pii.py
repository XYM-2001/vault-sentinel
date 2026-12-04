#!/usr/bin/env python3
"""Repository privacy & secret scanner.

Ensures no encrypted vaults, personal exports, private keys, API tokens,
or non-synthetic email addresses exist in tracked/non-ignored repo files.
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys

FORBIDDEN_EXTENSIONS = {
    ".vault",
    ".kdbx",
    ".csv",
    ".eml",
    ".mbox",
    ".pem",
    ".key",
}

FORBIDDEN_ENV_RE = re.compile(r"^\.env(\..+)?$")

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("GitHub classic token", re.compile(r"\bghp_[0-9A-Za-z]{36}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[0-9A-Za-z_]{20,}\b")),
    ("OpenAI/generic sk- key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("Private key block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
]

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,}|localhost)\b")

ALLOWED_EMAIL_DOMAINS = {
    "example.com",
    "example.org",
    "example.net",
    "example.test",
    "users.noreply.github.com",
    "localhost",
}


def iter_candidate_files(repo_root: pathlib.Path) -> list[pathlib.Path]:
    """Return tracked and untracked non-ignored files inside git repo."""
    try:
        proc = subprocess.run(
            ["git", "ls-files", "-co", "--exclude-standard", "-z"],
            cwd=repo_root,
            capture_output=True,
            check=True,
        )
        raw_paths = [p for p in proc.stdout.decode("utf-8", errors="replace").split("\0") if p]
        return [repo_root / p for p in raw_paths if (repo_root / p).is_file()]
    except Exception:
        files: list[pathlib.Path] = []
        for path in repo_root.rglob("*"):
            if ".git" in path.parts or "__pycache__" in path.parts:
                continue
            if path.is_file():
                files.append(path)
        return files


def is_allowed_email_domain(domain: str) -> bool:
    d = domain.lower().strip(".")
    if d in ALLOWED_EMAIL_DOMAINS:
        return True
    for suffix in (".example.com", ".example.org", ".example.net", ".example.test"):
        if d.endswith(suffix):
            return True
    return False


def scan_repo(repo_root: pathlib.Path) -> list[str]:
    violations: list[str] = []
    for path in iter_candidate_files(repo_root):
        rel = path.relative_to(repo_root).as_posix()
        name = path.name

        if path.suffix.lower() in FORBIDDEN_EXTENSIONS or FORBIDDEN_ENV_RE.match(name):
            violations.append(f"[forbidden-file] {rel}")
            continue

        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

        for label, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(text):
                line_no = text.count("\n", 0, match.start()) + 1
                violations.append(f"[secret:{label}] {rel}:{line_no}")

        for match in EMAIL_RE.finditer(text):
            domain = match.group(1)
            if not is_allowed_email_domain(domain):
                line_no = text.count("\n", 0, match.start()) + 1
                violations.append(f"[non-rfc2606-email] {rel}:{line_no} (domain={domain})")

    return violations


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    violations = scan_repo(repo_root)
    if violations:
        print("PII / Secret Guard FAILED:", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1
    print("PII / Secret Guard PASSED (0 violations).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
