---
description: Project workflow preferences and pre-push safety guardrails for vault-sentinel.
---

# Vault Sentinel — Workspace Rules

## Auto-Commit & Push Verified Changes
After completing and verifying any code or documentation changes in this repository, automatically commit and push them to GitHub without waiting for a separate confirmation:

1. **Mandatory Pre-Push Checks**
   - Always run `scripts/check_no_pii.py` and the relevant unit tests before committing.
   - Never commit or push if the PII guard reports any violation or if tests fail.
   - Never stage or commit sensitive files (`.vault`, `.kdbx`, `.csv`, `.eml`, `.mbox`, `.env`, `.pem`, `.key`).

2. **Commit & Push Flow**
   - Stage only the files modified for the task and commit with a concise Conventional Commit message (e.g., `feat(...)`, `fix(...)`, `docs(...)`).
   - Push the active branch to `origin`.
   - If working in a feature worktree cleanly ahead of `main`, fast-forward merge (`git merge --ff-only`) into `main` in the primary checkout and push `origin main`.
   - Never force-push (`--force`) or rewrite history on `main`; if a fast-forward merge is not possible, stop and report the divergence.
