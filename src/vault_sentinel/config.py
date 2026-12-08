"""Local non-secret user configuration store (~/.vault-sentinel/config.json).

Eliminates repetitive CLI flags (--vault, --audit-log, --passphrase-file,
--browser-channel, --provider, --alerts-dir, --clipboard-ttl) while strictly
forbidding raw passphrases or credential secrets from ever being stored in config.
"""

from __future__ import annotations

import json
import os
import pathlib
from typing import Any, Optional

from pydantic import BaseModel, Field


ALLOWED_CONFIG_KEYS = {
    "vault",
    "audit_log",
    "passphrase_file",
    "browser_channel",
    "provider",
    "alerts_dir",
    "clipboard_ttl",
}

FORBIDDEN_SECRET_KEYS = {
    "passphrase",
    "master_passphrase",
    "password",
    "secret",
    "api_key",
    "gemini_api_key",
    "token",
}


class SentinelConfig(BaseModel):
    """Non-secret CLI/MCP preferences persisted at ~/.vault-sentinel/config.json."""

    vault: Optional[str] = None
    audit_log: Optional[str] = None
    passphrase_file: Optional[str] = None
    browser_channel: Optional[str] = None
    provider: Optional[str] = None
    alerts_dir: Optional[str] = None
    clipboard_ttl: Optional[int] = Field(default=None, ge=5, le=300)


def default_config_path() -> pathlib.Path:
    env_override = os.environ.get("VAULT_SENTINEL_CONFIG", "").strip()
    if env_override:
        return pathlib.Path(env_override).expanduser()
    return pathlib.Path.home() / ".vault-sentinel" / "config.json"


def load_config(path: Optional[str | pathlib.Path] = None) -> SentinelConfig:
    cfg_path = pathlib.Path(path).expanduser() if path is not None else default_config_path()
    if not cfg_path.exists():
        return SentinelConfig()
    try:
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
    except Exception:
        return SentinelConfig()
    if not isinstance(raw, dict):
        return SentinelConfig()
    filtered = {k: v for k, v in raw.items() if k in ALLOWED_CONFIG_KEYS}
    try:
        return SentinelConfig.model_validate(filtered)
    except Exception:
        return SentinelConfig()


def save_config(
    config: SentinelConfig,
    path: Optional[str | pathlib.Path] = None,
) -> pathlib.Path:
    cfg_path = pathlib.Path(path).expanduser() if path is not None else default_config_path()
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        k: v
        for k, v in config.model_dump().items()
        if k in ALLOWED_CONFIG_KEYS and v is not None and v != ""
    }
    serialized = json.dumps(data, indent=2, ensure_ascii=True) + "\n"
    fd = os.open(cfg_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, serialized.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.chmod(cfg_path, 0o600)
    except OSError:
        pass
    return cfg_path


def update_config(
    updates: dict[str, Any],
    path: Optional[str | pathlib.Path] = None,
) -> tuple[SentinelConfig, pathlib.Path]:
    for key in updates:
        low = str(key).strip().lower()
        if low in FORBIDDEN_SECRET_KEYS:
            raise ValueError(
                f"Refusing to store sensitive key '{key}' in config.json. "
                "Use a chmod-600 passphrase_file path or environment variable instead."
            )
        if key not in ALLOWED_CONFIG_KEYS:
            raise ValueError(
                f"Unknown config key '{key}'. Allowed keys: {sorted(ALLOWED_CONFIG_KEYS)}."
            )

    current = load_config(path)
    merged = current.model_dump()
    for key, val in updates.items():
        if val is None or (isinstance(val, str) and not val.strip()):
            merged[key] = None
        else:
            merged[key] = val.strip() if isinstance(val, str) else val

    updated = SentinelConfig.model_validate(merged)
    saved_path = save_config(updated, path)
    return updated, saved_path


def reset_config(path: Optional[str | pathlib.Path] = None) -> bool:
    cfg_path = pathlib.Path(path).expanduser() if path is not None else default_config_path()
    if cfg_path.exists():
        cfg_path.unlink()
        return True
    return False
