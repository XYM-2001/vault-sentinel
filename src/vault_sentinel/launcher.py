"""Zero-venv global CLI launcher installer/uninstaller for Windows, macOS, and Linux.

Creates a tiny managed shim (`vault-sentinel.cmd` on Windows, `vault-sentinel`
on POSIX) that invokes the installed virtualenv's `vault-sentinel` entrypoint
directly so users never have to activate `.venv` manually.
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
import os
import pathlib
import shlex
import sys
from typing import Any, Callable, Optional


SHIM_MARKER = "vault-sentinel-managed-shim"
_HWND_BROADCAST = 0xFFFF
_WM_SETTINGCHANGE = 0x001A
_SMTO_ABORTIFHUNG = 0x0002


@dataclass
class InstallShimResult:
    shim_path: pathlib.Path
    bin_dir: pathlib.Path
    target: pathlib.Path
    use_python_module: bool
    path_updated: bool
    already_on_path: bool
    shell_hint: Optional[str] = None


@dataclass
class UninstallShimResult:
    shim_path: pathlib.Path
    removed: bool
    path_updated: bool
    reason: str = ""


def _is_windows(platform_name: Optional[str] = None) -> bool:
    name = (platform_name or os.name).lower()
    return name in ("nt", "win32", "windows")


def default_bin_dir(*, platform_name: Optional[str] = None) -> pathlib.Path:
    """Return the standard user-scoped, admin-free bin directory."""
    if _is_windows(platform_name):
        local_app_data = os.environ.get("LOCALAPPDATA")
        base = pathlib.Path(local_app_data) if local_app_data else (pathlib.Path.home() / "AppData" / "Local")
        return base / "vault-sentinel" / "bin"
    return pathlib.Path.home() / ".local" / "bin"


def resolve_target_executable(
    target: Optional[str | pathlib.Path] = None,
    *,
    platform_name: Optional[str] = None,
) -> tuple[pathlib.Path, bool]:
    """Resolve the venv `vault-sentinel` entrypoint (or fallback `python -m vault_sentinel`)."""
    win = _is_windows(platform_name)
    if target is not None:
        target_path = pathlib.Path(target).expanduser().resolve()
        is_py = target_path.stem.lower().startswith("python")
        return target_path, is_py

    py_path = pathlib.Path(sys.executable).resolve()
    exe_name = "vault-sentinel.exe" if win else "vault-sentinel"
    sibling = py_path.parent / exe_name
    if sibling.exists() and sibling.is_file():
        return sibling, False
    return py_path, True


def render_windows_cmd_shim(target: pathlib.Path, *, use_python_module: bool = False) -> str:
    quoted = str(target)
    if use_python_module:
        cmd_line = f'"{quoted}" -m vault_sentinel %*'
    else:
        cmd_line = f'"{quoted}" %*'
    return f"@echo off\r\nrem {SHIM_MARKER}\r\n{cmd_line}\r\n"


def render_posix_shim(target: pathlib.Path, *, use_python_module: bool = False) -> str:
    quoted = shlex.quote(str(target))
    if use_python_module:
        cmd_line = f'exec {quoted} -m vault_sentinel "$@"'
    else:
        cmd_line = f'exec {quoted} "$@"'
    return f"#!/usr/bin/env sh\n# {SHIM_MARKER}\n{cmd_line}\n"


def _norm_path_entry(raw: str, *, platform_name: Optional[str] = None) -> str:
    cleaned = raw.strip().strip('"').rstrip("/\\")
    if _is_windows(platform_name):
        return cleaned.replace("/", "\\").lower()
    return cleaned


def is_dir_on_path(
    directory: pathlib.Path,
    path_env: Optional[str] = None,
    *,
    platform_name: Optional[str] = None,
) -> bool:
    """Return True if `directory` is already listed in PATH."""
    raw_path = os.environ.get("PATH", "") if path_env is None else path_env
    sep = ";" if _is_windows(platform_name) else ":"
    needle = _norm_path_entry(str(directory), platform_name=platform_name)
    if not needle:
        return False
    for part in raw_path.split(sep):
        if part and _norm_path_entry(part, platform_name=platform_name) == needle:
            return True
    return False


def _broadcast_windows_env_change() -> None:
    if os.name != "nt":
        return
    try:
        user32: Any = ctypes.windll.user32  # type: ignore[attr-defined]
        user32.SendMessageTimeoutW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.c_uint,
            ctypes.c_uint,
            ctypes.c_void_p,
        ]
        user32.SendMessageTimeoutW.restype = ctypes.c_void_p
        user32.SendMessageTimeoutW(
            _HWND_BROADCAST,
            _WM_SETTINGCHANGE,
            None,
            "Environment",
            _SMTO_ABORTIFHUNG,
            3000,
            None,
        )
    except Exception:
        pass


def add_to_windows_user_path(directory: pathlib.Path) -> bool:
    """Append `directory` to HKCU\\Environment\\Path if not already present."""
    if os.name != "nt":
        return False
    import winreg

    dir_str = str(directory)
    with winreg.OpenKey(
        winreg.HKEY_CURRENT_USER,
        "Environment",
        0,
        winreg.KEY_READ | winreg.KEY_SET_VALUE,
    ) as key:
        try:
            current_val, reg_type = winreg.QueryValueEx(key, "Path")
        except FileNotFoundError:
            current_val, reg_type = "", winreg.REG_EXPAND_SZ
        current_str = str(current_val or "")
        if is_dir_on_path(directory, current_str, platform_name="nt"):
            return False
        parts = [p for p in current_str.split(";") if p.strip()]
        parts.append(dir_str)
        new_val = ";".join(parts)
        winreg.SetValueEx(
            key,
            "Path",
            0,
            reg_type if reg_type in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) else winreg.REG_EXPAND_SZ,
            new_val,
        )
    _broadcast_windows_env_change()
    return True


def remove_from_windows_user_path(directory: pathlib.Path) -> bool:
    """Remove `directory` from HKCU\\Environment\\Path if present."""
    if os.name != "nt":
        return False
    import winreg

    needle = _norm_path_entry(str(directory), platform_name="nt")
    with winreg.OpenKey(
        winreg.HKEY_CURRENT_USER,
        "Environment",
        0,
        winreg.KEY_READ | winreg.KEY_SET_VALUE,
    ) as key:
        try:
            current_val, reg_type = winreg.QueryValueEx(key, "Path")
        except FileNotFoundError:
            return False
        parts = [p for p in str(current_val or "").split(";") if p.strip()]
        kept = [p for p in parts if _norm_path_entry(p, platform_name="nt") != needle]
        if len(kept) == len(parts):
            return False
        winreg.SetValueEx(
            key,
            "Path",
            0,
            reg_type if reg_type in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) else winreg.REG_EXPAND_SZ,
            ";".join(kept),
        )
    _broadcast_windows_env_change()
    return True


def install_cli_shim(
    *,
    bin_dir: Optional[str | pathlib.Path] = None,
    target: Optional[str | pathlib.Path] = None,
    update_path: bool = True,
    platform_name: Optional[str] = None,
    path_env: Optional[str] = None,
    path_updater: Optional[Callable[[pathlib.Path], bool]] = None,
) -> InstallShimResult:
    """Install a zero-venv `vault-sentinel` launcher shim into a user bin directory."""
    win = _is_windows(platform_name)
    resolved_dir = (
        pathlib.Path(bin_dir).expanduser().resolve()
        if bin_dir is not None
        else default_bin_dir(platform_name=platform_name)
    )
    resolved_dir.mkdir(parents=True, exist_ok=True)

    target_path, use_py_mod = resolve_target_executable(target, platform_name=platform_name)
    if win:
        shim_path = resolved_dir / "vault-sentinel.cmd"
        content = render_windows_cmd_shim(target_path, use_python_module=use_py_mod)
        shim_path.write_text(content, encoding="utf-8")
    else:
        shim_path = resolved_dir / "vault-sentinel"
        content = render_posix_shim(target_path, use_python_module=use_py_mod)
        shim_path.write_text(content, encoding="utf-8")
        try:
            os.chmod(shim_path, 0o755)
        except OSError:
            pass

    already_on_path = is_dir_on_path(resolved_dir, path_env=path_env, platform_name=platform_name)
    path_updated = False
    shell_hint: Optional[str] = None

    if win:
        if update_path:
            updater = path_updater or add_to_windows_user_path
            path_updated = bool(updater(resolved_dir))
    else:
        if not already_on_path:
            shell_hint = f'export PATH="{resolved_dir}:$PATH"'

    return InstallShimResult(
        shim_path=shim_path,
        bin_dir=resolved_dir,
        target=target_path,
        use_python_module=use_py_mod,
        path_updated=path_updated,
        already_on_path=already_on_path or path_updated,
        shell_hint=shell_hint,
    )


def uninstall_cli_shim(
    *,
    bin_dir: Optional[str | pathlib.Path] = None,
    update_path: bool = True,
    platform_name: Optional[str] = None,
    path_remover: Optional[Callable[[pathlib.Path], bool]] = None,
) -> UninstallShimResult:
    """Remove a managed `vault-sentinel` launcher shim (refuses unmanaged files)."""
    win = _is_windows(platform_name)
    resolved_dir = (
        pathlib.Path(bin_dir).expanduser().resolve()
        if bin_dir is not None
        else default_bin_dir(platform_name=platform_name)
    )
    shim_path = resolved_dir / ("vault-sentinel.cmd" if win else "vault-sentinel")
    if not shim_path.exists():
        return UninstallShimResult(
            shim_path=shim_path,
            removed=False,
            path_updated=False,
            reason="No Vault Sentinel CLI shim found at that location.",
        )

    try:
        text = shim_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return UninstallShimResult(
            shim_path=shim_path,
            removed=False,
            path_updated=False,
            reason=f"Could not read shim file: {exc}",
        )

    if SHIM_MARKER not in text:
        raise ValueError(
            f"Refusing to remove '{shim_path}' because it was not created by 'vault-sentinel install-cli'."
        )

    shim_path.unlink()
    path_updated = False
    if win and update_path:
        remover = path_remover or remove_from_windows_user_path
        path_updated = bool(remover(resolved_dir))

    return UninstallShimResult(
        shim_path=shim_path,
        removed=True,
        path_updated=path_updated,
        reason="Removed managed Vault Sentinel CLI shim.",
    )
