"""Zero-dependency cross-platform ephemeral clipboard with SHA-256-guarded auto-clear.

Used exclusively inside Vault Sentinel's trusted local process during assisted
system-browser password rotations. Plaintext secrets are NEVER passed via CLI
arguments, logged, or returned across the MCP/LLM boundary.
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import shutil
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Optional


DEFAULT_CLIPBOARD_TTL_SECONDS = 45
MIN_CLIPBOARD_TTL_SECONDS = 5
MAX_CLIPBOARD_TTL_SECONDS = 300


class ClipboardError(RuntimeError):
    """Raised when the local OS clipboard is unavailable."""


def _win32_open_clipboard(user32: Any) -> None:
    for _ in range(5):
        if user32.OpenClipboard(None):
            return
        time.sleep(0.02)
    raise ClipboardError("Could not open Windows clipboard (locked by another process).")


def _win32_setup_handles() -> tuple[Any, Any]:
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    user32 = ctypes.windll.user32  # type: ignore[attr-defined]

    user32.OpenClipboard.argtypes = [ctypes.c_void_p]
    user32.OpenClipboard.restype = ctypes.c_bool
    user32.CloseClipboard.argtypes = []
    user32.CloseClipboard.restype = ctypes.c_bool
    user32.EmptyClipboard.argtypes = []
    user32.EmptyClipboard.restype = ctypes.c_bool
    user32.GetClipboardData.argtypes = [ctypes.c_uint]
    user32.GetClipboardData.restype = ctypes.c_void_p
    user32.SetClipboardData.argtypes = [ctypes.c_uint, ctypes.c_void_p]
    user32.SetClipboardData.restype = ctypes.c_void_p
    user32.IsClipboardFormatAvailable.argtypes = [ctypes.c_uint]
    user32.IsClipboardFormatAvailable.restype = ctypes.c_bool

    kernel32.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalUnlock.restype = ctypes.c_bool
    kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
    kernel32.GlobalFree.restype = ctypes.c_void_p
    return user32, kernel32


def _win32_write_clipboard(text: str) -> None:
    cf_unicodetext = 13
    gmem_moveable = 0x0002
    user32, kernel32 = _win32_setup_handles()
    _win32_open_clipboard(user32)
    try:
        if not user32.EmptyClipboard():
            raise ClipboardError("EmptyClipboard failed.")
        if not text:
            return
        encoded = (text + "\x00").encode("utf-16-le")
        hglobal = kernel32.GlobalAlloc(gmem_moveable, len(encoded))
        if not hglobal:
            raise ClipboardError("GlobalAlloc failed while writing clipboard.")
        ptr = kernel32.GlobalLock(hglobal)
        if not ptr:
            kernel32.GlobalFree(hglobal)
            raise ClipboardError("GlobalLock failed while writing clipboard.")
        try:
            ctypes.memmove(ptr, encoded, len(encoded))
        finally:
            kernel32.GlobalUnlock(hglobal)
        if not user32.SetClipboardData(cf_unicodetext, hglobal):
            kernel32.GlobalFree(hglobal)
            raise ClipboardError("SetClipboardData failed.")
    finally:
        user32.CloseClipboard()


def _win32_read_clipboard() -> str:
    cf_unicodetext = 13
    user32, kernel32 = _win32_setup_handles()
    if not user32.IsClipboardFormatAvailable(cf_unicodetext):
        return ""
    _win32_open_clipboard(user32)
    try:
        handle = user32.GetClipboardData(cf_unicodetext)
        if not handle:
            return ""
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            return ""
        try:
            return ctypes.wstring_at(ptr)
        finally:
            kernel32.GlobalUnlock(handle)
    finally:
        user32.CloseClipboard()


def _run_clipboard_cmd(cmd: list[str], *, input_text: Optional[str] = None) -> str:
    proc = subprocess.run(
        cmd,
        input=input_text,
        text=True,
        capture_output=True,
        check=False,
        timeout=5.0,
    )
    if proc.returncode != 0:
        raise ClipboardError(f"Clipboard command '{cmd[0]}' failed ({proc.returncode}): {proc.stderr.strip()}")
    return proc.stdout


def write_os_clipboard(text: str) -> None:
    """Write text to the local OS clipboard without passing secrets in argv."""
    if os.name == "nt":
        _win32_write_clipboard(text)
        return
    if sys.platform == "darwin":
        if not shutil.which("pbcopy"):
            raise ClipboardError("pbcopy is not available on this macOS system.")
        _run_clipboard_cmd(["pbcopy"], input_text=text)
        return
    if shutil.which("wl-copy"):
        _run_clipboard_cmd(["wl-copy"], input_text=text)
        return
    if shutil.which("xclip"):
        _run_clipboard_cmd(["xclip", "-selection", "clipboard"], input_text=text)
        return
    if shutil.which("xsel"):
        _run_clipboard_cmd(["xsel", "--clipboard", "--input"], input_text=text)
        return
    raise ClipboardError("No supported clipboard utility found (install wl-clipboard, xclip, or xsel).")


def read_os_clipboard() -> str:
    """Read text from the local OS clipboard."""
    if os.name == "nt":
        return _win32_read_clipboard()
    if sys.platform == "darwin":
        if not shutil.which("pbpaste"):
            raise ClipboardError("pbpaste is not available on this macOS system.")
        return _run_clipboard_cmd(["pbpaste"])
    if shutil.which("wl-paste"):
        return _run_clipboard_cmd(["wl-paste", "--no-newline"])
    if shutil.which("xclip"):
        return _run_clipboard_cmd(["xclip", "-selection", "clipboard", "-o"])
    if shutil.which("xsel"):
        return _run_clipboard_cmd(["xsel", "--clipboard", "--output"])
    raise ClipboardError("No supported clipboard utility found (install wl-clipboard, xclip, or xsel).")


class EphemeralClipboard:
    """Copies secrets locally to the OS clipboard and auto-clears after a bounded TTL.

    Stores only the SHA-256 digest of the copied secret in memory so that
    `clear_if_matching()` wipes the clipboard ONLY if it still contains the
    secret placed there by Vault Sentinel.
    """

    def __init__(
        self,
        *,
        reader: Optional[Callable[[], str]] = None,
        writer: Optional[Callable[[str], None]] = None,
    ) -> None:
        self._reader: Callable[[], str] = reader or read_os_clipboard
        self._writer: Callable[[str], None] = writer or write_os_clipboard
        self._lock = threading.RLock()
        self._last_digest: Optional[bytes] = None
        self._timer: Optional[threading.Timer] = None

    @staticmethod
    def _digest(value: str) -> bytes:
        return hashlib.sha256(value.encode("utf-8")).digest()

    def copy_ephemeral(
        self,
        secret: str,
        *,
        ttl_seconds: int = DEFAULT_CLIPBOARD_TTL_SECONDS,
    ) -> int:
        """Copy secret to clipboard and schedule automatic hash-guarded clearing."""
        bounded_ttl = max(MIN_CLIPBOARD_TTL_SECONDS, min(int(ttl_seconds), MAX_CLIPBOARD_TTL_SECONDS))
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None
            self._writer(secret)
            self._last_digest = self._digest(secret)
            timer = threading.Timer(bounded_ttl, self._auto_clear_callback)
            timer.daemon = True
            timer.start()
            self._timer = timer
        return bounded_ttl

    def _auto_clear_callback(self) -> None:
        try:
            self.clear_if_matching()
        except Exception:
            pass

    def clear_if_matching(self) -> bool:
        """Clear clipboard only if it still holds the last secret copied by Vault Sentinel."""
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None
            expected = self._last_digest
            if expected is None:
                return False
            self._last_digest = None
            try:
                current = self._reader()
            except Exception:
                return False
            if self._digest(current) != expected:
                return False
            try:
                self._writer("")
                return True
            except Exception:
                return False

    def close(self) -> None:
        """Cancel any pending timer and clear matching secret on shutdown."""
        self.clear_if_matching()
