"""Adaptive site password policy parser for autonomous rotation recovery."""

from __future__ import annotations

import re
from typing import Optional

from .models import PasswordPolicy


SAFE_SUBSET_SYMBOLS = "!@#$%^&*"

_MAX_LEN_PATTERNS = (
    re.compile(r"\b(?:at\s+most|no\s+more\s+than|up\s+to|maximum(?:\s+length)?(?:\s+is|\s+of)?|max(?:\s+length)?(?:\s+is|\s+of)?|under|less\s+than)\s+(\d{1,3})\b", re.IGNORECASE),
    re.compile(r"\bbetween\s+\d{1,3}\s+(?:and|to|-)\s+(\d{1,3})\s*(?:chars?|characters?)?\b", re.IGNORECASE),
    re.compile(r"\b\d{1,3}\s*[-–]\s*(\d{1,3})\s*(?:chars?|characters?)\b", re.IGNORECASE),
)

_MIN_LEN_PATTERNS = (
    re.compile(r"\b(?:at\s+least|minimum(?:\s+length)?(?:\s+is|\s+of)?|min(?:\s+length)?(?:\s+is|\s+of)?)\s+(\d{1,3})\b", re.IGNORECASE),
    re.compile(r"\bbetween\s+(\d{1,3})\s+(?:and|to|-)\s+\d{1,3}\s*(?:chars?|characters?)?\b", re.IGNORECASE),
)

_NO_SYMBOLS_PHRASES = (
    "no special characters",
    "special characters are not allowed",
    "symbols are not allowed",
    "only letters and numbers",
    "letters and numbers only",
    "alphanumeric only",
    "cannot contain special",
    "must not contain special",
)

_RESTRICTED_SYMBOLS_PHRASES = (
    "invalid character",
    "disallowed character",
    "unsupported character",
    "not allowed character",
    "cannot contain brackets",
    "cannot contain",
    "allowed special characters",
    "special characters allowed",
    "must only contain",
)

_POLICY_REJECTION_PHRASES = (
    "too long",
    "too short",
    "at most",
    "maximum length",
    "max length",
    "no more than",
    "invalid character",
    "disallowed character",
    "special characters",
    "symbols are not allowed",
    "letters and numbers only",
    "alphanumeric only",
    "cannot contain",
    "password policy",
    "password requirements",
    "password must be",
    "does not meet",
)


def is_password_policy_rejection(notices: list[str]) -> bool:
    """Return True when page notices indicate a site rejected the new password's policy."""
    combined = " ".join(notices or []).lower()
    if not combined:
        return False
    # Never confuse an authentication error with a new-password policy rejection.
    if any(
        auth_err in combined
        for auth_err in ("invalid credentials", "current password incorrect", "wrong password", "incorrect password")
    ):
        return False
    return any(phrase in combined for phrase in _POLICY_REJECTION_PHRASES)


def parse_site_password_policy(
    notices: list[str],
    *,
    hints: Optional[list[str]] = None,
    input_maxlength: Optional[int] = None,
    input_minlength: Optional[int] = None,
    current: Optional[PasswordPolicy] = None,
) -> Optional[PasswordPolicy]:
    """Infer an adapted PasswordPolicy from scrubbed site notices, hints, and input attributes."""
    base = current or PasswordPolicy()
    text = " ".join([*(notices or []), *(hints or [])])
    lowered = text.lower()

    target_length = base.length
    include_symbols = base.include_symbols
    allowed_symbols = base.allowed_symbols
    changed = False

    detected_max: Optional[int] = None
    if input_maxlength is not None and 8 <= input_maxlength < target_length:
        detected_max = input_maxlength

    for pat in _MAX_LEN_PATTERNS:
        for match in pat.finditer(text):
            val = int(match.group(1))
            if 8 <= val <= 128:
                detected_max = val if detected_max is None else min(detected_max, val)

    detected_min: Optional[int] = None
    if input_minlength is not None and 8 <= input_minlength <= 128:
        detected_min = input_minlength
    for pat in _MIN_LEN_PATTERNS:
        for match in pat.finditer(text):
            val = int(match.group(1))
            if 8 <= val <= 128:
                detected_min = val if detected_min is None else max(detected_min, val)

    if detected_max is not None and detected_max < target_length:
        target_length = detected_max
        changed = True
    elif "too long" in lowered and target_length > 12:
        target_length = max(12, min(16, int(target_length * 0.75)))
        changed = True

    if detected_min is not None and detected_min > target_length:
        target_length = min(128, detected_min)
        changed = True
    elif "too short" in lowered and target_length < 32:
        target_length = max(target_length + 6, 16)
        changed = True

    if any(phrase in lowered for phrase in _NO_SYMBOLS_PHRASES):
        if include_symbols:
            include_symbols = False
            allowed_symbols = None
            changed = True
    elif any(phrase in lowered for phrase in _RESTRICTED_SYMBOLS_PHRASES):
        if include_symbols and allowed_symbols != SAFE_SUBSET_SYMBOLS:
            allowed_symbols = SAFE_SUBSET_SYMBOLS
            changed = True
        elif include_symbols:
            include_symbols = False
            allowed_symbols = None
            changed = True

    if not changed:
        return None

    return PasswordPolicy(
        length=max(8, min(128, target_length)),
        include_symbols=include_symbols,
        exclude_ambiguous=base.exclude_ambiguous,
        allowed_symbols=allowed_symbols,
    )
