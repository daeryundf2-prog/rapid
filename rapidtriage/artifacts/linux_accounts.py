"""Password state of Linux accounts from ``/etc/shadow`` (shadow(5)); the password text itself is never kept."""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Iterable, Mapping

# WHY: format of crypt(5), "AVAILABLE HASHING METHODS": the text between the first two dollar signs names the method.
HASH_METHODS = {
    "1": "md5crypt",
    "2": "bcrypt",
    "2a": "bcrypt",
    "2b": "bcrypt",
    "2x": "bcrypt",
    "2y": "bcrypt",
    "3": "nt",
    "5": "sha256crypt",
    "6": "sha512crypt",
    "7": "scrypt",
    "gy": "gost-yescrypt",
    "md5": "sunmd5",
    "sha1": "sha1crypt",
    "y": "yescrypt",
}


def password_state(field: str) -> tuple[str, str]:
    """``(status, hash method)`` of the second shadow field."""
    if not field:
        return "empty", ""
    text = field.lstrip("!*")
    locked = text != field
    if not text:
        return "no-password", ""
    if match := re.match(r"\$([a-z0-9]+)[$,]", text):
        method = HASH_METHODS.get(match[1], f"unknown:{match[1]}")
    elif text.startswith("_") and len(text) == 20:
        method = "bsdicrypt"
    elif re.fullmatch(r"[./0-9A-Za-z]{13}", text):
        method = "descrypt"
    else:
        # WHY: format rule: text that crypt(3) cannot produce (LK, NP, x) fits no password.
        return "no-password", ""
    return ("locked" if locked else "set"), method


def _day(value: str) -> str:
    """Days since 1970-01-01 as a date."""
    try:
        return (dt.date(1970, 1, 1) + dt.timedelta(days=int(value))).isoformat() if value and int(value) > 0 else ""
    except (OverflowError, ValueError):
        return ""


def _days(value: str) -> int | None:
    return int(value) if re.fullmatch(r"-?\d{1,9}", value) else None


def shadow_accounts(lines: Iterable[str], *, source: Mapping[str, object] | None = None) -> dict[str, dict[str, object]]:
    accounts: dict[str, dict[str, object]] = {}
    for index, line in enumerate(lines):
        parts = line.split(":")
        if len(parts) < 9 or line.startswith("#"):
            continue
        name, password, changed, minimum, maximum, warning, inactive, expires = parts[:8]
        if name in accounts:
            # WHY: format rule (glibc nss_files getspnam, used by pam_unix): the first line of a name is the one that
            # logs on; a later line only hides it from a reader that keeps the last.
            accounts[name].setdefault("shadow_duplicate_lines", []).append(index + 1)
            continue
        status, method = password_state(password)
        accounts[name] = {
            "password_status": status,
            "password_hash_method": method,
            "password_last_changed_on": _day(changed),
            "password_change_required": changed == "0",
            "password_min_days": _days(minimum),
            "password_max_days": _days(maximum),
            "password_warning_days": _days(warning),
            "password_inactive_days": _days(inactive),
            "account_expires_on": _day(expires),
            **({**source, "shadow_source_line": index + 1} if source else {}),
        }
    return accounts
