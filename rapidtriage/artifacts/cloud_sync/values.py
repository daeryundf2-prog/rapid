"""Bounded file readers and value normalizers of cloud sync sources."""

from __future__ import annotations

import datetime as dt
import math
import re
from pathlib import Path

from ...core.filetime import (
    FILETIME_TICKS_PER_SECOND,
    FILETIME_UNIX_OFFSET_TICKS,
    filetime_to_iso,
)
from ..url_redaction import redact_text_urls, redact_url_fields, url_sha256
from ..windows.common import PLAUSIBLE_UNIX_SECONDS
from .constants import SQLITE_MAGIC, URL_FIELDS


class CloudSyncParseError(ValueError):
    """A source could not be read (isolated into the client's inventory row)."""


# --- small readers -----------------------------------------------------------------


def file_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return -1


def is_sqlite(path: Path) -> bool:
    """Whether ``path`` starts like SQLite. A file that cannot be read counts as one: opening it then reports why,
    where "not SQLite" would list it as an encrypted or old binary store."""
    try:
        with path.open("rb") as handle:
            return handle.read(len(SQLITE_MAGIC)) == SQLITE_MAGIC
    except OSError:
        return True


def decode_text(data: bytes) -> str:
    if data.startswith(b"\xff\xfe"):
        return data[2:].decode("utf-16-le", errors="replace")
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", errors="replace")
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="replace")
    head = data[:200]
    if head and head.count(b"\x00") * 3 >= len(head) and head[1:2] == b"\x00":
        return data.decode("utf-16-le", errors="replace")
    return data.decode("utf-8", errors="replace")


def epoch_to_iso(value: object) -> str | None:
    """Seconds / milliseconds / microseconds since 1970 or a FILETIME (100 ns since 1601) -> ISO UTC."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if re.fullmatch(r"-?\d+(\.\d+)?", text):
            value = float(text) if "." in text else as_int(text)
        else:
            try:
                moment = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
            except ValueError:
                return None
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=dt.timezone.utc)
            try:
                return moment.astimezone(dt.timezone.utc).isoformat()
            except OverflowError:
                return None
    if not isinstance(value, (int, float)):
        return None
    earliest, latest = PLAUSIBLE_UNIX_SECONDS
    if value > 1e16:
        # WHY: converting FILETIME timestamps to float can merge adjacent microseconds.
        ticks = value - FILETIME_UNIX_OFFSET_TICKS
        if not earliest * FILETIME_TICKS_PER_SECOND <= ticks <= latest * FILETIME_TICKS_PER_SECOND:
            return None
        return filetime_to_iso(int(value))
    if value > 1e14:
        seconds = value / 1e6
    elif value > 1e11:
        seconds = value / 1e3
    else:
        seconds = value
    if not earliest <= seconds <= latest:
        return None
    return dt.datetime.fromtimestamp(seconds, dt.timezone.utc).isoformat()


def as_int(value: object) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if math.isfinite(value) else None
    try:
        return int(str(value).strip())
    except (ValueError, OverflowError):
        return None


def as_flag(value: object) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "y"):
        return True
    if text in ("0", "false", "no", "n", ""):
        return False
    return None


def scalar(value: object) -> object:
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        return raw[:64].hex() if raw else None
    return value


def redact_row_urls(details: dict[str, object]) -> dict[str, object]:
    """Token-bearing URLs (SharePoint ``tempauth``, signed links) in ``site_url`` / ``item_path`` / ``log_strings``.

    Values are redacted in place; ``<field>_sha256`` (``log_strings_sha256``: one entry per string,
    ``None`` when unchanged) keeps the raw value's sha256 so the same URL still matches across sources.
    """
    redact_url_fields(details, URL_FIELDS)
    strings = details.get("log_strings")
    if isinstance(strings, list) and strings:
        redacted, changed = redact_text_urls(strings)
        if changed:
            details["log_strings_sha256"] = [url_sha256(raw) if new != raw else None for raw, new in zip(strings, redacted)]
            details["log_strings"] = redacted
            details["url_tokens_redacted"] = True
    return details
