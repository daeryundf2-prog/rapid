"""Registry value readers shared by the decoders."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime

# ---------------------------------------------------------------------------
# Value helpers
# ---------------------------------------------------------------------------


def text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        return ", ".join(str(item) for item in value)
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        even = raw[: len(raw) - (len(raw) % 2)]
        cut = next((index for index in range(0, len(even), 2) if even[index : index + 2] == b"\x00\x00"), len(even))
        return even[:cut].decode("utf-16-le", errors="replace")
    return str(value)


def as_int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, (bytes, bytearray)) and 1 <= len(value) <= 8:
        return int.from_bytes(bytes(value), "little")
    try:
        return int(str(value).strip(), 0)
    except (TypeError, ValueError):
        return None


def as_bytes(value: object) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    return b""


def systemtime_text(raw: object) -> str:
    """16-byte SYSTEMTIME (year, month, weekday, day, h, m, s, ms) as local wall-clock ISO text (no offset)."""
    data = as_bytes(raw)
    if len(data) < 16:
        return ""
    year, month, _weekday, day, hour, minute, second, millis = (
        int.from_bytes(data[index : index + 2], "little") for index in range(0, 16, 2)
    )
    if not (1980 <= year <= 9999 and millis < 1000):
        return ""
    try:  # calendar validation (February 31st, month 13, hour 24 ...)
        datetime(year, month, day, hour, minute, second)
    except ValueError:
        return ""
    stamp = f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}"
    return f"{stamp}.{millis:03d}" if millis else stamp


def mac_text(raw: object) -> str:
    data = as_bytes(raw)
    if len(data) != 6 or not any(data):
        return ""
    return ":".join(f"{byte:02x}" for byte in data)


def filetime_text(ticks: int) -> str:
    from ..registry import filetime_to_iso_ticks

    return filetime_to_iso_ticks(ticks)


def mru_order(values: Mapping[str, object]) -> dict[str, int]:
    """``MRUList`` (letters) or ``MRUListEx`` (DWORD list) -> value name -> position (0 = newest)."""
    raw_ex = values.get("MRUListEx")
    if isinstance(raw_ex, (bytes, bytearray)):
        order: dict[str, int] = {}
        for index in range(0, len(raw_ex) - 3, 4):
            item = int.from_bytes(raw_ex[index : index + 4], "little")
            if item == 0xFFFFFFFF:
                break
            order[str(item)] = len(order)
        return order
    letters = text(values.get("MRUList"))
    return {char: position for position, char in enumerate(letters)}


def unc_host(path: str) -> str:
    stripped = path.replace("/", "\\")
    if not stripped.startswith("\\\\"):
        return ""
    return stripped[2:].split("\\", 1)[0]


def base_name(path: str) -> str:
    return path.replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1]


def value_ci(values: Mapping[str, object], name: str) -> object:
    """Value ``name`` of a key, case-insensitively (``legalnoticecaption`` vs ``LegalNoticeCaption``)."""
    if name in values:
        return values[name]
    folded = name.casefold()
    return next((value for key, value in values.items() if key.casefold() == folded), None)
