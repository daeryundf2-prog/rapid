"""Registry value data, FILETIME, name and string decoding."""

from __future__ import annotations

import datetime as dt
import re

from ..._shared import decode_utf16le_string
from ..registry_depth import decode_export_value, unescape_reg_string
from .constants import MAX_HIVE_STRINGS

# WHY: format: an export writes only REG_SZ in quotes; REG_EXPAND_SZ and REG_MULTI_SZ strings are octets.
REG_EXPORT_STRING_OCTETS = re.compile(r"hex\([127]\):", re.IGNORECASE)


def clean_reg_value(value: object, *, ansi: bool = False) -> str:
    """A ``.reg`` value literal as text: the content of a string, any other literal as written (``ansi``: ``REGEDIT4``)."""
    text = str(value or "").strip()
    if REG_EXPORT_STRING_OCTETS.match(text):
        return registry_text(decode_export_value(text, ansi=ansi))
    if len(text) >= 2 and text.startswith('"') and text.endswith('"'):
        return unescape_reg_string(text[1:-1])
    return text


def extract_utf16le_strings(blob: bytes, *, min_chars: int = 4) -> list[str]:
    strings: list[str] = []
    seen: set[str] = set()
    for alignment in (0, 1):
        start: int | None = None
        cursor = alignment
        while cursor + 1 < len(blob):
            value = int.from_bytes(blob[cursor : cursor + 2], "little", signed=False)
            printable = value in (9, 10, 13) or 32 <= value <= 0xD7FF or 0xE000 <= value <= 0xFFFD
            if printable and value != 0:
                if start is None:
                    start = cursor
            else:
                if start is not None:
                    text = decode_utf16le_string(blob[start:cursor])
                    if len(text) >= min_chars and text not in seen:
                        strings.append(text)
                        seen.add(text)
                        if len(strings) >= MAX_HIVE_STRINGS:
                            return strings
                    start = None
            cursor += 2
        if start is not None:
            text = decode_utf16le_string(blob[start:cursor])
            if len(text) >= min_chars and text not in seen:
                strings.append(text)
                seen.add(text)
                if len(strings) >= MAX_HIVE_STRINGS:
                    return strings
    return strings


def read_i32(blob: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(blob):
        return 0
    return int.from_bytes(blob[offset : offset + 4], "little", signed=True)


FILETIME_TICKS_PER_SECOND = 10_000_000
FILETIME_EPOCH = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
FILETIME_MAX_TICKS = (
    int((dt.datetime(9999, 12, 31, 23, 59, 59, tzinfo=dt.timezone.utc) - FILETIME_EPOCH).total_seconds())
    * FILETIME_TICKS_PER_SECOND
)


def filetime_to_iso_ticks(value: object) -> str:
    """FILETIME (100 ns ticks since 1601-01-01 UTC) to ISO-8601 with integer math.

    Whole seconds render without a fraction; otherwise all seven 100 ns digits
    are kept (``datetime`` arithmetic alone would round to microseconds).
    """
    try:
        ticks = int(value)  # type: ignore[call-overload]
    except (TypeError, ValueError):
        return ""
    if ticks <= 0 or ticks > FILETIME_MAX_TICKS:
        return ""
    seconds, fraction = divmod(ticks, FILETIME_TICKS_PER_SECOND)
    moment = FILETIME_EPOCH + dt.timedelta(seconds=seconds)
    text = (
        f"{moment.year:04d}-{moment.month:02d}-{moment.day:02d}T"
        f"{moment.hour:02d}:{moment.minute:02d}:{moment.second:02d}"
    )
    if fraction:
        text += f".{fraction:07d}"
    return text + "+00:00"


def decode_native_registry_name(raw: bytes, *, compressed: bool) -> tuple[str, str]:
    if compressed:
        return raw.decode("latin-1"), "latin-1"
    return raw.decode("utf-16-le", errors="replace"), "utf-16le"


def decode_registry_value_data(value_type: int, raw: bytes) -> object:
    """Value data by its type; an integer whose bytes are not all there stays the bytes it has, never 0."""
    if value_type in (1, 2, 6):
        return decode_registry_sz(raw)
    if value_type == 7:
        text = raw[: len(raw) - (len(raw) % 2)].decode("utf-16-le", errors="replace")
        return [item for item in text.split("\x00") if item]
    if value_type == 4 and len(raw) >= 4:
        return int.from_bytes(raw[:4], "little")
    if value_type == 5 and len(raw) >= 4:
        return int.from_bytes(raw[:4], "big")
    if value_type == 11 and len(raw) >= 8:
        return int.from_bytes(raw[:8], "little")
    return raw


def decode_registry_sz(raw: bytes) -> str:
    even = raw[: len(raw) - (len(raw) % 2)]
    for index in range(0, len(even), 2):
        if even[index : index + 2] == b"\x00\x00":
            even = even[:index]
            break
    return even.decode("utf-16-le", errors="replace")


def registry_value_text(value: object) -> str:
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, list):
        return "\n".join(str(item) for item in value)
    return str(value)


def registry_signed_dword(value: object) -> int | None:
    if not isinstance(value, int):
        return None
    return value - 0x100000000 if value & 0x80000000 else value


def registry_int(value: object) -> int | None:
    return value if isinstance(value, int) else None


def registry_unix_time_iso(value: object) -> str:
    if not isinstance(value, int) or value <= 0:
        return ""
    try:
        return dt.datetime.fromtimestamp(value, dt.timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return ""


def registry_filetime_from_bytes(raw: object) -> str:
    if isinstance(raw, int):
        return filetime_to_iso_ticks(raw)
    if isinstance(raw, (bytes, bytearray)) and len(raw) >= 8:
        return filetime_to_iso_ticks(int.from_bytes(raw[:8], "little"))
    return ""


def registry_text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        return ", ".join(str(item) for item in value)
    if isinstance(value, (bytes, bytearray)):
        return decode_registry_sz(bytes(value))
    return str(value)
