"""Little-endian fields, FILETIME text, embedded strings, value counts and stable hashes."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from collections.abc import Iterable, Mapping

WINDOWS_PATH_RE = re.compile(r"(?i)(?:[a-z]:\\|\\\\|\\device\\)[^\x00\r\n\t\"'<>|]{4,260}")


def ntfs_stable_sha256(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def mapping_field(source: Mapping[str, object], key: str) -> Mapping[str, object]:
    """``source[key]`` when it is a mapping, else an empty one."""
    value = source.get(key)
    return value if isinstance(value, Mapping) else {}


def mapping_items(source: Mapping[str, object], key: str) -> list[Mapping[str, object]]:
    """The mappings in the list ``source[key]``."""
    return [item for item in source.get(key) or [] if isinstance(item, Mapping)]


def normalize_key(value: object) -> str:
    return "".join(ch for ch in str(value).lower() if ch.isalnum())


def normalized_fields(row: Mapping[str, object]) -> dict[str, object]:
    """``row`` keyed by :func:`normalize_key`, ready for :func:`first_value`."""
    return {normalize_key(key): value for key, value in row.items()}


def first_value(fields: Mapping[str, object], *keys: str) -> object:
    """First non-empty value of ``keys`` in :func:`normalized_fields` output, else ``""``."""
    for key in keys:
        value = fields.get(normalize_key(key))
        if value not in (None, ""):
            return value
    return ""


def truthy(value: object) -> bool:
    text = str(value or "").strip().lower()
    if text in {"true", "yes", "1", "deleted"}:
        return True
    if text in {"false", "no", "0", "inuse", "in use"}:
        return False
    return "deleted" in text and "not deleted" not in text


def split_mft_reference(value: int) -> dict[str, int]:
    return {
        "record_number": value & 0x0000FFFFFFFFFFFF,
        "sequence_number": (value >> 48) & 0xFFFF,
    }


def align8(value: int) -> int:
    return (value + 7) & ~7


def int_from(blob: bytes, offset: int, size: int) -> int:
    if offset + size > len(blob):
        return 0
    return int.from_bytes(blob[offset : offset + size], "little", signed=False)


def extract_mixed_strings(blob: bytes, *, limit: int = 250) -> list[str]:
    strings: list[str] = []
    seen: set[str] = set()
    for value in [*extract_ascii_strings(blob), *extract_utf16_strings(blob)]:
        cleaned = " ".join(value.split()).strip()
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        strings.append(cleaned)
        if len(strings) >= limit:
            break
    return strings


def extract_ascii_strings(blob: bytes, *, min_chars: int = 5, limit: int = 250) -> list[str]:
    strings: list[str] = []
    current = bytearray()
    for byte in blob:
        if 32 <= byte <= 126:
            current.append(byte)
            continue
        if len(current) >= min_chars:
            decoded = current.decode("ascii", errors="ignore").strip()
            if decoded and decoded not in strings:
                strings.append(decoded)
                if len(strings) >= limit:
                    return strings
        current.clear()
    if len(current) >= min_chars:
        decoded = current.decode("ascii", errors="ignore").strip()
        if decoded and decoded not in strings:
            strings.append(decoded)
    return strings


def extract_utf16_strings(blob: bytes, *, min_chars: int = 4, limit: int = 250) -> list[str]:
    strings: list[str] = []
    current = bytearray()
    for index in range(0, len(blob) - 1, 2):
        value = int.from_bytes(blob[index : index + 2], "little", signed=False)
        if 32 <= value <= 126:
            current.extend(blob[index : index + 2])
            continue
        if len(current) >= min_chars * 2:
            decoded = current.decode("utf-16le", errors="ignore").strip()
            if decoded and decoded not in strings:
                strings.append(decoded)
                if len(strings) >= limit:
                    return strings
        current.clear()
    if len(current) >= min_chars * 2:
        decoded = current.decode("utf-16le", errors="ignore").strip()
        if decoded and decoded not in strings:
            strings.append(decoded)
    return strings


def extract_path_candidates(strings: list[str]) -> list[str]:
    candidates: list[str] = []
    for value in strings:
        for match in WINDOWS_PATH_RE.finditer(value):
            candidate = match.group(0).rstrip(".,);]")
            if candidate not in candidates:
                candidates.append(candidate)
    return candidates


def flag_names(value: int, names: Mapping[int, str]) -> list[str]:
    return [name for flag, name in names.items() if value & flag]


def count_values(values: Iterable[object]) -> list[dict[str, object]]:
    counts: dict[str, int] = {}
    for value in values:
        text = str(value or "")
        if not text:
            continue
        counts[text] = counts.get(text, 0) + 1
    return [{"value": value, "count": count} for value, count in sorted(counts.items())]


def count_many(values: Iterable[object]) -> list[dict[str, object]]:
    counts: dict[str, int] = {}
    for collection in values:
        if not isinstance(collection, Iterable) or isinstance(collection, (str, bytes)):
            continue
        for value in collection:
            text = str(value or "")
            if not text:
                continue
            counts[text] = counts.get(text, 0) + 1
    return [{"value": value, "count": count} for value, count in sorted(counts.items())]


# A FILETIME past the last representable datetime (a timestomping tool writing 0x7FFF...):
# clamped to this marker instead of "" so the future-time checks still see it.
FILETIME_OUT_OF_RANGE_ISO = "9999-12-31T23:59:59.999999+00:00"
_FILETIME_TICKS_MAX = (dt.datetime(9999, 12, 31, 23, 59, 59, 999999) - dt.datetime(1601, 1, 1)) // dt.timedelta(microseconds=1) * 10


def filetime_to_iso(value: int) -> str:
    """UTC ISO text of a FILETIME (integer arithmetic, no float rounding); ``""`` for 0, and
    :data:`FILETIME_OUT_OF_RANGE_ISO` for a value past year 9999."""
    if value <= 0:
        return ""
    if value > _FILETIME_TICKS_MAX:
        return FILETIME_OUT_OF_RANGE_ISO
    seconds, ticks = divmod(value, 10_000_000)
    base = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
    return (base + dt.timedelta(seconds=seconds, microseconds=ticks // 10)).isoformat()
