"""Little-endian fields, FILETIME text, embedded strings, value counts and stable hashes."""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Iterable, Mapping

from ..._shared import normalize_key
from ..row_values import first_value

WINDOWS_PATH_RE = re.compile(r"(?i)(?:[a-z]:\\|\\\\|\\device\\)[^\x00\r\n\t\"'<>|]{4,260}")


def mapping_items(source: Mapping[str, object], key: str) -> list[Mapping[str, object]]:
    """The mappings in the list ``source[key]``."""
    return [item for item in source.get(key) or [] if isinstance(item, Mapping)]


def truthy(value: object) -> bool:
    text = str(value or "").strip().lower()
    if text in {"true", "yes", "1", "deleted"}:
        return True
    if text in {"false", "no", "0", "inuse", "in use"}:
        return False
    return "deleted" in text and "not deleted" not in text


def exported_deleted_hint(family: str, fields: Mapping[str, object]) -> bool:
    """Whether a parser's exported $MFT row (``fields`` by normalized name) is a deleted file, or its USN row a deletion."""
    if family != "mft":
        reason = first_value(fields, "reason", "reasonflags", "usnreason", "updatereasons")
        number = whole_number(reason)
        # WHY: Record format: USN_REASON_FILE_DELETE is 0x00000200 (USN_RECORD_V2.Reason).
        return bool(number & 0x200) if number is not None else "filedelete" in normalize_key(reason)
    deleted = first_value(fields, "deleted", "isdeleted")
    if deleted != "":
        return truthy(deleted)
    in_use = first_value(fields, "isinuse", "inuse")
    if in_use != "":
        # WHY: Export format: True/False answers "in use?", the opposite of deleted; a word such as "Deleted" is the state.
        answer = str(in_use).strip().lower()
        return answer in {"false", "no", "0"} or (answer not in {"true", "yes", "1"} and truthy(in_use))
    flags = first_value(fields, "flags")
    number = whole_number(flags)
    if number is None:
        return truthy(flags)
    # WHY: Record format: bit 0 of FILE_RECORD_SEGMENT_HEADER.Flags is "in use" and no bit above 0x8 is defined, so a
    # larger number is another kind of flags and says nothing about deletion.
    return number <= 0xF and not number & 0x1


def exported_file_path(fields: Mapping[str, object]) -> str:
    """Path of an exported row; MFTECmd splits it into ``ParentPath`` and the name (its own FullPath joins them with a backslash)."""
    path = first_value(fields, "fullpath", "path")
    name = first_value(fields, "filename", "name")
    parent = first_value(fields, "parentpath")
    return str(path or (f"{parent}\\{name}" if parent and name else name))


def exported_time(value: object) -> str:
    """Time text of an exported row; the MFTECmd CSV format (7 fraction digits, no zone) is UTC."""
    text = str(value).replace("Z", "+00:00")
    # WHY: MFTECmd holds UTC FILETIMEs and its CSV format "yyyy-MM-dd HH:mm:ss.fffffff" leaves the zone out.
    if re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{7}", text):
        return text.replace(" ", "T") + "+00:00"
    return text


def whole_number(value: object) -> int | None:
    """``value`` as a decimal or ``0x`` integer, ``None`` for any other text."""
    text = str(value).strip()
    return int(text, 0 if text[:2] in ("0x", "0X") else 10) if re.fullmatch(r"[0-9]{1,20}|0[xX][0-9a-fA-F]{1,16}", text) else None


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
