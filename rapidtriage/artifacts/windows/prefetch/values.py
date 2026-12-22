"""Prefetch value readers and normalizers."""

from __future__ import annotations

import functools
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .constants import EXECUTABLE_SUFFIXES, FILETIME_EPOCH, PREFETCH_HEADER_NAME_CHARS


def executable_hint(name: str) -> str:
    stem = Path(name).stem
    if "-" not in stem:
        return stem
    return stem.rsplit("-", 1)[0]


def prefetch_executable_entry(name: str, paths: Sequence[object]) -> str:
    """The executable's own path among a Prefetch file's referenced paths (``""`` when absent).

    An exact file-name match wins. The SCCA header keeps 29 characters, so a longer name is a
    prefix match: among prefix candidates an ``.exe``/``.com``/``.scr`` file is preferred, then
    the first one in load order.
    """
    wanted = str(name or "").lower()
    if not wanted:
        return ""
    prefixed: list[str] = []
    for value in paths:
        text = str(value or "")
        if not text:
            continue
        candidate = text.replace("/", "\\").rsplit("\\", 1)[-1].lower()
        if candidate == wanted:
            return text
        if len(wanted) >= PREFETCH_HEADER_NAME_CHARS and candidate.startswith(wanted):
            prefixed.append(text)
    preferred = [text for text in prefixed if text.lower().endswith(EXECUTABLE_SUFFIXES)]
    return (preferred or prefixed or [""])[0]


def prefetch_hash_hint(name: str) -> str:
    stem = Path(name).stem
    if "-" not in stem:
        return ""
    return stem.rsplit("-", 1)[1]


def filetime_to_iso(value: int) -> str:
    """FILETIME (100 ns since 1601) -> ISO-8601 UTC using integer arithmetic.

    No float/fromtimestamp: pre-1970 values and sub-second precision survive
    (100 ns remainders are truncated to microseconds, the datetime limit).
    """
    if value <= 0:
        return ""
    try:
        return (FILETIME_EPOCH + timedelta(microseconds=value // 10)).isoformat()
    except OverflowError:
        return ""


@functools.lru_cache(maxsize=4096)
def resolved_path_text(path: Path) -> str:
    """``str(path.resolve())`` memoized: every reference row of a PF shares its file."""
    return str(path.resolve())


def mapping_field(row: Mapping[str, object], key: str) -> Mapping[str, object]:
    """``row[key]`` when it holds a mapping, else an empty dict."""
    value = row.get(key)
    return value if isinstance(value, Mapping) else {}


def first_alias(row: Mapping[str, object], *aliases: str) -> object:
    normalized = {normalize_key(key): value for key, value in row.items()}
    for alias in aliases:
        value = normalized.get(normalize_key(alias))
        if value not in (None, ""):
            return value
    return ""


def normalize_key(value: object) -> str:
    return "".join(ch for ch in str(value).lower() if ch.isalnum())


def normalized_diff_value(value: object) -> str:
    return " ".join(str(value or "").strip().lower().replace("\\", "/").split())


def first_present(*values: object) -> object:
    for value in values:
        if value not in (None, ""):
            return value
    return ""


def normalized_int_text(value: object) -> str:
    if value in (None, ""):
        return ""
    text = str(value).strip()
    if not text:
        return ""
    try:
        return str(int(text, 0))
    except ValueError:
        return normalized_diff_value(text)


def normalized_diff_list(value: object) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, str):
        parts = [part.strip() for part in value.replace("\n", ";").split(";") if part.strip()]
    elif isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        parts = [normalize_prefetch_list_item(item) for item in value]
    else:
        parts = [str(value).strip()]
    return "|".join(sorted({normalized_diff_value(part) for part in parts if part}))


def normalize_prefetch_list_item(value: object) -> str:
    if isinstance(value, Mapping):
        return str(
            first_alias(
                value,
                "referenced_path",
                "path",
                "file_name",
                "volume_device_path",
                "device_path",
                "file_reference",
                "mft_reference",
                "timestamp",
                "value",
            )
            or ""
        ).strip()
    return str(value).strip()


def extract_utf16le_strings(blob: bytes, *, min_chars: int = 4) -> list[str]:
    strings: list[str] = []
    current = bytearray()
    for offset in range(0, len(blob) - 1, 2):
        pair = blob[offset : offset + 2]
        value = int.from_bytes(pair, "little")
        if 32 <= value <= 126:
            current.extend(pair)
            continue
        if len(current) >= min_chars * 2:
            strings.append(current.decode("utf-16le", errors="ignore").strip("\x00"))
        current = bytearray()
    if len(current) >= min_chars * 2:
        strings.append(current.decode("utf-16le", errors="ignore").strip("\x00"))
    return [item for item in strings if item]


def parse_iso_datetime(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed


def read_u16(blob: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(blob):
        return 0
    return int.from_bytes(blob[offset : offset + 2], "little")


def read_u32(blob: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(blob):
        return 0
    return int.from_bytes(blob[offset : offset + 4], "little")


def read_u64(blob: bytes, offset: int) -> int:
    if offset < 0 or offset + 8 > len(blob):
        return 0
    return int.from_bytes(blob[offset : offset + 8], "little")
