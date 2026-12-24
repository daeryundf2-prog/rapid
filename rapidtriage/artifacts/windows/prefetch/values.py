"""Prefetch value readers and normalizers."""

from __future__ import annotations

import functools
import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path

from ..._shared import normalized_diff_value
from ..row_values import first_alias
from .constants import EXECUTABLE_SUFFIXES, PREFETCH_HEADER_NAME_CHARS

# WHY: format: an operation Prefetch file is ``Op-<EXE>-<path hash>-<operation ID>.pf``.
OPERATION_PREFETCH_RE = re.compile(r"^Op-(?P<executable>.+)-(?P<hash>[0-9A-F]{8})-[0-9A-F]{8}$", re.IGNORECASE)


def executable_hint(name: str) -> str:
    stem = Path(name).stem
    if operation := OPERATION_PREFETCH_RE.match(stem):
        return operation["executable"]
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
    if operation := OPERATION_PREFETCH_RE.match(stem):
        return operation["hash"]
    if "-" not in stem:
        return ""
    return stem.rsplit("-", 1)[1]


@functools.lru_cache(maxsize=4096)
def resolved_path_text(path: Path) -> str:
    """``str(path.resolve())`` memoized: every reference row of a PF shares its file."""
    return str(path.resolve())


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
