"""Prefetch value readers and normalizers."""

from __future__ import annotations

import functools
import re
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

from ....core.text_runs import utf16le_runs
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

    An exact file-name match wins. The SCCA header keeps 29 UTF-16 units, so a longer name is a
    prefix match: among prefix candidates an ``.exe``/``.com``/``.scr`` file is preferred, then
    the first one in load order.
    """
    wanted = str(name or "").lower()
    if not wanted:
        return ""
    full = len(name.encode("utf-16le", errors="surrogatepass")) >= PREFETCH_HEADER_NAME_CHARS * 2
    split_pair = full and "\ud800" <= wanted[-1] <= "\udbff"
    prefix = wanted[:-1] if split_pair else wanted
    units = wanted.encode("utf-16le", errors="surrogatepass") if split_pair else b""
    prefixed: list[str] = []
    for value in paths:
        text = str(value or "")
        if not text:
            continue
        candidate = text.replace("/", "\\").rsplit("\\", 1)[-1].lower()
        if candidate == wanted:
            return text
        if full and candidate.startswith(prefix):
            # Only a split surrogate requires comparing part of a character.
            if not split_pair or candidate[: len(wanted)].encode("utf-16le", errors="surrogatepass").startswith(units):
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


def extract_utf16le_strings(blob: bytes, *, min_chars: int = 4) -> list[str]:
    return [text for _offset, text in utf16le_runs(blob, min_chars=min_chars)]


def parse_iso_datetime(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed
