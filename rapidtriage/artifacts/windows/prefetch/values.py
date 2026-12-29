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


def prefetch_header_full(name: str) -> bool:
    return len(name.encode("utf-16le", errors="surrogatepass")) >= 2 * PREFETCH_HEADER_NAME_CHARS


def prefetch_executable_entry(name: str, paths: Sequence[object]) -> str:
    """The executable's own path among a Prefetch file's referenced paths (``""`` when absent).

    An exact file-name match wins. The SCCA header keeps 29 UTF-16 code units, so a longer name is a
    prefix match: among prefix candidates an ``.exe``/``.com``/``.scr`` file is preferred, then
    the first one in load order.
    """
    wanted = str(name or "").lower()
    if not wanted:
        return ""
    full = prefetch_header_full(name)
    if full:
        # WHY: format: the 29 units can end inside a surrogate pair, whose first half decodes to U+FFFD.
        wanted = wanted.removesuffix("\ufffd")
    prefixed: list[str] = []
    for value in paths:
        text = str(value or "")
        if not text:
            continue
        candidate = text.replace("/", "\\").rsplit("\\", 1)[-1].lower()
        if candidate == wanted:
            return text
        if full and candidate.startswith(wanted):
            prefixed.append(text)
    preferred = [text for text in prefixed if text.lower().endswith(EXECUTABLE_SUFFIXES)]
    return (preferred or prefixed or [""])[0]


def prefetch_hash_hint(name: str) -> str:
    """The path hash in a Prefetch file name; ``""`` for a name that has none (a renamed copy)."""
    stem = Path(name).stem
    if operation := OPERATION_PREFETCH_RE.match(stem):
        return operation["hash"]
    hint = stem.rpartition("-")[2]
    return hint if "-" in stem and re.fullmatch(r"[0-9A-Fa-f]{8}", hint) else ""


def prefetch_hash_fields(name: str, header_hash: str) -> dict[str, object]:
    """``prefetch_hash`` as the header stores it (an unset one is 0), else as the file name gives it."""
    hint = prefetch_hash_hint(name)
    stored = header_hash if header_hash.strip("0") else ""
    fields: dict[str, object] = {
        "prefetch_hash": stored or hint,
        "prefetch_hash_source": "prefetch_header" if stored else "filename" if hint else "",
        "filename_prefetch_hash_hint": hint,
    }
    if stored and hint and stored.upper() != hint.upper():
        fields["prefetch_hash_note"] = f"파일 이름의 해시({hint})가 헤더에 저장된 해시({stored})와 다릅니다."
    return fields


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
