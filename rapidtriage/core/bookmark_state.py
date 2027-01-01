"""Whether a case JSON bookmark is on a row of the present results, or waits in the list of earlier decisions."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from pathlib import Path

from .case_db.earlier_decisions import SET_ASIDE
from .case_db.output_contents import output_mark
from .evidence_state import NO_STATE
from .filetime import parse_iso_utc

EARLIER_KEY = "earlier"
OUTPUT_REPLACED = "북마크를 저장한 뒤 결과 파일이 바뀌었습니다"


def bookmark_waits(bookmark: Mapping[str, object], locate: Callable[[str], str] = str) -> str:
    """Why a bookmark is not one on a row of the present results (Korean); empty when it is. ``locate``: where its output file is now.

    WHY: evidence: versions before 2026-12-27 kept or moved bookmarks on a resume without proof. They name no output; one that is
    older than the output file was saved on another one."""
    earlier, reference, history = bookmark.get(EARLIER_KEY), bookmark.get("reference"), bookmark.get("review_history")
    if isinstance(earlier, Mapping):
        return str(earlier.get("reason") or NO_STATE.reason)
    if not isinstance(reference, Mapping) or not reference.get("file"):
        return ""
    output = locate(str(reference["file"]))
    if saved := reference.get("output_content"):
        present = output_mark(output)
        return "" if present == saved or present.startswith("missing-") else OUTPUT_REPLACED
    moved = any(isinstance(entry, Mapping) and entry.get("actor") == "run --resume" for entry in history or []) if isinstance(history, list) else False
    return NO_STATE.reason if moved or _older_than_output(bookmark.get("created_at"), Path(output)) else ""


def _older_than_output(created: object, output: Path) -> bool:
    try:
        written = output.stat().st_mtime
    except OSError:
        return False
    saved = parse_iso_utc(created)
    return saved is not None and saved.timestamp() < int(written)


def set_aside(bookmark: Mapping[str, object]) -> bool:
    earlier = bookmark.get(EARLIER_KEY)
    return isinstance(earlier, Mapping) and earlier.get("answer") == SET_ASIDE
