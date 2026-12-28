"""Carrying case JSON bookmarks to a re-analysed run."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from pathlib import Path

from ..bookmark_state import bookmark_waits, set_aside
from ..case import (
    CaseBookmarkError,
    create_or_update_case_payload,
    load_case_payload,
    save_case_payload,
)
from .matching import _find_bookmark_row
from .rows import CASE_JSON_FILE_NAME, _Rows


def _carry_case_bookmarks(
    original: _Rows, replay: _Rows, original_output: Path, replay_output: Path, unproven: str = ""
) -> list[dict[str, object]]:
    case_path = original_output / CASE_JSON_FILE_NAME
    if not case_path.is_file():
        return []
    try:
        case_payload = load_case_payload(case_path)
    except (OSError, CaseBookmarkError):
        return []
    replay_case_path = replay_output / CASE_JSON_FILE_NAME
    entries: list[dict[str, object]] = []
    cited = [
        (bookmark, bookmark.get("reference") if isinstance(bookmark.get("reference"), Mapping) else {})
        for bookmark in case_payload.get("bookmarks") or []
        if isinstance(bookmark, Mapping) and not set_aside(bookmark)
    ]
    # WHY: a source's row digest indexes are dropped after the last bookmark that cites that output.
    remaining = Counter(str(reference.get("file") or "") for _, reference in cited)
    searched: dict[str, tuple[Path, Path]] = {}
    for bookmark, reference in cited:
        review = bookmark.get("review") if isinstance(bookmark.get("review"), Mapping) else {}
        entry: dict[str, object] = {
            "bookmark_id": str(bookmark.get("bookmark_id") or ""),
            "summary": str(bookmark.get("summary") or ""),
            "status": str(review.get("status") or ""),
            "note": str(bookmark.get("note") or ""),
            "include_in_report": bool(review.get("include_in_report")),
            "carried": False,
        }
        entries.append(entry)
        if reason := bookmark_waits({**bookmark, "reference": {**reference, "file": str(original.local(str(reference.get("file") or "")))}}) or unproven:
            entry["reason"] = reason
            continue
        raw_file, pointer = str(reference.get("file") or ""), str(reference.get("pointer") or "")
        remaining[raw_file] -= 1
        try:
            if not raw_file or not pointer:
                entry["reason"] = "original-reference-missing"
                continue
            original_path = original.local(raw_file)
            try:
                relative = original_path.relative_to(original_output)
            except ValueError:
                entry["reason"] = "original-source-outside-output"
                continue
            replay_path = replay_output / relative
            # WHY: the saved row digest names the reviewed row. Without it, or when no single row of the
            # original output still has it (the output was rewritten), nobody reviewed a known row.
            expected = str(reference.get("row_sha256") or "")
            if not expected:
                entry["reason"] = "original-row-digest-missing"
                continue
            searched[raw_file] = (original_path, replay_path)
            new_pointer, how = _find_bookmark_row(original, replay, original_path, replay_path, pointer, expected)
            if new_pointer is None:
                entry["reason"] = how
                continue
            try:
                payload = create_or_update_case_payload(
                    replay_case_path,
                    case_id=str(case_payload.get("case_id") or "") or None,
                    title=str(case_payload.get("title") or "") or None,
                    source_path=replay_path,
                    source_pointer=new_pointer,
                    bookmark_id=str(bookmark.get("bookmark_id") or "") or None,
                    tags=[str(tag) for tag in bookmark.get("tags") or []],
                    note=str(bookmark.get("note") or ""),
                    review_status=str(review.get("status") or "unreviewed"),
                    include_in_report=bool(review.get("include_in_report")),
                )
            except (OSError, CaseBookmarkError) as exc:
                entry["reason"] = f"replay-bookmark-failed: {exc}"
                continue
            save_case_payload(replay_case_path, payload)
            entry.update(carried=True, match=how, replay_pointer=new_pointer)
        finally:
            if not remaining[raw_file] and raw_file in searched:
                searched_original, searched_replay = searched.pop(raw_file)
                original.forget(searched_original)
                replay.forget(searched_replay)
    return entries
