"""Document hits and file candidates shown first in the summary."""

from __future__ import annotations

import heapq
from collections.abc import Mapping, Sequence

from ...json_stream import ARRAY_TYPES

# WHY: generic Windows/profile boilerplate matches the same evidence-free text in every run
# (desktop.ini, thumbs.db, default-profile layout XML); demoting it keeps real hits visible
# in the top-N highlight slice without deleting it from the full results list.
GENERIC_DOCUMENT_NAME_MARKERS = (
    "desktop.ini",
    "thumbs.db",
    "iconcache.db",
    "layoutmodification.xml",
    "startlayout.xml",
)
GENERIC_ONLY_KEYWORDS = frozenset({"desktop", "default", "profile", "windows", "user"})


def _is_generic_document_hit(result: Mapping[str, object]) -> bool:
    """A boilerplate system file, or a match whose keywords are only generic profile terms."""
    path = str(result.get("path") or "").strip().lower()
    name = path.replace("\\", "/").rsplit("/", 1)[-1]
    if name in GENERIC_DOCUMENT_NAME_MARKERS:
        return True
    matched = {str(keyword).strip().lower() for keyword in result.get("matched_keywords", []) if str(keyword).strip()}
    return bool(matched) and matched <= GENERIC_ONLY_KEYWORDS


def summarize_document_hits(results: object, *, limit: int) -> list[dict[str, object]]:
    if not isinstance(results, list):
        return []
    # WHY: a stable sort keeps scan order inside each group as evidence of first-seen order,
    # while pushing generic hits below real ones so the top-N highlight isn't just desktop.ini.
    ranked = sorted(
        (result for result in results if isinstance(result, dict)),
        key=_is_generic_document_hit,
    )
    items: list[dict[str, object]] = []
    for result in ranked[:limit]:
        items.append(
            {
                "path": result.get("path"),
                "kind": result.get("kind"),
                "matched_keywords": list(result.get("matched_keywords", [])),
                "preview": result.get("preview"),
                "generic_match": _is_generic_document_hit(result),
            }
        )
    return items


def _wall_clock_label(candidate: Mapping[str, object]) -> dict[str, object]:
    """``fs_timezone`` of a row whose filesystem times have no UTC offset (FAT)."""
    return {"fs_timezone": candidate["fs_timezone"]} if candidate.get("fs_timezone") else {}


def summarize_file_candidates(candidates: object, *, limit: int) -> list[dict[str, object]]:
    if not isinstance(candidates, ARRAY_TYPES):
        return []
    items: list[dict[str, object]] = []
    for candidate in candidates[:limit]:
        if not isinstance(candidate, dict):
            continue
        items.append(
            {
                "path": candidate.get("path"),
                "categories": list(candidate.get("categories", [])),
                "extension": candidate.get("extension"),
                "size": candidate.get("size"),
                "modified_at": candidate.get("modified_at"),
                "fs_modified_at": candidate.get("fs_modified_at"),
                "modified_at_origin": candidate.get("modified_at_origin") or candidate.get("time_origin"),
                **_wall_clock_label(candidate),
            }
        )
    return items


def summarize_large_file_candidates(candidates: object, *, limit: int) -> list[dict[str, object]]:
    if not isinstance(candidates, ARRAY_TYPES):
        return []
    largest = heapq.nsmallest(
        limit,
        (candidate for candidate in candidates if isinstance(candidate, dict)),
        key=lambda item: (-int(item.get("size", 0)), str(item.get("path", ""))),
    )
    items: list[dict[str, object]] = []
    for candidate in largest:
        items.append(
            {
                "path": candidate.get("path"),
                "categories": list(candidate.get("categories", [])),
                "size": candidate.get("size"),
                "modified_at": candidate.get("modified_at"),
                "fs_modified_at": candidate.get("fs_modified_at"),
                "modified_at_origin": candidate.get("modified_at_origin") or candidate.get("time_origin"),
                **_wall_clock_label(candidate),
            }
        )
    return items


def collect_preferred_candidates(candidates: object, *, preferred_locations: Sequence[str]) -> list[dict[str, object]]:
    if not isinstance(candidates, ARRAY_TYPES) or not preferred_locations:
        return []
    normalized_locations = [value.lower() for value in preferred_locations]
    selected = []
    for candidate in candidates:
        if not isinstance(candidate, dict):
            continue
        path_value = str(candidate.get("path", "")).lower()
        if not any(location in path_value for location in normalized_locations):
            continue
        selected.append(
            {
                "path": candidate.get("path"),
                "categories": list(candidate.get("categories", [])),
                "size": candidate.get("size"),
                "modified_at": candidate.get("modified_at"),
                "fs_modified_at": candidate.get("fs_modified_at"),
                "modified_at_origin": candidate.get("modified_at_origin") or candidate.get("time_origin"),
                **_wall_clock_label(candidate),
            }
        )
    return selected
