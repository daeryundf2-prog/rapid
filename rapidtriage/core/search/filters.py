"""Source, extension and path filters, and known-good suppression."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ..textnorm import normalize_search_text


def normalize_extensions(values: Sequence[str]) -> set[str]:
    normalized: set[str] = set()
    for value in values:
        item = value.strip().lower()
        if not item:
            continue
        normalized.add(item if item.startswith(".") else f".{item}")
    return normalized


def matching_path(match: Mapping[str, object], extensions: set[str], path_fragment: str) -> str | None:
    """Apply all path predicates to a single cited source."""
    paths = [str(match.get("path") or "")]
    metadata = match.get("metadata")
    if match.get("source") == "indicators" and isinstance(metadata, Mapping):
        sources = metadata.get("sources")
        if isinstance(sources, list):
            paths.extend(str(row.get("path") or row.get("source_path") or "") for row in sources if isinstance(row, Mapping))
    for path in paths:
        if extensions and Path(path).suffix.lower() not in extensions:
            continue
        if path_fragment and path_fragment not in normalize_search_text(path):
            continue
        return path
    return None


def filter_matches(
    matches: Sequence[Mapping[str, object]],
    *,
    sources: set[str],
    extensions: set[str],
    path_fragment: str,
) -> list[dict[str, object]]:
    if not sources and not extensions and not path_fragment:
        return [dict(match) for match in matches]
    filtered: list[dict[str, object]] = []
    for match in matches:
        source = str(match.get("source") or "").lower()
        if sources and source not in sources:
            continue
        path = matching_path(match, extensions, path_fragment)
        if path is not None:
            filtered.append({**match, "path": path})
    return filtered


def apply_known_good_search_suppression(
    matches: Sequence[Mapping[str, object]],
    *,
    hide_known_good: bool,
) -> tuple[list[dict[str, object]], dict[str, object]]:
    known_good_matches: list[Mapping[str, object]] = []
    visible: list[dict[str, object]] = []
    suppressed_previews: list[dict[str, object]] = []
    known_good_sources: set[str] = set()
    for match in matches:
        item = dict(match)
        if not is_known_good_search_match(item):
            visible.append(item)
            continue
        known_good_matches.append(item)
        known_good_sources.add(str(item.get("source") or "unknown"))
        if hide_known_good:
            suppressed_previews.append(search_suppressed_known_good_preview(item))
        else:
            item["known_good_search_status"] = "known-good-reviewable"
            visible.append(item)
    profile = {
        "profile_version": "known-good-search-suppression-v1",
        "configured": bool(known_good_matches) or bool(hide_known_good),
        "hide_known_good": bool(hide_known_good),
        "known_good_match_count": len(known_good_matches),
        "suppressed_match_count": len(suppressed_previews),
        "reviewable_match_count": len(visible),
        "applies_to_sources": sorted(known_good_sources),
        "suppressed_previews": suppressed_previews[:50],
        "source_traceability": (
            "known-good status is inherited from file metadata known_good_status/"
            "known_good_match and preserves feed source_detail where present"
        ),
        "reportability_note": (
            "suppressed known-good hits are hidden from triage review only; source files remain "
            "recoverable from the original run outputs and should be disclosed if relied on."
        ),
    }
    return visible, profile


def is_known_good_search_match(match: Mapping[str, object]) -> bool:
    metadata = match.get("metadata")
    if not isinstance(metadata, Mapping):
        return False
    status = str(metadata.get("known_good_status") or "").lower()
    if status in {"known-good-feed-match", "known-good", "known_good"}:
        return True
    known_good_match = metadata.get("known_good_match")
    return isinstance(known_good_match, Mapping) and bool(known_good_match)


def search_suppressed_known_good_preview(match: Mapping[str, object]) -> dict[str, object]:
    metadata = match.get("metadata") if isinstance(match.get("metadata"), Mapping) else {}
    known_good_match = metadata.get("known_good_match") if isinstance(metadata.get("known_good_match"), Mapping) else {}
    return {
        "source": str(match.get("source") or ""),
        "kind": str(match.get("kind") or ""),
        "title": str(match.get("title") or ""),
        "path": str(match.get("path") or ""),
        "pointer": str(match.get("pointer") or ""),
        "known_good_status": str(metadata.get("known_good_status") or ""),
        "known_good_match": dict(known_good_match),
    }
