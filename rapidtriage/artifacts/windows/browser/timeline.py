"""Unified browser timeline."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from functools import lru_cache
from pathlib import Path

from ..._shared import carried_numbers
from .urls import detect_ai_service, extract_query_hint, normalize_host, safe_parse_url
from .values import _resolved_browser_path


def build_unified_browser_timeline(
    *,
    browser: str,
    profile: str,
    user: str,
    source_path: Path,
    source_hashes: Mapping[str, object],
    history_rows: Sequence[Mapping[str, object]],
    download_rows: Sequence[Mapping[str, object]],
    ai_rows: Sequence[Mapping[str, object]],
) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    resolve_path = lru_cache(maxsize=16)(_resolved_browser_path)
    history_path = str(source_path)
    ai_urls = {str(row.get("url") or ""): row for row in ai_rows}
    for index, row in enumerate(history_rows):
        url = str(row.get("url") or "")
        ai_row = ai_urls.get(url, {})
        numbers, unread = carried_numbers(row, "visit_count", "typed_count", "visit_duration_micros")
        rows.append(
            {
                "timeline_type": "visit",
                "timestamp": row.get("last_visited_at"),
                "browser": browser,
                "profile": profile,
                "user": user,
                "url": url,
                "title": row.get("title") or "",
                "domain": normalize_host(safe_parse_url(url).netloc),
                "visit_count": numbers["visit_count"],
                "typed_count": numbers["typed_count"],
                "transition": "" if row.get("transition") is None else row.get("transition"),
                "transition_core": str(row.get("transition_core") or ""),
                "visit_duration_micros": numbers["visit_duration_micros"],
                "ai_service": ai_row.get("ai_service") or detect_ai_service(url, str(row.get("title") or "")),
                "query_hint": row.get("query_hint") or extract_query_hint(url),
                "source_path": resolve_path(history_path),
                "source_sha256": str(source_hashes.get("sha256") or ""),
                "source_table": str(row.get("source_table") or "history"),
                "source_index": index,
                "source_row_id": row.get("source_row_id"),
                "validation_status": "normalized-candidate",
                **unread,
            }
        )
    for index, row in enumerate(download_rows):
        source_url = str(row.get("source_url") or row.get("tab_url") or "")
        numbers, unread = carried_numbers(row, "total_bytes", "state")
        row_source_path = Path(str(row.get("source_path") or source_path))
        row_source_hashes = row.get("source_hashes") if isinstance(row.get("source_hashes"), Mapping) else source_hashes
        rows.append(
            {
                "timeline_type": "download",
                "timestamp": row.get("started_at"),
                "browser": browser,
                "profile": profile,
                "user": user,
                "url": source_url,
                "title": "",
                "domain": normalize_host(safe_parse_url(source_url).netloc),
                "target_path": row.get("target_path") or "",
                **numbers,
                "ended_at": row.get("ended_at"),
                "source_path": resolve_path(str(row_source_path)),
                "source_sha256": str(row_source_hashes.get("sha256") or ""),
                "source_database": str(row.get("source_database") or row_source_path.name),
                "source_table": str(row.get("source_table") or "downloads"),
                "source_index": index,
                "source_row_id": row.get("source_row_id"),
                "download_evidence": row.get("download_evidence") or "",
                "download_source": row.get("download_source") or "",
                "agent_name": row.get("agent_name") or "",
                "validation_status": "normalized-candidate",
                **unread,
            }
        )
    # Uncapped (parser-quality-r1): every URL/download row is in the timeline.
    return sorted(rows, key=lambda item: str(item.get("timestamp") or ""), reverse=True)


def browser_timeline_integrity_profile(timeline: Sequence[Mapping[str, object]]) -> dict[str, object]:
    timestamps = [str(row.get("timestamp") or "") for row in timeline]
    populated_timestamps = [value for value in timestamps if value]
    source_index_complete = all("source_index" in row and "source_table" in row for row in timeline)
    return {
        "profile_version": "browser-timeline-integrity-profile-v1",
        "timeline_count": len(timeline),
        "timestamped_count": len(populated_timestamps),
        "visit_count": sum(1 for row in timeline if row.get("timeline_type") == "visit"),
        "download_count": sum(1 for row in timeline if row.get("timeline_type") == "download"),
        "sorted_descending": timestamps == sorted(timestamps, reverse=True),
        "source_index_complete": source_index_complete,
        "missing_timestamp_count": len(timestamps) - len(populated_timestamps),
        "validation_status": "normalized-candidate",
        "reportability_warning": "Browser timeline order is normalized for review; browser-version semantics and deleted/session state require known-answer validation.",
    }
