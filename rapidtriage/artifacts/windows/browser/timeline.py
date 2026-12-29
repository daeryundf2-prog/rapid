"""Unified browser timeline and history citation manifests."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from functools import lru_cache
from pathlib import Path

from ....core.sqlite_snapshot import sqlite_snapshot_reference
from ..._shared import carried_numbers, stable_json_sha256
from .constants import (
    BROWSER_NATIVE_CAPABILITIES,
    BROWSER_REPORT_GRADE_BLOCKERS,
    FUNCTIONAL_SOURCE_BATCH_ID,
    MAX_BROWSER_TIMELINE_ROWS,
    PARSER_VERSION,
)
from .urls import detect_ai_service, extract_query_hint, normalize_host, safe_parse_url
from .values import _resolved_browser_path, count_field


def build_browser_history_download_citation_manifest(
    *,
    browser: str,
    profile: str,
    user: str,
    source_path: Path,
    source_hashes: Mapping[str, object],
    history_rows: Sequence[Mapping[str, object]],
    download_rows: Sequence[Mapping[str, object]],
    unified_timeline: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    resolve_path = lru_cache(maxsize=16)(_resolved_browser_path)
    history_citations = [
        browser_row_citation(
            browser=browser,
            profile=profile,
            user=user,
            source_path=source_path,
            source_hashes=source_hashes,
            row=row,
            resolve_path=resolve_path,
            row_type="visit",
            source_index=index,
            default_source_table=str(row.get("source_table") or "history"),
            timestamp=str(row.get("last_visited_at") or ""),
            url=str(row.get("url") or ""),
        )
        for index, row in enumerate(history_rows[:MAX_BROWSER_TIMELINE_ROWS])
    ]
    download_citations = [
        browser_row_citation(
            browser=browser,
            profile=profile,
            user=user,
            source_path=source_path,
            source_hashes=source_hashes,
            row=row,
            resolve_path=resolve_path,
            row_type="download",
            source_index=index,
            default_source_table=str(row.get("source_table") or "downloads"),
            timestamp=str(row.get("started_at") or ""),
            url=str(row.get("source_url") or row.get("tab_url") or ""),
            target_path=str(row.get("target_path") or ""),
        )
        for index, row in enumerate(download_rows[:MAX_BROWSER_TIMELINE_ROWS])
    ]
    timeline_row_hashes = [
        stable_json_sha256(
            {
                "timeline_type": row.get("timeline_type"),
                "timestamp": row.get("timestamp"),
                "url": row.get("url"),
                "target_path": row.get("target_path"),
                "source_table": row.get("source_table"),
                "source_index": row.get("source_index"),
                "source_row_id": row.get("source_row_id"),
            }
        )
        for row in unified_timeline[:MAX_BROWSER_TIMELINE_ROWS]
    ]
    source_snapshots: dict[str, dict[str, object]] = {}
    for row in [*history_rows[:MAX_BROWSER_TIMELINE_ROWS], *download_rows[:MAX_BROWSER_TIMELINE_ROWS]]:
        snapshot = sqlite_snapshot_reference(row.get("sqlite_snapshot"))
        if snapshot:
            source_snapshots.setdefault(str(snapshot["snapshot_id"]), snapshot)
    manifest: dict[str, object] = {
        "manifest_version": "browser-history-download-citation-manifest-v1",
        "item_number": 46,
        "batch_id": FUNCTIONAL_SOURCE_BATCH_ID,
        "gap_id": "#46",
        "commercial_gap_ids": ["#20", "#46"],
        "browser": browser,
        "profile": profile,
        "user": user,
        "source_path": str(source_path.resolve()),
        "source_sha256": str(source_hashes.get("sha256") or ""),
        "history_row_count": len(history_rows),
        "download_row_count": len(download_rows),
        "timeline_row_count": len(unified_timeline),
        "citation_row_count": len(history_citations) + len(download_citations),
        "row_locator_count": sum(1 for row in history_citations + download_citations if row.get("source_viewer_locator")),
        "history_citations": history_citations,
        "download_citations": download_citations,
        "timeline_row_hashes": timeline_row_hashes,
        "source_snapshots": list(source_snapshots.values()),
        "large_data_controls": {
            "max_browser_timeline_rows": MAX_BROWSER_TIMELINE_ROWS,
            "citation_rows_bounded": len(history_rows) + len(download_rows) > len(history_citations) + len(download_citations),
            "source_values_are_triage_pivots": True,
            "open_raw_sqlite_for_report_grade_review": True,
        },
        "review_workflow": {
            "default_view": "timeline-with-source-citation",
            "source_viewer": "sqlite",
            "current_file_search_supported": True,
            "add_to_evidence_tray_supported": True,
            "required_before_report": [
                "open source SQLite row or trusted export row before final report citation",
                "compare browser timestamp/transition semantics against a known-answer fixture",
                "attach trusted browser timeline diff when claiming complete browser chronology",
            ],
        },
        "validation_status": "implemented-validation-required",
    }
    manifest["manifest_sha256"] = stable_json_sha256(manifest)
    return manifest


def build_browser_timeline_depth_manifest(
    *,
    browser: str,
    profile: str,
    user: str,
    source_path: Path,
    source_hashes: Mapping[str, object],
    history_rows: Sequence[Mapping[str, object]],
    download_rows: Sequence[Mapping[str, object]],
    unified_timeline: Sequence[Mapping[str, object]],
    timeline_integrity_profile: Mapping[str, object],
    citation_manifest: Mapping[str, object],
) -> dict[str, object]:
    timeline_type_counts = count_field(unified_timeline, "timeline_type")
    transition_count = sum(1 for row in unified_timeline if row.get("transition"))
    source_table_counts = count_field(unified_timeline, "source_table")
    manifest: dict[str, object] = {
        "manifest_version": "browser-timeline-depth-manifest-v1",
        "parser_version": PARSER_VERSION,
        "commercial_batch_id": "commercial-uplift-016-020",
        "item_number": 20,
        "gap_id": "#20",
        "browser": browser,
        "profile": profile,
        "user": user,
        "source": {
            "source_path": str(source_path.resolve()),
            "source_sha256": str(source_hashes.get("sha256") or ""),
            "source_database": source_path.name,
        },
        "timeline_scope": {
            "history_row_count": len(history_rows),
            "download_row_count": len(download_rows),
            "timeline_row_count": len(unified_timeline),
            "timeline_type_counts": timeline_type_counts,
            "source_table_counts": source_table_counts,
            "transition_metadata_count": transition_count,
            "timestamp_source_count": sum(1 for row in unified_timeline if row.get("timestamp")),
            "bounded_to_max_rows": False,
            "unified_timeline_truncated": False,
        },
        "integrity": {
            "sorted_descending": bool(timeline_integrity_profile.get("sorted_descending")),
            "source_index_complete": bool(timeline_integrity_profile.get("source_index_complete")),
            "timestamp_count": int(timeline_integrity_profile.get("timestamp_count") or 0),
            "missing_timestamp_count": int(timeline_integrity_profile.get("missing_timestamp_count") or 0),
            "integrity_profile_version": str(timeline_integrity_profile.get("profile_version") or ""),
        },
        "native_depth": {
            "chromium_history_downloads_sqlite": bool(BROWSER_NATIVE_CAPABILITIES["chromium_history_downloads_sqlite"]),
            "firefox_places_history": bool(BROWSER_NATIVE_CAPABILITIES["firefox_places_history"]),
            "macos_safari_quarantine_downloads": bool(
                BROWSER_NATIVE_CAPABILITIES["macos_safari_quarantine_downloads"]
            ),
            "bounded_unified_visit_download_timeline": bool(
                BROWSER_NATIVE_CAPABILITIES["bounded_unified_visit_download_timeline"]
            ),
            "safari_windows_profile_support": bool(BROWSER_NATIVE_CAPABILITIES["safari_windows_profile_support"]),
            "cross_browser_deleted_session_recovery": bool(
                BROWSER_NATIVE_CAPABILITIES["cross_browser_deleted_session_recovery"]
            ),
        },
        "citation_refs": [
            {
                "kind": "browser-history-download-citation-manifest",
                "manifest_sha256": str(citation_manifest.get("manifest_sha256") or ""),
                "citation_row_count": int(citation_manifest.get("citation_row_count") or 0),
                "row_locator_count": int(citation_manifest.get("row_locator_count") or 0),
            },
            {
                "kind": "browser-unified-timeline-preview",
                "timeline_row_hashes": list(citation_manifest.get("timeline_row_hashes") or [])[:25],
            },
        ],
        "reportability": {
            "allowed_use": "browser-history-download-timeline-triage-pivot",
            "decision": "do-not-report-browser-timeline-as-complete-cross-browser-history",
            "commercial_grade_ready": False,
            "blockers": list(BROWSER_REPORT_GRADE_BLOCKERS),
        },
        "required_before_commercial_grade": [
            "validate browser-version timestamp and transition semantics against known-answer profiles",
            "attach trusted Hindsight/BrowserHistoryView/Velociraptor or native browser query diff",
            "validate deleted history/session/cache recovery or explicitly scope it out",
            "prove Safari/macOS parity separately; Windows Safari support is not claimed here",
            "correlate downloads with filesystem hashes, Zone.Identifier, MFT/USN, and cloud/app exports before final chronology claims",
        ],
    }
    manifest["manifest_sha256"] = stable_json_sha256(manifest)
    return manifest


def browser_row_citation(
    *,
    browser: str,
    profile: str,
    user: str,
    source_path: Path,
    source_hashes: Mapping[str, object],
    row: Mapping[str, object],
    row_type: str,
    source_index: int,
    default_source_table: str,
    timestamp: str,
    url: str,
    target_path: str = "",
    resolve_path: Callable[[str], str] = _resolved_browser_path,
) -> dict[str, object]:
    source_table = str(row.get("source_table") or default_source_table)
    source_row_id = row.get("source_row_id")
    row_source_path = Path(str(row.get("source_path") or source_path))
    row_source_hashes = row.get("source_hashes") if isinstance(row.get("source_hashes"), Mapping) else source_hashes
    locator = {
        "viewer": "sqlite",
        "source_table": source_table,
        "source_index": source_index,
        "source_row_id": source_row_id,
        "source_path": resolve_path(str(row_source_path)),
    }
    snapshot = sqlite_snapshot_reference(row.get("sqlite_snapshot"))
    citation_payload = {
        "row_type": row_type,
        "browser": browser,
        "profile": profile,
        "user": user,
        "timestamp": timestamp,
        "url": url,
        "target_path": target_path,
        "source_table": source_table,
        "source_index": source_index,
        "source_row_id": source_row_id,
        "source_database": str(row.get("source_database") or row_source_path.name),
        "source_sha256": row_source_hashes.get("sha256") or "",
        "source_snapshot_id": snapshot.get("snapshot_id", ""),
        "source_snapshot_files": snapshot.get("files", []),
    }
    return {
        **citation_payload,
        "row_hash": stable_json_sha256(citation_payload),
        "source_viewer_locator": locator,
        "review_citation": (
            f"{browser}/{profile}/{row_type}"
            f"[{source_table}:{source_row_id if source_row_id is not None else source_index}]"
        ),
        "validation_status": "source-row-citation-candidate",
    }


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
                **({"visit_id": row["visit_id"]} if row.get("visit_id") is not None else {}),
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
