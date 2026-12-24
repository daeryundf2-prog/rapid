"""WebCacheV01 ESE file records and rows."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path
from urllib.parse import urlparse

from ....core.models import ArtifactRecord
from ..._walk import sorted_evidence_files
from ..browser_webcache import WEBCACHE_PARSER, MappedRow, decode_webcache
from ..common import isoformat_from_timestamp
from ..ese import build_ese_page_map, build_ese_string_pivots, probe_ese_database
from .constants import (
    PARSER_VERSION,
    PROVIDER_NAME,
    WEBCACHE_NAMES,
    WEBCACHE_TABLE_MARKERS,
)
from .row_records import (
    BrowserRowContext,
    browser_parse_error_record,
    browser_row_record,
)
from .urls import search_term
from .values import (
    browser_unique_preserve_order,
    evidence_user_name,
    safe_browser_file_hashes,
    windows_browser_user_profile,
)


def collect_webcachev01_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted_evidence_files(root):
        if path.name.lower() not in WEBCACHE_NAMES:
            continue
        stat_result = path.stat()
        ese_probe = probe_ese_database(path)
        string_pivots = build_ese_string_pivots(path, max_strings=180)
        page_map = build_ese_page_map(
            path,
            table_markers=WEBCACHE_TABLE_MARKERS,
            max_pages=512,
            max_strings_per_page=24,
        )
        review_profile = webcachev01_review_profile(string_pivots, page_map)
        profile = windows_browser_user_profile(path, root=root)
        decoded = decode_webcache(path)
        decode_summary = decoded.summary()
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="webcachev01-ese-file",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "windows-webcachev01-ese",
                "parser_version": PARSER_VERSION,
                "source_path": str(path.resolve()),
                "source_format": "ese-webcachev01",
                "source_hashes": safe_browser_file_hashes(path),
                "source_profile": profile,
                "size": stat_result.st_size,
                "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp_source": "webcache_file_modified_at",
                "ese_header": ese_probe,
                "ese_string_pivots": string_pivots,
                "ese_page_map": page_map,
                "webcachev01_review_profile": review_profile,
                "url_candidates": string_pivots.get("url_candidates", []),
                "path_candidates": string_pivots.get("path_candidates", []),
                "domain_candidates": review_profile["domain_candidates"],
                "webcache_family_candidates": review_profile["family_candidates"],
                "coverage_status": "ese-header-string-and-page-map-inventory"
                if page_map.get("page_map_available")
                else "ese-header-and-string-pivot-inventory",
                "reportability": "triage",
                "parser_confidence": "medium" if ese_probe.get("header_readable") else "low",
                "risk_flags": webcachev01_risk_flags(string_pivots, page_map),
                "validation_required": True,
                "validation_guidance": (
                    "WebCacheV01.dat is an ESE database. This row preserves ESE header, bounded strings, page-local "
                    "marker families, URLs, domains, and paths; validate containers/records, timestamps, and deleted "
                    "state with a WebCache ESE decoder before reporting."
                ),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": [
                    "wininet-container-schema-fixture-required",
                    "trusted-webcache-parser-diff-required",
                ]
                if decoded.rows
                else [
                    "webcachev01-ese-catalog-row-decoder-required",
                    "wininet-container-schema-fixture-required",
                    "trusted-webcache-parser-diff-required",
                ],
                "webcache_decode": decode_summary,
            },
        )
        context = BrowserRowContext(
            provider=PROVIDER_NAME,
            user=evidence_user_name(path, root) or str(profile.get("profile_name") or ""),
            browser="ie-edge-legacy",
            profile="WebCacheV01",
        )
        yield from history_row_records(context, path, decoded.rows)
        if decoded.errors or decoded.truncated or decoded.unreadable_pages:
            reason = "webcache-ese-rows-incomplete" if decoded.rows else "webcache-ese-rows-not-decoded"
            record = browser_parse_error_record(context, path, reason=reason)
            record.details.update({"parser": WEBCACHE_PARSER, "webcache_decode": decode_summary})
            yield record


def history_row_records(context: BrowserRowContext, path: Path, rows: Iterable[MappedRow]) -> Iterable[ArtifactRecord]:
    """The rows of an Internet Explorer store, then a search row per result page address among its history rows."""
    searches: dict[str, tuple[tuple[bool, bool, str], str | None, dict[str, object], str, object]] = {}
    for artifact_type, timestamp, timestamp_kind, fields, table, row_id in rows:
        url = str(fields.get("url") or "")
        if artifact_type == "browser-history":
            # WHY: format: the main container has the last visit in UTC; the daily and weekly ones repeat its addresses.
            main = fields["row_kind"] == "webcache-history"
            rank = (not fields.get("record_deleted_flag"), main, str(timestamp or "") if main else "")
            if url not in searches or rank > searches[url][0]:
                searches[url] = rank, timestamp, fields, table, row_id
        yield browser_row_record(
            context,
            artifact_type,
            path,
            timestamp=timestamp,
            timestamp_kind=timestamp_kind,
            fields=fields,
            source_table=table,
            source_row_id=row_id,
        )
    for url, (_rank, timestamp, fields, table, row_id) in searches.items():
        if term := search_term(url):
            yield browser_row_record(
                context,
                "browser-search",
                path,
                timestamp=timestamp,
                timestamp_kind="search-url-last-visited",
                timestamp_basis=str(fields.get("timestamp_timezone") or "UTC"),
                fields={
                    "term": term,
                    "normalized_term": term.lower(),
                    "url": url,
                    "search_engine_host": fields["domain"],
                    "record_deleted_flag": bool(fields.get("record_deleted_flag")),
                },
                source_table=table,
                source_row_id=row_id,
            )


def webcachev01_review_profile(
    string_pivots: Mapping[str, object],
    page_map: Mapping[str, object],
) -> dict[str, object]:
    urls = [str(value) for value in string_pivots.get("url_candidates") or []]
    paths = [str(value) for value in string_pivots.get("path_candidates") or []]
    domains = sorted(
        {
            parsed.netloc.lower()
            for parsed in (urlparse(url) for url in urls)
            if parsed.scheme and parsed.netloc
        }
    )
    page_marker_counts = page_map.get("page_marker_family_counts")
    family_counts = page_marker_counts if isinstance(page_marker_counts, list) else []
    families = [
        str(item.get("value"))
        for item in family_counts
        if isinstance(item, Mapping) and item.get("value")
    ]
    return {
        "profile_version": "webcachev01-review-profile-v1",
        "url_candidate_count": len(urls),
        "domain_candidates": domains[:50],
        "path_candidate_count": len(paths),
        "family_candidates": families[:20],
        "page_map_available": bool(page_map.get("page_map_available")),
        "candidate_page_count": int(page_map.get("candidate_page_count") or 0),
        "page_count_scanned": int(page_map.get("page_count_scanned") or 0),
        "values_are_candidates": True,
        "source_viewer_hint": (
            "Open the WebCacheV01.dat source with the ESE page map, "
            "then validate URLs/domains against a real ESE row decoder."
        ),
        "validation_required": True,
        "validation_guidance": (
            "URL/domain/path/page-family values are bounded ESE pivots. Confirm container table, access time, "
            "cache/cookie/history semantics, and deleted state with WebCache fixtures and a trusted parser before reporting."
        ),
    }


def webcachev01_risk_flags(
    string_pivots: Mapping[str, object],
    page_map: Mapping[str, object],
) -> list[str]:
    flags = ["webcachev01-ese-file", *list(string_pivots.get("risk_flags", []))]
    if string_pivots.get("url_candidates"):
        flags.append("webcache-url-candidate")
    if string_pivots.get("path_candidates"):
        flags.append("webcache-path-candidate")
    if page_map.get("candidate_page_count"):
        flags.append("webcache-page-map-candidate")
    for item in page_map.get("page_marker_family_counts") or []:
        if isinstance(item, Mapping) and item.get("value"):
            flags.append(f"webcache-family:{item['value']}")
    return browser_unique_preserve_order([str(flag) for flag in flags])
