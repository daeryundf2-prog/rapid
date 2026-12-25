"""Windows.edb and Windows.db database inventory records."""

from __future__ import annotations

import struct
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import file_hashes, mapping_field
from ..common import build_forensic_review, isoformat_from_timestamp
from ..ese import build_ese_page_map, build_ese_string_pivots, probe_ese_database
from ..ese_native import EseDatabase
from ..system import sqlite_schema_inventory, windows_user_profile_attribution
from .citation import windows_edb_report_citation_manifest
from .constants import (
    PARSER_VERSION,
    PROVIDER_NAME,
    SUSPICIOUS_TERMS,
    WINDOWS_SEARCH_CAPABILITIES,
    WINDOWS_SEARCH_DB_BLOCKERS,
    WINDOWS_SEARCH_EDB_BLOCKERS,
    WINDOWS_SEARCH_TABLE_MARKERS,
)
from .review import (
    finalize_windows_search_details,
    search_index_report_grade_assessment,
    search_index_validation_matrix,
    windows_search_analyst_review_profile,
)
from .row_candidates import (
    build_search_content_candidates,
    build_search_row_candidates,
    detect_search_table_families,
)


def probe_edb_native_catalog(path: Path, *, max_bytes: int = 256 * 1024 * 1024) -> dict[str, object]:
    """Bounded native ESE catalog/table probe for Windows.edb."""
    profile: dict[str, object] = {
        "native_ese_decode_attempted": False,
        "catalog_decoded": False,
        "tables": [],
        "limitations": [],
        "errors": [],
    }
    try:
        file_size = path.stat().st_size
        with path.open("rb") as handle:
            blob = handle.read(min(file_size, max_bytes))
    except OSError as exc:
        profile["errors"] = [f"read-error:{exc}"]
        return profile
    profile["native_ese_decode_attempted"] = True
    profile["file_size"] = file_size
    profile["read_bytes"] = len(blob)
    profile["read_truncated"] = file_size > len(blob)
    try:
        database = EseDatabase(blob)
    except (IndexError, struct.error, ValueError) as exc:
        profile["errors"] = [f"ese-decode-error:{exc}"]
        return profile
    profile["limitations"] = list(database.limitations)
    profile["errors"] = list(database.errors)
    catalog_failures = [failure for failure in database.record_failures if failure.get("scope") == "catalog"]
    profile["catalog_record_failure_count"] = len(catalog_failures)
    profile["catalog_anomaly_count"] = len(database.catalog_anomalies)
    profile["catalog_incomplete_tables"] = [table.name for table in database.tables if table.catalog_incomplete]
    profile["catalog_unreadable_pages"] = sorted({number for number, _reason in database.page_failures} - database.damaged_pages)
    profile["catalog_damaged_pages"] = sorted(database.damaged_pages)
    profile["catalog_unchecked_pages"] = sorted(database.unchecked_pages)
    profile["table_count"] = len(database.tables)
    if not database.tables:
        return profile
    # A lost, out-of-order or orphaned catalog record may hide or misplace a
    # table or a column: the catalog is then listed (tables marked) but never
    # reported as decoded.
    incomplete = (
        catalog_failures
        or database.catalog_anomalies
        or profile["catalog_incomplete_tables"]
        or profile["catalog_unreadable_pages"]
        or profile["catalog_damaged_pages"]
        or database.suspect_pages
    )
    profile["catalog_status"] = "incomplete" if incomplete else "complete"
    profile["catalog_decoded"] = profile["catalog_status"] == "complete"
    profile["tables"] = [
        {
            "name": table.name,
            "columns": [column.name for column in table.columns],
            "catalog_incomplete": bool(table.catalog_incomplete),
        }
        for table in database.tables[:64]
    ]
    return profile


def state_decoded_rows(details: dict[str, object]) -> None:
    """The item rows of a ``Windows.edb`` were decoded: replace what its inventory record said before they were read."""
    decoded = dict.fromkeys(
        ("row_level_decoding_available", "timestamps_decoded_from_native_rows", "deleted_state_decoded_from_native_rows"), True
    )
    checks = {**mapping_field(details, "validation_checks"), **decoded}
    matrix = search_index_validation_matrix(checks)
    details.update(
        validation_checks=checks,
        search_index_validation_matrix=matrix,
        search_index_report_grade_assessment=search_index_report_grade_assessment(
            matrix, validation_required=True, extra_blockers=WINDOWS_SEARCH_EDB_BLOCKERS
        ),
        native_validation={
            **mapping_field(details, "native_validation"),
            **decoded,
            "bounded_string_scan_only": False,
            "path_url_content_candidates_only": False,
            "row_candidate_decode_status": "item-rows-decoded",
        },
    )


def build_edb_inventory_record(path: Path) -> ArtifactRecord:
    stat_result = path.stat()
    source_path = str(path.resolve())
    source_hashes = file_hashes(path)
    ese_header = probe_ese_database(path)
    native_catalog = probe_edb_native_catalog(path)
    pivots = build_ese_string_pivots(path)
    page_map = build_ese_page_map(path, table_markers=WINDOWS_SEARCH_TABLE_MARKERS)
    content_candidates = build_search_content_candidates(pivots)
    table_families = detect_search_table_families(pivots)
    row_candidates = build_search_row_candidates({**pivots, "content_candidates": content_candidates, "ese_page_map": page_map})
    coverage_status = "ese-header-string-scan" if ese_header.get("header_readable") else "detected"
    validation_checks = {
        "ese_header_readable": bool(ese_header.get("header_readable")),
        "ese_signature_valid": bool(ese_header.get("signature_valid")),
        "has_path_pivots": bool(pivots.get("path_candidates")),
        "has_url_pivots": bool(pivots.get("url_candidates")),
        "has_content_candidates": bool(content_candidates),
        "has_table_family_candidates": bool(table_families),
        "has_native_row_candidates": bool(row_candidates),
        "ese_page_map_built": bool(page_map.get("page_map_available")),
        "page_level_marker_correlation_available": bool(page_map.get("candidate_page_count")),
        "ese_catalog_decoded": bool(native_catalog.get("catalog_decoded")),
        # WHY: evidence claim: a decoded catalog lists tables, not rows; ``state_decoded_rows`` follows the reading of the rows.
        "row_level_decoding_available": False,
        "timestamps_decoded_from_native_rows": False,
        "deleted_state_decoded_from_native_rows": False,
        "requires_windows_search_parser": True,
    }
    validation_matrix = search_index_validation_matrix(validation_checks)
    report_grade = search_index_report_grade_assessment(
        validation_matrix,
        validation_required=True,
        extra_blockers=WINDOWS_SEARCH_EDB_BLOCKERS,
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="windows-search-edb-file",
        path=source_path,
        supported=False,
        details=finalize_windows_search_details(
            "windows-search-edb-file",
            {
            "parser": "windows-search-edb-inventory",
            "parser_version": PARSER_VERSION,
            "coverage_status": coverage_status,
            "reportability": "inventory-only",
            "source_path": source_path,
            "source_format": "ese-edb",
            "source_hashes": source_hashes,
            "size": stat_result.st_size,
            "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
            "ese_header": ese_header,
            "ese_native_catalog": native_catalog,
            "parser_confidence": 0.65 if ese_header.get("signature_valid") else 0.35,
            "evidence_strength": "search-index-database-presence",
            **pivots,
            "ese_page_map": page_map,
            "edb_analysis_method": {
                "method_id": page_map.get("method_id", "ese-page-map-string-correlation-v1"),
                "status": page_map.get("analysis_status", "not-built"),
                "stages": [
                    "ESE header probe",
                    "bounded page map scan",
                    "page-local Windows Search table marker correlation",
                    "page-local path/URL/content/risk string grouping",
                    "external parser diff validation before report-grade use",
                ],
                "commercial_position": "triage-grade-page-correlation-not-full-native-row-decode",
                "why_new": "Analyst review can now jump from a candidate hit to the ESE page offset/hash that contained the supporting strings, instead of relying only on a global bounded string list.",
            },
            "content_candidates": content_candidates,
            "native_candidate_metadata": {
                "path_candidate_count": len(pivots.get("path_candidates") or []),
                "url_candidate_count": len(pivots.get("url_candidates") or []),
                "content_candidate_count": len(content_candidates),
                "table_candidate_families": table_families,
                "table_candidate_count": len(table_families),
                "row_candidate_count": len(row_candidates),
                "page_count_total": int(page_map.get("page_count_total") or 0),
                "page_count_scanned": int(page_map.get("page_count_scanned") or 0),
                "page_candidate_count": int(page_map.get("candidate_page_count") or 0),
                "page_marker_family_counts": list(page_map.get("page_marker_family_counts") or []),
                "string_scan_bytes": int(pivots.get("string_scan_bytes") or 0),
            },
            "native_validation": {
                "header_signature_valid": bool(ese_header.get("signature_valid")),
                "page_size_detected": int(ese_header.get("page_size") or 0),
                "page_map_built": bool(page_map.get("page_map_available")),
                "page_map_method": page_map.get("method_id", "ese-page-map-string-correlation-v1"),
                "page_level_marker_correlation_available": bool(page_map.get("candidate_page_count")),
                "bounded_string_scan_only": True,
                "ese_catalog_decoded": bool(native_catalog.get("catalog_decoded")),
                "row_level_decoding_available": False,
                "row_candidate_decode_status": "correlated-native-string-candidates-only",
                "path_url_content_candidates_only": True,
                "timestamps_decoded_from_native_rows": False,
                "deleted_state_decoded_from_native_rows": False,
            },
            "windows_edb_report_citation_manifest": windows_edb_report_citation_manifest(
                source_path=source_path,
                source_hashes=source_hashes,
                artifact_type="windows-search-edb-file",
                artifact_scope="database",
                source_format="ese-edb",
                source_index=0,
                item_path="",
                url="",
                content_snippet="",
                table_family="windows-search-edb",
                timestamp="",
                deleted_state="not-decoded",
                page_locator={
                    "page_count_scanned": int(page_map.get("page_count_scanned") or 0),
                    "candidate_page_count": int(page_map.get("candidate_page_count") or 0),
                    "page_size": int(ese_header.get("page_size") or 0),
                },
                row_cluster_evidence={
                    "path_candidate_count": len(pivots.get("path_candidates") or []),
                    "url_candidate_count": len(pivots.get("url_candidates") or []),
                    "content_candidate_count": len(content_candidates),
                    "table_family_candidates": table_families,
                    "row_candidate_count": len(row_candidates),
                },
                report_grade=report_grade,
            ),
            "validation_required": True,
            "validation_checks": validation_checks,
            "core_accuracy_gates": [],
            "search_index_validation_matrix": validation_matrix,
            "search_index_report_grade_assessment": report_grade,
            "search_index_native_capabilities": WINDOWS_SEARCH_CAPABILITIES,
            "windows_search_analyst_review_profile": windows_search_analyst_review_profile(
                artifact_type="windows-search-edb-file",
                source_format="ese-edb",
                validation_checks=validation_checks,
                report_grade=report_grade,
                risk_flags=[
                    f"ese-string:{value}"
                    for value in SUSPICIOUS_TERMS
                    if any(value in str(candidate).lower() for candidate in pivots.get("suspicious_strings") or [])
                ],
                evidence_fields={
                    "path_candidate_count": len(pivots.get("path_candidates") or []),
                    "url_candidate_count": len(pivots.get("url_candidates") or []),
                    "content_candidate_count": len(content_candidates),
                    "row_candidate_count": len(row_candidates),
                    "page_count_scanned": int(page_map.get("page_count_scanned") or 0),
                },
            ),
            "commercial_uplift_evidence": {},
            "forensic_review": build_forensic_review(
                gap_id="#11",
                artifact_goal="Windows.edb native ESE search-index evidence",
                primary_evidence=[
                    f"paths={len(pivots.get('path_candidates') or [])}",
                    f"urls={len(pivots.get('url_candidates') or [])}",
                    f"rows={len(row_candidates)}",
                    f"tables={len(table_families)}",
                    f"pages={int(page_map.get('candidate_page_count') or 0)}",
                ],
                validation_required=True,
                report_grade_assessment=report_grade,
                commercial_grade_ready=False,
                caveats=["Page-level ESE correlation is available, but native ESE rows and deleted state are not fully decoded."],
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": report_grade["blockers"],
            "recommended_parsers": ["WinSearchDBAnalyzer", "ESEDatabaseView", "libesedb/esedbexport"],
            "note": "Windows.edb is inventoried directly with bounded ESE header/string/page-map/table candidate pivots; page candidates preserve offset/hash context for review, but export CSV/JSON rows with a trusted ESE/Search parser for full table, timestamp, and deleted-state decoding.",
            },
        ),
    )


def build_windows_db_inventory_record(path: Path, *, root: Path | None = None) -> ArtifactRecord:
    stat_result = path.stat()
    source_path = str(path.resolve())
    schema_inventory = sqlite_schema_inventory(path)
    profile_attribution = windows_user_profile_attribution(path, root=root)
    opened = bool(schema_inventory.get("opened_readonly"))
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="windows-search-db",
        path=source_path,
        supported=opened,
        details={
            "parser": "windows-search-index-import",
            "parser_version": PARSER_VERSION,
            "coverage_status": "sqlite-schema-inventory" if opened else "database-file-inventory",
            "reportability": "triage",
            "source_path": source_path,
            "source_format": "windows-search-sqlite-db",
            "source_hashes": file_hashes(path),
            "size": stat_result.st_size,
            "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
            "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
            "profile_attribution": profile_attribution,
            "sqlite_schema_inventory": schema_inventory,
            "table_count": schema_inventory.get("table_count", 0),
            "total_row_count": schema_inventory.get("total_row_count", 0),
            "windows_search_capabilities": dict(WINDOWS_SEARCH_CAPABILITIES),
            "parser_confidence": "medium" if opened else "low",
            "validation_required": True,
            "validation_guidance": (
                "Windows.db (Windows 11 SQLite search index) inventoried via schema and bounded row samples. "
                "Property-store semantics, table-to-field mapping, and a trusted-tool diff are required before "
                "report-grade Windows Search conclusions."
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": list(WINDOWS_SEARCH_DB_BLOCKERS),
        },
    )
