"""Report citation manifest and trusted-diff contract for Windows.edb rows."""

from __future__ import annotations

from collections.abc import Mapping

from ..._shared import stable_json_sha256_lossy
from .constants import (
    PARSER_VERSION,
    QC_PREP_WINDOWS_EDB_ITEM,
    WINDOWS_EDB_TRUSTED_DIFF_COMPARE_FIELDS,
    WINDOWS_EDB_TRUSTED_DIFF_REQUIRED_FIELDS,
    WINDOWS_SEARCH_CAPABILITIES,
    WINDOWS_SEARCH_TRUSTED_TOOLS,
)
from .values import filename_from_path, normalize_windows_search_path


def windows_edb_semantics_warning(artifact_scope: str) -> str:
    if artifact_scope == "source-tool-export":
        return "Source-tool export fields are accepted as imported rows; validate the exporter version and original Windows.edb hash before report-grade use."
    if artifact_scope == "database":
        return "Native Windows.edb inventory proves source database/header/page-string context, not decoded Search row values."
    if artifact_scope == "string-pivot":
        return "String pivot is a bounded ESE string hit and must not be treated as a decoded Windows Search row."
    if artifact_scope == "page-candidate":
        return "Page candidate groups strings by ESE page offset/hash; row ownership, timestamp, and deleted state remain unverified."
    if artifact_scope == "table-candidate":
        return "Table candidate is inferred from marker strings, not from decoded ESE catalog metadata."
    if artifact_scope == "row-candidate":
        return "Row candidate is one path, URL or content string; the other strings of its page, native ESE row ownership, timestamp, and deleted state are not decoded."
    return "Windows.edb evidence is validation-gated until native ESE row decoding or trusted parser diff evidence is attached."


def windows_edb_trusted_diff_contract(artifact_scope: str) -> dict[str, object]:
    return {
        "contract_version": "windows-edb-trusted-diff-contract-v1",
        "artifact_family": "windows-edb",
        "artifact_scope": artifact_scope,
        "required_fields": WINDOWS_EDB_TRUSTED_DIFF_REQUIRED_FIELDS,
        "compare_fields": WINDOWS_EDB_TRUSTED_DIFF_COMPARE_FIELDS,
        "recognized_reference_tools": sorted(WINDOWS_SEARCH_TRUSTED_TOOLS),
        "native_row_semantics_must_be_verified": artifact_scope != "source-tool-export",
        "report_grade_requires_status": "pass",
        "blocker_when_missing": "windows-edb-trusted-parser-diff-required",
    }


def windows_edb_citation_refs(
    row_identity: Mapping[str, object],
    *,
    source_path: str,
    source_sha256: str,
    content_present: bool,
    row_cluster_evidence: Mapping[str, object],
) -> list[dict[str, object]]:
    """Source, field, table-state, timestamp, page and row-cluster references of one row."""
    artifact_scope = row_identity["artifact_scope"]
    page_locator = row_identity["page_locator"]
    citation_refs: list[dict[str, object]] = [
        {
            "kind": "windows-edb-source",
            "ref_id": "windows-edb-source",
            "source_path": source_path,
            "source_sha256": source_sha256,
            "source_format": row_identity["source_format"],
            "source_viewer_locator": {
                "viewer": "table-row" if artifact_scope == "source-tool-export" else "source-hex",
                "source_index": row_identity["source_index"],
                "page_offset": page_locator.get("page_offset", ""),
            },
        },
        {
            "kind": "windows-edb-path-url-content",
            "ref_id": "windows-edb-path-url-content",
            "normalized_path_sha256": stable_json_sha256_lossy(row_identity["normalized_path"]),
            "url": row_identity["url"],
            "content_hash": row_identity["content_hash"],
            "field_status": {
                "path_present": bool(row_identity["item_path"]),
                "url_present": bool(row_identity["url"]),
                "content_present": content_present,
            },
        },
        {
            "kind": "windows-edb-table-state",
            "ref_id": "windows-edb-table-state",
            "table_family": row_identity["table_family"],
            "deleted_state": row_identity["deleted_state"],
            "deleted_state_semantics": row_identity["deleted_state_semantics"],
            "native_row_decoded": False,
        },
    ]
    if row_identity["timestamp"]:
        citation_refs.append(
            {
                "kind": "windows-edb-timestamp",
                "ref_id": "windows-edb-timestamp",
                "timestamp": row_identity["timestamp"],
                "timestamp_semantics": row_identity["timestamp_semantics"],
            }
        )
    if page_locator:
        citation_refs.append(
            {
                "kind": "windows-edb-page-locator",
                "ref_id": "windows-edb-page-locator",
                "page_index": page_locator.get("page_index", ""),
                "page_offset": page_locator.get("page_offset", ""),
                "page_size": page_locator.get("page_size", ""),
                "page_sha256": page_locator.get("page_sha256", ""),
                "source_viewer_locator": {
                    "viewer": "source-hex",
                    "source_offset": page_locator.get("page_offset", 0) or 0,
                    "length": page_locator.get("page_size", 0) or 0,
                },
            }
        )
    if row_cluster_evidence:
        citation_refs.append(
            {
                "kind": "windows-edb-row-cluster",
                "ref_id": "windows-edb-row-cluster",
                "field_presence_profile": dict(row_cluster_evidence.get("field_presence_profile") or {}),
                "page_table_marker_hits": dict(row_cluster_evidence.get("page_table_marker_hits") or {}),
                "candidate_basis": row_cluster_evidence.get("candidate_basis", ""),
                "summary": {
                    key: value
                    for key, value in row_cluster_evidence.items()
                    if key not in {"field_presence_profile", "page_table_marker_hits"}
                },
            }
        )
    return citation_refs


def windows_edb_report_citation_manifest(
    *,
    source_path: str,
    source_hashes: Mapping[str, str],
    artifact_type: str,
    artifact_scope: str,
    source_format: str,
    source_index: int,
    item_path: str,
    url: str,
    content_snippet: str,
    table_family: str,
    timestamp: str,
    deleted_state: str,
    page_locator: Mapping[str, object],
    row_cluster_evidence: Mapping[str, object],
    report_grade: Mapping[str, object],
) -> dict[str, object]:
    normalized_path = normalize_windows_search_path(item_path)
    field_presence_profile = dict(row_cluster_evidence.get("field_presence_profile") or {})
    page_table_marker_hits = dict(
        row_cluster_evidence.get("page_table_marker_hits")
        or row_cluster_evidence.get("table_marker_hits")
        or {}
    )
    semantics_warning = windows_edb_semantics_warning(artifact_scope)
    row_identity = {
        "artifact_scope": artifact_scope,
        "source_format": source_format,
        "source_index": source_index,
        "table_family": table_family,
        "item_path": item_path,
        "normalized_path": normalized_path,
        "file_name": filename_from_path(item_path),
        "url": url,
        "content_hash": stable_json_sha256_lossy(content_snippet) if content_snippet else "",
        "timestamp": timestamp,
        "timestamp_semantics": "source-tool-export-timestamp" if artifact_scope == "source-tool-export" else "not-decoded-native-edb",
        "deleted_state": deleted_state,
        "deleted_state_semantics": "candidate-marker-not-row-decoded"
        if deleted_state == "candidate-marker-present"
        else "not-decoded-or-not-provided",
        "page_locator": dict(page_locator),
        "field_presence_profile": field_presence_profile,
        "page_table_marker_hits": page_table_marker_hits,
        "edb_semantics_warning": semantics_warning,
    }
    source_sha256 = source_hashes.get("sha256", "")
    citation_refs = windows_edb_citation_refs(
        row_identity,
        source_path=source_path,
        source_sha256=source_sha256,
        content_present=bool(content_snippet),
        row_cluster_evidence=row_cluster_evidence,
    )
    manifest: dict[str, object] = {
        "manifest_version": "windows-edb-report-citation-manifest-v1",
        "parser_version": PARSER_VERSION,
        "qc_prep_item_number": QC_PREP_WINDOWS_EDB_ITEM,
        "qc_prep_item_goal": "Deepen Windows.edb ESE table, property, content, and deleted-state decoding.",
        "artifact_type": artifact_type,
        "qc_prep_contract": {
            "implemented": [
                "source-tool Windows Search export import",
                "native Windows.edb ESE header and page-map triage",
                "page-local path, URL, content, and table-marker candidates",
                "deleted/index-state candidate marker disclosure",
                "trusted Windows.edb parser diff helper",
            ],
            "usable_outputs": [
                "windows-search-index-entry",
                "windows-search-edb-file",
                "windows-search-edb-pivot",
                "windows-search-edb-page-candidate",
                "windows-search-edb-table-candidate",
                "windows-search-edb-row-candidate",
            ],
            "validated_by_current_tests": [
                "ESE signature/page-map fixture",
                "path/URL/content candidate correlation",
                "trusted WinSearchDBAnalyzer/libesedb-style diff pass",
                "deleted-state mismatch blocking",
            ],
            "not_report_grade_until": [
                "native ESE catalog/table/property decoder is implemented",
                "native row-level timestamp/content/deleted-state semantics are decoded",
                "long-value/space-tree deleted content handling is validated",
                "trusted parser diffs are attached for the case evidence",
            ],
        },
        "source": {
            "path": source_path,
            "sha256": source_sha256,
            "format": source_format,
        },
        "row_identity": row_identity,
        "row_identity_hash": stable_json_sha256_lossy(row_identity),
        "citation_refs": citation_refs,
        "citation_ref_count": len(citation_refs),
        "trusted_diff_contract": windows_edb_trusted_diff_contract(artifact_scope),
        "validation_summary": {
            "report_grade_status": str(report_grade.get("status") or ""),
            "commercial_gap_ids": list(report_grade.get("commercial_gap_ids") or ["#11"]),
            "native_ese_catalog_decode_available": bool(WINDOWS_SEARCH_CAPABILITIES["native_ese_catalog_decode"]),
            "native_row_level_decode_available": bool(WINDOWS_SEARCH_CAPABILITIES["native_row_level_decode"]),
            "native_deleted_state_decode_available": bool(WINDOWS_SEARCH_CAPABILITIES["native_deleted_state_decode"]),
            "trusted_windows_search_parser_diff_required": artifact_scope != "source-tool-export",
        },
        "reportability": {
            "allowed_use": "search-index-triage-pivot",
            "standalone_decoded_row_fact": False,
            "ready_for_court_report": bool(report_grade.get("report_grade_ready")),
            "validation_required": not bool(report_grade.get("report_grade_ready")),
            "semantics_warning": semantics_warning,
            "blockers": sorted(
                set(str(item) for item in report_grade.get("blockers") or [])
                | {"windows-edb-native-row-decoder-validation-required", "windows-edb-deleted-state-trusted-tool-diff-required"}
            ),
        },
    }
    manifest["manifest_sha256"] = stable_json_sha256_lossy(manifest)
    return manifest
