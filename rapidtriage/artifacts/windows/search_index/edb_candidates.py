"""Pivot, page, table and row candidate records from Windows.edb strings."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import file_hashes
from ..common import build_forensic_review
from .citation import windows_edb_report_citation_manifest
from .constants import (
    PARSER_VERSION,
    PROVIDER_NAME,
    WINDOWS_SEARCH_CAPABILITIES,
    WINDOWS_SEARCH_EDB_BLOCKERS,
    WINDOWS_SEARCH_TABLE_MARKERS,
)
from .review import (
    finalize_windows_search_details,
    search_index_report_grade_assessment,
    search_index_validation_matrix,
    windows_search_analyst_review_profile,
    windows_search_commercial_uplift_evidence,
    windows_search_core_accuracy_gates,
)
from .row_candidates import (
    build_search_row_candidates,
    detect_search_table_families,
    page_candidate_confidence,
)
from .values import extension_from_name, filename_from_path, first_url


def build_edb_pivot_records(path: Path, inventory_details: Mapping[str, object]) -> list[ArtifactRecord]:
    source_hashes = file_hashes(path)
    candidates: list[tuple[str, str]] = []
    for value in inventory_details.get("path_candidates") or []:
        candidates.append(("path", str(value)))
    for value in inventory_details.get("url_candidates") or []:
        candidates.append(("url", str(value)))
    for value in inventory_details.get("content_candidates") or []:
        candidates.append(("content", str(value)))
    for value in inventory_details.get("suspicious_strings") or []:
        candidates.append(("string", str(value)))

    records: list[ArtifactRecord] = []
    seen: set[tuple[str, str]] = set()
    for index, (candidate_kind, candidate_value) in enumerate(candidates):
        key = (candidate_kind, candidate_value)
        if key in seen:
            continue
        seen.add(key)
        item_path = candidate_value if candidate_kind == "path" else ""
        url = candidate_value if candidate_kind == "url" else first_url(candidate_value)
        file_name = filename_from_path(item_path) if item_path else ""
        risk_flags = []
        if url:
            risk_flags.append("search-index-url-pivot")
        if candidate_kind == "content":
            risk_flags.append("search-index-content-pivot")
        if any(term in candidate_value.lower() for term in ("powershell", "cmd.exe", "rundll32", "regsvr32", "wmic", "certutil")):
            risk_flags.append("search-index-suspicious-text-pivot")
        validation_checks = {
            "candidate_kind": candidate_kind,
            "has_candidate_value": bool(candidate_value),
            "has_path_or_url": bool(item_path or url),
            "row_level_decoding_available": False,
            "requires_windows_search_parser": True,
        }
        report_grade = search_index_report_grade_assessment(
            search_index_validation_matrix(validation_checks),
            validation_required=True,
            extra_blockers=WINDOWS_SEARCH_EDB_BLOCKERS,
        )
        records.append(
            ArtifactRecord(
                provider=PROVIDER_NAME,
                artifact_type="windows-search-edb-pivot",
                path=str(path.resolve()),
                supported=True,
                details=finalize_windows_search_details(
                    "windows-search-edb-pivot",
                    {
                    "parser": "windows-search-edb-string-pivot",
                    "parser_version": PARSER_VERSION,
                    "coverage_status": "native-ese-string-pivot",
                    "reportability": "triage",
                    "source_path": str(path.resolve()),
                    "source_format": "ese-edb",
                    "source_hashes": source_hashes,
                    "source_index": index,
                    "candidate_kind": candidate_kind,
                    "candidate_value": candidate_value,
                    "item_path": item_path,
                    "file_name": file_name,
                    "extension": extension_from_name(file_name or item_path),
                    "url": url,
                    "title": "",
                    "content_snippet": candidate_value[:1000],
                    "windows_edb_report_citation_manifest": windows_edb_report_citation_manifest(
                        source_path=str(path.resolve()),
                        source_hashes=source_hashes,
                        artifact_type="windows-search-edb-pivot",
                        artifact_scope="string-pivot",
                        source_format="ese-edb",
                        source_index=index,
                        item_path=item_path,
                        url=url,
                        content_snippet=candidate_value[:1000],
                        table_family="unknown",
                        timestamp="",
                        deleted_state="not-decoded",
                        page_locator={},
                        row_cluster_evidence={"candidate_kind": candidate_kind, "candidate_value": candidate_value},
                        report_grade=report_grade,
                    ),
                    "parser_confidence": 0.4,
                    "evidence_strength": "search-index-string-pivot",
                    "validation_required": True,
                    "validation_guidance": "Windows.edb native string pivots identify indexed paths/URLs/text present in the database; validate full table fields and timestamps with a dedicated Windows Search EDB parser.",
                    "validation_checks": validation_checks,
                    "core_accuracy_gates": windows_search_core_accuracy_gates(
                        "windows-search-edb-pivot",
                        {
                            "source_path": str(path.resolve()),
                            "source_hashes": source_hashes,
                            "source_index": index,
                            "candidate_kind": candidate_kind,
                            "candidate_value": candidate_value,
                            "item_path": item_path,
                            "url": url,
                            "content_snippet": candidate_value[:1000],
                            "validation_checks": validation_checks,
                        },
                    ),
                    "search_index_validation_matrix": search_index_validation_matrix(validation_checks),
                    "search_index_report_grade_assessment": report_grade,
                    "search_index_native_capabilities": WINDOWS_SEARCH_CAPABILITIES,
                    "windows_search_analyst_review_profile": windows_search_analyst_review_profile(
                        artifact_type="windows-search-edb-pivot",
                        source_format="ese-edb",
                        validation_checks=validation_checks,
                        report_grade=report_grade,
                        risk_flags=risk_flags,
                        evidence_fields={
                            "item_path": item_path,
                            "url": url,
                            "content_snippet": candidate_value[:1000],
                            "candidate_value": candidate_value[:1000],
                        },
                    ),
                    "commercial_uplift_evidence": windows_search_commercial_uplift_evidence(
                        {
                            "source_path": str(path.resolve()),
                            "source_hashes": source_hashes,
                            "source_index": index,
                            "artifact_type": "windows-search-edb-pivot",
                            "search_index_validation_matrix": search_index_validation_matrix(validation_checks),
                            "search_index_report_grade_assessment": report_grade,
                        }
                    ),
                    "forensic_review": build_forensic_review(
                        gap_id="#11",
                        artifact_goal="Windows.edb native string pivot",
                        primary_evidence=[
                            f"path={item_path}" if item_path else "",
                            f"url={url}" if url else "",
                            f"file={file_name}" if file_name else "",
                        ],
                        validation_required=True,
                        report_grade_assessment=report_grade,
                        commercial_grade_ready=False,
                        caveats=["Row candidate is correlated from strings, not a decoded ESE table row."],
                    ),
                    "commercial_grade_ready": False,
                    "commercial_grade_blockers": report_grade["blockers"],
                    "risk_flags": sorted(set(risk_flags)),
                    "risk_score": min(100, len(set(risk_flags)) * 20),
                    "raw_preview": candidate_value[:2000],
                    },
                ),
            )
        )
    return records


def build_edb_page_candidate_records(path: Path, inventory_details: Mapping[str, object]) -> list[ArtifactRecord]:
    page_map = dict(inventory_details.get("ese_page_map") or {})
    page_samples = [sample for sample in page_map.get("page_samples") or [] if isinstance(sample, Mapping)]
    if not page_samples:
        return []

    source_hashes = file_hashes(path)
    records: list[ArtifactRecord] = []
    for index, sample in enumerate(page_samples):
        path_candidates = [str(value) for value in sample.get("path_candidates") or [] if str(value)]
        url_candidates = [str(value) for value in sample.get("url_candidates") or [] if str(value)]
        content_candidates = [str(value) for value in sample.get("content_candidates") or [] if str(value)]
        table_marker_hits = {
            str(family): [str(marker) for marker in markers]
            for family, markers in dict(sample.get("table_marker_hits") or {}).items()
        }
        validation_checks = {
            "ese_signature_valid": bool(dict(inventory_details.get("ese_header") or {}).get("signature_valid")),
            "ese_page_map_built": True,
            "page_level_marker_correlation_available": bool(table_marker_hits),
            "has_path_or_url": bool(path_candidates or url_candidates),
            "has_content_snippet": bool(content_candidates),
            "ese_catalog_decoded": False,
            "row_level_decoding_available": False,
            "timestamps_decoded_from_native_rows": False,
            "deleted_state_decoded_from_native_rows": False,
            "requires_windows_search_parser": True,
        }
        report_grade = search_index_report_grade_assessment(
            search_index_validation_matrix(validation_checks),
            validation_required=True,
            extra_blockers=WINDOWS_SEARCH_EDB_BLOCKERS,
        )
        risk_flags = list(sample.get("risk_flags") or [])
        if table_marker_hits:
            risk_flags.extend(f"windows-search-page-table:{family}" for family in table_marker_hits)
        if url_candidates:
            risk_flags.append("search-index-page-url-candidate")
        if path_candidates:
            risk_flags.append("search-index-page-path-candidate")
        records.append(
            ArtifactRecord(
                provider=PROVIDER_NAME,
                artifact_type="windows-search-edb-page-candidate",
                path=str(path.resolve()),
                supported=True,
                details=finalize_windows_search_details(
                    "windows-search-edb-page-candidate",
                    {
                    "parser": "windows-search-edb-page-map",
                    "parser_version": PARSER_VERSION,
                    "coverage_status": "native-ese-page-map-candidate",
                    "reportability": "triage",
                    "source_path": str(path.resolve()),
                    "source_format": "ese-edb",
                    "source_hashes": source_hashes,
                    "source_index": index,
                    "page_index": int(sample.get("page_index") or 0),
                    "page_offset": int(sample.get("page_offset") or 0),
                    "page_size": int(sample.get("page_size") or 0),
                    "page_sha256": str(sample.get("page_sha256") or ""),
                    "page_evidence_density": int(sample.get("evidence_density") or 0),
                    "printable_string_count": int(sample.get("printable_string_count") or 0),
                    "path_candidates": path_candidates,
                    "url_candidates": url_candidates,
                    "content_candidates": content_candidates,
                    "suspicious_strings": [str(value) for value in sample.get("suspicious_strings") or []],
                    "table_marker_hits": table_marker_hits,
                    "candidate_basis": {
                        "method_id": page_map.get("method_id", "ese-page-map-string-correlation-v1"),
                        "correlation_scope": "single-ese-page",
                        "page_hash_preserved": bool(sample.get("page_sha256")),
                        "page_offset_preserved": True,
                    },
                    "windows_edb_report_citation_manifest": windows_edb_report_citation_manifest(
                        source_path=str(path.resolve()),
                        source_hashes=source_hashes,
                        artifact_type="windows-search-edb-page-candidate",
                        artifact_scope="page-candidate",
                        source_format="ese-edb",
                        source_index=index,
                        item_path=path_candidates[0] if path_candidates else "",
                        url=url_candidates[0] if url_candidates else "",
                        content_snippet=content_candidates[0] if content_candidates else "",
                        table_family=",".join(sorted(table_marker_hits)) if table_marker_hits else "unknown",
                        timestamp="",
                        deleted_state="candidate-marker-present" if "deleted-state" in table_marker_hits else "not-decoded",
                        page_locator={
                            "page_index": int(sample.get("page_index") or 0),
                            "page_offset": int(sample.get("page_offset") or 0),
                            "page_size": int(sample.get("page_size") or 0),
                            "page_sha256": str(sample.get("page_sha256") or ""),
                        },
                        row_cluster_evidence={
                            "path_candidate_count": len(path_candidates),
                            "url_candidate_count": len(url_candidates),
                            "content_candidate_count": len(content_candidates),
                            "table_marker_hits": table_marker_hits,
                        },
                        report_grade=report_grade,
                    ),
                    "parser_confidence": page_candidate_confidence(path_candidates, url_candidates, content_candidates, table_marker_hits),
                    "evidence_strength": "windows-search-page-local-string-correlation",
                    "validation_required": True,
                    "validation_guidance": "This candidate groups strings found on the same ESE page and preserves page offset/hash for review. It is not a decoded Windows Search row; validate with a full ESE catalog/table decoder before report use.",
                    "validation_checks": validation_checks,
                    "core_accuracy_gates": windows_search_core_accuracy_gates(
                        "windows-search-edb-page-candidate",
                        {
                            "source_path": str(path.resolve()),
                            "source_hashes": source_hashes,
                            "source_index": index,
                            "page_index": int(sample.get("page_index") or 0),
                            "page_offset": int(sample.get("page_offset") or 0),
                            "page_sha256": str(sample.get("page_sha256") or ""),
                            "path_candidates": path_candidates,
                            "url_candidates": url_candidates,
                            "content_candidates": content_candidates,
                            "table_marker_hits": table_marker_hits,
                            "validation_checks": validation_checks,
                        },
                    ),
                    "search_index_validation_matrix": search_index_validation_matrix(validation_checks),
                    "search_index_report_grade_assessment": report_grade,
                    "search_index_native_capabilities": WINDOWS_SEARCH_CAPABILITIES,
                    "windows_search_analyst_review_profile": windows_search_analyst_review_profile(
                        artifact_type="windows-search-edb-page-candidate",
                        source_format="ese-edb",
                        validation_checks=validation_checks,
                        report_grade=report_grade,
                        risk_flags=risk_flags,
                        evidence_fields={
                            "item_path": path_candidates[0] if path_candidates else "",
                            "url": url_candidates[0] if url_candidates else "",
                            "content_snippet": content_candidates[0][:1000] if content_candidates else "",
                        },
                    ),
                    "commercial_uplift_evidence": windows_search_commercial_uplift_evidence(
                        {
                            "source_path": str(path.resolve()),
                            "source_hashes": source_hashes,
                            "source_index": index,
                            "artifact_type": "windows-search-edb-page-candidate",
                            "search_index_validation_matrix": search_index_validation_matrix(validation_checks),
                            "search_index_report_grade_assessment": report_grade,
                            "native_candidate_metadata": {
                                "page_index": int(sample.get("page_index") or 0),
                                "page_offset": int(sample.get("page_offset") or 0),
                                "page_size": int(sample.get("page_size") or 0),
                            },
                        }
                    ),
                    "forensic_review": build_forensic_review(
                        gap_id="#11",
                        artifact_goal="Windows.edb ESE page-level candidate",
                        primary_evidence=[
                            f"page={int(sample.get('page_index') or 0)}",
                            f"offset={int(sample.get('page_offset') or 0)}",
                            f"paths={len(path_candidates)}",
                            f"urls={len(url_candidates)}",
                            f"tables={len(table_marker_hits)}",
                        ],
                        validation_required=True,
                        report_grade_assessment=report_grade,
                        commercial_grade_ready=False,
                        caveats=["Page-local correlation is stronger than global string scan but still not native ESE row decoding."],
                    ),
                    "commercial_grade_ready": False,
                    "commercial_grade_blockers": report_grade["blockers"],
                    "risk_flags": sorted(set(risk_flags)),
                    "risk_score": min(100, len(set(risk_flags)) * 15),
                    "raw_preview": json.dumps(sample, ensure_ascii=False, sort_keys=True)[:2000],
                    },
                ),
            )
        )
    return records


def build_edb_table_candidate_records(path: Path, inventory_details: Mapping[str, object]) -> list[ArtifactRecord]:
    strings = [str(value) for value in inventory_details.get("extracted_strings") or []]
    lowered_blob = "\n".join(strings).lower()
    source_hashes = file_hashes(path)
    records: list[ArtifactRecord] = []
    ese_header = dict(inventory_details.get("ese_header") or {})
    native_metadata = dict(inventory_details.get("native_candidate_metadata") or {})
    for index, (table_family, markers) in enumerate(WINDOWS_SEARCH_TABLE_MARKERS.items()):
        matched = sorted({marker for marker in markers if marker in lowered_blob})
        if not matched:
            continue
        validation_checks = {
            "table_family_marker_count": len(matched),
            "ese_signature_valid": bool(ese_header.get("signature_valid")),
            "page_size_detected": int(ese_header.get("page_size") or 0),
            "ese_catalog_decoded": False,
            "row_level_decoding_available": False,
            "timestamps_decoded_from_native_rows": False,
            "deleted_state_decoded_from_native_rows": False,
            "requires_windows_search_parser": True,
        }
        report_grade = search_index_report_grade_assessment(
            search_index_validation_matrix(validation_checks),
            validation_required=True,
            extra_blockers=WINDOWS_SEARCH_EDB_BLOCKERS,
        )
        records.append(
            ArtifactRecord(
                provider=PROVIDER_NAME,
                artifact_type="windows-search-edb-table-candidate",
                path=str(path.resolve()),
                supported=True,
                details=finalize_windows_search_details(
                    "windows-search-edb-table-candidate",
                    {
                    "parser": "windows-search-edb-table-candidate",
                    "parser_version": PARSER_VERSION,
                    "coverage_status": "native-ese-table-string-candidate",
                    "reportability": "triage",
                    "source_path": str(path.resolve()),
                    "source_format": "ese-edb",
                    "source_hashes": source_hashes,
                    "source_index": index,
                    "table_family": table_family,
                    "matched_markers": matched,
                    "matched_marker_count": len(matched),
                    "candidate_metadata": native_metadata,
                    "windows_edb_report_citation_manifest": windows_edb_report_citation_manifest(
                        source_path=str(path.resolve()),
                        source_hashes=source_hashes,
                        artifact_type="windows-search-edb-table-candidate",
                        artifact_scope="table-candidate",
                        source_format="ese-edb",
                        source_index=index,
                        item_path="",
                        url="",
                        content_snippet="",
                        table_family=table_family,
                        timestamp="",
                        deleted_state="candidate-marker-present" if table_family == "deleted-state" else "not-decoded",
                        page_locator={},
                        row_cluster_evidence={"matched_markers": matched, "candidate_metadata": native_metadata},
                        report_grade=report_grade,
                    ),
                    "parser_confidence": 0.38 + min(0.24, len(matched) * 0.06),
                    "evidence_strength": "windows-search-table-presence-candidate",
                    "validation_required": True,
                    "validation_guidance": "This row identifies likely Windows Search table families from native ESE strings only; validate rows, paths, content, timestamps, and deleted/index state with a full Windows Search EDB parser.",
                    "validation_checks": validation_checks,
                    "core_accuracy_gates": windows_search_core_accuracy_gates(
                        "windows-search-edb-table-candidate",
                        {
                            "source_path": str(path.resolve()),
                            "source_hashes": source_hashes,
                            "source_index": index,
                            "table_family": table_family,
                            "matched_markers": matched,
                            "validation_checks": validation_checks,
                        },
                    ),
                    "search_index_validation_matrix": search_index_validation_matrix(validation_checks),
                    "search_index_report_grade_assessment": report_grade,
                    "search_index_native_capabilities": WINDOWS_SEARCH_CAPABILITIES,
                    "windows_search_analyst_review_profile": windows_search_analyst_review_profile(
                        artifact_type="windows-search-edb-table-candidate",
                        source_format="ese-edb",
                        validation_checks=validation_checks,
                        report_grade=report_grade,
                        evidence_fields={
                            "content_snippet": " ".join(matched)[:1000],
                        },
                    ),
                    "commercial_uplift_evidence": windows_search_commercial_uplift_evidence(
                        {
                            "source_path": str(path.resolve()),
                            "source_hashes": source_hashes,
                            "source_index": index,
                            "artifact_type": "windows-search-edb-table-candidate",
                            "table_family": table_family,
                            "search_index_validation_matrix": search_index_validation_matrix(validation_checks),
                            "search_index_report_grade_assessment": report_grade,
                        }
                    ),
                    "forensic_review": build_forensic_review(
                        gap_id="#11",
                        artifact_goal="Windows.edb native table-family candidate",
                        primary_evidence=[
                            f"table={table_family}",
                            f"markers={len(matched)}",
                        ],
                        validation_required=True,
                        report_grade_assessment=report_grade,
                        commercial_grade_ready=False,
                        caveats=["Table family is detected from native strings, not decoded from the ESE catalog."],
                    ),
                    "commercial_grade_ready": False,
                    "commercial_grade_blockers": report_grade["blockers"],
                    "risk_flags": [f"windows-search-table:{table_family}"],
                    "risk_score": 20,
                    "raw_preview": " ".join(strings[:20])[:2000],
                    },
                ),
            )
        )
    return records


def build_edb_row_candidate_records(path: Path, inventory_details: Mapping[str, object]) -> list[ArtifactRecord]:
    source_hashes = file_hashes(path)
    row_candidates = build_search_row_candidates(inventory_details)
    table_families = list(dict.fromkeys(str(value) for value in detect_search_table_families(inventory_details)))
    has_deleted_markers = "deleted-state" in table_families
    records: list[ArtifactRecord] = []
    for index, candidate in enumerate(row_candidates):
        item_path = str(candidate.get("item_path") or "")
        url = str(candidate.get("url") or "")
        content_snippet = str(candidate.get("content_snippet") or "")
        file_name = str(candidate.get("file_name") or "") or filename_from_path(item_path)
        validation_checks = {
            "has_source_path_or_url": bool(item_path or url),
            "has_file_name": bool(file_name),
            "has_content_snippet": bool(content_snippet),
            "has_table_family_candidates": bool(table_families),
            "has_page_source_citation": candidate.get("page_offset") is not None or bool(candidate.get("page_sha256")),
            "has_field_presence_profile": bool(candidate.get("field_presence_profile")),
            "has_page_local_table_markers": bool(candidate.get("page_table_marker_hits")),
            "row_level_decoding_available": False,
            "timestamps_decoded_from_native_rows": False,
            "deleted_state_decoded_from_native_rows": False,
            "requires_windows_search_parser": True,
        }
        report_grade = search_index_report_grade_assessment(
            search_index_validation_matrix(validation_checks),
            validation_required=True,
            extra_blockers=WINDOWS_SEARCH_EDB_BLOCKERS,
        )
        risk_flags = ["windows-search-row-candidate"]
        lowered = " ".join([item_path, url, content_snippet]).lower()
        if any(term in lowered for term in ("powershell", "cmd.exe", "rundll32", "regsvr32", "wmic", "certutil")):
            risk_flags.append("search-index-suspicious-row-text")
        if url:
            risk_flags.append("search-index-url-row")
        records.append(
            ArtifactRecord(
                provider=PROVIDER_NAME,
                artifact_type="windows-search-edb-row-candidate",
                path=str(path.resolve()),
                supported=True,
                details=finalize_windows_search_details(
                    "windows-search-edb-row-candidate",
                    {
                    "parser": "windows-search-edb-row-candidate",
                    "parser_version": PARSER_VERSION,
                    "coverage_status": "native-ese-correlated-string-row-candidate",
                    "reportability": "triage",
                    "source_path": str(path.resolve()),
                    "source_format": "ese-edb",
                    "source_hashes": source_hashes,
                    "source_index": index,
                    "page_index": candidate.get("page_index", ""),
                    "page_offset": candidate.get("page_offset", ""),
                    "page_sha256": candidate.get("page_sha256", ""),
                    "page_local_correlation": bool(candidate.get("page_local_correlation")),
                    "item_path": item_path,
                    "file_name": file_name,
                    "extension": extension_from_name(file_name or item_path),
                    "url": url,
                    "title": "",
                    "content_snippet": content_snippet[:1000],
                    "table_family_candidates": table_families,
                    "page_table_marker_hits": dict(candidate.get("page_table_marker_hits") or {}),
                    "field_presence_profile": dict(candidate.get("field_presence_profile") or {}),
                    "deleted_state": "candidate-marker-present" if has_deleted_markers else "not-decoded",
                    "timestamp": "",
                    "timestamp_source": "not-decoded-native-edb",
                    "candidate_basis": {
                        "path_source": candidate.get("path_source", ""),
                        "url_source": candidate.get("url_source", ""),
                        "content_source": candidate.get("content_source", ""),
                        "correlation_method": candidate.get("correlation_method", ""),
                    },
                    "windows_edb_report_citation_manifest": windows_edb_report_citation_manifest(
                        source_path=str(path.resolve()),
                        source_hashes=source_hashes,
                        artifact_type="windows-search-edb-row-candidate",
                        artifact_scope="row-candidate",
                        source_format="ese-edb",
                        source_index=index,
                        item_path=item_path,
                        url=url,
                        content_snippet=content_snippet[:1000],
                        table_family=",".join(table_families) if table_families else "unknown",
                        timestamp="",
                        deleted_state="candidate-marker-present" if has_deleted_markers else "not-decoded",
                        page_locator={
                            "page_index": candidate.get("page_index", ""),
                            "page_offset": candidate.get("page_offset", ""),
                            "page_sha256": candidate.get("page_sha256", ""),
                        },
                        row_cluster_evidence={
                            "field_presence_profile": dict(candidate.get("field_presence_profile") or {}),
                            "page_table_marker_hits": dict(candidate.get("page_table_marker_hits") or {}),
                            "candidate_basis": candidate.get("correlation_method", ""),
                        },
                        report_grade=report_grade,
                    ),
                    "parser_confidence": candidate.get("parser_confidence", 0.45),
                    "evidence_strength": "windows-search-correlated-native-string-candidate",
                    "validation_required": True,
                    "validation_guidance": "This row correlates native Windows.edb path, URL, and content strings for triage search/review. It is not a decoded ESE row; validate timestamps, deleted state, and table columns with a dedicated Windows Search EDB parser.",
                    "validation_checks": validation_checks,
                    "core_accuracy_gates": windows_search_core_accuracy_gates(
                        "windows-search-edb-row-candidate",
                        {
                            "source_path": str(path.resolve()),
                            "source_hashes": source_hashes,
                            "source_index": index,
                            "page_offset": candidate.get("page_offset", ""),
                            "page_sha256": candidate.get("page_sha256", ""),
                            "item_path": item_path,
                            "url": url,
                            "content_snippet": content_snippet,
                            "table_family_candidates": table_families,
                            "field_presence_profile": dict(candidate.get("field_presence_profile") or {}),
                            "page_table_marker_hits": dict(candidate.get("page_table_marker_hits") or {}),
                            "deleted_state": "candidate-marker-present" if has_deleted_markers else "not-decoded",
                            "candidate_basis": candidate.get("correlation_method", ""),
                            "validation_checks": validation_checks,
                        },
                    ),
                    "search_index_validation_matrix": search_index_validation_matrix(validation_checks),
                    "search_index_report_grade_assessment": report_grade,
                    "search_index_native_capabilities": WINDOWS_SEARCH_CAPABILITIES,
                    "windows_search_analyst_review_profile": windows_search_analyst_review_profile(
                        artifact_type="windows-search-edb-row-candidate",
                        source_format="ese-edb",
                        validation_checks=validation_checks,
                        report_grade=report_grade,
                        risk_flags=risk_flags,
                        evidence_fields={
                            "item_path": item_path,
                            "file_name": file_name,
                            "url": url,
                            "content_snippet": content_snippet[:1000],
                            "page_offset": candidate.get("page_offset", ""),
                            "deleted_state": "candidate-marker-present" if has_deleted_markers else "not-decoded",
                        },
                    ),
                    "commercial_uplift_evidence": windows_search_commercial_uplift_evidence(
                        {
                            "source_path": str(path.resolve()),
                            "source_hashes": source_hashes,
                            "source_index": index,
                            "artifact_type": "windows-search-edb-row-candidate",
                            "item_path": item_path,
                            "url": url,
                            "page_offset": candidate.get("page_offset", ""),
                            "page_sha256": candidate.get("page_sha256", ""),
                            "search_index_validation_matrix": search_index_validation_matrix(validation_checks),
                            "search_index_report_grade_assessment": report_grade,
                        }
                    ),
                    "forensic_review": build_forensic_review(
                        gap_id="#11",
                        artifact_goal="Windows.edb correlated row candidate",
                        primary_evidence=[
                            f"path={item_path}" if item_path else "",
                            f"url={url}" if url else "",
                            f"file={file_name}" if file_name else "",
                            f"page_offset={candidate.get('page_offset')}" if candidate.get("page_offset") not in (None, "") else "",
                        ],
                        validation_required=True,
                        report_grade_assessment=report_grade,
                        commercial_grade_ready=False,
                        caveats=["Row candidate is correlated from strings, not a decoded ESE table row."],
                    ),
                    "commercial_grade_ready": False,
                    "commercial_grade_blockers": report_grade["blockers"],
                    "risk_flags": sorted(set(risk_flags)),
                    "risk_score": min(100, len(set(risk_flags)) * 20),
                    "raw_preview": json.dumps(candidate, ensure_ascii=False, sort_keys=True)[:2000],
                    },
                ),
            )
        )
    return records
