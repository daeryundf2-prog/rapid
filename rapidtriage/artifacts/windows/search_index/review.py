"""Validation matrix, accuracy gates and review evidence for Windows Search rows."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence

from ....core.forensic_accuracy import build_accuracy_gate
from .constants import (
    QC_PREP_WINDOWS_EDB_ITEM,
    WINDOWS_SEARCH_ANALYST_REVIEW_CATALOG,
    WINDOWS_SEARCH_EDB_BLOCKERS,
)


def finalize_windows_search_details(artifact_type: str, details: Mapping[str, object]) -> dict[str, object]:
    finalized = dict(details)
    finalized.setdefault("artifact_type", artifact_type)
    manifest = (
        finalized.get("windows_edb_report_citation_manifest")
        if isinstance(finalized.get("windows_edb_report_citation_manifest"), Mapping)
        else {}
    )
    if manifest:
        manifest_hash = str(manifest.get("manifest_sha256") or "")
        if manifest_hash:
            finalized["windows_edb_report_citation_manifest_hash"] = manifest_hash
        row_identity = manifest.get("row_identity") if isinstance(manifest.get("row_identity"), Mapping) else {}
        reportability = manifest.get("reportability") if isinstance(manifest.get("reportability"), Mapping) else {}
        trusted_contract = (
            manifest.get("trusted_diff_contract") if isinstance(manifest.get("trusted_diff_contract"), Mapping) else {}
        )
        warning = str(row_identity.get("edb_semantics_warning") or reportability.get("semantics_warning") or "")
        if warning:
            finalized["edb_semantics_warning"] = warning
        if trusted_contract:
            finalized["windows_edb_trusted_diff_contract"] = dict(trusted_contract)
    if "core_accuracy_gates" in finalized:
        finalized["core_accuracy_gates"] = windows_search_core_accuracy_gates(artifact_type, finalized)
    if "commercial_uplift_evidence" in finalized:
        finalized["commercial_uplift_evidence"] = windows_search_commercial_uplift_evidence(finalized)
    return finalized


def windows_search_analyst_review_profile(
    *,
    artifact_type: str,
    source_format: str,
    validation_checks: Mapping[str, object],
    report_grade: Mapping[str, object],
    risk_flags: Sequence[str] | None = None,
    evidence_fields: Mapping[str, object] | None = None,
) -> dict[str, object]:
    catalog = WINDOWS_SEARCH_ANALYST_REVIEW_CATALOG.get(artifact_type) or {
        "severity": "info",
        "summary": "Windows Search artifact requiring source-specific validation.",
        "evidence_interpretation": "search-index triage pivot",
        "not_proof_of": ["decoded native row fact without parser validation"],
        "primary_pivots": ["item_path", "url", "content_snippet"],
        "correlation_targets": ["MFT", "USN", "Dedicated Windows.edb parser"],
        "analyst_questions": [
            "What original source file or URL should be opened?",
            "Which source parser validates this row?",
            "Is this a search lead or reportable evidence item?",
        ],
        "risk_tags": ["search-index-review"],
    }
    values = dict(evidence_fields or {})
    source_values: dict[str, object] = {}
    for pivot in catalog.get("primary_pivots", []):
        key = str(pivot)
        value = values.get(key)
        if value not in ("", None, [], {}):
            source_values[key] = bounded_search_review_value(value)
    failed_checks = sorted(str(key) for key, value in validation_checks.items() if not bool(value))
    blockers = sorted(
        set(str(item) for item in report_grade.get("blockers", []) if str(item))
        | {"windows-edb-trusted-parser-diff-required"}
    )
    return {
        "profile_version": "windows-search-analyst-review-profile-v1",
        "artifact_type": artifact_type,
        "source_format": source_format,
        "severity": str(catalog.get("severity") or "info"),
        "summary": str(catalog.get("summary") or ""),
        "evidence_interpretation": str(catalog.get("evidence_interpretation") or ""),
        "not_proof_of": list(catalog.get("not_proof_of") or []),
        "analyst_questions": list(catalog.get("analyst_questions") or []),
        "primary_pivots": list(catalog.get("primary_pivots") or []),
        "source_field_values": source_values,
        "correlation_targets": list(catalog.get("correlation_targets") or []),
        "risk_tags": sorted(set([str(item) for item in catalog.get("risk_tags", [])] + [str(item) for item in risk_flags or []])),
        "validation_required": bool(report_grade.get("status") != "report-grade-ready" or failed_checks),
        "failed_validation_checks": failed_checks,
        "report_grade_ready": bool(report_grade.get("report_grade_ready")),
        "commercial_blockers": blockers,
        "report_guidance": (
            "Treat native Windows.edb rows as search/review pivots until row-level ESE decoding, deleted-state "
            "semantics, and trusted parser diffs are attached."
        ),
    }


def bounded_search_review_value(value: object) -> object:
    if isinstance(value, str):
        return value[:1000]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    try:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        return str(value)[:1000]
    if len(text) <= 2000:
        return value
    return {"truncated_json_preview": text[:2000], "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}


def search_index_validation_matrix(checks: Mapping[str, object]) -> list[dict[str, object]]:
    labels = {
        "ese_header_readable": ("ESE header readable", "critical"),
        "ese_signature_valid": ("ESE signature valid", "critical"),
        "ese_page_map_built": ("ESE page map built", "high"),
        "page_level_marker_correlation_available": ("Page marker correlation", "medium"),
        "has_path_pivots": ("Path pivots", "medium"),
        "has_url_pivots": ("URL pivots", "medium"),
        "has_content_candidates": ("Content candidates", "medium"),
        "has_table_family_candidates": ("Table family candidates", "medium"),
        "has_native_row_candidates": ("Native row candidates", "medium"),
        "has_candidate_value": ("Candidate value", "medium"),
        "has_path_or_url": ("Path or URL", "medium"),
        "has_source_path_or_url": ("Source path or URL", "high"),
        "has_item_path": ("Item path", "high"),
        "has_file_name": ("File name", "medium"),
        "has_content": ("Content", "medium"),
        "has_content_snippet": ("Content snippet", "medium"),
        "has_page_source_citation": ("Page source citation", "high"),
        "has_field_presence_profile": ("Field presence profile", "medium"),
        "has_page_local_table_markers": ("Page-local table markers", "medium"),
        "has_timestamp": ("Timestamp", "high"),
        "ese_catalog_decoded": ("ESE catalog decoded", "critical"),
        "row_level_decoding_available": ("Row-level decoding", "critical"),
        "timestamps_decoded_from_native_rows": ("Native row timestamps", "high"),
        "deleted_state_decoded_from_native_rows": ("Native deleted state", "high"),
        "requires_windows_search_parser": ("Windows Search parser validation", "critical"),
        "source_tool_export_validation_required": ("Source tool export validation", "high"),
    }
    matrix: list[dict[str, object]] = []
    for key, value in checks.items():
        if key in {"candidate_kind", "page_size_detected", "table_family_marker_count"}:
            continue
        label, severity = labels.get(key, (key.replace("_", " "), "medium"))
        negative_requirement = key.startswith("requires_") or key.endswith("_required")
        passed = bool(value)
        if negative_requirement:
            passed = not bool(value)
        matrix.append({"id": key.replace("_", "-"), "label": label, "passed": passed, "severity": severity, "detail": value})
    return matrix


def search_index_report_grade_assessment(
    validation_matrix: Sequence[Mapping[str, object]],
    *,
    validation_required: bool,
    extra_blockers: Sequence[str],
) -> dict[str, object]:
    failed = [str(item.get("id")) for item in validation_matrix if isinstance(item, Mapping) and not item.get("passed")]
    blockers = set(WINDOWS_SEARCH_EDB_BLOCKERS)
    blockers.update(f"validation-check-failed:{item}" for item in failed)
    blockers.update(str(item) for item in extra_blockers if str(item))
    if validation_required:
        blockers.add("windows-search-validation-required")
    return {
        "report_grade_ready": False,
        "status": "validation-required" if failed else "triage-validated-report-grade-blocked",
        "blockers": sorted(blockers),
        "validated_strengths": [str(item.get("id")) for item in validation_matrix if isinstance(item, Mapping) and item.get("passed")],
        "commercial_gap_ids": ["#11"],
        "next_validation_step": "Validate Windows.edb paths, content, timestamps, and deleted/index state with a full ESE/Search parser before report-grade use.",
    }


def windows_search_commercial_uplift_evidence(details: Mapping[str, object]) -> dict[str, object]:
    matrix = (
        details.get("search_index_validation_matrix")
        if isinstance(details.get("search_index_validation_matrix"), Sequence)
        else []
    )
    report_grade = (
        details.get("search_index_report_grade_assessment")
        if isinstance(details.get("search_index_report_grade_assessment"), Mapping)
        else {}
    )
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    metadata = details.get("native_candidate_metadata") if isinstance(details.get("native_candidate_metadata"), Mapping) else {}
    trusted_diff = (
        details.get("windows_edb_trusted_diff")
        if isinstance(details.get("windows_edb_trusted_diff"), Mapping)
        else {"status": "not-attached"}
    )
    reportability_decision = windows_search_reportability_decision(report_grade, details)
    source_refs = [
        f"source_path:{details.get('source_path', '')}",
        f"source_index:{details.get('source_index', '')}",
        f"source_sha256:{hashes.get('sha256', '')}",
        f"artifact_type:{details.get('artifact_type', '')}",
    ]
    manifest_hash = str(details.get("windows_edb_report_citation_manifest_hash") or "")
    if manifest_hash:
        source_refs.append(f"windows_edb_report_citation_manifest_sha256:{manifest_hash}")
    return {
        "batch_id": "commercial-uplift-011-015",
        "item_numbers": [11],
        "qc_prep_item_numbers": [QC_PREP_WINDOWS_EDB_ITEM],
        "implementation_track": "native-parser-depth",
        "objective": "Expose Windows.edb ESE/Search validation evidence, row limits, and commercial blockers on #11 / QC-prep #26 native candidates.",
        "source_refs": source_refs,
        "passed_validation_matrix_ids": [
            str(item.get("id")) for item in matrix if isinstance(item, Mapping) and item.get("passed")
        ],
        "failed_validation_matrix_ids": [
            str(item.get("id")) for item in matrix if isinstance(item, Mapping) and not item.get("passed")
        ],
        "report_grade_status": str(report_grade.get("status") or ""),
        "reportability_decision": reportability_decision,
        "commercial_blockers": list(report_grade.get("blockers") or []),
        "windows_edb_trusted_diff": trusted_diff,
        "windows_edb_trusted_diff_contract": dict(details.get("windows_edb_trusted_diff_contract") or {}),
        "edb_semantics_warning": str(details.get("edb_semantics_warning") or ""),
        "large_data_controls": {
            "bounded_page_map": True,
            "page_count_scanned": int(metadata.get("page_count_scanned") or 0),
            "string_scan_bytes": int(metadata.get("string_scan_bytes") or 0),
            "row_level_native_decode_required_for_commercial_claims": True,
            "deleted_state_decode_required_for_commercial_claims": True,
        },
        "next_internal_step": "Finish native ESE catalog/table/row decoding with Windows Search schema fixtures and cross-tool diffs.",
        "external_evidence_required": True,
    }


def windows_search_reportability_decision(
    report_grade: Mapping[str, object],
    details: Mapping[str, object],
) -> dict[str, object]:
    blockers = set(str(item) for item in report_grade.get("blockers") or [])
    blockers.add("windows-edb-native-row-decoder-validation-required")
    blockers.add("windows-edb-deleted-state-trusted-tool-diff-required")
    return {
        "profile_version": "windows-search-reportability-decision-v1",
        "commercial_gap_id": "#11",
        "qc_prep_item_number": QC_PREP_WINDOWS_EDB_ITEM,
        "decision": "do-not-report-native-row-as-decoded-fact",
        "allowed_use": "search-index-triage-pivot",
        "blockers": sorted(blockers),
        "source_location_available": bool(details.get("page_offset") not in (None, "") or details.get("source_hashes")),
        "required_before_report": [
            "ESE catalog/table/row decoding validated",
            "row timestamps and property IDs decoded from native tables",
            "deleted/index state compared against trusted Windows Search parser output",
            "source hash, page offset, and parser version retained in report citation",
        ],
    }


def windows_search_core_accuracy_gates(artifact_type: str, details: Mapping[str, object]) -> list[dict[str, object]]:
    if not artifact_type.startswith("windows-search"):
        return []
    checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    trusted_diff = (
        details.get("windows_edb_trusted_diff")
        if isinstance(details.get("windows_edb_trusted_diff"), Mapping)
        else {}
    )
    evidence_refs = [
        f"source_path:{details.get('source_path', '')}",
        f"source_index:{details.get('source_index', '')}",
    ]
    if details.get("page_offset") not in (None, ""):
        evidence_refs.append(f"page_offset:{details.get('page_offset')}")
    if details.get("page_sha256"):
        evidence_refs.append(f"page_sha256:{details.get('page_sha256')}")
    if hashes.get("sha256"):
        evidence_refs.append(f"source_sha256:{hashes['sha256']}")
    manifest_hash = str(details.get("windows_edb_report_citation_manifest_hash") or "")
    if not manifest_hash and isinstance(details.get("windows_edb_report_citation_manifest"), Mapping):
        manifest_hash = str(dict(details.get("windows_edb_report_citation_manifest") or {}).get("manifest_sha256") or "")
    if manifest_hash:
        evidence_refs.append(f"windows_edb_report_citation_manifest_sha256:{manifest_hash}")

    satisfied: list[str] = []
    if details.get("ese_page_map") or details.get("table_family") or details.get("table_families") or details.get("table_family_candidates") or checks.get("ese_page_map_built"):
        satisfied.append("catalog/table/page mapping")
    if details.get("property_fields") or details.get("matched_markers") or details.get("table_marker_hits") or details.get("table_family") == "property-store":
        satisfied.append("property ID/name mapping")
    if details.get("field_presence_profile") or checks.get("has_field_presence_profile"):
        satisfied.append("field presence profile")
    if details.get("page_table_marker_hits") or checks.get("has_page_local_table_markers"):
        satisfied.append("page-local table marker correlation")
    if details.get("item_path") or details.get("url") or details.get("content_snippet") or details.get("path_candidates") or details.get("url_candidates") or details.get("content_candidates"):
        satisfied.append("path/URL/content correlation")
    if details.get("deleted_state") == "candidate-marker-present" or details.get("table_family") == "deleted-state" or "deleted-state" in list(details.get("table_family_candidates") or []):
        satisfied.append("deleted/index-state validation")
    if details.get("page_offset") not in (None, "") or details.get("page_sha256") or checks.get("ese_page_map_built") or checks.get("has_page_source_citation") or hashes.get("sha256"):
        satisfied.append("page-level source citation")
    if manifest_hash:
        satisfied.append("stable Windows.edb citation manifest")
    if details.get("edb_semantics_warning"):
        satisfied.append("Windows.edb semantics warning")
    if trusted_diff.get("status") == "pass":
        satisfied.append("trusted Windows.edb parser diff pass")
    return [build_accuracy_gate(11, satisfied_checks=satisfied, evidence_refs=evidence_refs)]
