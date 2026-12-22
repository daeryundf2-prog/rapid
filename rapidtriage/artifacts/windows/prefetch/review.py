"""Prefetch validation gates and review evidence."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from datetime import datetime, timezone

from ....core.forensic_accuracy import build_accuracy_gate
from .constants import (
    MAX_PREFETCH_SCAN_BYTES,
    MAX_REASONABLE_RUN_COUNT,
    MAX_REFERENCED_PATHS,
    PARSER_VERSION,
    PREFETCH_NATIVE_CAPABILITIES,
    PREFETCH_REPORT_GRADE_BLOCKERS,
    PREFETCH_VERSION_LAYOUTS,
    QC_PREP_PREFETCH_CONTRACT,
    QC_PREP_PREFETCH_GOAL,
    QC_PREP_PREFETCH_ITEM,
)
from .values import parse_iso_datetime


def prefetch_validation_checks(
    *,
    is_scca: bool,
    prefetch_version: int,
    blob_size: int,
    declared_file_size: int,
    run_count: int,
    run_times: list[str],
    referenced_paths: list[str],
    volume_candidates: list[dict[str, object]],
    compression_probe: Mapping[str, object] | None = None,
    section_bounds_profile: Mapping[str, object] | None = None,
) -> dict[str, object]:
    compression = compression_probe or {}
    section_profile = section_bounds_profile or {}
    now = datetime.now(tz=timezone.utc)
    parsed_run_times = [parse_iso_datetime(item) for item in run_times]
    valid_run_times = [item for item in parsed_run_times if item is not None]
    file_size_matches_declared = None
    if declared_file_size > 0:
        file_size_matches_declared = declared_file_size == blob_size
    return {
        "has_scca_signature": is_scca,
        "compressed_prefetch_detected": bool(compression.get("detected")),
        "compressed_prefetch_status_recorded": bool(compression.get("decompression_status")),
        "compressed_prefetch_decompressed": False,
        "supported_common_layout": prefetch_version in PREFETCH_VERSION_LAYOUTS,
        "declared_file_size": declared_file_size,
        "actual_file_size": blob_size,
        "file_size_matches_declared": file_size_matches_declared,
        "run_count_present": run_count > 0,
        "run_count_plausible": 0 <= run_count <= MAX_REASONABLE_RUN_COUNT,
        "last_run_times_present": bool(run_times),
        "last_run_time_count": len(run_times),
        "last_run_times_parseable": len(valid_run_times) == len(run_times),
        "last_run_times_not_future": all(item <= now for item in valid_run_times),
        "has_referenced_paths": bool(referenced_paths),
        "referenced_path_count": len(referenced_paths),
        "has_volume_candidates": bool(volume_candidates),
        "volume_candidate_count": len(volume_candidates),
        "section_bounds_profile_emitted": bool(section_profile.get("section_profile_hash")),
        "section_count_declared": int(section_profile.get("section_count_declared") or 0),
        "declared_sections_within_file": bool(section_profile.get("declared_sections_within_file")),
        "full_file_metrics_decoded": False,
        "full_volume_table_decoded": False,
        "commercial_validation_required": True,
    }


def prefetch_validation_matrix(checks: object) -> list[dict[str, object]]:
    check_map = checks if isinstance(checks, dict) else {}
    return [
        {
            "id": "scca-signature",
            "label": "PF SCCA signature present",
            "passed": bool(check_map.get("has_scca_signature")),
            "severity": "critical",
        },
        {
            "id": "supported-common-layout",
            "label": "Common header offsets are known for this Prefetch version",
            "passed": bool(check_map.get("supported_common_layout")),
            "severity": "high",
        },
        {
            "id": "compressed-prefetch-status-recorded",
            "label": "Compressed Prefetch status is detected and disclosed",
            "passed": (not bool(check_map.get("compressed_prefetch_detected")))
            or bool(check_map.get("compressed_prefetch_status_recorded")),
            "severity": "medium",
        },
        {
            "id": "section-bounds-profile",
            "label": "Declared section offsets are profiled and bounded when present",
            "passed": bool(check_map.get("section_bounds_profile_emitted"))
            and (
                bool(check_map.get("declared_sections_within_file"))
                or int(check_map.get("section_count_declared") or 0) == 0
                or bool(check_map.get("compressed_prefetch_detected"))
            ),
            "severity": "high",
        },
        {
            "id": "declared-size-match",
            "label": "Declared file size matches actual size when present",
            "passed": check_map.get("file_size_matches_declared") is True,
            "severity": "medium",
        },
        {
            "id": "execution-counters-present",
            "label": "Run count and last-run timestamps are present/plausible",
            "passed": bool(check_map.get("run_count_plausible"))
            and bool(check_map.get("last_run_times_parseable"))
            and bool(check_map.get("last_run_times_not_future")),
            "severity": "high",
        },
        {
            "id": "file-metrics-report-grade",
            "label": "Full file metrics, MFT references and volume tables decoded; trace chains counted within bounds",
            "passed": bool(check_map.get("full_file_metrics_decoded"))
            and bool(check_map.get("full_volume_table_decoded"))
            and bool(check_map.get("trace_chains_counted")),
            "severity": "critical",
        },
    ]


def prefetch_report_grade_assessment(checks: object) -> dict[str, object]:
    matrix = prefetch_validation_matrix(checks)
    failed = [item for item in matrix if not item["passed"]]
    return {
        "status": "validation-required",
        "commercial_gap_ids": ["#16"],
        "failed_check_ids": [str(item["id"]) for item in failed],
        "blockers": list(PREFETCH_REPORT_GRADE_BLOCKERS),
        "ready_for_court_report": False,
        "recommended_validation": [
            "Validate key execution claims with PECmd or another known-answer-validated Prefetch parser.",
            "Correlate Prefetch run counts/timestamps with Amcache, ShimCache, SRUM, BAM, EVTX, and $MFT/$UsnJrnl.",
        ],
    }


def prefetch_commercial_uplift_evidence(details: Mapping[str, object]) -> dict[str, object]:
    matrix = details.get("prefetch_validation_matrix") if isinstance(details.get("prefetch_validation_matrix"), list) else []
    report_grade = (
        details.get("prefetch_report_grade_assessment")
        if isinstance(details.get("prefetch_report_grade_assessment"), Mapping)
        else {}
    )
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    trusted_diff = (
        details.get("prefetch_trusted_diff")
        if isinstance(details.get("prefetch_trusted_diff"), Mapping)
        else {"status": "not-attached"}
    )
    section_profile = (
        details.get("prefetch_section_bounds_profile")
        if isinstance(details.get("prefetch_section_bounds_profile"), Mapping)
        else {}
    )
    reportability_decision = prefetch_reportability_decision(report_grade, details)
    return {
        "batch_id": "commercial-uplift-016-020",
        "item_numbers": [16],
        "qc_prep_item_numbers": [QC_PREP_PREFETCH_ITEM],
        "qc_prep_contracts": [dict(QC_PREP_PREFETCH_CONTRACT)],
        "implementation_track": "native-parser-depth",
        "objective": "Expose Prefetch version/layout validation, referenced-path evidence, and commercial blockers.",
        "source_refs": [
            f"source_path:{details.get('source_path', '')}",
            f"source_index:{details.get('source_index', '')}",
            f"source_sha256:{hashes.get('sha256', '')}",
            f"artifact_type:{details.get('artifact_type', '')}",
            f"section_profile_hash:{section_profile.get('section_profile_hash', '')}",
        ],
        "passed_validation_matrix_ids": [
            str(item.get("id")) for item in matrix if isinstance(item, Mapping) and item.get("passed")
        ],
        "failed_validation_matrix_ids": [
            str(item.get("id")) for item in matrix if isinstance(item, Mapping) and not item.get("passed")
        ],
        "report_grade_status": str(report_grade.get("status") or ""),
        "reportability_decision": reportability_decision,
        "commercial_blockers": list(report_grade.get("blockers") or []),
        "prefetch_trusted_diff": trusted_diff,
        "large_data_controls": {
            "bounded_prefetch_scan": True,
            "scan_limit_bytes": MAX_PREFETCH_SCAN_BYTES,
            "max_referenced_paths": MAX_REFERENCED_PATHS,
            "prefetch_version": int(details.get("prefetch_version") or 0),
            "section_bounds_status": str(section_profile.get("bounds_status") or ""),
            "section_count_declared": int(section_profile.get("section_count_declared") or 0),
            "section_profile_hash": str(section_profile.get("section_profile_hash") or ""),
            "full_file_metrics_decode_required_for_commercial_claims": True,
        },
        "next_internal_step": "Diff decoded file metrics, MFT references, volumes and run times against a PECmd known-answer cross-version corpus.",
        "external_evidence_required": True,
    }


def prefetch_reportability_decision(
    report_grade: Mapping[str, object],
    details: Mapping[str, object],
) -> dict[str, object]:
    blockers = set(str(item) for item in report_grade.get("blockers") or [])
    blockers.add("prefetch-file-metrics-and-volume-table-validation-required")
    blockers.add("prefetch-cross-tool-execution-correlation-required")
    blockers.add("prefetch-trusted-parser-diff-required")
    return {
        "profile_version": "prefetch-reportability-decision-v1",
        "commercial_gap_id": "#16",
        "qc_prep_item_number": QC_PREP_PREFETCH_ITEM,
        "qc_prep_item_goal": QC_PREP_PREFETCH_GOAL,
        "qc_prep_contract": dict(QC_PREP_PREFETCH_CONTRACT),
        "decision": "report-only-with-execution-correlation",
        "allowed_use": "prefetch-execution-triage-pivot",
        "blockers": sorted(blockers),
        "required_before_report": [
            "compressed Prefetch handling validated where applicable",
            "declared section offsets and bounds diffed against a trusted Prefetch parser for critical claims",
            "file metrics and volume tables diffed against a trusted parser",
            "run counts and timestamps diffed against PECmd or known-answer corpus",
            "execution claim correlated with Amcache, BAM, SRUM, EventLog, MFT, or USN",
        ],
    }


def with_prefetch_depth_manifest(details: dict[str, object], *, summary_only: bool = False) -> dict[str, object]:
    details["prefetch_analyst_review_profile"] = prefetch_analyst_review_profile(details)
    manifest = prefetch_execution_depth_manifest(details)
    details["prefetch_execution_depth_manifest"] = (
        prefetch_execution_depth_manifest_summary(manifest) if summary_only else manifest
    )
    details["prefetch_execution_depth_manifest_hash"] = manifest["manifest_sha256"]
    return details


def prefetch_execution_depth_manifest_summary(manifest: Mapping[str, object]) -> dict[str, object]:
    """Counts-only view of a per-row depth manifest (§7 I12).

    Reference rows repeat their parent PF's layout, section, compression and
    reportability context; the full manifest stays on the ``prefetch-file``
    row and the reference row keeps counts, statuses, and the full
    manifest's ``manifest_sha256``.
    """
    metrics = manifest.get("referenced_file_metrics") if isinstance(manifest.get("referenced_file_metrics"), Mapping) else {}
    counters = manifest.get("execution_counters") if isinstance(manifest.get("execution_counters"), Mapping) else {}
    section = manifest.get("section_bounds") if isinstance(manifest.get("section_bounds"), Mapping) else {}
    reportability = manifest.get("reportability") if isinstance(manifest.get("reportability"), Mapping) else {}
    row_identity = manifest.get("row_identity") if isinstance(manifest.get("row_identity"), Mapping) else {}
    return {
        "manifest_version": manifest.get("manifest_version"),
        "manifest_detail": "counts-summary",
        "full_manifest_row": "prefetch-file",
        "artifact_type": manifest.get("artifact_type"),
        "entry_name": row_identity.get("entry_name", ""),
        "source_index": row_identity.get("source_index", ""),
        "row_identity_hash": manifest.get("row_identity_hash"),
        "counts": {
            "referenced_path_count": metrics.get("referenced_path_count", 0),
            "volume_candidate_count": metrics.get("volume_candidate_count", 0),
            "file_reference_candidate_count": metrics.get("file_reference_candidate_count", 0),
            "run_count": counters.get("run_count", 0),
            "last_run_time_count": counters.get("last_run_time_count", 0),
            "section_count_declared": section.get("section_count_declared", 0),
            "citation_ref_count": len(manifest.get("citation_refs") or []),
        },
        "section_bounds_status": section.get("bounds_status", ""),
        "reportability_decision": reportability.get("decision", ""),
        "manifest_sha256": manifest.get("manifest_sha256"),
    }


def prefetch_analyst_review_profile(details: Mapping[str, object]) -> dict[str, object]:
    report_grade = (
        details.get("prefetch_report_grade_assessment")
        if isinstance(details.get("prefetch_report_grade_assessment"), Mapping)
        else {}
    )
    checks = details.get("prefetch_validation_checks") if isinstance(details.get("prefetch_validation_checks"), Mapping) else {}
    section_profile = (
        details.get("prefetch_section_bounds_profile")
        if isinstance(details.get("prefetch_section_bounds_profile"), Mapping)
        else {}
    )
    source_values = {
        "entry_name": str(details.get("entry_name") or details.get("prefetch_entry_name") or ""),
        "executable_hint": str(details.get("executable_hint") or ""),
        "prefetch_hash": str(details.get("prefetch_hash") or ""),
        "prefetch_version": int(details.get("prefetch_version") or 0),
        "section_bounds_status": str(section_profile.get("bounds_status") or ""),
        "section_count_declared": int(section_profile.get("section_count_declared") or 0),
        "section_profile_hash": str(section_profile.get("section_profile_hash") or ""),
        "run_count": int(details.get("run_count") or 0),
        "last_run_at": str(details.get("last_run_at") or ""),
        "referenced_path": str(details.get("referenced_path") or ""),
        "referenced_path_count": int(details.get("referenced_path_count") or 0),
    }
    failed_checks = sorted(str(key) for key, value in checks.items() if value is False)
    blockers = sorted(set(str(item) for item in report_grade.get("blockers", []) if str(item)) | set(PREFETCH_REPORT_GRADE_BLOCKERS))
    return {
        "profile_version": "prefetch-analyst-review-profile-v1",
        "qc_prep_item_number": QC_PREP_PREFETCH_ITEM,
        "qc_prep_item_goal": QC_PREP_PREFETCH_GOAL,
        "artifact_type": str(details.get("artifact_type") or ""),
        "severity": "high" if int(details.get("run_count") or 0) or details.get("last_run_at") else "medium",
        "summary": "Prefetch execution pivot with run count, last-run time, version layout, and referenced-file context.",
        "evidence_interpretation": "application execution indicator that needs correlation before final execution testimony",
        "not_proof_of": ["user intent", "complete file metrics table", "authoritative volume mapping", "standalone execution attribution"],
        "analyst_questions": [
            "Does PECmd or another trusted parser confirm the executable, hash, run count, and last-run timestamp?",
            "Do Amcache, ShimCache, BAM/DAM, SRUM, EVTX, MFT, or USN corroborate the execution?",
            "Is the PF compressed or version-specific in a way that requires external validation?",
        ],
        "primary_pivots": [
            "entry_name",
            "executable_hint",
            "prefetch_hash",
            "prefetch_version",
            "section_bounds_status",
            "section_profile_hash",
            "run_count",
            "last_run_at",
            "referenced_path",
            "referenced_path_count",
        ],
        "source_field_values": {key: value for key, value in source_values.items() if value not in ("", None, [], {})},
        "correlation_targets": ["Amcache", "ShimCache", "BAM/DAM", "SRUM", "EVTX", "MFT", "USN"],
        "risk_tags": ["execution-indicator", "prefetch-validation-required"],
        "validation_required": True,
        "failed_validation_checks": failed_checks,
        "report_grade_ready": bool(report_grade.get("report_grade_ready")),
        "commercial_blockers": blockers,
        "report_guidance": (
            "Use Prefetch as an execution-review pivot. Do not report final execution conclusions without "
            "trusted Prefetch diff evidence and cross-artifact correlation."
        ),
    }


def prefetch_stable_sha256(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def prefetch_execution_depth_manifest(details: Mapping[str, object]) -> dict[str, object]:
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    checks = details.get("prefetch_validation_checks") if isinstance(details.get("prefetch_validation_checks"), Mapping) else {}
    version_metadata = (
        details.get("prefetch_version_metadata")
        if isinstance(details.get("prefetch_version_metadata"), Mapping)
        else {}
    )
    compression = (
        details.get("prefetch_compression")
        if isinstance(details.get("prefetch_compression"), Mapping)
        else {}
    )
    section_profile = (
        details.get("prefetch_section_bounds_profile")
        if isinstance(details.get("prefetch_section_bounds_profile"), Mapping)
        else {}
    )
    report_grade = (
        details.get("prefetch_report_grade_assessment")
        if isinstance(details.get("prefetch_report_grade_assessment"), Mapping)
        else {}
    )
    reportability = prefetch_reportability_decision(report_grade, details)
    referenced_paths = [str(item) for item in details.get("referenced_paths") or []]
    if details.get("referenced_path"):
        referenced_paths = [str(details.get("referenced_path") or "")]
    row_identity = {
        "entry_name": str(details.get("entry_name") or details.get("prefetch_entry_name") or ""),
        "executable_hint": str(details.get("executable_hint") or ""),
        "prefetch_hash": str(details.get("prefetch_hash") or ""),
        "artifact_type": str(details.get("artifact_type") or ""),
        "source_index": details.get("source_index", ""),
    }
    manifest_payload = {
        "manifest_version": "prefetch-execution-depth-manifest-v1",
        "parser_version": PARSER_VERSION,
        "commercial_batch_id": "commercial-uplift-016-020",
        "item_number": 16,
        "gap_id": "#16",
        "qc_prep_item_number": QC_PREP_PREFETCH_ITEM,
        "qc_prep_item_goal": QC_PREP_PREFETCH_GOAL,
        "qc_prep_contract": dict(QC_PREP_PREFETCH_CONTRACT),
        "artifact_type": str(details.get("artifact_type") or "prefetch-file"),
        "source": {
            "source_path": str(details.get("source_path") or ""),
            "source_sha256": str(hashes.get("sha256") or ""),
            "source_format": str(details.get("source_format") or ""),
            "source_index": details.get("source_index", ""),
            "size": details.get("size", ""),
        },
        "row_identity": row_identity,
        "row_identity_hash": prefetch_stable_sha256(row_identity),
        "format_validation": {
            "binary_format_detected": bool(details.get("binary_format_detected")),
            "scca_signature": bool(checks.get("has_scca_signature")),
            "prefetch_version": int(details.get("prefetch_version") or 0),
            "layout_name": str(version_metadata.get("layout_name") or ""),
            "windows_family": str(version_metadata.get("windows_family") or ""),
            "supported_common_layout": bool(version_metadata.get("supported_common_layout")),
            "declared_file_size": int(details.get("declared_file_size") or checks.get("declared_file_size") or 0),
            "actual_file_size": int(checks.get("actual_file_size") or details.get("size") or 0),
            "file_size_matches_declared": checks.get("file_size_matches_declared"),
            "section_bounds_profile_hash": str(section_profile.get("section_profile_hash") or ""),
            "section_bounds_status": str(section_profile.get("bounds_status") or ""),
            "section_count_declared": int(section_profile.get("section_count_declared") or 0),
            "declared_sections_within_file": bool(section_profile.get("declared_sections_within_file")),
        },
        "execution_counters": {
            "run_count": int(details.get("run_count") or 0),
            "run_count_present": bool(checks.get("run_count_present")),
            "run_count_plausible": bool(checks.get("run_count_plausible")),
            "last_run_at": str(details.get("last_run_at") or ""),
            "last_run_times": list(details.get("last_run_times") or [])[:16],
            "last_run_time_count": int(checks.get("last_run_time_count") or len(list(details.get("last_run_times") or []))),
            "last_run_times_not_future": bool(checks.get("last_run_times_not_future")),
        },
        "referenced_file_metrics": {
            "referenced_path_count": len(referenced_paths) or int(details.get("referenced_path_count") or 0),
            "referenced_paths_preview": referenced_paths[:25],
            "volume_candidate_count": int(details.get("volume_candidate_count") or 0),
            "volume_candidates": [dict(item) for item in details.get("volume_candidates") or [] if isinstance(item, Mapping)][:25],
            "file_reference_candidate_count": int(details.get("file_reference_candidate_count") or 0),
            "file_reference_candidates": [
                dict(item) for item in details.get("file_reference_candidates") or [] if isinstance(item, Mapping)
            ][:25],
            "file_metrics_section_status": prefetch_section_status(section_profile, "file_metrics_array"),
            "filename_strings_section_status": prefetch_section_status(section_profile, "filename_strings"),
            "volume_information_section_status": prefetch_section_status(section_profile, "volume_information"),
            "full_file_metrics_decoded": bool(checks.get("full_file_metrics_decoded")),
            "mft_file_reference_decode_available": bool(PREFETCH_NATIVE_CAPABILITIES["mft_file_reference_decode"]),
            "authoritative_volume_table_decoded": bool(checks.get("full_volume_table_decoded")),
        },
        "section_bounds": {
            "profile_version": str(section_profile.get("profile_version") or ""),
            "bounds_status": str(section_profile.get("bounds_status") or ""),
            "section_count_declared": int(section_profile.get("section_count_declared") or 0),
            "declared_sections_within_file": bool(section_profile.get("declared_sections_within_file")),
            "section_profile_hash": str(section_profile.get("section_profile_hash") or ""),
            "sections": [dict(item) for item in section_profile.get("sections") or [] if isinstance(item, Mapping)],
            "decode_boundary": str(section_profile.get("decode_boundary") or ""),
        },
        "compression": {
            "detected": bool(compression.get("detected")),
            "format": str(compression.get("format") or ""),
            "declared_uncompressed_size": int(compression.get("declared_uncompressed_size") or 0),
            "decompression_status": str(compression.get("decompression_status") or ""),
            "decompressed_by_rapidforensic": bool(checks.get("compressed_prefetch_decompressed")),
        },
        "citation_refs": [
            {
                "kind": "prefetch-source-file",
                "source_path": str(details.get("source_path") or ""),
                "source_sha256": str(hashes.get("sha256") or ""),
            },
            {
                "kind": "prefetch-header-layout",
                "prefetch_version": int(details.get("prefetch_version") or 0),
                "layout_name": str(version_metadata.get("layout_name") or ""),
            },
            {
                "kind": "prefetch-execution-counters",
                "run_count": int(details.get("run_count") or 0),
                "last_run_at": str(details.get("last_run_at") or ""),
            },
            {
                "kind": "prefetch-reference-candidates",
                "referenced_path_count": len(referenced_paths) or int(details.get("referenced_path_count") or 0),
                "volume_candidate_count": int(details.get("volume_candidate_count") or 0),
            },
            {
                "kind": "prefetch-section-bounds",
                "bounds_status": str(section_profile.get("bounds_status") or ""),
                "section_profile_hash": str(section_profile.get("section_profile_hash") or ""),
            },
            {
                "kind": "prefetch-compression-state",
                "format": str(compression.get("format") or ""),
                "decompression_status": str(compression.get("decompression_status") or ""),
            },
        ],
        "reportability": {
            "allowed_use": reportability["allowed_use"],
            "decision": reportability["decision"],
            "ready_for_court_report": bool(report_grade.get("ready_for_court_report")),
            "commercial_grade_ready": False,
            "execution_claim_requires_correlation": True,
            "file_metrics_complete": bool(checks.get("full_file_metrics_decoded")),
            "blockers": reportability["blockers"],
        },
        "required_before_commercial_grade": [
            "interpret trace-chain entries (currently counted and bounds-checked only)",
            "diff run counts, timestamps, paths, and volume data against PECmd or trusted known-answer corpus",
            "correlate execution claim with Amcache, BAM/DAM, SRUM, EVTX, MFT, or USN evidence",
        ],
    }
    manifest_payload["manifest_sha256"] = prefetch_stable_sha256(manifest_payload)
    return manifest_payload


def prefetch_section_status(section_profile: Mapping[str, object], section_name: str) -> str:
    for section in section_profile.get("sections") or []:
        if isinstance(section, Mapping) and section.get("section") == section_name:
            return str(section.get("bounds_status") or "")
    return ""


def prefetch_core_accuracy_gates(details: Mapping[str, object]) -> list[dict[str, object]]:
    checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    version_metadata = (
        details.get("prefetch_version_metadata")
        if isinstance(details.get("prefetch_version_metadata"), Mapping)
        else {}
    )
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    trusted_diff = (
        details.get("prefetch_trusted_diff")
        if isinstance(details.get("prefetch_trusted_diff"), Mapping)
        else {}
    )
    section_profile = (
        details.get("prefetch_section_bounds_profile")
        if isinstance(details.get("prefetch_section_bounds_profile"), Mapping)
        else {}
    )
    evidence_refs = [
        f"source_path:{details.get('source_path', '')}",
        f"source_index:{details.get('source_index', '')}",
    ]
    if hashes.get("sha256"):
        evidence_refs.append(f"source_sha256:{hashes['sha256']}")

    satisfied: list[str] = []
    if checks.get("has_scca_signature") or details.get("binary_format_detected"):
        satisfied.append("SCCA/header validation")
    if version_metadata.get("supported_common_layout"):
        satisfied.append("version-specific section offsets")
    if checks.get("run_count_present") or checks.get("last_run_times_present") or details.get("last_run_times"):
        satisfied.append("run count and last-run timestamps")
    if details.get("volume_candidates") or details.get("file_reference_candidates") or details.get("referenced_path"):
        satisfied.append("volume/file metrics")
    if checks.get("compressed_prefetch_status_recorded") or details.get("prefetch_compression"):
        satisfied.append("compressed PF handling")
    if section_profile.get("section_profile_hash") or checks.get("section_bounds_profile_emitted"):
        satisfied.append("section bounds profile")
    if trusted_diff.get("status") == "pass":
        satisfied.append("trusted Prefetch parser diff pass")
    return [build_accuracy_gate(16, satisfied_checks=satisfied, evidence_refs=evidence_refs)]
