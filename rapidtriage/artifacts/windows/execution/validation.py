"""Validation checks, report-grade assessment, and reportability of execution rows."""

from __future__ import annotations

import re
from collections.abc import Mapping

from ....core.command_terms import term_in
from .constants import (
    EXECUTION_DIFF_REQUIRED_FIELDS_BY_FAMILY,
    EXECUTION_REPORT_GRADE_BLOCKERS,
    SUSPICIOUS_COMMAND_TERMS,
)
from .values import first_hash_value


def execution_artifact_validation_profile(
    *,
    artifact_family: str,
    validation_checks: Mapping[str, object],
    report_grade: Mapping[str, object],
    evidence_fields: Mapping[str, object],
) -> dict[str, object]:
    family_caveats = {
        "amcache": "presence/install/execution-related pivot, not standalone execution proof",
        "shimcache-appcompatcache": "presence/cache-order pivot; never standalone proof of execution",
        "bam-dam": "recent execution pivot that still needs ControlSet/SID and cross-artifact correlation",
        "srum-srudb-ese": "resource/network/application usage pivot requiring ESE row-level validation",
    }
    return {
        "profile_version": "execution-artifact-validation-v1",
        "commercial_batch_id": "commercial-uplift-011-015",
        "item_number": 15,
        "artifact_family": artifact_family,
        "normalized_row_contract": {
            "source_path_required": True,
            "parser_version_required": True,
            "timestamp_semantics_required": True,
            "execution_caveat_required": True,
            "correlation_targets_required": True,
            "validation_matrix_required": True,
        },
        "evidence_fields": dict(evidence_fields),
        "validation_summary": {
            "passed_check_count": sum(1 for value in validation_checks.values() if bool(value)),
            "failed_check_names": sorted(str(key) for key, value in validation_checks.items() if not bool(value)),
            "report_grade_status": str(report_grade.get("status") or ""),
        },
        "analyst_caveat": family_caveats.get(artifact_family, "execution artifact requires source-specific validation"),
        "required_before_report": [
            "cross-correlate with at least one independent execution artifact family",
            "preserve timestamp semantics and source artifact limitation wording in report citations",
            "diff critical rows against trusted parser output or known-answer fixtures",
            "validate Windows build/version-specific binary layouts where native decoding is used",
        ],
        "large_data_controls": {
            "normalized_row_is_small": True,
            "raw_binary_payloads_are_not_expanded": True,
            "safe_for_case_db_indexing": True,
        },
        "report_grade_ready": bool(report_grade.get("report_grade_ready")),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": sorted(set(report_grade.get("blockers") or []) | {"execution-artifact-trusted-diff-required"}),
    }


def execution_reportability_decision(
    *,
    artifact_type: str,
    artifact_scope: str,
    report_grade: Mapping[str, object],
    validation_checks: Mapping[str, object],
) -> dict[str, object]:
    gap_ids = execution_gap_ids(artifact_type)
    gap_id = gap_ids[0] if gap_ids else "#10"
    blockers = set(str(item) for item in report_grade.get("blockers") or [])
    if artifact_type == "amcache-entry":
        allowed_use = "program-presence-install-execution-related-pivot"
        decision = "do-not-report-as-standalone-execution"
        blockers.add("amcache-timestamp-semantics-validation-required")
    elif artifact_type == "shimcache-entry":
        allowed_use = "program-presence-cache-order-pivot"
        decision = "do-not-report-as-execution-proof"
        blockers.add("shimcache-not-proof-of-execution")
    elif artifact_type == "bam-entry":
        allowed_use = "recent-execution-pivot-corroborate-before-testimony"
        decision = "report-only-with-correlation"
        blockers.add("bam-dam-native-system-hive-validation-required")
    else:
        allowed_use = "srum-usage-triage-pivot"
        decision = "do-not-report-native-row-as-decoded-fact"
        blockers.add("srum-native-row-decoder-validation-required")
    if validation_checks.get("requires_second_parser_validation") or validation_checks.get("requires_srum_parser"):
        blockers.add("trusted-tool-diff-required")
    return {
        "profile_version": "windows-execution-reportability-decision-v1",
        "commercial_gap_id": gap_id,
        "artifact_type": artifact_type,
        "artifact_scope": artifact_scope,
        "decision": decision,
        "allowed_use": allowed_use,
        "standalone_execution_proof": artifact_type == "bam-entry" and not bool(validation_checks.get("requires_correlation")),
        "blockers": sorted(blockers),
        "required_before_report": [
            "source hash and parser version captured",
            "artifact-specific timestamp semantics validated",
            "trusted-tool or known-answer diff attached",
            "correlated with at least one independent execution artifact where semantics require it",
        ],
    }


def execution_validation_checks(
    artifact_type: str,
    executable_path: str,
    timestamp: str,
    values: Mapping[str, str],
) -> dict[str, object]:
    return {
        "artifact_type": artifact_type,
        "has_executable_path": bool(executable_path),
        "has_timestamp": bool(timestamp),
        "has_hash": bool(first_hash_value(values, 40)),
        "source_value_count": len(values),
        "requires_correlation": artifact_type in {"amcache-entry", "shimcache-entry"},
        "correlation_targets": execution_correlation_targets(artifact_type),
    }


def execution_validation_matrix(checks: Mapping[str, object]) -> list[dict[str, object]]:
    labels = {
        "has_executable_path": ("Executable path", "high"),
        "has_timestamp": ("Timestamp", "high"),
        "has_hash": ("Hash", "medium"),
        "has_hash_candidates": ("Hash candidates", "medium"),
        "has_path_candidates": ("Path candidates", "medium"),
        "has_sha1_candidates": ("SHA1 candidates", "medium"),
        "has_row_cluster_candidates": ("Amcache row cluster candidates", "medium"),
        "has_row_cluster_candidate": ("Amcache row cluster candidate", "medium"),
        "has_source_offsets": ("Source offsets", "medium"),
        "has_source_offset": ("Source offset", "medium"),
        "has_nearby_metadata_candidates": ("Nearby metadata candidates", "medium"),
        "has_srum_row_cluster_context": ("SRUM row cluster context", "medium"),
        "has_srum_field_presence_profile": ("SRUM field presence profile", "medium"),
        "has_native_binary_path_candidates": ("Native binary path candidates", "medium"),
        "has_cache_order": ("Cache order", "medium"),
        "native_binary_layout_decoding_available": ("Native binary layout decoding", "critical"),
        "has_app_id": ("Application ID", "high"),
        "has_user": ("User", "medium"),
        "has_user_or_sid": ("User or SID", "medium"),
        "has_network_counters": ("Network counters", "high"),
        "has_resource_counters": ("Resource counters", "medium"),
        "has_counter_candidates": ("Counter candidates", "high"),
        "has_timestamp_candidate": ("Timestamp candidate", "high"),
        "has_url": ("URL", "medium"),
        "has_path_pivots": ("Path pivots", "medium"),
        "has_url_pivots": ("URL pivots", "medium"),
        "ese_header_readable": ("ESE header readable", "critical"),
        "ese_signature_valid": ("ESE signature valid", "critical"),
        "native_srudb_page_size_plausible": ("SRUDB page size plausible", "high"),
        "native_srudb_file_size_page_aligned": ("SRUDB file size page aligned", "medium"),
        "has_native_srum_table_candidates": ("Native SRUM table candidates", "medium"),
        "has_native_srum_row_candidates": ("Native SRUM row candidates", "medium"),
        "row_level_decoding_available": ("Row-level decoding", "critical"),
        "native_table_catalog_decoding_available": ("Native table catalog decoding", "critical"),
        "native_schema_decoding_available": ("Native schema decoding", "critical"),
        "counter_fields_normalized": ("Counter fields normalized", "medium"),
        "requires_correlation": ("Correlation required", "high"),
        "requires_second_parser_validation": ("Second parser validation", "high"),
        "requires_srum_parser": ("SRUM parser validation", "critical"),
        "source_tool_export_validation_required": ("Source tool export validation", "high"),
    }
    matrix: list[dict[str, object]] = []
    for key, value in checks.items():
        if key in {"artifact_type", "source_value_count", "correlation_targets"} or key.endswith("_count"):
            continue
        label, severity = labels.get(key, (key.replace("_", " "), "medium"))
        negative_requirement = key.startswith("requires_") or key.endswith("_required")
        passed = bool(value)
        if negative_requirement:
            passed = not bool(value)
        matrix.append(
            {
                "id": key.replace("_", "-"),
                "label": label,
                "passed": passed,
                "severity": severity,
                "detail": value,
            }
        )
    return matrix


def execution_report_grade_assessment(
    validation_matrix: list[dict[str, object]],
    *,
    validation_required: bool,
    gap_ids: list[str],
    extra_blockers: list[str],
) -> dict[str, object]:
    failed = [str(item.get("id")) for item in validation_matrix if not item.get("passed")]
    blockers = set(EXECUTION_REPORT_GRADE_BLOCKERS)
    blockers.update(f"validation-check-failed:{item}" for item in failed)
    blockers.update(extra_blockers)
    if validation_required:
        blockers.add("execution-artifact-validation-required")
    return {
        "report_grade_ready": False,
        "status": "validation-required" if failed else "triage-checks-passed-report-grade-blocked",
        "blockers": sorted(blockers),
        "validated_strengths": [str(item.get("id")) for item in validation_matrix if item.get("passed")],
        "commercial_gap_ids": gap_ids,
        "next_validation_step": (
            "Correlate execution signals with Prefetch, SRUM, BAM/DAM, Amcache, ShimCache, Event Logs, and "
            "known-answer parser output before making report-grade execution conclusions."
        ),
    }


def execution_diff_required_fields(artifact_family: str) -> list[str]:
    normalized_family = re.sub(r"[^a-z0-9-]+", "-", str(artifact_family or "").strip().lower()).strip("-")
    for family, fields in EXECUTION_DIFF_REQUIRED_FIELDS_BY_FAMILY.items():
        if normalized_family == family or family in normalized_family:
            return list(fields)
    return []


def execution_gap_ids(artifact_type: str) -> list[str]:
    if artifact_type in {"amcache-entry", "amcache-hive"}:
        return ["#7"]
    if artifact_type == "shimcache-entry":
        return ["#8"]
    if artifact_type == "bam-entry":
        return ["#9"]
    if artifact_type.startswith("srum-"):
        return ["#10"]
    return ["#7", "#8", "#9", "#10"]


def execution_review_goal(artifact_type: str) -> str:
    if artifact_type == "amcache-entry":
        return "Amcache program presence/install/execution-related evidence"
    if artifact_type == "shimcache-entry":
        return "ShimCache/AppCompatCache program presence caveated evidence"
    if artifact_type == "bam-entry":
        return "BAM/DAM last-execution candidate evidence"
    if artifact_type.startswith("srum-"):
        return "SRUM application/network/resource usage evidence"
    return "Windows execution artifact"


def execution_correlation_targets(artifact_type: str) -> list[str]:
    if artifact_type == "bam-entry":
        return ["Prefetch", "SRUM", "UserAssist", "EventLog 4688/Sysmon 1"]
    if artifact_type == "shimcache-entry":
        return ["Amcache", "Prefetch", "BAM/DAM", "MFT"]
    if artifact_type == "amcache-entry":
        return ["ShimCache", "Prefetch", "BAM/DAM", "SRUM"]
    if artifact_type == "userassist-entry":
        return ["Prefetch", "BAM/DAM", "ShellBags", "Recent Files"]
    return []


def execution_risk_flags(artifact_type: str, executable_path: str, values: Mapping[str, str]) -> list[str]:
    haystack = " ".join([executable_path, *values.keys(), *values.values()]).lower()
    flags = [f"suspicious-command:{term}" for term in SUSPICIOUS_COMMAND_TERMS if term_in(term, haystack)]
    flags.extend(execution_path_risk_flags(executable_path))
    if artifact_type == "shimcache-entry":
        flags.append("shimcache-not-proof-of-execution")
    if artifact_type == "bam-entry":
        flags.append("bam-execution-indicator")
    return sorted(set(flags))


def execution_path_risk_flags(path: str) -> list[str]:
    lowered = path.lower()
    flags: list[str] = []
    if "\\appdata\\" in lowered or "\\temp\\" in lowered:
        flags.append("user-writable-execution-path")
    if any(term.split()[0] in lowered for term in SUSPICIOUS_COMMAND_TERMS):
        flags.append("suspicious-executable-name")
    return flags
