"""Analyst review profiles, core accuracy gates, and uplift evidence of execution rows."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ....core.forensic_accuracy import build_accuracy_gate
from ..ese import ESE_SCAN_READ_SIZE
from .constants import (
    EXECUTION_ANALYST_REVIEW_CATALOG,
    EXECUTION_DIFF_COMPARE_FIELDS,
    EXECUTION_NATIVE_CAPABILITIES,
    EXECUTION_TRUSTED_TOOL_HINTS,
    MAX_NATIVE_AMCACHE_SCAN_BYTES,
    MAX_NATIVE_BAM_DAM_SCAN_BYTES,
    MAX_NATIVE_SHIMCACHE_SCAN_BYTES,
    QC_PREP_EXECUTION_ITEM_NUMBERS,
)
from .validation import (
    execution_correlation_targets,
    execution_diff_required_fields,
    execution_gap_ids,
    execution_reportability_decision,
    execution_validation_matrix,
)
from .values import bounded_execution_value, stable_execution_json_sha256


def execution_native_depth_family(artifact_type: str) -> str:
    if artifact_type in {"amcache-entry", "amcache-hive", "amcache-schema-row"}:
        return "amcache"
    if artifact_type in {"shimcache-entry", "shimcache-schema-entry"}:
        return "shimcache-appcompatcache"
    if artifact_type in {"bam-entry", "bam-schema-entry"}:
        return "bam-dam"
    if artifact_type in {"userassist-entry", "userassist-schema-entry"}:
        return "userassist"
    if artifact_type.startswith("srum-"):
        return "srum"
    return "windows-execution"


def execution_native_depth_level(artifact_type: str, source_format: str) -> str:
    if source_format == "reg":
        return "registry-export-mapping"
    if artifact_type == "amcache-hive" or source_format == "amcache-hive":
        return "native-amcache-hive-string-pivot"
    if "shimcache" in source_format:
        return "native-system-hive-appcompatcache-string-pivot"
    if "bam-dam" in source_format:
        return "native-system-hive-bam-dam-string-pivot"
    if artifact_type.startswith("srum-"):
        if "native" in source_format or "srudb" in source_format or "database" in artifact_type:
            return "native-srudb-ese-header-string-pivot"
        return "source-tool-export-normalization"
    return "source-specific-execution-pivot"


def execution_native_depth_blockers(artifact_family: str, validation_checks: Mapping[str, object]) -> list[str]:
    blockers = {"execution-artifact-trusted-diff-required", "known-answer-execution-artifact-validation-required"}
    if artifact_family == "amcache" and (
        not EXECUTION_NATIVE_CAPABILITIES["native_amcache_schema_decode"]
        or validation_checks.get("native_schema_decoding_available") is not True
    ):
        blockers.add("native-amcache-schema-decoding-required")
    if artifact_family == "shimcache-appcompatcache" and (
        not EXECUTION_NATIVE_CAPABILITIES["native_shimcache_binary_decode"]
        or validation_checks.get("native_binary_layout_decoding_available") is not True
    ):
        blockers.add("native-appcompatcache-layout-decoding-required")
    if artifact_family == "bam-dam" and (
        not EXECUTION_NATIVE_CAPABILITIES["native_bam_system_hive_decode"]
        or validation_checks.get("native_binary_layout_decoding_available") is not True
    ):
        blockers.add("native-system-hive-bam-decoding-required")
    if artifact_family == "srum":
        if not EXECUTION_NATIVE_CAPABILITIES["native_ese_catalog_decode"]:
            blockers.add("native-ese-catalog-decoding-required")
        if (
            not EXECUTION_NATIVE_CAPABILITIES["native_srum_page_row_decode"]
            or validation_checks.get("row_level_decoding_available") is not True
        ):
            blockers.add("native-ese-page-row-decoding-required")
    if validation_checks.get("requires_second_parser_validation") or validation_checks.get("requires_srum_parser"):
        blockers.add("trusted-tool-row-diff-required")
    if validation_checks.get("requires_correlation"):
        blockers.add("cross-artifact-correlation-required")
    return sorted(blockers)


def execution_native_depth_requirements(artifact_family: str) -> list[str]:
    requirements = {
        "amcache": [
            "map Windows build-specific Amcache.hve schema families",
            "decode InventoryApplicationFile/InventoryApplication row fields natively",
            "validate path, SHA1, publisher, timestamp semantics against AmcacheParser or known-answer fixtures",
        ],
        "shimcache-appcompatcache": [
            "select AppCompatCache binary layout by Windows build",
            "preserve cache order and not-proof-of-execution warning",
            "validate decoded entries against AppCompatCacheParser/RECmd output",
        ],
        "bam-dam": [
            "decode SYSTEM hive BAM/DAM binary values by ControlSet and Windows build",
            "validate SID, device path, FILETIME, and source offsets",
            "correlate recent-execution claims with Prefetch, SRUM, UserAssist, or Event Logs",
        ],
        "srum": [
            "decode ESE catalog, table pages, and tagged columns",
            "map SRUM table GUIDs by Windows build",
            "validate app/user/timestamp/counter semantics against SrumECmd or libesedb fixtures",
        ],
        "userassist": [
            "decode ROT13 value names under UserAssist Count keys",
            "decode Win7 72-byte and WinXP 16-byte value layouts",
            "validate run/focus counters and FILETIME semantics against regipy or known-answer fixtures",
        ],
    }
    return requirements.get(artifact_family, ["validate source-specific execution artifact semantics"])


def execution_native_depth_profile(
    *,
    artifact_type: str,
    source_format: str,
    validation_checks: Mapping[str, object],
    report_grade: Mapping[str, object],
    evidence_fields: Mapping[str, object],
) -> dict[str, object]:
    artifact_family = execution_native_depth_family(artifact_type)
    normalized_type = "amcache-entry" if artifact_type == "amcache-hive" else artifact_type
    validation_matrix = execution_validation_matrix(validation_checks)
    reportability_decision = execution_reportability_decision(
        artifact_type=normalized_type,
        artifact_scope=source_format or artifact_type,
        report_grade=report_grade,
        validation_checks=validation_checks,
    )
    profile: dict[str, object] = {
        "profile_version": "windows-execution-native-depth-profile-v1",
        "commercial_batch_id": "commercial-uplift-006-010",
        "artifact_type": artifact_type,
        "artifact_family": artifact_family,
        "source_format": source_format,
        "current_decode_level": execution_native_depth_level(artifact_type, source_format),
        "commercial_gap_ids": execution_gap_ids(artifact_type),
        "qc_prep_item_number": QC_PREP_EXECUTION_ITEM_NUMBERS.get(
            artifact_type,
            25 if artifact_type.startswith("srum-") else 0,
        ),
        "source_locator": {
            "source_path": str(evidence_fields.get("source_path") or ""),
            "source_key": str(evidence_fields.get("source_key") or ""),
            "source_index": evidence_fields.get("source_index", ""),
            "source_offset": evidence_fields.get("source_offset", ""),
            "source_sha256": str(evidence_fields.get("source_sha256") or ""),
        },
        "implemented_native_depth": {
            "registry_export_mapping": source_format == "reg",
            "bounded_native_string_pivots": source_format != "reg" or artifact_type.startswith("srum-"),
            "stable_row_or_citation_manifest": bool(
                evidence_fields.get("amcache_row_manifest_hash")
                or evidence_fields.get("shimcache_row_manifest_hash")
                or evidence_fields.get("bam_dam_row_manifest_hash")
                or evidence_fields.get("srum_report_citation_manifest_hash")
            ),
            "timestamp_semantics_labeled": bool(evidence_fields.get("timestamp") or evidence_fields.get("timestamp_source")),
            "source_offset_preserved": evidence_fields.get("source_offset") not in ("", None),
            "native_schema_or_layout_decode": (
                (
                    bool(EXECUTION_NATIVE_CAPABILITIES["native_amcache_schema_decode"])
                    and validation_checks.get("native_schema_decoding_available") is True
                )
                if artifact_family == "amcache"
                else (
                    bool(EXECUTION_NATIVE_CAPABILITIES["native_shimcache_binary_decode"])
                    and validation_checks.get("native_binary_layout_decoding_available") is True
                )
                if artifact_family == "shimcache-appcompatcache"
                else (
                    bool(EXECUTION_NATIVE_CAPABILITIES["native_bam_system_hive_decode"])
                    and validation_checks.get("native_binary_layout_decoding_available") is True
                )
                if artifact_family == "bam-dam"
                else (
                    bool(EXECUTION_NATIVE_CAPABILITIES["native_srum_page_row_decode"])
                    and validation_checks.get("row_level_decoding_available") is True
                )
                if artifact_family == "srum"
                else False
            ),
        },
        "os_version_native_requirements": execution_native_depth_requirements(artifact_family),
        "trusted_diff_contract": {
            "trusted_tools": list(EXECUTION_TRUSTED_TOOL_HINTS),
            "required_fields": execution_diff_required_fields(artifact_family),
            "compare_fields": list(EXECUTION_DIFF_COMPARE_FIELDS),
            "row_level_diff_required": True,
        },
        "validation_summary": {
            "passed_validation_matrix_ids": [
                str(item.get("id")) for item in validation_matrix if isinstance(item, Mapping) and item.get("passed")
            ],
            "failed_validation_matrix_ids": [
                str(item.get("id")) for item in validation_matrix if isinstance(item, Mapping) and not item.get("passed")
            ],
            "report_grade_status": str(report_grade.get("status") or ""),
        },
        "blocked_native_decode_gates": execution_native_depth_blockers(artifact_family, validation_checks),
        "reportability_decision": reportability_decision,
        "commercial_grade_ready": False,
        "next_validation_steps": [
            "attach trusted parser or known-answer row diff output",
            "retain parser version, source hash, source locator, and timestamp semantics in every report citation",
            "promote to commercial-grade only after OS-version native decode and broad fixture validation pass",
        ],
    }
    profile["profile_sha256"] = stable_execution_json_sha256(
        {key: value for key, value in profile.items() if key != "profile_sha256"}
    )
    return profile


def execution_analyst_review_profile(
    *,
    artifact_type: str,
    source_format: str,
    validation_checks: Mapping[str, object],
    report_grade: Mapping[str, object],
    risk_flags: Sequence[str] | None = None,
    evidence_fields: Mapping[str, object] | None = None,
) -> dict[str, object]:
    catalog = EXECUTION_ANALYST_REVIEW_CATALOG.get(artifact_type) or {
        "severity": "info",
        "summary": "Windows execution-related artifact requiring source-specific validation.",
        "evidence_interpretation": "execution-related pivot",
        "not_proof_of": ["standalone execution without corroboration"],
        "primary_pivots": ["executable_path", "timestamp", "user_sid"],
        "correlation_targets": execution_correlation_targets(artifact_type),
        "analyst_questions": [
            "What independent artifact can corroborate this row?",
            "Are timestamp semantics and parser limitations preserved?",
            "Does a trusted parser or known-answer fixture confirm the row?",
        ],
        "risk_tags": ["execution-review"],
    }
    evidence_fields = dict(evidence_fields or {})
    source_values: dict[str, object] = {}
    for pivot in catalog.get("primary_pivots", []):
        pivot_name = str(pivot)
        value = evidence_fields.get(pivot_name)
        if value not in ("", None, [], {}):
            source_values[pivot_name] = bounded_execution_value(value)

    blockers = sorted(
        set(str(item) for item in report_grade.get("blockers", []) if str(item))
        | {"execution-artifact-trusted-diff-required"}
    )
    failed_checks = sorted(str(key) for key, value in validation_checks.items() if not bool(value))
    native_depth_profile = execution_native_depth_profile(
        artifact_type=artifact_type,
        source_format=source_format,
        validation_checks=validation_checks,
        report_grade=report_grade,
        evidence_fields=evidence_fields,
    )
    return {
        "profile_version": "execution-analyst-review-profile-v1",
        "artifact_type": artifact_type,
        "source_format": source_format,
        "severity": str(catalog.get("severity") or "info"),
        "summary": str(catalog.get("summary") or ""),
        "evidence_interpretation": str(catalog.get("evidence_interpretation") or ""),
        "not_proof_of": list(catalog.get("not_proof_of") or []),
        "analyst_questions": list(catalog.get("analyst_questions") or []),
        "primary_pivots": list(catalog.get("primary_pivots") or []),
        "source_field_values": source_values,
        "correlation_targets": list(catalog.get("correlation_targets") or execution_correlation_targets(artifact_type)),
        "risk_tags": sorted(set([str(item) for item in catalog.get("risk_tags", [])] + [str(item) for item in risk_flags or []])),
        "validation_required": bool(report_grade.get("status") != "report-grade-ready" or failed_checks),
        "failed_validation_checks": failed_checks,
        "report_grade_ready": bool(report_grade.get("report_grade_ready")),
        "commercial_blockers": blockers,
        "native_depth_profile": native_depth_profile,
        "native_depth_profile_hash": native_depth_profile["profile_sha256"],
        "report_guidance": (
            "Use this row as an execution/resource-usage review pivot. Final reporting requires source hash, "
            "timestamp semantics, parser limitation wording, and trusted parser or known-answer validation."
        ),
    }


def execution_core_accuracy_gates(artifact_type: str, details: Mapping[str, object]) -> list[dict[str, object]]:
    checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    evidence_refs = [
        f"source_path:{details.get('source_path', '')}",
        f"source_index:{details.get('source_index', '')}",
    ]
    if hashes.get("sha256"):
        evidence_refs.append(f"source_sha256:{hashes['sha256']}")
    amcache_manifest_hash = str(details.get("amcache_row_manifest_hash") or "")
    if amcache_manifest_hash:
        evidence_refs.append(f"amcache_row_manifest_sha256:{amcache_manifest_hash}")
    shimcache_manifest_hash = str(details.get("shimcache_row_manifest_hash") or "")
    if shimcache_manifest_hash:
        evidence_refs.append(f"shimcache_row_manifest_sha256:{shimcache_manifest_hash}")
    bam_dam_manifest_hash = str(details.get("bam_dam_row_manifest_hash") or "")
    if bam_dam_manifest_hash:
        evidence_refs.append(f"bam_dam_row_manifest_sha256:{bam_dam_manifest_hash}")
    srum_manifest_hash = str(details.get("srum_report_citation_manifest_hash") or "")
    if srum_manifest_hash:
        evidence_refs.append(f"srum_report_citation_manifest_sha256:{srum_manifest_hash}")

    if artifact_type == "amcache-hive":
        artifact_type = "amcache-entry"
    trusted_diff = (
        details.get("execution_trusted_diff")
        if isinstance(details.get("execution_trusted_diff"), Mapping)
        else {}
    )

    if artifact_type == "amcache-entry":
        satisfied: list[str] = []
        if details.get("source_format") or checks.get("native_schema_decoding_available") is not None:
            satisfied.append("schema-version detection")
        if details.get("executable_path") or details.get("sha1") or details.get("sha1_candidates") or details.get("publisher"):
            satisfied.append("path/hash/publisher extraction")
        if details.get("source_offset") or checks.get("has_row_cluster_candidate") or checks.get("has_row_cluster_candidates"):
            satisfied.append("bounded Amcache row-cluster provenance")
        if amcache_manifest_hash:
            satisfied.append("stable Amcache row manifest")
        if details.get("timestamp_source") or checks.get("has_timestamp") or checks.get("requires_second_parser_validation"):
            satisfied.append("timestamp source labeling")
        satisfied.append("execution caveat wording")
        if checks.get("requires_second_parser_validation") or not EXECUTION_NATIVE_CAPABILITIES["native_amcache_schema_decode"]:
            satisfied.append("deleted/legacy schema fallback warnings")
        if trusted_diff.get("status") == "pass":
            satisfied.append("trusted Amcache parser diff pass")
        return [build_accuracy_gate(7, satisfied_checks=satisfied, evidence_refs=evidence_refs)]

    if artifact_type == "shimcache-entry":
        satisfied = []
        if checks.get("requires_correlation") or not EXECUTION_NATIVE_CAPABILITIES["native_shimcache_binary_decode"]:
            satisfied.append("OS layout selection")
        if details.get("executable_path") or details.get("timestamp"):
            satisfied.append("path/timestamp/flag decoding")
        if details.get("source_offset") is not None or checks.get("has_source_offset") or checks.get("has_source_offsets"):
            satisfied.append("bounded native AppCompatCache path provenance")
        if details.get("cache_order") is not None or checks.get("has_cache_order"):
            satisfied.append("cache order preservation")
        if details.get("source_key") or details.get("source_index", "") != "":
            satisfied.append("entry order preservation")
        if shimcache_manifest_hash:
            satisfied.append("stable ShimCache row manifest")
        satisfied.append("not-proof-of-execution warning")
        if EXECUTION_NATIVE_CAPABILITIES["native_shimcache_binary_decode"]:
            satisfied.append("malformed binary bounds checks")
        if trusted_diff.get("status") == "pass":
            satisfied.append("trusted ShimCache parser diff pass")
        return [build_accuracy_gate(8, satisfied_checks=satisfied, evidence_refs=evidence_refs)]

    if artifact_type == "bam-entry":
        satisfied = []
        if details.get("user_sid") or checks.get("has_user"):
            satisfied.append("SID extraction")
        if details.get("device_path") or details.get("executable_path"):
            satisfied.append("device path normalization")
        if details.get("timestamp") or checks.get("has_timestamp"):
            satisfied.append("FILETIME validity")
        if details.get("source_offset") is not None or checks.get("has_source_offset"):
            satisfied.append("bounded native BAM/DAM path provenance")
        if bam_dam_manifest_hash:
            satisfied.append("stable BAM/DAM row manifest")
        if "CurrentControlSet" in str(details.get("source_key") or ""):
            satisfied.append("ControlSet attribution")
        satisfied.append("execution-semantics warning")
        if trusted_diff.get("status") == "pass":
            satisfied.append("trusted BAM/DAM parser diff pass")
        return [build_accuracy_gate(9, satisfied_checks=satisfied, evidence_refs=evidence_refs)]

    if artifact_type.startswith("srum-"):
        satisfied = []
        native_validation = (
            details.get("native_srudb_validation")
            if isinstance(details.get("native_srudb_validation"), Mapping)
            else {}
        )
        if native_validation.get("page_size_plausible") or checks.get("ese_signature_valid"):
            satisfied.append("ESE header/page-size validation")
        if details.get("table_family") or details.get("table_candidate_count") or checks.get("has_native_srum_table_candidates"):
            satisfied.append("catalog/table mapping")
        if details.get("counter_candidates") or details.get("bytes_sent") or details.get("bytes_received") or checks.get("has_counter_candidates"):
            satisfied.append("tagged column decoding")
        if details.get("timestamp") or checks.get("has_timestamp_candidate") or details.get("energy_usage") or details.get("cpu_time"):
            satisfied.append("counter/timestamp semantics")
        if details.get("row_candidate_count") or artifact_type == "srum-row-candidate":
            satisfied.append("native-row confidence scoring")
        if details.get("nearby_string_count") or checks.get("has_srum_row_cluster_context"):
            satisfied.append("bounded SRUM row-cluster context")
        if details.get("field_presence_profile") or checks.get("has_srum_field_presence_profile"):
            satisfied.append("SRUM field presence profile")
        if srum_manifest_hash:
            satisfied.append("stable SRUM citation manifest")
        if details.get("execution_caveat"):
            satisfied.append("SRUM semantics warning")
        if trusted_diff.get("status") == "pass":
            satisfied.append("trusted SRUM parser row diff pass")
        return [build_accuracy_gate(10, satisfied_checks=satisfied, evidence_refs=evidence_refs)]

    return []


def execution_commercial_uplift_evidence(artifact_type: str, details: Mapping[str, object]) -> dict[str, object]:
    matrix = details.get("execution_validation_matrix") if isinstance(details.get("execution_validation_matrix"), list) else []
    report_grade = (
        details.get("execution_report_grade_assessment")
        if isinstance(details.get("execution_report_grade_assessment"), Mapping)
        else {}
    )
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    trusted_diff = (
        details.get("execution_trusted_diff")
        if isinstance(details.get("execution_trusted_diff"), Mapping)
        else {}
    )
    reportability_decision: Mapping[str, object] = {}
    for profile_key in (
        "amcache_schema_profile",
        "shimcache_execution_caveat_profile",
        "bam_dam_decode_profile",
        "srum_ese_validation_profile",
    ):
        profile = details.get(profile_key) if isinstance(details.get(profile_key), Mapping) else {}
        decision = profile.get("reportability_decision") if isinstance(profile.get("reportability_decision"), Mapping) else {}
        if decision:
            reportability_decision = decision
            break
    if not reportability_decision:
        validation_checks = (
            details.get("validation_checks")
            if isinstance(details.get("validation_checks"), Mapping)
            else {}
        )
        reportability_decision = execution_reportability_decision(
            artifact_type="amcache-entry" if artifact_type == "amcache-hive" else artifact_type,
            artifact_scope=str(details.get("source_format") or artifact_type),
            report_grade=report_grade,
            validation_checks=validation_checks,
        )
    gap_ids = execution_gap_ids(artifact_type)
    item_numbers = [int(gap_id.lstrip("#")) for gap_id in gap_ids if gap_id.lstrip("#").isdigit()]
    qc_prep_item_number = QC_PREP_EXECUTION_ITEM_NUMBERS.get(artifact_type, 25 if artifact_type.startswith("srum-") else 0)
    source_refs = [
        f"source_path:{details.get('source_path', '')}",
        f"source_index:{details.get('source_index', '')}",
        f"source_sha256:{hashes.get('sha256', '')}",
        f"source_format:{details.get('source_format', '')}",
        f"amcache_row_manifest_sha256:{details.get('amcache_row_manifest_hash', '')}",
        f"shimcache_row_manifest_sha256:{details.get('shimcache_row_manifest_hash', '')}",
    ]
    bam_dam_manifest_hash = str(details.get("bam_dam_row_manifest_hash") or "")
    if bam_dam_manifest_hash:
        source_refs.append(f"bam_dam_row_manifest_sha256:{bam_dam_manifest_hash}")
    srum_manifest_hash = str(details.get("srum_report_citation_manifest_hash") or "")
    if srum_manifest_hash:
        source_refs.append(f"srum_report_citation_manifest_sha256:{srum_manifest_hash}")
    return {
        "batch_id": "commercial-uplift-006-010",
        "item_numbers": item_numbers,
        "qc_prep_item_numbers": [qc_prep_item_number] if qc_prep_item_number else [],
        "implementation_track": "native-parser-depth",
        "objective": "Expose execution-artifact validation evidence, commercial blockers, and large-data limits on each #7-#10 / QC-prep #22-#25 row.",
        "source_refs": source_refs,
        "passed_validation_matrix_ids": [
            str(item.get("id")) for item in matrix if isinstance(item, Mapping) and item.get("passed")
        ],
        "failed_validation_matrix_ids": [
            str(item.get("id")) for item in matrix if isinstance(item, Mapping) and not item.get("passed")
        ],
        "report_grade_status": str(report_grade.get("status") or ""),
        "reportability_decision": dict(reportability_decision),
        "trusted_diff": {
            "status": str(trusted_diff.get("status") or "not-attached"),
            "trusted_tool": str(trusted_diff.get("trusted_tool") or ""),
            "matched_count": int(trusted_diff.get("matched_count") or 0),
            "mismatch_count": int(trusted_diff.get("mismatch_count") or 0),
            "missing_in_trusted_count": int(trusted_diff.get("missing_in_trusted_count") or 0),
            "extra_in_trusted_count": int(trusted_diff.get("extra_in_trusted_count") or 0),
            "commercial_grade_evidence": bool(trusted_diff.get("commercial_grade_evidence")),
        },
        "commercial_blockers": list(report_grade.get("blockers") or []),
        "large_data_controls": {
            "bounded_native_string_scan_bytes": MAX_NATIVE_AMCACHE_SCAN_BYTES
            if artifact_type in {"amcache-entry", "amcache-hive"}
            else MAX_NATIVE_SHIMCACHE_SCAN_BYTES if artifact_type == "shimcache-entry"
            else MAX_NATIVE_BAM_DAM_SCAN_BYTES if artifact_type == "bam-entry"
            else ESE_SCAN_READ_SIZE if artifact_type.startswith("srum-") else 0,
            "row_level_native_decode_required_for_commercial_claims": artifact_type.startswith("srum-"),
            "native_binary_layout_required_for_commercial_claims": artifact_type in {"shimcache-entry", "bam-entry"},
            "schema_version_matrix_required": artifact_type in {"amcache-entry", "amcache-hive", "shimcache-entry"},
        },
        "next_internal_step": (
            "Add native binary/schema row decoding plus cross-tool known-answer diffs before removing "
            "#7-#10 commercial blockers."
        ),
        "external_evidence_required": True,
    }
