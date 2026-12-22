"""SRUM evidence fields, caveats, validation profile, and citation manifest."""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from ..ese import ESE_SCAN_READ_SIZE
from .constants import (
    EXECUTION_DIFF_COMPARE_FIELDS,
    EXECUTION_NATIVE_CAPABILITIES,
    PARSER_VERSION,
    QC_PREP_EXECUTION_ITEM_NUMBERS,
    SUSPICIOUS_COMMAND_TERMS,
)
from .validation import (
    execution_artifact_validation_profile,
    execution_diff_required_fields,
    execution_reportability_decision,
)
from .values import (
    looks_like_executable_path,
    normalize_execution_path,
    stable_execution_json_sha256,
)


def srum_database_evidence(
    ese_header: Mapping[str, object],
    native_validation: Mapping[str, object],
    table_candidates: list[Mapping[str, object]],
    row_candidates: list[Mapping[str, object]],
    pivots: Mapping[str, object],
) -> dict[str, object]:
    return {
        "ese_signature_valid": bool(ese_header.get("signature_valid")),
        "page_size": int(ese_header.get("page_size") or 0),
        "validation_status": str(native_validation.get("validation_status") or ""),
        "table_candidate_count": len(table_candidates),
        "row_candidate_count": len(row_candidates),
        "path_pivot_count": len(pivots.get("path_candidates") or []),
        "url_pivot_count": len(pivots.get("url_candidates") or []),
        "schema_decode_status": "not-implemented-header-and-string-pivot-only",
        "row_level_decode_status": "not-implemented",
        "report_grade_ready": False,
        "validation_required": True,
    }


def srum_pivot_evidence(candidate_kind: str, candidate_value: str, executable_path: str, url: str) -> dict[str, object]:
    return {
        "candidate_kind": candidate_kind,
        "candidate_value": candidate_value,
        "normalized_path": normalize_execution_path(executable_path),
        "url": url,
        "pivot_basis": "native-ese-string-pivot",
        "counter_decode_status": "not-row-decoded",
        "timestamp_decode_status": "not-row-decoded",
        "validation_required": True,
    }


def srum_row_evidence(candidate: Mapping[str, object]) -> dict[str, object]:
    counters = candidate.get("counter_candidates") if isinstance(candidate.get("counter_candidates"), Mapping) else {}
    field_presence = (
        candidate.get("field_presence_profile")
        if isinstance(candidate.get("field_presence_profile"), Mapping)
        else {}
    )
    return {
        "candidate_basis": str(candidate.get("candidate_basis") or "bounded-native-string-row-cluster"),
        "source_offset": int(candidate.get("source_offset") or 0),
        "source_encoding": str(candidate.get("source_encoding") or ""),
        "cluster_window_bytes": int(candidate.get("cluster_window_bytes") or 0),
        "nearby_string_count": int(candidate.get("nearby_string_count") or 0),
        "nearby_offsets": [int(value) for value in candidate.get("nearby_offsets") or []][:100],
        "table_family": str(candidate.get("table_family") or "unknown"),
        "has_app_id": bool(candidate.get("app_id")),
        "has_timestamp_candidate": bool(candidate.get("timestamp")),
        "field_presence_profile": dict(field_presence),
        "counter_candidate_names": sorted(str(key) for key in counters),
        "counter_candidate_count": len(counters),
        "row_cluster_quality": "multi-string-context" if int(candidate.get("nearby_string_count") or 0) > 1 else "single-string-context",
        "row_level_decode_status": "not-implemented-string-cluster-only",
        "validation_required": True,
        "report_grade_ready": False,
    }


def srum_usage_evidence(
    *,
    artifact_type: str,
    app_id: str,
    user: str,
    timestamp: str,
    bytes_sent: float | str,
    bytes_received: float | str,
    cpu_time: float | str,
    energy: float | str,
    interface_luid: str,
    network_profile: str,
    counter_presence: Mapping[str, str],
) -> dict[str, object]:
    return {
        "table_family": "network-usage" if artifact_type == "srum-network-usage" else "app-resource",
        "app_id": app_id,
        "user": user,
        "timestamp": timestamp,
        "timestamp_source": "srum-export-row",
        # Presence of the column value, not truthiness: a reported 0 is a
        # present counter, an absent column is not.
        "counter_fields_present": sorted(
            [name for name, state in counter_presence.items() if state == "present"]
            + [name for name, value in (("interface_luid", interface_luid), ("network_profile", network_profile)) if value]
        ),
        "counter_fields_invalid": sorted(name for name, state in counter_presence.items() if state == "invalid"),
        "counter_values": {
            "bytes_sent": bytes_sent,
            "bytes_received": bytes_received,
            "cpu_time": cpu_time,
            "energy_usage": energy,
            "interface_luid": interface_luid,
            "network_profile": network_profile,
        },
        "counter_normalization_status": "normalized-from-source-tool-export",
        "source_tool_export_validation_required": True,
        "report_grade_ready": False,
    }


def srum_execution_caveat(artifact_scope: str) -> str:
    if artifact_scope == "source-tool-export":
        return (
            "SRUM source-tool rows are triage pivots; preserve the export provenance and validate "
            "timestamp/counter semantics before testimony."
        )
    if artifact_scope == "database":
        return (
            "SRUDB.dat inventory proves database/header/string evidence only; native ESE catalog/page/row "
            "decoding is required before reporting decoded SRUM facts."
        )
    if artifact_scope == "string-pivot":
        return (
            "SRUM string pivots prove a bounded string was observed in SRUDB.dat, not a decoded usage row; "
            "validate row membership, counters, and timestamps with a trusted SRUM parser."
        )
    if artifact_scope == "table-candidate":
        return (
            "SRUM table candidates are inferred from bounded native strings, not decoded from the ESE "
            "catalog; validate table GUID/schema mapping with a trusted parser."
        )
    if artifact_scope == "row-candidate":
        return (
            "SRUM native row candidates are clustered from nearby strings, not decoded ESE row columns; "
            "validate table, counters, and timestamps with a dedicated SRUM parser."
        )
    return "SRUM evidence is a validation-required triage pivot until trusted parser evidence is attached."


def srum_report_citation_manifest(
    *,
    source_path: str,
    source_hashes: Mapping[str, str],
    artifact_type: str,
    artifact_scope: str,
    source_format: str,
    source_index: int,
    table_family: str,
    app_id: str,
    timestamp: str,
    counters: Mapping[str, object],
    source_offset: int,
    row_cluster_evidence: Mapping[str, object],
    report_grade: Mapping[str, object],
    user: str = "",
    url: str = "",
    interface_luid: str = "",
    network_profile: str = "",
    source_key: str = "",
    reported_counters: Iterable[str] = (),
) -> dict[str, object]:
    normalized_app = normalize_execution_path(app_id) if looks_like_executable_path(app_id) else app_id.lower()
    # A 0 is dropped as "not reported" unless the caller knows the source
    # carried that counter (reported_counters): a reported 0 is evidence.
    reported = set(reported_counters)
    counter_map = {
        str(key): value
        for key, value in counters.items()
        if value not in ("", None) and (value != 0 or key in reported)
    }
    trusted_diff_required_fields = execution_diff_required_fields("srum")
    row_identity = {
        "artifact_scope": artifact_scope,
        "source_format": source_format,
        "source_key": source_key,
        "source_index": source_index,
        "source_offset": source_offset,
        "table_family": table_family,
        "app_id": app_id,
        "normalized_app": normalized_app,
        "user": user,
        "timestamp": timestamp,
        "timestamp_semantics": "source-tool-export-timestamp" if artifact_scope == "source-tool-export" else "native-string-candidate-not-row-decoded",
        "url": url,
        "interface_luid": interface_luid,
        "network_profile": network_profile,
        "counter_names": sorted(counter_map),
        "counter_values": counter_map,
    }
    citation_refs: list[dict[str, object]] = [
        {
            "kind": "srum-source",
            "ref_id": "srum-source",
            "source_path": source_path,
            "source_sha256": source_hashes.get("sha256", ""),
            "source_format": source_format,
            "source_viewer_locator": {
                "viewer": "table-row" if artifact_scope == "source-tool-export" else "source-hex",
                "source_index": source_index,
                "source_offset": source_offset,
            },
        },
        {
            "kind": "srum-table-or-app",
            "ref_id": "srum-table-or-app",
            "table_family": table_family,
            "app_id": app_id,
            "normalized_app_hash": stable_execution_json_sha256(normalized_app),
        },
        {
            "kind": "srum-counter-semantics",
            "ref_id": "srum-counter-semantics",
            "counter_names": sorted(counter_map),
            "counters": counter_map,
            "counter_decode_status": "source-tool-normalized" if artifact_scope == "source-tool-export" else "native-row-not-decoded",
        },
    ]
    if timestamp:
        citation_refs.append(
            {
                "kind": "srum-timestamp",
                "ref_id": "srum-timestamp",
                "timestamp": timestamp,
                "timestamp_semantics": row_identity["timestamp_semantics"],
            }
        )
    if row_cluster_evidence:
        citation_refs.append(
            {
                "kind": "srum-row-cluster",
                "ref_id": "srum-row-cluster",
                "cluster_status": row_cluster_evidence.get("row_level_decode_status")
                or row_cluster_evidence.get("cluster_status")
                or "bounded-native-context",
                "source_offset": row_cluster_evidence.get("source_offset", source_offset),
                "nearby_string_count": row_cluster_evidence.get("nearby_string_count", 0),
                "nearby_offsets": list(row_cluster_evidence.get("nearby_offsets") or row_cluster_evidence.get("source_offsets") or [])[:25],
                "source_viewer_locator": {
                    "viewer": "source-hex",
                    "source_offset": row_cluster_evidence.get("source_offset", source_offset),
                    "length": row_cluster_evidence.get("cluster_window_bytes", ESE_SCAN_READ_SIZE),
                },
            }
        )
    manifest: dict[str, object] = {
        "manifest_version": "srum-report-citation-manifest-v1",
        "parser_version": PARSER_VERSION,
        "artifact_type": artifact_type,
        "source": {
            "path": source_path,
            "sha256": source_hashes.get("sha256", ""),
            "format": source_format,
        },
        "row_identity": row_identity,
        "row_identity_hash": stable_execution_json_sha256(row_identity),
        "citation_refs": citation_refs,
        "citation_ref_count": len(citation_refs),
        "validation_summary": {
            "report_grade_status": str(report_grade.get("status") or ""),
            "commercial_gap_ids": list(report_grade.get("commercial_gap_ids") or ["#10"]),
            "native_ese_catalog_decode_available": bool(EXECUTION_NATIVE_CAPABILITIES["native_ese_catalog_decode"]),
            "native_srum_page_row_decode_available": bool(EXECUTION_NATIVE_CAPABILITIES["native_srum_page_row_decode"]),
            "trusted_srum_parser_diff_required": artifact_scope != "source-tool-export",
        },
        "trusted_diff_contract": {
            "artifact_family": "srum",
            "required_fields": trusted_diff_required_fields,
            "compare_fields": [
                field
                for field in EXECUTION_DIFF_COMPARE_FIELDS
                if field
                in {
                    "executable_path",
                    "timestamp",
                    "timestamp_source",
                    "user",
                    "user_sid",
                    "table_family",
                    "url",
                    "network_profile",
                    "interface_luid",
                    "bytes_sent",
                    "bytes_received",
                    "energy_usage",
                    "cpu_time",
                    "source_format",
                    "source_offset",
                    "counter_sha256",
                    "semantics_warning",
                }
            ],
            "reference_tools": ["SrumECmd", "libesedb/esedbexport", "ESEDatabaseView"],
            "counter_semantics_must_be_verified": True,
        },
        "reportability": {
            "allowed_use": "srum-usage-triage-pivot",
            "standalone_execution_proof": False,
            "ready_for_court_report": bool(report_grade.get("report_grade_ready")),
            "validation_required": not bool(report_grade.get("report_grade_ready")),
            "semantics_warning": srum_execution_caveat(artifact_scope),
            "blockers": sorted(
                set(str(item) for item in report_grade.get("blockers") or [])
                | {"native-ese-page-row-decoding-required", "trusted-srum-parser-diff-required"}
            ),
        },
    }
    manifest["manifest_sha256"] = stable_execution_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def srum_candidate_risk_flags(prefix: str, value: str) -> list[str]:
    lowered = value.lower()
    return [
        f"{prefix}:{term}"
        for term in SUSPICIOUS_COMMAND_TERMS
        if term in lowered or (" " not in term and term.split()[0] in lowered)
    ]


def srum_ese_validation_profile(
    *,
    artifact_scope: str,
    validation_checks: Mapping[str, object],
    report_grade: Mapping[str, object],
    evidence_fields: Mapping[str, object],
) -> dict[str, object]:
    reportability_decision = execution_reportability_decision(
        artifact_type="srum-row-candidate" if artifact_scope == "row-candidate" else "srum-database-file",
        artifact_scope=artifact_scope,
        report_grade=report_grade,
        validation_checks=validation_checks,
    )
    return {
        "profile_version": "srum-ese-validation-v1",
        "commercial_batch_id": "commercial-uplift-011-015",
        "readiness_item_number": 15,
        "qc_prep_item_number": QC_PREP_EXECUTION_ITEM_NUMBERS["srum-database-file"],
        "qc_prep_item_goal": "Deepen SRUM native ESE table/page decoding and counter semantics.",
        "commercial_gap_id": "#10",
        "artifact_family": "srum-srudb-ese",
        "artifact_scope": artifact_scope,
        "current_decode_level": "source-export-or-native-header-string-candidate",
        "qc_prep_contract": {
            "implemented": [
                "SrumECmd-style source export mapping",
                "native SRUDB.dat ESE header probe",
                "bounded table marker, string pivot, and row-candidate clustering",
                "counter/timestamp semantics labeling and citation manifest",
            ],
            "usable_outputs": [
                "srum-network-usage",
                "srum-app-resource-usage",
                "srum-database-file",
                "srum-database-pivot",
                "srum-table-candidate",
                "srum-row-candidate",
            ],
            "validated_by_current_tests": [
                "source export counter normalization",
                "native row candidate field presence profile",
                "trusted SrumECmd-style counter diff helper",
                "counter mismatch blocking",
            ],
            "not_report_grade_until": [
                "native ESE catalog/page/tagged-column decoder is implemented",
                "SRUM table GUID schemas are mapped by Windows build",
                "row-level counters/timestamps/SIDs/app IDs are trusted-diff validated",
                "large SRUDB cursor pagination is stress tested",
            ],
        },
        "decoded_components": {
            "ese_header": bool(validation_checks.get("ese_header_readable") or artifact_scope != "database"),
            "ese_signature": bool(validation_checks.get("ese_signature_valid") or artifact_scope != "database"),
            "table_family_candidates": bool(validation_checks.get("has_native_srum_table_candidates") or artifact_scope == "table-candidate"),
            "row_string_candidates": bool(validation_checks.get("has_native_srum_row_candidates") or artifact_scope == "row-candidate"),
            "row_level_decoding": bool(validation_checks.get("row_level_decoding_available")),
            "native_catalog_decoding": bool(validation_checks.get("native_table_catalog_decoding_available")),
        },
        "evidence_fields": dict(evidence_fields),
        "execution_artifact_validation_profile": execution_artifact_validation_profile(
            artifact_family="srum-srudb-ese",
            validation_checks=validation_checks,
            report_grade=report_grade,
            evidence_fields=evidence_fields,
        ),
        "reportability_decision": reportability_decision,
        "required_independent_checks": [
            "decode ESE catalog pages and tagged columns",
            "map SRUM table GUIDs to Windows build-specific schemas",
            "decode row-level timestamps, SIDs, app IDs, counters, and network profiles",
            "validate 100k+ row cursor behavior against SrumECmd/libesedb known-answer outputs",
            "document counter units and timezone normalization before report export",
        ],
        "report_grade_ready": bool(report_grade.get("report_grade_ready")),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": list(report_grade.get("blockers") or []),
    }
