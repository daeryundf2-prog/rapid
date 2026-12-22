"""SRUM string pivots and table/row candidates found in SRUDB.dat."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import file_hashes
from ..common import build_forensic_review
from .constants import EXECUTION_NATIVE_CAPABILITIES, PARSER_VERSION, PROVIDER_NAME
from .review import execution_analyst_review_profile, execution_core_accuracy_gates
from .srum_evidence import (
    srum_candidate_risk_flags,
    srum_ese_validation_profile,
    srum_execution_caveat,
    srum_pivot_evidence,
    srum_report_citation_manifest,
    srum_row_evidence,
)
from .srum_schema_rows import build_srum_schema_row_records
from .validation import execution_report_grade_assessment, execution_validation_matrix
from .values import (
    display_name_for_execution_key,
    executable_path_from_candidate,
    first_url,
)


def build_srum_database_pivot_records(path: Path, inventory_details: Mapping[str, object]) -> Iterable[ArtifactRecord]:
    source_hashes = file_hashes(path)
    candidates: list[tuple[str, str]] = []
    for value in inventory_details.get("path_candidates") or []:
        candidates.append(("path", str(value)))
    for value in inventory_details.get("url_candidates") or []:
        candidates.append(("url", str(value)))
    for value in inventory_details.get("suspicious_strings") or []:
        candidates.append(("string", str(value)))

    seen: set[tuple[str, str]] = set()
    for index, (candidate_kind, candidate_value) in enumerate(candidates):
        key = (candidate_kind, candidate_value)
        if key in seen:
            continue
        seen.add(key)
        executable_path = executable_path_from_candidate(candidate_value)
        url = candidate_value if candidate_kind == "url" else first_url(candidate_value)
        risk_flags = srum_candidate_risk_flags("srum-pivot", candidate_value)
        if url:
            risk_flags.append("srum-network-url-pivot")
        validation_checks = {
            "has_app_id": bool(executable_path),
            "has_url": bool(url),
            "row_level_decoding_available": False,
            "native_table_catalog_decoding_available": False,
            "requires_srum_parser": True,
        }
        report_grade = execution_report_grade_assessment(
            execution_validation_matrix(validation_checks),
            validation_required=True,
            gap_ids=["#10"],
            extra_blockers=["native-ese-catalog-decoding-required", "native-srum-row-decoding-required"],
        )
        core_accuracy_gates = execution_core_accuracy_gates(
            "srum-database-pivot",
            {
                "source_path": str(path.resolve()),
                "source_hashes": source_hashes,
                "source_index": index,
                "candidate_kind": candidate_kind,
                "app_id": display_name_for_execution_key(executable_path) if executable_path else "",
                "executable_path": executable_path,
                "url": url,
                "validation_checks": validation_checks,
            },
        )
        srum_manifest = srum_report_citation_manifest(
            source_path=str(path.resolve()),
            source_hashes=source_hashes,
            artifact_type="srum-database-pivot",
            artifact_scope="string-pivot",
            source_format="ese-srum",
            source_index=index,
            table_family="unknown",
            app_id=display_name_for_execution_key(executable_path) if executable_path else "",
            timestamp="",
            counters={},
            source_offset=0,
            row_cluster_evidence={"candidate_kind": candidate_kind, "candidate_value": candidate_value, "url": url},
            report_grade=report_grade,
            url=url,
        )
        core_accuracy_gates = execution_core_accuracy_gates(
            "srum-database-pivot",
            {
                "source_path": str(path.resolve()),
                "source_hashes": source_hashes,
                "source_index": index,
                "candidate_kind": candidate_kind,
                "app_id": display_name_for_execution_key(executable_path) if executable_path else "",
                "executable_path": executable_path,
                "url": url,
                "validation_checks": validation_checks,
                "srum_report_citation_manifest_hash": srum_manifest["manifest_sha256"],
                "execution_caveat": srum_execution_caveat("string-pivot"),
            },
        )
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="srum-database-pivot",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "windows-srum-ese-string-pivot",
                "parser_version": PARSER_VERSION,
                "coverage_status": "native-ese-string-pivot",
                "reportability": "triage",
                "source_path": str(path.resolve()),
                "source_format": "ese-srum",
                "source_hashes": source_hashes,
                "source_index": index,
                "candidate_kind": candidate_kind,
                "candidate_value": candidate_value,
                "app_id": display_name_for_execution_key(executable_path) if executable_path else "",
                "executable_path": executable_path,
                "url": url,
                "srum_pivot_evidence": srum_pivot_evidence(candidate_kind, candidate_value, executable_path, url),
                "srum_ese_validation_profile": srum_ese_validation_profile(
                    artifact_scope="string-pivot",
                    validation_checks=validation_checks,
                    report_grade=report_grade,
                    evidence_fields={
                        "candidate_kind": candidate_kind,
                        "app_id": display_name_for_execution_key(executable_path) if executable_path else "",
                        "url": url,
                    },
                ),
                "srum_report_citation_manifest": srum_manifest,
                "srum_report_citation_manifest_hash": srum_manifest["manifest_sha256"],
                "execution_caveat": srum_execution_caveat("string-pivot"),
                "timestamp": "",
                "timestamp_source": "not_available_native_string_pivot",
                "parser_confidence": 0.4,
                "evidence_strength": "application-resource-usage-string-pivot",
                "validation_required": True,
                "validation_checks": validation_checks,
                "execution_validation_matrix": execution_validation_matrix(validation_checks),
                "execution_report_grade_assessment": report_grade,
                "core_accuracy_gates": core_accuracy_gates,
                "execution_native_capabilities": EXECUTION_NATIVE_CAPABILITIES,
                "execution_analyst_review_profile": execution_analyst_review_profile(
                    artifact_type="srum-database-pivot",
                    source_format="ese-srum",
                    validation_checks=validation_checks,
                    report_grade=report_grade,
                    risk_flags=risk_flags,
                    evidence_fields={
                        "candidate_kind": candidate_kind,
                        "candidate_value": candidate_value,
                        "app_id": display_name_for_execution_key(executable_path) if executable_path else "",
                        "url": url,
                    },
                ),
                "forensic_review": build_forensic_review(
                    gap_id="#10",
                    artifact_goal="SRUM native ESE string pivot",
                    primary_evidence=[
                        f"candidate_kind={candidate_kind}",
                        f"app={display_name_for_execution_key(executable_path)}" if executable_path else "",
                        f"url={url}" if url else "",
                    ],
                    validation_required=True,
                    report_grade_assessment=report_grade,
                    commercial_grade_ready=False,
                    caveats=["String pivots prove presence in SRUDB, not decoded row semantics."],
                ),
                "validation_guidance": "SRUDB.dat native string pivots identify apps/URLs present in the database; validate row timestamps and counters with SrumECmd or another dedicated SRUM parser.",
                "commercial_grade_ready": False,
                "commercial_grade_blockers": report_grade["blockers"],
                "risk_flags": sorted(set(risk_flags)),
                "risk_score": min(100, len(set(risk_flags)) * 20),
                "raw_preview": candidate_value[:2000],
            },
        )
    yield from build_srum_database_table_candidate_records(path, inventory_details)
    yield from build_srum_database_row_candidate_records(path, inventory_details)
    yield from build_srum_schema_row_records(path, inventory_details)


def build_srum_database_table_candidate_records(path: Path, inventory_details: Mapping[str, object]) -> Iterable[ArtifactRecord]:
    source_hashes = file_hashes(path)
    table_candidates = [item for item in inventory_details.get("native_srum_table_candidates") or [] if isinstance(item, Mapping)]
    strings = [str(value) for value in inventory_details.get("extracted_strings") or []]
    for index, candidate in enumerate(table_candidates):
        table_family = str(candidate.get("table_family") or "unknown")
        matched = [str(value) for value in candidate.get("matched_markers") or []]
        if not matched:
            continue
        validation_checks = {
            "table_family_marker_count": len(matched),
            "has_source_offsets": bool(candidate.get("source_offsets")),
            "row_level_decoding_available": False,
            "requires_srum_parser": True,
        }
        report_grade = execution_report_grade_assessment(
            execution_validation_matrix(validation_checks),
            validation_required=True,
            gap_ids=["#10"],
            extra_blockers=[
                "native-ese-catalog-decoding-required",
                "native-ese-page-row-decoding-required",
                "native-srum-row-decoding-required",
            ],
        )
        core_accuracy_gates = execution_core_accuracy_gates(
            "srum-table-candidate",
            {
                "source_path": str(path.resolve()),
                "source_hashes": source_hashes,
                "source_index": index,
                "table_family": table_family,
                "matched_marker_count": len(matched),
                "source_offsets": [int(value) for value in candidate.get("source_offsets") or []],
                "validation_checks": validation_checks,
            },
        )
        srum_manifest = srum_report_citation_manifest(
            source_path=str(path.resolve()),
            source_hashes=source_hashes,
            artifact_type="srum-table-candidate",
            artifact_scope="table-candidate",
            source_format="ese-srum",
            source_index=index,
            table_family=table_family,
            app_id="",
            timestamp="",
            counters={"matched_marker_count": len(matched)},
            source_offset=int((candidate.get("source_offsets") or [0])[0] or 0),
            row_cluster_evidence={
                "matched_markers": matched,
                "source_offsets": [int(value) for value in candidate.get("source_offsets") or []],
            },
            report_grade=report_grade,
        )
        core_accuracy_gates = execution_core_accuracy_gates(
            "srum-table-candidate",
            {
                "source_path": str(path.resolve()),
                "source_hashes": source_hashes,
                "source_index": index,
                "table_family": table_family,
                "matched_marker_count": len(matched),
                "source_offsets": [int(value) for value in candidate.get("source_offsets") or []],
                "validation_checks": validation_checks,
                "srum_report_citation_manifest_hash": srum_manifest["manifest_sha256"],
                "execution_caveat": srum_execution_caveat("table-candidate"),
            },
        )
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="srum-table-candidate",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "windows-srum-ese-table-candidate",
                "parser_version": PARSER_VERSION,
                "coverage_status": "native-ese-table-string-candidate",
                "reportability": "triage",
                "source_path": str(path.resolve()),
                "source_format": "ese-srum",
                "source_hashes": source_hashes,
                "source_index": index,
                "table_family": table_family,
                "matched_markers": matched,
                "matched_marker_count": len(matched),
                "candidate_basis": str(candidate.get("candidate_basis") or "bounded-native-string-marker-scan"),
                "candidate_strings": [str(value) for value in candidate.get("candidate_strings") or []],
                "source_offsets": [int(value) for value in candidate.get("source_offsets") or []],
                "srum_ese_validation_profile": srum_ese_validation_profile(
                    artifact_scope="table-candidate",
                    validation_checks=validation_checks,
                    report_grade=report_grade,
                    evidence_fields={
                        "table_family": table_family,
                        "matched_marker_count": len(matched),
                        "source_offset_count": len(candidate.get("source_offsets") or []),
                    },
                ),
                "srum_report_citation_manifest": srum_manifest,
                "srum_report_citation_manifest_hash": srum_manifest["manifest_sha256"],
                "execution_caveat": srum_execution_caveat("table-candidate"),
                "parser_confidence": float(candidate.get("candidate_confidence") or (0.38 + min(0.24, len(matched) * 0.06))),
                "evidence_strength": "srum-table-presence-candidate",
                "validation_required": True,
                "validation_guidance": "This row identifies likely SRUM table families from native ESE strings only; validate rows, counters, and timestamps with a full ESE/SRUM parser.",
                "validation_checks": validation_checks,
                "execution_validation_matrix": execution_validation_matrix(validation_checks),
                "execution_report_grade_assessment": report_grade,
                "core_accuracy_gates": core_accuracy_gates,
                "execution_native_capabilities": EXECUTION_NATIVE_CAPABILITIES,
                "execution_analyst_review_profile": execution_analyst_review_profile(
                    artifact_type="srum-table-candidate",
                    source_format="ese-srum",
                    validation_checks=validation_checks,
                    report_grade=report_grade,
                    risk_flags=[],
                    evidence_fields={
                        "table_family": table_family,
                        "matched_marker_count": len(matched),
                        "source_offset": int((candidate.get("source_offsets") or [0])[0] or 0),
                    },
                ),
                "forensic_review": build_forensic_review(
                    gap_id="#10",
                    artifact_goal="SRUM native table-family candidate",
                    primary_evidence=[
                        f"table={table_family}",
                        f"markers={len(matched)}",
                        f"offsets={len(candidate.get('source_offsets') or [])}",
                    ],
                    validation_required=True,
                    report_grade_assessment=report_grade,
                    commercial_grade_ready=False,
                    caveats=["Table family is detected from native strings, not decoded from the ESE catalog."],
                ),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": report_grade["blockers"],
                "risk_flags": [f"srum-table:{table_family}"],
                "risk_score": 20,
                "raw_preview": " ".join(strings[:20])[:2000],
            },
        )


def build_srum_database_row_candidate_records(path: Path, inventory_details: Mapping[str, object]) -> Iterable[ArtifactRecord]:
    source_hashes = file_hashes(path)
    row_candidates = [item for item in inventory_details.get("native_srum_row_candidates") or [] if isinstance(item, Mapping)]
    for index, candidate in enumerate(row_candidates):
        app_id = str(candidate.get("app_id") or "")
        executable_path = str(candidate.get("executable_path") or "")
        url = str(candidate.get("url") or "")
        raw_candidate = str(candidate.get("raw_candidate") or "")
        risk_flags = srum_candidate_risk_flags("srum-row-candidate", raw_candidate)
        if url:
            risk_flags.append("srum-network-url-pivot")
        validation_checks = {
            "has_app_id": bool(app_id),
            "has_executable_path": bool(executable_path),
            "has_user_or_sid": bool(candidate.get("user") or candidate.get("user_sid")),
            "has_timestamp_candidate": bool(candidate.get("timestamp")),
            "has_counter_candidates": bool(candidate.get("counter_candidates")),
            "has_source_offset": candidate.get("source_offset") is not None,
            "has_srum_row_cluster_context": bool(candidate.get("nearby_string_count")),
            "has_srum_field_presence_profile": bool(candidate.get("field_presence_profile")),
            "row_level_decoding_available": False,
            "requires_srum_parser": True,
        }
        report_grade = execution_report_grade_assessment(
            execution_validation_matrix(validation_checks),
            validation_required=True,
            gap_ids=["#10"],
            extra_blockers=[
                "native-ese-catalog-decoding-required",
                "native-ese-page-row-decoding-required",
                "native-srum-row-decoding-required",
                "known-answer-row-validation-required",
            ],
        )
        core_accuracy_gates = execution_core_accuracy_gates(
            "srum-row-candidate",
            {
                "source_path": str(path.resolve()),
                "source_hashes": source_hashes,
                "source_index": index,
                "table_family": str(candidate.get("table_family") or "unknown"),
                "app_id": app_id,
                "executable_path": executable_path,
                "user": str(candidate.get("user") or ""),
                "user_sid": str(candidate.get("user_sid") or ""),
                "timestamp": str(candidate.get("timestamp") or ""),
                "counter_candidates": dict(candidate.get("counter_candidates") or {}),
                "validation_checks": validation_checks,
            },
        )
        srum_manifest = srum_report_citation_manifest(
            source_path=str(path.resolve()),
            source_hashes=source_hashes,
            artifact_type="srum-row-candidate",
            artifact_scope="row-candidate",
            source_format="ese-srum",
            source_index=index,
            table_family=str(candidate.get("table_family") or "unknown"),
            app_id=app_id,
            timestamp=str(candidate.get("timestamp") or ""),
            counters=dict(candidate.get("counter_candidates") or {}),
            source_offset=int(candidate.get("source_offset") or 0),
            row_cluster_evidence=srum_row_evidence(candidate),
            report_grade=report_grade,
            user=str(candidate.get("user") or candidate.get("user_sid") or ""),
            url=url,
            interface_luid=str(candidate.get("interface_luid") or ""),
            network_profile=str(candidate.get("network_profile") or ""),
        )
        core_accuracy_gates = execution_core_accuracy_gates(
            "srum-row-candidate",
            {
                "source_path": str(path.resolve()),
                "source_hashes": source_hashes,
                "source_index": index,
                "table_family": str(candidate.get("table_family") or "unknown"),
                "app_id": app_id,
                "executable_path": executable_path,
                "user": str(candidate.get("user") or ""),
                "user_sid": str(candidate.get("user_sid") or ""),
                "timestamp": str(candidate.get("timestamp") or ""),
                "counter_candidates": dict(candidate.get("counter_candidates") or {}),
                "validation_checks": validation_checks,
                "srum_report_citation_manifest_hash": srum_manifest["manifest_sha256"],
                "execution_caveat": srum_execution_caveat("row-candidate"),
            },
        )
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="srum-row-candidate",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "windows-srum-ese-row-candidate",
                "parser_version": PARSER_VERSION,
                "coverage_status": "native-ese-string-row-candidate",
                "reportability": "review",
                "source_path": str(path.resolve()),
                "source_format": "ese-srum",
                "source_hashes": source_hashes,
                "source_index": index,
                "candidate_basis": str(candidate.get("candidate_basis") or "bounded-native-string-row-cluster"),
                "source_offset": int(candidate.get("source_offset") or 0),
                "source_encoding": str(candidate.get("source_encoding") or ""),
                "cluster_window_bytes": int(candidate.get("cluster_window_bytes") or 0),
                "nearby_string_count": int(candidate.get("nearby_string_count") or 0),
                "nearby_offsets": [int(value) for value in candidate.get("nearby_offsets") or []],
                "row_cluster_strings": [str(value) for value in candidate.get("row_cluster_strings") or []],
                "table_family": str(candidate.get("table_family") or "unknown"),
                "app_id": app_id,
                "executable_path": executable_path,
                "user": str(candidate.get("user") or ""),
                "user_sid": str(candidate.get("user_sid") or ""),
                "timestamp": str(candidate.get("timestamp") or ""),
                "timestamp_source": "native-string-candidate-not-row-decoded" if candidate.get("timestamp") else "",
                "url": url,
                "bytes_sent": candidate.get("bytes_sent", 0),
                "bytes_received": candidate.get("bytes_received", 0),
                "energy_usage": candidate.get("energy_usage", 0),
                "cpu_time": candidate.get("cpu_time", 0),
                "counter_candidates": dict(candidate.get("counter_candidates") or {}),
                "field_presence_profile": dict(candidate.get("field_presence_profile") or {}),
                "interface_luid": str(candidate.get("interface_luid") or ""),
                "network_profile": str(candidate.get("network_profile") or ""),
                "srum_row_evidence": srum_row_evidence(candidate),
                "srum_ese_validation_profile": srum_ese_validation_profile(
                    artifact_scope="row-candidate",
                    validation_checks=validation_checks,
                    report_grade=report_grade,
                    evidence_fields={
                        "table_family": str(candidate.get("table_family") or "unknown"),
                        "app_id": app_id,
                        "timestamp": str(candidate.get("timestamp") or ""),
                        "counter_candidate_count": len(dict(candidate.get("counter_candidates") or {})),
                    },
                ),
                "srum_report_citation_manifest": srum_manifest,
                "srum_report_citation_manifest_hash": srum_manifest["manifest_sha256"],
                "execution_caveat": srum_execution_caveat("row-candidate"),
                "parser_confidence": float(candidate.get("candidate_confidence") or 0.42),
                "evidence_strength": "srum-native-row-string-candidate",
                "validation_required": True,
                "validation_guidance": "This bounded native SRUDB row candidate is extracted from nearby strings only; validate ESE catalog/page/row decoding, counters, and timestamps with a dedicated SRUM parser before reporting conclusions.",
                "validation_checks": validation_checks,
                "execution_validation_matrix": execution_validation_matrix(validation_checks),
                "execution_report_grade_assessment": report_grade,
                "core_accuracy_gates": core_accuracy_gates,
                "execution_native_capabilities": EXECUTION_NATIVE_CAPABILITIES,
                "execution_analyst_review_profile": execution_analyst_review_profile(
                    artifact_type="srum-row-candidate",
                    source_format="ese-srum",
                    validation_checks=validation_checks,
                    report_grade=report_grade,
                    risk_flags=risk_flags,
                    evidence_fields={
                        "app_id": app_id,
                        "timestamp": str(candidate.get("timestamp") or ""),
                        "table_family": str(candidate.get("table_family") or "unknown"),
                        "bytes_received": candidate.get("bytes_received", 0),
                        "bytes_sent": candidate.get("bytes_sent", 0),
                        "source_offset": int(candidate.get("source_offset") or 0),
                    },
                ),
                "forensic_review": build_forensic_review(
                    gap_id="#10",
                    artifact_goal="SRUM native row candidate",
                    primary_evidence=[
                        f"app={app_id}" if app_id else "",
                        f"timestamp={candidate.get('timestamp', '')}" if candidate.get("timestamp") else "",
                        f"table={candidate.get('table_family', 'unknown')}",
                    ],
                    validation_required=True,
                    report_grade_assessment=report_grade,
                    commercial_grade_ready=False,
                    caveats=["Candidate is clustered from nearby native strings, not decoded from ESE row columns."],
                ),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": report_grade["blockers"],
                "risk_flags": sorted(set(risk_flags)),
                "risk_score": min(100, len(set(risk_flags)) * 20),
                "raw_preview": raw_candidate[:2000],
            },
        )
