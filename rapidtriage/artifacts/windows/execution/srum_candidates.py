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
    candidates = [
        (kind, str(value))
        for kind, field in (("path", "path_candidates"), ("url", "url_candidates"), ("string", "suspicious_strings"))
        for value in inventory_details.get(field) or []
    ]
    seen: set[tuple[str, str]] = set()
    for index, candidate in enumerate(candidates):
        if candidate in seen:
            continue
        seen.add(candidate)
        yield build_srum_string_pivot_record(path, source_hashes, *candidate, index)
    yield from build_srum_database_table_candidate_records(path, source_hashes, inventory_details)
    yield from build_srum_database_row_candidate_records(path, source_hashes, inventory_details)
    yield from build_srum_schema_row_records(path, inventory_details)


def build_srum_string_pivot_record(
    path: Path,
    source_hashes: Mapping[str, str],
    candidate_kind: str,
    candidate_value: str,
    index: int,
) -> ArtifactRecord:
    source_path = str(path.resolve())
    executable_path = executable_path_from_candidate(candidate_value)
    app_id = display_name_for_execution_key(executable_path)
    url = candidate_value if candidate_kind == "url" else first_url(candidate_value)
    risk_flags = srum_candidate_risk_flags("srum-pivot", candidate_value)
    if url:
        risk_flags.append("srum-network-url-pivot")
    execution_caveat = srum_execution_caveat("string-pivot")
    validation_checks = {
        "has_app_id": bool(executable_path),
        "has_url": bool(url),
        "row_level_decoding_available": False,
        "native_table_catalog_decoding_available": False,
        "requires_srum_parser": True,
    }
    validation_matrix = execution_validation_matrix(validation_checks)
    report_grade = execution_report_grade_assessment(
        validation_matrix,
        validation_required=True,
        gap_ids=["#10"],
        extra_blockers=["native-ese-catalog-decoding-required", "native-srum-row-decoding-required"],
    )
    srum_manifest = srum_report_citation_manifest(
        source_path=source_path,
        source_hashes=source_hashes,
        artifact_type="srum-database-pivot",
        artifact_scope="string-pivot",
        source_format="ese-srum",
        source_index=index,
        table_family="unknown",
        app_id=app_id,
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
            "source_path": source_path,
            "source_hashes": source_hashes,
            "source_index": index,
            "candidate_kind": candidate_kind,
            "app_id": app_id,
            "executable_path": executable_path,
            "url": url,
            "validation_checks": validation_checks,
            "srum_report_citation_manifest_hash": srum_manifest["manifest_sha256"],
            "execution_caveat": execution_caveat,
        },
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="srum-database-pivot",
        path=source_path,
        supported=True,
        details={
            "parser": "windows-srum-ese-string-pivot",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-ese-string-pivot",
            "reportability": "triage",
            "source_path": source_path,
            "source_format": "ese-srum",
            "source_hashes": source_hashes,
            "source_index": index,
            "candidate_kind": candidate_kind,
            "candidate_value": candidate_value,
            "app_id": app_id,
            "executable_path": executable_path,
            "url": url,
            "srum_pivot_evidence": srum_pivot_evidence(candidate_kind, candidate_value, executable_path, url),
            "srum_ese_validation_profile": srum_ese_validation_profile(
                artifact_scope="string-pivot",
                validation_checks=validation_checks,
                report_grade=report_grade,
                evidence_fields={
                    "candidate_kind": candidate_kind,
                    "app_id": app_id,
                    "url": url,
                },
            ),
            "srum_report_citation_manifest": srum_manifest,
            "srum_report_citation_manifest_hash": srum_manifest["manifest_sha256"],
            "execution_caveat": execution_caveat,
            "timestamp": "",
            "timestamp_source": "not_available_native_string_pivot",
            "parser_confidence": 0.4,
            "evidence_strength": "application-resource-usage-string-pivot",
            "validation_required": True,
            "validation_checks": validation_checks,
            "execution_validation_matrix": validation_matrix,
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
                    "app_id": app_id,
                    "url": url,
                },
            ),
            "forensic_review": build_forensic_review(
                gap_id="#10",
                artifact_goal="SRUM native ESE string pivot",
                primary_evidence=[
                    f"candidate_kind={candidate_kind}",
                    f"app={app_id}" if executable_path else "",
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


def build_srum_database_table_candidate_records(
    path: Path, source_hashes: Mapping[str, str], inventory_details: Mapping[str, object]
) -> Iterable[ArtifactRecord]:
    table_candidates = [item for item in inventory_details.get("native_srum_table_candidates") or [] if isinstance(item, Mapping)]
    raw_preview = " ".join([str(value) for value in inventory_details.get("extracted_strings") or []][:20])[:2000]
    for index, candidate in enumerate(table_candidates):
        if candidate.get("matched_markers"):
            yield build_srum_table_candidate_record(path, source_hashes, candidate, index, raw_preview)


def build_srum_table_candidate_record(
    path: Path,
    source_hashes: Mapping[str, str],
    candidate: Mapping[str, object],
    index: int,
    raw_preview: str,
) -> ArtifactRecord:
    source_path = str(path.resolve())
    table_family = str(candidate.get("table_family") or "unknown")
    matched = [str(value) for value in candidate.get("matched_markers") or []]
    source_offsets = [int(value) for value in candidate.get("source_offsets") or []]
    first_offset = source_offsets[0] if source_offsets else 0
    execution_caveat = srum_execution_caveat("table-candidate")
    validation_checks = {
        "table_family_marker_count": len(matched),
        "has_source_offsets": bool(source_offsets),
        "row_level_decoding_available": False,
        "requires_srum_parser": True,
    }
    validation_matrix = execution_validation_matrix(validation_checks)
    report_grade = execution_report_grade_assessment(
        validation_matrix,
        validation_required=True,
        gap_ids=["#10"],
        extra_blockers=[
            "native-ese-catalog-decoding-required",
            "native-ese-page-row-decoding-required",
            "native-srum-row-decoding-required",
        ],
    )
    srum_manifest = srum_report_citation_manifest(
        source_path=source_path,
        source_hashes=source_hashes,
        artifact_type="srum-table-candidate",
        artifact_scope="table-candidate",
        source_format="ese-srum",
        source_index=index,
        table_family=table_family,
        app_id="",
        timestamp="",
        counters={"matched_marker_count": len(matched)},
        source_offset=first_offset,
        row_cluster_evidence={
            "matched_markers": matched,
            "source_offsets": source_offsets,
        },
        report_grade=report_grade,
    )
    core_accuracy_gates = execution_core_accuracy_gates(
        "srum-table-candidate",
        {
            "source_path": source_path,
            "source_hashes": source_hashes,
            "source_index": index,
            "table_family": table_family,
            "matched_marker_count": len(matched),
            "source_offsets": source_offsets,
            "validation_checks": validation_checks,
            "srum_report_citation_manifest_hash": srum_manifest["manifest_sha256"],
            "execution_caveat": execution_caveat,
        },
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="srum-table-candidate",
        path=source_path,
        supported=True,
        details={
            "parser": "windows-srum-ese-table-candidate",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-ese-table-string-candidate",
            "reportability": "triage",
            "source_path": source_path,
            "source_format": "ese-srum",
            "source_hashes": source_hashes,
            "source_index": index,
            "table_family": table_family,
            "matched_markers": matched,
            "matched_marker_count": len(matched),
            "candidate_basis": str(candidate.get("candidate_basis") or "bounded-native-string-marker-scan"),
            "candidate_strings": [str(value) for value in candidate.get("candidate_strings") or []],
            "source_offsets": source_offsets,
            "srum_ese_validation_profile": srum_ese_validation_profile(
                artifact_scope="table-candidate",
                validation_checks=validation_checks,
                report_grade=report_grade,
                evidence_fields={
                    "table_family": table_family,
                    "matched_marker_count": len(matched),
                    "source_offset_count": len(source_offsets),
                },
            ),
            "srum_report_citation_manifest": srum_manifest,
            "srum_report_citation_manifest_hash": srum_manifest["manifest_sha256"],
            "execution_caveat": execution_caveat,
            "parser_confidence": float(candidate.get("candidate_confidence") or (0.38 + min(0.24, len(matched) * 0.06))),
            "evidence_strength": "srum-table-presence-candidate",
            "validation_required": True,
            "validation_guidance": "This row identifies likely SRUM table families from native ESE strings only; validate rows, counters, and timestamps with a full ESE/SRUM parser.",
            "validation_checks": validation_checks,
            "execution_validation_matrix": validation_matrix,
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
                    "source_offset": first_offset,
                },
            ),
            "forensic_review": build_forensic_review(
                gap_id="#10",
                artifact_goal="SRUM native table-family candidate",
                primary_evidence=[
                    f"table={table_family}",
                    f"markers={len(matched)}",
                    f"offsets={len(source_offsets)}",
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
            "raw_preview": raw_preview,
        },
    )


def build_srum_database_row_candidate_records(
    path: Path, source_hashes: Mapping[str, str], inventory_details: Mapping[str, object]
) -> Iterable[ArtifactRecord]:
    row_candidates = [item for item in inventory_details.get("native_srum_row_candidates") or [] if isinstance(item, Mapping)]
    for index, candidate in enumerate(row_candidates):
        yield build_srum_row_candidate_record(path, source_hashes, candidate, index)


def build_srum_row_candidate_record(
    path: Path,
    source_hashes: Mapping[str, str],
    candidate: Mapping[str, object],
    index: int,
) -> ArtifactRecord:
    source_path = str(path.resolve())
    texts = {
        name: str(candidate.get(name) or "")
        for name in (
            "app_id",
            "executable_path",
            "url",
            "user",
            "user_sid",
            "timestamp",
            "interface_luid",
            "network_profile",
            "raw_candidate",
        )
    }
    app_id = texts["app_id"]
    executable_path = texts["executable_path"]
    url = texts["url"]
    timestamp = texts["timestamp"]
    table_family = str(candidate.get("table_family") or "unknown")
    source_offset = int(candidate.get("source_offset") or 0)
    counters = dict(candidate.get("counter_candidates") or {})
    row_evidence = srum_row_evidence(candidate)
    risk_flags = srum_candidate_risk_flags("srum-row-candidate", texts["raw_candidate"])
    if url:
        risk_flags.append("srum-network-url-pivot")
    execution_caveat = srum_execution_caveat("row-candidate")
    validation_checks = {
        "has_app_id": bool(app_id),
        "has_executable_path": bool(executable_path),
        "has_user_or_sid": bool(texts["user"] or texts["user_sid"]),
        "has_timestamp_candidate": bool(timestamp),
        "has_counter_candidates": bool(counters),
        "has_source_offset": candidate.get("source_offset") is not None,
        "has_srum_row_cluster_context": bool(candidate.get("nearby_string_count")),
        "has_srum_field_presence_profile": bool(candidate.get("field_presence_profile")),
        "row_level_decoding_available": False,
        "requires_srum_parser": True,
    }
    validation_matrix = execution_validation_matrix(validation_checks)
    report_grade = execution_report_grade_assessment(
        validation_matrix,
        validation_required=True,
        gap_ids=["#10"],
        extra_blockers=[
            "native-ese-catalog-decoding-required",
            "native-ese-page-row-decoding-required",
            "native-srum-row-decoding-required",
            "known-answer-row-validation-required",
        ],
    )
    srum_manifest = srum_report_citation_manifest(
        source_path=source_path,
        source_hashes=source_hashes,
        artifact_type="srum-row-candidate",
        artifact_scope="row-candidate",
        source_format="ese-srum",
        source_index=index,
        table_family=table_family,
        app_id=app_id,
        timestamp=timestamp,
        counters=counters,
        source_offset=source_offset,
        row_cluster_evidence=row_evidence,
        report_grade=report_grade,
        user=texts["user"] or texts["user_sid"],
        url=url,
        interface_luid=texts["interface_luid"],
        network_profile=texts["network_profile"],
    )
    core_accuracy_gates = execution_core_accuracy_gates(
        "srum-row-candidate",
        {
            "source_path": source_path,
            "source_hashes": source_hashes,
            "source_index": index,
            "table_family": table_family,
            "app_id": app_id,
            "executable_path": executable_path,
            "user": texts["user"],
            "user_sid": texts["user_sid"],
            "timestamp": timestamp,
            "counter_candidates": counters,
            "validation_checks": validation_checks,
            "srum_report_citation_manifest_hash": srum_manifest["manifest_sha256"],
            "execution_caveat": execution_caveat,
        },
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="srum-row-candidate",
        path=source_path,
        supported=True,
        details={
            "parser": "windows-srum-ese-row-candidate",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-ese-string-row-candidate",
            "reportability": "review",
            "source_path": source_path,
            "source_format": "ese-srum",
            "source_hashes": source_hashes,
            "source_index": index,
            "candidate_basis": str(candidate.get("candidate_basis") or "bounded-native-string-row-cluster"),
            "source_offset": source_offset,
            "source_encoding": str(candidate.get("source_encoding") or ""),
            "cluster_window_bytes": int(candidate.get("cluster_window_bytes") or 0),
            "nearby_string_count": int(candidate.get("nearby_string_count") or 0),
            "nearby_offsets": [int(value) for value in candidate.get("nearby_offsets") or []],
            "row_cluster_strings": [str(value) for value in candidate.get("row_cluster_strings") or []],
            "table_family": table_family,
            "app_id": app_id,
            "executable_path": executable_path,
            "user": texts["user"],
            "user_sid": texts["user_sid"],
            "timestamp": timestamp,
            "timestamp_source": "native-string-candidate-not-row-decoded" if timestamp else "",
            "url": url,
            "bytes_sent": candidate.get("bytes_sent", 0),
            "bytes_received": candidate.get("bytes_received", 0),
            "energy_usage": candidate.get("energy_usage", 0),
            "cpu_time": candidate.get("cpu_time", 0),
            "counter_candidates": counters,
            "field_presence_profile": dict(candidate.get("field_presence_profile") or {}),
            "interface_luid": texts["interface_luid"],
            "network_profile": texts["network_profile"],
            "srum_row_evidence": row_evidence,
            "srum_ese_validation_profile": srum_ese_validation_profile(
                artifact_scope="row-candidate",
                validation_checks=validation_checks,
                report_grade=report_grade,
                evidence_fields={
                    "table_family": table_family,
                    "app_id": app_id,
                    "timestamp": timestamp,
                    "counter_candidate_count": len(counters),
                },
            ),
            "srum_report_citation_manifest": srum_manifest,
            "srum_report_citation_manifest_hash": srum_manifest["manifest_sha256"],
            "execution_caveat": execution_caveat,
            "parser_confidence": float(candidate.get("candidate_confidence") or 0.42),
            "evidence_strength": "srum-native-row-string-candidate",
            "validation_required": True,
            "validation_guidance": "This bounded native SRUDB row candidate is extracted from nearby strings only; validate ESE catalog/page/row decoding, counters, and timestamps with a dedicated SRUM parser before reporting conclusions.",
            "validation_checks": validation_checks,
            "execution_validation_matrix": validation_matrix,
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
                    "timestamp": timestamp,
                    "table_family": table_family,
                    "bytes_received": candidate.get("bytes_received", 0),
                    "bytes_sent": candidate.get("bytes_sent", 0),
                    "source_offset": source_offset,
                },
            ),
            "forensic_review": build_forensic_review(
                gap_id="#10",
                artifact_goal="SRUM native row candidate",
                primary_evidence=[
                    f"app={app_id}" if app_id else "",
                    f"timestamp={timestamp}" if timestamp else "",
                    f"table={table_family}",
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
            "raw_preview": texts["raw_candidate"][:2000],
        },
    )
