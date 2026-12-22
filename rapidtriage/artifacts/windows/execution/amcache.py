"""Amcache records from Amcache.hve hives."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import file_hashes
from ..._walk import sorted_evidence_files
from ..common import build_forensic_review
from .amcache_evidence import (
    amcache_entry_evidence,
    amcache_hive_evidence,
    amcache_report_citation_manifest,
    amcache_row_cluster_evidence,
    amcache_row_manifest,
    amcache_schema_profile,
    amcache_schema_version_profile,
    collect_amcache_candidate_clusters,
)
from .amcache_rows import (
    amcache_inventory_fields,
    amcache_link_date_iso,
    amcache_masked_values,
    amcache_schema_row_fields,
    decode_amcache_schema_rows,
)
from .constants import (
    AMCACHE_EXTENDED_SECTIONS,
    AMCACHE_HIVE_NAME,
    EXECUTION_NATIVE_CAPABILITIES,
    MAX_NATIVE_AMCACHE_SCAN_BYTES,
    PARSER_VERSION,
    PROVIDER_NAME,
    STRING_CANDIDATE_LIMIT,
)
from .hives import with_hive_engine
from .review import (
    execution_analyst_review_profile,
    execution_commercial_uplift_evidence,
    execution_core_accuracy_gates,
)
from .string_scan import iter_registry_like_string_occurrences
from .validation import (
    execution_correlation_targets,
    execution_path_risk_flags,
    execution_report_grade_assessment,
    execution_validation_matrix,
)
from .values import (
    display_name_for_execution_key,
    looks_like_executable_path,
    normalize_execution_path,
    unique_preserve_order,
)


def collect_native_amcache_hives(root: Path) -> Iterable[ArtifactRecord]:
    seen: set[Path] = set()
    for path in sorted_evidence_files(root):
        if path.name.upper() != AMCACHE_HIVE_NAME:
            continue
        resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        yield from with_hive_engine(path, build_native_amcache_records)


def build_amcache_schema_row_record(
    path: Path,
    source_hashes: Mapping[str, str],
    row: Mapping[str, object],
    index: int,
) -> ArtifactRecord:
    fields = amcache_schema_row_fields(row)
    validation_checks = {
        "has_decoded_values": bool(row.get("values")),
        "has_executable_path": bool(fields["executable_path"]),
        "has_sha1_file_id": bool(fields["sha1"]),
        "has_cell_offset": bool(row.get("cell_offset")),
        "native_schema_decoding_available": True,
    }
    report_grade = execution_report_grade_assessment(
        execution_validation_matrix(validation_checks),
        validation_required=True,
        gap_ids=["#7"],
        extra_blockers=["amcache-schema-row-field-semantics-validation-required"],
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="amcache-schema-row",
        path=str(path.resolve()),
        supported=True,
        details={
            "parser": "windows-amcache-schema-row",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-schema-row",
            "reportability": "review",
            "source_path": str(path.resolve()),
            "source_format": "amcache-hive",
            "source_hashes": dict(source_hashes),
            "source_index": index,
            "section": row.get("section", ""),
            "key_name": row.get("key_name", ""),
            "cell_offset": row.get("cell_offset", 0),
            "allocation_status": row.get("allocation_status", ""),
            "cell_allocation": dict(row.get("cell_allocation") or {}),
            "key_last_written_at": row.get("last_written_at", ""),
            **fields,
            "link_date": amcache_link_date_iso(fields["link_date_raw"]),
            "timestamp": row.get("last_written_at", ""),
            "timestamp_label": "last_written",
            "timestamp_semantics": "Amcache 항목 키 최종 수정 시각(최초 기록·갱신) — 실행 시각이 아닙니다.",
            "decoded_value_count": len(row.get("values") or {}),
            "decoded_values": dict(row.get("values") or {}),
            "native_schema_decoding_available": True,
            "validation_checks": validation_checks,
            "validation_required": True,
            "execution_validation_matrix": execution_validation_matrix(validation_checks),
            "execution_report_grade_assessment": report_grade,
            "forensic_review": build_forensic_review(
                gap_id="#7",
                artifact_goal="Amcache inventory row reconstruction",
                primary_evidence=[
                    f"path={fields['executable_path']}" if fields["executable_path"] else "",
                    f"sha1={fields['sha1']}" if fields["sha1"] else "",
                    f"cell_offset={row.get('cell_offset', '')}",
                ],
                validation_required=True,
                report_grade_assessment=report_grade,
                caveats=[
                    "schema-row decode is structural; field semantics and timestamps still require trusted-tool confirmation"
                ],
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": report_grade["blockers"],
            "risk_flags": execution_path_risk_flags(fields["executable_path"]),
            "risk_score": min(100, len(execution_path_risk_flags(fields["executable_path"])) * 25),
            "raw_preview": f"{row.get('section', '')}\\{row.get('key_name', '')}",
        },
    )


def build_amcache_inventory_record(
    path: Path,
    source_hashes: Mapping[str, str],
    row: Mapping[str, object],
    index: int,
) -> ArtifactRecord:
    """One Amcache extended-inventory row (driver binary/package, PnP device, device container,
    application shortcut, DeviceCensus) with the key LastWrite as its labelled timestamp."""
    section = str(row.get("section") or "")
    artifact_type, label = AMCACHE_EXTENDED_SECTIONS.get(section, ("amcache-inventory-row", "Amcache 인벤토리"))
    key_name = str(row.get("key_name") or "")
    values = amcache_masked_values(row.get("values") if isinstance(row.get("values"), Mapping) else {})
    fields = amcache_inventory_fields(section, key_name, values)
    secondary_times = {
        name: value
        for name, value in fields.items()
        if name.endswith(("_time", "_date", "_at")) and value
    }
    key_path = f"Root\\{section}" + (f"\\{key_name}" if key_name else "")
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type=artifact_type,
        path=str(path.resolve()),
        supported=True,
        details={
            "parser": "windows-amcache-inventory-row",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-schema-row",
            "reportability": "review",
            "label": label,
            "source_path": str(path.resolve()),
            "source_format": "amcache-hive",
            "source_hashes": dict(source_hashes),
            "source_index": index,
            "section": section,
            "key_name": key_name,
            "key_path": key_path,
            "cell_offset": row.get("cell_offset", 0),
            "allocation_status": row.get("allocation_status", ""),
            "cell_allocation": dict(row.get("cell_allocation") or {}),
            "key_last_written_at": row.get("last_written_at", ""),
            **fields,
            "secondary_timestamps": secondary_times,
            "timestamp": row.get("last_written_at", ""),
            "timestamp_label": "last_written",
            "timestamp_semantics": "Amcache 인벤토리 키 최종 수정 시각(수집·갱신 시각) — 설치·연결·실행 시각이 아닙니다.",
            "decoded_value_count": len(values),
            "decoded_values": values,
            "native_schema_decoding_available": True,
            "validation_required": True,
            "commercial_grade_ready": False,
            "risk_flags": [],
            "risk_score": 0,
            "raw_preview": f"{section}\\{key_name}" if key_name else section,
        },
    )


def build_native_amcache_records(path: Path, *, hive: object = None) -> Iterable[ArtifactRecord]:
    try:
        stat_result = path.stat()
        with path.open("rb") as handle:
            blob = handle.read(min(stat_result.st_size, MAX_NATIVE_AMCACHE_SCAN_BYTES))
    except OSError:
        return
    source_hashes = file_hashes(path)
    schema_rows, schema_decode_profile = decode_amcache_schema_rows(path if hive is None else hive)
    # Rows whose key, ancestor, value or data cell is free (positive cell size) are not current
    # inventory: they are disclosed on the hive record as recovery candidates only.
    free_cell_rows = [row for row in schema_rows if row.get("allocation_status") != "allocated"]
    schema_rows = [row for row in schema_rows if row.get("allocation_status") == "allocated"]
    extended_rows = [row for row in schema_rows if row.get("extended_inventory")]
    schema_rows = [row for row in schema_rows if not row.get("extended_inventory")]
    # String pivots are a fallback only: skipped when the structural decode produced rows.
    occurrences = [] if schema_rows or free_cell_rows else list(iter_registry_like_string_occurrences(blob))
    strings = list(unique_preserve_order(item["text"] for item in occurrences))
    amcache_clusters = collect_amcache_candidate_clusters(occurrences)
    path_candidates = [
        str(cluster.get("executable_path") or "")
        for cluster in amcache_clusters
        if str(cluster.get("executable_path") or "")
    ][:100]
    if not path_candidates:
        path_candidates = [value for value in strings if looks_like_executable_path(value)][:100]
    sha1_candidates = sorted(set(re.findall(r"(?i)\b[0-9a-f]{40}\b", "\n".join(strings))))[:100]
    if schema_rows and not path_candidates:
        path_candidates = [
            str(amcache_schema_row_fields(row).get("executable_path") or "")
            for row in schema_rows
            if amcache_schema_row_fields(row).get("executable_path")
        ][:100]
    if schema_rows and not sha1_candidates:
        sha1_candidates = sorted(
            {str(amcache_schema_row_fields(row).get("sha1") or "") for row in schema_rows} - {""}
        )[:100]
    hive_validation_checks = {
        "has_path_candidates": bool(path_candidates),
        "has_sha1_candidates": bool(sha1_candidates),
        "has_row_cluster_candidates": bool(amcache_clusters),
        "has_source_offsets": any(cluster.get("source_offset") is not None for cluster in amcache_clusters),
        "native_schema_decoding_available": bool(schema_rows),
        "requires_second_parser_validation": True,
    }
    hive_report_grade = execution_report_grade_assessment(
        execution_validation_matrix(hive_validation_checks),
        validation_required=True,
        gap_ids=["#7"],
        extra_blockers=["native-amcache-schema-decoding-required", "install-and-execution-timestamp-validation-required"],
    )
    hive_schema_version = amcache_schema_version_profile(
        source_format="amcache-hive",
        source_key="Amcache.hve",
        executable_path=path_candidates[0] if path_candidates else "",
        execution_fields={
            "program_name": display_name_for_execution_key(path_candidates[0]) if path_candidates else "",
            "sha1": sha1_candidates[0] if sha1_candidates else "",
        },
        timestamp_source="not_available_native_string_pivot",
        decoded_values={},
        row_cluster_evidence={},
    )
    hive_manifest = amcache_row_manifest(
        source_path=str(path.resolve()),
        source_hashes=source_hashes,
        source_format="amcache-hive",
        source_key="Amcache.hve",
        source_index=0,
        executable_path=path_candidates[0] if path_candidates else "",
        sha1_candidates=sha1_candidates,
        timestamp="",
        timestamp_source="not_available_native_string_pivot",
        source_offset=0,
        row_cluster_evidence={},
        schema_version_profile=hive_schema_version,
        report_grade=hive_report_grade,
    )
    hive_core_accuracy_gates = execution_core_accuracy_gates(
        "amcache-entry",
        {
            "source_path": str(path.resolve()),
            "source_hashes": source_hashes,
            "source_format": "amcache-hive",
            "executable_path": path_candidates[0] if path_candidates else "",
            "sha1_candidates": sha1_candidates,
            "amcache_row_manifest_hash": hive_manifest["manifest_sha256"],
            "validation_checks": hive_validation_checks,
        },
    )
    hive_citation_manifest = amcache_report_citation_manifest(
        source_path=str(path.resolve()),
        source_hashes=source_hashes,
        source_format="amcache-hive",
        source_key="",
        source_index=0,
        executable_path=path_candidates[0] if path_candidates else "",
        sha1_candidates=sha1_candidates,
        timestamp="",
        timestamp_source="not_available_native_string_pivot",
        source_offset=0,
        row_cluster_evidence={},
        report_grade=hive_report_grade,
    )
    yield ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="amcache-hive",
        path=str(path.resolve()),
        supported=True,
        details={
            "parser": "windows-amcache-native-hive-scan",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-hive-string-pivot",
            "reportability": "triage",
            "source_path": str(path.resolve()),
            "source_format": "amcache-hive",
            "source_hashes": source_hashes,
            "size": stat_result.st_size,
            "extracted_string_count": len(strings),
            "path_candidates": path_candidates,
            "sha1_candidates": sha1_candidates,
            "amcache_schema_decode": schema_decode_profile,
            "schema_row_count": len(schema_rows),
            "free_cell_recovery_candidate_count": len(free_cell_rows),
            "amcache_free_cell_recovery_candidates": [
                amcache_free_cell_recovery_candidate(path, source_hashes, row) for row in free_cell_rows
            ],
            "amcache_candidate_clusters": amcache_clusters[:100],
            "amcache_candidate_cluster_count": len(amcache_clusters),
            "amcache_hive_evidence": amcache_hive_evidence(path_candidates, sha1_candidates, strings, amcache_clusters),
            "amcache_schema_version_profile": hive_schema_version,
            "amcache_row_manifest": hive_manifest,
            "amcache_row_manifest_hash": hive_manifest["manifest_sha256"],
            "amcache_report_citation_manifest": hive_citation_manifest,
            "amcache_schema_profile": amcache_schema_profile(
                source_format="amcache-hive",
                timestamp_source="not_available_native_string_pivot",
                validation_checks=hive_validation_checks,
                report_grade=hive_report_grade,
                executable_path=path_candidates[0] if path_candidates else "",
                sha1=sha1_candidates[0] if sha1_candidates else "",
            ),
            "parser_confidence": 0.46,
            "evidence_strength": "amcache-native-string-pivot",
            "validation_required": True,
            "validation_checks": hive_validation_checks,
            "execution_validation_matrix": execution_validation_matrix(hive_validation_checks),
            "execution_report_grade_assessment": hive_report_grade,
            "core_accuracy_gates": hive_core_accuracy_gates,
            "commercial_uplift_evidence": execution_commercial_uplift_evidence(
                "amcache-hive",
                {
                    "source_path": str(path.resolve()),
                    "source_hashes": source_hashes,
                    "source_format": "amcache-hive",
                    "amcache_row_manifest_hash": hive_manifest["manifest_sha256"],
                    "execution_validation_matrix": execution_validation_matrix(hive_validation_checks),
                    "execution_report_grade_assessment": hive_report_grade,
                },
            ),
            "execution_analyst_review_profile": execution_analyst_review_profile(
                artifact_type="amcache-hive",
                source_format="amcache-hive",
                validation_checks=hive_validation_checks,
                report_grade=hive_report_grade,
                risk_flags=sorted({flag for value in path_candidates for flag in execution_path_risk_flags(value)}),
                evidence_fields={
                    "path_candidates": path_candidates,
                    "sha1_candidates": sha1_candidates,
                    "amcache_candidate_cluster_count": len(amcache_clusters),
                },
            ),
            "execution_native_capabilities": EXECUTION_NATIVE_CAPABILITIES,
            "validation_guidance": "Native Amcache.hve string pivots identify program/hash candidates only; validate install/execution timestamps with a dedicated Amcache parser.",
            "commercial_grade_ready": False,
            "commercial_grade_blockers": hive_report_grade["blockers"],
            "risk_flags": sorted({flag for value in path_candidates for flag in execution_path_risk_flags(value)}),
            "risk_score": min(100, len(path_candidates) * 5),
            "raw_preview": " ".join(strings[:25])[:2000],
        },
    )
    for index, schema_row in enumerate(schema_rows):
        yield build_amcache_schema_row_record(path, source_hashes, schema_row, index)
    for index, extended_row in enumerate(extended_rows):
        yield build_amcache_inventory_record(path, source_hashes, extended_row, index)
    clusters_by_path = {normalize_execution_path(str(cluster.get("executable_path") or "")): cluster for cluster in amcache_clusters}
    for index, candidate in enumerate([] if schema_rows else path_candidates[:STRING_CANDIDATE_LIMIT]):
        cluster = clusters_by_path.get(normalize_execution_path(candidate), {})
        cluster_sha1_candidates = [
            str(value) for value in cluster.get("sha1_candidates", []) if str(value)
        ] if isinstance(cluster.get("sha1_candidates"), list) else []
        row_sha1_candidates = sorted(set([*cluster_sha1_candidates, *sha1_candidates]))[:100]
        timestamp_candidates = [
            str(value) for value in cluster.get("timestamp_candidates", []) if str(value)
        ] if isinstance(cluster.get("timestamp_candidates"), list) else []
        timestamp = timestamp_candidates[0] if timestamp_candidates else ""
        timestamp_source = "native-amcache-nearby-string-timestamp-candidate" if timestamp else "not_available_native_string_pivot"
        entry_validation_checks = {
            "has_executable_path": bool(candidate),
            "has_hash_candidates": bool(row_sha1_candidates),
            "has_row_cluster_candidate": bool(cluster),
            "has_source_offset": cluster.get("source_offset") is not None,
            "has_timestamp_candidate": bool(timestamp_candidates),
            "has_nearby_metadata_candidates": bool(cluster.get("metadata_candidates")),
            "native_schema_decoding_available": False,
            "requires_second_parser_validation": True,
            "correlation_targets": execution_correlation_targets("amcache-entry"),
        }
        entry_report_grade = execution_report_grade_assessment(
            execution_validation_matrix(entry_validation_checks),
            validation_required=True,
            gap_ids=["#7"],
            extra_blockers=["native-amcache-schema-decoding-required", "row-level-timestamp-extraction-required"],
        )
        row_cluster_evidence = amcache_row_cluster_evidence(cluster)
        entry_schema_version = amcache_schema_version_profile(
            source_format="amcache-hive",
            source_key="Amcache.hve",
            executable_path=candidate,
            execution_fields={
                "program_name": display_name_for_execution_key(candidate),
                "sha1": row_sha1_candidates[0] if row_sha1_candidates else "",
            },
            timestamp_source=timestamp_source,
            decoded_values={},
            row_cluster_evidence=row_cluster_evidence,
        )
        entry_manifest = amcache_row_manifest(
            source_path=str(path.resolve()),
            source_hashes=source_hashes,
            source_format="amcache-hive",
            source_key="Amcache.hve",
            source_index=index,
            executable_path=candidate,
            sha1_candidates=row_sha1_candidates,
            timestamp=timestamp,
            timestamp_source=timestamp_source,
            source_offset=int(cluster.get("source_offset") or 0) if isinstance(cluster, Mapping) else 0,
            row_cluster_evidence=row_cluster_evidence,
            schema_version_profile=entry_schema_version,
            report_grade=entry_report_grade,
        )
        entry_core_accuracy_gates = execution_core_accuracy_gates(
            "amcache-entry",
            {
                "source_path": str(path.resolve()),
                "source_hashes": source_hashes,
                "source_index": index,
                "source_format": "amcache-hive",
                "executable_path": candidate,
                "program_name": display_name_for_execution_key(candidate),
                "sha1_candidates": sha1_candidates,
                "amcache_row_manifest_hash": entry_manifest["manifest_sha256"],
                "validation_checks": entry_validation_checks,
            },
        )
        entry_citation_manifest = amcache_report_citation_manifest(
            source_path=str(path.resolve()),
            source_hashes=source_hashes,
            source_format="amcache-hive",
            source_key="",
            source_index=index,
            executable_path=candidate,
            sha1_candidates=row_sha1_candidates,
            timestamp=timestamp,
            timestamp_source=timestamp_source,
            source_offset=int(cluster.get("source_offset") or 0) if isinstance(cluster, Mapping) else 0,
            row_cluster_evidence=row_cluster_evidence,
            report_grade=entry_report_grade,
        )
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="amcache-string-candidate",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "windows-amcache-native-hive-scan",
                "severity": "none",
                "label": "문자열 후보 — 증거 아님",
                "evidence_class": "string-candidate-not-evidence",
                "string_candidate_total": len(path_candidates),
                "string_candidate_limit": STRING_CANDIDATE_LIMIT,
                "string_candidate_truncated": len(path_candidates) > STRING_CANDIDATE_LIMIT,
                "string_candidate_note": "구조 디코드 행이 없을 때만 내보내는 문자열 피벗입니다. 타임라인·실행 증거로 쓰지 않습니다.",
                "parser_version": PARSER_VERSION,
                "coverage_status": "native-hive-string-pivot",
                "reportability": "review",
                "source_path": str(path.resolve()),
                "source_format": "amcache-hive",
                "source_hashes": source_hashes,
                "source_index": index,
                "executable_path": candidate,
                "program_name": display_name_for_execution_key(candidate),
                "sha1_candidates": row_sha1_candidates,
                "amcache_row_cluster_evidence": row_cluster_evidence,
                "amcache_evidence": amcache_entry_evidence(
                    source_format="amcache-hive",
                    source_key="",
                    executable_path=candidate,
                    execution_fields={
                        "program_name": display_name_for_execution_key(candidate),
                        "sha1": row_sha1_candidates[0] if row_sha1_candidates else "",
                    },
                    timestamp=timestamp,
                    timestamp_source=timestamp_source,
                    decoded_values={},
                    sha1_candidates=row_sha1_candidates,
                ),
                "amcache_schema_profile": amcache_schema_profile(
                    source_format="amcache-hive",
                    timestamp_source=timestamp_source,
                    validation_checks=entry_validation_checks,
                    report_grade=entry_report_grade,
                    executable_path=candidate,
                    sha1=row_sha1_candidates[0] if row_sha1_candidates else "",
                ),
                "amcache_schema_version_profile": entry_schema_version,
                "amcache_row_manifest": entry_manifest,
                "amcache_row_manifest_hash": entry_manifest["manifest_sha256"],
                "amcache_report_citation_manifest": entry_citation_manifest,
                "timestamp_candidate": timestamp,
                "timestamp_source": timestamp_source,
                "source_offset": cluster.get("source_offset", 0) if isinstance(cluster, Mapping) else 0,
                "source_encoding": cluster.get("source_encoding", "") if isinstance(cluster, Mapping) else "",
                "nearby_metadata_candidates": cluster.get("metadata_candidates", []) if isinstance(cluster, Mapping) else [],
                "artifact_family": "amcache",
                "evidence_strength": "program-presence-or-execution-candidate",
                "parser_confidence": float(cluster.get("parser_confidence") or 0.44) if isinstance(cluster, Mapping) else 0.44,
                "validation_required": True,
                "validation_checks": entry_validation_checks,
                "execution_validation_matrix": execution_validation_matrix(entry_validation_checks),
                "execution_report_grade_assessment": entry_report_grade,
                "core_accuracy_gates": entry_core_accuracy_gates,
                "commercial_uplift_evidence": execution_commercial_uplift_evidence(
                    "amcache-entry",
                    {
                        "source_path": str(path.resolve()),
                        "source_hashes": source_hashes,
                        "source_index": index,
                        "source_format": "amcache-hive",
                        "amcache_row_manifest_hash": entry_manifest["manifest_sha256"],
                        "execution_validation_matrix": execution_validation_matrix(entry_validation_checks),
                        "execution_report_grade_assessment": entry_report_grade,
                    },
                ),
                "execution_analyst_review_profile": execution_analyst_review_profile(
                    artifact_type="amcache-entry",
                    source_format="amcache-hive",
                    validation_checks=entry_validation_checks,
                    report_grade=entry_report_grade,
                    risk_flags=execution_path_risk_flags(candidate),
                    evidence_fields={
                        "executable_path": candidate,
                        "sha1_candidates": row_sha1_candidates,
                        "program_name": display_name_for_execution_key(candidate),
                        "timestamp": timestamp,
                        "source_offset": cluster.get("source_offset", 0) if isinstance(cluster, Mapping) else 0,
                    },
                ),
                "execution_native_capabilities": EXECUTION_NATIVE_CAPABILITIES,
                "validation_guidance": "Validate native Amcache string-pivot rows with AmcacheParser/RECmd before report-grade install/execution claims.",
                "commercial_grade_ready": False,
                "commercial_grade_blockers": entry_report_grade["blockers"],
                "risk_flags": execution_path_risk_flags(candidate),
                "risk_score": min(100, len(execution_path_risk_flags(candidate)) * 25),
                "raw_preview": candidate,
            },
        )


def amcache_free_cell_recovery_candidate(
    path: Path,
    source_hashes: Mapping[str, str],
    row: Mapping[str, object],
) -> dict[str, object]:
    """A structurally decoded Amcache row that rests on a free cell: recovery candidate, not inventory."""
    cell_offset = int(row.get("cell_offset") or 0)
    return {
        "section": row.get("section", ""),
        "key_name": row.get("key_name", ""),
        "extended_inventory": bool(row.get("extended_inventory")),
        "cell_offset": cell_offset,
        "cell_offset_hex": f"0x{cell_offset:x}",
        "allocation_status": row.get("allocation_status", ""),
        "cell_allocation": dict(row.get("cell_allocation") or {}),
        "key_last_written_at": row.get("last_written_at", ""),
        "decoded_values": dict(amcache_masked_values(row.get("values") if isinstance(row.get("values"), Mapping) else {})),
        "source_path": str(path.resolve()),
        "source_sha256": str(source_hashes.get("sha256") or ""),
        "candidate_source": "native-amcache-parent-reference-to-free-cell",
        "recovery_note": "해제된(양수 크기) 셀에 놓인 행이라 현재 인벤토리에서 제외한 복구 후보입니다. 전용 도구로 검증하기 전에는 보고에 쓰지 않습니다.",
    }
