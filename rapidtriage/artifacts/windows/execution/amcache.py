"""Amcache records from Amcache.hve hives."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import file_hashes
from .amcache_evidence import (
    amcache_entry_evidence,
    amcache_hive_evidence,
    amcache_row_cluster_evidence,
    amcache_schema_version_profile,
    collect_amcache_candidate_clusters,
)
from .amcache_rows import (
    amcache_inventory_fields,
    amcache_legacy_file_times,
    amcache_link_date_iso,
    amcache_masked_values,
    amcache_schema_row_fields,
    decode_amcache_schema_rows,
)
from .constants import (
    AMCACHE_EXTENDED_SECTIONS,
    AMCACHE_HIVE_NAME,
    MAX_HIVE_STRING_SCAN_BYTES,
    PARSER_VERSION,
    PROVIDER_NAME,
    STRING_CANDIDATE_LIMIT,
)
from .hives import collect_hive_records
from .string_scan import (
    cluster_texts,
    hive_string_scan_limitations,
    iter_registry_like_string_occurrences,
    string_candidate_fields,
)
from .validation import (
    execution_correlation_targets,
    execution_path_risk_flags,
)
from .values import (
    display_name_for_execution_key,
    looks_like_executable_path,
    normalize_execution_path,
    unique_preserve_order,
)


def collect_native_amcache_hives(root: Path) -> Iterable[ArtifactRecord]:
    return collect_hive_records(root, AMCACHE_HIVE_NAME, build_native_amcache_records)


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
    source_path = str(path.resolve())
    risk_flags = execution_path_risk_flags(fields["executable_path"])
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="amcache-schema-row",
        path=source_path,
        supported=True,
        details={
            "parser": "windows-amcache-schema-row",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-schema-row",
            "reportability": "review",
            "source_path": source_path,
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
            **amcache_legacy_file_times(row),
            "timestamp": row.get("last_written_at", ""),
            "timestamp_label": "last_written",
            "timestamp_semantics": "Amcache 항목 키 최종 수정 시각(최초 기록·갱신) — 실행 시각이 아닙니다.",
            "decoded_value_count": len(row.get("values") or {}),
            "decoded_values": dict(row.get("values") or {}),
            "native_schema_decoding_available": True,
            "validation_checks": validation_checks,
            "validation_required": True,
            "execution_caveat": (
                "The values are read from the structure of the hive; confirm the meaning of the fields and of the time with a "
                "second tool. An Amcache row does not show that the program ran."
            ),
            "risk_flags": risk_flags,
            "risk_score": min(100, len(risk_flags) * 25),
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
    source_path = str(path.resolve())
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type=artifact_type,
        path=source_path,
        supported=True,
        details={
            "parser": "windows-amcache-inventory-row",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-schema-row",
            "reportability": "review",
            "label": label,
            "source_path": source_path,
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
            "risk_flags": [],
            "risk_score": 0,
            "raw_preview": f"{section}\\{key_name}" if key_name else section,
        },
    )


def build_native_amcache_records(path: Path, *, hive: object = None) -> Iterable[ArtifactRecord]:
    try:
        stat_result = path.stat()
        with path.open("rb") as handle:
            blob = handle.read(min(stat_result.st_size, MAX_HIVE_STRING_SCAN_BYTES))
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
    clusters = collect_amcache_candidate_clusters(occurrences)
    path_candidates, sha1_candidates = amcache_program_candidates(strings, clusters, schema_rows)
    yield build_amcache_hive_record(
        path,
        source_hashes,
        size=stat_result.st_size,
        schema_decode_profile=schema_decode_profile,
        schema_row_count=len(schema_rows),
        free_cell_rows=free_cell_rows,
        strings=strings,
        clusters=clusters,
        path_candidates=path_candidates,
        sha1_candidates=sha1_candidates,
    )
    for index, schema_row in enumerate(schema_rows):
        yield build_amcache_schema_row_record(path, source_hashes, schema_row, index)
    for index, extended_row in enumerate(extended_rows):
        yield build_amcache_inventory_record(path, source_hashes, extended_row, index)
    if schema_rows:
        return
    clusters_by_path = {normalize_execution_path(str(cluster.get("executable_path") or "")): cluster for cluster in clusters}
    for index, candidate in enumerate(path_candidates[:STRING_CANDIDATE_LIMIT]):
        yield build_amcache_string_candidate_record(
            path,
            source_hashes,
            candidate,
            index,
            cluster=clusters_by_path.get(normalize_execution_path(candidate), {}),
            candidate_total=len(path_candidates),
        )


def amcache_program_candidates(
    strings: Sequence[str],
    clusters: Sequence[Mapping[str, object]],
    schema_rows: Sequence[Mapping[str, object]],
) -> tuple[list[str], list[str]]:
    """``(executable paths, SHA1 values)`` of the hive strings, or of the decoded rows when no string has any."""
    paths = [
        str(cluster.get("executable_path") or "") for cluster in clusters if str(cluster.get("executable_path") or "")
    ][:100]
    if not paths:
        paths = [value for value in strings if looks_like_executable_path(value)][:100]
    sha1_values = sorted(set(re.findall(r"(?i)\b[0-9a-f]{40}\b", "\n".join(strings))))[:100]
    if schema_rows and not (paths and sha1_values):
        row_fields = [amcache_schema_row_fields(row) for row in schema_rows]
        paths = paths or [fields["executable_path"] for fields in row_fields if fields["executable_path"]][:100]
        sha1_values = sha1_values or sorted({fields["sha1"] for fields in row_fields} - {""})[:100]
    return paths, sha1_values


def build_amcache_hive_record(
    path: Path,
    source_hashes: Mapping[str, str],
    *,
    size: int,
    schema_decode_profile: Mapping[str, object],
    schema_row_count: int,
    free_cell_rows: Sequence[Mapping[str, object]],
    strings: list[str],
    clusters: list[dict[str, object]],
    path_candidates: list[str],
    sha1_candidates: list[str],
) -> ArtifactRecord:
    """The one row that describes the hive itself: decode counts, candidates, and recovery candidates."""
    source_path = str(path.resolve())
    first_path = path_candidates[0] if path_candidates else ""
    timestamp_source = "not_available_native_string_pivot"
    risk_flags = sorted({flag for value in path_candidates for flag in execution_path_risk_flags(value)})
    validation_checks = {
        "has_path_candidates": bool(path_candidates),
        "has_sha1_candidates": bool(sha1_candidates),
        "has_row_cluster_candidates": bool(clusters),
        "has_source_offsets": any(cluster.get("source_offset") is not None for cluster in clusters),
        "native_schema_decoding_available": bool(schema_row_count),
        "requires_second_parser_validation": True,
    }
    schema_version = amcache_schema_version_profile(
        source_format="amcache-hive",
        source_key="Amcache.hve",
        executable_path=first_path,
        execution_fields={
            "program_name": display_name_for_execution_key(first_path),
            # WHY: evidence attribution: the hive lists paths and hashes apart; the first of each are no pair.
            "sha1": "",
        },
        timestamp_source=timestamp_source,
        decoded_values={},
        row_cluster_evidence={},
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="amcache-hive",
        path=source_path,
        supported=True,
        details={
            "parser": "windows-amcache-native-hive-scan",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-hive-string-pivot",
            "reportability": "triage",
            "source_path": source_path,
            "source_format": "amcache-hive",
            "source_hashes": source_hashes,
            "size": size,
            "extracted_string_count": len(strings),
            "path_candidates": path_candidates,
            "sha1_candidates": sha1_candidates,
            "amcache_schema_decode": schema_decode_profile,
            "schema_row_count": schema_row_count,
            "free_cell_recovery_candidate_count": len(free_cell_rows),
            "amcache_free_cell_recovery_candidates": [
                amcache_free_cell_recovery_candidate(path, source_hashes, row) for row in free_cell_rows
            ],
            "amcache_candidate_clusters": clusters[:100],
            "amcache_candidate_cluster_count": len(clusters),
            "amcache_hive_evidence": amcache_hive_evidence(path_candidates, sha1_candidates, strings, clusters),
            "amcache_schema_version_profile": schema_version,
            "parser_confidence": 0.46,
            "evidence_strength": "amcache-native-string-pivot",
            "legal_limitations": hive_string_scan_limitations(),
            "validation_required": True,
            "validation_checks": validation_checks,
            "validation_guidance": "Native Amcache.hve string pivots identify program/hash candidates only; validate install/execution timestamps with a dedicated Amcache parser.",
            "risk_flags": risk_flags,
            "risk_score": min(100, len(path_candidates) * 5),
            "raw_preview": " ".join(strings[:25])[:2000],
        },
    )


def build_amcache_string_candidate_record(
    path: Path,
    source_hashes: Mapping[str, str],
    candidate: str,
    index: int,
    *,
    cluster: Mapping[str, object],
    candidate_total: int,
) -> ArtifactRecord:
    """A program path found only as a string of an undecodable hive; neighbouring hashes and times are listed apart."""
    source_path = str(path.resolve())
    program_name = display_name_for_execution_key(candidate)
    source_offset = int(cluster.get("source_offset") or 0)
    # WHY: evidence attribution: a hash or time that only lies near the path string is not a value of that program.
    sha1_candidates: list[str] = []
    timestamp = ""
    timestamp_source = "not_available_native_string_pivot"
    risk_flags = execution_path_risk_flags(candidate)
    validation_checks = {
        "has_executable_path": bool(candidate),
        "has_hash_candidates": bool(sha1_candidates),
        "has_row_cluster_candidate": bool(cluster),
        "has_source_offset": cluster.get("source_offset") is not None,
        "has_timestamp_candidate": False,
        "has_nearby_metadata_candidates": bool(cluster.get("metadata_candidates")),
        "native_schema_decoding_available": False,
        "requires_second_parser_validation": True,
        "correlation_targets": execution_correlation_targets("amcache-entry"),
    }
    row_cluster_evidence = amcache_row_cluster_evidence(cluster)
    execution_fields = {"program_name": program_name, "sha1": ""}
    schema_version = amcache_schema_version_profile(
        source_format="amcache-hive",
        source_key="Amcache.hve",
        executable_path=candidate,
        execution_fields=execution_fields,
        timestamp_source=timestamp_source,
        decoded_values={},
        row_cluster_evidence=row_cluster_evidence,
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="amcache-string-candidate",
        path=source_path,
        supported=True,
        details={
            "parser": "windows-amcache-native-hive-scan",
            **string_candidate_fields(candidate_total),
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-hive-string-pivot",
            "reportability": "review",
            "source_path": source_path,
            "source_format": "amcache-hive",
            "source_hashes": source_hashes,
            "source_index": index,
            "executable_path": candidate,
            "program_name": program_name,
            "nearby_sha1_candidates": cluster_texts(cluster, "sha1_candidates"),
            "nearby_timestamp_candidates": cluster_texts(cluster, "timestamp_candidates"),
            "amcache_row_cluster_evidence": row_cluster_evidence,
            "amcache_evidence": amcache_entry_evidence(
                source_format="amcache-hive",
                source_key="",
                executable_path=candidate,
                execution_fields=execution_fields,
                timestamp=timestamp,
                timestamp_source=timestamp_source,
                decoded_values={},
                sha1_candidates=sha1_candidates,
            ),
            "amcache_schema_version_profile": schema_version,
            "source_offset": source_offset,
            "source_encoding": cluster.get("source_encoding", ""),
            "nearby_metadata_candidates": cluster.get("metadata_candidates", []),
            "artifact_family": "amcache",
            "parser_confidence": float(cluster.get("parser_confidence") or 0.44),
            "validation_required": True,
            "validation_checks": validation_checks,
            "validation_guidance": "Validate native Amcache string-pivot rows with AmcacheParser/RECmd before report-grade install/execution claims.",
            "risk_flags": risk_flags,
            "risk_score": min(100, len(risk_flags) * 25),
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
