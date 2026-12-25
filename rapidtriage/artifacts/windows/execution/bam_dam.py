"""BAM/DAM decoding and records from SYSTEM hives."""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import file_hashes
from ..registry.values import filetime_to_iso_ticks
from .bam_dam_evidence import (
    bam_dam_entry_evidence,
    collect_bam_dam_candidate_clusters,
)
from .constants import (
    BAM_DAM_ROW_CLUSTER_WINDOW_BYTES,
    MAX_HIVE_STRING_SCAN_BYTES,
    PARSER_VERSION,
    PROVIDER_NAME,
    STRING_CANDIDATE_LIMIT,
    SYSTEM_HIVE_NAME,
)
from .hives import collect_hive_records, decode_native_hive, native_control_sets
from .string_scan import (
    cluster_neighbourhood,
    cluster_texts,
    iter_registry_like_string_occurrences,
    string_candidate_fields,
)
from .validation import (
    execution_correlation_targets,
    execution_path_risk_flags,
    execution_risk_flags,
)
from .values import execution_device_path


def collect_native_bam_dam_system_hives(root: Path) -> Iterable[ArtifactRecord]:
    return collect_hive_records(root, SYSTEM_HIVE_NAME, build_native_bam_dam_records)


def build_native_bam_dam_records(path: Path, *, hive: object = None) -> Iterable[ArtifactRecord]:
    try:
        stat_result = path.stat()
        with path.open("rb") as handle:
            blob = handle.read(min(stat_result.st_size, MAX_HIVE_STRING_SCAN_BYTES))
    except OSError:
        return

    source_hashes = file_hashes(path)
    schema_rows, schema_decode_profile = decode_bam_dam_schema(path if hive is None else hive)
    # String pivots are a fallback only: skipped when the structural decode produced rows.
    occurrences = [] if schema_rows else list(iter_registry_like_string_occurrences(blob))
    clusters = collect_bam_dam_candidate_clusters(occurrences)
    for index, schema_row in enumerate(schema_rows):
        yield build_bam_dam_schema_entry_record(path, source_hashes, schema_row, index)
    for index, cluster in enumerate(clusters[:STRING_CANDIDATE_LIMIT]):
        yield build_bam_dam_string_candidate_record(
            path,
            source_hashes,
            cluster,
            index,
            candidate_total=len(clusters),
            schema_decode_profile=schema_decode_profile,
        )


def build_bam_dam_string_candidate_record(
    path: Path,
    source_hashes: Mapping[str, str],
    cluster: Mapping[str, object],
    index: int,
    *,
    candidate_total: int,
    schema_decode_profile: Mapping[str, object],
) -> ArtifactRecord:
    """A program path found only as a string of a SYSTEM hive without decodable BAM/DAM rows."""
    source_path = str(path.resolve())
    source_format = "system-hive-native-bam-dam-scan"
    # WHY: evidence attribution: strings of a whole-hive scan name neither the key, the user nor a time of the path.
    source_key = ""
    user_sid = ""
    timestamp = ""
    timestamp_source = "not_available_native_string_pivot"
    executable_path = str(cluster.get("executable_path") or "")
    device_path = execution_device_path(executable_path)
    source_offset = int(cluster.get("source_offset") or 0)
    metadata_candidates = cluster_texts(cluster, "nearby_metadata_candidates")
    risk_flags = execution_risk_flags("bam-entry", executable_path, {})
    validation_checks = {
        "has_executable_path": bool(executable_path),
        "has_user_or_sid": False,
        "has_user": False,
        "has_timestamp": False,
        "has_source_offset": cluster.get("source_offset") is not None,
        "has_nearby_metadata_candidates": bool(metadata_candidates),
        "requires_correlation": True,
        "native_binary_layout_decoding_available": False,
        "correlation_targets": execution_correlation_targets("bam-entry"),
    }
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="bam-string-candidate",
        path=source_path,
        supported=True,
        details={
            "parser": "windows-bam-dam-native-system-hive-scan",
            **string_candidate_fields(candidate_total),
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-system-hive-string-pivot",
            "reportability": "review",
            "source_path": source_path,
            "source_format": source_format,
            "source_hashes": source_hashes,
            "source_index": index,
            "source_offset": source_offset,
            "source_encoding": cluster.get("source_encoding", ""),
            "executable_path": executable_path,
            "device_path": device_path,
            "nearby_sid_candidates": cluster_texts(cluster, "nearby_sid_candidates"),
            "nearby_timestamp_candidates": cluster_texts(cluster, "timestamp_candidates"),
            "nearby_metadata_candidates": metadata_candidates,
            **cluster_neighbourhood(cluster, BAM_DAM_ROW_CLUSTER_WINDOW_BYTES),
            "bam_dam_evidence": bam_dam_entry_evidence(
                key=source_key,
                executable_path=executable_path,
                user_sid=user_sid,
                timestamp=timestamp,
                timestamp_source=timestamp_source,
                decoded_values={},
                source_format=source_format,
                source_offset=source_offset,
                nearby_metadata_candidates=metadata_candidates,
            ),
            "bam_dam_schema_decode": schema_decode_profile,
            "parser_confidence": float(cluster.get("parser_confidence") or 0.54),
            "validation_required": True,
            "validation_checks": validation_checks,
            "execution_caveat": "BAM/DAM should be correlated with other execution artifacts for final conclusions.",
            "validation_guidance": "Native SYSTEM hive scan preserves BAM/DAM path/SID/timestamp pivots only; validate binary FILETIME row decoding before report-grade execution claims.",
            "risk_flags": risk_flags,
            "risk_score": min(100, len(execution_path_risk_flags(executable_path)) * 25 + 25),
            "raw_preview": executable_path,
        },
    )


def decode_bam_dam_schema(blob: object) -> tuple[list[dict[str, object]], dict[str, object]]:
    return decode_native_hive(blob, decode_bam_dam_schema_native)


def build_bam_dam_schema_entry_record(
    path: Path,
    source_hashes: Mapping[str, str],
    row: Mapping[str, object],
    index: int,
) -> ArtifactRecord:
    executable_path = str(row.get("executable_path") or "")
    timestamp = str(row.get("timestamp") or "")
    user_sid = str(row.get("user_sid") or "")
    validation_checks = {
        "has_executable_path": bool(executable_path),
        "has_user_or_sid": bool(user_sid),
        "has_user": bool(user_sid),
        "has_timestamp": bool(timestamp),
        "has_source_offset": bool(row.get("value_cell_offset")),
        "requires_correlation": True,
        "requires_second_parser_validation": True,
        "native_binary_layout_decoding_available": True,
        "correlation_targets": execution_correlation_targets("bam-entry"),
    }
    source_path = str(path.resolve())
    control_set = str(row.get("control_set") or "")
    service = str(row.get("service") or "bam")
    source_key = (
        f"SYSTEM\\{control_set}\\Services\\{service}\\State\\UserSettings\\{user_sid}"
        if control_set
        else f"SYSTEM\\ControlSet*\\Services\\{service}\\*\\UserSettings\\{user_sid}"
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="bam-schema-entry",
        path=source_path,
        supported=True,
        details={
            "parser": "windows-bam-dam-schema-entry",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-schema-decode",
            "reportability": "review",
            "source_path": source_path,
            "source_format": "system-hive-native-bam-dam-decode",
            "source_hashes": dict(source_hashes),
            "source_key": source_key,
            "source_index": index,
            "service": service,
            "control_set": control_set,
            "user_sid": user_sid,
            "sid_key_cell_offset": row.get("sid_key_cell_offset", 0),
            "value_cell_offset": row.get("value_cell_offset", 0),
            "executable_path": executable_path,
            "device_path": execution_device_path(executable_path),
            "timestamp": timestamp,
            "timestamp_source": "native-bam-dam-value-filetime" if timestamp else "not_present_in_value",
            "timestamp_label": "last_execution" if timestamp else "",
            "sequence_number": row.get("sequence_number", ""),
            "version": row.get("version", ""),
            "key_last_written_at": row.get("key_last_written_at", ""),
            "value_data_size": row.get("value_data_size", 0),
            "native_binary_layout_decoding_available": True,
            "evidence_strength": "recent-execution-indicator-candidate",
            "validation_required": True,
            "validation_checks": validation_checks,
            # WHY: timestamp meaning: the value alone does not tell a start of the program from the end of its activity.
            "execution_caveat": (
                "The FILETIME of a BAM/DAM value can be the last execution or belong to an activity window; confirm it with "
                "a second tool, and correlate with Prefetch or ShimCache before stating an execution."
            ),
            "risk_flags": execution_risk_flags("bam-entry", executable_path, {}),
            "risk_score": min(100, len(execution_path_risk_flags(executable_path)) * 25 + 25),
            "raw_preview": executable_path,
        },
    )


def iter_user_settings_sid_keys(hive: object) -> Iterator[tuple[str, str, object]]:
    """``(control set, service, SID key)`` below every BAM/DAM ``UserSettings`` key of the hive."""
    for control_set in native_control_sets(hive):
        for service in ("bam", "dam"):
            for relative in (f"Services\\{service}\\State\\UserSettings", f"Services\\{service}\\UserSettings"):
                user_settings = hive.open_key(relative, start=control_set)  # type: ignore[attr-defined]
                if user_settings is None:
                    continue
                for sid_key in hive.subkeys(user_settings):  # type: ignore[attr-defined]
                    if str(sid_key.name).startswith("S-1-"):
                        yield str(control_set.name), service, sid_key  # type: ignore[attr-defined]


def decode_bam_dam_schema_native(hive: object) -> tuple[list[dict[str, object]], dict[str, object]]:
    profile: dict[str, object] = {"decode_status": "no-key", "sid_keys_seen": 0, "reader": "native-regf-tree-walk"}
    rows: list[dict[str, object]] = []
    for control_set, service, sid_key in iter_user_settings_sid_keys(hive):
        profile["sid_keys_seen"] = int(profile["sid_keys_seen"]) + 1
        values = hive.values(sid_key)  # type: ignore[attr-defined]
        meta = {str(v.name).lower(): hive.value_data(v) for v in values}  # type: ignore[attr-defined]
        for value in values:
            name = str(value.name)
            if name.lower() in {"sequencenumber", "version"}:
                continue
            data = hive.value_bytes(value)  # type: ignore[attr-defined]
            rows.append(
                {
                    "service": service,
                    "control_set": control_set,
                    "user_sid": str(sid_key.name),  # type: ignore[attr-defined]
                    "sid_key_cell_offset": 4096 + int(sid_key.offset or 0),  # type: ignore[attr-defined]
                    "value_cell_offset": 4096 + int(value.offset or 0),
                    "executable_path": name,
                    "timestamp": filetime_to_iso_ticks(int.from_bytes(data[:8], "little")) if len(data) >= 8 else "",
                    "sequence_number": str(meta.get("sequencenumber", "")),
                    "version": str(meta.get("version", "")),
                    "key_last_written_at": sid_key.last_written_at,  # type: ignore[attr-defined]
                    "value_data_size": int(value.data_size or 0),
                }
            )
    profile["decode_status"] = "decoded" if rows else "no-decodable-rows"
    profile["schema_row_count"] = len(rows)
    return rows, profile
