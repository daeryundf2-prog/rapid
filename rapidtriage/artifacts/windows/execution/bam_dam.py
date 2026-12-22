"""BAM/DAM decoding and records from SYSTEM hives."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import file_hashes
from ..._walk import sorted_evidence_files
from ..common import build_forensic_review
from .bam_dam_evidence import (
    bam_dam_decode_profile,
    bam_dam_entry_evidence,
    bam_dam_report_citation_manifest,
    bam_dam_row_cluster_evidence,
    bam_dam_row_manifest,
    collect_bam_dam_candidate_clusters,
)
from .constants import (
    EXECUTION_NATIVE_CAPABILITIES,
    MAX_NATIVE_BAM_DAM_SCAN_BYTES,
    PARSER_VERSION,
    PROVIDER_NAME,
    STRING_CANDIDATE_LIMIT,
    SYSTEM_HIVE_NAME,
)
from .hives import native_control_sets, native_hive_from, with_hive_engine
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
    execution_risk_flags,
    execution_validation_matrix,
)
from .values import filetime_to_iso


def collect_native_bam_dam_system_hives(root: Path) -> Iterable[ArtifactRecord]:
    seen: set[Path] = set()
    for path in sorted_evidence_files(root):
        if path.name.upper() != SYSTEM_HIVE_NAME:
            continue
        resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        yield from with_hive_engine(path, build_native_bam_dam_records)


def build_native_bam_dam_records(path: Path, *, hive: object = None) -> Iterable[ArtifactRecord]:
    try:
        stat_result = path.stat()
        with path.open("rb") as handle:
            blob = handle.read(min(stat_result.st_size, MAX_NATIVE_BAM_DAM_SCAN_BYTES))
    except OSError:
        return

    source_hashes = file_hashes(path)
    schema_rows, schema_decode_profile = decode_bam_dam_schema(path if hive is None else hive)
    # String pivots are a fallback only: skipped when the structural decode produced rows.
    occurrences = [] if schema_rows else list(iter_registry_like_string_occurrences(blob))
    markers = [
        item
        for item in occurrences
        if "\\services\\bam\\" in str(item.get("text") or "").lower()
        or "\\services\\dam\\" in str(item.get("text") or "").lower()
    ]
    clusters = collect_bam_dam_candidate_clusters(occurrences)
    if not clusters and not markers and not schema_rows:
        return
    for index, schema_row in enumerate(schema_rows):
        yield build_bam_dam_schema_entry_record(path, source_hashes, schema_row, index)

    for index, cluster in enumerate([] if schema_rows else clusters[:STRING_CANDIDATE_LIMIT]):
        executable_path = str(cluster.get("executable_path") or "")
        timestamp_candidates = [
            str(value) for value in cluster.get("timestamp_candidates", []) if str(value)
        ] if isinstance(cluster.get("timestamp_candidates"), list) else []
        timestamp = timestamp_candidates[0] if timestamp_candidates else ""
        user_sid = str(cluster.get("user_sid") or "")
        source_key = str(cluster.get("source_key") or "SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings")
        row_checks = {
            "has_executable_path": bool(executable_path),
            "has_user_or_sid": bool(user_sid),
            "has_user": bool(user_sid),
            "has_timestamp": bool(timestamp),
            "has_source_offset": cluster.get("source_offset") is not None,
            "has_nearby_metadata_candidates": bool(cluster.get("nearby_metadata_candidates")),
            "requires_correlation": True,
            "native_binary_layout_decoding_available": False,
            "correlation_targets": execution_correlation_targets("bam-entry"),
        }
        row_report_grade = execution_report_grade_assessment(
            execution_validation_matrix(row_checks),
            validation_required=True,
            gap_ids=["#9"],
            extra_blockers=["native-system-hive-bam-decoding-required", "bam-dam-filetime-row-validation-required"],
        )
        row_cluster_evidence = bam_dam_row_cluster_evidence(cluster)
        decode_profile = bam_dam_decode_profile(
            validation_checks=row_checks,
            report_grade=row_report_grade,
            executable_path=executable_path,
            user_sid=user_sid,
            timestamp=timestamp,
            timestamp_source="native-bam-dam-nearby-string-timestamp-candidate" if timestamp else "not_available_native_string_pivot",
            source_format="system-hive-native-bam-dam-scan",
        )
        bam_dam_manifest = bam_dam_row_manifest(
            source_path=str(path.resolve()),
            source_hashes=source_hashes,
            source_format="system-hive-native-bam-dam-scan",
            source_key=source_key,
            source_index=index,
            executable_path=executable_path,
            user_sid=user_sid,
            timestamp=timestamp,
            timestamp_source="native-bam-dam-nearby-string-timestamp-candidate" if timestamp else "not_available_native_string_pivot",
            source_offset=int(cluster.get("source_offset") or 0),
            row_cluster_evidence=row_cluster_evidence,
            decode_profile=decode_profile,
            report_grade=row_report_grade,
        )
        core_accuracy_gates = execution_core_accuracy_gates(
            "bam-entry",
            {
                "source_path": str(path.resolve()),
                "source_hashes": source_hashes,
                "source_index": index,
                "source_format": "system-hive-native-bam-dam-scan",
                "source_key": source_key,
                "executable_path": executable_path,
                "device_path": executable_path,
                "user_sid": user_sid,
                "timestamp": timestamp,
                "bam_dam_row_manifest_hash": bam_dam_manifest.get("manifest_sha256", ""),
                "validation_checks": row_checks,
            },
        )
        citation_manifest = bam_dam_report_citation_manifest(
            source_path=str(path.resolve()),
            source_hashes=source_hashes,
            source_format="system-hive-native-bam-dam-scan",
            source_key=source_key,
            source_index=index,
            executable_path=executable_path,
            user_sid=user_sid,
            timestamp=timestamp,
            timestamp_source="native-bam-dam-nearby-string-timestamp-candidate" if timestamp else "not_available_native_string_pivot",
            source_offset=int(cluster.get("source_offset") or 0),
            row_cluster_evidence=row_cluster_evidence,
            report_grade=row_report_grade,
        )
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="bam-string-candidate",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "windows-bam-dam-native-system-hive-scan",
                "severity": "none",
                "label": "문자열 후보 — 증거 아님",
                "evidence_class": "string-candidate-not-evidence",
                "string_candidate_total": len(clusters),
                "string_candidate_limit": STRING_CANDIDATE_LIMIT,
                "string_candidate_truncated": len(clusters) > STRING_CANDIDATE_LIMIT,
                "string_candidate_note": "구조 디코드 행이 없을 때만 내보내는 문자열 피벗입니다. 타임라인·실행 증거로 쓰지 않습니다.",
                "parser_version": PARSER_VERSION,
                "coverage_status": "native-system-hive-string-pivot",
                "reportability": "review",
                "source_path": str(path.resolve()),
                "source_format": "system-hive-native-bam-dam-scan",
                "source_hashes": source_hashes,
                "source_index": index,
                "source_key": source_key,
                "source_offset": cluster.get("source_offset", 0),
                "source_encoding": cluster.get("source_encoding", ""),
                "executable_path": executable_path,
                "device_path": executable_path if executable_path.lower().startswith("\\device\\") else "",
                "user_sid": user_sid,
                "timestamp_candidate": timestamp,
                "timestamp_source": "native-bam-dam-nearby-string-timestamp-candidate" if timestamp else "not_available_native_string_pivot",
                "nearby_metadata_candidates": cluster.get("nearby_metadata_candidates", []),
                "bam_dam_evidence": bam_dam_entry_evidence(
                    key=source_key,
                    executable_path=executable_path,
                    user_sid=user_sid,
                    timestamp=timestamp,
                    timestamp_source="native-bam-dam-nearby-string-timestamp-candidate" if timestamp else "not_available_native_string_pivot",
                    decoded_values={},
                    source_format="system-hive-native-bam-dam-scan",
                    source_offset=int(cluster.get("source_offset") or 0),
                    nearby_metadata_candidates=[
                        str(value) for value in cluster.get("nearby_metadata_candidates", [])
                    ] if isinstance(cluster.get("nearby_metadata_candidates"), list) else [],
                ),
                "bam_dam_decode_profile": decode_profile,
                "bam_dam_schema_decode": schema_decode_profile,
                "bam_dam_row_manifest": bam_dam_manifest,
                "bam_dam_row_manifest_hash": bam_dam_manifest.get("manifest_sha256", ""),
                "bam_dam_report_citation_manifest": citation_manifest,
                "bam_dam_report_citation_manifest_hash": citation_manifest["manifest_sha256"],
                "evidence_strength": "recent-execution-indicator-candidate",
                "parser_confidence": float(cluster.get("parser_confidence") or 0.54),
                "validation_required": True,
                "validation_checks": row_checks,
                "execution_validation_matrix": execution_validation_matrix(row_checks),
                "execution_report_grade_assessment": row_report_grade,
                "core_accuracy_gates": core_accuracy_gates,
                "commercial_uplift_evidence": execution_commercial_uplift_evidence(
                    "bam-entry",
                    {
                        "source_path": str(path.resolve()),
                        "source_hashes": source_hashes,
                        "source_index": index,
                        "source_format": "system-hive-native-bam-dam-scan",
                        "bam_dam_row_manifest_hash": bam_dam_manifest.get("manifest_sha256", ""),
                        "execution_validation_matrix": execution_validation_matrix(row_checks),
                        "execution_report_grade_assessment": row_report_grade,
                    },
                ),
                "execution_analyst_review_profile": execution_analyst_review_profile(
                    artifact_type="bam-entry",
                    source_format="system-hive-native-bam-dam-scan",
                    validation_checks=row_checks,
                    report_grade=row_report_grade,
                    risk_flags=execution_risk_flags("bam-entry", executable_path, {}),
                    evidence_fields={
                        "executable_path": executable_path,
                        "device_path": executable_path if executable_path.lower().startswith("\\device\\") else "",
                        "user_sid": user_sid,
                        "timestamp": timestamp,
                        "source_key": source_key,
                        "source_offset": cluster.get("source_offset", 0),
                    },
                ),
                "execution_native_capabilities": EXECUTION_NATIVE_CAPABILITIES,
                "execution_caveat": "BAM/DAM should be correlated with other execution artifacts for final conclusions.",
                "validation_guidance": "Native SYSTEM hive scan preserves BAM/DAM path/SID/timestamp pivots only; validate binary FILETIME row decoding before report-grade execution claims.",
                "commercial_grade_ready": False,
                "commercial_grade_blockers": row_report_grade["blockers"],
                "risk_flags": execution_risk_flags("bam-entry", executable_path, {}),
                "risk_score": min(100, len(execution_path_risk_flags(executable_path)) * 25 + 25),
                "raw_preview": executable_path,
            },
        )


def decode_bam_dam_schema(blob: object) -> tuple[list[dict[str, object]], dict[str, object]]:
    hive = native_hive_from(blob)
    if hive is None:
        return [], {"decode_status": "not-regf"}
    try:
        return decode_bam_dam_schema_native(hive)
    finally:
        if hive is not blob:
            hive.close()  # type: ignore[attr-defined]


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
    report_grade = execution_report_grade_assessment(
        execution_validation_matrix(validation_checks),
        validation_required=True,
        gap_ids=["#9"],
        extra_blockers=["bam-dam-filetime-row-validation-required"],
    )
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
        path=str(path.resolve()),
        supported=True,
        details={
            "parser": "windows-bam-dam-schema-entry",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-schema-decode",
            "reportability": "review",
            "source_path": str(path.resolve()),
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
            "device_path": executable_path if executable_path.lower().startswith("\\device\\") else "",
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
            "execution_validation_matrix": execution_validation_matrix(validation_checks),
            "execution_report_grade_assessment": report_grade,
            "forensic_review": build_forensic_review(
                gap_id="#9",
                artifact_goal="BAM/DAM per-user execution row reconstruction",
                primary_evidence=[
                    f"path={executable_path}" if executable_path else "",
                    f"sid={user_sid}" if user_sid else "",
                    f"timestamp={timestamp}" if timestamp else "",
                ],
                validation_required=True,
                report_grade_assessment=report_grade,
                caveats=[
                    "BAM/DAM value FILETIME semantics (last-execution vs activity window) require trusted-tool confirmation",
                    "correlate with Prefetch/ShimCache before execution claims",
                ],
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": report_grade["blockers"],
            "risk_flags": execution_risk_flags("bam-entry", executable_path, {}),
            "risk_score": min(100, len(execution_path_risk_flags(executable_path)) * 25 + 25),
            "raw_preview": executable_path,
        },
    )


def decode_bam_dam_schema_native(hive: object) -> tuple[list[dict[str, object]], dict[str, object]]:
    profile: dict[str, object] = {"decode_status": "no-key", "sid_keys_seen": 0, "reader": "native-regf-tree-walk"}
    rows: list[dict[str, object]] = []
    for control_set in native_control_sets(hive):
        for service in ("bam", "dam"):
            for relative in (f"Services\\{service}\\State\\UserSettings", f"Services\\{service}\\UserSettings"):
                user_settings = hive.open_key(relative, start=control_set)  # type: ignore[attr-defined]
                if user_settings is None:
                    continue
                for sid_key in hive.subkeys(user_settings):  # type: ignore[attr-defined]
                    sid = str(sid_key.name)
                    if not sid.startswith("S-1-"):
                        continue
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
                                "control_set": str(control_set.name),  # type: ignore[attr-defined]
                                "user_sid": sid,
                                "sid_key_cell_offset": 4096 + int(sid_key.offset or 0),
                                "value_cell_offset": 4096 + int(value.offset or 0),
                                "executable_path": name,
                                "timestamp": filetime_to_iso(int.from_bytes(data[:8], "little")) if len(data) >= 8 else "",
                                "sequence_number": str(meta.get("sequencenumber", "")),
                                "version": str(meta.get("version", "")),
                                "key_last_written_at": sid_key.last_written_at,
                                "value_data_size": int(value.data_size or 0),
                            }
                        )
    profile["decode_status"] = "decoded" if rows else "no-decodable-rows"
    profile["schema_row_count"] = len(rows)
    return rows, profile
