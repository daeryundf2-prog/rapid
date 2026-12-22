"""ShimCache (AppCompatCache) decoding and records from SYSTEM hives."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import file_hashes
from ..._walk import sorted_evidence_files
from ..common import build_forensic_review
from ..registry import read_u32
from .constants import (
    EXECUTION_NATIVE_CAPABILITIES,
    MAX_NATIVE_SHIMCACHE_SCAN_BYTES,
    PARSER_VERSION,
    PROVIDER_NAME,
    SHIMCACHE_ENTRY_META_LEN,
    SHIMCACHE_MAX_ENTRIES,
    SHIMCACHE_WIN8_STATS_SIZE,
    SHIMCACHE_WIN10_STATS_SIZE,
    STRING_CANDIDATE_LIMIT,
    SYSTEM_HIVE_NAME,
)
from .hives import native_control_sets, native_hive_from, with_hive_engine
from .review import (
    execution_analyst_review_profile,
    execution_commercial_uplift_evidence,
    execution_core_accuracy_gates,
)
from .shimcache_evidence import (
    collect_shimcache_candidate_clusters,
    shimcache_entry_evidence,
    shimcache_execution_caveat_profile,
    shimcache_layout_profile,
    shimcache_report_citation_manifest,
    shimcache_row_cluster_evidence,
    shimcache_row_manifest,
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


def collect_native_shimcache_system_hives(root: Path) -> Iterable[ArtifactRecord]:
    seen: set[Path] = set()
    for path in sorted_evidence_files(root):
        if path.name.upper() != SYSTEM_HIVE_NAME:
            continue
        resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        yield from with_hive_engine(path, build_native_shimcache_records)


def build_native_shimcache_records(path: Path, *, hive: object = None) -> Iterable[ArtifactRecord]:
    try:
        stat_result = path.stat()
        with path.open("rb") as handle:
            blob = handle.read(min(stat_result.st_size, MAX_NATIVE_SHIMCACHE_SCAN_BYTES))
    except OSError:
        return

    source_hashes = file_hashes(path)
    schema_rows, schema_decode_profile = decode_shimcache_schema(path if hive is None else hive)
    # String pivots are a fallback only: skipped when the structural decode produced rows.
    occurrences = [] if schema_rows else list(iter_registry_like_string_occurrences(blob))
    appcompat_markers = [
        item
        for item in occurrences
        if "appcompatcache" in str(item.get("text") or "").lower()
        or "appcompatflags" in str(item.get("text") or "").lower()
    ]
    clusters = collect_shimcache_candidate_clusters(occurrences)
    if not clusters and not appcompat_markers and not schema_rows:
        return
    for index, schema_row in enumerate(schema_rows):
        yield build_shimcache_schema_entry_record(path, source_hashes, schema_row, index)
    validation_checks = {
        "has_executable_path": any(cluster.get("executable_path") for cluster in clusters),
        "has_native_binary_path_candidates": bool(clusters),
        "has_source_offsets": any(cluster.get("source_offset") is not None for cluster in clusters),
        "has_cache_order": bool(clusters),
        "has_timestamp_candidate": any(cluster.get("timestamp_candidates") for cluster in clusters),
        "requires_correlation": True,
        "requires_second_parser_validation": True,
        "native_binary_layout_decoding_available": False,
        "correlation_targets": execution_correlation_targets("shimcache-entry"),
    }
    for index, cluster in enumerate([] if schema_rows else clusters[:STRING_CANDIDATE_LIMIT]):
        executable_path = str(cluster.get("executable_path") or "")
        timestamp_candidates = [
            str(value) for value in cluster.get("timestamp_candidates", []) if str(value)
        ] if isinstance(cluster.get("timestamp_candidates"), list) else []
        timestamp = timestamp_candidates[0] if timestamp_candidates else ""
        row_checks = {
            **validation_checks,
            "has_executable_path": bool(executable_path),
            "has_source_offset": cluster.get("source_offset") is not None,
            "has_timestamp_candidate": bool(timestamp),
            "has_nearby_metadata_candidates": bool(cluster.get("nearby_metadata_candidates")),
        }
        row_report_grade = execution_report_grade_assessment(
            execution_validation_matrix(row_checks),
            validation_required=True,
            gap_ids=["#8"],
            extra_blockers=["native-appcompatcache-layout-decoding-required", "os-build-layout-validation-required"],
        )
        row_cluster_evidence = shimcache_row_cluster_evidence(cluster)
        shimcache_layout = shimcache_layout_profile(
            source_format="system-hive-native-shimcache-scan",
            source_key="SYSTEM\\ControlSet*\\Control\\Session Manager\\AppCompatCache",
            executable_path=executable_path,
            timestamp=timestamp,
            timestamp_source="native-shimcache-nearby-string-timestamp-candidate" if timestamp else "not_available_native_string_pivot",
            source_offset=int(cluster.get("source_offset") or 0),
            cache_order=int(cluster.get("cache_order") or index),
            nearby_metadata_candidates=[
                str(value) for value in cluster.get("nearby_metadata_candidates", [])
            ] if isinstance(cluster.get("nearby_metadata_candidates"), list) else [],
            decoded_values={},
        )
        shimcache_manifest = shimcache_row_manifest(
            source_path=str(path.resolve()),
            source_hashes=source_hashes,
            source_format="system-hive-native-shimcache-scan",
            source_key="SYSTEM\\ControlSet*\\Control\\Session Manager\\AppCompatCache",
            source_index=index,
            executable_path=executable_path,
            timestamp=timestamp,
            timestamp_source="native-shimcache-nearby-string-timestamp-candidate" if timestamp else "not_available_native_string_pivot",
            source_offset=int(cluster.get("source_offset") or 0),
            cache_order=int(cluster.get("cache_order") or index),
            row_cluster_evidence=row_cluster_evidence,
            layout_profile=shimcache_layout,
            report_grade=row_report_grade,
        )
        core_accuracy_gates = execution_core_accuracy_gates(
            "shimcache-entry",
            {
                "source_path": str(path.resolve()),
                "source_hashes": source_hashes,
                "source_index": index,
                "source_format": "system-hive-native-shimcache-scan",
                "executable_path": executable_path,
                "timestamp": timestamp,
                "source_offset": cluster.get("source_offset"),
                "cache_order": cluster.get("cache_order"),
                "shimcache_row_manifest_hash": shimcache_manifest.get("manifest_sha256", ""),
                "validation_checks": row_checks,
            },
        )
        citation_manifest = shimcache_report_citation_manifest(
            source_path=str(path.resolve()),
            source_hashes=source_hashes,
            source_format="system-hive-native-shimcache-scan",
            source_key="SYSTEM\\ControlSet*\\Control\\Session Manager\\AppCompatCache",
            source_index=index,
            executable_path=executable_path,
            timestamp=timestamp,
            timestamp_source="native-shimcache-nearby-string-timestamp-candidate" if timestamp else "not_available_native_string_pivot",
            source_offset=int(cluster.get("source_offset") or 0),
            cache_order=int(cluster.get("cache_order") or index),
            row_cluster_evidence=row_cluster_evidence,
            report_grade=row_report_grade,
        )
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="shimcache-string-candidate",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "windows-shimcache-native-system-hive-scan",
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
                "source_format": "system-hive-native-shimcache-scan",
                "source_hashes": source_hashes,
                "source_key": "SYSTEM\\ControlSet*\\Control\\Session Manager\\AppCompatCache",
                "source_index": index,
                "source_offset": cluster.get("source_offset", 0),
                "source_encoding": cluster.get("source_encoding", ""),
                "cache_order": cluster.get("cache_order", index),
                "executable_path": executable_path,
                "timestamp_candidate": timestamp,
                "timestamp_source": "native-shimcache-nearby-string-timestamp-candidate" if timestamp else "not_available_native_string_pivot",
                "nearby_metadata_candidates": cluster.get("nearby_metadata_candidates", []),
                "shimcache_evidence": shimcache_entry_evidence(
                    key="SYSTEM\\ControlSet*\\Control\\Session Manager\\AppCompatCache",
                    executable_path=executable_path,
                    timestamp=timestamp,
                    timestamp_source="native-shimcache-nearby-string-timestamp-candidate" if timestamp else "not_available_native_string_pivot",
                    decoded_values={},
                    source_format="system-hive-native-shimcache-scan",
                    source_offset=int(cluster.get("source_offset") or 0),
                    cache_order=int(cluster.get("cache_order") or index),
                    nearby_metadata_candidates=[
                        str(value) for value in cluster.get("nearby_metadata_candidates", [])
                    ] if isinstance(cluster.get("nearby_metadata_candidates"), list) else [],
                ),
                "shimcache_layout_profile": shimcache_layout,
                "shimcache_row_manifest": shimcache_manifest,
                "shimcache_row_manifest_hash": shimcache_manifest.get("manifest_sha256", ""),
                "shimcache_execution_caveat_profile": shimcache_execution_caveat_profile(
                    validation_checks=row_checks,
                    report_grade=row_report_grade,
                    executable_path=executable_path,
                    timestamp=timestamp,
                    source_format="system-hive-native-shimcache-scan",
                ),
                "shimcache_report_citation_manifest": citation_manifest,
                "shimcache_report_citation_manifest_hash": citation_manifest["manifest_sha256"],
                "evidence_strength": "program-presence-not-proof-of-execution",
                "shimcache_binary_decode": schema_decode_profile,
                "parser_confidence": float(cluster.get("parser_confidence") or 0.52),
                "validation_required": True,
                "validation_checks": row_checks,
                "execution_validation_matrix": execution_validation_matrix(row_checks),
                "execution_report_grade_assessment": row_report_grade,
                "core_accuracy_gates": core_accuracy_gates,
                "commercial_uplift_evidence": execution_commercial_uplift_evidence(
                    "shimcache-entry",
                    {
                        "source_path": str(path.resolve()),
                        "source_hashes": source_hashes,
                        "source_index": index,
                        "source_format": "system-hive-native-shimcache-scan",
                        "shimcache_row_manifest_hash": shimcache_manifest.get("manifest_sha256", ""),
                        "execution_validation_matrix": execution_validation_matrix(row_checks),
                        "execution_report_grade_assessment": row_report_grade,
                    },
                ),
                "execution_analyst_review_profile": execution_analyst_review_profile(
                    artifact_type="shimcache-entry",
                    source_format="system-hive-native-shimcache-scan",
                    validation_checks=row_checks,
                    report_grade=row_report_grade,
                    risk_flags=execution_risk_flags("shimcache-entry", executable_path, {}),
                    evidence_fields={
                        "executable_path": executable_path,
                        "cache_order": cluster.get("cache_order", index),
                        "timestamp": timestamp,
                        "source_offset": cluster.get("source_offset", 0),
                        "nearby_metadata_candidates": cluster.get("nearby_metadata_candidates", []),
                    },
                ),
                "execution_native_capabilities": EXECUTION_NATIVE_CAPABILITIES,
                "execution_caveat": "Presence in ShimCache is not proof the executable ran.",
                "validation_guidance": "Native SYSTEM hive scan preserves ShimCache/AppCompatCache path/order pivots only; validate OS build layout and trusted parser parity before report-grade use.",
                "commercial_grade_ready": False,
                "commercial_grade_blockers": row_report_grade["blockers"],
                "risk_flags": execution_risk_flags("shimcache-entry", executable_path, {}),
                "risk_score": min(100, len(execution_path_risk_flags(executable_path)) * 25 + 10),
                "raw_preview": executable_path,
            },
        )


def decode_shimcache_value_data(data: bytes) -> tuple[list[dict[str, object]], dict[str, object]]:
    profile: dict[str, object] = {"format": "unknown", "value_size": len(data)}
    if len(data) < 16:
        profile["decode_status"] = "value-too-small"
        return [], profile
    magic = int.from_bytes(data[0:4], "little")
    if magic in {0xBADC0FFE, 0xBADC0FEE, 0xDEADBEEF}:
        profile["format"] = {0xBADC0FFE: "nt5.2", 0xBADC0FEE: "nt6.1", 0xDEADBEEF: "winxp"}[magic]
        profile["decode_status"] = "detected-unsupported-layout"
        return [], profile
    if len(data) > SHIMCACHE_WIN8_STATS_SIZE and data[SHIMCACHE_WIN8_STATS_SIZE : SHIMCACHE_WIN8_STATS_SIZE + 4] == b"00ts":
        profile["format"] = "win8"
        stats_size = SHIMCACHE_WIN8_STATS_SIZE
    elif len(data) > SHIMCACHE_WIN8_STATS_SIZE and data[SHIMCACHE_WIN8_STATS_SIZE : SHIMCACHE_WIN8_STATS_SIZE + 4] == b"10ts":
        profile["format"] = "win8.1"
        stats_size = SHIMCACHE_WIN8_STATS_SIZE
    elif len(data) > SHIMCACHE_WIN10_STATS_SIZE and data[SHIMCACHE_WIN10_STATS_SIZE : SHIMCACHE_WIN10_STATS_SIZE + 4] == b"10ts":
        profile["format"] = "win10"
        stats_size = SHIMCACHE_WIN10_STATS_SIZE
    elif len(data) > SHIMCACHE_WIN10_STATS_SIZE + 4 and data[SHIMCACHE_WIN10_STATS_SIZE + 4 : SHIMCACHE_WIN10_STATS_SIZE + 8] == b"10ts":
        profile["format"] = "win10-creators-update"
        stats_size = SHIMCACHE_WIN10_STATS_SIZE + 4
    else:
        profile["decode_status"] = "unrecognized-magic"
        profile["magic_hex"] = hex(magic)
        return [], profile

    entries: list[dict[str, object]] = []
    position = stats_size
    order = 0
    while position + SHIMCACHE_ENTRY_META_LEN <= len(data) and order < SHIMCACHE_MAX_ENTRIES:
        entry_magic = data[position : position + 4]
        if entry_magic not in {b"00ts", b"10ts"}:
            profile["decode_status"] = "entry-magic-mismatch"
            profile["stopped_at_offset"] = position
            return entries, profile
        crc32 = read_u32(data, position + 4)
        entry_len = read_u32(data, position + 8)
        entry_start = position + SHIMCACHE_ENTRY_META_LEN
        if entry_len <= 0 or entry_start + entry_len > len(data):
            profile["decode_status"] = "entry-length-out-of-bounds"
            profile["stopped_at_offset"] = position
            return entries, profile
        body = data[entry_start : entry_start + entry_len]
        path_len = int.from_bytes(body[0:2], "little")
        path = body[2 : 2 + path_len].decode("utf-16le", errors="replace") if path_len else ""
        entry: dict[str, object] = {
            "cache_order": order,
            "entry_offset": position,
            "path": path,
            "crc32": crc32,
        }
        cursor = 2 + path_len
        if profile["format"] in {"win8", "win8.1"}:
            package_len = int.from_bytes(body[cursor : cursor + 2], "little") if cursor + 2 <= len(body) else 0
            cursor += 2 + package_len
            if cursor + 20 <= len(body):
                flags = read_u32(body, cursor)
                low = read_u32(body, cursor + 12)
                high = read_u32(body, cursor + 16)
                entry["exec_flag"] = bool(flags & 0x2)
                entry["last_mod_date"] = filetime_to_iso((high << 32) | low)
        else:
            if cursor + 8 <= len(body):
                low = read_u32(body, cursor)
                high = read_u32(body, cursor + 4)
                if low + high:
                    entry["last_mod_date"] = filetime_to_iso((high << 32) | low)
                else:
                    position = entry_start + entry_len
                    continue
        entries.append(entry)
        order += 1
        position = entry_start + entry_len
    profile["decode_status"] = "decoded" if entries else "no-entries"
    profile["entry_count"] = len(entries)
    profile["truncated_by_cap"] = position < len(data)
    return entries, profile


def decode_shimcache_schema(blob: object) -> tuple[list[dict[str, object]], dict[str, object]]:
    hive = native_hive_from(blob)
    if hive is None:
        return [], {"decode_status": "not-regf"}
    try:
        return decode_shimcache_schema_native(hive)
    finally:
        if hive is not blob:
            hive.close()  # type: ignore[attr-defined]


def build_shimcache_schema_entry_record(
    path: Path,
    source_hashes: Mapping[str, str],
    row: Mapping[str, object],
    index: int,
) -> ArtifactRecord:
    executable_path = str(row.get("executable_path") or "")
    timestamp = str(row.get("last_mod_date") or "")
    validation_checks = {
        "has_executable_path": bool(executable_path),
        "has_cache_order": True,
        "has_timestamp_candidate": bool(timestamp),
        "has_source_offset": bool(row.get("entry_offset") is not None),
        "has_value_cell_offset": bool(row.get("value_cell_offset")),
        "requires_correlation": True,
        "requires_second_parser_validation": True,
        "native_binary_layout_decoding_available": True,
        "correlation_targets": execution_correlation_targets("shimcache-entry"),
    }
    report_grade = execution_report_grade_assessment(
        execution_validation_matrix(validation_checks),
        validation_required=True,
        gap_ids=["#8"],
        extra_blockers=["shimcache-entry-semantic-validation-required", "os-build-layout-validation-required"],
    )
    source_key = (
        f"SYSTEM\\{row.get('control_set')}\\Control\\Session Manager\\AppCompatCache"
        if row.get("control_set")
        else "SYSTEM\\ControlSet*\\Control\\Session Manager\\AppCompatCache"
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="shimcache-schema-entry",
        path=str(path.resolve()),
        supported=True,
        details={
            "parser": "windows-shimcache-schema-entry",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-binary-decode",
            "reportability": "review",
            "source_path": str(path.resolve()),
            "source_format": "system-hive-native-shimcache-decode",
            "source_hashes": dict(source_hashes),
            "source_key": source_key,
            "source_index": index,
            "control_set": row.get("control_set", ""),
            "key_cell_offset": row.get("key_cell_offset", 0),
            "value_cell_offset": row.get("value_cell_offset", 0),
            "entry_offset": row.get("entry_offset", 0),
            "value_format": row.get("value_format", ""),
            "cache_order": row.get("cache_order", index),
            "executable_path": executable_path,
            "timestamp": timestamp,
            "timestamp_source": "native-shimcache-entry-filetime" if timestamp else "not_present_in_entry",
            "timestamp_label": "file_last_modified" if timestamp else "",
            "timestamp_semantics": "ShimCache 항목의 파일 최종 수정 시각(실행 시각 아님)",
            "exec_flag": row.get("exec_flag", ""),
            "key_last_written_at": row.get("key_last_written_at", ""),
            "native_binary_layout_decoding_available": True,
            "evidence_strength": "program-presence-not-proof-of-execution",
            "validation_required": True,
            "validation_checks": validation_checks,
            "execution_validation_matrix": execution_validation_matrix(validation_checks),
            "execution_report_grade_assessment": report_grade,
            "forensic_review": build_forensic_review(
                gap_id="#8",
                artifact_goal="ShimCache entry reconstruction",
                primary_evidence=[
                    f"path={executable_path}" if executable_path else "",
                    f"cache_order={row.get('cache_order', '')}",
                    f"last_mod_date={timestamp}" if timestamp else "",
                ],
                validation_required=True,
                report_grade_assessment=report_grade,
                caveats=[
                    "ShimCache presence proves the file was shimmed/checked, not that it executed",
                    "entry order and last-mod semantics require trusted-tool confirmation",
                ],
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": report_grade["blockers"],
            "risk_flags": execution_risk_flags("shimcache-entry", executable_path, {}),
            "risk_score": min(100, len(execution_path_risk_flags(executable_path)) * 25 + 10),
            "raw_preview": executable_path,
        },
    )


def decode_shimcache_schema_native(hive: object) -> tuple[list[dict[str, object]], dict[str, object]]:
    profile: dict[str, object] = {"decode_status": "no-key", "values_seen": 0, "reader": "native-regf-tree-walk"}
    rows: list[dict[str, object]] = []
    for control_set in native_control_sets(hive):
        node = hive.open_key(r"Control\Session Manager\AppCompatCache", start=control_set)  # type: ignore[attr-defined]
        if node is None:
            continue
        value = hive.value(node, "AppCompatCache")  # type: ignore[attr-defined]
        if value is None:
            continue
        profile["values_seen"] = int(profile["values_seen"]) + 1
        entries, value_profile = decode_shimcache_value_data(hive.value_bytes(value))  # type: ignore[attr-defined]
        profile[f"decode_{control_set.name}"] = value_profile  # type: ignore[attr-defined]
        for entry in entries:
            rows.append(
                {
                    "control_set": str(control_set.name),  # type: ignore[attr-defined]
                    "key_cell_offset": 4096 + int(node.offset or 0),  # type: ignore[attr-defined]
                    "value_cell_offset": 4096 + int(value.offset or 0),  # type: ignore[attr-defined]
                    "value_format": value_profile.get("format", ""),
                    "cache_order": entry.get("cache_order", 0),
                    "entry_offset": entry.get("entry_offset", 0),
                    "executable_path": entry.get("path", ""),
                    "last_mod_date": entry.get("last_mod_date", ""),
                    "exec_flag": entry.get("exec_flag", ""),
                    "key_last_written_at": node.last_written_at,  # type: ignore[attr-defined]
                }
            )
    profile["decode_status"] = "decoded" if rows else "no-decodable-rows"
    profile["schema_row_count"] = len(rows)
    return rows, profile
