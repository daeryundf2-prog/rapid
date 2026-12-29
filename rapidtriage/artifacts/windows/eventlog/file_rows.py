"""Inventory rows of EVTX and ETL files."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ....core.files.recorded_times import file_modified
from ....core.models import ArtifactRecord
from ..._coverage import damaged_start_text
from ..._shared import file_hashes, read_prefix, regex_candidates
from .binxml_decoder import EVTX_DECODED_BINXML_STATUS, EVTX_NATIVE_DECODER_VERSION
from .constants import (
    ETL_IP_RE,
    ETL_PROVIDER_HINTS,
    ETL_SCAN_LIMIT,
    ETL_URL_RE,
    ETL_WINDOWS_PATH_RE,
    EVTX_CHUNK_SIZE,
    EVTX_FILE_HEADER_SIZE,
    EVTX_RECORD_STATE_INACTIVE,
    EVTX_RECORD_STATE_SLACK,
    EVTX_RECORD_STATE_UNCHUNKED,
    EVTX_RECORD_STATE_UNKNOWN,
    NATIVE_EVTX_BINXML_STATUS,
    NATIVE_EVTX_CAPABILITIES,
    NATIVE_EVTX_PARSE_SCOPE,
    NATIVE_EVTX_READER_STRATEGY,
    NATIVE_EVTX_REPORT_GRADE_BLOCKERS,
    PARSER_VERSION,
    PROVIDER_NAME,
)
from .values import (
    channel_hint_from_path,
    event_record,
    extract_ascii_strings,
    extract_utf16le_strings,
    unique_texts,
)


def build_eventlog_file_record(
    path: Path,
    *,
    native_record_count: int = 0,
    native_record_candidate_count: int = 0,
    native_chunk_count: int | None = None,
    structure_rows: bool = True,
    native_stats: Mapping[str, int] | None = None,
    engine_fields: Mapping[str, object] | None = None,
) -> ArtifactRecord:
    stat_result = path.stat()
    # Decoder engine provenance (``EvtxEngineSelection.file_row_fields``).
    extra: dict[str, object] = dict(engine_fields or {})
    if native_chunk_count is not None:
        extra["native_chunk_count"] = native_chunk_count
    stats = native_stats or {}
    declared_range_short = bool(
        stats.get("missing_declared_chunk_count")
        or stats.get("missing_declared_byte_count")
        or stats.get("short_active_chunk_count")
    )
    missing_records = int(stats.get("missing_record_count", 0))
    damaged_chunks = int(stats.get("damaged_chunk_count", 0))
    decoded_count = stats.get("decoded_record_count")
    fallback_count = stats.get("fallback_record_count")
    fully_decoded = bool(decoded_count and not fallback_count)
    if native_stats is not None:
        if "declared_chunk_count" in stats:
            extra.update(_declared_range_fields(stats, declared_range_short))
        extra.update(
            {
                "native_live_record_count": int(stats.get("live_record_count", 0)),
                "native_slack_recovered_record_count": int(stats.get(f"{EVTX_RECORD_STATE_SLACK}_record_count", 0)),
                "native_inactive_chunk_record_count": int(stats.get(f"{EVTX_RECORD_STATE_INACTIVE}_record_count", 0)),
                "native_unchunked_record_count": int(stats.get(f"{EVTX_RECORD_STATE_UNCHUNKED}_record_count", 0)),
                "native_activity_unknown_record_count": int(stats.get(f"{EVTX_RECORD_STATE_UNKNOWN}_record_count", 0)),
                "native_slack_duplicate_count": int(stats.get("slack_duplicate_count", 0)),
                "stale_below_first_record_count": int(stats.get("stale_below_first_record_count", 0)),
                "native_decoded_record_count": int(decoded_count or 0),
                "native_fallback_record_count": int(fallback_count or 0),
                "native_decode_error_count": int(stats.get("decode_error_count", 0)),
                "native_timestamp_out_of_range_count": int(stats.get("timestamp_out_of_range_count", 0)),
                "native_active_chunk_count": int(stats.get("active_chunk_count", 0)),
                "native_inactive_chunk_count": int(stats.get("inactive_chunk_count", 0)),
                "native_template_parse_count": int(stats.get("template_parse_count", 0)),
                "native_missing_record_count": missing_records,
                "native_damaged_chunk_count": damaged_chunks,
                "native_damaged_chunk_record_count": int(stats.get("damaged_chunk_record_count", 0)),
                "native_undecoded_damaged_record_count": int(stats.get("undecoded_damaged_record_count", 0)),
                "native_records_truncated": declared_range_short or bool(missing_records or damaged_chunks),
                "native_record_limit": None,
                "native_decoder_version": EVTX_NATIVE_DECODER_VERSION,
                "native_parse_note_ko": (
                    "모든 청크와 레코드를 상한 없이 순회했습니다. 정상(live) 레코드와 슬랙·비활성 청크 복구 레코드는 "
                    "evtx_record_state로 구분하며, 정상 레코드와 같은 ID의 슬랙 사본은 이벤트로 세지 않습니다."
                ),
            }
        )
    if stats.get("invalid_file_signature"):
        extra["native_records_truncated"] = True
        extra["native_parse_note_ko"] = "파일 헤더 서명이 올바르지 않습니다. 정해진 위치의 청크만 확인했으며 활성 여부는 알 수 없습니다."
    if not structure_rows:
        # Chunk/record-candidate rows were counted but not emitted
        # (``--eventlog-structure-rows`` restores them).
        extra["structure_rows_emitted"] = False
    if stats.get("invalid_file_signature"):
        parse_status = "invalid-file-signature"
    elif native_record_count and decoded_count:
        chunk_walk = "partial-chunk-walk" if declared_range_short or missing_records or damaged_chunks else "complete-chunk-walk"
        parse_status = f"{chunk_walk}-decoded" if fully_decoded else f"{chunk_walk}-partial-decode"
    elif native_record_count:
        parse_status = "partial-record-scan"
    else:
        parse_status = "candidate-record-scan" if native_record_candidate_count else "no-records-emitted"
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="eventlog-file",
        path=str(path.resolve()),
        supported=False,
        details={
            "parser": "windows-eventlog-inventory",
            "parser_version": PARSER_VERSION,
            "coverage_status": "detected",
            "reportability": "inventory-only",
            "source_path": str(path.resolve()),
            "source_format": "evtx",
            "source_hashes": file_hashes(path),
            "size": stat_result.st_size,
            "channel_hint": channel_hint_from_path(path),
            "native_record_count": native_record_count,
            "native_record_candidate_count": native_record_candidate_count,
            "native_parse_status": parse_status,
            "native_parser_scope": NATIVE_EVTX_PARSE_SCOPE,
            "native_reader_strategy": NATIVE_EVTX_READER_STRATEGY,
            "native_binxml_status": (
                EVTX_DECODED_BINXML_STATUS if fully_decoded else NATIVE_EVTX_BINXML_STATUS
            ),
            "native_capabilities": NATIVE_EVTX_CAPABILITIES,
            "native_report_grade_blockers": NATIVE_EVTX_REPORT_GRADE_BLOCKERS,
            "native_validation_required": True,
            "recommended_parsers": ["EvtxECmd", "Hayabusa", "Chainsaw", "Velociraptor Windows.EventLogs.Evtx"],
            "note": "Binary EVTX detected. RapidTriage emits partial native record rows when record headers and BinXML fields are recoverable; import EvtxECmd/Hayabusa/Chainsaw/Velociraptor JSONL/CSV/XML output for report-grade provider message rendering.",
            **extra,
        },
    )


def _declared_range_fields(stats: Mapping[str, int], declared_range_short: bool) -> dict[str, object]:
    """Chunks and bytes the EVTX file header declares against what the file holds."""
    declared_chunks = int(stats["declared_chunk_count"])
    declared_end = int(stats.get("declared_end_offset", 0))
    data_end = int(stats.get("data_end_offset", 0))
    missing_chunks = int(stats.get("missing_declared_chunk_count", 0))
    short_chunks = int(stats.get("short_active_chunk_count", 0))
    first_missing = int(stats.get("first_missing_declared_chunk_index", -1))
    fields: dict[str, object] = {
        "native_declared_chunk_count": declared_chunks,
        "native_missing_declared_chunk_count": missing_chunks,
        "native_short_active_chunk_count": short_chunks,
        "native_first_missing_chunk_index": first_missing if first_missing >= 0 else None,
        "native_first_missing_chunk_offset": (
            EVTX_FILE_HEADER_SIZE + first_missing * EVTX_CHUNK_SIZE if first_missing >= 0 else None
        ),
        "native_declared_end_offset": declared_end,
        "native_data_end_offset": data_end,
        "native_missing_declared_byte_count": int(stats.get("missing_declared_byte_count", 0)),
        "native_chunk_walk_status": "declared-range-incomplete" if declared_range_short else "declared-range-complete",
    }
    if declared_range_short:
        fields["native_truncation_note_ko"] = (
            f"파일 헤더는 활성 청크 {declared_chunks}개(끝 오프셋 {declared_end})를 선언하지만 "
            f"실제 데이터는 오프셋 {data_end}에서 끝나며, 누락 청크 {missing_chunks}개·"
            f"불완전 청크 {short_chunks}개입니다. 누락 구간의 레코드는 집계되지 않았습니다."
        )
    return fields


def cut_log_text(path: Path, details: Mapping[str, object]) -> str:
    """What is missing from an event log that lacks a part its headers state."""
    if "native_declared_chunk_count" not in details:
        return f"{damaged_start_text(path)} {details['native_parse_note_ko']}"
    missing = [
        f"{name} {count:,}개" for name, key in (("없는 구역", "native_missing_declared_chunk_count"), ("일부만 남은 구역", "native_short_active_chunk_count"))
        if isinstance(count := details[key], int) and count
    ]
    parts = [f"파일에는 기록 구역 {details['native_declared_chunk_count']:,}개가 있어야 하는데 {', '.join(missing)}가 있습니다."] if missing else []
    if lost := details["native_missing_record_count"]:
        parts.append(f"읽은 구역의 머리글에 따르면 기록 {lost:,}개가 더 있어야 하지만 읽지 못했습니다.")
    if details["native_missing_declared_chunk_count"]:
        parts.append("없는 구역에 기록이 몇 개 있었는지는 알 수 없습니다.")
    if chunks := details["native_damaged_chunk_count"]:
        parts.append(f"검사값이 맞지 않는 구역이 {chunks:,}개 있어 그 안의 기록 {details['native_damaged_chunk_record_count']:,}개는 내용이 손상되었을 수 있습니다.")
        if undecoded := details["native_undecoded_damaged_record_count"]:
            parts.append(f"그중 {undecoded:,}개는 내용을 해석하지 못했습니다.")
    recovered = sum(
        details[key] for key in ("native_slack_recovered_record_count", "native_inactive_chunk_record_count", "native_unchunked_record_count")
    )
    read = f"읽은 기록은 {details['native_live_record_count'] + recovered:,}개입니다."
    if recovered:
        read = f"{read[:-1]}(정상 구역 {details['native_live_record_count']:,}개, 그 밖의 자리에서 되찾은 기록 {recovered:,}개)."
    return (
        f"{path.name} 이벤트 로그가 잘렸거나 일부가 손상되어 읽지 못한 기록이 있을 수 있습니다. "
        f"{' '.join(parts) or '파일이 머리글에 적힌 크기보다 짧습니다.'} {read} 이 로그에 어떤 기록이 없다고 판단하지 마세요."
    )


def build_etl_trace_inventory_record(path: Path) -> ArtifactRecord:
    stat_result = path.stat()
    blob = read_prefix(path, ETL_SCAN_LIMIT)
    strings = unique_texts([*extract_ascii_strings(blob), *extract_utf16le_strings(blob)])
    provider_hints = [hint for hint in ETL_PROVIDER_HINTS if any(hint.lower() in value.lower() for value in strings)]
    url_candidates = regex_candidates(strings, ETL_URL_RE)[:50]
    path_candidates = regex_candidates(strings, ETL_WINDOWS_PATH_RE)[:50]
    ip_candidates = regex_candidates(strings, ETL_IP_RE)[:50]
    trace_families = etl_trace_families(provider_hints, strings)
    validation_checks = {
        "source_file_readable": bool(blob),
        "bounded_scan_completed": len(blob) <= ETL_SCAN_LIMIT,
        "provider_hints_present": bool(provider_hints),
        "trace_decoder_available": False,
        "trusted_etl_parser_diff_available": False,
    }
    return event_record(
        path,
        "etl-trace-file",
        {
            "parser": "windows-etl-bounded-inventory",
            "parser_version": PARSER_VERSION,
            "coverage_status": "etl-provider-string-pivot",
            "reportability": "triage",
            "source_path": str(path.resolve()),
            "source_format": "etl",
            "source_hashes": file_hashes(path),
            "size": stat_result.st_size,
            **file_modified(path, stat_result).fields("modified_at", "timestamp"),
            "timestamp_source": "etl_file_modified_at",
            "channel_hint": channel_hint_from_path(path),
            "scan_bytes": len(blob),
            "provider_hints": provider_hints[:50],
            "trace_families": trace_families,
            "url_candidates": url_candidates,
            "path_candidates": path_candidates,
            "ip_candidates": ip_candidates,
            "string_samples": strings[:50],
            "risk_flags": ["etl-trace-file"] + [f"etl-family:{family}" for family in trace_families],
            "validation_required": True,
            "validation_checks": validation_checks,
            "validation_guidance": (
                "ETL is inventoried with bounded provider/string pivots. Decode ETW headers/events with tracerpt, "
                "Windows Performance Toolkit, or a dedicated ETL parser before report-grade USB/WMI/network claims."
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": [
                "etl-event-record-decoder-not-implemented",
                "provider-manifest-field-rendering-required",
                "trusted-etl-parser-diff-required",
            ],
            "recommended_parsers": ["tracerpt", "Windows Performance Toolkit", "Velociraptor Windows ETW artifacts"],
        },
    )


def etl_trace_families(provider_hints: Sequence[str], strings: Sequence[str]) -> list[str]:
    haystack = " ".join([*provider_hints, *strings]).lower()
    families: list[str] = []
    family_terms = {
        "usb": ("usb", "usbstor", "kernel-pnp"),
        "wmi": ("wmi", "wmic", "wmi-activity"),
        "network": ("tcpip", "dns", "http://", "https://", "wlan", "wifi"),
        "execution": ("powershell", "taskscheduler", "process"),
    }
    for family, terms in family_terms.items():
        if any(term in haystack for term in terms):
            families.append(family)
    return families


def record_sequence_gaps(record_ids_by_log: Mapping[tuple[str, str], Iterable[int]]) -> list[dict[str, object]]:
    """Jumps in the record numbers of each ``(channel, computer)``: every computer numbers its own log."""
    gaps: list[dict[str, object]] = []
    for (channel, computer), record_ids in sorted(record_ids_by_log.items()):
        unique_ids = sorted(set(record_ids))
        for previous, current in zip(unique_ids, unique_ids[1:]):
            if current - previous <= 1:
                continue
            gaps.append(
                {
                    "channel": channel,
                    "computer": computer,
                    "after_record_id": previous,
                    "before_record_id": current,
                    "missing_count": current - previous - 1,
                }
            )
    return gaps
