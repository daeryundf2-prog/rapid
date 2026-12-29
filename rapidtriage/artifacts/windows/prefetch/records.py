"""Prefetch artifact records."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path, PureWindowsPath

from ....core.collector_errors import REASON_CUT
from ....core.files.recorded_times import file_modified
from ....core.models import ArtifactRecord
from ..._coverage import is_deleted_copy
from ..._shared import hashed_source_or_refusal, mapping_field
from ..common import build_forensic_review
from ..filesystem import CONTENT_KIND_LABELS_KO, sniff_content_kind
from .constants import (
    MAM_RUN_OUTPUT_BUDGET,
    MAX_PREFETCH_FILE_BYTES,
    PARSER_VERSION,
    PREFETCH_COMMERCIAL_BLOCKERS,
    PREFETCH_NATIVE_CAPABILITIES,
    PREFETCH_REPORT_GRADE_BLOCKERS,
    PROVIDER_NAME,
)
from .review import (
    prefetch_commercial_uplift_evidence,
    prefetch_core_accuracy_gates,
    prefetch_report_grade_assessment,
    prefetch_validation_matrix,
    with_prefetch_depth_manifest,
)
from .scca import prefetch_volume_device_path
from .values import executable_hint, prefetch_hash_fields, resolved_path_text


def run_budget_fields(header: Mapping[str, object]) -> dict[str, object]:
    """Status of a MAM file the run's decompression limit left compressed; empty for every other file."""
    # WHY: evidence: the limit of the run stopped the decoding, so the file is neither read nor known to be damaged.
    if mapping_field(header, "prefetch_decompression").get("status") != "run-budget-exhausted":
        return {}
    label = f"MAM 압축 해제 생략(실행당 해제 상한 {MAM_RUN_OUTPUT_BUDGET // (1024 * 1024)} MiB, 손상 여부 확인 안 함)"
    return {
        "detected_content_kind": "mam-not-decoded-run-budget",
        "detected_content_label": label,
        "coverage_status": "not-decoded-run-budget",
        "prefetch_parse_status": "run-budget-exhausted",
        "risk_flags": ["prefetch-run-budget-exhausted"],
        "note": (
            f"MAM 압축 Prefetch이지만 이번 실행의 압축 해제 상한 때문에 풀지 않았습니다({label}). "
            "실행 파일명·실행 횟수·실행 시각을 읽지 않았으므로 실행 근거로 쓰지 않으며, 파일명에서 실행 파일명을 추정하지 않습니다. "
            "Prefetch 폴더를 나누어 다시 수집하면 압축 해제를 다시 시도합니다."
        ),
    }


_PARTIAL_FIELD_LABELS = {"header_executable_name": "실행 파일명", "header_prefetch_hash": "프리페치 해시", "run_count": "실행 횟수"}


def _partial_fields_text(incomplete: Mapping[str, object]) -> str:
    """Which values of a cut file are still there, with offset, and which have no bytes left."""

    def label(name: str) -> str:
        return _PARTIAL_FIELD_LABELS.get(name) or f"실행 시각 {name.rpartition('_')[2]}번 칸"

    observed = ", ".join(
        f"{label(str(item['field']))} {item['value'] or '판독 불가'}(0x{item['offset']:X})" for item in incomplete["observed_fields"]
    )
    missing = ", ".join(label(str(name)) for name in incomplete["missing_fields"])
    return " ".join(
        text for text in (observed and f"남은 값(부분 관찰): {observed}.", missing and f"바이트가 없는 값: {missing}.") if text
    )


def build_prefetch_invalid_content_record(
    path: Path,
    header: Mapping[str, object],
    stat_result: os.stat_result,
    *,
    prefix: bytes | None = None,
    source_hashes: Mapping[str, str] | None = None,
) -> ArtifactRecord:
    """A ``.pf`` file whose content is not usable Prefetch (SCCA/valid MAM).

    Typical on acquired images where the Prefetch directory entry survives but
    its clusters were reallocated (JPEG, PE, JSON, zeros ...), or where an SCCA
    stream is cut before its header and file information end (incomplete input,
    flagged ``parser_error`` so the collection counts it). A MAM file the run's
    decompression limit left compressed gets this row too. The row is kept for
    provenance but carries no executable hint, run count or run time and is
    excluded from execution summaries. ``prefix`` and ``source_hashes`` come from
    one read; without them that read happens here and an unreadable or changed file yields its
    refusal row instead.
    """
    if prefix is None or source_hashes is None:
        source = hashed_source_or_refusal(
            PROVIDER_NAME, path, algorithms=("sha256",), retain=4096
        )
        if isinstance(source, ArtifactRecord):
            return source
        prefix, source_hashes = source.read(), source.hashes
    content = sniff_content_kind(prefix)
    decompression = mapping_field(header, "prefetch_decompression")
    content_kind = str(content["kind"])
    size_exceeded = bool(header.get("prefetch_size_exceeded"))
    incomplete = header.get("prefetch_incomplete_input") if isinstance(header.get("prefetch_incomplete_input"), Mapping) else None
    undecoded = run_budget_fields(header)
    if size_exceeded:
        content_kind = "size-exceeded"
        content_label = f"크기 상한 초과({MAX_PREFETCH_FILE_BYTES // (1024 * 1024)} MiB, 구조 해석 생략)"
    elif incomplete is not None:
        content_kind = "incomplete-prefetch"
        content_label = (
            f"불완전 Prefetch(v{incomplete['prefetch_version']} 필수 구조 {incomplete['required_bytes']}바이트 중 "
            f"{incomplete['available_bytes']}바이트만 존재)"
        )
    elif undecoded:
        content_kind, content_label = undecoded["detected_content_kind"], undecoded["detected_content_label"]
    elif content_kind == "windows-prefetch-mam":
        content_kind = "mam-decompression-failed"
        content_label = "MAM 압축 해제 실패(손상)"
    else:
        content_label = CONTENT_KIND_LABELS_KO.get(content_kind, content_kind)
    source_path = resolved_path_text(path)
    if incomplete is not None:
        status_fields: dict[str, object] = {
            "coverage_status": "incomplete-input",
            "prefetch_parse_status": "incomplete-input",
            "prefetch_incomplete_input": dict(incomplete),
            "prefetch_version": incomplete["prefetch_version"],
            # A row the collection counts as a parser error (core.artifacts.observe_parser_error_row).
            "parser_error": True,
            "error_type": "prefetch-incomplete-input",
            "error": (
                f"truncated Prefetch v{incomplete['prefetch_version']}: {incomplete['available_bytes']} of "
                f"{incomplete['required_bytes']} bytes required for header and file information"
            ),
            "risk_flags": ["prefetch-incomplete-input"],
            "prefetch_incomplete": True,
            **({} if is_deleted_copy(path) else {"collection_status": "unreadable-partial", "reason": REASON_CUT}),
            "reason_ko": (
                f"{path.name} 프리패치 파일이 잘려 있어(필요한 {incomplete['required_bytes']}바이트 중 {incomplete['available_bytes']}바이트만 있음) "
                "실행 횟수와 실행 시각은 결과에 없습니다."
            ),
            "note": (
                f"SCCA 서명은 있으나 내용이 잘려 파일 정보 섹션이 끝까지 없습니다({content_label}). {_partial_fields_text(incomplete)} "
                "실행 근거로 쓰지 않으며, 파일명에서 실행 파일명을 추정하지 않습니다. 원본 Prefetch를 다시 확보하거나 MFT/USN으로 확인하십시오."
            ),
        }
    elif undecoded:
        status_fields = undecoded
    else:
        status_fields = {
            "coverage_status": "invalid-content",
            "prefetch_parse_status": "size-exceeded" if size_exceeded else "invalid-content",
            "parser_error": True,
            "error_type": "prefetch-invalid-content",
            "error": f"프리페치 파일을 읽지 못했습니다: {content_label}.",
            "risk_flags": ["prefetch-size-exceeded"] if size_exceeded else ["prefetch-invalid-content", "signature-extension-mismatch"],
            "note": (
                "파일명은 Prefetch(.pf)이지만 내용이 SCCA/MAM Prefetch 구조가 아닙니다"
                f"({content_label}). 실행 근거·실행 횟수·실행 시각으로 쓰지 않으며, "
                "파일명에서 실행 파일명을 추정하지 않습니다. 클러스터 재할당 잔존물인지 MFT/USN으로 확인하십시오."
            ),
        }
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="prefetch-invalid-content",
        path=source_path,
        supported=True,
        details={
            "parser": "windows-prefetch-inventory",
            "parser_version": PARSER_VERSION,
            "artifact_type": "prefetch-invalid-content",
            "coverage_status": status_fields.pop("coverage_status"),
            "reportability": "excluded-from-execution-evidence",
            "parser_confidence": "high",
            "source_path": source_path,
            "source_format": "pf",
            "source_hashes": dict(source_hashes),
            "entry_name": path.name,
            "size": stat_result.st_size,
            **file_modified(path, stat_result).fields("source_file_mtime"),
            "prefetch_size_cap_bytes": MAX_PREFETCH_FILE_BYTES,
            "binary_format_detected": False,
            "detected_content_kind": content_kind,
            "detected_content_label": content_label,
            "detected_content_basis": content["basis"],
            "content_entropy": content["entropy"],
            "content_zero_ratio": content["zero_ratio"],
            "header_hex": prefix[:16].hex(),
            "prefetch_decompression": dict(decompression),
            "execution_evidence": False,
            "validation_required": True,
            **status_fields,
        },
    )


def build_prefetch_file_record(
    path: Path,
    header: Mapping[str, object],
    stat_result: os.stat_result,
    source_hashes: dict[str, str],
    *,
    total_reference_count: int,
    emitted_reference_count: int,
) -> ArtifactRecord:
    """The ``prefetch-file`` row of one decoded ``.pf``; ``header`` no longer holds the uncapped lists."""
    filename_executable_hint = executable_hint(path.name)
    header_executable_name = str(header.get("header_executable_name") or "")
    validation_checks = header.get("prefetch_validation_checks") or {}
    validation_matrix = prefetch_validation_matrix(validation_checks)
    report_grade = prefetch_report_grade_assessment(validation_checks)
    core_accuracy_gates = prefetch_core_accuracy_gates(
        {
            "source_path": resolved_path_text(path),
            "source_hashes": source_hashes,
            "validation_checks": validation_checks,
            **header,
        }
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="prefetch-file",
        path=resolved_path_text(path),
        supported=True,
        details=with_prefetch_depth_manifest({
            "parser": "windows-prefetch-inventory",
            "parser_version": PARSER_VERSION,
            "artifact_type": "prefetch-file",
            "coverage_status": "detected",
            "reportability": "triage",
            "parser_confidence": header.get("parser_confidence", "low"),
            "source_path": resolved_path_text(path),
            "source_format": "pf",
            "source_hashes": source_hashes,
            "executable_hint": header_executable_name or filename_executable_hint,
            "executable_hint_source": "prefetch_header" if header_executable_name else "filename",
            "filename_executable_hint": filename_executable_hint,
            **header,
            **prefetch_hash_fields(path.name, str(header.get("header_prefetch_hash") or "")),
            "entry_name": path.name,
            "size": stat_result.st_size,
            "reference_row_count": emitted_reference_count,
            "reference_rows_truncated": total_reference_count > emitted_reference_count,
            # Host mtime of the acquired copy is provenance only, never an event.
            **file_modified(path, stat_result).fields("source_file_mtime"),
            "timestamp": header.get("last_run_at", ""),
            "timestamp_100ns": header.get("last_run_at_100ns", ""),
            "timestamp_source": "prefetch_last_run_time" if header.get("last_run_at") else "missing_prefetch_run_time",
            "timestamp_kind": "run",
            "evidence_strength": "execution-indicator",
            "validation_required": True,
            "core_accuracy_gates": core_accuracy_gates,
            "commercial_grade_ready": False,
            "commercial_grade_blockers": list(PREFETCH_REPORT_GRADE_BLOCKERS),
            "commercial_readiness_blockers": list(PREFETCH_COMMERCIAL_BLOCKERS),
            "prefetch_validation_matrix": validation_matrix,
            "prefetch_report_grade_assessment": report_grade,
            "prefetch_native_capabilities": dict(PREFETCH_NATIVE_CAPABILITIES),
            "commercial_uplift_evidence": prefetch_commercial_uplift_evidence(
                {
                    "source_path": resolved_path_text(path),
                    "source_hashes": source_hashes,
                    "artifact_type": "prefetch-file",
                    "prefetch_validation_matrix": validation_matrix,
                    "prefetch_report_grade_assessment": report_grade,
                    "size": stat_result.st_size,
                    "referenced_path_count": header.get("referenced_path_count", 0),
                    "prefetch_version": header.get("prefetch_version", 0),
                    "prefetch_section_bounds_profile": header.get("prefetch_section_bounds_profile", {}),
                }
            ),
            "forensic_review": build_forensic_review(
                gap_id="#16",
                artifact_goal="Prefetch execution, run count, last-run, volume and file-reference evidence",
                primary_evidence=[
                    f"executable={header_executable_name or filename_executable_hint}",
                    f"version={header.get('prefetch_version', '')}",
                    f"run_count={'unknown' if header.get('run_count') is None else header['run_count']}",
                    f"last_run_at={header.get('last_run_at', '')}",
                    f"referenced_paths={header.get('referenced_path_count', 0)}",
                ],
                validation_required=True,
                report_grade_assessment=report_grade,
                blockers=PREFETCH_REPORT_GRADE_BLOCKERS,
                caveats=[
                    "Execution indicator only; correlate with Amcache, ShimCache, SRUM, BAM, EVTX, MFT and USN.",
                    "File metrics and volume table are decoded natively but not yet diffed against a PECmd known-answer corpus.",
                ],
            ),
            "note": "Prefetch triage parser uses version-specific common-header offsets plus bounded native candidates; validate critical findings with a dedicated parser such as PECmd.",
        }),
    )


def build_prefetch_reference_record(
    path: Path,
    referenced_path: str,
    index: int,
    header: dict[str, object],
    source_hashes: dict[str, str],
    *,
    source_offset: int | None = None,
    load_order_index: int | None = None,
) -> ArtifactRecord:
    executable_name = str(header.get("header_executable_name") or executable_hint(path.name))
    validation_checks = header.get("prefetch_validation_checks") or {}
    validation_matrix = prefetch_validation_matrix(validation_checks)
    report_grade = prefetch_report_grade_assessment(validation_checks)
    core_accuracy_gates = prefetch_core_accuracy_gates(
        {
            "source_path": resolved_path_text(path),
            "source_hashes": dict(source_hashes),
            "source_index": index,
            "validation_checks": validation_checks,
            **header,
            "referenced_path": referenced_path,
        }
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="prefetch-reference",
        path=resolved_path_text(path),
        supported=True,
        details=with_prefetch_depth_manifest({
            "parser": "windows-prefetch-reference",
            "parser_version": PARSER_VERSION,
            "artifact_type": "prefetch-reference",
            "coverage_status": "native-reference-string",
            "reportability": "triage",
            "parser_confidence": "low",
            "source_path": resolved_path_text(path),
            "source_format": "pf",
            "source_hashes": dict(source_hashes),
            "source_index": index,
            # Offset of the referenced name in the (decompressed) SCCA stream;
            # None when the path came from a string scan, not a metrics entry.
            "source_offset": source_offset,
            "source_offset_space": header.get("source_offset_space", "file"),
            "prefetch_entry_name": path.name,
            "executable_hint": executable_name,
            **prefetch_hash_fields(path.name, str(header.get("header_prefetch_hash") or "")),
            "referenced_path": referenced_path,
            "referenced_file_name": PureWindowsPath(referenced_path).name,
            "referenced_extension": PureWindowsPath(referenced_path).suffix.lower(),
            "volume_device_path": prefetch_volume_device_path(referenced_path),
            "run_count": header.get("run_count"),
            "last_run_at": header.get("last_run_at", ""),
            # Reference rows are not separate events: the run time lives on the
            # prefetch-file row (run_time_1..8).
            "timestamp": "",
            "timestamp_source": "none-reference-row-see-prefetch-file-run-times",
            # WHY: this is the index of the artifact's file metrics entry; a path found without one has no known load order.
            "load_order_index": load_order_index,
            "evidence_strength": "prefetch-file-reference",
            "validation_required": True,
            "core_accuracy_gates": core_accuracy_gates,
            "commercial_grade_ready": False,
            "commercial_grade_blockers": list(PREFETCH_REPORT_GRADE_BLOCKERS),
            "commercial_readiness_blockers": list(PREFETCH_COMMERCIAL_BLOCKERS),
            "prefetch_validation_matrix": validation_matrix,
            "prefetch_report_grade_assessment": report_grade,
            "prefetch_native_capabilities": dict(PREFETCH_NATIVE_CAPABILITIES),
            "commercial_uplift_evidence": prefetch_commercial_uplift_evidence(
                {
                    "source_path": resolved_path_text(path),
                    "source_hashes": dict(source_hashes),
                    "source_index": index,
                    "artifact_type": "prefetch-reference",
                    "prefetch_validation_matrix": validation_matrix,
                    "prefetch_report_grade_assessment": report_grade,
                    "referenced_path": referenced_path,
                    "prefetch_version": header.get("prefetch_version", 0),
                    "prefetch_section_bounds_profile": header.get("prefetch_section_bounds_profile", {}),
                }
            ),
            "forensic_review": build_forensic_review(
                gap_id="#16",
                artifact_goal="Prefetch referenced file/volume pivot evidence",
                primary_evidence=[
                    f"executable={executable_name}",
                    f"referenced_path={referenced_path}",
                    f"last_run_at={header.get('last_run_at', '')}",
                ],
                validation_required=True,
                report_grade_assessment=report_grade,
                blockers=PREFETCH_REPORT_GRADE_BLOCKERS,
                caveats=["Reference rows are bounded native string pivots, not complete decoded file metrics entries."],
            ),
            "validation_guidance": "Prefetch reference rows are recovered from bounded native strings; validate complete file metrics and volumes with PECmd before final testimony.",
            "raw_preview": referenced_path,
        }, summary_only=True),
    )
