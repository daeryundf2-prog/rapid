"""Rows, source profile and correlation summary of a vendor CSV/JSON export."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from pathlib import Path

from ....core import collection_index
from ....core.models import ArtifactRecord
from ..columns import phone_table
from ..correlation import build_mobile_correlation_summary
from ..detect import detect_artifact_type, detect_source_tool
from ..gates import build_mobile_export_source_profile
from ..helpers import (
    mobile_export_blockers,
    normalize_keys,
    source_format_for,
    source_record_id,
    source_validation_checks,
)
from ..loaders import RecoveredCsvRow
from ..normalize import normalize_mobile_row
from ..times import ExportTimes
from ..vendor import (
    build_mobile_vendor_export_report_grade_validation_plan,
    build_mobile_vendor_schema_mapper_manifest,
    build_vendor_export_manifest_profile,
)
from .records import PROVIDER_NAME, build_record
from .snapshot import _ExportSnapshot


def collect_mobile_export(
    path: Path, *, hint: Path | None = None, source_tool: str = "", on_unknown_rows: Callable[[int, int], None] = lambda _unknown, _rows: None
) -> Iterable[ArtifactRecord]:
    """The rows of an export; ``on_unknown_rows`` is told how many of its rows could not be told to be anything."""
    hint_path = hint if hint is not None else Path(path.name)
    try:
        snapshot = _ExportSnapshot(path, hint=hint_path)
    except collection_index.ChangedDuringCollectionError:
        if collection_index.index_for(path) is not None:
            raise
        # WHY: No published row cites the old digest yet, so the replacement can supply the whole export.
        snapshot = _ExportSnapshot(path, hint=hint_path)
    source_hashes = snapshot.hashes
    source_tool = source_tool or detect_source_tool(hint_path)
    rows = snapshot.rows
    source_format = source_format_for(path)
    vendor_manifest_profile = build_vendor_export_manifest_profile(
        path,
        source_hashes=source_hashes,
        source_tool=source_tool,
        rows=rows,
    )
    emitted = 0
    detected_types: set[str] = set()
    detected_type_counts: dict[str, int] = {}
    normalized_details: list[Mapping[str, object]] = []
    schema_matrix_cache: dict[object, tuple[dict[str, object], tuple[object, bytes] | None]] = {}
    times = ExportTimes(hint_path, rows)
    table = phone_table(hint_path.name, rows) if source_format == "csv" else None
    for index, row in enumerate(rows):
        normalized = normalize_keys(row)
        artifact_type = f"mobile-{table.kind}" if table else detect_artifact_type(normalized, hint_path)
        if not artifact_type:
            continue
        detected_types.add(artifact_type)
        detected_type_counts[artifact_type] = detected_type_counts.get(artifact_type, 0) + 1
        emitted += 1
        details = normalize_mobile_row(artifact_type, normalized, hint_path, times, table)
        if isinstance(row, RecoveredCsvRow):
            details.update(csv_recovered_line=row.line, parser_confidence="low")
        normalized_details.append(
            {
                "artifact_type": artifact_type,
                "source_index": index,
                "source_record_id": source_record_id(details, index),
                **details,
            }
        )
        yield build_record(
            snapshot.citation(),
            artifact_type=artifact_type,
            source_index=index,
            source_hashes=source_hashes,
            source_format=source_format,
            source_tool=source_tool,
            details=details,
            schema_matrix_cache=schema_matrix_cache,
        )
    read_failure = {
        "parser_error": True,
        "reason": "unreadable export: " + "; ".join(snapshot.read_errors),
        "reason_ko": "휴대폰 내보내기 파일의 일부 또는 전체를 정확히 읽지 못했습니다. 원본의 행과 열을 확인하세요.",
        "source_read_errors": snapshot.read_errors,
        "collection_status": "unreadable-partial",
    } if snapshot.read_errors else {}
    if read_failure and not emitted:
        name = str(path.absolute())
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="collection-error",
            path=name,
            supported=True,
            details={
                "source_path": name,
                "source_hashes": source_hashes,
                **read_failure,
            },
        )
    if len(rows) > emitted:
        on_unknown_rows(len(rows) - emitted, len(rows))
    if emitted:
        path = snapshot.citation()
        source_profile = build_mobile_export_source_profile(
            path=path,
            source_format=source_format,
            source_tool=source_tool,
            rows=rows,
            emitted=emitted,
            detected_types=detected_types,
            vendor_manifest_profile=vendor_manifest_profile,
        )
        mapper_manifest = build_mobile_vendor_schema_mapper_manifest(
            path=path,
            source_format=source_format,
            source_tool=source_tool,
            source_hashes=source_hashes,
            rows=rows,
            detected_type_counts=detected_type_counts,
            source_profile=source_profile,
            vendor_manifest_profile=vendor_manifest_profile,
        )
        validation_plan = build_mobile_vendor_export_report_grade_validation_plan(
            path=path,
            source_format=source_format,
            source_tool=source_tool,
            source_hashes=source_hashes,
            rows=rows,
            detected_type_counts=detected_type_counts,
            source_profile=source_profile,
            vendor_manifest_profile=vendor_manifest_profile,
            mapper_manifest=mapper_manifest,
        )
        yield build_record(
            path,
            artifact_type="mobile-export-source",
            source_index=0,
            source_hashes=source_hashes,
            source_format=source_format,
            source_tool=source_tool,
            details={
                "event_type": "export-source",
                "timestamp": "",
                "row_count": emitted,
                "input_row_count": len(rows),
                "artifact_types": sorted(detected_types),
                "coverage_status": "partial" if snapshot.read_errors else "vendor-export-import",
                **read_failure,
                "commercial_grade_ready": False,
                "mobile_export_source_profile": source_profile,
                "mobile_vendor_schema_mapper_manifest": mapper_manifest,
                "mobile_vendor_schema_mapper_manifest_hash": mapper_manifest["manifest_sha256"],
                "mobile_vendor_export_validation_plan": validation_plan,
                "mobile_vendor_export_validation_plan_hash": validation_plan["manifest_sha256"],
                "validation_checks": source_validation_checks(
                    source_format,
                    source_tool,
                    emitted,
                    detected_types,
                    input_rows=len(rows),
                    vendor_manifest_profile=vendor_manifest_profile,
                ),
                "vendor_export_manifest_profile": vendor_manifest_profile,
                "commercial_grade_blockers": mobile_export_blockers(source_tool),
                "reporting_guidance": "Validate source export settings and original device/acquisition hashes before final reporting.",
                "legal_warning": "Import only exports produced from authorized mobile acquisitions. RapidTriage preserves row text for review but does not validate proprietary extraction fidelity.",
                "risk_flags": ["mobile-export"],
            },
        )
        yield build_record(
            snapshot.citation(),
            artifact_type="mobile-correlation-summary",
            source_index=0,
            source_hashes=source_hashes,
            source_format=source_format,
            source_tool=source_tool,
            details=build_mobile_correlation_summary(normalized_details),
        )
