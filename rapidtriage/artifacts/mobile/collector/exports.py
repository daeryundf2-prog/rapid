"""Rows, source profile and correlation summary of a vendor CSV/JSON export."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core import collection_index
from ....core.models import ArtifactRecord
from ..constants import MAX_ROWS_PER_SOURCE
from ..correlation import build_mobile_correlation_summary
from ..detect import detect_artifact_type, detect_source_tool
from ..gates import build_mobile_export_source_profile
from ..helpers import (
    conflicting_columns,
    mobile_export_blockers,
    normalize_keys,
    source_format_for,
    source_record_id,
    source_validation_checks,
)
from ..normalize import normalize_mobile_row
from ..times import ExportTimes
from ..vendor import (
    build_mobile_vendor_export_report_grade_validation_plan,
    build_mobile_vendor_schema_mapper_manifest,
    build_vendor_export_manifest_profile,
)
from .records import PROVIDER_NAME, build_record
from .snapshot import _ExportSnapshot


def collect_mobile_export(path: Path, *, hint: Path | None = None, source_tool: str = "") -> Iterable[ArtifactRecord]:
    hint_path = hint if hint is not None else Path(path.name)
    try:
        snapshot = _ExportSnapshot(path, hint_path)
    except collection_index.ChangedDuringCollectionError:
        if collection_index.index_for(path) is not None:
            raise
        # WHY: No published row cites the old digest yet, so the replacement can supply the whole export.
        snapshot = _ExportSnapshot(path, hint_path)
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
    rows_after_cap = 0
    column_conflicts: Counter[str] = Counter()
    for index, row in enumerate(rows):
        if emitted >= MAX_ROWS_PER_SOURCE:
            rows_after_cap = len(rows) - index
            break
        normalized = normalize_keys(row)
        artifact_type = detect_artifact_type(normalized, hint_path)
        if not artifact_type:
            continue
        detected_types.add(artifact_type)
        detected_type_counts[artifact_type] = detected_type_counts.get(artifact_type, 0) + 1
        emitted += 1
        column_conflicts.update(conflicting_columns(normalized))
        details = normalize_mobile_row(artifact_type, normalized, hint_path, times)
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
    if snapshot.read_errors and not emitted:
        name = str(path.absolute())
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="collection-error",
            path=name,
            supported=True,
            details={
                "source_path": name,
                "source_hashes": source_hashes,
                "parser_error": True,
                "reason": "unreadable export: " + "; ".join(snapshot.read_errors),
                "source_read_errors": snapshot.read_errors,
                "collection_status": "unreadable-partial",
            },
        )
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
            rows_after_cap=rows_after_cap,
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
                "source_encoding": snapshot.encoding,
                "artifact_types": sorted(detected_types),
                # WHY: rows left after the per-source cap are evidence this artifact set does not cover.
                "coverage_status": "partial" if snapshot.read_errors or rows_after_cap else "vendor-export-import",
                **({"source_read_errors": snapshot.read_errors} if snapshot.read_errors else {}),
                # WHY: every value is kept in its evidence row, so different values under one name leave the coverage whole.
                **({"column_conflict_rows": dict(sorted(column_conflicts.items()))} if column_conflicts else {}),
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
