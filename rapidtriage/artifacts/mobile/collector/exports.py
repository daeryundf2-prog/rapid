"""Rows, source profile and correlation summary of a vendor CSV/JSON export."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core import collection_index
from ....core.models import ArtifactRecord
from ..._text_encoding import encoding_fields
from ..constants import MAX_ROWS_PER_SOURCE
from ..correlation import build_mobile_correlation_summary
from ..detect import (
    detect_app_file_type,
    detect_artifact_type,
    detect_source_tool,
    table_names_evidence,
)
from ..gates import build_mobile_export_source_profile
from ..helpers import (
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
from ..workbooks import ExportTable
from .records import PROVIDER_NAME, build_record
from .snapshot import _ExportSnapshot

_LISTED_TABLES = 10
_LISTED_COLUMNS = 12


def _table_text(table: ExportTable, columns: Iterable[object]) -> str:
    """A table by its sheet name; one that by its name holds messages or calls also with the columns nobody knows."""
    if not table_names_evidence(Path(table.name)):
        return f"{table.name}({table.row_count:,}행)"
    names = [str(column) for column in columns]
    more = f" 외 {len(names) - _LISTED_COLUMNS}개" if len(names) > _LISTED_COLUMNS else ""
    return f"{table.name}({table.row_count:,}행, 열: {', '.join(names[:_LISTED_COLUMNS])}{more})"


def _unread_note(path: Path, tables: list[tuple[ExportTable, Iterable[object]]]) -> str:
    if not tables[0][0].name:
        table, columns = tables[0]
        return f"{path.name}: {table.row_count:,}행의 열 이름으로 종류를 알 수 없어 읽지 않았습니다(열: {', '.join(map(str, list(columns)[:_LISTED_COLUMNS]))})."
    tables = sorted(tables, key=lambda item: not table_names_evidence(Path(item[0].name)))
    more = f" 외 {len(tables) - _LISTED_TABLES}개" if len(tables) > _LISTED_TABLES else ""
    return f"{path.name}: 시트 {len(tables)}개는 읽지 않았습니다: {'; '.join(_table_text(*item) for item in tables[:_LISTED_TABLES])}{more}."


def collect_mobile_export(
    path: Path, *, hint: Path | None = None, source_tool: str = "", notes: list[str] | None = None, app_file: bool = False
) -> Iterable[ArtifactRecord]:
    """The rows of an export; ``notes`` takes the sentences on what of it was not read. ``app_file``: a JSON file an app keeps
    on the phone, whose rows are told by their own fields only."""
    detect = detect_app_file_type if app_file else detect_artifact_type
    hint_path = hint if hint is not None else Path(path.name)
    try:
        snapshot = _ExportSnapshot(path)
    except collection_index.ChangedDuringCollectionError:
        if collection_index.index_for(path) is not None:
            raise
        # WHY: No published row cites the old digest yet, so the replacement can supply the whole export.
        snapshot = _ExportSnapshot(path)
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
    unread: list[tuple[ExportTable, Iterable[object]]] = []
    first_index = 0
    for table in snapshot.tables:
        table_hint = hint_path / table.name if table.name else hint_path
        table_emitted = 0
        # WHY: format of Cellebrite reports: the timeline sheet repeats the rows of all the other sheets.
        repeated = source_tool == "cellebrite" and table.name.lower() == "timeline" and len(snapshot.tables) > 1
        for index, row in enumerate(() if repeated else table.rows, first_index):
            if table_emitted >= MAX_ROWS_PER_SOURCE:
                break
            normalized = normalize_keys(row)
            artifact_type = detect(normalized, table_hint)
            if not artifact_type:
                continue
            detected_types.add(artifact_type)
            detected_type_counts[artifact_type] = detected_type_counts.get(artifact_type, 0) + 1
            table_emitted += 1
            details = normalize_mobile_row(artifact_type, normalized, table_hint, times)
            if table.name:
                details = {**details, "sheet_name": table.name, "sheet_row": table.row_numbers[index - first_index]}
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
        first_index += len(table.rows)
        emitted += table_emitted
        if table.rows and not table_emitted and not repeated:
            unread.append((table, table.columns or table.rows[0]))
        if notes is not None and max(table.row_count, len(table.rows)) > MAX_ROWS_PER_SOURCE and table_emitted:
            where = f"{path.name} {table.name}".strip()
            notes.append(f"{where}: {table.row_count:,}행 중 {MAX_ROWS_PER_SOURCE:,}행까지만 읽었습니다. 표를 나누어 다시 넣으세요.")
    # WHY: evidence completeness: a JSON or a list without any known row is rarely a table of the report, unless its name says so; a sheet or a table with a header is.
    if notes is not None and unread and (source_format in ("csv", "tsv", "xlsx") or table_names_evidence(Path(path.stem))):
        notes.append(_unread_note(path, unread))
    # WHY: evidence completeness: a log or cache that an app was still writing when the phone was copied is no damaged export.
    if snapshot.read_errors and not emitted and not app_file:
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
                **({"source_read_errors": snapshot.read_errors} if snapshot.read_errors else {}),
                **({} if snapshot.encoding in ("", "utf-8-sig") else encoding_fields(snapshot.encoding)),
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
