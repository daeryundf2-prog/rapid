from __future__ import annotations

import datetime as dt
import importlib.util
import json
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from .artifact_store import (
    ARTIFACT_RECORD_SCHEMA,
    read_jsonl_artifacts,
    sha256_file,
    validate_artifact_record,
)
from .evidence_text import json_text, plain_text


class ColumnarStoreUnavailable(RuntimeError):
    """Raised when optional columnar dependencies are not installed."""


@dataclass(frozen=True)
class ColumnarWriteResult:
    path: str
    record_count: int
    rejected_count: int
    format: str
    manifest: dict[str, object]


def columnar_capabilities() -> dict[str, object]:
    pyarrow_available = importlib.util.find_spec("pyarrow") is not None
    return {
        "pyarrow_available": pyarrow_available,
        "parquet_write_available": pyarrow_available,
        "optional_dependency_group": "columnar",
        "install_hint": "pip install .[columnar]",
    }


def convert_jsonl_to_parquet(
    *,
    input_jsonl: Path,
    output_parquet: Path,
    row_group_size: int = 100_000,
) -> dict[str, object]:
    input_jsonl = input_jsonl.expanduser().resolve()
    output_parquet = output_parquet.expanduser().resolve()
    if not input_jsonl.is_file():
        raise ValueError(f"ArtifactRecordV1 JSONL input does not exist: {input_jsonl}")
    if row_group_size <= 0:
        raise ValueError("row_group_size must be greater than zero")

    started = time.perf_counter()
    result = write_parquet_artifacts(
        read_jsonl_artifacts(input_jsonl),
        output_path=output_parquet,
        row_group_size=row_group_size,
    )
    seconds = elapsed(started)
    manifest_path = output_parquet.with_suffix(output_parquet.suffix + ".conversion.json")
    payload = {
        "command": "columnar-convert",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "input_jsonl": str(input_jsonl),
        "input_jsonl_size_bytes": input_jsonl.stat().st_size,
        "input_jsonl_sha256": sha256_file(input_jsonl),
        "output_parquet": result.path,
        "output_parquet_size_bytes": output_parquet.stat().st_size if output_parquet.exists() else 0,
        "seconds": seconds,
        "records_per_second": round(result.record_count / seconds, 2) if seconds > 0 else None,
        "record_count": result.record_count,
        "rejected_count": result.rejected_count,
        "row_group_size": row_group_size,
        "manifest": result.manifest,
        "manifest_path": str(manifest_path),
        "capabilities": columnar_capabilities(),
        "resource_usage": current_resource_usage(),
        "commercial_readiness": {
            "storage_path_ready": result.record_count > 0 and result.rejected_count == 0,
            "commercial_gap_ids": ["#66", "#74"],
            "blockers": [
                "requires-validation-of-source-parser-records",
                "requires-large-case-query-benchmark-before-commercial-performance-claim",
            ],
        },
    }
    manifest_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", errors="backslashreplace")
    return payload


def elapsed(started: float) -> float:
    return round(max(time.perf_counter() - started, 0.000001), 6)


def current_resource_usage() -> dict[str, object]:
    try:
        import resource
    except ModuleNotFoundError:
        return {"peak_rss_bytes": None, "source": "resource-module-unavailable"}
    usage = resource.getrusage(resource.RUSAGE_SELF)
    # macOS reports bytes; Linux reports KiB. Keep both visible to avoid hiding platform variance.
    return {
        "max_rss_raw": usage.ru_maxrss,
        "max_rss_platform_units": "bytes-on-macos-kib-on-linux",
        "source": "resource.getrusage",
    }


def write_parquet_artifacts(
    records: Iterable[Mapping[str, object]],
    *,
    output_path: Path,
    reject_invalid: bool = True,
    row_group_size: int = 100_000,
) -> ColumnarWriteResult:
    try:
        import pyarrow as pa  # type: ignore[import-not-found]
        import pyarrow.parquet as pq  # type: ignore[import-not-found]
    except ModuleNotFoundError as exc:
        raise ColumnarStoreUnavailable("pyarrow is required for Parquet artifact output; install .[columnar]") from exc

    output_path = output_path.expanduser().resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if row_group_size <= 0:
        raise ValueError("row_group_size must be greater than zero")
    # WHY: Parquet fixes the column types with the first row group, and Arrow takes a column of empty offsets for the null type.
    schema = pa.schema([
        (name, pa.int64() if name in {"offset", "length"} else pa.bool_() if isinstance(value, bool) else pa.float64() if isinstance(value, float) else pa.string())
        for name, value in empty_columnar_row().items()
    ])
    writer = None
    rows: list[dict[str, object]] = []
    record_count = 0
    rejected_count = 0
    row_group_count = 0
    for index, record in enumerate(records, start=1):
        validation_errors = validate_artifact_record(record)
        if validation_errors:
            rejected_count += 1
            if reject_invalid:
                continue
        rows.append(normalize_artifact_record_for_columnar(record, fallback_id=f"invalid-{index}"))
        if len(rows) >= row_group_size:
            table = pa.Table.from_pylist(rows, schema=schema)
            if writer is None:
                writer = pq.ParquetWriter(output_path, table.schema)
            writer.write_table(table)
            record_count += len(rows)
            row_group_count += 1
            rows.clear()
    if rows:
        table = pa.Table.from_pylist(rows, schema=schema)
        if writer is None:
            writer = pq.ParquetWriter(output_path, table.schema)
        writer.write_table(table)
        record_count += len(rows)
        row_group_count += 1
        rows.clear()
    if writer is not None:
        writer.close()
    else:
        table = pa.Table.from_pylist([empty_columnar_row()], schema=schema).slice(0, 0)
        pq.write_table(table, output_path)
        row_group_count = 0
    manifest = {
        "command": "parquet-artifact-store",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "schema": ARTIFACT_RECORD_SCHEMA,
        "format": "parquet",
        "path": str(output_path),
        "record_count": record_count,
        "rejected_count": rejected_count,
        "row_group_size": row_group_size,
        "row_group_count": row_group_count,
        "streaming_safe": True,
        "column_count": len(table.schema),
        "storage_role": "high-volume-artifact-columnar-store",
    }
    return ColumnarWriteResult(
        path=str(output_path),
        record_count=record_count,
        rejected_count=rejected_count,
        format="parquet",
        manifest=manifest,
    )


def normalize_artifact_record_for_columnar(record: Mapping[str, object], *, fallback_id: str) -> dict[str, object]:
    source = record.get("source") if isinstance(record.get("source"), Mapping) else {}
    return {
        "schema": plain_text(str(record.get("schema") or ARTIFACT_RECORD_SCHEMA)),
        "artifact_id": plain_text(str(record.get("artifact_id") or fallback_id)),
        "artifact_family": plain_text(str(record.get("artifact_family") or "")),
        "artifact_type": plain_text(str(record.get("artifact_type") or "")),
        "parser": plain_text(str(record.get("parser") or "")),
        "parser_version": plain_text(str(record.get("parser_version") or "")),
        "case_id": plain_text(str(source.get("case_id") or "")),
        "source_id": plain_text(str(source.get("source_id") or "")),
        "source_path": plain_text(str(source.get("source_path") or "")),
        "offset": optional_int(source.get("offset")),
        "length": optional_int(source.get("length")),
        "confidence": float(record.get("confidence") or 0),
        "validation_required": bool(record.get("validation_required")),
        "commercial_grade_ready": bool(record.get("commercial_grade_ready")),
        "commercial_grade_blockers_json": json_text(record.get("commercial_grade_blockers") or []),
        "legal_limitations_json": json_text(record.get("legal_limitations") or []),
        "fields_json": json_text(record.get("fields") or {}, sort_keys=True),
        "source_hashes_json": json_text(source.get("hashes") or {}, sort_keys=True),
    }


def empty_columnar_row() -> dict[str, object]:
    return {
        "schema": ARTIFACT_RECORD_SCHEMA,
        "artifact_id": "",
        "artifact_family": "",
        "artifact_type": "",
        "parser": "",
        "parser_version": "",
        "case_id": "",
        "source_id": "",
        "source_path": "",
        "offset": None,
        "length": None,
        "confidence": 0.0,
        "validation_required": False,
        "commercial_grade_ready": False,
        "commercial_grade_blockers_json": "[]",
        "legal_limitations_json": "[]",
        "fields_json": "{}",
        "source_hashes_json": "{}",
    }


def optional_int(value: object) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None
