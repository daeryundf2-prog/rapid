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
from .textnorm import normalize_nfc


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
    duckdb_available = importlib.util.find_spec("duckdb") is not None
    return {
        "pyarrow_available": pyarrow_available,
        "duckdb_available": duckdb_available,
        "parquet_write_available": pyarrow_available,
        "duckdb_query_available": duckdb_available,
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


COLUMNAR_ARTIFACTS_QUERY_PROFILE_VERSION = "columnar-artifacts-query-v1"
COLUMNAR_ARTIFACTS_QUERY_MAX_LIMIT = 1000


def query_columnar_artifact_records(
    *,
    parquet_path: Path,
    offset: int = 0,
    limit: int = 200,
    artifact_family: str | None = None,
    artifact_type: str | None = None,
    keyword: str | None = None,
) -> dict[str, object]:
    """Query the run columnar sidecar Parquet with bounded pagination.

    Large-case query path over the opt-in ``columnar_artifacts`` sidecar:
    DuckDB scans the Parquet file with parameterized filters and returns a
    bounded page plus an offset cursor. Degrades to a ``skipped`` payload
    when the duckdb optional dependency is missing — callers must treat
    that as "use the JSONL/JSON outputs", never as an error.
    """
    capabilities = columnar_capabilities()
    if not capabilities.get("duckdb_query_available"):
        return {
            "profile_version": COLUMNAR_ARTIFACTS_QUERY_PROFILE_VERSION,
            "status": "skipped",
            "reason": "duckdb-not-installed",
            "install_hint": capabilities.get("install_hint", "pip install .[columnar]"),
            "parquet_path": str(parquet_path),
        }
    try:
        import duckdb  # type: ignore[import-not-found]
    except ModuleNotFoundError:
        return {
            "profile_version": COLUMNAR_ARTIFACTS_QUERY_PROFILE_VERSION,
            "status": "skipped",
            "reason": "duckdb-not-installed",
            "install_hint": capabilities.get("install_hint", "pip install .[columnar]"),
            "parquet_path": str(parquet_path),
        }
    from .source_reader.sqlite_tables import escape_sqlite_like

    bounded_limit = max(1, min(int(limit), COLUMNAR_ARTIFACTS_QUERY_MAX_LIMIT))
    bounded_offset = max(0, int(offset))
    conditions: list[str] = []
    parameters: list[object] = [str(parquet_path)]
    if artifact_family:
        conditions.append("artifact_family = ?")
        parameters.append(artifact_family)
    if artifact_type:
        conditions.append("artifact_type = ?")
        parameters.append(artifact_type)
    if keyword:
        lowered = normalize_nfc(keyword).lower()
        # WHY: fields_json is JSON text, where a backslash, quote or tab inside a value is written escaped (RFC 8259 s7).
        patterns = dict.fromkeys((lowered, json.dumps(lowered, ensure_ascii=False)[1:-1]))
        conditions.append("(" + " OR ".join(["lower(nfc_normalize(fields_json)) LIKE ? ESCAPE '\\'"] * len(patterns)) + ")")
        parameters.extend(f"%{escape_sqlite_like(pattern)}%" for pattern in patterns)
    where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    started = time.perf_counter()
    with duckdb.connect(database=":memory:") as connection:
        total_row = connection.execute(
            f"SELECT COUNT(*) FROM read_parquet(?) {where_clause}",
            parameters,
        ).fetchone()
        total_count = int(total_row[0] if total_row else 0)
        page_rows = connection.execute(
            f"""
            SELECT artifact_id, artifact_family, artifact_type, parser, parser_version,
                   case_id, source_id, source_path, "offset", length, confidence,
                   validation_required, commercial_grade_ready,
                   commercial_grade_blockers_json, legal_limitations_json,
                   fields_json, source_hashes_json
            FROM read_parquet(?, file_row_number = true)
            {where_clause}
            ORDER BY artifact_id, file_row_number
            LIMIT ? OFFSET ?
            """,
            [*parameters, bounded_limit, bounded_offset],
        ).fetchall()
    query_seconds = elapsed(started)
    records: list[dict[str, object]] = [
        {
            "artifact_id": row[0],
            "artifact_family": row[1],
            "artifact_type": row[2],
            "parser": row[3],
            "parser_version": row[4],
            "case_id": row[5],
            "source_id": row[6],
            "source_path": row[7],
            "offset": row[8],
            "length": row[9],
            "confidence": float(row[10] or 0),
            "validation_required": bool(row[11]),
            "commercial_grade_ready": bool(row[12]),
            "commercial_grade_blockers": json.loads(row[13] or "[]"),
            "legal_limitations": json.loads(row[14] or "[]"),
            "fields": json.loads(row[15] or "{}"),
            "source_hashes": json.loads(row[16] or "{}"),
        }
        for row in page_rows
    ]
    end = bounded_offset + len(records)
    return {
        "profile_version": COLUMNAR_ARTIFACTS_QUERY_PROFILE_VERSION,
        "status": "queried",
        "engine": "duckdb",
        "parquet_path": str(parquet_path),
        "query_seconds": query_seconds,
        "filters": {
            "artifact_family": artifact_family or None,
            "artifact_type": artifact_type or None,
            "keyword": keyword or None,
        },
        "total_count": total_count,
        "offset": bounded_offset,
        "limit": bounded_limit,
        "returned_count": len(records),
        "has_more": end < total_count,
        "next_offset": end if end < total_count else None,
        "previous_offset": max(0, bounded_offset - bounded_limit) if bounded_offset > 0 else None,
        "records": records,
        "reportability_warning": (
            "Columnar sidecar rows are derived index views of ArtifactRecordV1 rows; "
            "cite the JSONL audit sidecar and source viewer before report use."
        ),
    }
