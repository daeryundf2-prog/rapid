"""Opt-in Parquet sidecar of the run's artifact records."""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from pathlib import Path

from ..artifact_profiles import iter_payload_records
from ..artifact_store import artifact_record_with_fields, write_jsonl_artifacts
from ..columnar_store import ColumnarStoreUnavailable, convert_jsonl_to_parquet
from .constants import LARGE_SQLITE_FTS_GAP_ID

COLUMNAR_ARTIFACTS_SIDECAR_NAME = "rapidtriage-columnar-artifacts-sidecar.json"


def build_columnar_artifacts_sidecar(
    *,
    outputs: Mapping[str, Path],
    output_dir: Path,
) -> dict[str, object]:
    """Stage run artifact records as JSONL and convert to row-grouped Parquet.

    Opt-in sidecar for the columnar large-case lane: reads each completed
    ``artifacts_{kind}`` JSON payload written by the run, extracts the
    per-row ``artifact_record`` (ArtifactRecordV1) values, stages them into
    one JSONL file, and converts to Parquet when pyarrow is installed.
    JSONL remains the canonical audit format; the Parquet sidecar is a
    derived index for large-case query (DuckDB) use. Failures mark the
    sidecar ``skipped``/``failed`` without failing the run.
    """
    manifest_core: dict[str, object] = {
        "profile_version": "columnar-artifacts-sidecar-manifest-v1",
        "item_number": 140,
        "commercial_gap_ids": [LARGE_SQLITE_FTS_GAP_ID],
        "commercial_claim_allowed": False,
        "source_output_names": [],
        "status": "skipped",
        "record_count": 0,
        "invalid_record_count": 0,
        "jsonl_path": None,
        "jsonl_manifest_path": None,
        "parquet_path": None,
        "row_group_size": None,
        "install_hint": "pip install .[columnar]",
    }
    artifact_outputs = sorted(
        (name, path)
        for name, path in outputs.items()
        if name.startswith("artifacts_") and path is not None and path.is_file()
    )
    manifest_core["source_output_names"] = [name for name, _ in artifact_outputs]
    if not artifact_outputs:
        manifest_core["status"] = "skipped"
        manifest_core["reason"] = "no-artifact-payload-outputs"
        return manifest_core
    invalid = 0
    staged = 0

    def iter_records() -> Iterator[dict[str, object]]:
        # Rows stream from each per-kind JSONL (profile-expanded) and the
        # ArtifactRecordV1 ``fields`` are rebuilt from ``details`` (I10).
        nonlocal invalid, staged
        for _, path in artifact_outputs:
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
                rows = iter_payload_records(payload, payload_path=path, expand=True)
                for row in rows:
                    record = artifact_record_with_fields(row)
                    if record is not None:
                        staged += 1
                        yield record
                    elif row.get("artifact_record") is not None:
                        invalid += 1
            except (OSError, ValueError):
                invalid += 1

    jsonl_path = output_dir / "rapidtriage-artifacts-records.jsonl"
    jsonl_manifest_path = output_dir / "rapidtriage-artifacts-records.jsonl.manifest.json"
    parquet_path = output_dir / "rapidtriage-artifacts-records.parquet"
    try:
        write_jsonl_artifacts(iter_records(), output_path=jsonl_path, manifest_path=jsonl_manifest_path)
        manifest_core["record_count"] = staged
        manifest_core["invalid_record_count"] = invalid
    except Exception as exc:
        manifest_core["status"] = "failed"
        manifest_core["reason"] = f"jsonl-stage-write-failed: {exc}"
        return manifest_core
    manifest_core["jsonl_path"] = str(jsonl_path)
    manifest_core["jsonl_manifest_path"] = str(jsonl_manifest_path)
    try:
        parquet_result = convert_jsonl_to_parquet(input_jsonl=jsonl_path, output_parquet=parquet_path)
        manifest_core["status"] = "written"
        manifest_core["parquet_path"] = str(parquet_path)
        manifest_core["row_group_size"] = parquet_result.get("row_group_size")
        manifest_core["parquet_size_bytes"] = parquet_result.get("size_bytes")
        manifest_core["record_count"] = parquet_result.get("record_count", staged)
        manifest_core["rejected_count"] = parquet_result.get("rejected_count", 0)
    except ColumnarStoreUnavailable as exc:
        manifest_core["status"] = "skipped"
        manifest_core["reason"] = f"columnar-dependency-unavailable: {exc}"
    except Exception as exc:
        manifest_core["status"] = "failed"
        manifest_core["reason"] = f"parquet-convert-failed: {exc}"
    return manifest_core
