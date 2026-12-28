"""Per-kind artifacts payloads: hoisted JSONL rows, the inline preview and back."""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from pathlib import Path

from ..artifact_profiles import (
    PROFILES_PAYLOAD_KEY,
    hoist_constant_blocks,
    iter_payload_records,
    payload_record_count,
)
from ..artifact_profiles.output_rows import numbered_record
from ..json_safe import json_default
from ..json_stream import JsonStreamError

# Rows kept inline in a JSONL-backed per-kind payload (``artifacts``); the
# full row stream lives in ``records_path`` (run-pipeline-mitigations I13).
ARTIFACT_PREVIEW_LIMIT = 200


def media_hash_audit_files(
    payload: Mapping[str, object], *, payload_path: Path | None = None, reused: bool = False,
) -> list[dict[str, object]]:
    """Account for the digests in every emitted media row, including resumed collections."""
    files = []
    for row in iter_payload_records(payload, payload_path=payload_path, expand=True):
        details = row.get("details") or {}
        hashes = details.get("hashes") or {}
        if not hashes:
            continue
        algorithms = sorted(hashes)
        if details.get("perceptual_hash"):
            algorithms.append("average-hash")
            perceptual = "computed"
        elif row.get("artifact_type") in ("media-video", "media-audio"):
            perceptual = "not-applicable"
        else:
            perceptual = details.get("perceptual_hash_status") or details.get("decode_status", "unavailable")
        decision = (row.get("incremental_reuse") or {}).get("decision", "collected")
        files.append({
            "path": row["path"],
            "algorithms": algorithms,
            "perceptual_hash_status": perceptual,
            "collection": "reused-checkpoint" if reused else decision,
        })
    return files


# Keys a JSONL-backed payload adds on top of the inline payload shape.
RECORDS_STREAM_KEYS = (
    "artifacts_preview",
    "record_count",
    "records_path",
    "records_file",
    "records_format",
)


def finalize_artifact_payload(
    payload: dict[str, object],
    *,
    records_path: Path | None = None,
    preview_limit: int = ARTIFACT_PREVIEW_LIMIT,
) -> dict[str, object]:
    """Stream rows to JSONL with per-type constant blocks hoisted.

    ``payload["artifacts"]`` must hold full (expanded) rows. With
    ``records_path``, rows are hoisted into ``artifact_type_profiles`` and
    streamed to that JSONL, and the payload keeps a ``preview_limit``-row
    ``artifacts`` preview plus ``records_path``/``records_file``/
    ``record_count``; preview rows are stored hoisted like the JSONL (top-
    level ``provider``/``artifact_type``/``path`` are always complete; use
    ``iter_payload_records`` for full ``details``). Without ``records_path`` (inline
    payloads: standalone ``rapidtriage artifacts``, API/timeline in-memory
    collections) rows stay complete and ``artifact_type_profiles`` is empty.
    """
    rows = payload.get("artifacts")
    rows = rows if isinstance(rows, list) else []
    profiles = hoist_constant_blocks(rows)[1] if records_path is not None else {}
    payload["artifacts"] = rows
    payload[PROFILES_PAYLOAD_KEY] = profiles
    for key in RECORDS_STREAM_KEYS:
        payload.pop(key, None)
    if records_path is not None:
        record_count = write_artifact_records_jsonl(rows, records_path)
        payload["artifacts"] = rows[: max(0, preview_limit)]
        payload["artifacts_preview"] = True
        payload["record_count"] = record_count
        payload["records_path"] = str(records_path.expanduser().resolve())
        payload["records_file"] = records_path.name
        payload["records_format"] = "jsonl"
    return payload


class IncompleteRecordStream(ValueError):
    """The saved summary and its readable rows disagree."""


def checked_artifact_records(
    payload: Mapping[str, object], *, payload_path: Path | None, expand: bool
) -> Iterator[dict[str, object]]:
    """A checkpoint must be readable through its last declared row before reuse."""
    count = 0
    try:
        for row in iter_payload_records(payload, payload_path=payload_path, expand=expand):
            count += 1
            yield row
    except (OSError, UnicodeError, JsonStreamError) as exc:
        raise IncompleteRecordStream(f"이전 결과의 {count + 1}번째 행을 읽지 못했습니다. {exc}") from exc
    expected = payload_record_count(payload)
    if count != expected:
        raise IncompleteRecordStream(f"이전 결과에 기록된 행 {expected}개 중 {count}개를 읽었습니다.")


def materialize_artifact_payload(
    payload: Mapping[str, object],
    *,
    payload_path: Path | None = None,
) -> dict[str, object]:
    """Inline, profile-expanded copy of a per-kind payload (inverse of finalize).

    Used where whole-row lists are required (evidence-delta merges).
    """
    rows = list(checked_artifact_records(payload, payload_path=payload_path, expand=True))
    materialized = {
        key: value
        for key, value in payload.items()
        if key not in RECORDS_STREAM_KEYS and key != PROFILES_PAYLOAD_KEY
    }
    materialized["artifacts"] = rows
    return materialized


def write_artifact_records_jsonl(rows: list[object], records_path: Path) -> int:
    """Stream artifact rows to ``records_path`` (one compact JSON object per line)."""
    records_path = records_path.expanduser()
    records_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = records_path.with_name(records_path.name + ".tmp")
    count = 0
    with temporary.open("w", encoding="utf-8", errors="backslashreplace", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(numbered_record(row, count), ensure_ascii=False, separators=(",", ":"), default=json_default))
            handle.write("\n")
            count += 1
    temporary.replace(records_path)
    return count
