"""Row sources of a triage pass, numbered exactly like the API readers.

Artifact records follow ``api.app.jsonl_records``: blank lines and lines
whose first non-blank byte is not ``{`` consume no index; every ``{``-line
consumes one index, invalid JSON yields an unread marker. Files rows are numbered by
their position in the files output's ``candidates`` / ``inventory`` list;
analysis rows by their line in ``rows.jsonl`` (only the flushed
``row_count`` records).
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from pathlib import Path

from ..artifact_profiles import (
    PROFILE_REF_KEY,
    PROFILES_PAYLOAD_KEY,
    expand_profile,
    payload_row_kernels,
    resolve_records_path,
)
from ..search_index.build import iter_jsonl_rows


def iter_artifact_rows(payload: Mapping[str, object], payload_path: Path | None) -> Iterator[tuple[int, dict[str, object] | None]]:
    """``(record_index, expanded row)`` of a per-kind artifacts payload (JSONL stream or inline)."""
    profiles = payload.get(PROFILES_PAYLOAD_KEY)
    profiles = profiles if isinstance(profiles, Mapping) else None
    native = payload_row_kernels(payload) if profiles else None
    records_path = (
        resolve_records_path(payload, payload_path) if payload.get("records_path") or payload.get("records_file") else None
    )
    if records_path is None:
        inline = payload.get("artifacts")
        rows = enumerate(inline if isinstance(inline, list) else [])
    else:
        rows = iter_jsonl_rows(records_path)
    for index, row in rows:
        if not isinstance(row, dict):
            yield index, None
            continue
        if profiles and row.get(PROFILE_REF_KEY):
            row = expand_profile(row, profiles, copy_templates=False, native=native)
        yield index, row
