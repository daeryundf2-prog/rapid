"""Read the rows of a per-kind artifacts payload or output file."""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator, Mapping
from itertools import islice
from pathlib import Path, PureWindowsPath
from typing import Any

from ..eventlog_channels import EVENTLOG_KIND
from ..json_stream import (
    JsonStreamError,
    iter_array_items,
    iter_jsonl_items,
    open_json,
)
from .expansion import _merge_profile_level, expand_profile
from .hoist_rules import PROFILE_REF_KEY, PROFILES_PAYLOAD_KEY

# WHY: A JSONL stream can lose complete records. The original ordinal identifies records beyond the preview.
STREAM_INDEX = "_rapid_jsonl_index"


def numbered_record(row: object, index: int) -> object:
    if not isinstance(row, dict):
        return row
    if STREAM_INDEX in row:
        raise ValueError(f"reserved artifact field {STREAM_INDEX}")
    return {**row, STREAM_INDEX: index}


class MissingRecordsError(JsonStreamError):
    """A record stream that ends before the rows its output recorded; the rows before its end were given."""

    def __init__(self, path: Path, given: int, recorded: int) -> None:
        super().__init__(f"{path} holds {given} of {recorded} recorded rows")
        self.given = given
        self.recorded = recorded


def _all_records(rows: Iterable[object], head: Mapping[str, object], path: Path) -> Iterator[object]:
    """``rows`` of a JSONL-backed output; :class:`MissingRecordsError` at the end when recorded rows are missing.

    A stream cut between two lines is valid JSON Lines, so only the recorded count tells it from a whole one.
    """
    given = 0
    for row in rows:
        given += 1
        yield row
    recorded = payload_record_count(head)
    if given < recorded:
        raise MissingRecordsError(path, given, recorded)


def resolve_records_path(payload: Mapping[str, object], payload_path: Path | str | None = None) -> Path | None:
    """Locate the JSONL record stream of a per-kind artifacts payload.

    ``records_file`` lies next to the payload file, so a copied or moved run
    directory reads its own rows and never the original's. ``records_path``
    (absolute, as recorded) is used for a payload without ``records_file`` or
    a caller without ``payload_path``. ``None`` means the payload carries its
    records inline in ``artifacts``. A stream outside the folder of ``payload_path`` raises :class:`PermissionError`.
    """
    raw = payload.get("records_path")
    name = payload.get("records_file")
    if payload_path is None or not (name or raw):
        return Path(str(raw)) if raw else None
    folder = Path(payload_path).expanduser().resolve().parent
    records = folder / (str(name) if name else PureWindowsPath(str(raw)).name)
    if not name and not records.is_file():
        records = Path(str(raw))
    # WHY: security: an imported output is evidence data, no permission; the rows it names can be those of another case.
    if not records.resolve().is_relative_to(folder):
        raise PermissionError(f"artifact rows are outside the folder of their output: {records}")
    return records


def payload_row_kernels(payload: Mapping[str, object]) -> Any:
    """``rapidcore_native`` for an eventlog payload read with the Rust EVTX engine, else ``None``.

    The engine is the payload's ``collector_options.evtx_engine``, else
    ``RAPIDTRIAGE_EVTX_ENGINE`` (see ``evtx_engine.resolve_evtx_engine``).
    """
    if payload.get("kind") != EVENTLOG_KIND:
        return None
    from ...artifacts.windows.evtx_engine import native_row_kernels

    options = payload.get("collector_options")
    option = options.get("evtx_engine") if isinstance(options, Mapping) else None
    return native_row_kernels(None if option is None else str(option))


def iter_payload_records(
    payload: Mapping[str, object],
    *,
    payload_path: Path | str | None = None,
    expand: bool = True,
    offset: int = 0,
    limit: int | None = None,
) -> Iterator[dict[str, object]]:
    """Yield every artifact row of a per-kind payload (streamed when JSONL-backed).

    Run outputs keep only a preview in ``artifacts`` and stream the full
    rows to ``records_path``; standalone payloads keep all rows inline.
    ``expand`` merges ``artifact_type_profiles`` back into each row; the
    expanded rows share profile template objects, so treat them as
    read-only (copy before mutating nested values).
    """
    profiles = payload.get(PROFILES_PAYLOAD_KEY) if expand else None
    profiles = profiles if isinstance(profiles, Mapping) else None
    native = payload_row_kernels(payload) if profiles else None
    records_path = resolve_records_path(payload, payload_path)
    if records_path is not None:
        rows: Iterable[object] = iter_jsonl_items(records_path, offset=offset, limit=limit)
    else:
        inline = payload.get("artifacts")
        inline = inline if isinstance(inline, list) else []
        end = None if limit is None else offset + max(0, limit)
        rows = inline[offset:end]
    for position, row in enumerate(rows, start=offset):
        if not isinstance(row, dict):
            continue
        if records_path is not None and not matches_saved_record(payload, position, row):
            raise JsonStreamError(f"{records_path} record {position} differs from its saved citation")
        if profiles and row.get(PROFILE_REF_KEY):
            yield expand_profile(row, profiles, copy_templates=False, native=native)
        else:
            yield row


def read_payload_record(
    payload: Mapping[str, object],
    index: int,
    *,
    payload_path: Path | str | None = None,
    expand: bool = True,
) -> dict[str, object] | None:
    """The artifact row a ``/artifacts/<index>`` locator cites, or ``None`` when that record holds no row.

    JSONL records are numbered as in ``api.app.jsonl_records``: only lines that start with ``{`` take an
    index. The lines before the record are not parsed, so a damaged one neither shifts nor hides it.
    """
    records_path = resolve_records_path(payload, payload_path)
    row: object = None
    if records_path is None:
        inline = payload.get("artifacts")
        if isinstance(inline, list) and 0 <= index < len(inline):
            row = inline[index]
    else:
        with open(records_path, "rb") as handle:
            records = (line for line in map(bytes.strip, handle) if line.startswith(b"{"))
            try:
                row = json.loads(next(islice(records, index, None), b"null")) if index >= 0 else None
            except ValueError:
                return None
    if not isinstance(row, dict) or not matches_saved_record(payload, index, row):
        return None
    profiles = payload.get(PROFILES_PAYLOAD_KEY) if expand else None
    if isinstance(profiles, Mapping) and profiles and row.get(PROFILE_REF_KEY):
        return expand_profile(row, profiles, copy_templates=False, native=payload_row_kernels(payload))
    return row


def matches_saved_record(payload: Mapping[str, object], index: int, row: object) -> bool:
    """Check a freshly parsed row and remove the on-disk ordinal before profile expansion."""
    if isinstance(row, dict) and (payload.get("records_file") or payload.get("records_path")):
        if row.pop(STREAM_INDEX, index) != index:
            return False
    saved = payload.get("artifacts")
    if not isinstance(saved, list) or not 0 <= index < len(saved):
        return True
    expected = saved[index]
    # WHY: Some legacy summaries hold aggregate examples. An artifact type alone cannot identify a row.
    if not isinstance(expected, dict) or not expected.keys() - {"artifact_type"} or expected == row:
        return True
    if not isinstance(row, dict):
        return False
    # WHY: A refreshed display field need not change row identity. The envelope preserves the source ordinal.
    envelope = expected.get("artifact_record")
    if isinstance(envelope, dict) and envelope.get("artifact_id"):
        actual = row.get("artifact_record")
        return isinstance(actual, dict) and actual.get("artifact_id") == envelope["artifact_id"]
    details = expected.get("details")
    actual = row.get("details")
    return (
        isinstance(details, dict) and isinstance(actual, dict)
        and details.get("source_index") is not None
        and details["source_index"] == actual.get("source_index")
        and expected.get("artifact_type") == row.get("artifact_type")
        and details.get("source_path") == actual.get("source_path")
    )


def payload_record_count(payload: Mapping[str, object]) -> int:
    """Total artifact rows of a per-kind payload (not just the inline preview)."""
    count = payload.get("record_count")
    if isinstance(count, int) and not isinstance(count, bool):
        return count
    summary = payload.get("summary")
    if isinstance(summary, Mapping) and isinstance(summary.get("artifact_count"), int):
        return int(summary["artifact_count"])
    artifacts = payload.get("artifacts")
    return len(artifacts) if isinstance(artifacts, list) else 0


def read_artifact_output_head(path: Path | str) -> dict[str, object]:
    """Top-level members of a per-kind artifacts output except ``artifacts``.

    The (possibly multi-GB legacy) ``artifacts`` array is skipped without
    being materialized.
    """
    head: dict[str, object] = {}
    with open_json(Path(path)) as root:
        for key, node in root.members():
            if key == "artifacts":
                continue
            head[key] = node.materialize()
    return head


def iter_artifact_output_rows(
    path: Path | str,
    *,
    expand: bool = True,
    offset: int = 0,
    limit: int | None = None,
) -> Iterator[dict[str, object]]:
    """Stream every row of a per-kind artifacts output file.

    JSONL-backed outputs stream ``records_path``; legacy inline outputs
    stream their ``artifacts`` array. Rows are profile-expanded (read-only)
    unless ``expand`` is False. A JSONL-backed output read to its end raises
    :class:`MissingRecordsError` when rows it recorded are missing.
    """
    path = Path(path).expanduser().resolve()
    if not path.is_file():
        return
    head = read_artifact_output_head(path)
    if head.get("records_path") or head.get("records_file"):
        rows = iter_payload_records(head, payload_path=path, expand=expand, offset=offset, limit=limit)
        yield from _all_records(rows, head, path) if not offset and limit is None else rows  # type: ignore[misc]
        return
    profiles = head.get(PROFILES_PAYLOAD_KEY) if expand else None
    profiles = profiles if isinstance(profiles, Mapping) else None
    native = payload_row_kernels(head) if profiles else None
    emitted = 0
    for index, row in enumerate(iter_array_items(path, "artifacts")):
        if index < offset:
            continue
        if limit is not None and emitted >= limit:
            return
        if not isinstance(row, dict):
            continue
        emitted += 1
        if profiles and row.get(PROFILE_REF_KEY):
            yield expand_profile(row, profiles, copy_templates=False, native=native)
        else:
            yield row


def iter_artifact_output_row_views(
    path: Path | str,
) -> Iterator[tuple[int, dict[str, object], dict[str, object]]]:
    """Yield ``(row_index, full_row, varying_row)`` for a per-kind artifacts output.

    ``full_row`` is profile-expanded (read-only templates); ``varying_row``
    restores codes and per-file context but leaves the per-type constant
    templates out (``profile_ref`` kept) -- the compact form indexes store.
    Inline (non-hoisted) outputs yield the same row twice. Raises
    :class:`MissingRecordsError` like :func:`iter_artifact_output_rows`.
    """
    path = Path(path).expanduser().resolve()
    if not path.is_file():
        return
    head = read_artifact_output_head(path)
    profiles = head.get(PROFILES_PAYLOAD_KEY)
    profiles = profiles if isinstance(profiles, Mapping) else None
    native = payload_row_kernels(head) if profiles else None
    if head.get("records_path") or head.get("records_file"):
        rows: Iterable[object] = _all_records(iter_payload_records(head, payload_path=path, expand=False), head, path)
    else:
        rows = iter_array_items(path, "artifacts")
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            continue
        if profiles and row.get(PROFILE_REF_KEY):
            # Decode codes and restore per-file context once for both views.
            # _merge_profile_level copies the detail dict before applying the
            # type template, so the varying view retains its compact contents.
            varying = expand_profile(row, profiles, copy_templates=False, include_type_templates=False, native=native)
            full = varying.copy()
            ref = full.pop(PROFILE_REF_KEY, None)
            if ref is not None:
                _merge_profile_level(full, profiles[str(ref)], copy_templates=False, native=native)
            yield index, full, varying
        else:
            yield index, row, row
