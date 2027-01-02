"""Reading a completed run's summary and output rows."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

from .. import run_summary_file
from ..artifact_profiles import (
    PROFILE_REF_KEY,
    PROFILES_PAYLOAD_KEY,
    expand_profile,
    payload_record_count,
    payload_row_kernels,
    read_artifact_output_head,
    resolve_records_path,
)
from ..docs.redaction import mask_shown_value
from ..evidence_text import is_invalid_unicode
from ..json_stream import JsonStreamError, iter_array_items
from ..search_budget import SourceScan


class SearchError(ValueError):
    """Raised when unified search cannot load a completed run."""


RUN_SUMMARY_MAX_BYTES = run_summary_file.RUN_SUMMARY_MAX_BYTES


def load_run_summary(run_summary: Mapping[str, object] | Path) -> Mapping[str, object]:
    """The run summary mapping, or the ``rapidtriage-run-summary.json`` at/in ``run_summary``.

    Only a regular file up to ``RUN_SUMMARY_MAX_BYTES`` is read
    (:func:`~rapidtriage.core.run_summary_file.read_run_summary_bytes`): a device or
    FIFO (``/dev/zero``) would otherwise exhaust memory or block the worker.
    """
    if isinstance(run_summary, Mapping):
        return run_summary
    path = Path(run_summary).expanduser().resolve()
    if path.is_dir():
        path = path / run_summary_file.RUN_SUMMARY_NAME
    try:
        data = run_summary_file.read_run_summary_bytes(path, max_bytes=RUN_SUMMARY_MAX_BYTES)
        summary = json.loads(data.decode("utf-8"))
        if isinstance(summary, dict):
            run_summary_file.localize_run_outputs(summary, path.parent)
        return summary
    except FileNotFoundError as exc:
        raise SearchError(f"run summary not found: {path}") from exc
    except run_summary_file.RunSummaryFileError as exc:
        raise SearchError(str(exc)) from exc
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise SearchError(f"invalid run summary JSON: {path}") from exc


def iter_output_array(outputs: Mapping[str, object], name: str, member: str, *, scan: SourceScan | None = None):
    """Stream items of a top-level array member of a run output file.

    Run outputs such as files.json or timeline.json can hold hundreds of
    thousands of rows; iterating them keeps peak RSS bounded to one row
    instead of materializing the whole payload. Nothing is raised for a
    missing or damaged file: the rows before the damage come, and ``scan``
    notes the file as unread.
    """
    raw_path = outputs.get(name)
    if raw_path:
        yield from iter_path_array(Path(str(raw_path)), member, scan=scan)


def _artifact_lines(path: Path, unreadable: Callable[[], None]) -> Iterator[dict[str, object] | None]:
    """Only object lines take a record number, even when their JSON or UTF-8 is damaged."""
    # Keep decoding errors local to one line while accepting CR, LF and CRLF.
    with path.open(encoding="utf-8", errors="surrogateescape") as handle:
        for line in handle:
            stripped = line.strip(" \t\r\n\v\f")
            if not stripped.startswith("{"):
                if stripped:
                    unreadable()
                continue
            try:
                yield None if is_invalid_unicode(stripped) else json.loads(stripped)
            except ValueError:
                yield None


def iter_artifact_rows_safe(path: Path, *, scan: SourceScan | None = None):
    """Keep the index reader's record numbers, including gaps left by unread rows."""
    def unreadable() -> None:
        if scan is not None:
            scan.unreadable(path)

    try:
        path = path.expanduser()
        if not path.is_file():
            unreadable()
            return
        head = read_artifact_output_head(path)
        records = resolve_records_path(head, path)
        if records is not None and not records.is_file():
            unreadable()
            return
        profiles = head.get(PROFILES_PAYLOAD_KEY)
        profiles = profiles if isinstance(profiles, Mapping) else None
        native = payload_row_kernels(head) if profiles else None
        rows = _artifact_lines(records, unreadable) if records is not None else iter_array_items(path, "artifacts")
        count = 0
        for count, row in enumerate(rows, start=1):
            if not isinstance(row, dict):
                unreadable()
                row = None
            elif profiles and row.get(PROFILE_REF_KEY):
                row = expand_profile(row, profiles, copy_templates=False, native=native)
            yield count - 1, row
        if count < payload_record_count(head):
            unreadable()
    except (JsonStreamError, OSError, ValueError):
        unreadable()


def iter_path_array(path: Path, member: str, *, scan: SourceScan | None = None):
    """Stream a top-level array member from an explicit JSON path."""
    path = Path(path).expanduser().resolve()
    try:
        yield from iter_array_items(path, member)
    except (JsonStreamError, OSError):
        if scan is not None:
            scan.unreadable(path)


def compact_json_preview(value: Any, *, limit: int = 240) -> str:
    """The start of ``value`` as JSON, its secrets masked before the cut."""
    text = json.dumps(mask_shown_value(value), ensure_ascii=False, sort_keys=True)
    return text[:limit] + ("..." if len(text) > limit else "")
