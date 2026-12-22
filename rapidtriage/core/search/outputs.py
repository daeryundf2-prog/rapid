"""Reading a completed run's summary and output rows."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .. import run_summary_file
from ..artifact_profiles import iter_artifact_output_rows
from ..json_stream import JsonStreamError, iter_array_items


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
        return json.loads(data.decode("utf-8"))
    except FileNotFoundError as exc:
        raise SearchError(f"run summary not found: {path}") from exc
    except run_summary_file.RunSummaryFileError as exc:
        raise SearchError(str(exc)) from exc
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise SearchError(f"invalid run summary JSON: {path}") from exc


def read_json_output(outputs: Mapping[str, object], name: str) -> Mapping[str, object] | None:
    raw_path = outputs.get(name)
    if not raw_path:
        return None
    return read_json_path(Path(str(raw_path)))


def iter_output_array(
    outputs: Mapping[str, object], name: str, member: str
):
    """Stream items of a top-level array member of a run output file.

    Run outputs such as files.json or timeline.json can hold hundreds of
    thousands of rows; iterating them keeps peak RSS bounded to one row
    instead of materializing the whole payload. Missing files, missing
    members, and malformed JSON yield an empty iterator rather than
    raising so a damaged output degrades to zero matches, consistent
    with ``read_json_output`` returning ``None``.
    """
    raw_path = outputs.get(name)
    if not raw_path:
        return
    path = Path(str(raw_path)).expanduser().resolve()
    if not path.is_file():
        return
    try:
        yield from iter_array_items(path, member)
    except (JsonStreamError, OSError):
        return


def iter_artifact_rows_safe(path: Path):
    """Stream every row of a per-kind artifacts output (JSONL-backed or inline).

    Damaged outputs degrade to zero rows, like ``iter_path_array``.
    """
    try:
        yield from iter_artifact_output_rows(path)
    except (JsonStreamError, OSError, ValueError):
        return


def iter_path_array(path: Path, member: str):
    """Stream a top-level array member from an explicit JSON path."""
    path = Path(path).expanduser().resolve()
    if not path.is_file():
        return
    try:
        yield from iter_array_items(path, member)
    except (JsonStreamError, OSError):
        return


def read_json_path(path: Path) -> Mapping[str, object] | None:
    try:
        payload = json.loads(path.expanduser().resolve().read_text(encoding="utf-8"))
    except (FileNotFoundError, OSError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, Mapping) else None


def compact_json_preview(value: Any, *, limit: int = 240) -> str:
    text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    return text[:limit] + ("..." if len(text) > limit else "")
