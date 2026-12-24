"""Run outputs the server cannot read any more: missing, outside the run folder, or cut off.

An output lost after the run ended has no parser error and no warning, so without this check the
tree counted its kind as 0 and the problem list was empty. The check stays cheap: a large output is
judged by its first and last bytes, not parsed.
"""

from __future__ import annotations

import os
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from fastapi import HTTPException

from ...core.artifact_profiles import payload_record_count
from ...core.jobs import RunJobStore, read_output_json
from .helpers import get_output_path
from .jsonl_records import iter_artifact_records, jsonl_records_path

ROW_OUTPUTS = ("files", "docs", "timeline", "indicators")
MISSING = "파일이 없습니다"
OUTSIDE = "처리 작업 결과 폴더 밖을 가리킵니다"
CUT_OFF = "내용이 잘렸거나 깨졌습니다"
ROWS_MISSING = "행 파일이 없습니다"
ROWS_CUT_OFF = "행 파일이 잘렸거나 깨졌습니다"
# WHY: an output whose rows lie in a JSONL file stays below this many bytes, so parsing it to find that file is cheap.
PARSED_MAX_BYTES = 1024 * 1024
_EDGE_BYTES = 4096


def _edges(path: Path) -> tuple[bytes, bytes]:
    """The first and last bytes of the file, without surrounding white space."""
    with path.open("rb") as handle:
        head = handle.read(_EDGE_BYTES).lstrip()
        handle.seek(max(0, os.fstat(handle.fileno()).st_size - _EDGE_BYTES))
        return head, handle.read().rstrip()


def _file_problem(path: Path) -> str | None:
    head, tail = _edges(path)
    if not head.startswith(b"{") or not tail.endswith(b"}"):
        return CUT_OFF
    if path.stat().st_size > PARSED_MAX_BYTES:
        return None
    records = jsonl_records_path(read_output_json(path), path)
    if records is None:
        return None
    if not records.is_file():
        return ROWS_MISSING
    rows_tail = _edges(records)[1]
    return ROWS_CUT_OFF if rows_tail and not rows_tail.endswith(b"}") else None


def unread_output(store: RunJobStore, run_id: str, name: str) -> str | None:
    """Why the recorded output ``name`` cannot be read (Korean), or ``None``."""
    try:
        return _file_problem(get_output_path(store, run_id, name))
    except HTTPException as exc:
        return {403: OUTSIDE, 404: MISSING}.get(exc.status_code, str(exc.detail))
    except OSError as exc:
        return f"파일을 읽을 수 없습니다({type(exc).__name__})"
    except ValueError:
        return CUT_OFF


def unread_outputs(store: RunJobStore, run_id: str, outputs: Mapping[str, object]) -> dict[str, str]:
    """``{output name: reason}`` of the recorded outputs with console rows that cannot be read."""
    problems = {
        name: unread_output(store, run_id, name)
        for name in sorted(outputs)
        if name.startswith("artifacts_") or name in ROW_OUTPUTS
    }
    return {name: reason for name, reason in problems.items() if reason is not None}


def recorded_rows(store: RunJobStore, run_id: str, kind: str, unread: dict[str, str]) -> Iterator[dict[str, object]]:
    """The expanded rows of one artifact kind, for a view that joins several kinds.

    A kind the run did not record yields nothing. When recorded rows cannot be read, ``unread[kind]``
    says why: what they held is unknown, not absent.
    """
    name = f"artifacts_{kind}"
    count = 0
    try:
        payload = store.read_output(run_id, name)
        if not isinstance(payload, Mapping):
            raise ValueError(CUT_OFF)
        for _index, row in iter_artifact_records(payload, payload_path=store.output_path(run_id, name)):
            count += 1
            yield row
    except (HTTPException, OSError, ValueError, RecursionError):
        unread[kind] = unread_output(store, run_id, name) or CUT_OFF
        return
    except (KeyError, RuntimeError):
        return
    recorded = payload_record_count(payload)
    if count < recorded:
        unread[kind] = f"기록된 {recorded:,}행 중 {recorded - count:,}행을 읽지 못했습니다"


def unread_list(unread: Mapping[str, str]) -> list[dict[str, str]]:
    """``unreadable_outputs`` of an answer: ``[{kind, reason}]``."""
    return [{"kind": kind, "reason": reason} for kind, reason in sorted(unread.items())]


def mark_unread_node(node: dict[str, Any], unread: Mapping[str, str]) -> dict[str, Any]:
    """A tree node joined from several kinds, with the kinds that could not be read.

    Without a row its ``count`` is left out: the console greys out a 0 as "no such evidence".
    """
    if unread:
        node["unreadable_outputs"] = unread_list(unread)
        node["reason"] = "확인 못 함: " + "; ".join(f"{kind} {reason}" for kind, reason in sorted(unread.items()))
        if not node["count"]:
            del node["count"]
    return node


def unread_output_step(name: str) -> str:
    """The processing step an output belongs to, as the other problem rows name it."""
    return f"artifacts-{name.removeprefix('artifacts_')}" if name.startswith("artifacts_") else name


def unread_output_message(reason: str) -> str:
    return f"산출물을 읽을 수 없어 이 행들은 화면에 나오지 않습니다: {reason}"
