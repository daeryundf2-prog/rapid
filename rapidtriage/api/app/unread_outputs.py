"""Run outputs the server cannot read any more: missing, outside the run folder, or cut off.

An output lost after the run ended has no parser error and no warning, so without this check the
tree counted its kind as 0 and the problem list was empty. The check stays cheap: a large output is
judged by its first and last bytes and by the lines that name its rows file, not parsed.
"""

from __future__ import annotations

import json
import mmap
import os
import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from functools import lru_cache
from pathlib import Path
from typing import Any

from fastapi import HTTPException

from ...core.artifact_profiles import payload_record_count, read_artifact_output_head
from ...core.jobs import RunJobStore, read_output_json
from ...core.run_summary_file import has_rows, unopened_row_outputs
from .helpers import get_output_path
from .json_rows import Revision, file_revision
from .jsonl_records import iter_artifact_records, jsonl_records_path

MISSING = "파일이 없습니다"
OUTSIDE = "처리 작업 결과 폴더 밖을 가리킵니다"
CUT_OFF = "내용이 잘렸거나 깨졌습니다"
ROWS_MISSING = "행 파일이 없습니다"
ROWS_CUT_OFF = "행 파일이 잘렸거나 깨졌습니다"
# WHY: up to this many bytes an output is parsed whole, which also finds damage between its two ends.
PARSED_MAX_BYTES = 1024 * 1024
_EDGE_BYTES = 4096
# WHY: a run writes its outputs with two spaces of indent and a JSON string holds no raw line break, so a line
# that starts like this is a top-level member and never evidence text of a preview row.
_INDENTED = re.compile(rb'\{\r?\n  "')
_ROWS_MEMBER = re.compile(rb'\n  "(records_path|records_file)": ("(?:[^"\\]|\\.)*")')


def _edges(path: Path) -> tuple[bytes, bytes]:
    """The first and last bytes of the file, without surrounding white space."""
    with path.open("rb") as handle:
        head = handle.read(_EDGE_BYTES).lstrip()
        handle.seek(max(0, os.fstat(handle.fileno()).st_size - _EDGE_BYTES))
        return head, handle.read().rstrip()


@lru_cache(maxsize=1024)
def _rows_members(path: Path, _revision: Revision) -> Mapping[str, object]:
    """``records_path`` / ``records_file`` of a large output, found without parsing its rows."""
    with path.open("rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
        if _INDENTED.match(data) is None:
            return read_output_json(path)
        found: dict[str, object] = {}
        position = data.find(b'\n  "records_')
        while position >= 0:
            member = _ROWS_MEMBER.match(data, position)
            if member is not None:
                found[member[1].decode()] = json.loads(member[2])
            position = data.find(b'\n  "records_', position + 1)
        return found


ArtifactSignature = tuple[tuple[str, Path, Revision], ...]


@lru_cache(maxsize=1024)
def _records_reference(path: Path, revision: Revision) -> dict[str, object]:
    if revision[2] <= PARSED_MAX_BYTES:
        head = read_output_json(path)
    else:
        # Large inline arrays are already read by the view. Skip a second JSON pass
        # when neither a rows key nor a Unicode escape spelling one can be present.
        try:
            with path.open("rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
                if data.find(b'"records_') < 0 and data.find(br'\u') < 0:
                    return {}
        except (OSError, ValueError, OverflowError):
            pass  # A file that cannot be mapped may still be readable as a stream.
        head = read_artifact_output_head(path)
    if not isinstance(head, Mapping):
        raise ValueError(CUT_OFF)
    return {key: head[key] for key in ("records_file", "records_path") if key in head}


def artifact_signature(kinds: Iterable[str], output_path: Callable[[str], str | Path]) -> ArtifactSignature:
    """A joined view depends on the output headers and the separate rows they name."""
    signature: list[tuple[str, Path, Revision]] = []
    for kind in kinds:
        try:
            path = Path(output_path(kind))
            revision = file_revision(path.stat())
            signature.append((kind, path, revision))
            records = jsonl_records_path(_records_reference(path, revision), path)
            if records is not None:
                signature.append((kind, records, file_revision(records.stat())))
        except (HTTPException, OSError, ValueError, RecursionError):
            continue
    return tuple(signature)


def _file_problem(path: Path) -> str | None:
    head, tail = _edges(path)
    if not head.startswith(b"{") or not tail.endswith(b"}"):
        return CUT_OFF
    stat = path.stat()
    large = stat.st_size > PARSED_MAX_BYTES
    records = jsonl_records_path(_rows_members(path, file_revision(stat)) if large else read_output_json(path), path)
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
    # WHY: evidence: an output left out of an imported run holds rows nobody saw, so it is unread and not absent.
    left_out = unopened_row_outputs(store.get(run_id).summary or {})
    problems = {name: unread_output(store, run_id, name) for name in sorted({*outputs, *left_out}) if has_rows(name)}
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


def unread_remark(unread: Mapping[str, str]) -> str:
    """What the rows of the kinds in ``unread`` hold is unknown, with the reason of each."""
    return "확인 못 함: " + "; ".join(f"{kind} {reason}" for kind, reason in sorted(unread.items()))


def mark_unread_node(node: dict[str, Any], unread: Mapping[str, str]) -> dict[str, Any]:
    """A tree node joined from several kinds, with the kinds that could not be read.

    Without a row its ``count`` is left out: the console greys out a 0 as "no such evidence".
    """
    if unread:
        node["unreadable_outputs"] = unread_list(unread)
        node["reason"] = unread_remark(unread)
        if not node["count"]:
            del node["count"]
    return node


def unread_output_step(name: str) -> str:
    """The processing step an output belongs to, as the other problem rows name it."""
    return f"artifacts-{name.removeprefix('artifacts_')}" if name.startswith("artifacts_") else name


def unread_output_message(reason: str) -> str:
    return f"산출물을 읽을 수 없어 이 행들은 화면에 나오지 않습니다: {reason}"
