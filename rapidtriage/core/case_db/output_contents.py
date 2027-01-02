"""What the run output files an import reads hold, as one short mark per file.

An import receipt records these marks. The files of one output folder keep their names when the folder is processed
again, so a path alone does not say that the case DB still holds the rows of a file.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import BinaryIO

from ..audit import compute_sha256
from ..emptied_results import mark_before, sha256_before
from ..report_run_record import RUN_AUDIT_NAME
from ..run_summary_file import RUN_SUMMARY_NAME, has_rows, read_run_summary_bytes

WHOLE_BYTES = 1 << 20
"""Outputs with a larger file carry :data:`_WHOLE` in their mark: earlier versions marked those from parts of the file."""
_WHOLE = "whole"
_FileState = tuple[str, int, int, int, int, int]
_DIGESTS: dict[str, tuple[_FileState, str]] = {}
_DIGESTS_MAX = 4096
_DIGESTING = threading.Lock()
# WHY: evidence: FAT keeps file times to 2 seconds, so a file written again within them can look unchanged.
_SETTLED_NS = 3_000_000_000
_PROVED: dict[tuple[str, str, str, str], bool] = {}
_PROVED_MAX = 256
_PROVING = threading.Lock()


def row_files(outputs: Mapping[str, object]) -> dict[str, tuple[Path, ...]]:
    """The files each row output consists of: the file it names, and the row file beside it."""
    found = {}
    for name, value in outputs.items():
        if value and has_rows(str(name)):
            path = Path(str(value)).expanduser()
            rows = path.with_suffix(".jsonl")
            found[str(name)] = (path, rows) if rows != path and rows.is_file() else (path,)
    return found


def output_contents(outputs: Mapping[str, object]) -> dict[str, str]:
    """``{output name: mark of its content}``: the sizes and a SHA-256 over all bytes of the files."""
    return {name: mark_before(paths[0], content_mark(paths)) for name, paths in row_files(outputs).items()}


def output_mark(path: str) -> str:
    """The mark of one row output."""
    return output_contents({"files": path})["files"]


def same_contents(imported: Mapping[str, str], present: Mapping[str, str]) -> bool:
    """Whether an import with these marks read every row output that is there now."""
    # WHY: evidence: a file that is gone shows no rows, so it cannot name a wrong one.
    return all(imported.get(name) == mark for name, mark in present.items() if not mark.startswith("missing-"))


def outputs_id(contents: Mapping[str, str]) -> str:
    """One mark for all row outputs of a run."""
    return hashlib.sha256(json.dumps(dict(contents), sort_keys=True).encode()).hexdigest()[:32]


def marks_whole_files(contents: Mapping[str, str]) -> bool:
    """Whether every mark covers all bytes. Earlier versions read only parts of a file above :data:`WHOLE_BYTES`."""
    return all(mark.split("-")[1] == _WHOLE or all(size == "missing" or int(size) <= WHOLE_BYTES for size in mark.split("-")[0].split("+")) for mark in contents.values())


def content_mark(paths: tuple[Path, ...]) -> str:
    """The mark of what these files hold on the disk now."""
    digest = hashlib.sha256()
    sizes = []
    large = False
    for path in paths:
        try:
            with path.open("rb") as handle:
                size = os.fstat(handle.fileno()).st_size
                if size <= WHOLE_BYTES:
                    digest.update(handle.read())
                else:
                    digest.update(_whole_sha256(path, handle).encode())
                    large = True
                sizes.append(str(size))
        except OSError:
            sizes.append("missing")
    return f"{'+'.join(sizes)}-{f'{_WHOLE}-' if large else ''}{digest.hexdigest()[:32]}"


def _whole_sha256(path: Path, handle: BinaryIO) -> str:
    """The SHA-256 of an open file, read once per state of the file: a verdict asks for it with every key press."""
    with _DIGESTING:
        state = _file_state(path, handle)
        known = _DIGESTS.pop(state[0], None)
        if known is None or known[0] != state:
            known = (state, hashlib.file_digest(handle, "sha256").hexdigest())
            if _file_state(path, handle) != state or time.time_ns() - max(state[2:4]) < _SETTLED_NS:
                return known[1]
        _DIGESTS[state[0]] = known
        while len(_DIGESTS) > _DIGESTS_MAX:
            _DIGESTS.pop(next(iter(_DIGESTS)))
        return known[1]


def _file_state(path: Path, handle: BinaryIO) -> _FileState:
    found = os.fstat(handle.fileno())
    # WHY: provenance: the change time tells a rewrite with an old file time apart. Python 3.11 on Windows gives the creation time in its place.
    return str(path), found.st_size, found.st_mtime_ns, found.st_ctime_ns, found.st_ino, found.st_dev


def import_proved_by_run(
    output_dir: Path, outputs: Mapping[str, object], present: Mapping[str, str], case_id: str, receipt: Mapping[str, object], imported_at: str
) -> bool:
    """:func:`built_from_present_outputs` for the run in ``output_dir``, answered once per state of its outputs."""
    key = (str(output_dir), outputs_id(present), case_id, imported_at)
    with _PROVING:
        if key not in _PROVED:
            try:
                summary = json.loads(read_run_summary_bytes(output_dir / RUN_SUMMARY_NAME))
            except (OSError, ValueError):
                summary = {}
            case_db = summary.get("case_db") if isinstance(summary, dict) else None
            _PROVED[key] = built_from_present_outputs({"case_db": case_db, "outputs": outputs, "output_dir": str(output_dir)}, case_id, receipt, imported_at)
            while len(_PROVED) > _PROVED_MAX:
                _PROVED.pop(next(iter(_PROVED)))
        return _PROVED[key]


def built_from_present_outputs(summary: Mapping[str, object], case_id: str, receipt: Mapping[str, object], imported_at: str) -> bool:
    """Whether an import without content marks read the outputs the run has now.

    WHY: provenance: the run summary names the case DB its last step built and when, and the audit file of the run lists
    the SHA-256 of every output. Without both, or with another digest, nothing says which rows the import read."""
    built = summary.get("case_db")
    outputs = summary.get("outputs")
    if not isinstance(built, Mapping) or not isinstance(outputs, Mapping):
        return False
    if built.get("status") != "completed" or built.get("case_id") != case_id or not _same_counts(built, receipt):
        return False
    if not built.get("reused") and not _during(built, imported_at):
        return False
    try:
        audit = json.loads((Path(str(summary.get("output_dir") or "")) / RUN_AUDIT_NAME).read_bytes())
        listed = {Path(str(row["path"]).replace("\\", "/")).name: row["sha256"] for row in audit["integrity"]["generated_outputs"]}
        files = [path for paths in row_files(outputs).values() for path in paths]
        return bool(files) and all(listed.get(path.name) == sha256_before(path, compute_sha256(path)) for path in files)
    except (OSError, ValueError, KeyError, TypeError):
        return False


def _same_counts(built: Mapping[str, object], receipt: Mapping[str, object]) -> bool:
    here, there = built.get("counts"), receipt.get("counts")
    if not isinstance(here, Mapping) or not isinstance(there, Mapping):
        return False
    return all(here[name] == there[name] for name in here.keys() & there.keys())


def _during(built: Mapping[str, object], imported_at: str) -> bool:
    try:
        started, at, completed = (datetime.fromisoformat(str(value)) for value in (built["started_at"], imported_at, built["completed_at"]))
        return started <= at <= completed
    except (KeyError, ValueError, TypeError):
        return False
