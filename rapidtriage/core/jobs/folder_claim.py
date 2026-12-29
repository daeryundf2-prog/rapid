"""Which row outputs of a finished run a later run in the same folder replaced before it stopped.

The later run writes under the same file names, so ``docs:/candidates/0`` of the finished run would name a row of another
one. What the files were is noted when the later run starts (``RunJob.folder_claim``) and compared at every read.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from ..case_db.output_contents import row_files
from ..run.plan import parse_utc


def folder_claim(outputs: object, started_at: str) -> dict[str, object]:
    """The size and time of every row output when a later run starts in the folder."""
    states: dict[str, object] = {}
    for name, files in row_files(outputs if isinstance(outputs, Mapping) else {}).items():
        try:
            states[name] = _states(files)
        except OSError:
            continue
    return {"started_at": started_at, "outputs": states}


def replaced_output(claim: Mapping[str, object] | None, outputs: Mapping[str, object], name: str) -> bool:
    """Whether the later run of ``claim`` wrote the row output ``name``.

    An output without a noted state (a run list of an earlier version) is judged by its time: written after that run began."""
    files = row_files({name: outputs[name]}).get(name)
    if not claim or not files:
        return False
    try:
        now = _states(files)
    except OSError:
        # WHY: a file that is gone shows no evidence row; the reader reports it.
        return False
    noted = claim.get("outputs")
    before = noted.get(name) if isinstance(noted, Mapping) else None
    if before is not None:
        return now != before
    started = parse_utc(claim.get("started_at"))
    return started is not None and any(modified / 1e9 > started.timestamp() for _size, modified in now)


def _states(files: tuple[Path, ...]) -> list[list[int]]:
    return [[found.st_size, found.st_mtime_ns] for found in (path.stat() for path in files)]
