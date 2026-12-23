"""Bounded reader for a run's ``rapidtriage-run-summary.json``.

Every importer reads the summary through :func:`read_run_summary_bytes`: only a
regular file is opened (a FIFO would block the worker, a device such as
``/dev/zero`` would never end) and at most ``RUN_SUMMARY_MAX_BYTES`` are read,
whatever the size reported before the open.
"""

from __future__ import annotations

import os
import re
import stat
import uuid
from collections.abc import Mapping
from pathlib import Path

from .zip_members import ARCHIVED_SOURCE_SEPARATOR

RUN_SUMMARY_NAME = "rapidtriage-run-summary.json"
RUN_SUMMARY_MAX_BYTES = 64 * 1024 * 1024
_STREAM = re.compile(r"(?<=[^:]{2}):[^:/\\]+$")


def imported_run_id(resolved_summary_path: str) -> str:
    """Stable API job id for a completed run imported at this absolute path."""
    return uuid.uuid5(uuid.NAMESPACE_URL, resolved_summary_path).hex[:12]


def recorded_output_dir(summary: Mapping[str, object]) -> str:
    """The folder the run wrote its outputs to, also when ``summary`` was opened from another place."""
    return str(summary.get("recorded_output_dir") or summary.get("output_dir") or "")


def _inside(path: str, folder: str) -> list[str] | None:
    """The parts of ``path`` below ``folder`` (text only; either path style), ``None`` when it is not below it.

    Only the last part may name a stream (``a.exe:Zone.Identifier``)."""
    prefix = folder.replace("\\", "/").rstrip("/") + "/"
    text = path.replace("\\", "/")
    if len(prefix) < 2 or text[: len(prefix)].casefold() != prefix.casefold():
        return None
    parts = text[len(prefix) :].split("/")
    names = [*parts[:-1], _STREAM.sub("", parts[-1])]
    return None if any(part in {"", ".", ".."} or ":" in part for part in names) else parts


def move_run_outputs(summary: dict[str, object], recorded_dir: str, folder: Path) -> None:
    """Point the outputs ``summary`` recorded below ``recorded_dir`` at the same files below ``folder``.

    Only a file that exists there is taken over; the recorded folder is kept as ``recorded_output_dir``."""
    summary["recorded_output_dir"] = recorded_dir
    outputs = summary.get("outputs")
    if not isinstance(outputs, Mapping):
        return
    moved = dict(outputs)
    for name, recorded in outputs.items():
        parts = _inside(str(recorded), recorded_dir) if recorded else None
        if parts and (target := folder.joinpath(*parts)).is_file():
            moved[name] = str(target)
    summary["outputs"] = moved


def recorded_path_here(summary: Mapping[str, object], recorded: str) -> str:
    """``recorded`` below the folder the run is in now, when the run wrote it below its folder at another place.

    Any other path is returned as it is, also one that already names the folder the run is in now."""
    recorded_dir, folder = str(summary.get("recorded_output_dir") or ""), str(summary.get("output_dir") or "")
    container, separator, member = recorded.partition(ARCHIVED_SOURCE_SEPARATOR)
    if not recorded_dir or not folder or _inside(container, folder) is not None:
        return recorded
    parts = _inside(container, recorded_dir)
    return f"{Path(folder).joinpath(*parts)}{separator}{member}" if parts else recorded


def recorded_outputs(summary: Mapping[str, object]) -> dict[str, str]:
    """The run's output files by the paths the run itself recorded: they stay the same when its folder is moved."""
    outputs = summary.get("outputs")
    if not isinstance(outputs, Mapping):
        return {}
    recorded_dir = str(summary.get("recorded_output_dir") or "")
    folder = str(summary.get("output_dir") or "")
    separator = "\\" if "\\" in recorded_dir else "/"
    named = {}
    for name, value in outputs.items():
        parts = _inside(str(value), folder) if recorded_dir and value else None
        named[str(name)] = separator.join([recorded_dir.rstrip("/\\"), *parts]) if parts else str(value or "")
    return named


class RunSummaryFileError(ValueError):
    """The summary is not a regular file or is larger than the cap."""


def read_run_summary_bytes(path: Path, *, max_bytes: int | None = None) -> bytes:
    """The bytes of the regular file at ``path`` (followed through links), at most ``max_bytes``.

    Raises :class:`FileNotFoundError` when missing and :class:`RunSummaryFileError`
    when it is not a regular file or holds more than ``max_bytes`` bytes.
    """
    limit = RUN_SUMMARY_MAX_BYTES if max_bytes is None else max_bytes
    if not stat.S_ISREG(os.stat(path).st_mode):
        raise RunSummaryFileError(f"run summary is not a regular file: {path}")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as handle:
        # The file opened may differ from the one checked (replaced in between).
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise RunSummaryFileError(f"run summary is not a regular file: {path}")
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise RunSummaryFileError(f"run summary is larger than {limit} bytes: {path}")
    return data
