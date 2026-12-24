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
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath

from .zip_members import ARCHIVED_SOURCE_SEPARATOR

RUN_SUMMARY_NAME = "rapidtriage-run-summary.json"
RUN_SUMMARY_MAX_BYTES = 64 * 1024 * 1024
RECORDED_OUTPUT_DIR_KEY = "recorded_output_dir"
"""The folder a copied or moved run was made in, kept beside its new ``output_dir``: the case DB names it."""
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
    """Point the outputs ``summary`` recorded below ``recorded_dir`` at the same relative files below ``folder``.

    The folder the run wrote to is kept as ``recorded_output_dir``, also when the folder is moved again."""
    summary.setdefault("recorded_output_dir", recorded_dir)
    outputs = summary.get("outputs")
    if not isinstance(outputs, Mapping):
        return
    moved = dict(outputs)
    for name, recorded in outputs.items():
        parts = _inside(str(recorded), recorded_dir) if recorded else None
        if parts:
            moved[name] = str(folder.joinpath(*parts))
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


def confine_imported_output_dir(summary: dict[str, object], import_dir: Path, *, declared_dir: str | None = None) -> bool:
    """Pin an imported summary's ``output_dir`` to ``import_dir`` (resolved); ``True`` when it was replaced.

    The output files of a moved folder are then the ones at the same place in ``import_dir``.
    ``declared_dir`` names the recorded folder of a summary saved after its ``output_dir`` was replaced.

    A declared folder that resolves to ``import_dir`` is kept as written. Every reader that
    serves run outputs confines them to :func:`run_output_dir`, so after this no imported
    output resolves outside the folder the summary was imported from.
    """
    declared = summary.get("output_dir")
    if isinstance(declared, str) and declared:
        try:
            if Path(declared).expanduser().resolve() == import_dir:
                if declared_dir and "recorded_output_dir" not in summary:
                    move_run_outputs(summary, declared_dir, import_dir)
                return False
        except (OSError, RuntimeError):
            pass
    summary["output_dir"] = str(import_dir)
    if isinstance(declared, str) and declared:
        move_run_outputs(summary, declared, import_dir)
    return True


def recorded_path(text: str) -> PurePath:
    """A path as the computer that recorded it reads it."""
    # WHY: a run made on Windows can be read on Linux and the reverse; the recorded text decides its path format.
    return PureWindowsPath(text) if "\\" in text or re.match(r"[A-Za-z]:", text) else PurePosixPath(text)


def _rebased_output(recorded: object, declared: str, run_dir: Path) -> Path | None:
    """The file below ``run_dir`` that ``recorded`` was below ``declared``; ``None`` when it was not below it."""
    if not isinstance(recorded, str) or not recorded:
        return None
    folder = recorded_path(declared)
    try:
        return run_dir.joinpath(*type(folder)(recorded).relative_to(folder).parts)
    except ValueError:
        return None


def relocate_imported_outputs(summary: dict[str, object], import_dir: Path, *, declared: str | None = None) -> bool:
    """Pin an imported summary to ``import_dir`` (resolved); ``True`` when it declared another folder.

    The rule of :func:`localize_run_outputs` for a copied or moved run folder, without its refusal: an
    output recorded outside the declared folder stays as written, and every reader refuses it by itself.
    ``declared`` names the folder a run list saved before outputs were relocated had replaced already;
    an output that lies in ``import_dir`` then has been relocated and stays.
    """
    folder = declared or summary.get("output_dir")
    replaced = confine_imported_output_dir(summary, import_dir)
    outputs = summary.get("outputs")
    if not (replaced or declared) or not isinstance(folder, str) or not folder or not isinstance(outputs, dict):
        return replaced
    summary.setdefault(RECORDED_OUTPUT_DIR_KEY, folder)
    relocated = dict(outputs)
    for name, recorded in outputs.items():
        if declared and Path(str(recorded)).is_relative_to(import_dir):
            continue
        path = _rebased_output(recorded, folder, import_dir)
        if path is not None:
            relocated[name] = str(path)
    summary["outputs"] = relocated
    return replaced


def outputs_as_recorded(summary: Mapping[str, object]) -> dict[str, object]:
    """The outputs of a copied or moved run as they were written before it was moved."""
    outputs = summary.get("outputs")
    recorded = dict(outputs) if isinstance(outputs, Mapping) else {}
    made_in, output_dir = summary.get(RECORDED_OUTPUT_DIR_KEY), summary.get("output_dir")
    if not isinstance(made_in, str) or not isinstance(output_dir, str):
        return recorded
    for name, path in recorded.items():
        try:
            recorded[name] = str(recorded_path(made_in).joinpath(*Path(str(path)).relative_to(output_dir).parts))
        except ValueError:
            continue
    return recorded


def moved_output(summary: Mapping[str, object], recorded: str) -> Path:
    """Where the output file ``recorded`` of a run lies now."""
    made_in, output_dir = summary.get(RECORDED_OUTPUT_DIR_KEY), summary.get("output_dir")
    moved = _rebased_output(recorded, made_in, Path(output_dir)) if isinstance(made_in, str) and isinstance(output_dir, str) else None
    return moved or Path(recorded)


def localize_run_outputs(summary: dict[str, object], run_dir: Path) -> None:
    """Point the outputs of a run folder that was copied or moved at the files in ``run_dir`` (resolved).

    The import rule (:func:`confine_imported_output_dir`) applied to a run read by its folder. An output that
    then lies outside ``run_dir`` raises :class:`RunSummaryFileError`; the original run's files are never read
    in its place. The evidence paths (``root``, ``source``) stay as recorded.
    """
    declared = summary.get("output_dir")
    if not isinstance(declared, str) or not declared or not confine_imported_output_dir(summary, run_dir):
        return
    outputs = summary.get("outputs")
    for name, path in outputs.items() if isinstance(outputs, Mapping) else ():
        if isinstance(path, str) and path and not Path(path).expanduser().resolve().is_relative_to(run_dir):
            raise RunSummaryFileError(f"run output {name} is outside the run folder {run_dir}: {path}")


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
