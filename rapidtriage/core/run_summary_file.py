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
from pathlib import Path, PurePosixPath, PureWindowsPath

RUN_SUMMARY_NAME = "rapidtriage-run-summary.json"
RUN_SUMMARY_MAX_BYTES = 64 * 1024 * 1024


def imported_run_id(resolved_summary_path: str) -> str:
    """Stable API job id for a completed run imported at this absolute path."""
    return uuid.uuid5(uuid.NAMESPACE_URL, resolved_summary_path).hex[:12]


def confine_imported_output_dir(summary: dict[str, object], import_dir: Path) -> bool:
    """Pin an imported summary's ``output_dir`` to ``import_dir`` (resolved); ``True`` when it was replaced.

    A declared folder that resolves to ``import_dir`` is kept as written. Every reader that
    serves run outputs confines them to :func:`run_output_dir`, so after this no imported
    output resolves outside the folder the summary was imported from.
    """
    declared = summary.get("output_dir")
    if isinstance(declared, str) and declared:
        try:
            if Path(declared).expanduser().resolve() == import_dir:
                return False
        except (OSError, RuntimeError):
            pass
    summary["output_dir"] = str(import_dir)
    return True


def _rebased_output(recorded: object, declared: str, run_dir: Path) -> Path | None:
    """The file below ``run_dir`` that ``recorded`` was below ``declared``; ``None`` when it was not below it."""
    if not isinstance(recorded, str) or not recorded:
        return None
    # WHY: a run made on Windows can be read on Linux and the reverse; the recorded text decides its path format.
    flavour = PureWindowsPath if "\\" in declared or re.match(r"[A-Za-z]:", declared) else PurePosixPath
    try:
        return run_dir.joinpath(*flavour(recorded).relative_to(flavour(declared)).parts)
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
    relocated = dict(outputs)
    for name, recorded in outputs.items():
        if declared and Path(str(recorded)).is_relative_to(import_dir):
            continue
        path = _rebased_output(recorded, folder, import_dir)
        if path is not None:
            relocated[name] = str(path)
    summary["outputs"] = relocated
    return replaced


def localize_run_outputs(summary: dict[str, object], run_dir: Path) -> None:
    """Point the outputs of a run folder that was copied or moved at the files in ``run_dir`` (resolved).

    The import rule for ``output_dir`` applied to a run read by its folder: an output recorded below the
    recorded ``output_dir`` is the same relative file below ``run_dir``. An output that then lies outside
    ``run_dir`` raises :class:`RunSummaryFileError`; the original run's files are never read in its place.
    The evidence paths (``root``, ``source``) stay as recorded.
    """
    declared = summary.get("output_dir")
    outputs = summary.get("outputs")
    if not isinstance(declared, str) or not declared or not isinstance(outputs, dict):
        return
    if not confine_imported_output_dir(summary, run_dir):
        return
    localized = dict(outputs)
    for name, recorded in outputs.items():
        if not isinstance(recorded, str) or not recorded:
            continue
        path = _rebased_output(recorded, declared, run_dir) or Path(recorded)
        if not path.expanduser().resolve().is_relative_to(run_dir):
            raise RunSummaryFileError(f"run output {name} is outside the run folder {run_dir}: {recorded}")
        localized[name] = str(path)
    summary["outputs"] = localized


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
