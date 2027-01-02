"""Bounded reader for a run's ``rapidtriage-run-summary.json``.

Every importer reads the summary through :func:`read_run_summary_bytes`: only a
regular file is opened (a FIFO would block the worker, a device such as
``/dev/zero`` would never end) and at most ``RUN_SUMMARY_MAX_BYTES`` are read,
whatever the size reported before the open.
"""

from __future__ import annotations

import json
import logging
import os
import re
import stat
import uuid
from collections.abc import Mapping
from pathlib import Path, PureWindowsPath

from .zip_members import ARCHIVED_SOURCE_SEPARATOR

LOGGER = logging.getLogger(__name__)

RUN_SUMMARY_NAME = "rapidtriage-run-summary.json"
RUN_SUMMARY_MAX_BYTES = 64 * 1024 * 1024
OUTPUTS_LEFT_OUT = "outputs_outside_folder"
ROW_OUTPUTS = ("files", "docs", "timeline", "indicators")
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


NOT_INCLUDED_NAME = "원본 없음"
RECEIVED_KEY = "received_from_another_pc"
PATHS_THERE_KEY = "paths_on_the_other_pc"
RECEIVED_NAME = "rapidtriage-received.json"
"""Stands in the folder of a run that came in a case file from another PC, with the SHA-256 of that file."""
RECEIVED_FILES_NAME = "rapidtriage-received-files.json"
"""Beside it: the SHA-256 of every file of the run in the case file."""
_PLACE = re.compile(r"\s*(?:[A-Za-z]:|[\\/~%]|\.{1,2}(?:[\\/]|$)|file:)", re.IGNORECASE)
_DATABASE_OUTPUTS = frozenset({"case_db", "previous_case_db", "summary"})
_RUN_PLACES = frozenset({"root", "scan_scope_root", "analysis_root", "stage_dir"})
_EVIDENCE_PLACES = frozenset({"source_path", "original_path", "staged_path", "path"})


def confine_received_run(summary: dict[str, object]) -> None:
    """Let a run that came from another PC name no place outside its own folder.

    WHY: evidence: the summary was written by someone else, and the viewer serves files below the evidence folders that a summary names.
    A place that does not exist stands for each of them, and :data:`PATHS_THERE_KEY` keeps which one, only to be shown and compared
    (:func:`path_there`): two images may have one name. What a reader then opens is checked again by :func:`confined_place`, because a
    text can name a place in more ways than one can list."""
    folder = str(summary.get("output_dir") or "")
    nowhere = str(Path(folder) / NOT_INCLUDED_NAME)
    kept = summary.get(PATHS_THERE_KEY)
    there = {str(place): str(recorded) for place, recorded in kept.items()} if isinstance(kept, Mapping) else {}
    places = {recorded: place for place, recorded in there.items()}

    def stand_in(recorded: str) -> str:
        if recorded not in places:
            name, number = PureWindowsPath(recorded).name, 1
            name = "" if name in (".", "..") else name
            place = Path(nowhere) / name
            while str(place) in there:
                number += 1
                place = Path(nowhere) / str(number) / name
            places[recorded], there[str(place)] = str(place), recorded
        return places[recorded]

    def here(recorded: object) -> object:
        """A place of the run: as recorded when it lies below the folder of the run, else a stand-in."""
        if recorded is None or recorded == "" or str(recorded) in there:
            return recorded
        moved = recorded_path_here(summary, str(recorded)).partition(ARCHIVED_SOURCE_SEPARATOR)[0]
        return recorded if isinstance(recorded, str) and _inside(moved, folder) is not None else stand_in(str(recorded))

    def away(recorded: object) -> object:
        """A place of the evidence, which never lies in the folder of the run."""
        return recorded if recorded is None or recorded == "" or str(recorded) in there else stand_in(str(recorded))

    def looked_through(value: object, key: str = "", depth: int = 0) -> object:
        if key in _RUN_PLACES and depth < 2:
            return here(value)
        if key in _EVIDENCE_PLACES and depth < 2:
            return away(value)
        if isinstance(value, Mapping) and depth < 8:
            return {name: looked_through(item, str(name), depth + (key != "source_integrity")) for name, item in value.items()}
        if isinstance(value, list) and depth < 8:
            return [looked_through(item, key, depth) for item in value]
        if isinstance(value, str) and _PLACE.match(value):
            return here(value)
        return None if isinstance(value, (Mapping, list)) else value

    for key, value in summary.items():
        if key in ("source", "sources", "inputs") or key in _RUN_PLACES or isinstance(value, str) and key not in ("output_dir", "recorded_output_dir"):
            summary[key] = looked_through(value, key)
    summary["root"] = summary.get("root") or nowhere
    outputs = summary.get("outputs")
    if isinstance(outputs, Mapping):
        # WHY: evidence: only the databases of the program that stand in the folder of the run were looked at before they came in.
        summary["outputs"] = {
            name: path for name, path in outputs.items()
            if name not in _DATABASE_OUTPUTS or len(own := _inside(str(path), folder) or []) == 1 and own[0].lower().startswith("rapidtriage-")
        }  # fmt: skip
    safety = summary.get("safety")
    if isinstance(safety, Mapping):
        summary["safety"] = {**safety, "known_good_hash_feeds": []}
    summary[RECEIVED_KEY] = True
    summary[PATHS_THERE_KEY] = there


def confined_place(summary: Mapping[str, object], place: Path) -> Path:
    """``place`` (resolved); of a run that came from another PC only when it lies in the folder of the run, else a place that does not exist."""
    if not summary.get(RECEIVED_KEY):
        return place
    own = str(summary.get("output_dir") or "")
    folder = Path(own).resolve()
    return place if own and place.is_relative_to(folder) else folder / NOT_INCLUDED_NAME


def path_there(summary: Mapping[str, object], path: object) -> str:
    """``path`` as the PC that processed the evidence recorded it; only text to show and compare, never a place to open."""
    there = summary.get(PATHS_THERE_KEY)
    return str(there.get(str(path), path) if isinstance(there, Mapping) else path or "")


def received_case_sha256(folder: Path) -> str:
    """The case file that the run in ``folder`` came in; empty for every other run."""
    try:
        with (folder / RECEIVED_NAME).open("rb") as stream:
            found = json.loads(stream.read(4_096))
    except (OSError, ValueError):
        return ""
    return str(found.get("case_file_sha256") or "unknown") if isinstance(found, dict) else "unknown"


def leave_out_outside_outputs(summary: dict[str, object], *, follow_links: bool) -> None:
    """Keep only the outputs that lie in the ``output_dir`` of an imported summary; the others are named in
    :data:`OUTPUTS_LEFT_OUT`. ``follow_links`` reads the folder: also a link in it that leads out is left out,
    and an output whose rows (``.jsonl`` beside it) are such a link.

    WHY: security: an output is read by many routes and by the case DB import; the direct download refused such a file."""
    outputs, folder = summary.get("outputs"), str(summary.get("output_dir") or "")
    if not isinstance(outputs, Mapping) or not folder:
        return
    real = Path(folder).expanduser().resolve() if follow_links else None

    def inside(path: str) -> bool:
        if real is None:
            return _inside(path, folder) is not None
        found = Path(path).expanduser()
        try:
            return all(file.resolve().is_relative_to(real) for file in (found, found.with_suffix(".jsonl")))
        except (OSError, RuntimeError, ValueError):
            return False

    kept = {name: path for name, path in outputs.items() if not path or inside(str(path))}
    if len(kept) < len(outputs):
        left_out = sorted(str(name) for name in outputs.keys() - kept.keys())
        LOGGER.warning("run folder %s: outputs outside the folder are not opened: %s", folder, ", ".join(left_out))
        summary["outputs"], summary[OUTPUTS_LEFT_OUT] = kept, left_out


def has_rows(name: str) -> bool:
    """Whether the output ``name`` holds rows of the evidence, which the console and the case DB show and search."""
    return name.startswith("artifacts_") or name in ROW_OUTPUTS


def unopened_row_outputs(summary: Mapping[str, object]) -> list[str]:
    """The outputs with rows that :func:`leave_out_outside_outputs` left out. WHY: evidence: what they hold is unknown, not absent."""
    names = summary.get(OUTPUTS_LEFT_OUT)
    return [name for name in map(str, names) if has_rows(name)] if isinstance(names, list) else []


def localize_run_outputs(summary: dict[str, object], run_dir: Path) -> None:
    """Point the outputs of a run folder that was copied or moved at the files in ``run_dir`` (resolved).

    The import rule (:func:`confine_imported_output_dir`) applied to a run read by its folder. An output that
    then lies outside ``run_dir`` raises :class:`RunSummaryFileError`; the original run's files are never read
    in its place. Where no folder was moved such an output is left out (:func:`leave_out_outside_outputs`).
    The evidence paths (``root``, ``source``) stay as recorded, but for a run that came from another PC.
    """
    declared = summary.get("output_dir")
    for own in (RECEIVED_KEY, PATHS_THERE_KEY):
        summary.pop(own, None)
    if received_case_sha256(run_dir):
        confine_imported_output_dir(summary, run_dir)
        leave_out_outside_outputs(summary, follow_links=True)
        confine_received_run(summary)
        return
    if not confine_imported_output_dir(summary, run_dir) or not declared:
        leave_out_outside_outputs(summary, follow_links=True)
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
