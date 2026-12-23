"""Run output folders and the confinement of imported runs."""

from __future__ import annotations

import os
import re
import uuid
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING

from ..doctor import default_app_data_dir
from ..run_summary_file import RUN_SUMMARY_NAME, move_run_outputs
from .statuses import UNCONFINED_IMPORT_MESSAGE

if TYPE_CHECKING:
    from .records import RunJob


def _same_dir(left: Path, right: Path) -> bool:
    return os.path.normcase(str(left)) == os.path.normcase(str(right))


def fresh_retry_output_dir(previous: RunJob) -> str | None:
    """Output directory of a fresh retry: ``None`` (the new run's default folder) or a sibling of an explicit one."""
    if not previous.request.output_dir:
        return None
    base = Path(previous.request.output_dir).expanduser().resolve()
    name = base.name
    marker = name.rfind("-retry-")
    if marker > 0:
        name = name[:marker]
    return str(base.with_name(f"{name}-retry-{uuid.uuid4().hex[:8]}"))


def default_output_parent(root: Path) -> Path:
    """Folder that holds the default output folders of ``root``: beside it, or for a whole drive the app data.

    A live system drive holds the app data too; the start check then asks for another drive.
    """
    return root.parent if root.parent != root else default_app_data_dir() / "runs"


def default_run_output_dir(root: Path, mode: str | None, *, run_id: str | None = None) -> Path:
    """Default run output folder ``<source>-rapidtriage-run-<mode>-<run id>``, never inside the source folder."""
    suffix = "-".join(part for part in ("rapidtriage-run", (mode or "").lower(), run_id) if part)
    label = root.stem if root.is_file() else root.name or re.sub(r"\W+", "-", root.anchor).strip("-") or "root"
    return default_output_parent(root) / f"{label}-{suffix}"


def nested_run_output_dir(root: Path, mode: str, run_id: str) -> Path | None:
    """The output folder an earlier version made inside the source folder for this run, when it exists."""
    nested = root / f"rapidtriage-run-{mode.lower()}-{run_id}"
    return nested if nested.is_dir() else None


def resolve_run_summary_path(output_dir_or_summary: Path) -> Path:
    candidate = output_dir_or_summary.expanduser().resolve()
    if candidate.is_dir():
        candidate = candidate / RUN_SUMMARY_NAME
    if not candidate.is_file():
        raise FileNotFoundError(str(candidate))
    return candidate


def _latest_import_detail(job: RunJob, key: str) -> str | None:
    """``details[key]`` of the run's latest import transition (``None`` when it recorded none)."""
    for entry in reversed(job.transition_log):
        if entry.get("event_type") in {"job-imported", "job-reimported"}:
            details = entry.get("details")
            value = details.get(key) if isinstance(details, Mapping) else None
            return str(value) if value else None
    return None


def imported_summary_sha256(job: RunJob) -> str | None:
    """SHA-256 of the summary bytes the run's latest import read (``None``: imported before digests were recorded)."""
    return _latest_import_detail(job, "summary_sha256")


def imported_summary_path(job: RunJob) -> Path | None:
    """Resolved summary file the run's latest import read (``None``: no import recorded its path)."""
    path = _latest_import_detail(job, "summary_path")
    return Path(path) if path is not None else None


def declared_import_dir(job: RunJob) -> str | None:
    """The folder an imported run's summary declared, when it was imported from another one."""
    return _latest_import_detail(job, "declared_output_dir")


def confine_imported_output_dir(summary: dict[str, object], import_dir: Path, *, declared_dir: str | None = None) -> bool:
    """Pin an imported summary's ``output_dir`` to ``import_dir`` (resolved); ``True`` when it was replaced.

    The output files of a moved folder are then the ones found at the same place in ``import_dir``.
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


def summary_evidence_root(summary: Mapping[str, object]) -> str:
    """Evidence a run summary describes: the image for an image run, else the scanned folder.

    An image run analyses its extraction (``root`` is ``<output>/_e01/fs``) and records the
    image as ``source.source_path`` next to the ``source.stage_dir`` it was extracted into.
    """
    source = summary.get("source")
    if isinstance(source, Mapping) and source.get("stage_dir") and source.get("source_path"):
        return str(source["source_path"])
    return str(summary.get("root") or "")


def run_output_dir(summary: Mapping[str, object]) -> Path:
    output_dir = summary.get("output_dir")
    if not isinstance(output_dir, str) or not output_dir:
        raise RuntimeError("run summary does not include output_dir")
    return Path(output_dir).expanduser().resolve()


def is_unconfined_import(job: RunJob) -> bool:
    """An imported run recorded before imports named their summary file (its output folder is unproven)."""
    return job.origin == "imported" and imported_summary_path(job) is None


def confined_run_output_dir(job: RunJob) -> Path:
    """:func:`run_output_dir` of a finished job whose output files may be served or written.

    An imported run recorded before imports named their summary file keeps the output_dir
    its summary declared; no folder can be shown to be the imported one, so it is refused.
    """
    if is_unconfined_import(job):
        raise PermissionError(UNCONFINED_IMPORT_MESSAGE)
    return run_output_dir(job.summary or {})


def is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False
