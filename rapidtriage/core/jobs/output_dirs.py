"""Run output folders and the confinement of imported runs."""

from __future__ import annotations

import os
import uuid
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING

from ..run_summary_file import RUN_SUMMARY_NAME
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


def default_run_output_dir(root: Path, mode: str, *, run_id: str | None = None, read_only: bool = False) -> Path:
    """Default run output folder.

    An image file gets a sibling folder; a source folder gets a nested one,
    except for a read-only run, whose output must not touch the source tree:
    it goes next to the folder (``<folder>-rapidtriage-run-<mode>``).
    """
    suffix = f"rapidtriage-run-{mode.lower()}"
    if run_id:
        suffix = f"{suffix}-{run_id}"
    if root.is_file():
        return root.parent / f"{root.stem}-{suffix}"
    if read_only:
        return root.parent / f"{root.name}-{suffix}"
    return root / suffix


def resolve_run_summary_path(output_dir_or_summary: Path) -> Path:
    candidate = output_dir_or_summary.expanduser().resolve()
    if candidate.is_dir():
        candidate = candidate / RUN_SUMMARY_NAME
    if not candidate.is_file():
        raise FileNotFoundError(str(candidate))
    return candidate


def imported_summary_sha256(job: RunJob) -> str | None:
    """SHA-256 of the summary bytes the run's latest import read (``None``: imported before digests were recorded)."""
    for entry in reversed(job.transition_log):
        if entry.get("event_type") in {"job-imported", "job-reimported"}:
            details = entry.get("details")
            digest = details.get("summary_sha256") if isinstance(details, Mapping) else None
            return str(digest) if digest else None
    return None


def imported_summary_path(job: RunJob) -> Path | None:
    """Resolved summary file the run's latest import read (``None``: no import recorded its path)."""
    for entry in reversed(job.transition_log):
        if entry.get("event_type") in {"job-imported", "job-reimported"}:
            details = entry.get("details")
            path = details.get("summary_path") if isinstance(details, Mapping) else None
            return Path(str(path)) if path else None
    return None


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
