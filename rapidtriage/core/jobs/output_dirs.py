"""Run output folders and the confinement of imported runs."""

from __future__ import annotations

import hashlib
import os
import re
import uuid
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING

from ..doctor import default_app_data_dir
from ..local_paths import one_spelling, path_within
from ..run.output_claim import holds_results_of, same_path
from ..run_summary_file import RUN_SUMMARY_NAME
from .statuses import UNCONFINED_IMPORT_MESSAGE

if TYPE_CHECKING:
    from .records import RunJob


def job_uses_output_dir(job: RunJob, folder: Path, target: os.stat_result | None) -> bool:
    """Compare a resolved target with a job's folder, including aliases and not-yet-created folders."""
    # One stat follows aliases without resolving every path component under the queue lock.
    raw = (job.summary or {}).get("output_dir") or job.request.output_dir
    if target is not None and target.st_ino and isinstance(raw, str) and raw:
        try:
            return os.path.samestat(target, os.stat(os.path.expanduser(raw)))
        except FileNotFoundError:
            # realpath can resolve missing/../output even when stat of the raw path fails.
            if ".." not in raw:
                return False
        except ValueError:
            return False
        except OSError:
            pass
    path = job.output_dir()
    if path is None:
        return False
    if target is None:
        return os.path.normcase(path) == os.path.normcase(folder)
    return same_path(path, folder)


def fresh_retry_output_dir(previous: RunJob) -> str | None:
    """Output directory of a fresh retry: ``None`` (the new run's default folder) or a sibling of an explicit one."""
    if not previous.request.output_dir:
        return None
    base = one_spelling(Path(previous.request.output_dir).expanduser())
    name = base.name
    marker = name.rfind("-retry-")
    if marker > 0:
        name = name[:marker]
    return str(base.with_name(f"{name}-retry-{uuid.uuid4().hex[:8]}"))


def user_documents_dir() -> Path:
    # WHY: the results hold copies of the evidence files. Windows can move Documents into OneDrive, which would
    # upload them, so the folder in the user profile is used and not the one Windows names.
    return Path.home() / "Documents"


def default_output_parent(root: Path) -> Path:
    """Folder that holds the default output folders: the user's documents, never where the evidence ``root`` lies.

    When the evidence lies in the documents folder or above it, the app data is used. A live system drive holds
    that too; the start check then asks for another drive.
    """
    parents = (user_documents_dir() / "RapidTriage", default_app_data_dir() / "runs")
    return next((parent for parent in parents if not path_within(str(parent), str(root.parent))), parents[-1])


def _run_folder_name(root: Path, mode: str | None, run_id: str | None) -> str:
    suffix = "-".join(part for part in ("rapidtriage-run", (mode or "").lower(), run_id) if part)
    label = root.stem if root.is_file() else root.name or re.sub(r"\W+", "-", root.anchor).strip("-") or "root"
    return f"{label}-{suffix}"


def default_run_output_dir(root: Path, mode: str | None, *, run_id: str | None = None) -> Path:
    """Default run output folder ``<source>-rapidtriage-run-<mode>-<run id>`` in :func:`default_output_parent`.

    Without a run id (the command line, whose ``--resume`` has to find the folder again) a digest of the source path
    takes its place: the folders of all sources are side by side, and two images are often both called ``image.E01``."""
    # WHY: one evidence source has one folder however it is spelled (short name, relative path, letter case, prefix).
    root = one_spelling(root)
    source_id = hashlib.sha256(os.path.normcase(root).encode("utf-8", "surrogatepass")).hexdigest()[:8]
    return default_output_parent(root) / _run_folder_name(root, mode, run_id or source_id)


def _earlier_output_dirs(root: Path, mode: str, run_id: str | None) -> tuple[Path, Path]:
    """The default folders of earlier versions: inside the source folder, then beside it."""
    nested = root / "-".join(part for part in ("rapidtriage-run", mode.lower(), run_id) if part)
    parent = root.parent if root.parent != root else default_app_data_dir() / "runs"
    return nested, parent / _run_folder_name(root, mode, run_id)


def unrecorded_run_output_dir(root: Path, mode: str, run_id: str) -> Path:
    """Where a run whose record names no output folder wrote: an earlier version started it."""
    nested, beside = _earlier_output_dirs(root, mode, run_id)
    return nested if nested.is_dir() else beside


def earlier_results_dir(root: Path, mode: str) -> Path | None:
    """The folder where the command line of an earlier version left results of ``root`` without ``--output-dir``."""
    folders = reversed(_earlier_output_dirs(one_spelling(root), mode, None))
    return next((folder for folder in folders if holds_results_of(root, folder)), None)


def resolve_run_summary_path(output_dir_or_summary: Path) -> Path:
    candidate = one_spelling(output_dir_or_summary.expanduser())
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
    return one_spelling(Path(output_dir).expanduser())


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
