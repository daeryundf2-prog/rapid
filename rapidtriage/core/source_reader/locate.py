"""Run summary lookup and source path or archive-entry resolution."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path, PurePosixPath

from ..moved_run import opened_place
from ..search import SearchError, load_run_summary
from ..source_paths import resolve_source_path_in_roots
from ..zip_members import ARCHIVED_SOURCE_SEPARATOR, SourceReadError


def load_summary_or_raise(run_summary: Mapping[str, object] | Path) -> Mapping[str, object]:
    try:
        return load_run_summary(run_summary)
    except SearchError as exc:
        raise SourceReadError(str(exc)) from exc


def summary_source(summary: Mapping[str, object]) -> Mapping[str, object]:
    source = summary.get("source")
    if not isinstance(source, Mapping):
        raise SourceReadError("run summary does not include source.analysis_root")
    return source


def source_analysis_root(summary: Mapping[str, object]) -> Path:
    source = summary_source(summary)
    raw = source.get("analysis_root") or source.get("root")
    if not isinstance(raw, str) or not raw:
        raise SourceReadError("run source does not include analysis_root")
    root = opened_place(summary, raw)
    if not root.is_dir():
        raise SourceReadError(f"run analysis root does not exist: {root}")
    return root


def resolve_source_read_path(raw_path: str, *, analysis_root: Path) -> Path:
    if not raw_path.strip():
        raise SourceReadError("--path is required")
    return resolve_source_path_in_roots(raw_path, [analysis_root])


def parse_archived_source_request(raw_path: str) -> dict[str, str] | None:
    text = str(raw_path or "")
    if ARCHIVED_SOURCE_SEPARATOR not in text:
        return None
    archive_path, entry_name = text.split(ARCHIVED_SOURCE_SEPARATOR, 1)
    archive_path = archive_path.strip()
    # WHY: stripping a ZIP member's spaces can point the preview at a different file.
    entry_name = entry_name.replace("\\", "/")
    if not archive_path or not entry_name.strip():
        raise SourceReadError("archived source path must be formatted as archive.zip::entry/path.json")
    # ZIP names are POSIX paths whatever the host: "/etc/x" is absolute on Windows too.
    checked_name = PurePosixPath(entry_name.strip())
    if checked_name.is_absolute() or ".." in checked_name.parts:
        raise SourceReadError("archive entry path must be relative and must not contain parent traversal")
    if Path(archive_path).suffix.lower() != ".zip":
        raise SourceReadError("archived source-read currently supports .zip containers only")
    return {"archive_path": archive_path, "entry_name": entry_name}
