"""Run summary lookup and source path or archive-entry resolution."""

from __future__ import annotations

import datetime as dt
import zipfile
from collections.abc import Mapping
from pathlib import Path, PurePosixPath

from ..search import SearchError, load_run_summary
from ..source_paths import resolve_source_path_in_roots
from .constants import (
    AMBIGUOUS_ENTRY_MESSAGE,
    ARCHIVED_SOURCE_SEPARATOR,
    SourceReadError,
)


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


def source_analysis_root(source: Mapping[str, object]) -> Path:
    raw = source.get("analysis_root") or source.get("root")
    if not isinstance(raw, str) or not raw:
        raise SourceReadError("run source does not include analysis_root")
    root = Path(raw).expanduser().resolve()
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


def find_zip_entry(
    archive: zipfile.ZipFile, entry_name: str, *, exact_only: bool = False
) -> tuple[int, zipfile.ZipInfo]:
    # WHY: getinfo(name) selects the last duplicate, but a name-only locator cannot say
    # which row was reviewed. Bind the index and bytes to one central-directory record.
    infos = archive.infolist()
    matches = ((i, info) for i, info in enumerate(infos) if info.filename == entry_name)
    match = next(matches, None)
    if match is None and not exact_only:
        lower = entry_name.lower()
        matches = ((i, info) for i, info in enumerate(infos) if info.filename.lower() == lower)
        match = next(matches, None)
    if match is None:
        raise KeyError(entry_name)
    if next(matches, None) is not None:
        raise SourceReadError(AMBIGUOUS_ENTRY_MESSAGE)
    return match


def zip_info_modified_at(info: zipfile.ZipInfo) -> str:
    """The writer's local wall clock without an offset: a ZIP DOS time names no zone (APPNOTE 4.4.6)."""
    try:
        return dt.datetime(*info.date_time).isoformat()
    except (TypeError, ValueError):
        return ""
