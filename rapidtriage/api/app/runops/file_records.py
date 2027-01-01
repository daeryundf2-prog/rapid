"""What a run recorded about the files that exported rows name, with the NTFS times of its newest volume analysis."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Mapping, Sequence
from contextlib import closing
from functools import lru_cache
from pathlib import Path

from fastapi import HTTPException

from ....core.evidence_text import json_text
from ....core.json_stream import JsonStreamError
from ....core.local_paths import lexically_within
from ....core.moved_run import evidence_locator
from ....core.reported_files import FileLookup
from ....core.row_source_files import (
    FileRow,
    file_keys,
    holders,
    listed_files,
    only_one_meant,
    path_key,
)
from ....core.source_file_info import NOT_RECORDED, UNREADABLE, EvidenceFacts
from ....core.submission import case_identity
from ....core.zip_members import ARCHIVED_SOURCE_SEPARATOR
from ..analyses import RunScope
from ..files_ntfs import join_files_page, latest_parsed_ntfs_analysis
from ..helpers import allowed_source_roots, resolve_allowed_source_file
from ..json_rows import LazyRows, large_output_index
from .submission import case_of_run

BATCH = 500
_REMEMBERED = 4096


class FileRecords:
    """The rows of the file list for the wanted paths. They are kept in ``db``, so many files are never in memory at once."""

    def __init__(self, scope: RunScope, db: sqlite3.Connection, check_cancel: Callable[[], None]) -> None:
        self.scope, self.db, self.check_cancel = scope, db, check_cancel
        case = case_of_run(scope.store, scope.run_id, scope.job)
        self.evidence = EvidenceFacts.for_run(scope.summary, case_identity(case.details, case.evidence))
        self.locate = evidence_locator(scope.summary)
        self.roots = [str(root) for root in allowed_source_roots(scope.summary, job=scope.job)]
        self.missing = NOT_RECORDED
        """What it means that a file has no record: none was made, or the file list could not be read."""
        self.want = lru_cache(_REMEMBERED)(self._want)
        self.is_folder = lru_cache(_REMEMBERED)(self._is_folder)
        db.executescript(
            "CREATE TABLE file (key TEXT, path TEXT, record TEXT, PRIMARY KEY (key, path)) WITHOUT ROWID;"
            "CREATE TABLE wanted (key TEXT PRIMARY KEY) WITHOUT ROWID;"
        )

    def _want(self, path: str) -> None:
        self.db.executemany("INSERT OR IGNORE INTO wanted VALUES (?)", [(key,) for key in file_keys(path)])

    def _is_wanted(self, key: str) -> bool:
        return self.db.execute("SELECT 1 FROM wanted WHERE key = ?", (key,)).fetchone() is not None

    def add(self, records: Sequence[tuple[str, dict[str, object]]]) -> None:
        """Keep rows of the file list by key and path; the first row of a path stays."""
        if not records:
            return
        joined = joined_files(self.scope, [row for _key, row in records])
        self.db.executemany(
            "INSERT OR IGNORE INTO file VALUES (?, ?, ?)",
            [(key, json_text(str(row.get("path") or "")), json_text(row)) for (key, _row), row in zip(records, joined, strict=True)],
        )

    def find(self) -> None:
        """Look up the file list for the wanted paths."""
        if self.db.execute("SELECT 1 FROM wanted LIMIT 1").fetchone() is None:
            return
        try:
            path = self.scope.store.output_path(self.scope.run_id, "files")
        except (KeyError, FileNotFoundError):
            return
        except PermissionError:
            self.missing = UNREADABLE
            return
        found: list[tuple[str, dict[str, object]]] = []
        seen = 0

        def is_wanted(key: str) -> bool:
            nonlocal seen
            seen += 1
            if seen % 5000 == 0:
                self.check_cancel()
            return self._is_wanted(key)

        try:
            for record in listed_files(path, is_wanted):
                found.append(record)
                if len(found) >= BATCH:
                    self.add(found)
                    found.clear()
        except (JsonStreamError, UnicodeDecodeError, OSError):
            self.missing = UNREADABLE
        self.add(found)

    def get(self, key: str, path: str = "") -> dict[str, object] | None:
        """The record kept as ``key``; of several with one key, that of ``path``."""
        alike = self.db.execute("SELECT path, record FROM file WHERE key = ?", (key,)).fetchall()
        found = only_one_meant(json_text(path), dict(alike))
        return json.loads(found) if found else None

    def of_path(self, path: str, analysis_row: tuple[str, str] | None = None) -> dict[str, object] | None:
        """The record of the file at ``path`` or of the file that holds it; a folder is known by what is on the disk."""
        if not path:
            return None
        for name in holders(path):
            if record := self.get(path_key(name), name):
                return record
        return {"entry_type": "folder"} if self.is_folder(path.partition(ARCHIVED_SOURCE_SEPARATOR)[0], analysis_row) else None

    def _is_folder(self, path: str, analysis_row: tuple[str, str] | None) -> bool:
        row = {"analysis_id": analysis_row[0], "locator": analysis_row[1]} if analysis_row else {}
        try:
            here = self.locate(path)
            if any(lexically_within(here, root) for root in self.roots) and not Path(here).is_dir():
                return False
            return resolve_allowed_source_file(self.scope.store, self.scope.run_id, path, allow_directory=True, **row).is_dir()
        except (HTTPException, OSError, RuntimeError, ValueError):
            # WHY: evidence: a record can name a place that this system refuses to open, has no way to write or takes for the
            # home of a user ("~$report.docx"); its row stays.
            return False


def reported_file_rows(scope: RunScope) -> FileLookup:
    """The file rows of reported items, as the exports of the run give them."""

    def look_up(wanted: Sequence[tuple[str, FileRow | None]]) -> tuple[Sequence[FileRow | None], str]:
        with closing(sqlite3.connect("")) as db:
            files = FileRecords(scope, db, lambda: None)
            files.add([(f"row:{number}", dict(own)) for number, (_path, own) in enumerate(wanted) if own is not None])
            for path, own in wanted:
                if own is None and path:
                    files.want(path)
            files.find()
            return [files.of_path(path) if own is None else files.get(f"row:{number}") for number, (path, own) in enumerate(wanted)], files.missing

    return look_up


def joined_files(scope: RunScope, rows: Sequence[Mapping[str, object]]) -> Sequence[Mapping[str, object]]:
    """``rows`` of the file list with the NTFS times of the newest analysis of the volume."""
    if latest_parsed_ntfs_analysis(scope) is None:
        return rows
    try:
        candidates = _candidates(scope)
    except (HTTPException, OSError, ValueError):
        # WHY: evidence: without the whole file list the root of the volume is not known; what the rows say themselves stays.
        return rows
    return join_files_page(scope, {"candidates": list(rows)}, candidates)["candidates"]  # type: ignore[return-value]


def _candidates(scope: RunScope) -> Sequence[object]:
    path = scope.store.output_path(scope.run_id, "files")
    large = large_output_index(path)
    if large is not None and large.count("candidates") is not None:
        return LazyRows(large, "candidates")
    found = scope.store.read_output(scope.run_id, "files").get("candidates")
    return found if isinstance(found, list) else []
