"""The file times of the evidence on the rows of a listing.

A collector stats the file it reads, which for evidence taken out of an image can carry the time of the taking out. The
run's file listing keeps the times the evidence itself gives (``case_db.database.run_rows.file_record_times``), and the
run's case database the same times by path. The stored rows stay as the collector wrote them; a page of them, and the
artifact workbook, show the time of the evidence where one is recorded, and the filters of the list compare what is shown.
"""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Callable, Iterator, Mapping
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple

from ...core.case_db.database.run_rows import file_record_times
from ...core.case_db.helpers import normalize_path_for_db
from ...core.case_db.run_attribution import import_of_present_outputs
from ...core.case_db.run_locator import canonical_run_case
from ...core.file_times import TimesByPath, timestamp_is_of_file
from ...core.filetime import (
    UNDECLARED_WALL_CLOCK_TIMEZONE,
    is_undetermined_time,
    with_labelled_offset,
)
from ...core.jobs import RunJobStore
from ...core.mail_times import mail_times
from ...core.triage_rules.engine import FILES_COLLECTIONS, FilesOutput
from .index_cache import SingleFlightIndexCache

LOGGER = logging.getLogger(__name__)
FILE_TIME_KEY = "source_file_mtime"
FILE_TIME_ORIGIN_KEY = f"{FILE_TIME_KEY}_origin"
FILE_TIME_SORT_KEY = f"details.{FILE_TIME_KEY}"
COPY_TIME_KEY = "source_file_copy_mtime"
TIMESTAMP_ORIGIN_KEY = "timestamp_origin"
EVIDENCE_ORIGIN = "evidence"

RowChange = Callable[[dict[str, object]], dict[str, object]]

_UNREAD = (sqlite3.Error, OSError, ValueError)
ListedTime = tuple[str, str]
_LISTED_TIMES: SingleFlightIndexCache[TimesByPath[ListedTime]] = SingleFlightIndexCache(2)


def _listed_times(files: Path) -> TimesByPath[ListedTime]:
    """The times of the evidence in the run's file listing, for a run whose case database does not hold them."""
    status = files.stat()

    def read() -> TimesByPath[ListedTime]:
        listing = FilesOutput(None, files)
        if listing.load_error:
            raise ValueError(listing.load_error)
        times: TimesByPath[ListedTime] = TimesByPath()
        for collection in FILES_COLLECTIONS:
            for _index, row in listing.rows(collection):
                if isinstance(row, Mapping) and row.get("path"):
                    modified = file_record_times(row)["modified_at"]
                    zone = str(row.get("fs_timezone") or "").strip()
                    times.add(str(row["path"]), (modified, zone) if modified else None)
        return times

    return _LISTED_TIMES.get_or_build((str(files), status.st_mtime_ns, status.st_size), read)


class _StoredTimes(NamedTuple):
    """The rows of one import in a case database."""

    connection: sqlite3.Connection
    case_id: str
    source_id: int

    def last_id(self) -> int:
        found = self.connection.execute("SELECT MAX(id) FROM file_record WHERE evidence_source_id = ?", (self.source_id,)).fetchone()
        return int(found[0] or 0)

    def of_row(self, path: str) -> str | None:
        times = self._listed(path)
        if "::" in path and path not in times:
            path = path.partition("::")[0]
            times = self._listed(path)
        return times.get(path)

    def _listed(self, path: str) -> TimesByPath[str]:
        """The files listed at ``path`` in any upper or lower case."""
        times: TimesByPath[str] = TimesByPath()
        for spelled, modified in self.connection.execute(
            "SELECT path, modified_at FROM file_record WHERE case_id = ? AND normalized_path = ? AND evidence_source_id = ? ORDER BY id",
            (self.case_id, normalize_path_for_db(path), self.source_id),
        ):
            times.add(str(spelled), modified)
        return times


@dataclass(frozen=True)
class EvidenceFileTimes:
    """The file times one run recorded with their origin."""

    summary: Mapping[str, object]
    run_id: str
    files: Path

    @classmethod
    def of_run(cls, store: RunJobStore, run_id: str) -> EvidenceFileTimes | None:
        """``None`` for a run that did not record where its file times come from."""
        summary = store.get(run_id).summary
        disclosures = summary.get("disclosures") if summary else None
        outputs = summary.get("outputs") if summary else None
        # WHY: provenance: runs before this record stored the time of the copy as the file's time, in the listing and in
        # the case database alike; nothing in them tells it from a time of the evidence.
        if not isinstance(disclosures, Mapping) or not disclosures.get("time_origin"):
            return None
        if not summary or not isinstance(outputs, Mapping) or not outputs.get("files"):
            return None
        try:
            files = store.output_path(run_id, "files")
        except OSError as exc:
            LOGGER.warning("recorded file times of run %s unavailable: %s", run_id, exc)
            return None
        return cls(summary, run_id, files)

    def revision(self) -> str:
        """Changes when files are added, so that an order made before them is not kept."""
        try:
            with self._stored() as stored:
                if stored is not None:
                    return f"{stored.source_id}-{stored.last_id()}"
            return f"listing-{self.files.stat().st_mtime_ns}"
        except _UNREAD as exc:
            LOGGER.warning("recorded file times of run %s not read: %s", self.run_id, exc)
            return "unread"

    @contextmanager
    def _stored(self) -> Iterator[_StoredTimes | None]:
        """The times the case database has of the import that read this file listing; ``None`` when it has no such import."""
        database, case_id = canonical_run_case(self.summary, self.run_id)
        if not database.is_file():
            yield None
            return
        with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)) as connection:
            outputs = self.summary["outputs"]
            # WHY: provenance: a folder processed again keeps the rows of its earlier import, which can hold copy times.
            held = import_of_present_outputs(connection, case_id, outputs, self.files.parent)  # type: ignore[arg-type]
            yield None if held.source_id is None or "files" in held.replaced else _StoredTimes(connection, case_id, held.source_id)

    @contextmanager
    def rows(self) -> Iterator[RowChange]:
        """A function giving a row its file time of the evidence; rows without one come back as they are."""
        with self._stored() as stored:
            listing = _listed_times(self.files) if stored is None else None
            known: dict[str, ListedTime] = {}

            def recorded(path: str) -> ListedTime:
                nonlocal listing
                # WHY: the pictures inside one ZIP are neighbouring rows of the same file, so the last answer is enough.
                if path not in known:
                    known.clear()
                    modified = stored.of_row(path) if stored else None
                    zone = ""
                    if stored is None or (modified and is_undetermined_time(modified, UNDECLARED_WALL_CLOCK_TIMEZONE)):
                        if listing is None:
                            try:
                                listing = _listed_times(self.files)
                            except _UNREAD as exc:
                                LOGGER.warning("file time zones of run %s not read: %s", self.run_id, exc)
                                listing = TimesByPath()
                        listed = listing.of_row(path)
                        if listed and (stored is None or listed[0] == modified):
                            modified, zone = listed
                    known[path] = (modified or "", zone)
                return known[path]

            def change(row: dict[str, object]) -> dict[str, object]:
                details = row.get("details")
                origins = file_time_origins(details) if isinstance(details, dict) else {}
                if not origins or not isinstance(details, dict):
                    return row
                path = str(details.get("source_path") or row.get("path") or "")
                modified, zone = recorded(path) if path else ("", "")
                if not modified:
                    return row
                modified = with_labelled_offset(modified, zone)
                copied = details[next(iter(origins))]
                times: dict[str, object] = {COPY_TIME_KEY: copied, **dict.fromkeys(origins.values(), EVIDENCE_ORIGIN)}
                fields = [*origins, "modified_at"] if "timestamp" in origins and details.get("modified_at") == copied else [*origins]
                for field in fields:
                    times[field] = modified
                    if is_undetermined_time(modified, UNDECLARED_WALL_CLOCK_TIMEZONE):
                        times[f"{field}_timezone"] = zone or UNDECLARED_WALL_CLOCK_TIMEZONE
                return {**row, "details": {**details, **times}}

            yield change


def file_time_origins(details: Mapping[str, object]) -> dict[str, str]:
    """``{field: field that says where its time comes from}`` of the fields that hold when the file read was last modified."""
    found = {FILE_TIME_KEY: FILE_TIME_ORIGIN_KEY} if details.get(FILE_TIME_KEY) else {}
    if details.get("timestamp") and timestamp_is_of_file(details):
        found["timestamp"] = TIMESTAMP_ORIGIN_KEY
    return found


def for_filters(change: RowChange) -> RowChange:
    """``change`` without the words and the copy's time it adds: a filter finds a row by the time the list shows."""

    def shown(row: dict[str, object]) -> dict[str, object]:
        changed = change(row)
        if changed is row:
            return row
        hidden = (COPY_TIME_KEY, FILE_TIME_ORIGIN_KEY, TIMESTAMP_ORIGIN_KEY)
        details = {key: value for key, value in changed["details"].items() if key not in hidden}  # type: ignore[attr-defined]
        return {**changed, "details": details}

    return shown


@contextmanager
def file_time_change(times: EvidenceFileTimes | None) -> Iterator[RowChange]:
    """``times.rows()``; without recorded times, or when they cannot be read, every row stays as it is."""
    with ExitStack() as opened:
        change: RowChange = _same_row
        if times is not None:
            try:
                change = opened.enter_context(times.rows())
            except _UNREAD as exc:
                LOGGER.warning("recorded file times of run %s not read: %s", times.run_id, exc)
        yield change


def _same_row(row: dict[str, object]) -> dict[str, object]:
    return row


def with_mail_times(row: dict[str, object]) -> dict[str, object]:
    """Project older mail clocks for display without rewriting the saved citation."""
    details = row.get("details")
    if isinstance(details, dict):
        adjusted = mail_times(str(row.get("artifact_type")), details)
        if adjusted is not details:
            return {**row, "details": adjusted}
    return row


def show_evidence_file_times(response: Mapping[str, object], times: EvidenceFileTimes | None) -> None:
    """Put the recorded file times on the rows of every kind page of ``response``.

    A row without one keeps the time of the file that was read, which the console marks as that."""
    pages = response.get("artifacts")
    if not isinstance(pages, dict):
        return
    shown = []
    for page in pages.values():
        if not isinstance(page, dict) or not isinstance(page.get("artifacts"), list):
            continue
        records = page["artifacts"]
        for index, row in enumerate(records):
            if isinstance(row, dict) and row.get("artifact_type") in ("cloud-mail", "email-message"):
                records[index] = with_mail_times(row)
        if any(map(_has_file_time, records)):
            shown.append(page)
    if not shown:
        return
    with file_time_change(times) as change:
        for page in shown:
            page["artifacts"] = [change(row) if isinstance(row, dict) else row for row in page["artifacts"]]


def _has_file_time(row: object) -> bool:
    details = row.get("details") if isinstance(row, dict) else None
    return isinstance(details, dict) and bool(file_time_origins(details))
