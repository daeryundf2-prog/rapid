"""The file times of the evidence on the rows of a listing.

A collector stats the file it reads, which for evidence taken out of an image can carry the time of the taking out. The run's
case database keeps the times the evidence itself gives (``case_db.database.run_rows.file_record_times``). The stored rows
stay as the collector wrote them; a page of them shows the time of the evidence where one is recorded.
"""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Callable, Iterator, Mapping
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path

from ...core.case_db.helpers import normalize_path_for_db
from ...core.case_db.run_locator import canonical_run_case
from ...core.extraction_failures import has_wall_clock
from ...core.filetime import UNDECLARED_WALL_CLOCK_TIMEZONE

LOGGER = logging.getLogger(__name__)
FILE_TIME_KEY = "source_file_mtime"
FILE_TIME_SORT_KEY = f"details.{FILE_TIME_KEY}"
EVIDENCE_ORIGIN = "evidence"

RowChange = Callable[[dict[str, object]], dict[str, object]]


@dataclass(frozen=True)
class EvidenceFileTimes:
    """The recorded file times of one run's case."""

    database: Path
    case_id: str

    @classmethod
    def of_run(cls, summary: Mapping[str, object] | None, run_id: str) -> EvidenceFileTimes | None:
        if not summary:
            return None
        database, case_id = canonical_run_case(summary, run_id)
        return cls(database, case_id) if database.is_file() else None

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(f"{self.database.as_uri()}?mode=ro", uri=True)

    def revision(self) -> str:
        """Changes when files are added, so that an order made before them is not kept."""
        try:
            with closing(self._connect()) as connection:
                return str(connection.execute("SELECT MAX(id) FROM file_record").fetchone()[0] or 0)
        except sqlite3.Error as exc:
            LOGGER.warning("recorded file times not read from %s: %s", self.database, exc)
            return "unread"

    @contextmanager
    def rows(self) -> Iterator[RowChange]:
        """A function giving a row its file time of the evidence; rows without one come back as they are."""
        with closing(self._connect()) as connection:
            known: dict[str, str] = {}

            def recorded(path: str) -> str:
                # WHY: the pictures inside one ZIP are neighbouring rows of the same file, so the last answer is enough.
                if path not in known:
                    known.clear()
                    found = connection.execute(
                        "SELECT modified_at FROM file_record WHERE case_id = ? AND normalized_path = ? ORDER BY id LIMIT 1",
                        (self.case_id, normalize_path_for_db(path)),
                    ).fetchone()
                    known[path] = str(found[0] or "") if found else ""
                return known[path]

            def change(row: dict[str, object]) -> dict[str, object]:
                details = row.get("details")
                if not isinstance(details, dict) or not details.get(FILE_TIME_KEY):
                    return row
                path = str(details.get("source_path") or row.get("path") or "").partition("::")[0]
                modified = recorded(path) if path else ""
                if not modified:
                    return row
                times = {
                    FILE_TIME_KEY: modified,
                    f"{FILE_TIME_KEY}_origin": EVIDENCE_ORIGIN,
                    "source_file_copy_mtime": details[FILE_TIME_KEY],
                }
                if has_wall_clock({"modified_at": modified}):
                    times[f"{FILE_TIME_KEY}_timezone"] = UNDECLARED_WALL_CLOCK_TIMEZONE
                return {**row, "details": {**details, **times}}

            yield change


def show_evidence_file_times(response: Mapping[str, object], times: EvidenceFileTimes | None) -> None:
    """Put the recorded file times on the rows of every kind page of ``response``."""
    pages = response.get("artifacts")
    if times is None or not isinstance(pages, dict):
        return
    try:
        with times.rows() as change:
            for page in pages.values():
                if isinstance(page, dict) and isinstance(page.get("artifacts"), list):
                    page["artifacts"] = [change(row) if isinstance(row, dict) else row for row in page["artifacts"]]
    except sqlite3.Error as exc:
        # WHY: without the case DB the rows keep the timestamp of the file that was read, which the console marks as that.
        LOGGER.warning("recorded file times not read from %s: %s", times.database, exc)
