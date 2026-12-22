"""Time sections of the case report export against the stored events."""

from __future__ import annotations

import contextlib
import sqlite3
from pathlib import Path

from rapidtriage.core.case_db import open_case_database
from rapidtriage.core.case_db.time_analysis import (
    build_clock_skew_analysis,
)


@contextlib.contextmanager
def _case(tmp_path: Path, events: list[tuple[str, str]]):
    path = tmp_path / "case.db"
    open_case_database(path).create_case(case_id="C-1")
    with contextlib.closing(sqlite3.connect(path)) as connection:
        connection.row_factory = sqlite3.Row
        connection.executemany(
            "INSERT INTO event (citation_id, case_id, event_type, timestamp, timezone) VALUES (?, 'C-1', 'modified', ?, ?)",
            [(f"EV-{index}", *event) for index, event in enumerate(events)],
        )
        yield connection


def test_warning_counts_of_the_manifest_cover_every_event(tmp_path: Path) -> None:
    events = [("1970-01-01T00:00:00Z", "UTC")] * 130 + [("9998-01-01T00:00:00Z", "UTC")] * 7
    with _case(tmp_path, events) as connection:
        analysis = build_clock_skew_analysis(connection, "C-1")

    manifest = analysis["clock_skew_baseline_manifest"]
    matrix = manifest["clock_skew_range_matrix"]
    assert analysis["summary"]["warning_count"] == manifest["warning_count"] == matrix["warning_count"] == 137
    assert matrix["warning_type_counts"] == {"timestamp-before-1980": 130, "timestamp-in-future": 7}
    assert len(analysis["warnings"]) == len(manifest["warning_row_hashes"]) == 100
    assert analysis["warnings_truncated"] is manifest["warning_rows_truncated"] is True
