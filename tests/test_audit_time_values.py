"""Times checked against their format specification: which epoch, which field, which zone, which event."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from collections.abc import Iterable
from contextlib import closing
from pathlib import Path

from rapidtriage.artifacts.macos import MacOsSystemArtifactsProvider
from rapidtriage.artifacts.windows.browser.chromium_profile import (
    collect_chromium_profile_rows,
)
from rapidtriage.core.timeline.detail_events import iter_artifact_detail_events

# 2023-11-14T22:13:20Z: Unix 1700000000 s, 978307200 s before it is the Mac epoch 2001, 11644473600 s the 1601 epoch.
UNIX_S = 1_700_000_000
MAC_S = UNIX_S - 978_307_200
WEBKIT_US = (UNIX_S + 11_644_473_600) * 1_000_000


def sqlite_file(path: Path, script: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db:
        db.executescript(script)
        db.commit()
    return path


class TempCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)


def timeline_of(records: Iterable, *types: str) -> list[tuple[str, str, str]]:
    """``(event type, timestamp, kind)`` of every timeline event of the rows of ``types``."""
    return [
        (str(event["event_type"]), str(event["timestamp"]), str(event["timestamp_kind"]))
        for record in records
        if record.artifact_type in types
        for event in iter_artifact_detail_events(record.artifact_type, record.details)
    ]


class FieldMapTests(TempCase):
    """The timeline reads the keys the producers write."""

    def test_saved_login_use_is_an_event(self) -> None:
        """Chromium ``login_database.cc``: ``date_last_used`` is base::Time, us since 1601, like ``date_created``."""
        sqlite_file(
            self.root / "Login Data",
            f"""CREATE TABLE logins (origin_url VARCHAR, username_value VARCHAR, date_created INTEGER, date_last_used INTEGER);
            INSERT INTO logins VALUES ('https://bank.example/', 'kim', {WEBKIT_US}, {WEBKIT_US + 60_000_000});""",
        )
        rows = collect_chromium_profile_rows(provider="p", user="kim", browser="chrome", profile="Default", profile_dir=self.root)
        self.assertEqual(
            timeline_of(rows, "browser-login"),
            [
                ("artifact-browser-login-created", "2023-11-14T22:13:20+00:00", "created"),
                ("artifact-browser-login-last-used", "2023-11-14T22:14:20+00:00", "last-used"),
            ],
        )

    def test_macos_visits_and_quarantine_records_are_events_once(self) -> None:
        """Safari ``history_visits.visit_time`` and ``LSQuarantineTimeStamp`` are CFAbsoluteTime (s since 2001 UTC). The
        Safari download list is copied from the quarantine database, so it is no second event citing History.db."""
        library = self.root / "Users" / "kim" / "Library"
        sqlite_file(
            library / "Safari" / "History.db",
            f"""CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT);
            CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL, title TEXT);
            INSERT INTO history_items VALUES (1, 'https://a.example/');
            INSERT INTO history_visits VALUES (1, 1, {MAC_S}.25, 'A');""",
        )
        sqlite_file(
            library / "Application Support" / "Google" / "Chrome" / "Default" / "History",
            f"""CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER);
            CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, start_time INTEGER, end_time INTEGER, total_bytes INTEGER, state INTEGER);
            INSERT INTO urls VALUES (1, 'https://c.example/', 'C', 1, 0, {WEBKIT_US + 1_000_000});
            INSERT INTO downloads VALUES (4, '/Users/kim/Downloads/c.zip', {WEBKIT_US + 2_000_000}, {WEBKIT_US + 3_000_000}, 10, 1);""",
        )
        sqlite_file(
            library / "Preferences" / "com.apple.LaunchServices.QuarantineEventsV2",
            f"""CREATE TABLE LSQuarantineEvent (LSQuarantineTimeStamp REAL, LSQuarantineAgentName TEXT, LSQuarantineDataURLString TEXT,
                LSQuarantineOriginURLString TEXT, LSQuarantineSenderName TEXT);
            INSERT INTO LSQuarantineEvent VALUES ({MAC_S + 9}, 'Safari', 'https://a.example/f.dmg', 'https://a.example/', NULL);""",
        )
        rows = list(MacOsSystemArtifactsProvider().collect(self.root))
        browser = "artifact-macos-browser-history-downloads"
        self.assertEqual(
            sorted(timeline_of(rows, "macos-browser-history-downloads", "macos-quarantine-event"), key=lambda event: event[1]),
            [
                (f"{browser}-last-visited", "2023-11-14T22:13:20.250000+00:00", "last-visited"),
                (f"{browser}-last-visited", "2023-11-14T22:13:21+00:00", "last-visited"),
                (f"{browser}-download-started", "2023-11-14T22:13:22+00:00", "download-started"),
                (f"{browser}-download-ended", "2023-11-14T22:13:23+00:00", "download-ended"),
                ("artifact-macos-quarantine-event-quarantine-added", "2023-11-14T22:13:29+00:00", "quarantine-added"),
            ],
        )


if __name__ == "__main__":
    unittest.main()
