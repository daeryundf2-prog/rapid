"""Times checked against their format specification: which epoch, which field, which zone, which event."""

from __future__ import annotations

import datetime as dt
import json
import sqlite3
import tempfile
import unittest
import zipfile
from collections.abc import Iterable
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from typing import ClassVar

from rapidtriage.artifacts.cloud.activity import normalize_google_location
from rapidtriage.artifacts.cloud.messages import normalize_cloud_message
from rapidtriage.artifacts.email.message_parts import email_date_to_utc
from rapidtriage.artifacts.generic.pdf import pdf_date_to_iso, pdf_document_profile
from rapidtriage.artifacts.generic.sticky_notes import collect_sticky_notes_sqlite
from rapidtriage.artifacts.generic.values import normalize_sqlite_time
from rapidtriage.artifacts.macos import MacOsSystemArtifactsProvider
from rapidtriage.artifacts.mobile.normalize import normalize_message
from rapidtriage.artifacts.windows.browser.ai_export_rows import ai_export_timestamp
from rapidtriage.artifacts.windows.browser.ai_exports import (
    collect_ai_service_export_artifacts,
)
from rapidtriage.artifacts.windows.browser.chromium_profile import (
    collect_chromium_profile_rows,
)
from rapidtriage.artifacts.windows.browser.firefox import (
    collect_firefox_profile_rows,
)
from rapidtriage.artifacts.windows.eventlog.normalize import _export_timestamp_fields
from rapidtriage.artifacts.windows.execution.srum_export import collect_srum_imports
from rapidtriage.artifacts.windows.phone_link import decode_phone_time
from rapidtriage.artifacts.windows.system.sqlite_inventory import (
    normalize_sqlite_time_value,
)
from rapidtriage.core.analysis.correlated_timeline import build_correlated_timeline
from rapidtriage.core.archive_entry import list_archive_entries
from rapidtriage.core.case_db.time_analysis import (
    build_clock_skew_analysis,
    build_timezone_validation,
)
from rapidtriage.core.derived.engine import _row_time
from rapidtriage.core.models import ArtifactRecord
from rapidtriage.core.search_index.writer import _timeline_offset
from rapidtriage.core.source_reader.previews import build_archived_source_preview
from rapidtriage.core.timeline.artifact_events import extract_artifact_events
from rapidtriage.core.timeline.builder import TimelineBuilder
from rapidtriage.core.timeline.detail_events import iter_artifact_detail_events
from rapidtriage.core.timeline.stats import TimelineStats
from rapidtriage.core.timeline_export import normalize_event

# WHY: one timestamp in every epoch: 2023-11-14T22:13:20Z is Unix 1700000000 s, 978307200 s before it is the Mac epoch 2001, 11644473600 s the 1601 epoch.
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


class FirefoxDownloadTests(TempCase):
    def test_download_start_is_the_download_visit(self) -> None:
        """Firefox ``DownloadHistory.sys.mjs`` adds a TRANSITION_DOWNLOAD (7) visit dated ``download.startTime``. The same
        URL opened a day later (type 1) moves ``moz_places.last_visit_date``, not the download."""
        day = 86_400
        sqlite_file(
            self.root / "places.sqlite",
            f"""CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_date INTEGER);
            CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER, visit_date INTEGER, visit_type INTEGER);
            CREATE TABLE moz_anno_attributes (id INTEGER PRIMARY KEY, name TEXT);
            CREATE TABLE moz_annos (id INTEGER PRIMARY KEY, place_id INTEGER, anno_attribute_id INTEGER, content TEXT, dateAdded INTEGER, lastModified INTEGER);
            INSERT INTO moz_places VALUES (1, 'https://dl.example/a.zip', 'a.zip', 2, {UNIX_S + day}000000), (2, 'https://dl.example/b.zip', 'b.zip', 1, {UNIX_S + day}000000);
            INSERT INTO moz_historyvisits VALUES (1, 0, 1, {UNIX_S}000000, 7), (2, 0, 1, {UNIX_S + day}000000, 1), (3, 0, 2, {UNIX_S + day}000000, 1);
            INSERT INTO moz_anno_attributes VALUES (1, 'downloads/destinationFileURI'), (2, 'downloads/metaData');
            INSERT INTO moz_annos VALUES (1, 1, 1, 'file:///C:/a.zip', {UNIX_S + 2}000000, 0), (2, 1, 2, '{{"state":1,"endTime":{UNIX_S + 5}000}}', {UNIX_S + 5}000000, 0),
                (3, 2, 1, 'file:///C:/b.zip', {UNIX_S + 2}000000, 0);""",
        )
        rows = collect_firefox_profile_rows(provider="p", user="kim", profile="x.default", places_path=self.root / "places.sqlite")
        times = [(row.details["started_at"], row.details["ended_at"]) for row in rows if row.artifact_type == "browser-download"]
        self.assertEqual(times, [("2023-11-14T22:13:20+00:00", "2023-11-14T22:13:25+00:00"), ("2023-11-14T22:13:22+00:00", None)])


class EpochUnitTests(TempCase):
    def test_ai_export_milliseconds(self) -> None:
        """ECMA-262 ``Date.now()`` / ``getTime()`` is ms since 1970; a value of 0 is no time and the next key is read."""
        for value in ({"createdAt": UNIX_S * 1000 + 123}, {"createdAt": f"{UNIX_S * 1000 + 123}"}, {"create_time": 0, "updated_at": UNIX_S + 0.123}):
            with self.subTest(value=value):
                self.assertEqual(ai_export_timestamp(value), "2023-11-14T22:13:20.123000+00:00")
        self.assertEqual(ai_export_timestamp({"create_time": UNIX_S}), "2023-11-14T22:13:20+00:00")

    def test_cloud_export_times_keep_their_unit_and_fraction(self) -> None:
        """Google Takeout ``timestampMs`` is ms, other exports write s or us; an eight- or 14-digit calendar date is none."""
        for raw, expected in (
            (str(UNIX_S), "2023-11-14T22:13:20+00:00"),
            (f"{UNIX_S}123", "2023-11-14T22:13:20.123000+00:00"),
            (f"{UNIX_S}123456", "2023-11-14T22:13:20.123456+00:00"),
            ("20231114221320", "2023-11-14T22:13:20"),
            ("20231114", "2023-11-14T00:00:00"),
            ("2023-11-14T22:13:20Z", "2023-11-14T22:13:20+00:00"),
        ):
            with self.subTest(raw=raw):
                self.assertEqual(normalize_google_location({"timestampMs": raw, "latitudeE7": 1, "longitudeE7": 1})["timestamp"], expected)

    def test_cloud_messages_are_dated_and_on_the_timeline(self) -> None:
        """Slack API: ``ts`` is the message time, Unix seconds with six decimals. Microsoft Graph: ``createdDateTime``."""
        for row, expected in (
            ({"type": "message", "user": "U1", "text": "hi", "ts": f"{UNIX_S}.000100"}, "2023-11-14T22:13:20.000100+00:00"),
            ({"id": "1", "chatId": "c", "createdDateTime": "2023-11-14T22:13:20.5Z", "body": {"content": "x"}}, "2023-11-14T22:13:20.500000+00:00"),
        ):
            with self.subTest(row=row):
                record = ArtifactRecord("p", "cloud-message", "a.json", True, normalize_cloud_message(row, source_path="slack/general/a.json"))
                self.assertEqual(timeline_of([record], "cloud-message"), [("artifact-cloud-message-message", expected, "message")])

    def test_an_edited_flag_is_no_edit_time(self) -> None:
        rows = [normalize_message({"message": "x", "edited": value}, Path("a.csv")) for value in ("1", "0", str(UNIX_S))]
        self.assertEqual([row["edited_at"] for row in rows], ["", "", "2023-11-14T22:13:20+00:00"])

    def test_windows_store_times_keep_every_microsecond(self) -> None:
        """[MS-DTYP] 2.3.3: a FILETIME is a 64-bit integer, above the 2**53 a double holds exactly (wpndatabase, Phone Link)."""
        ticks = (UNIX_S + 11_644_473_600) * 10_000_000 + 4_084_073
        exact = "2023-11-14T22:13:20.408407+00:00"
        self.assertEqual(normalize_sqlite_time_value(ticks), {"iso8601": exact, "parse_status": "windows-filetime-100ns"})
        for value in (ticks, str(ticks)):
            self.assertEqual(decode_phone_time(value), (exact, "windows-filetime"))
        for value, text, status in (
            (WEBKIT_US + 1, "2023-11-14T22:13:20.000001+00:00", "webkit-microseconds"),
            (UNIX_S * 1_000_000 + 1, "2023-11-14T22:13:20.000001+00:00", "unix-microseconds"),
            (UNIX_S * 1_000 + 1, "2023-11-14T22:13:20.001000+00:00", "unix-milliseconds"),
            (957_899_253_103, "2000-05-09T19:07:33.103000+00:00", "unix-milliseconds"),
            (UNIX_S, "2023-11-14T22:13:20+00:00", "unix-seconds"),
            (2**63 - 1, None, "numeric-out-of-range"),
        ):
            with self.subTest(value=value):
                self.assertEqual(normalize_sqlite_time_value(value), {"iso8601": text, "parse_status": status})

    def test_app_database_times_use_the_epoch_their_size_fits(self) -> None:
        """Sticky Notes ``plum.sqlite`` stores .NET ticks (100 ns since 0001-01-01, ``DateTime.Ticks``: 1970 is
        621355968000000000); other apps store Unix s / ms / us, Chromium us or FILETIME. What fits none stays raw."""
        dotnet = 621_355_968_000_000_000 + UNIX_S * 10_000_000 + 1_234_560
        for raw, expected in (
            (dotnet, "2023-11-14T22:13:20.123456+00:00"),
            (WEBKIT_US, "2023-11-14T22:13:20+00:00"),
            (WEBKIT_US * 10, "2023-11-14T22:13:20+00:00"),
            (UNIX_S * 1_000_000 + 7, "2023-11-14T22:13:20.000007+00:00"),
            (UNIX_S * 1_000 + 7, "2023-11-14T22:13:20.007000+00:00"),
            (UNIX_S + 0.25, "2023-11-14T22:13:20.250000+00:00"),
            (1, "1"),
            (2**63 - 1, str(2**63 - 1)),
        ):
            with self.subTest(raw=raw):
                self.assertEqual(normalize_sqlite_time(raw), expected)
        path = sqlite_file(
            self.root / "plum.sqlite",
            f"CREATE TABLE Note (Text TEXT, CreatedAt INTEGER, UpdatedAt INTEGER); INSERT INTO Note VALUES ('memo', {dotnet}, {dotnet + 10_000_000});",
        )
        self.assertEqual(
            timeline_of(collect_sticky_notes_sqlite(path), "sticky-note"),
            [
                ("artifact-sticky-note-created", "2023-11-14T22:13:20.123456+00:00", "created"),
                ("artifact-sticky-note-last-updated", "2023-11-14T22:13:21.123456+00:00", "last-updated"),
            ],
        )

    def test_impossible_pdf_offset_costs_neither_the_date_nor_the_metadata(self) -> None:
        """ISO 32000-1 7.9.4: the offset hours are 00-23 and the minutes 00-59."""
        self.assertEqual(pdf_date_to_iso("D:20231114221320+99'99'"), "2023-11-14T22:13:20")
        self.assertEqual(pdf_date_to_iso("D:20231114221320-05'30'"), "2023-11-14T22:13:20-05:30")
        path = self.root / "a.pdf"
        path.write_bytes(b"%PDF-1.4\n1 0 obj\n<< /Author (Kim) /CreationDate (D:20231114221320+99'99') >>\nendobj\ntrailer\n<< /Info 1 0 R >>\n%%EOF\n")
        profile = pdf_document_profile(path)
        self.assertEqual((profile["normalized_metadata"]["author"], profile["normalized_metadata"]["created_at"]), ("Kim", "2023-11-14T22:13:20"))

    def test_mail_sent_in_a_leap_second_is_dated(self) -> None:
        """RFC 5322 3.3: the second may be 60; UTC had 2016-12-31T23:59:60. RFC 5545 3.3.12 reads it as 59."""
        self.assertEqual(email_date_to_utc("Sat, 31 Dec 2016 23:59:60 +0000"), "2016-12-31T23:59:59+00:00")
        self.assertEqual(email_date_to_utc("Sun, 01 Jan 2017 08:59:60 +0900"), "2016-12-31T23:59:59+00:00")


class MergedEventTests(unittest.TestCase):
    def test_a_cut_citation_list_says_so(self) -> None:
        """Rows of one URL and instant are one event; the event says how many other rows it stands for."""
        builder = TimelineBuilder(TimelineStats())
        for index in range(8):
            builder.add(
                {
                    "timestamp": "2024-05-06T07:08:10+00:00",
                    "timestamp_kind": "visited",
                    "timezone": "UTC",
                    "event_type": "artifact-browser-visit-visited",
                    "record_key": "History|url=https://a.example/|",
                    "details": {"source_record": {"output": "artifacts_browser", "row_index": index, "input_file": "a.json"}},
                }
            )
        (event,) = builder.events()
        details = event["details"]
        self.assertEqual((len(details["also_in"]), details["also_in_count"], details["also_in_truncated"]), (5, 7, True))

    def test_rows_of_two_users_in_one_srum_interval_are_two_events(self) -> None:
        """SRUM writes one row per application, user and interface for each interval."""
        with tempfile.TemporaryDirectory() as tmp:
            for name, columns in (("SrumNetwork.csv", "BytesSent,BytesRecvd"), ("SrumApp.csv", "ForegroundCycleTime,FaceTime")):
                rows = "".join(f"2024-05-06 07:00:00,C:\\\\Windows\\\\explorer.exe,{sid},1,2\n" for sid in ("S-1-5-21-1-1001", "S-1-5-21-1-1002"))
                (Path(tmp) / name).write_text(f"Timestamp,Application,Sid,{columns}\n{rows}", encoding="utf-8")
            records = [{"artifact_type": row.artifact_type, "path": row.path, "details": row.details} for row in collect_srum_imports(Path(tmp))]
        builder = TimelineBuilder(TimelineStats())
        builder.extend(extract_artifact_events({"kind": "windows-execution", "artifacts": records}, Path("a.json")))
        self.assertEqual(
            sorted((event["event_type"], event["timestamp"], event["details"].get("user")) for event in builder.events()),
            [
                (f"artifact-{kind}-record", "2024-05-06T07:00:00+00:00", sid)
                for kind in ("srum-app-resource-usage", "srum-network-usage")
                for sid in ("S-1-5-21-1-1001", "S-1-5-21-1-1002")
            ],
        )

    def test_rows_of_two_tables_with_one_row_number_are_two_events(self) -> None:
        """SQLite: a rowid identifies a row within its table (wpndatabase.db ``Notification`` and ``NotificationHandler``)."""
        rows = [
            {"artifact_type": "notification-row-candidate", "path": "wpndatabase.db", "details": {"table": table, "rowid": 1, "normalized_time": "2024-05-06T07:08:10+00:00"}}
            for table in ("Notification", "NotificationHandler")
        ]
        builder = TimelineBuilder(TimelineStats())
        builder.extend(extract_artifact_events({"kind": "windows-system", "artifacts": rows}, Path("a.json")))
        self.assertEqual([event["details"]["table"] for event in builder.events()], ["Notification", "NotificationHandler"])


class ZipEntryTimeTests(TempCase):
    def test_zip_entry_time_is_a_wall_clock_without_a_zone(self) -> None:
        """PKWARE APPNOTE 4.4.6 stores "standard MS-DOS format" date and time: the writer's local clock, no zone field."""
        path = self.root / "chatgpt-export.zip"
        chat = [{"title": "t", "messages": [{"role": "user", "content": "question about evidence", "create_time": UNIX_S}]}]
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr(zipfile.ZipInfo("chatgpt/conversations.json", (2024, 5, 6, 7, 8, 10)), json.dumps(chat))
        wall = ("2024-05-06T07:08:10", "local-unknown")
        _, entry = build_archived_source_preview(path, entry_name="chatgpt/conversations.json", max_chars=100, hex_bytes=16)
        self.assertEqual((entry["archive_entry_modified_at"], entry["archive_entry_modified_at_timezone"]), wall)
        (listed,) = list_archive_entries(path, offset=0, limit=5)["entries"]
        self.assertEqual((listed["modified_at"], listed["modified_at_timezone"]), wall)
        (row,) = collect_ai_service_export_artifacts(self.root)
        self.assertEqual((row.details["timestamp"], row.details["timestamp_timezone"]), wall)
        self.assertEqual((row.details["archive_entry_modified_at"], row.details["archive_entry_modified_at_timezone"]), wall)


class ZoneClaimTests(TempCase):
    """ISO 8601-1 4.3.13: a local time without a UTC offset designates no instant."""

    WALL: ClassVar = {"timestamp": "2024-05-06T07:08:10", "timezone": "local-unknown"}

    def test_search_timeline_does_not_call_a_wall_clock_utc(self) -> None:
        matches = [
            {"source": "timeline", "path": "a.jpg", "metadata": self.WALL},
            {"source": "timeline", "path": "b", "metadata": {"timestamp": "2024-05-06T08:00:00+09:00"}},
            {"source": "artifacts", "path": "c", "metadata": {"timestamp": "2024-05-06T09:00:00", "timestamp_timezone": "UTC"}},
        ]
        timeline = build_correlated_timeline(matches, max_events=10)
        times = ["2024-05-05T23:00:00+00:00", "2024-05-06T09:00:00+00:00", "2024-05-06T07:08:10"]
        self.assertEqual([event["timestamp"] for event in timeline["events"]], times)
        summary = timeline["summary"]
        self.assertEqual((summary["earliest_event_at"], summary["latest_event_at"], summary["missing_timezone_count"]), (*times[:2], 1))

    def test_case_report_does_not_convert_a_wall_clock(self) -> None:
        with closing(sqlite3.connect(":memory:")) as db:
            db.row_factory = sqlite3.Row
            db.executescript(
                """CREATE TABLE event (id INTEGER PRIMARY KEY, case_id TEXT, timestamp TEXT, timezone TEXT, timestamp_kind TEXT, source TEXT, event_type TEXT, description TEXT);
                INSERT INTO event VALUES (1, 'c', '2024-05-06T07:08:10', 'local-unknown', 'taken', 'artifacts', 'photo', ''),
                    (2, 'c', '2024-05-07T00:00:00+00:00', 'UTC', 'event', 'artifacts', 'log', '');"""
            )
            samples = build_timezone_validation(db, "c")["samples"]
            skew = build_clock_skew_analysis(db, "c")["summary"]
        self.assertEqual(
            [(sample["normalized_utc"], sample["parser_assumption"]) for sample in samples],
            [("", "wall-clock-zone-undetermined-not-converted"), ("2024-05-07T00:00:00+00:00", "source-timezone-preserved")],
        )
        instant = "2024-05-07T00:00:00+00:00"
        self.assertEqual((skew["parsed_timestamp_count"], skew["earliest_timestamp"], skew["latest_timestamp"]), (2, instant, instant))

    def test_event_log_export_without_a_zone_says_utc_is_assumed(self) -> None:
        """EvtxECmd writes UTC and ``Get-WinEvent | Export-Csv`` the local time, both without an offset."""
        for written, basis in (("2024-05-06 07:08:10", "iso-no-offset-assumed-utc"), ("2024-05-06T07:08:10Z", None)):
            with self.subTest(written=written):
                details = {"event_created_at": written, "event_id": "1", **_export_timestamp_fields(written)}
                (event,) = iter_artifact_detail_events("eventlog-event", details)
                self.assertEqual(event["context"].get("timestamp_utc_basis"), basis)

    def test_first_and_last_sighting_use_instants_only(self) -> None:
        plan = SimpleNamespace(time_keys=(("message_time",), ("key_last_written_at",)))
        wall = {"message_time": "2024-05-06T07:08:10", "timestamp": "2024-05-06T07:08:10", "timestamp_timezone": "local-unknown"}
        self.assertIsNone(_row_time(wall, plan))
        written = dt.datetime(2024, 5, 6, 9, tzinfo=dt.timezone.utc)
        self.assertEqual(_row_time({**wall, "key_last_written_at": "2024-05-06T09:00:00Z"}, plan), written)
        self.assertEqual(_row_time({"timestamp": "2024-05-06T09:00:00", "timestamp_timezone": "UTC"}, plan), written)

    def test_search_offset_includes_daylight_saving(self) -> None:
        """MS TIME_ZONE_INFORMATION: UTC = local + bias, and the bias in force is ``ActiveTimeBias``. New York in summer:
        Bias 300, ActiveTimeBias 240, so UTC-04:00."""
        path = self.root / "timeline.json"
        for evidence, hours in (({"utc_offset": "-04:00", "bias_minutes": 300}, -4), ({"utc_offset": None, "bias_minutes": -540}, 9)):
            path.write_text(json.dumps({"summary": {"timezone": {"evidence_timezone": evidence}}, "events": []}), encoding="utf-8")
            self.assertEqual(_timeline_offset(path), dt.timedelta(hours=hours))


class ExportKindTests(unittest.TestCase):
    def test_time_class_follows_the_event_not_its_artifact(self) -> None:
        """A key LastWrite or a PCA event is no run ([MS-RRP] key LastWriteTime); the MFT-change time is not the content
        modification ([MS-FSCC] ChangeTime against LastWriteTime)."""
        for event_type, kind, expected in (
            ("artifact-execution-pca-last-written", "last-written", "observed"),
            ("artifact-execution-pca-event", "pca-event", "observed"),
            ("artifact-prefetch-file-volume-created", "volume-created", "created"),
            ("artifact-prefetch-file-run-2", "run-2", "executed"),
            ("artifact-bam-schema-entry-run", "run", "executed"),
            ("artifact-mft-record-si-mft-modified", "si-mft-modified", "changed"),
            ("file-mft-changed", "mft-changed", "changed"),
            ("artifact-mft-record-si-modified", "si-modified", "modified"),
            ("artifact-usn-journal-inventory-timeline-review-candidate-observed", "observed", "observed"),
            ("artifact-browser-download-download-started", "download-started", "downloaded"),
            ("eventlog-logon", "event", "event-created"),
            ("prefetch-executed", "", "executed"),
        ):
            with self.subTest(event_type=event_type):
                row = normalize_event({"timestamp": "2024-05-06T07:08:10+00:00", "event_type": event_type, "timestamp_kind": kind}, index=1)
                self.assertEqual((row["timestamp_kind"], row["source_timestamp_kind"]), (expected, kind))


if __name__ == "__main__":
    unittest.main()
