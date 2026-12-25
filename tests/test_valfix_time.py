"""Times whose zone or time of day the evidence does not record, read by every consumer after the parser.

Expected values are worked out by hand from the format documents named in each test.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from rapidtriage.api.app.row_conditions import parse_row_conditions, row_reading
from rapidtriage.artifacts.cloud.activity import normalize_cloud_audit
from rapidtriage.artifacts.windows.system.app_activity import (
    build_activity_style_records,
)
from rapidtriage.artifacts.windows.system.setupapi_usb import (
    collect_setupapi_usb_artifacts,
    setupapi_usb_device_rows,
)
from rapidtriage.core.case import source_row_time, source_row_zone
from rapidtriage.core.case_db.time_analysis import with_labelled_offset
from rapidtriage.core.case_export import _file_record_node
from rapidtriage.core.case_report import build_case_report_markdown
from rapidtriage.core.derived.engine import _row_time
from rapidtriage.core.filetime import LOCAL_TIMEZONE_LABELS, is_date_only
from rapidtriage.core.installed_programs import build_installed_program_rows
from rapidtriage.core.search_index.build import build_search_index, index_meta
from rapidtriage.core.search_index.engine import (
    Budget,
    QueryRequest,
    run_query,
    session,
    sql_functions,
)
from rapidtriage.core.search_index.query import QueryError
from rapidtriage.core.search_index.row_values import _detail_times
from rapidtriage.core.search_index.schema import INDEX_FILE_NAME
from rapidtriage.core.timeline import (
    TIMELINE_FIELD_MAP,
    TimelineBuilder,
    TimelineStats,
    build_timeline_report,
    event_types,
    extract_file_events,
)
from rapidtriage.core.timeline.artifact_events import extract_artifact_events
from rapidtriage.core.timeline_export import build_unified_timeline_export
from rapidtriage.core.triage_rules import messenger, mobile  # noqa: F401
from rapidtriage.core.triage_rules.base import RULE_CLASSES, FlagContext, RowView
from rapidtriage.core.triage_rules.stage import limit_messages
from rapidtriage.core.user_activity import classify_row
from tests.search_index_fixture import build_fixture_run, write_kind

REPO = Path(__file__).resolve().parents[1]
WALL = "2024-03-05T08:00:00.000"


UNDETERMINED = "(증거에 적힌 현지 시각, 시간대 미확정)"


def reported_time(snapshot: dict[str, object]) -> str:
    """The time a case report prints for a bookmark whose output row cannot be read any more."""
    item = {"snapshot": snapshot, "evidence": {"name": "a", "path": "/e/a"}}
    report = build_case_report_markdown(run_summary={}, case_payload={}, submission_manifest={"items": [item]})
    (time,) = re.findall(r"^\| 기록 시각 \| (.*) \|$", report, re.MULTILINE)
    return time


def events(artifact_type: str, details: dict[str, object]) -> list[dict[str, object]]:
    payload = {"kind": "windows-registry", "artifacts": [{"artifact_type": artifact_type, "path": "p", "details": details}]}
    return extract_artifact_events(payload, Path("a.json"))


class SetupApiZoneTests(unittest.TestCase):
    """The ``time_stamp`` of a SetupAPI text log section is local time (Microsoft, Format of a Text Log Section Header)."""

    def test_device_row_says_that_its_time_has_no_zone(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "setupapi.dev.log"
            log.write_text("x", encoding="utf-8")
            device = {"device_id": "USB\\VID_0781&PID_5581\\1", "first_timestamp_hint": WALL, "last_timestamp_hint": WALL}
            (row,) = setupapi_usb_device_rows(log, {"devices": [device]})
        self.assertEqual((row.details["timestamp"], row.details["timestamp_timezone"]), (WALL, "local-unknown"))

    def test_time_conditions_do_not_read_it_as_utc(self) -> None:
        # WHY: 08:00 on an unknown clock is neither 08:00 nor 17:00 KST; a source record of an earlier output has no zone label.
        old = {"artifact_type": "usb-setupapi-device", "details": {"timestamp": WALL, "first_install_at": WALL}}
        self.assertTrue(row_reading(old, "artifacts")[1])
        window = parse_row_conditions(time_from="2024-03-05T16:55:00+09:00", time_to="2024-03-05T17:05:00+09:00")
        self.assertFalse(window.matches(old, "artifacts"))
        self.assertTrue(parse_row_conditions(hours="08-09", tz="Asia/Seoul").matches(old, "artifacts"))
        self.assertFalse(parse_row_conditions(hours="17-18", tz="Asia/Seoul").matches(old, "artifacts"))

    def test_user_activity_names_the_zone_of_the_time_it_quotes(self) -> None:
        row = classify_row("usb-setupapi-device", "windows-system", {"details": {"first_install_at": WALL, "product": "Stick"}})
        self.assertEqual((row.other_time, row.other_time_zone), (WALL, "local-unknown"))


class FieldZoneTests(unittest.TestCase):
    def test_a_field_label_outranks_the_declared_zone(self) -> None:
        details = {"message_timestamp": "2024-05-06T07:08:10+09:00", "edited_at": "2024-05-06T07:30:00", "edited_at_timezone": "local-unknown"}
        found = {event["timestamp_kind"]: (event["timestamp"], event["timezone"]) for event in events("mobile-message", details)}
        self.assertEqual(found, {"message": ("2024-05-05T22:08:10+00:00", "UTC"), "edited": ("2024-05-06T07:30:00", "local-unknown")})

    def test_console_knows_every_field_the_timeline_reads_as_a_wall_clock(self) -> None:
        source = (REPO / "frontend/src/utils/evidenceZone.ts").read_text(encoding="utf-8")
        listed = set(re.findall(r'"(\w+)"', source.split("WALL_CLOCK_FIELDS: ReadonlySet<string> = new Set([")[1].split("]")[0]))
        declared = {
            field.path
            for fields in TIMELINE_FIELD_MAP.values()
            for field in fields
            if (field.timezone in LOCAL_TIMEZONE_LABELS or not field.timezone) and re.fullmatch(r"\w+", field.path)
        }
        # WHY: ``timestamp`` and ``sent_at`` take the row's own label, because other types keep UTC timestamps under these keys.
        self.assertLessEqual(declared - {"timestamp", "sent_at"}, listed)


class SearchIndexZoneTests(unittest.TestCase):
    """14:00 on a clock of unknown zone is not 14:00Z (23:00 KST), and RFC 3339 4.4 leaves its instant open."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory()
        fixture = build_fixture_run(Path(cls.temp.name))
        summary, run_dir = fixture["summary"], fixture["run_dir"]
        rows = [{"artifact_type": "usb-setupapi-device", "path": "setupapi.dev.log", "details": {"product": "WALLSTICK"}}]
        summary["outputs"]["artifacts_windows-system"] = str(write_kind(run_dir, "windows-system", rows))
        timeline = Path(summary["outputs"]["timeline"])
        payload = json.loads(timeline.read_text(encoding="utf-8"))
        source = {"source_record": {"output": "artifacts_windows-system", "row_index": 0}}
        payload["events"] += [
            {"timestamp": "2025-05-28T14:00:00", "timezone": "local-unknown", "timestamp_kind": "first-install", "details": source},
            {"timestamp": "2025-05-02T00:00:00", "timezone": "local-unknown", "timestamp_kind": "installed", "details": {**source, "time_precision": "date"}},
        ]
        rows += [{"artifact_type": "linux-user-profile", "path": "shadow", "details": {"user": name}} for name in ("DAYUSER", "INSTANTUSER")]
        write_kind(run_dir, "windows-system", rows)
        for index, stamp, precision in ((1, "2025-05-28T00:00:00+00:00", {"time_precision": "date"}), (2, "2025-05-28T05:00:00+00:00", {})):
            details = {"source_record": {"output": "artifacts_windows-system", "row_index": index}, **precision}
            payload["events"].append({"timestamp": stamp, "timezone": "UTC", "timestamp_kind": "password-last-set", "details": details})
        timeline.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        files = Path(summary["outputs"]["files"])
        listing = json.loads(files.read_text(encoding="utf-8"))
        listing["candidates"].append({"path": "USBFAT.txt", "name": "USBFAT.txt", "size": 1, "fs_modified_at": "2025-05-28T14:00:00", "fs_accessed_at": "2025-05-28", "fs_timezone": "local-unknown"})
        files.write_text(json.dumps(listing, ensure_ascii=False), encoding="utf-8")
        build_search_index(run_dir, summary, run_id="r")
        cls.index = run_dir / INDEX_FILE_NAME
        cls.meta = index_meta(cls.index)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()

    def query(self, q: str) -> dict[str, object]:
        return run_query(self.index, self.meta, QueryRequest(q=q, collapse=False), budget=Budget(15))

    def test_the_time_is_returned_as_the_evidence_writes_it(self) -> None:
        found = {(row["ts"], row["ts_local"], row["ts_wall"]) for q in ("WALLSTICK", "USBFAT") for row in self.query(q)["rows"]}
        self.assertEqual(found, {(None, None, "2025-05-28T14:00:00"), (None, None, "2025-05-02"), (None, None, "2025-05-28")})

    def test_time_conditions_do_not_decide_it_and_say_so(self) -> None:
        # WHY: the timestamp of 05-02 lies outside this range at every UTC offset; the three of 05-28 do not say.
        for condition, undecided in (
            ("time:[2025-05-28T22:55 .. 2025-05-28T23:05]", 3), ("time:[2025-05-28T13:55 .. 2025-05-28T14:05]", 3),
            ("NOT time:[2025-05-28T13:55 .. 2025-05-28T14:05]", 3), ("afterhours:true", 5), ("afterhours:false", 5),
        ):
            with self.subTest(condition=condition):
                result = self.query(f"WALLSTICK {condition}")
                self.assertEqual([row["ts_wall"] for row in result["rows"]], ["2025-05-02"] if condition.startswith("NOT") else [])
                warnings = result["query"]["parsed"]["warnings"]
                self.assertTrue(any("시간대를 알 수 없는" in warning and f"{undecided}건" in warning for warning in warnings), warnings)

    def test_a_range_that_overlaps_a_recorded_day_finds_it(self) -> None:
        for bounds, inside in (
            ("2025-05-28 .. 2025-05-28", True),
            ("2025-05-28T04:00Z .. 2025-05-28T06:00Z", True),
            ("2025-05-28T23:59Z .. ", True),
            (" .. 2025-05-28T00:00Z", True),
            ("2025-05-27T20:00Z .. 2025-05-27T23:59Z", False),
            ("2025-05-29T00:00Z .. 2025-05-29T01:00Z", False),
        ):
            with self.subTest(bounds=bounds):
                for negation in ("", "NOT "):
                    result = self.query(f"DAYUSER {negation}time:[{bounds}]")
                    self.assertEqual([(row["ts"], row["ts_wall"], row["ts_zone"]) for row in result["rows"]], [(None, "2025-05-28", "UTC")] if inside != bool(negation) else [])
        for condition in ("afterhours:true", "afterhours:false"):
            result = self.query(f"DAYUSER {condition}")
            self.assertEqual(result["rows"], [])
            self.assertTrue(any("5건" in warning for warning in result["query"]["parsed"]["warnings"]))

    def test_a_recorded_day_sorts_at_the_start_of_the_day(self) -> None:
        for sort, order in (("ts", ["2025-05-28", None]), ("-ts", [None, "2025-05-28"])):
            for collapse in (True, False):
                request = QueryRequest(q="DAYUSER OR INSTANTUSER", sort=sort, collapse=collapse)
                rows = run_query(self.index, self.meta, request, budget=Budget(15))["rows"]
                self.assertEqual([row["ts_wall"] for row in rows], order)

    def test_a_range_that_holds_it_in_every_zone_finds_it(self) -> None:
        result = self.query("WALLSTICK time:[2025-05-27 .. 2025-05-30]")
        self.assertEqual([row["ts_wall"] for row in result["rows"]], ["2025-05-28T14:00:00"])
        self.assertFalse(any("시간대를 알 수 없는" in warning for warning in result["query"]["parsed"]["warnings"]))
        self.assertEqual(self.query("WALLSTICK NOT time:[2025-05-01 .. 2025-05-30]")["rows"], [])

    def test_many_undecided_times_cost_a_search_neither_its_rows_nor_its_time(self) -> None:
        calls = []

        def counted(text: object, windows: str) -> int | None:
            calls.append(text)
            return sql_functions.sx_wall(text, windows)

        many = Path(self.temp.name) / "many.db"
        shutil.copyfile(self.index, many)
        with closing(sqlite3.connect(many)) as connection, connection:
            first = connection.execute("SELECT MAX(doc_id) + 1 FROM search_doc").fetchone()[0]
            # WHY: files of a FAT volume keep a wall clock only; one copied folder gives many timestamps within minutes.
            connection.executemany(
                "INSERT INTO search_doc (doc_id, group_id, collection, locator, ts_wall) VALUES (?, ?, 'files', '/x', ?)",
                ((first + n, first + n, f"2025-05-28T12:{n // 60 % 60:02d}:{n % 60:02d}") for n in range(20_000)),
            )
        with mock.patch.object(session, "register_functions", lambda connection: connection.create_function("sx_wall", 2, counted)):
            # WHY: evidence time: The one row is the recorded day of a known zone, which overlaps the first range.
            for condition, rows in (("time:[2025-05-28T21:00 .. 2025-05-28T21:30]", 1), ("time:[2025-05-01 .. 2025-06-30]", 100)):
                calls.clear()
                result = run_query(many, self.meta, QueryRequest(q=condition, collapse=False), budget=Budget(15))
                warnings = [text for text in result["query"]["parsed"]["warnings"] if "시간대를 알 수 없는" in text]
                self.assertEqual((len(result["rows"]), result["truncated"]), (rows, False))
                self.assertEqual([("10,000건 이상" in text) for text in warnings], [True] if rows == 1 else [])
                self.assertLess(len(calls), 11_000)
            with mock.patch.object(session, "UNDECIDED_COUNT_SECONDS", 0.0), mock.patch.object(session, "PROGRESS_OPCODES", 100):
                result = run_query(many, self.meta, QueryRequest(q="time:[2025-05-28T21:00 .. 2025-05-28T21:30]"), budget=Budget(15))
            self.assertFalse(result["truncated"])
            self.assertTrue(any("세지 못함" in text for text in result["query"]["parsed"]["warnings"]))

    def test_a_reference_with_many_separate_times_searches_around_each(self) -> None:
        many = Path(self.temp.name) / "around.db"
        shutil.copyfile(self.index, many)
        start = dt.datetime(2025, 5, 1, tzinfo=dt.timezone.utc)
        with closing(sqlite3.connect(many)) as connection, connection:
            first = connection.execute("SELECT MAX(doc_id) + 1 FROM search_doc").fetchone()[0]
            # WHY: SQLite refuses an expression deeper than 1,000 and, before 3.48, a function with over 127 arguments;
            # one evidence record can carry more times than either allows as a flat condition.
            connection.executemany(
                "INSERT INTO search_doc (doc_id, group_id, collection, locator, ts) VALUES (?, ?, 'timeline', '/events/0', ?)",
                ((first + n, first, int((start + dt.timedelta(hours=n)).timestamp() * 1000)) for n in range(300)),
            )
        reads = []

        def counted(text: object, windows: str) -> int | None:
            reads.append(text)
            return sql_functions.sx_wall(text, windows)

        register = session.register_functions
        counting = mock.patch.object(session, "register_functions", lambda connection: (register(connection), connection.create_function("sx_wall", 2, counted)))
        with counting:
            run_query(many, self.meta, QueryRequest(q=f"WALLSTICK NOT around:({first}, 5m)", collapse=False), budget=Budget(15))
        # WHY: each evidence timestamp of unknown zone is read a few times, not once for each of the 256 windows.
        self.assertLess(len(reads), 100)
        for query, rows in ((f"around:({first}, 5m)", 256), (f"WALLSTICK NOT around:({first}, 5m)", 1)):
            with self.subTest(query=query):
                result = run_query(many, self.meta, QueryRequest(q=query, collapse=False, limit=500), budget=Budget(15))
                warnings = " ".join(result["query"]["parsed"]["warnings"])
                self.assertEqual(len(result["rows"]), rows)
                self.assertIn("256개 구간만", warnings)
                self.assertIn("시간대를 알 수 없는", warnings)

    def test_an_index_of_the_earlier_format_has_to_be_rebuilt(self) -> None:
        old = {**self.meta, "index_version": "search-index-v3"}
        with self.assertRaisesRegex(QueryError, "다시 만드세요"):
            run_query(self.index, old, QueryRequest(q="WALLSTICK"), budget=Budget(15))


class SearchDaylightTests(unittest.TestCase):
    """New York is UTC-05:00 in January and UTC-04:00 in July (TIME_ZONE_INFORMATION: ``DaylightBias`` applies in
    summer only), so the offset in force when the image was taken does not fit the other half of the year."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory()
        cls.indexes = {}
        for zone in ("Eastern Standard Time", "Unlisted Standard Time"):
            fixture = build_fixture_run(Path(cls.temp.name), zone.split()[0])
            summary, run_dir = fixture["summary"], fixture["run_dir"]
            rows = [
                {"artifact_type": "windows-timezone", "path": "SYSTEM", "details": {
                    "time_zone_key_name": zone, "utc_offset": "-04:00", "utc_offset_minutes": -240, "bias_minutes": 300,
                    "daylight_start": {"month": 3}, "dynamic_daylight_time_disabled": 0}},
                {"artifact_type": "windows-usb-device", "path": "SYSTEM", "details": {"product": "DSTSTICK"}},
            ]
            summary["outputs"]["artifacts_windows-registry"] = str(write_kind(run_dir, "windows-registry", rows))
            source = {"source_record": {"output": "artifacts_windows-registry", "row_index": 1}}
            stamps = ("2025-01-15T02:30:00", "2025-07-15T02:30:00")
            timeline = {"command": "timeline", "summary": {}, "events": [
                {"timestamp": f"{stamp}+00:00", "timezone": "UTC", "timestamp_kind": f"run-{index}", "details": source} for index, stamp in enumerate(stamps)]}
            Path(summary["outputs"]["timeline"]).write_text(json.dumps(timeline), encoding="utf-8")
            build_search_index(run_dir, summary, run_id=zone)
            cls.indexes[zone] = (run_dir / INDEX_FILE_NAME, index_meta(run_dir / INDEX_FILE_NAME))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()

    def query(self, q: str, zone: str = "Eastern Standard Time", **options: object) -> dict[str, object]:
        path, meta = self.indexes[zone]
        return run_query(path, meta, QueryRequest(q=q, collapse=False, sort="ts", **options), budget=Budget(15))

    def test_local_time_and_night_follow_the_season(self) -> None:
        shown = [row["ts_local"] for row in self.query("DSTSTICK")["rows"]]
        self.assertEqual(shown, ["2025-01-14T21:30:00.000-05:00", "2025-07-14T22:30:00.000-04:00"])
        # WHY: night starts at 22:00 on the evidence clock; the January timestamp is 21:30.
        self.assertEqual([row["ts"][:7] for row in self.query("DSTSTICK afterhours:true")["rows"]], ["2025-07"])
        self.assertEqual([row["ts"][:7] for row in self.query("DSTSTICK afterhours:false")["rows"]], ["2025-01"])

    def test_a_date_is_a_day_of_the_evidence_clock(self) -> None:
        self.assertEqual(len(self.query("DSTSTICK time:[2025-01-14T21:30 .. 2025-01-14T21:30]")["rows"]), 1)
        self.assertEqual(len(self.query("DSTSTICK time:[2025-01-14T22:30 .. 2025-01-14T22:30]")["rows"]), 0)

    def test_day_buckets_start_at_midnight_in_both_seasons(self) -> None:
        histogram = self.query("DSTSTICK", histogram="1d")["histogram"]
        filled = [(bucket["start"], bucket["count"]) for bucket in histogram["buckets"] if bucket["count"]]
        self.assertEqual(filled, [("2025-01-14T00:00:00.000-05:00", 1), ("2025-07-14T00:00:00.000-04:00", 1)])
        self.assertEqual(histogram["after_hours_count"], 1)

    def test_a_zone_without_known_rules_says_that_its_offset_is_fixed(self) -> None:
        result = self.query("DSTSTICK afterhours:true", zone="Unlisted Standard Time")
        self.assertTrue(any("서머타임" in warning and "-04:00" in warning for warning in result["query"]["parsed"]["warnings"]))


class TriageRuleZoneTests(unittest.TestCase):
    """A message export without offsets shows the clock of the phone: 16:00 is an afternoon in every zone."""

    @staticmethod
    def flagged(rule_id: str, start: str, ctx: FlagContext, suffix: str = "") -> list[dict[str, object]]:
        first = dt.datetime.fromisoformat(start)
        rule = RULE_CLASSES[rule_id]()
        for index in range(20):
            stamp = (first + dt.timedelta(minutes=index)).isoformat() + suffix
            zone = {} if suffix else {"timestamp_timezone": "local-unknown"}
            details = {"source_path": "sms.csv", "direction": "outgoing", "timestamp": stamp, **zone}
            row = {"artifact_type": "mobile-message", "path": "sms.csv", "details": details}
            rule.apply(RowView(kind="mobile-export", collection="artifacts", source_kind="mobile-export", index=index, row=row), ctx)
        return [result.evidence for _ref, result in rule.finalize(ctx)]

    def test_night_is_read_from_the_clock_the_record_shows(self) -> None:
        self.assertEqual(self.flagged("messenger.late_night_burst", "2024-05-06T16:00:00", FlagContext()), [])
        night = self.flagged("messenger.late_night_burst", "2024-05-06T01:00:00", FlagContext())
        self.assertEqual((len(night), night[0]["burst_start"]), (20, "2024-05-06T01:00:00"))
        # WHY: the same digits as a UTC timestamp are 10:00 and 01:00 KST, the +9 h the rule applies to an instant.
        self.assertEqual(self.flagged("messenger.late_night_burst", "2024-05-06T01:00:00", FlagContext(), "Z"), [])
        self.assertEqual(len(self.flagged("messenger.late_night_burst", "2024-05-06T16:00:00", FlagContext(), "Z")), 20)

    def test_the_incident_window_counts_what_it_cannot_decide(self) -> None:
        def window(start: str, end: str) -> FlagContext:
            return FlagContext(incident_start=dt.datetime.fromisoformat(start), incident_end=dt.datetime.fromisoformat(end))

        # WHY: 16:00 is inside 06:30Z-08:00Z for the offset +09:00 only, so the evidence does not say.
        narrow = window("2024-05-06T15:30:00+09:00", "2024-05-06T17:00:00+09:00")
        self.assertEqual(self.flagged("mobile.call_burst_event", "2024-05-06T16:00:00", narrow), [])
        self.assertEqual(narrow.incident_undetermined, 20)
        # WHY: every UTC offset from -12:00 to +14:00 keeps the timestamp inside this window.
        wide = window("2024-05-05T00:00:00+00:00", "2024-05-08T00:00:00+00:00")
        self.assertEqual((len(self.flagged("mobile.call_burst_event", "2024-05-06T16:00:00", wide)), wide.incident_undetermined), (20, 0))
        far = window("2024-06-01T00:00:00+00:00", "2024-06-02T00:00:00+00:00")
        self.assertEqual((self.flagged("mobile.call_burst_event", "2024-05-06T16:00:00", far), far.incident_undetermined), ([], 0))


class TimelineExportBoundTests(unittest.TestCase):
    STAMPS = ("2025-05-29T23:59:59", "2025-05-30T00:00:00", "2025-05-30T09:00:30", "2025-05-30T23:59:59.9999999", "2025-05-31T00:00:00")

    def exported(self, start: str, end: str) -> list[str]:
        with tempfile.TemporaryDirectory() as folder:
            timeline = Path(folder) / "timeline.json"
            events = [{"timestamp": f"{stamp}+00:00", "timezone": "UTC", "path": stamp} for stamp in self.STAMPS]
            timeline.write_text(json.dumps({"command": "timeline", "events": events}), encoding="utf-8")
            run = {"command": "run", "outputs": {"timeline": str(timeline)}}
            (Path(folder) / "rapidtriage-run-summary.json").write_text(json.dumps(run), encoding="utf-8")
            return [event["path"] for event in build_unified_timeline_export(Path(folder), start=start, end=end)["events"]]

    def test_the_end_covers_the_unit_it_is_written_to(self) -> None:
        self.assertEqual(self.exported("2025-05-30", "2025-05-30"), list(self.STAMPS[1:4]))
        self.assertEqual(self.exported("2025-05-30T09:00", "2025-05-30T09:00"), [self.STAMPS[2]])
        self.assertEqual(self.exported("2025-05-30T00:00:00.000", "2025-05-30T00:00:00.000"), [self.STAMPS[1]])


class MergedEventTypeTests(unittest.TestCase):
    """A file created and last written in one instant has both times, though the timeline lists one event."""

    def setUp(self) -> None:
        same, later = "2025-05-28T01:00:00+00:00", "2025-05-28T02:00:00+00:00"
        rows = [
            {"path": name, "time_origin": "filesystem", "fs_created_at": same, "fs_modified_at": modified}
            for name, modified in (("a.docx", same), ("b.docx", later))
        ]
        builder = TimelineBuilder(TimelineStats())
        builder.extend(extract_file_events({"candidates": rows}, Path("f.json")))
        self.events = builder.events()

    def test_a_type_condition_finds_the_merged_time(self) -> None:
        self.assertEqual([event_types(event) for event in self.events], [("file-created", "file-modified"), ("file-created",), ("file-modified",)])
        with tempfile.TemporaryDirectory() as folder:
            timeline = Path(folder) / "timeline.json"
            timeline.write_text(json.dumps({"command": "timeline", "events": self.events}), encoding="utf-8")
            run = {"command": "run", "outputs": {"timeline": str(timeline)}}
            (Path(folder) / "rapidtriage-run-summary.json").write_text(json.dumps(run), encoding="utf-8")
            exported = build_unified_timeline_export(Path(folder), event_type="file-modified")["events"]
        self.assertEqual([event["path"] for event in exported], ["a.docx", "b.docx"])

    def test_the_report_states_the_merged_count(self) -> None:
        summary = {"event_type_counts": {"file-created": 2, "file-modified": 1}, "merged_event_type_counts": {"file-modified": 1}}
        report = build_timeline_report({"summary": summary, "events": self.events})
        self.assertIn("- `file-modified`: 1 (같은 시각의 다른 종류 이벤트에 합쳐진 1건 별도)", report)


class ReportAndExportTests(unittest.TestCase):
    def test_the_case_report_says_what_a_bookmarked_time_leaves_open(self) -> None:
        for stamp, shown in (
            ("2024-03-05T08:00:00", f"2024-03-05 08:00:00 {UNDETERMINED}"),
            ("2024-05-01", "2024-05-01 (날짜만 기록됨)"),
            ("2024-03-05T08:00:00Z", "2024-03-05 17:00:00 (KST, UTC+09:00) / 2024-03-05 08:00:00 (UTC)"),
        ):
            with self.subTest(stamp=stamp):
                self.assertEqual(reported_time({"timestamp": stamp}), shown)
        day = {"timestamp": "2024-05-01T00:00:00", "timezone": "local-unknown", "details": {"time_precision": "date"}}
        self.assertEqual(source_row_time(day), "2024-05-01")

    def test_a_recorded_day_is_no_xsd_date_time(self) -> None:
        """XML Schema 1.1 Part 2, 3.3.7: the ``T`` and the time of day of ``xsd:dateTime`` are required."""
        row = dict.fromkeys(("extension", "size_bytes", "hash_md5", "hash_sha1", "hash_sha256", "mime_type", "source_offset", "created_at", "changed_at"))
        row |= {"id": 1, "citation_id": "F-1", "path": "a.txt", "is_deleted": 0, "is_recovered": 0, "modified_at": "2024-05-01T12:34:56", "accessed_at": "2024-05-02"}
        node = _file_record_node(row)
        self.assertEqual(node["rapidtriage:accessedTimeDate"], {"@type": "xsd:date", "@value": "2024-05-02"})
        facet = node["uco-core:hasFacet"][0]
        self.assertNotIn("uco-observable:accessedTime", facet)
        self.assertEqual(facet["uco-observable:modifiedTime"], {"@type": "xsd:dateTime", "@value": "2024-05-01T12:34:56"})

    def test_an_offset_label_is_applied(self) -> None:
        # WHY: 07:08:10 at UTC+09:00 is 22:08:10 UTC of the day before.
        self.assertEqual(with_labelled_offset("2024-05-06T07:08:10", "+09:00"), "2024-05-06T07:08:10+09:00")
        self.assertEqual(with_labelled_offset("2024-05-06T07:08:10Z", "+09:00"), "2024-05-06T07:08:10Z")
        self.assertEqual(with_labelled_offset("2024-05-06T07:08:10", "local-unknown"), "2024-05-06T07:08:10")


class MobileTimelineTests(unittest.TestCase):
    def test_calls_and_places_are_events(self) -> None:
        (call,) = events("mobile-call", {"timestamp": "2024-05-06T07:08:10+09:00", "phone_number": "1"})
        self.assertEqual((call["event_type"], call["timestamp"]), ("artifact-mobile-call-call", "2024-05-05T22:08:10+00:00"))
        (place,) = events("mobile-location", {"timestamp": "2024-05-06T07:08:10", "timestamp_timezone": "local-unknown", "latitude": 1})
        self.assertEqual((place["timestamp"], place["timezone"]), ("2024-05-06T07:08:10", "local-unknown"))


class RunCountTests(unittest.TestCase):
    """Prefetch and UserAssist each count a program's runs: five runs are recorded twice, not ten times."""

    def test_counts_of_two_sources_are_not_added(self) -> None:
        traces = [
            {"artifact_type": "prefetch-file", "executable_hint": "TOOL.EXE", "run_count": 5, "timestamp": "2024-05-02T00:00:00+00:00"},
            {"artifact_type": "userassist-schema-entry", "executable_path": "C:\\Tools\\tool.exe", "run_counter": 5, "timestamp": "2024-05-02T00:00:00+00:00"},
        ]
        (both,) = build_installed_program_rows([], traces)
        self.assertEqual((both.run_counts, both.run_count), ({"Prefetch": 5, "UserAssist": 5}, None))
        (one,) = build_installed_program_rows([], traces[:1])
        self.assertEqual((one.run_counts, one.run_count), ({"Prefetch": 5}, 5))


class RecordedDayRuleTests(unittest.TestCase):
    """A day without a time of day has no hour, no place in a 30 minute window and no order within its day."""

    @staticmethod
    def hits(rule_id: str, stamps: list[str], ctx: FlagContext) -> int:
        rule = RULE_CLASSES[rule_id]()
        for index, stamp in enumerate(stamps):
            details = {"source_path": "sms.csv", "message_id": index, "direction": "outgoing", "timestamp": stamp, "timestamp_timezone": "local-unknown"}
            row = {"artifact_type": "mobile-message", "path": "sms.csv", "details": details}
            rule.apply(RowView(kind="mobile-export", collection="artifacts", source_kind="mobile-export", index=index, row=row), ctx)
        return len(list(rule.finalize(ctx)))

    def test_days_are_no_night_burst_and_no_reversed_order(self) -> None:
        days = ["2024-01-15"] * 20
        self.assertEqual(self.hits("messenger.late_night_burst", days, FlagContext()), 0)
        self.assertEqual(self.hits("mobile.call_burst_event", days, FlagContext()), 0)
        self.assertEqual(self.hits("messenger.time_regression", ["2024-01-15T10:30:00", "2024-01-15"], FlagContext()), 0)
        self.assertEqual(self.hits("messenger.time_regression", ["2024-01-15T10:30:00", "2024-01-15", "2024-01-15T09:30:00"], FlagContext()), 1)

    def test_a_message_without_a_zone_hides_no_reversed_order(self) -> None:
        def flagged(*stamps: str) -> tuple[int, list[str]]:
            ctx = FlagContext()
            hits = self.hits("messenger.time_regression", list(stamps), ctx)
            return hits, limit_messages({"rule_limits": ctx.shared.get("rule_limits")})

        hits, said = flagged("2024-01-15T10:00:00Z", "2024-01-15T12:00:00", "2024-01-15T09:00:00Z")
        self.assertEqual((hits, len(said)), (1, 1))
        self.assertIn("messenger.time_regression 2건", said[0])
        # WHY: no UTC offset moves a timestamp by more than 14 hours, so a distance of two days is decided.
        self.assertEqual(flagged("2024-01-15T10:00:00Z", "2024-01-13T10:00:00"), (1, []))
        self.assertEqual(flagged("2024-01-15T10:00:00Z", "2024-01-17T10:00:00"), (0, []))
        # WHY: 13 hours before the UTC timestamp is earlier at every offset (at most +12 h back); 13 hours after it is not later.
        self.assertEqual(flagged("2024-01-15T10:00:00Z", "2024-01-14T21:00:00"), (1, []))
        self.assertEqual(flagged("2024-01-15T10:00:00Z", "2024-01-15T23:00:00")[0], 0)
        self.assertEqual(len(flagged("2024-01-15T10:00:00Z", "2024-01-15T23:00:00")[1]), 1)
        self.assertEqual(flagged("2024-01-15T10:00:00", "2024-01-14T21:00:00Z")[0], 0)

    def test_a_day_is_inside_a_window_only_as_a_whole(self) -> None:
        day = RowView(kind="k", collection="artifacts", source_kind="k", index=0, row={"details": {"timestamp": "2024-01-15", "timestamp_timezone": "local-unknown"}}).time("timestamp")
        at = dt.datetime.fromisoformat
        # WHY: at UTC-12:00 the day ends at 2024-01-16T12:00Z, at UTC+14:00 it starts at 2024-01-14T10:00Z.
        self.assertTrue(FlagContext(incident_start=at("2024-01-14T10:00:00+00:00"), incident_end=at("2024-01-16T12:00:00+00:00")).in_incident(day))
        partly = FlagContext(incident_start=at("2024-01-14T10:00:00+00:00"), incident_end=at("2024-01-16T11:00:00+00:00"))
        self.assertEqual((partly.in_incident(day), partly.incident_undetermined), (False, 1))

    def test_a_time_that_several_rules_ask_about_is_one_time(self) -> None:
        at = dt.datetime.fromisoformat
        ctx = FlagContext(incident_start=at("2024-01-15T08:00:00+00:00"), incident_end=at("2024-01-15T10:00:00+00:00"))
        details = {"device_class": "Keyboard", "friendly_name": "HID Keyboard", "timestamp_timezone": "local-unknown"}
        rows = [{"artifact_type": "usb-setupapi-device", "path": "s.log", "details": {**details, "first_install_at": "2024-01-15T09:00:00"}}] * 2
        for index, row in enumerate(rows):
            view = RowView(kind="windows-system", collection="artifacts", source_kind="windows-system", index=index, row=row)
            for rule_id in ("usb.new_device", "usb.non_storage_hid"):
                RULE_CLASSES[rule_id]().apply(view, ctx)
        self.assertEqual(ctx.incident_undetermined, 2)

    def test_the_undetermined_count_is_reported(self) -> None:
        self.assertEqual(limit_messages({"incident_window": {"zone_undetermined_times": 20}}), ["시간대를 알 수 없어 사건 시간대 안인지 판정하지 못한 시각: 20건"])
        self.assertEqual(limit_messages({"incident_window": {"zone_undetermined_times": 0}}), [])


class RowZoneStatementTests(unittest.TestCase):
    def test_the_log_level_setupapi_row_states_its_zone(self) -> None:
        body = ">>>  [Device Install - USB\\VID_0781&PID_5581\\1]\n>>>  Section start 2024/03/05 08:00:00.000\n<<<  Section end 2024/03/05 08:00:01.000\n"
        for text, zone in ((body, "local-unknown"), ("dvi: USB\\VID_0781&PID_5581\\1\n", "UTC")):
            with self.subTest(zone=zone), tempfile.TemporaryDirectory() as folder:
                (Path(folder) / "setupapi.dev.log").write_text(text, encoding="utf-8")
                row = next(iter(collect_setupapi_usb_artifacts(Path(folder))))
                self.assertEqual((row.artifact_type, row.details["timestamp_timezone"]), ("usb-setupapi-device-install-candidate", zone))
                item = {"artifact_type": row.artifact_type, "details": row.details}
                self.assertEqual(row_reading(item, "artifacts")[1], zone == "local-unknown")

    def test_a_bookmarked_utc_time_is_not_called_undetermined(self) -> None:
        for zone, shown in (
            ("UTC", "2025-10-18 16:07:02 (KST, UTC+09:00) / 2025-10-18 07:07:02 (UTC)"),
            ("local-unknown", f"2025-10-18 07:07:02 {UNDETERMINED}"),
        ):
            with self.subTest(zone=zone):
                item = {"artifact_type": "av-detection-log", "details": {"timestamp": "2025-10-18 07:07:02", "timestamp_timezone": zone}}
                self.assertEqual(source_row_zone(item), zone)
                snapshot = {"timestamp": source_row_time(item), "time_zone": source_row_zone(item)}
                self.assertEqual(reported_time(snapshot), shown)
        self.assertIsNone(source_row_zone({"timestamp": "2024-01-15T01:30:00+00:00", "timezone": "UTC"}))
        self.assertEqual(source_row_zone({"fs_modified_at": "2024-01-15T10:30:00", "fs_timezone": "local-unknown"}), "local-unknown")

    def test_a_derived_sighting_needs_an_instant(self) -> None:
        plan = SimpleNamespace(time_keys=(("sent_at",),))
        wall = {"sent_at": "2024-01-15T10:30:00", "sent_at_timezone": "local-unknown"}
        self.assertIsNone(_row_time(wall, plan, "email-message"))
        self.assertIsNone(_row_time({"sent_at": "2024-01-15"}, plan, "email-message"))
        self.assertEqual(_row_time({"sent_at": "2024-01-15T10:30:00+09:00"}, plan, "email-message"), dt.datetime(2024, 1, 15, 1, 30, tzinfo=dt.timezone.utc))

    def test_an_audit_row_without_its_detail_columns_is_utc(self) -> None:
        """Office 365 Management Activity API, common schema: CreationTime is the UTC date and time of the action."""
        row = {"CreationTime": "2024-01-15T01:30:00", "Operation": "FileDeleted", "UserId": "kim@c.com"}
        self.assertEqual(normalize_cloud_audit(row, source_path="/x/m365/audit/a.json")["timestamp"], "2024-01-15T01:30:00+00:00")
        self.assertEqual(normalize_cloud_audit(row, source_path="/x/other/a.json")["timestamp_timezone"], "local-unknown")


class ActivityRowZoneTests(unittest.TestCase):
    def test_an_activity_time_without_an_offset_is_no_utc_time(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "Users/kim/AppData/Local/ConnectedDevicesPlatform/L.kim/ActivitiesCache.db"
            path.parent.mkdir(parents=True)
            with closing(sqlite3.connect(path)) as connection:
                connection.execute("CREATE TABLE Activity(Id TEXT, AppId TEXT, StartTime)")
                connection.executemany("INSERT INTO Activity VALUES(?, 'x', ?)", [("a", "2024-01-15 10:30:00"), ("b", 1705282200)])
                connection.commit()
            rows = build_activity_style_records(path, "activities-cache-db", "activities-cache-sqlite", Path(folder))
            times = [_detail_times(row.artifact_type, row.details) for row in rows if row.artifact_type == "activities-cache-row-candidate"]
        # WHY: timestamp 1705282200 is 2024-01-15T01:30:00Z; the text names no instant.
        self.assertEqual([(time.millis, time.wall) for (time,) in times], [(None, "2024-01-15T10:30:00"), (1705282200000, "")])


class DateOnlyTests(unittest.TestCase):
    """Uninstall ``InstallDate`` is ``YYYYMMDD`` and shadow(5) counts days: neither records a time of day."""

    def test_eight_digits_that_are_no_calendar_day(self) -> None:
        for text in ("20240131", "19991231", "2024-01-31", "2024-02-29"):
            self.assertTrue(is_date_only(text), text)
        for text in ("12345678", "99999999", "00000000", "20241345", "20230229", "2024-13-45", "2024-1-031", "2024-+1-01"):
            with self.subTest(text=text):
                self.assertFalse(is_date_only(text))
                self.assertEqual(_detail_times("x", {"elapsed_time": text}), [])

    def test_an_install_day_is_not_an_event_at_midnight(self) -> None:
        (event,) = events("windows-installed-program", {"install_date": "20240501", "display_name": "x"})
        self.assertEqual((event["timestamp"], event["details"]["time_precision"]), ("2024-05-01T00:00:00", "date"))
        self.assertIn("날짜만 기록됨", event["summary"])
        # WHY: 2024-05-01 is a Wednesday, and the evidence holds no hour that could be outside office hours.
        self.assertFalse(parse_row_conditions(offhours=True, tz="Asia/Seoul").matches(event, "timeline"))
        self.assertFalse(parse_row_conditions(hours="00-01").matches(event, "timeline"))
        self.assertTrue(parse_row_conditions(weekday=["wed"], tz="America/New_York").matches(event, "timeline"))

    def test_a_weekend_install_day_is_outside_office_days(self) -> None:
        (event,) = events("windows-installed-program", {"install_date": "2024-05-04"})
        self.assertTrue(parse_row_conditions(offhours=True).matches(event, "timeline"))

    def test_a_recorded_midnight_stays_a_time(self) -> None:
        (event,) = events("windows-service-config", {"key_last_written_at": "2024-05-01T00:00:00+00:00"})
        self.assertNotIn("time_precision", event["details"])
        self.assertTrue(parse_row_conditions(hours="00-01").matches(event, "timeline"))


if __name__ == "__main__":
    unittest.main()
