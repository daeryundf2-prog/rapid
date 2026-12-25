"""Readings of evidence times that name less than an instant: an open day/month order, a short offset, a day, a counter."""

from __future__ import annotations

import datetime as dt
import importlib.util
import json
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path

from rapidtriage.api.app.evidence_sort import timeline_order
from rapidtriage.api.app.row_conditions import parse_row_conditions, row_reading
from rapidtriage.api.app.timeline_hist import build_timeline_histogram
from rapidtriage.artifacts.generic.desktop_ai import (
    collect_desktop_ai_conversation_candidates,
)
from rapidtriage.artifacts.generic.local_llm import (
    collect_local_llm_sqlite_prompt_candidates,
)
from rapidtriage.artifacts.generic.provider import GenericDocumentArtifactProvider
from rapidtriage.artifacts.windows.eventlog import WindowsEventLogProvider
from rapidtriage.artifacts.windows.remote_access import (
    collect_third_party_remote_control_artifacts,
)
from rapidtriage.artifacts.windows.search_index.provider import (
    WindowsSearchIndexProvider,
)
from rapidtriage.core.case_export import _event_node
from rapidtriage.core.evidence_zone import declared_time_zones, field_time_zone
from rapidtriage.core.filetime import LOCAL_TIMEZONE_LABELS
from rapidtriage.core.search_index.row_values import _detail_times
from rapidtriage.core.timeline import TimelineStats
from rapidtriage.core.timeline.artifact_events import extract_artifact_events
from rapidtriage.core.timeline.times import normalize_event_time
from rapidtriage.core.timeline.timezones import (
    TimeBasisCounts,
    build_timezone_disclosure,
)
from rapidtriage.core.timeline_export import build_unified_timeline_export

HAS_FASTAPI = importlib.util.find_spec("fastapi") is not None
ROOT = Path(__file__).resolve().parents[1]


def events(artifact_type: str, details: dict[str, object], stats: TimelineStats | None = None) -> list[dict[str, object]]:
    payload = {"kind": "k", "artifacts": [{"artifact_type": artifact_type, "path": "p", "details": details}]}
    return extract_artifact_events(payload, Path("a.json"), stats=stats)


class SlashDateTests(unittest.TestCase):
    """``03/05/2024`` is 5 March in the United States and 3 May in Britain; an export does not say which it means."""

    def collected(self, provider: type, artifact_type: str, name: str, text: str) -> tuple[list[tuple[object, object]], TimelineStats]:
        stats = TimelineStats()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / name
            path.write_text(text, encoding="utf-8")
            rows = [row.details for row in provider().collect(Path(folder)) if row.artifact_type == artifact_type]
        self.assertEqual(len(rows), 1)
        return [(event["timestamp"], event["timezone"]) for event in events(artifact_type, dict(rows[0]), stats)], stats

    def event_log(self, stamp: str) -> tuple[list[tuple[object, object]], TimelineStats]:
        header = "RecordNumber,EventRecordId,TimeCreated,EventId,Level,Provider,Channel,Computer"
        row = f"1,1,{stamp},4624,Info,Microsoft-Windows-Security-Auditing,Security,PC"
        return self.collected(WindowsEventLogProvider, "eventlog-event", "Security_EvtxECmd.csv", f"{header}\n{row}\n")

    def test_an_open_order_is_no_event_and_is_counted(self) -> None:
        found, stats = self.event_log("03/05/2024 10:00:00")
        self.assertEqual((found, sum(stats.unparseable.values())), ([], 1))
        text = "System.ItemPathDisplay,System.FileName,System.DateModified\nC:\\a.txt,a.txt,03/05/2024 10:00:00\n"
        found, stats = self.collected(WindowsSearchIndexProvider, "windows-search-index-entry", "windows-search-export.csv", text)
        self.assertEqual((found, sum(stats.unparseable.values())), ([], 1))

    def test_a_certain_order_names_no_zone(self) -> None:
        self.assertEqual(self.event_log("05/25/2024 10:00:00")[0], [("2024-05-25T10:00:00", "local-unknown")])
        self.assertEqual(self.event_log("25/05/2024 10:00:00")[0], [("2024-05-25T10:00:00", "local-unknown")])
        self.assertEqual(self.event_log("2024-05-03 10:00:00")[0], [("2024-05-03T10:00:00+00:00", "UTC")])

    def test_amcache_writes_the_month_first(self) -> None:
        (event,) = events("amcache-schema-row", {"decoded_values": {"InstallDate": "03/05/2024 10:00:00"}})
        self.assertEqual((event["timestamp"], event["timezone"]), ("2024-03-05T10:00:00", "local-unknown"))


class ShortOffsetTests(unittest.TestCase):
    def test_an_offset_is_applied_once_however_short_the_text_is(self) -> None:
        # WHY: 10:30 at UTC+09:00 is 01:30 UTC.
        for text, instant in (
            ("2024-01-15T10:30:00+09", "2024-01-15T01:30:00+00:00"),
            ("2024-01-15 10:30Z", "2024-01-15T10:30:00+00:00"),
            ("2024-01-15T10:30+09:00", "2024-01-15T01:30:00+00:00"),
        ):
            for zone in ("", "UTC", "local-unknown", "+09:00"):
                with self.subTest(text=text, zone=zone):
                    found = normalize_event_time(text, stats=None, event_type="", field_path="", timezone=zone)
                    self.assertEqual(found and found[:2], (instant, "UTC"))

    def test_a_date_or_a_clock_has_no_offset(self) -> None:
        for text in ("2024-01-15", "2024-01-15T10:30", "2024-01-15 10:30:00"):
            found = normalize_event_time(text, stats=None, event_type="", field_path="", timezone="")
            self.assertEqual(found and found[1], "local-unknown", text)


class DocumentClockTests(unittest.TestCase):
    def test_the_clock_of_a_document_without_an_offset_is_no_utc_time(self) -> None:
        """LibreOffice writes ``dc:date`` of ``meta.xml`` as local time without an offset."""
        meta = (
            '<office:document-meta xmlns:office="o" xmlns:dc="d" xmlns:meta="m"><office:meta><meta:creation-date>2024-05-01T01:00:00Z'
            "</meta:creation-date><dc:date>2024-05-01T10:00:00.120000000</dc:date></office:meta></office:document-meta>"
        )
        with tempfile.TemporaryDirectory() as folder:
            with zipfile.ZipFile(Path(folder) / "a.odt", "w") as archive:
                archive.writestr("mimetype", "application/vnd.oasis.opendocument.text")
                archive.writestr("meta.xml", meta)
            rows = [record.to_dict() for record in GenericDocumentArtifactProvider().collect(Path(folder))]
        (row,) = [row for row in rows if row["details"].get("modified_at")]
        self.assertTrue(row_reading(row, "artifacts")[1])
        self.assertFalse(parse_row_conditions(time_from="2024-05-01T09:00:00Z", time_to="2024-05-01T11:00:00Z").matches(row, "artifacts"))
        self.assertTrue(parse_row_conditions(hours="10-11", tz="Asia/Seoul").matches(row, "artifacts"))
        self.assertEqual(field_time_zone(row["artifact_type"], row["details"], "created_at"), None)


class LogClockTests(unittest.TestCase):
    def log_event(self, name: str, line: str) -> tuple[object, object]:
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / name
            log.parent.mkdir()
            log.write_text(line + "\n", encoding="utf-8")
            (record,) = collect_third_party_remote_control_artifacts(Path(folder))
        (event,) = events(record.artifact_type, dict(record.details))
        reading = row_reading(record.to_dict(), "artifacts")
        self.assertEqual(reading[1], event["timezone"] == "local-unknown", "the listing and the timeline agree")
        return event["timestamp"], event["timezone"]

    def test_an_offset_in_a_log_line_is_kept(self) -> None:
        line = "2026-05-14T10:15:20.123Z TeamViewer session connected to 123456789"
        self.assertEqual(self.log_event("TeamViewer/a.log", line), ("2026-05-14T10:15:20.123+00:00", "UTC"))
        # WHY: 10:15:20 at UTC+09:00 is 01:15:20 UTC.
        for offset in (" +09:00", "+0900"):
            line = f"[2026-05-14 10:15:20.123456{offset}] INFO [src/server.rs] rustdesk session connected"
            self.assertEqual(self.log_event("RustDesk/a.log", line), ("2026-05-14T01:15:20.123456+00:00", "UTC"))
        for written, instant in (
            ("10:15:20 UTC+09:00", "01:15:20"),
            ("10:15:20 GMT+0900", "01:15:20"),
            ("10:15:20 UTC+9", "01:15:20"),
            ("10:15:20 UTC +09:00", "01:15:20"),
            ("10:15:20 UTC", "10:15:20"),
            ("10:15:20z", "10:15:20"),
            ("10:15:20,123 +09:00", "01:15:20.123000"),
            ("10:15:20,123Z", "10:15:20.123"),
            ("10:15:20.123+09", "01:15:20.123000"),
            ("10:15:20 -0330", "13:45:20"),
        ):
            with self.subTest(written=written):
                found = self.log_event("TeamViewer/a.log", f"2026-05-14 {written} TeamViewer session connected")
                self.assertEqual((dt.datetime.fromisoformat(str(found[0])), found[1]), (dt.datetime.fromisoformat(f"2026-05-14T{instant}+00:00"), "UTC"))

    def test_other_text_after_a_log_time_is_no_zone(self) -> None:
        for rest in (
            r" Z:\share\a.docx file transfer", r"Z:\share\a.docx file transfer", " -1234", " - 1234", " +1500", " -1230", " +0917",
            "-10:30:45", " UTC+99", " UTC +9 users", "-05.5", " Zone 1",
        ):
            with self.subTest(rest=rest):
                found = self.log_event("TeamViewer/a.log", f"2026-05-14 10:15:20{rest} TeamViewer session connected")
                self.assertEqual(found, ("2026-05-14T10:15:20", "local-unknown"))

    def test_an_anydesk_trace_is_in_utc(self) -> None:
        line = "   info 2022-03-18 01:56:24.672      front   2428   7036 main - AnyDesk session connected"
        self.assertEqual(self.log_event("AnyDesk/ad.trace", line), ("2022-03-18T01:56:24.672000+00:00", "UTC"))
        self.assertEqual(self.log_event("AnyDesk/notes.log", line)[1], "local-unknown")

    def test_a_time_sqlite_filled_in_itself_is_utc(self) -> None:
        """SQLite, "CREATE TABLE" 3.2: CURRENT_TIMESTAMP is ``YYYY-MM-DD HH:MM:SS`` in UTC."""
        cases = (
            ("DEFAULT CURRENT_TIMESTAMP", "2024-05-01 10:00:00", "UTC"),
            ("DEFAULT (datetime('now'))", "2024-05-01 10:00:00", "UTC"),
            ("DEFAULT (datetime('now', 'localtime'))", "2024-05-01 10:00:00", "local-unknown"),
            ("", "2024-05-01 10:00:00", "local-unknown"),
            # WHY: evidence time: Not the notation of CURRENT_TIMESTAMP: the app wrote it.
            ("DEFAULT CURRENT_TIMESTAMP", "2024-05-01T10:00:00.5", "local-unknown"),
        )
        for collect, name in ((lambda path: collect_local_llm_sqlite_prompt_candidates(path=path, product="x"), "Library/Application Support/Jan/jan.db"), (lambda path: collect_desktop_ai_conversation_candidates(path=path, product="x", sqlite_profile={"message_table_candidates": [{"name": "messages", "columns": ["role", "content", "created_at"]}]}), "AppData/Roaming/Claude/chat.db")):
            for default, written, zone in cases:
                with self.subTest(name=name, default=default), tempfile.TemporaryDirectory() as folder:
                    path = Path(folder) / name
                    path.parent.mkdir(parents=True)
                    connection = sqlite3.connect(path)
                    connection.execute(f"CREATE TABLE messages (role TEXT, content TEXT, created_at DATETIME {default})")
                    connection.execute("INSERT INTO messages VALUES ('user', 'hello', ?)", (written,))
                    connection.commit()
                    connection.close()
                    rows = [record.to_dict() for record in collect(path) if record.details.get("created_at")]
                    self.assertEqual([row["details"]["created_at_timezone"] for row in rows], [zone])
                    self.assertEqual("created_at_timezone_basis" in rows[0]["details"], zone == "UTC")
                    in_range = parse_row_conditions(time_from="2024-05-01T09:30Z", time_to="2024-05-01T10:30Z").matches(rows[0], "artifacts")
                    self.assertEqual(bool(in_range), zone == "UTC")

    def test_a_remote_control_log_line_is_a_clock_of_unknown_zone(self) -> None:
        """TeamViewer writes ``YYYY/MM/DD`` in its log file, and no offset."""
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "TeamViewer" / "TeamViewer15_Logfile.log"
            log.parent.mkdir()
            log.write_text("2026/05/14 10:15:20.123  4242  4300 S0   TeamViewer session connected to 123456789\n", encoding="utf-8")
            (record,) = collect_third_party_remote_control_artifacts(Path(folder))
        (event,) = events(record.artifact_type, dict(record.details))
        self.assertEqual((event["timestamp"], event["timezone"]), ("2026-05-14T10:15:20.123000", "local-unknown"))
        self.assertEqual(field_time_zone(record.artifact_type, record.details, "timestamp"), "local-unknown")

    def test_the_local_visit_time_of_internet_explorer_is_local(self) -> None:
        # WHY: a daily history row holds both the UTC and the local time of one visit; the row's own time is the UTC one.
        details = {"timestamp": "2024-05-01T01:00:00+00:00", "timestamp_timezone": "UTC", "last_visited_local_at": "2024-05-01T10:00:00"}
        self.assertEqual(field_time_zone("browser-history", details, "last_visited_local_at"), "local-unknown")


class CounterTests(unittest.TestCase):
    def test_digits_in_a_time_column_are_no_day(self) -> None:
        self.assertEqual(_detail_times("x", {"cpu_time": "20240115", "elapsed_time": "19991231"}), [])
        self.assertEqual([time.wall for time in _detail_times("x", {"expires_at": "2024-01-15"})], ["2024-01-15"])


class RecordedDayTests(unittest.TestCase):
    """A recorded day has no time of day: it is no instant at its midnight."""

    def payload(self, rows: list[dict[str, object]], summary: dict[str, object] | None = None, **bounds: str) -> dict[str, object]:
        with tempfile.TemporaryDirectory() as folder:
            timeline = Path(folder) / "timeline.json"
            timeline.write_text(json.dumps({"command": "timeline", "events": rows, "summary": summary or {}}), encoding="utf-8")
            run = {"command": "run", "outputs": {"timeline": str(timeline)}}
            (Path(folder) / "rapidtriage-run-summary.json").write_text(json.dumps(run), encoding="utf-8")
            return build_unified_timeline_export(Path(folder), **bounds)

    def exported(self, event: dict[str, object], **bounds: str) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
        payload = self.payload([event], **bounds)
        return payload["events"], payload["zone_undetermined_events"]

    def counts(self, event: dict[str, object], start: str, end: str, zone: str | None = None) -> tuple[int, int]:
        bounds = {"start": start, "end": end, **({"assume_local_timezone": zone} if zone else {})}
        kept, listed = self.exported(event, **bounds)
        return len(kept), len(listed)

    def test_the_whole_day_can_fall_into_a_range(self) -> None:
        (event,) = events("windows-installed-program", {"install_date": "20240501"})
        # WHY: 1 May ends at 12:00 UTC of 2 May on a clock at UTC-12:00.
        self.assertEqual(self.counts(event, "2024-05-02T11:00:00Z", "2024-05-02T13:00:00Z"), (0, 1))
        self.assertEqual(self.counts(event, "2024-05-02T12:00:00Z", "2024-05-02T13:00:00Z"), (0, 0))

    def test_an_assumed_zone_gives_a_day_no_instant(self) -> None:
        (event,) = events("windows-installed-program", {"install_date": "20240501"})
        ((row,), _listed) = self.exported(event, assume_local_timezone="+09:00")
        self.assertNotIn("assumed_utc", row)
        self.assertEqual((row["assumed_timezone"], row["assumed_utc_status"]), ("+09:00", "date-only-no-instant"))
        self.assertEqual(self.counts(event, "2024-04-30T15:00:00Z", "2024-05-01T14:59", "+09:00"), (1, 0))
        self.assertEqual(self.counts(event, "2024-05-01T01:00:00Z", "2024-05-01T02:00:00Z", "+09:00"), (1, 0))
        self.assertEqual(self.counts(event, "2024-05-01T15:00:00Z", "2024-05-02", "+09:00"), (0, 0))

    def test_a_day_in_utc_is_not_decided_by_its_midnight(self) -> None:
        (event,) = events("linux-user-profile", {"password_last_changed_on": "2024-03-18"})
        self.assertEqual(self.counts(event, "2024-03-18", "2024-03-18"), (1, 0))
        self.assertEqual(self.counts(event, "2024-03-18T09:00:00Z", "2024-03-18T10:00:00Z"), (1, 0))
        self.assertEqual(self.counts(event, "2024-03-19", "2024-03-20"), (0, 0))

    def test_the_listing_and_the_export_give_a_day_the_same_range(self) -> None:
        (event,) = events("linux-user-profile", {"password_last_changed_on": "2024-03-18"})
        for start, end, inside in (
            ("2024-03-18T00:00:00Z", "2024-03-18T01:00:00Z", True),
            ("2024-03-18T04:00:00Z", "2024-03-18T06:00:00Z", True),
            ("2024-03-17T22:00:00Z", "2024-03-17T23:00:00Z", False),
            ("2024-03-19T00:00:00Z", "2024-03-19T01:00:00Z", False),
        ):
            with self.subTest(start=start):
                self.assertEqual(self.counts(event, start, end), (int(inside), 0))
                conditions = parse_row_conditions(time_from=start, time_to=end)
                self.assertEqual(conditions.matches(event, "timeline"), inside)
                chart = build_timeline_histogram({"events": [event]}, conditions=conditions)
                self.assertEqual((chart["matched_events"], chart["parsed_events"], chart["out_of_range_count"]), (int(inside), int(inside), 0))

    def test_a_day_is_exported_as_a_date_at_the_start_of_that_day(self) -> None:
        (utc,) = events("linux-user-profile", {"password_last_changed_on": "2024-03-18"})
        (local,) = events("windows-installed-program", {"install_date": "20240310"})
        midnight = {"timestamp": "2024-03-18T00:00:00+00:00", "timezone": "UTC", "source": "a", "event_type": "x"}
        ((row,), _listed) = self.exported(utc)
        self.assertEqual((row["timestamp"], row["zone_status"], row["timezone"]), ("2024-03-18", "date-only", "UTC"))
        payload = self.payload([midnight, utc, local], assume_local_timezone="+09:00")
        self.assertEqual([item["timestamp"] for item in payload["events"]], ["2024-03-10", "2024-03-18", midnight["timestamp"]])
        self.assertEqual((payload["summary"]["earliest_event_at"], payload["summary"]["latest_event_at"]), ("2024-03-10", midnight["timestamp"]))
        self.assertEqual(list(timeline_order([midnight, utc], "asc")), [1, 0])

    def test_the_case_export_writes_a_date(self) -> None:
        """XML Schema 1.1 Part 2, 3.3.7: ``xsd:dateTime`` has a time of day."""
        (event,) = events("windows-installed-program", {"install_date": "20240501"})
        row = {"id": 1, "citation_id": "E-1", "event_type": event["event_type"], "action": "", "source": "artifacts", "actor": "", "confidence": None}
        row |= {"timestamp": event["timestamp"], "timezone": event["timezone"], "timestamp_kind": event["timestamp_kind"], "description": event["summary"]}
        node = _event_node(row)
        self.assertNotIn("uco-action:startTime", node)
        self.assertEqual(node["rapidtriage:startDate"], {"@type": "xsd:date", "@value": "2024-05-01"})
        self.assertEqual(node["rapidtriage:timezone"], "local-unknown")
        clock = _event_node({**row, "description": "x"})
        self.assertEqual(clock["uco-action:startTime"], {"@type": "xsd:dateTime", "@value": "2024-05-01T00:00:00"})

    def test_a_timeline_of_older_rules_asks_for_a_new_run(self) -> None:
        (event,) = events("linux-user-profile", {"password_last_changed_on": "2024-03-18"})
        basis = TimeBasisCounts()
        basis.add(event)
        current = build_timezone_disclosure(None, basis)
        self.assertEqual(self.payload([event], {"timezone": current})["summary"]["warnings"], [])
        del current["time_reading_version"]
        (warning,) = self.payload([event], {"timezone": current})["summary"]["warnings"]
        self.assertIn("다시 처리", warning)


    @unittest.skipUnless(HAS_FASTAPI, "fastapi is required for API tests")
    def test_the_problem_list_names_such_a_run(self) -> None:
        from rapidtriage.api.app.run_problems import collect_problem_items
        from rapidtriage.core.jobs import RunJob

        def reasons(zone: dict[str, object]) -> list[object]:
            job = RunJob.__new__(RunJob)
            job.summary = {"disclosures": {"timezone": zone}}
            return [item["reason_id"] for item in collect_problem_items(None, "r", job) if item["reason_id"] == "outdated-times"]

        self.assertEqual(reasons({"storage": "UTC"}), ["outdated-times"])
        self.assertEqual((reasons(build_timezone_disclosure(None, TimeBasisCounts())), reasons({})), ([], []))


class ZoneParityTests(unittest.TestCase):
    """The console reads the zone of a record's time by the same rules and declarations (``evidenceZone.ts``)."""

    def test_the_console_has_the_declarations_of_the_timeline(self) -> None:
        table = ROOT / "frontend" / "src" / "utils" / "declaredTimeZones.json"
        if not table.is_file():
            self.skipTest("frontend sources are not part of this checkout")
        self.assertEqual(json.loads(table.read_text(encoding="utf-8")), declared_time_zones(), "write declared_time_zones() to the file")

    def test_both_sides_read_the_shared_records_alike(self) -> None:
        for case in json.loads((ROOT / "tests" / "fixtures" / "evidence-zone-parity.json").read_text(encoding="utf-8")):
            with self.subTest(case["name"]):
                if "field" in case:
                    local = field_time_zone(case["artifact_type"], case["details"], case["field"]) in LOCAL_TIMEZONE_LABELS
                else:
                    local = row_reading(case, "artifacts")[1]
                self.assertEqual(local, case["local"])


if __name__ == "__main__":
    unittest.main()
