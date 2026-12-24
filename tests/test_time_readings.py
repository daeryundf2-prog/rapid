"""Readings of evidence times that name less than an instant: an open day/month order, a short offset, a day, a counter."""

from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from rapidtriage.api.app.row_conditions import parse_row_conditions, row_reading
from rapidtriage.artifacts.generic.provider import GenericDocumentArtifactProvider
from rapidtriage.artifacts.windows.eventlog import WindowsEventLogProvider
from rapidtriage.artifacts.windows.remote_access import (
    collect_third_party_remote_control_artifacts,
)
from rapidtriage.artifacts.windows.search_index.provider import (
    WindowsSearchIndexProvider,
)
from rapidtriage.core.case_export import _event_node
from rapidtriage.core.evidence_zone import field_time_zone
from rapidtriage.core.search_index.row_values import _detail_times
from rapidtriage.core.timeline import TimelineStats
from rapidtriage.core.timeline.artifact_events import extract_artifact_events
from rapidtriage.core.timeline.times import normalize_event_time
from rapidtriage.core.timeline_export import build_unified_timeline_export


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

    def exported(self, event: dict[str, object], **bounds: str) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
        with tempfile.TemporaryDirectory() as folder:
            timeline = Path(folder) / "timeline.json"
            timeline.write_text(json.dumps({"command": "timeline", "events": [event]}), encoding="utf-8")
            run = {"command": "run", "outputs": {"timeline": str(timeline)}}
            (Path(folder) / "rapidtriage-run-summary.json").write_text(json.dumps(run), encoding="utf-8")
            payload = build_unified_timeline_export(Path(folder), **bounds)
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
        self.assertEqual(self.counts(event, "2024-05-01T01:00:00Z", "2024-05-01T02:00:00Z", "+09:00"), (0, 1))
        self.assertEqual(self.counts(event, "2024-05-01T15:00:00Z", "2024-05-02", "+09:00"), (0, 0))

    def test_a_day_in_utc_is_not_decided_by_its_midnight(self) -> None:
        (event,) = events("linux-user-profile", {"password_last_changed_on": "2024-03-18"})
        self.assertEqual(self.counts(event, "2024-03-18", "2024-03-18"), (1, 0))
        self.assertEqual(self.counts(event, "2024-03-18T09:00:00Z", "2024-03-18T10:00:00Z"), (0, 1))
        self.assertEqual(self.counts(event, "2024-03-19", "2024-03-20"), (0, 0))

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


if __name__ == "__main__":
    unittest.main()
