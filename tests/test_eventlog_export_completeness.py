"""D12: exported XML/JSONL event inputs keep their structure, locations and hashes.

- Same-named ``EventData/Data`` elements keep every value in document order.
- JSONL rows carry their physical line; unparsable lines are counted with
  their positions instead of disappearing.
- An unreadable export file is reported (file name, cause, missing rows)
  and counted as a parser error while its readable sibling keeps its rows.
- An ``.xml`` is only read as an event log when its first element says it is
  one: an application resource with "event" in its name is skipped, while a
  damaged export keeps its own parser-error reason.
- The triage projection links every event to an ``eventlog-file`` row that
  carries the export file's SHA-256.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows import eventlog
from rapidtriage.artifacts.windows.eventlog import WindowsEventLogProvider
from rapidtriage.core.artifacts import run_artifact_collection

LOGS = Path("Windows/System32/winevt/Logs")


def triage_rows(root: Path) -> list:
    return list(WindowsEventLogProvider(record_detail="triage", structure_rows=False).collect(root))


def of_type(rows: list, artifact_type: str) -> list[dict]:
    return [row.details for row in rows if row.artifact_type == artifact_type]


def xml_event(record_id: int, data: str = "") -> str:
    return (
        f"<Event><System><Provider Name=\"D12Fixture\"/><EventID>1</EventID><EventRecordID>{record_id}</EventRecordID>"
        f"<Channel>Application</Channel></System><EventData>{data}</EventData></Event>"
    )


class EventlogExportCompletenessTests(unittest.TestCase):
    def test_xml_data_keeps_order_duplicates_and_unnamed_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = (
                '<Data Name="Item">alpha</Data><Data Name="Item">beta</Data><Data>gamma</Data>'
                '<Data Name="">delta</Data><Data Name="Other">x</Data>'
            )
            (root / "events.xml").write_text(f"<Events>{xml_event(1, data)}</Events>", encoding="utf-8")
            (event,) = of_type(triage_rows(root), "eventlog-event")
        self.assertEqual(
            event["event_data_items"],
            [
                {"name": "Item", "value": "alpha"},
                {"name": "Item", "value": "beta"},
                {"name": "", "value": "gamma"},
                {"name": "", "value": "delta"},
                {"name": "Other", "value": "x"},
            ],
        )
        self.assertEqual(event["event_data_duplicate_names"], ["Item"])

    def test_jsonl_rows_keep_physical_lines_and_failed_lines_are_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "events.jsonl"
            path.write_text(
                '{"EventID": 1, "EventRecordID": 1}\n{"EventID":\n{"EventID": 2, "EventRecordID": 3}\n',
                encoding="utf-8",
            )
            rows = triage_rows(root)
        events = of_type(rows, "eventlog-event")
        self.assertEqual([event["record_id"] for event in events], ["1", "3"])
        self.assertEqual([event["source_line_number"] for event in events], [1, 3])
        self.assertEqual([event["source_index"] for event in events], [0, 1])
        (file_row,) = of_type(rows, "eventlog-file")
        self.assertEqual(file_row["export_read_status"], "partial")
        self.assertEqual(file_row["export_row_count"], 2)
        self.assertEqual(file_row["export_failed_row_count"], 1)
        self.assertEqual(file_row["export_missing_row_count"], 1)
        self.assertEqual([item["line"] for item in file_row["export_failed_locations"]], [2])
        self.assertTrue(file_row["parser_error"])

    def test_unreadable_export_is_reported_and_sibling_rows_are_kept(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            logs = root / LOGS
            logs.mkdir(parents=True)
            unreadable, readable = logs / "events0.xml", logs / "events1.xml"
            unreadable.write_text(f"<Events>{xml_event(1)}</Events>", encoding="ascii")
            readable.write_text(f"<Events>{xml_event(2)}</Events>", encoding="ascii")
            parse = eventlog.exports.safe_xml_parse

            def sharing_violation(path):
                if Path(path).name == unreadable.name:
                    raise PermissionError("synthetic sharing violation")
                return parse(path)

            with mock.patch.object(eventlog.exports, "safe_xml_parse", side_effect=sharing_violation):
                payload = run_artifact_collection(root, kind="eventlog", use_cache=False)

        events = [row for row in payload["artifacts"] if row["artifact_type"] == "eventlog-event"]
        self.assertEqual([row["details"]["record_id"] for row in events], ["2"])
        self.assertEqual(payload["summary"]["parser_error_count"], 1)
        (error,) = payload["parser_errors"]
        self.assertTrue(error["path"].endswith("events0.xml"))
        self.assertEqual(error["error_type"], "PermissionError")
        self.assertIn("events0.xml", error["message"])
        self.assertIn("synthetic sharing violation", error["message"])
        self.assertIn("unknown number", error["message"])
        files = {
            Path(row["details"]["source_path"]).name: row["details"]
            for row in payload["artifacts"]
            if row["artifact_type"] == "eventlog-file"
        }
        self.assertEqual(files["events0.xml"]["export_read_status"], "unreadable")
        self.assertIsNone(files["events0.xml"]["export_missing_row_count"])
        self.assertEqual(files["events1.xml"]["export_read_status"], "complete")
        (summary,) = [row["details"] for row in payload["artifacts"] if row["artifact_type"] == "eventlog-summary"]
        self.assertEqual(summary["export_read_error_count"], 1)

    def test_triage_events_link_to_a_file_row_with_the_export_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "events.xml"
            path.write_text(f"<Events>{xml_event(1)}{xml_event(2)}</Events>", encoding="utf-8")
            expected = hashlib.sha256(path.read_bytes()).hexdigest()
            rows = triage_rows(root)
        file_rows = {row["source_path"]: row for row in of_type(rows, "eventlog-file")}
        events = of_type(rows, "eventlog-event")
        self.assertEqual(len(events), 2)
        for event in events:
            self.assertNotIn("source_hashes", event)
            self.assertEqual(file_rows[event["source_path"]]["source_hashes"]["sha256"], expected)
        self.assertEqual(next(iter(file_rows.values()))["export_read_status"], "complete")

    def test_a_json_file_without_event_fields_is_no_damaged_event_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "stoppedEvent.i18n.json").write_text('/* Copyright */\n{\n\t"reason.step": "단계",\n}', encoding="utf-8")
            (root / "events.json").write_text('[{"EventID": 4624, "Channel": "Security"}, {"EventID": 46', encoding="utf-8")
            payload = run_artifact_collection(root, kind="eventlog", use_cache=False)
        self.assertEqual([Path(error["path"]).name for error in payload["parser_errors"]], ["events.json"])
        files = [Path(row["path"]).name for row in payload["artifacts"] if row["artifact_type"] == "eventlog-file"]
        self.assertEqual(files, ["events.json"])

    def test_application_resource_xml_is_not_read_as_an_event_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            logs = root / LOGS
            logs.mkdir(parents=True)
            (logs / "events.xml").write_text(f"<Events>{xml_event(1)}</Events>", encoding="utf-8")
            resources = root / "Program Files" / "WindowsApps" / "Calendar" / "Views"
            resources.mkdir(parents=True)
            (resources / "CalendarEventColorPickerDropdownView.xml").write_text(
                '<UserControl xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation">'
                '<Grid><TextBlock Text="Event"/></Grid></UserControl>',
                encoding="utf-8",
            )
            # Compiled view resource kept under an .xml name: not XML at all.
            (resources / "CalendarPreviewEvent.xml").write_bytes(b"\x00\x01XBF\x00\xff<Event")
            payload = run_artifact_collection(root, kind="eventlog", use_cache=False)

        self.assertEqual(payload["parser_errors"], [])
        self.assertEqual(payload["summary"]["parser_error_count"], 0)
        events = [row for row in payload["artifacts"] if row["artifact_type"] == "eventlog-event"]
        self.assertEqual([row["details"]["record_id"] for row in events], ["1"])
        files = sorted(
            Path(row["details"]["source_path"]).name
            for row in payload["artifacts"]
            if row["artifact_type"] == "eventlog-file"
        )
        self.assertEqual(files, ["events.xml"])

    def test_npm_package_json_is_not_read_as_an_event_log(self) -> None:
        """XML 쪽과 같은 원칙을 JSON 에도 적용한다.

        실제 사건 수집에서 eventlog-event 195건이 전부 node_modules 안의 package.json
        이었다. EVENT_EXPORT_HINTS 의 "event" 가 경로 전체에서 걸려(@aws-sdk/
        eventstream-handler-node) npm 메타데이터가 이벤트 행이 됐다. 채널·계정·로그온
        유형이 전부 빈 열로 나와 분석관이 이벤트 로그를 열면 npm 패키지 목록을 본다.
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            logs = root / LOGS
            logs.mkdir(parents=True)
            (logs / "events.xml").write_text(f"<Events>{xml_event(1)}</Events>", encoding="utf-8")
            modules = root / "app" / "node_modules" / "@aws-sdk" / "eventstream-handler-node"
            modules.mkdir(parents=True)
            (modules / "package.json").write_text(
                '{"name": "@aws-sdk/eventstream-handler-node", "version": "3.1.0", "license": "Apache-2.0"}',
                encoding="utf-8",
            )
            # 진짜 내보내기는 같은 경로 규칙으로 발견되고 그대로 읽혀야 한다.
            export = root / "triage" / "hayabusa-events.jsonl"
            export.parent.mkdir(parents=True)
            export.write_text(
                '{"EventID": 4624, "Channel": "Security", "Computer": "PC1", "TimeCreated": "2026-01-01T00:00:00Z"}\n'
                '{"EventID": 4688, "Channel": "Security", "Computer": "PC1", "TimeCreated": "2026-01-01T00:01:00Z"}\n',
                encoding="utf-8",
            )
            payload = run_artifact_collection(root, kind="eventlog", use_cache=False)

        self.assertEqual(payload["parser_errors"], [])
        events = [row for row in payload["artifacts"] if row["artifact_type"] == "eventlog-event"]
        # package.json 은 한 행도 남기지 않고, 진짜 이벤트 셋만 남는다.
        self.assertEqual(sorted(row["details"]["event_id"] for row in events), ["1", "4624", "4688"])
        sources = {Path(row["details"]["source_path"]).name for row in events}
        self.assertNotIn("package.json", sources)

    def test_damaged_export_and_non_event_xml_in_the_log_dir_report_distinct_reasons(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            logs = root / LOGS
            logs.mkdir(parents=True)
            (logs / "damaged-events.xml").write_text(f"<Events>{xml_event(1)}", encoding="utf-8")
            (logs / "settings-event.xml").write_text("<Settings><Event/></Settings>", encoding="utf-8")
            payload = run_artifact_collection(root, kind="eventlog", use_cache=False)

        files = {
            Path(row["details"]["source_path"]).name: row["details"]
            for row in payload["artifacts"]
            if row["artifact_type"] == "eventlog-file"
        }
        damaged = files["damaged-events.xml"]
        self.assertEqual(damaged["export_xml_shape"], "event-log")
        self.assertEqual(damaged["error_type"], "ParseError")
        self.assertIsNone(damaged["export_missing_row_count"])
        not_a_log = files["settings-event.xml"]
        self.assertEqual(not_a_log["export_xml_shape"], "not-event-log")
        self.assertEqual(not_a_log["error_type"], "not-event-log-xml")
        self.assertIn("<Settings>", not_a_log["error"])
        self.assertEqual(not_a_log["export_missing_row_count"], 0)
        self.assertEqual(
            sorted(error["error_type"] for error in payload["parser_errors"]),
            ["ParseError", "not-event-log-xml"],
        )
        self.assertEqual([row["details"]["record_id"] for row in payload["artifacts"] if row["artifact_type"] == "eventlog-event"], [])

    def test_an_export_damaged_after_its_first_rows_is_still_told(self) -> None:
        events = [{"EventID": 4624, "RecordNumber": index, "Channel": "Security", "Text": "x" * 900} for index in range(6000)]
        whole = json.dumps(events)
        lines = "\n".join(map(json.dumps, events[:3]))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "small-event.json").write_text(json.dumps(events[:3])[:-40], encoding="utf-8")
            (root / "large-event.json").write_text(whole[:-40], encoding="utf-8")
            (root / "lines-event.jsonl").write_text(lines + '\n{"title": "x", "body": \n', encoding="utf-8")
            payload = run_artifact_collection(root, kind="eventlog", use_cache=False)
        files = {Path(str(row["details"].get("source_path"))).name: row["details"] for row in payload["artifacts"] if row["artifact_type"] == "eventlog-file"}
        self.assertEqual({"small-event.json", "large-event.json", "lines-event.jsonl"}, set(files))
        self.assertGreaterEqual(len(payload["parser_errors"]), 3, [error.get("error_type") for error in payload["parser_errors"]])

    def test_an_export_damaged_at_its_start_is_still_told(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            whole = json.dumps([{"EventID": 4624, "RecordNumber": index, "Channel": "Security"} for index in range(3000)]).encode()
            (root / "damaged-event.json").write_bytes(b"\xff" * 65536 + whole[65536:])
            (root / "cut-event.json").write_bytes(b'[ { "Even')
            (root / "no-event.json").write_bytes(b"[]")
            payload = run_artifact_collection(root, kind="eventlog", use_cache=False)
        named = {Path(str(row["details"].get("source_path"))).name for row in payload["artifacts"] if row["artifact_type"] == "eventlog-file"}
        self.assertLessEqual({"damaged-event.json", "cut-event.json", "no-event.json"}, named)

    def test_xml_shape_is_read_from_the_first_element_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            export = root / "events.xml"
            export.write_text(f"<Events>{xml_event(1)}</Events>", encoding="utf-8")
            single = root / "one.xml"
            single.write_text(xml_event(2), encoding="utf-8")
            resource = root / "view.xml"
            resource.write_text("<!-- note --><UserControl><Event/></UserControl>", encoding="utf-8")
            empty = root / "empty.xml"
            empty.write_bytes(b"")
            self.assertEqual(eventlog.exported_event_xml_shape(export)[0], "event-log")
            self.assertEqual(eventlog.exported_event_xml_shape(single)[0], "event-log")
            self.assertEqual(eventlog.exported_event_xml_shape(resource), ("not-event-log", "root element <UserControl>"))
            self.assertEqual(eventlog.exported_event_xml_shape(empty)[0], "unreadable")
            self.assertEqual(eventlog.exported_event_xml_shape(root / "missing.xml")[0], "unreadable")


if __name__ == "__main__":
    unittest.main()
