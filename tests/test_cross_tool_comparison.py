"""Cross-tool comparison: equal evidence in two spellings must match, and a changed value must be reported.

Column names on the reference side are those of the usual exporters (EvtxECmd, RECmd, JLECmd,
AmcacheParser, Autoruns-like task lists); the values are synthetic.
"""

from __future__ import annotations

import csv
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows.eventlog.normalize import details_from_mapping
from rapidtriage.core.cross_tool import datasets, event_logs, report
from rapidtriage.core.cross_tool.comparison import compare_datasets
from rapidtriage.core.cross_tool.ese import infer_ese_family
from rapidtriage.core.cross_tool.event_logs import evtx_timestamp_identity
from rapidtriage.core.cross_tool.limits import CrossToolValidationError
from rapidtriage.core.cross_tool.normalize import (
    normalize_boolish,
    normalize_mobile_actor,
    normalize_mobile_phone,
    normalize_ntfs_deleted,
    normalize_ntfs_list,
    normalize_ntfs_path,
    normalize_registry_numeric_string,
    normalize_registry_path,
    normalize_sid,
    value_for_key,
)
from rapidtriage.core.cross_tool.trusted_manifest import file_integrity
from rapidtriage.core.cross_tool.windows_activity import (
    infer_execution_artifact_family,
    infer_system_artifact_family,
    infer_user_activity_family,
)
from rapidtriage.core.timeline import extract_artifact_events

ALICE = "S-1-5-21-1111-2222-3333-1001"


class DatasetCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def load(self, name: str, text: str) -> dict[str, object]:
        path = self.root / name
        path.write_bytes(text.encode("utf-8"))
        return datasets.load_tool_dataset(path.stem, path)

    def load_csv(self, name: str, rows: list[dict[str, object]]) -> dict[str, object]:
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
        return self.load(name, "\ufeff" + buffer.getvalue())

    def compare(self, rapid: list[dict[str, object]], reference: list[dict[str, object]]) -> dict[str, object]:
        return compare_datasets(self.load("rapid.json", json.dumps({"artifacts": rapid})), self.load_csv("reference.csv", reference), min_overlap=0.0)

    @staticmethod
    def mismatches(comparison: dict[str, object], section: str) -> set[tuple[str, str, str]]:
        return {
            (item["field"], item["rapid_value"], item["reference_value"])
            for item in comparison[section]["mismatch_samples"] if item["status"] == "mismatch"
        }


class WindowsArtifactComparisonTests(DatasetCase):
    def assert_compared(self, section: str, rapid: dict[str, object], reference: dict[str, object], changed: str, field: str) -> None:
        """The pair matches in full; one changed reference column gives exactly that one mismatch."""
        same = self.compare([rapid], [reference])[section]
        self.assertGreater(same["common_record_count"], 0, "the two spellings of one record were not joined")
        self.assertGreater(same["compared_field_count"], 1)
        self.assertEqual(same["mismatch_count"], 0, same["mismatch_samples"])
        different = self.compare([rapid], [{**reference, changed: "changed-value"}])
        self.assertEqual({item[0] for item in self.mismatches(different, section)}, {field})
        self.assertEqual(different["status"], "failed")

    def assert_not_joined(self, section: str, rapid: dict[str, object], reference: dict[str, object]) -> None:
        self.assertEqual(self.compare([rapid], [reference])[section]["common_record_count"], 0)

    def test_scheduled_task(self) -> None:
        rapid = {"artifact_type": "scheduled-task", "details": {
            "task_uri": "\\Updater\\Daily", "command": "C:\\Tools\\up.exe", "principal": "CORP\\kim", "trigger": "2024-01-01T09:00:00"}}
        reference = {"Type": "Scheduled Task", "TaskName": "\\updater\\daily", "Command": "c:/tools//up.exe", "UserId": "corp\\KIM", "StartBoundary": "2024-01-01T09:00:00"}
        self.assert_compared("system_artifact_field_comparison", rapid, reference, "StartBoundary", "trigger")
        self.assert_compared("system_artifact_field_comparison", rapid, reference, "Command", "command")
        self.assert_not_joined("system_artifact_field_comparison", rapid,
                               {**reference, "TaskName": "\\Updater\\Weekly", "Command": "C:\\Tools\\other.exe"})
        nameless = {key: value for key, value in reference.items() if key != "TaskName"}
        self.assertEqual(self.compare([rapid], [nameless])["system_artifact_field_comparison"]["common_record_count"], 1)
        self.assert_not_joined("system_artifact_field_comparison", rapid, {**nameless, "UserId": "corp\\lee"})
        self.assert_not_joined("system_artifact_field_comparison", {"artifact_type": "scheduled-task", "details": {"command": "C:\\Tools\\up.exe"}},
                               {"Type": "Scheduled Task", "Command": "C:\\Tools\\up.exe"})

    def test_defender_detection(self) -> None:
        rapid = {"artifact_type": "defender-detection", "details": {
            "threat_name": "Trojan:Win32/Test", "remediation": "Quarantine", "source_path": "C:\\Users\\kim\\a.exe"}}
        reference = {"Family": "Defender", "ThreatName": "trojan:win32/test", "RemediationAction": "quarantine", "SourceFile": "C:/Users/kim/a.exe"}
        self.assert_compared("system_artifact_field_comparison", rapid, reference, "RemediationAction", "remediation")
        self.assert_not_joined("system_artifact_field_comparison", rapid, {**reference, "ThreatName": "Other", "SourceFile": "C:/b.exe"})
        moved = self.compare([rapid], [{**reference, "SourceFile": "C:/quarantine/a.exe"}])
        self.assertEqual({item[0] for item in self.mismatches(moved, "system_artifact_field_comparison")}, {"source_path"})

    def test_firewall_connection(self) -> None:
        rapid = {"artifact_type": "firewall-connection", "details": {
            "source_ip": "10.0.0.5", "destination_ip": "203.0.113.7", "destination_port": 443, "protocol": "TCP", "timestamp": "2024-01-01 00:00:00"}}
        reference = {"Family": "firewall", "src": "10.0.0.5", "dst": "203.0.113.7", "dst_port": "0x1BB", "proto": "tcp", "Timestamp": "2024-01-01 00:00:00"}
        self.assert_compared("system_artifact_field_comparison", rapid, reference, "Timestamp", "timestamp")
        for column, value in (("dst_port", "80"), ("dst", "203.0.113.70"), ("proto", "udp")):
            with self.subTest(column=column):
                self.assert_not_joined("system_artifact_field_comparison", rapid, {**reference, column: value})

    def test_error_report_and_wmi_subscription(self) -> None:
        rapid = {"artifact_type": "wer-report", "details": {"application_name": "Evil.exe", "exception_code": "0xC0000005", "timestamp": "t1"}}
        reference = {"Family": "Windows Error Reporting", "AppName": "evil.exe", "ExceptionCode": "0xc0000005", "Timestamp": "t1"}
        self.assert_compared("system_artifact_field_comparison", rapid, reference, "Timestamp", "timestamp")
        self.assert_not_joined("system_artifact_field_comparison", rapid, {**reference, "AppName": "good.exe"})
        rapid = {"artifact_type": "wmi-event-consumer", "details": {"wmi_consumer": "Persist", "wmi_filter": "OnBoot", "command": "C:\\x.exe"}}
        reference = {"Family": "WMI", "ConsumerName": "persist", "FilterName": "onboot", "Command": "c:\\X.exe"}
        self.assert_compared("system_artifact_field_comparison", rapid, reference, "Command", "command")
        self.assert_not_joined("system_artifact_field_comparison", rapid, {"Family": "WMI", "ConsumerName": "Other", "FilterName": "Else", "Command": "c:\\y.exe"})

    def test_amcache_entry(self) -> None:
        sha1 = "0123456789ABCDEF0123456789ABCDEF01234567"
        rapid = {"artifact_type": "amcache-entry", "path": "C:\\Tools\\nc.exe", "details": {"sha1": sha1, "timestamp": "2024-01-01T00:00:00"}}
        reference = {"SourceFamily": "Amcache", "FilePath": "c:/tools/NC.exe", "SHA1": sha1.lower(), "LastModified": "2024-01-01T00:00:00"}
        self.assert_compared("execution_artifact_field_comparison", rapid, reference, "SHA1", "sha1")
        # WHY: a renamed copy keeps its hash, and that digest alone still joins the two rows.
        moved = self.compare([rapid], [{**reference, "FilePath": "C:/other/svc.exe"}])
        self.assertEqual(self.mismatches(moved, "execution_artifact_field_comparison"),
                         {("executable_path", "c:/tools/nc.exe", "c:/other/svc.exe")})
        # WHY: the same file in ShimCache is another kind of evidence and must not confirm an Amcache row.
        self.assert_not_joined("execution_artifact_field_comparison", rapid, {**reference, "SourceFamily": "ShimCache"})

    def test_bam_entry_of_another_user(self) -> None:
        rapid = {"artifact_type": "bam-entry", "details": {"user_sid": ALICE, "executable_path": "C:\\a.exe", "timestamp": "t1",
                                                          "source_key": "HKEY_LOCAL_MACHINE\\SYSTEM\\bam\\State", "source_value": "a.exe"}}
        reference = {"SourceFamily": "BAM", "SID": ALICE.lower(), "ProgramName": "C:\\A.EXE", "LastExecution": "t1",
                     "KeyPath": "HKLM\\System\\bam\\State", "ValueName": "A.exe"}
        self.assert_compared("execution_artifact_field_comparison", rapid, reference, "LastExecution", "timestamp")
        other = self.compare([rapid], [{**reference, "SID": ALICE[:-1] + "2"}])
        self.assertEqual({item[0] for item in self.mismatches(other, "execution_artifact_field_comparison")}, {"user_sid"})

    def test_account(self) -> None:
        rapid = {"artifact_type": "sam-user", "details": {"account_name": "kim", "rid": 1001, "sid": ALICE, "admin_status": True, "uac_flags": ["NORMAL", "LOCKED"]}}
        reference = {"UserName": "KIM", "RID": "0x3E9", "SID": ALICE, "IsAdmin": "Yes", "UserAccountControl": "locked, normal"}
        self.assert_compared("os_account_field_comparison", rapid, reference, "UserAccountControl", "uac_flags")
        self.assertIn(("admin_status", "true", "false"),
                      self.mismatches(self.compare([rapid], [{**reference, "IsAdmin": "No"}]), "os_account_field_comparison"))

    def test_event_times_compare_at_the_recorded_filetime_precision(self) -> None:
        stamp = "2024-05-01T10:00:00.123456"
        reference = {"EventRecordID": 17, "TimeCreated": "2024-05-01 10:00:00.1234561"}
        for fields in (
            {"timestamp": stamp + "1Z"},
            {"timestamp": "20240501T190000.1234561+0900"},
            {"timestamp": "2024-05-01t19:00:00.1234561+09"},
            {"timestamp": stamp + "1+00:00"},
            {"timestamp": stamp + "+00:00", "timestamp_100ns": stamp + "1Z"},
        ):
            rapid = {"details": {"record_id": 17, **fields}}
            with self.subTest(fields=fields):
                self.assertEqual(self.compare([rapid], [reference])["status"], "pass")
                changed = self.compare([rapid], [{**reference, "TimeCreated": stamp + "7+00:00"}])
                self.assertEqual(changed["status"], "failed")
                self.assertEqual(self.mismatches(changed, "record_field_comparison"),
                                 {("event_created_at", "20240501T100000.1234561", "20240501T100000.1234567")})

    def test_exported_event_keeps_its_assumed_utc_fraction(self) -> None:
        reference = {"EventRecordID": 17, "TimeCreated": "2024-05-01 10:00:00.1234561"}
        details = details_from_mapping(reference, parser="csv", source_format="csv", source_path=self.root / "a.csv",
                                       source_index=1, source_hashes={})
        row = {"artifact_type": "eventlog-event", "details": details}
        event, = extract_artifact_events({"artifacts": [row]}, self.root / "events.json")
        self.assertEqual(event["timestamp"], "2024-05-01T10:00:00.1234561+00:00")
        self.assertEqual(event["details"]["timestamp_utc_basis"], "iso-no-offset-assumed-utc")
        fields = ("record_id", "event_created_at", "timestamp_100ns", "timestamp_utc_basis")
        rapid = {"details": {key: details[key] for key in fields}}
        self.assertEqual(self.compare([rapid], [reference])["status"], "pass")
        changed = dict(reference, TimeCreated="2024-05-01 10:00:00.1234567")
        self.assertEqual(self.compare([rapid], [changed])["status"], "failed")

    def test_event_record(self) -> None:
        rapid = {"artifact_type": "eventlog-event", "details": {
            "channel": "Security", "record_id": 77, "event_id": 4624, "provider_name": "Microsoft-Windows-Security-Auditing",
            "event_created_at": "2024-01-01T09:00:00.1234567+09:00", "event_data": {"TargetUserName": "kim"}}}
        reference = {"Channel": "Security", "RecordNumber": "77", "EventID": "4624", "Provider": "Microsoft-Windows-Security-Auditing",
                     "TimeCreated": "2024-01-01 00:00:00.1234567", "EventData.TargetUserName": "KIM"}
        self.assert_compared("record_field_comparison", rapid, reference, "EventData.TargetUserName", "event_data:targetusername")
        shifted = self.compare([rapid], [{**reference, "TimeCreated": "2024-01-01 09:00:00.1234567"}])
        self.assertEqual({item[0] for item in self.mismatches(shifted, "record_field_comparison")}, {"event_created_at"})


class RecordJoinTests(DatasetCase):
    """A record is compared with the same record of the other tool, whatever number or key it shares with its neighbours.

    EventRecordID is the number a record got in the log of its channel (Windows event schema, SystemPropertiesType), an ESE
    row id counts within one table, and a registry key holds any number of values (Windows "Structure of the Registry"),
    so none of them names a row alone.
    """

    def compare_rows(self, rapid: list[dict[str, object]], reference: list[dict[str, object]], section: str) -> dict[str, object]:
        result = compare_datasets(self.load("rapid.json", json.dumps(rapid)), self.load("reference.json", json.dumps(reference)), min_overlap=0.8)
        self.assertEqual(result["input_quality"]["blockers"], [])
        return result[section]

    @staticmethod
    def event(channel: str, number: int, user: str, **extra: object) -> dict[str, object]:
        return {"channel": channel, "event_record_id": number, "event_id": 4624, "provider_name": "P",
                "event_created_at": f"2024-01-0{number}T00:00:00Z", "event_data": {"User": user}, **extra}

    def test_a_changed_value_is_found_behind_a_row_with_the_same_number_or_key(self) -> None:
        def ese(table: str, sent: int) -> dict[str, object]:
            return {"ese_family": "srum", "table_name": table, "row_id": 1, "bytes_sent": sent}

        def value(name: str, data: str) -> dict[str, object]:
            return {"KeyPath": "HKLM\\Software\\Run", "ValueName": name, "ValueData": data}

        for section, first, original, changed, field in (
            ("ese_field_comparison", ese("app", 20), ese("net", 10), ese("net", 777), "bytes_sent"),
            ("record_field_comparison", self.event("Application", 5, "x"), self.event("Security", 5, "kim"), self.event("Security", 5, "lee"), "event_data:user"),
            ("registry_field_comparison", value("a", "1"), value("b", "2"), value("b", "EVIL"), "value_data"),
        ):
            for order in (1, -1):
                with self.subTest(section=section, order=order):
                    self.assertEqual(self.compare_rows([first, original], [first, original][::order], section)["mismatch_count"], 0)
                    different = self.compare_rows([first, original], [first, changed][::order], section)
                    self.assertEqual([item["field"] for item in different["mismatch_samples"]], [field])

    def test_row_order_and_a_missing_row_are_no_mismatch(self) -> None:
        rows = [self.event("Security", number, f"u{number}") for number in range(1, 6)]
        for reference in (rows[::-1], rows[:0:-1], [self.event("Security", 9, "extra"), *rows[1:]]):
            with self.subTest(reference=len(reference)):
                compared = self.compare_rows(rows, reference, "record_field_comparison")
                self.assertEqual((compared["mismatch_count"], compared["mismatch_samples"]), (0, []))
                self.assertEqual(compared["common_record_count"], sum(row in rows for row in reference))

    def test_equal_rows_are_joined_before_similar_ones(self) -> None:
        timed = {"artifact_family": "bam", "executable_path": "/b", "user_sid": "S-1-5-18", "timestamp": "t2"}
        plain = {key: value for key, value in timed.items() if key != "timestamp"}
        compared = self.compare([timed, plain], [plain])["execution_artifact_field_comparison"]
        self.assertEqual((compared["common_record_count"], compared["mismatch_count"], compared["missing_common_field_count"]), (1, 0, 0))

    def test_a_row_without_one_identity_column_is_still_compared(self) -> None:
        same = {"usn": 8, "record_cursor": 0, "file_name": "a", "reason": "create"}
        rapid = [same, {"usn": 8, "file_name": "b", "reason": "create"}]
        reference = [same, {"usn": 8, "record_cursor": 80, "file_name": "b", "reason": "delete"}]
        self.assertEqual(self.mismatches(self.compare(rapid, reference), "usn_field_comparison"), {("reason", "create", "delete")})

    def test_rows_after_the_field_limit_are_not_passed_as_compared(self) -> None:
        rows = [self.event("Security", number, f"u{number}") for number in range(1, 6)]
        changed = [*rows[:4], self.event("Security", 5, "EVIL")]
        for limit, status in ((4, "warning"), (5, "failed")):
            with self.subTest(limit=limit), mock.patch.object(event_logs, "MAX_RECORD_FIELD_DIFF_ROWS", limit):
                result = compare_datasets(self.load("rapid.json", json.dumps(rows)), self.load("reference.json", json.dumps(changed)), min_overlap=0.8)
                self.assertEqual((result["status"], result["record_field_comparison"]["truncated"]), (status, limit == 4))
                self.assertFalse(result["registry_field_comparison"]["truncated"])

    def test_rows_that_only_share_a_key_are_still_compared(self) -> None:
        def run(time: str) -> dict[str, object]:
            return {"artifact_family": "shimcache", "executable_path": "C:\\x.exe", "timestamp": time, "source_path": f"row {time}"}

        section = "execution_artifact_field_comparison"
        same = self.compare([run("t1"), run("t2")], [run("t2"), run("t1")])[section]
        self.assertEqual((same["common_record_count"], same["mismatch_count"]), (2, 0))
        different = self.compare([run("t1"), run("t2")], [run("t2"), run("t9")])[section]
        self.assertEqual([(m["rapid_value"], m["reference_value"]) for m in different["mismatch_samples"]], [("t1", "t9")])
        # WHY: two tools that number the same event records differently share no number, and that evidence must not pass as compared.
        renumbered = compare_datasets(
            self.load("rapid.json", json.dumps([{"event_record_id": n, "event_id": 1, "provider_name": "P"} for n in (1, 2)])),
            self.load("reference.json", json.dumps([{"event_record_id": n, "event_id": 1, "provider_name": "P"} for n in (11, 12)])), min_overlap=0.0)
        self.assertEqual({item[0] for item in self.mismatches(renumbered, "record_field_comparison")}, {"event_record_id"})


class RowReadingTests(DatasetCase):
    def test_overlap_threshold_uses_all_keys_before_sampling_or_rounding(self) -> None:
        rapid, reference = self.root / "rapid.csv", self.root / "reference.csv"
        rapid.write_bytes(b"path\na\nb\nc\n")
        reference.write_bytes(b"path\na\nb\nd\n")
        with mock.patch.object(report, "MAX_REPORTED_KEYS", 2):
            result = report.build_cross_tool_validation_report(
                rapid_output=rapid, reference_outputs={"export": reference}, min_overlap=0.6667
            )
        compared = result["comparisons"][0]
        self.assertEqual(compared["status"], "failed")
        self.assertEqual((compared["overlap_count"], compared["reference_key_count"]), (2, 3))
        self.assertEqual(compared["missing_in_rapid_sample"], ["d"])
        self.assertEqual(result["rapid_output"]["keys"], ["a", "b"])

    def test_same_rows_from_every_format(self) -> None:
        rows = [{"path": "C:/\ud55c\uae00.txt", "record_id": "1"}, {"path": "C:/b,\"q\".txt", "record_id": "2"}]
        lines = "".join(json.dumps(row, ensure_ascii=False) + "\n\n" for row in rows)
        loaded = [
            self.load_csv("a.csv", rows), self.load("b.jsonl", lines), self.load("c.ndjson", lines.rstrip()),
            self.load("d.json", json.dumps(rows)), self.load("e.json", json.dumps({"summary": {"n": 2}, "records": rows})),
        ]
        for dataset in loaded:
            with self.subTest(name=dataset["name"]):
                self.assertEqual(dataset["sample_rows"], rows)
                self.assertEqual(dataset["keys"], loaded[0]["keys"])

    def test_row_cap_is_reported_exactly_when_rows_were_left_out(self) -> None:
        with mock.patch.object(datasets, "MAX_ROWS_PER_TOOL", 5):
            for count, truncated in ((5, False), (6, True)):
                rows = [{"path": f"/f{n}"} for n in range(count)]
                texts = {"a.json": json.dumps(rows), "a.jsonl": "\n".join(map(json.dumps, rows)), "a.csv": "path\n" + "".join(f"/f{n}\n" for n in range(count))}
                for name, text in texts.items():
                    with self.subTest(name=name, count=count):
                        dataset = self.load(name, text)
                        self.assertEqual((dataset["row_count"], dataset["truncated"]), (5, truncated))

    def test_blank_lines_do_not_count_as_rows(self) -> None:
        # WHY: the JSON Lines format has one value per line, and a blank line has none; counted as evidence rows they hid the cap.
        rows = [{"path": f"/f{n}"} for n in range(6)]
        with mock.patch.object(datasets, "MAX_ROWS_PER_TOOL", 4):
            dataset = self.load("a.jsonl", "".join(json.dumps(row) + "\n\n" for row in rows))
        self.assertEqual((dataset["row_count"], dataset["truncated"]), (4, True))

    def test_json_lines_give_the_nested_rows_that_json_gives(self) -> None:
        item = {"details": {"browser": "E", "profile": "P", "unified_timeline": [{"timeline_type": "visit", "url": "u", "timestamp": t} for t in ("1", "2")]}}
        whole = self.load("a.json", json.dumps([item, item]))
        self.assertEqual(whole["row_count"], 6)
        for cap, truncated in ((6, False), (5, True)):
            with self.subTest(cap=cap), mock.patch.object(datasets, "MAX_ROWS_PER_TOOL", cap):
                lines = self.load("b.jsonl", json.dumps(item) + "\n" + json.dumps(item) + "\n")
                self.assertEqual((lines["row_count"], lines["truncated"]), (cap, truncated))
                self.assertEqual(lines["browser_timeline_field_index"], whole["browser_timeline_field_index"])

    def test_an_empty_list_does_not_hide_the_filled_one(self) -> None:
        rows = [{"path": "/a"}, {"path": "/b"}]
        self.assertEqual(list(datasets.rows_from_json({"artifacts": [], "events": rows}, max_rows=9)), rows)
        self.assertEqual(list(datasets.rows_from_json({"artifacts": rows[:1], "events": rows}, max_rows=9)), rows[:1])
        self.assertEqual(list(datasets.rows_from_json({"path": "/one"}, max_rows=9)), [{"path": "/one"}])
        self.assertEqual(list(datasets.rows_from_json({"command": "x", "artifacts": [], "events": []}, max_rows=9)), [])

    def test_nothing_to_compare_with_is_not_a_pass(self) -> None:
        full = '[{"path": "/a"}]'
        for name, rapid, reference, blockers in (
            ("reference empty", full, "[]", ["reference-output-no-rows"]),
            ("reference without a row in its list", full, '{"artifacts": []}', ["reference-output-no-rows"]),
            ("rapid empty", "[]", full, ["rapid-output-no-rows"]),
            ("both empty", '{"artifacts": []}', '{"artifacts": []}', ["rapid-output-no-rows", "reference-output-no-rows"]),
            ("nothing in common", full, '[{"path": "/b"}]', []),
        ):
            with self.subTest(name=name):
                result = compare_datasets(self.load("rapid.json", rapid), self.load("reference.json", reference), min_overlap=0.0)
                self.assertEqual((result["status"], result["input_quality"]["blockers"]), ("failed", blockers))
        header_only = compare_datasets(self.load("rapid.json", full), self.load("reference.csv", "path\n"), min_overlap=0.8)
        self.assertEqual(header_only["status"], "failed")

    def test_cut_or_unknown_exports_are_errors(self) -> None:
        # WHY: read as "no rows", a cut artifact export would leave nothing to disagree with.
        for name, text in (("cut.json", '[{"path": "/a"}, {"pa'), ("cut.jsonl", '{"path": "/a"}\n{"pa'), ("report.xlsx", "x")):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.load(name, text)
        with self.assertRaises(CrossToolValidationError):
            datasets.load_tool_dataset("missing", self.root / "missing.csv")

    def test_columns_cannot_hide_a_conflicting_value_after_normalization(self) -> None:
        for name, text in (
            ("a.csv", "EventRecordID,EventID,eventid\n1,42,33\n"),
            ("a.json", '[{"details":{"record_id":1,"event_id":33},"details.event_id":42}]'),
            ("a.jsonl", '{"details.event_id":33,"details":{"record_id":1,"event_id":42}}'),
            ("b.jsonl", '{"EventRecordID":1,"EventID":42,"eventid":33}'),
        ):
            with self.subTest(name=name), self.assertRaises(CrossToolValidationError):
                self.load(name, text)

    def test_damaged_or_ambiguous_records_are_not_silently_discarded(self) -> None:
        for suffix, data in (
            ("csv", b'path\n"a.txt'),
            ("csv", b"path,size\na.txt\n"),
            ("csv", b"path\na.txt,extra\n"),
            ("csv", b"path,path\na.txt,b.txt\n"),
            ("csv", b"path\n\xff.txt\n"),
            ("json", b'[{"path":"a.txt"}, null]'),
            ("jsonl", b'{"path":"a.txt"}\n42'),
            ("json", b'[{"path":"a.txt","path":"b.txt"}]'),
            ("jsonl", b'{"path":"a.txt","path":"b.txt"}'),
            ("json", b'[{"path":"\xff.txt"}]'),
            ("jsonl", b'{"path":"\xff.txt"}'),
        ):
            path = self.root / f"invalid.{suffix}"
            path.write_bytes(data)
            with self.subTest(data=data), self.assertRaises(ValueError):
                datasets.load_tool_dataset("reference", path)

    def test_rows_without_identity_and_repeated_rows_block_the_comparison(self) -> None:
        rapid = self.load("rapid.json", json.dumps([{"path": "/a"}, {"path": "/a"}]))
        reference = self.load("reference.json", json.dumps([{"path": "/a"}, {}]))
        result = compare_datasets(rapid, reference, min_overlap=0.5)
        self.assertEqual(result["overlap_ratio"], 1.0)
        self.assertEqual(result["input_quality"]["blockers"], ["rapid-output-duplicate-record-keys", "reference-output-unkeyed-rows"])
        self.assertEqual(result["status"], "failed")


class NestedRowTests(DatasetCase):
    def rows(self, item: dict[str, object], artifact_type: str) -> list[dict[str, object]]:
        return [row for row in datasets.rows_from_json([item], max_rows=100) if row.get("artifact_type") == artifact_type]

    def test_questions_are_paired_with_their_own_answers(self) -> None:
        turns = [
            {"role": "assistant", "text": "greeting without a question"},
            {"role": "user", "id": "q1", "text": "first?", "source_path": "/chat/1", "source_offset": 10},
            {"role": "system", "text": "note"},
            {"role": "assistant", "id": "a1", "text": "one", "timestamp": "t1", "source_offset": 20},
            {"role": "assistant", "id": "a1b", "text": "unasked"},
            {"direction": "prompt", "message_id": "q2", "text": "second?", "timestamp": "t2"},
            {"direction": "response", "text": "two"},
            {"role": "user", "id": "q3", "text": "never answered"},
        ]
        pairs = self.rows({"service": "assistant-x", "conversation_id": "c9", "details": {"conversation_rows": turns}}, "ai-transcript-pair")
        self.assertEqual(
            [(p["question"], p["answer"], p["pair_id"], p["timestamp"], p["question_source_offset"], p["answer_source_offset"]) for p in pairs],
            [("first?", "one", "a1", "t1", 10, 20), ("second?", "two", "q2", "t2", None, None)],
        )
        self.assertEqual({p["conversation_id"] for p in pairs}, {"c9"})
        self.assertEqual(pairs[0]["question_source_path"], "/chat/1")
        self.assertIsNone(pairs[0]["answer_source_path"])

    def test_jump_list_entries_once_each_with_the_list_they_came_from(self) -> None:
        item = {"artifact_type": "jumplist", "path": "C:/r/5f7b.automaticDestinations-ms", "details": {
            "application_id_hash": "5f7b",
            "destinations": [
                {"destlist_entry_index_candidate": 1, "destlist_entry_offset_candidate": 200, "destlist_path_candidate": "D:/b.docx"},
                {"destlist_entry_index_candidate": 4, "destlist_entry_offset_candidate": 700, "destlist_path_candidate": "D:/only-lnk.docx"},
                {"target_path": "D:/no-destlist.docx"},
                "damaged",
            ],
            "destlist_metadata": {"destlist_entry_candidates": [
                {"entry_offset": 32, "path_candidate": "D:/a.docx"}, {"entry_offset": 200, "path_candidate": "D:/b.docx"},
            ]},
        }}
        rows = self.rows(item, "jumplist-destlist-entry")
        self.assertEqual([row["target_path"] if "target_path" in row else row["destlist_path_candidate"] for row in rows],
                         ["D:/a.docx", "D:/b.docx", "D:/only-lnk.docx", "D:/no-destlist.docx"])
        self.assertEqual({(row["app_id"], row["source_path"], row.get("parent_artifact_type", "jumplist")) for row in rows},
                         {("5f7b", "C:/r/5f7b.automaticDestinations-ms", "jumplist")})

    def test_jump_list_entry_number_is_the_one_of_the_destlist_entry(self) -> None:
        """Entry number and position differ: the number also names the LNK stream, in hex (dtformats, Jump lists format, DestList entry)."""
        item = {"details": {
            "destlist_metadata": {"destlist_entry_candidates": [
                {"index": 0, "entry_number": 7, "entry_id_candidate": 7, "entry_offset": 32}, {"index": 1, "entry_id_candidate": 3, "entry_offset": 200},
                {"index": 0, "entry_offset": 400},
            ]},
            "destinations": [
                {"stream_name": "1a", "destlist_entry_index_candidate": 2, "destlist_entry_offset_candidate": 600},
                {"stream_name": "container-scan", "destlist_entry_index_candidate": 0},
            ],
        }}
        self.assertEqual([row["entry_id"] for row in self.rows(item, "jumplist-destlist-entry")], [7, 3, 0, 0x1A, 0])

    def test_browser_rows_take_browser_and_profile_from_their_container(self) -> None:
        item = {"details": {"browser": "Edge", "profile": "Work",
                            "storage_inventory": [{"storage_type": "cookies", "relative_path": "Network/Cookies"}],
                            "unified_timeline": [{"timeline_type": "visit", "url": "https://a.example/", "timestamp": "t"},
                                                 {"timeline_type": "visit", "url": "https://b.example/", "timestamp": "t", "profile": "Guest"}]}}
        self.assertEqual([(r["browser"], r["profile"], r["relative_path"]) for r in self.rows(item, "browser-storage-inventory")],
                         [("Edge", "Work", "Network/Cookies")])
        self.assertEqual([(r["browser"], r["profile"], r["url"]) for r in self.rows(item, "browser-unified-timeline")],
                         [("Edge", "Work", "https://a.example/"), ("Edge", "Guest", "https://b.example/")])


class NormalizationTests(unittest.TestCase):
    def check(self, function, equal: tuple[tuple[str, ...], ...], different: tuple[tuple[str, str], ...] = ()) -> None:
        for group in equal:
            with self.subTest(function=function.__name__, group=group):
                self.assertEqual(len({function(value) for value in group}), 1, [function(value) for value in group])
        for left, right in different:
            with self.subTest(function=function.__name__, left=left, right=right):
                self.assertNotEqual(function(left), function(right))

    def test_equal_and_different_spellings(self) -> None:
        self.check(normalize_registry_path,
                   (("HKEY_LOCAL_MACHINE\\Software\\Run\\", "HKLM/software//run"), ("HKEY_USERS\\S-1", "hku\\s-1")),
                   (("HKLM\\Software\\Run", "HKCU\\Software\\Run"), ("HKLM\\Software\\Run", "HKLM\\Software\\RunOnce")))
        self.check(normalize_registry_numeric_string, (("4096", "0x1000", " 0X1000 "),), (("10", "0x10"),))
        self.check(normalize_sid, ((ALICE, ALICE.lower(), f"{{{ALICE}}}"),), ((ALICE, ALICE[:-1]),))
        self.check(normalize_ntfs_path, (("C:\\A\\\\b\\", "c:/a/b"),), (("C:\\a b", "C:\\ab"),))
        self.check(normalize_ntfs_deleted, (("deleted", "True", "1"), ("allocated", "InUse", "0")), (("deleted", "allocated"),))
        self.check(normalize_boolish, (("Yes", "TRUE", "1", "enabled"), ("No", "0", "disabled")), (("1", "0"),))
        self.check(normalize_ntfs_list, (("A|b", "b, a", "a;B;a"),), (("a", "a|b"),))
        self.check(normalize_mobile_phone, (("+82 10-1234-5678", "+82(10)12345678"), ("010-1234-5678", "010 1234 5678")),
                   (("+82 10-1234-5678", "+82 10-1234-5679"),))
        self.check(normalize_mobile_actor, (("010-1234-5678", "01012345678", "tel:010-1234-5678"), ("Kim  Chul", "kim chul"),
                                            ("821012345678@s.whatsapp.net", "821012345678")),
                   (("kim", "lee"), ("kim19901231@a.example", "lee19901231@b.example"), ("kim19901231", "19901231"), ("+82 10-1234-5678", "+82 10-1234-5679")))

    def test_the_least_nested_filled_column_is_the_value(self) -> None:
        for row, value in (
            ({"related.record_id": 5, "record_id": 7}, 7),
            ({"related.record_id": 5, "Record_ID": 7}, 7),
            ({"details.source_record.record_id": 5, "details.record_id": 7}, 7),
            ({"related.record_id": 5, "record_id": ""}, 5),
            ({"record_id": ""}, ""),
            ({"other_record_id": 5}, None),
        ):
            with self.subTest(row=row):
                self.assertEqual(value_for_key(row, "record_id"), value)

    def test_the_family_of_a_row_comes_from_its_type_before_its_paths(self) -> None:
        powershell = "C:\\Windows\\System32\\WindowsPowerShell\\p.ps1"
        for infer, row, family in (
            (infer_system_artifact_family, {"artifact_type": "wmi-subscription", "path": powershell}, "wmi"),
            (infer_system_artifact_family, {"artifact_type": "wmi-subscription", "path": "C:\\Windows\\System32\\Tasks\\x"}, "wmi"),
            (infer_system_artifact_family, {"artifact_type": "prefetch-file", "path": powershell}, ""),
            (infer_system_artifact_family, {"SourcePath": "C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportArchive\\a\\Report.wer"}, "wer"),
            (infer_system_artifact_family, {"SourcePath": "C:\\Windows\\System32\\Tasks\\Updater"}, "task"),
            (infer_execution_artifact_family, {"artifact_type": "prefetch-file", "path": "C:/Users/Adam/x.exe"}, ""),
            (infer_execution_artifact_family, {"artifact_type": "bam-entry", "path": "C:/Tools/AmcacheParser.exe"}, "bam"),
            (infer_execution_artifact_family, {"KeyPath": "HKLM\\SYSTEM\\ControlSet001\\Services\\dam\\State\\UserSettings\\S-1-5-18"}, "dam"),
            (infer_user_activity_family, {"artifact_type": "lnk-file", "path": "C:/Users/kim/prefetch notes.lnk"}, "lnk"),
            (infer_ese_family, {"table_name": "SystemIndex_PropertyStore", "ItemPath": "C:/Windows/System32/sru/SRUDB.dat"}, "windows-edb"),
        ):
            with self.subTest(row=row):
                self.assertEqual(infer(row), family)

    def test_paths_that_are_not_registry_keys(self) -> None:
        for value in ("C:\\Windows\\System32", "/home/kim", "Software", ""):
            self.assertEqual(normalize_registry_path(value), "")

    def test_event_times(self) -> None:
        self.assertEqual(evtx_timestamp_identity("2024-03-01T00:30:00.1234567Z"), "20240301T003000.123456")
        self.check(evtx_timestamp_identity,
                   (("2024-03-01T00:30:00Z", "2024-03-01 00:30:00", "2024-02-29T19:30:00-05:00", "2024-03-01T09:30:00.0+09:00"),),
                   (("2024-03-01T00:30:00Z", "2024-03-01T09:30:00Z"), ("not a time", "")))


class SourceDigestTests(DatasetCase):
    def test_folder_digest_covers_names_and_contents(self) -> None:
        def tree(name: str, files: dict[str, bytes]) -> dict[str, object]:
            for relative, data in files.items():
                path = self.root / name / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            return file_integrity(self.root / name)

        base = {"a.txt": b"one", "sub/b.txt": b"two"}
        first = tree("first", base)
        self.assertEqual(first["size_bytes"], 6)
        self.assertEqual(tree("copy", dict(reversed(base.items())))["sha256"], first["sha256"])
        for name, files in (("content", {**base, "sub/b.txt": b"twO"}), ("renamed", {"a.txt": b"one", "sub/c.txt": b"two"}),
                            ("swapped", {"a.txt": b"two", "sub/b.txt": b"one"}), ("extra", {**base, "empty": b""})):
            with self.subTest(change=name):
                self.assertNotEqual(tree(name, files)["sha256"], first["sha256"])


if __name__ == "__main__":
    unittest.main()
