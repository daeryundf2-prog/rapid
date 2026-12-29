"""Hunt 7 (Windows) regressions: event-log rule counts, BAM key paths, damaged task files, legacy .evt strings,
ShimCache header counts, task actions and paths, Defender MPLog, XP Chromium profiles and SRUM dates."""

from __future__ import annotations

import dataclasses
import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.eventlog import build_builtin_detection_records
from rapidtriage.core.models import ArtifactRecord
from rapidtriage.core.triage_rules.engine import TriageInputs, run_triage_flags


def run_rules(kind: str, rows: list[dict[str, object]]) -> dict[str, object]:
    with tempfile.TemporaryDirectory() as tmp:
        payload_path = Path(tmp) / f"{kind}.json"
        payload_path.write_text(json.dumps({"kind": kind, "artifacts": rows, "record_count": len(rows)}), encoding="utf-8")
        return run_triage_flags(
            TriageInputs(output_dir=Path(tmp), artifact_payloads={kind: payload_path}), Path(tmp) / "out", source_label="synthetic"
        )


class EventRuleCountTests(unittest.TestCase):
    """W01: an event and the built-in detection row beside it are one flagged event."""

    def test_event_with_builtin_detection_row_is_flagged_once(self) -> None:
        def event(path: str, **details: object) -> ArtifactRecord:
            base = {"parser": "synthetic", "evtx_record_state": "live", "timestamp": "2026-01-02T03:04:05+00:00"}
            return ArtifactRecord(
                provider="windows-eventlog-artifacts", artifact_type="eventlog-event", path=path, supported=True, details={**base, **details}
            )

        events = [
            event(
                "C:/ev/System.evtx", event_id="104", provider_name="Microsoft-Windows-Eventlog", channel="System", record_id="7",
                computer="HOST1", event_category="system-log-cleared",
            ),
            event(
                "C:/ev/Microsoft-Windows-Bits-Client%4Operational.evtx", event_id="59", provider_name="Microsoft-Windows-Bits-Client",
                channel="Microsoft-Windows-Bits-Client/Operational", record_id="9", url="https://payload.example.net/a.exe",
                computer="HOST1", event_category="bits-client-event",
            ),
        ]
        rows: list[dict[str, object]] = []
        for record in events:
            rows.append(dataclasses.asdict(record))
            detections = build_builtin_detection_records([record])
            self.assertTrue(detections)
            rows.extend(dataclasses.asdict(detection) for detection in detections)
        by_rule = run_rules("eventlog", rows)["by_rule"]
        self.assertEqual(by_rule.get("eventlog.log_cleared"), 1)
        self.assertEqual(by_rule.get("eventlog.bits_non_microsoft_transfer"), 1)


class BamKeyPathTests(unittest.TestCase):
    """W02: a BAM row cites the UserSettings key it was read from, with or without ``State``."""

    def test_both_layouts_cite_their_own_key(self) -> None:
        from rapidtriage.artifacts.windows.execution.bam_dam import (
            build_native_bam_dam_records,
        )
        from tests.test_parser_quality_registry import REG_DWORD, HiveWriter, Key, dword

        sid = "S-1-5-21-111-222-333-1001"
        root = Key("ROOT")
        for relative, program in (("Services\\bam\\UserSettings", "a.exe"), ("Services\\bam\\State\\UserSettings", "b.exe")):
            sid_key = root.path(f"ControlSet001\\{relative}\\{sid}")
            sid_key.value(f"\\Device\\HarddiskVolume3\\Tools\\{program}", 3, (133_485_408_000_000_000).to_bytes(8, "little") + bytes(16))
            sid_key.value("Version", REG_DWORD, dword(1))
        with tempfile.TemporaryDirectory() as tmp:
            hive = Path(tmp) / "SYSTEM"
            hive.write_bytes(HiveWriter().build(root))
            keys = {
                record.details["executable_path"].rsplit("\\", 1)[-1]: record.details["source_key"]
                for record in build_native_bam_dam_records(hive)
                if record.artifact_type == "bam-schema-entry"
            }
        self.assertEqual(
            keys,
            {
                "a.exe": f"SYSTEM\\ControlSet001\\Services\\bam\\UserSettings\\{sid}",
                "b.exe": f"SYSTEM\\ControlSet001\\Services\\bam\\State\\UserSettings\\{sid}",
            },
        )


TASK_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><URI>\\{name}</URI></RegistrationInfo>
  <Actions Context="Author">{actions}</Actions>
</Task>"""


def task_xml(name: str, *commands: str) -> str:
    return TASK_XML.format(name=name, actions="".join(f"<Exec><Command>{command}</Command></Exec>" for command in commands))


def write_tasks(root: Path, tasks: dict[str, str]) -> list[dict[str, object]]:
    from rapidtriage.artifacts.windows.system.tasks import collect_task_scheduler

    folder = root / "Windows" / "System32" / "Tasks"
    folder.mkdir(parents=True)
    for name, text in tasks.items():
        (folder / name).write_bytes(text.encode("utf-16"))
    return [dataclasses.asdict(record) for record in collect_task_scheduler(root)]


def flags_of(payloads: dict[str, list[dict[str, object]]]) -> list[dict[str, object]]:
    with tempfile.TemporaryDirectory() as tmp:
        paths = {}
        for kind, rows in payloads.items():
            paths[kind] = Path(tmp) / f"{kind}.json"
            paths[kind].write_text(json.dumps({"kind": kind, "artifacts": rows, "record_count": len(rows)}, default=str), encoding="utf-8")
        out = Path(tmp) / "out"
        run_triage_flags(TriageInputs(output_dir=Path(tmp), artifact_payloads=paths), out, source_label="synthetic")
        return [json.loads(line) for line in (out / "flags.jsonl").read_text(encoding="utf-8").splitlines()]


class DamagedTaskFileTests(unittest.TestCase):
    """W03: a task file that is present but not readable XML is not reported as a missing (deleted) file."""

    def test_damaged_task_file_is_not_called_missing(self) -> None:
        def tree_row(name: str) -> dict[str, object]:
            key = f"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree\\{name}"
            return dataclasses.asdict(
                ArtifactRecord(
                    provider="windows-registry", artifact_type="registry-key-tree-node", path="C:/ev/SOFTWARE", supported=True,
                    details={"key_path": key, "name": name, "value_names": ["Id", "Index", "SD"]},
                )
            )

        with tempfile.TemporaryDirectory() as tmp:
            system_rows = write_tasks(
                Path(tmp),
                {
                    "Good": task_xml("Good", "C:\\Windows\\System32\\notepad.exe"),
                    "Evil": task_xml("Evil", "C:\\Users\\Public\\x.exe")[:-40],
                },
            )
        self.assertIn("collection-error", [row["artifact_type"] for row in system_rows])
        lines = flags_of({"windows-system": system_rows, "windows-registry": [tree_row("Good"), tree_row("Evil"), tree_row("Gone")]})
        notes = {
            flag["evidence"]["task"]: flag["note"] for line in lines for flag in line["flags"] if flag["id"] == "accounts.task_mismatch"
        }
        self.assertEqual(set(notes), {"gone", "evil"}, notes)
        self.assertIn("작업 파일이 없음", notes["gone"])
        self.assertIn("읽지 못함", notes["evil"])
        self.assertNotIn("없음", notes["evil"])


def legacy_evt(*records: tuple[int, str]) -> bytes:
    """A clean pre-Vista ``.evt`` log holding ``(event id, insertion string)`` records numbered from 1."""
    import struct

    def utf16z(text: str) -> bytes:
        return text.encode("utf-16-le", errors="surrogatepass") + b"\0\0"

    body = b""
    for number, (event_id, insertion) in enumerate(records, 1):
        names = utf16z("Synthetic") + utf16z("HOST1")
        strings = utf16z(insertion)
        size = 56 + len(names) + len(strings) + 4
        size += (-size) % 4
        header = struct.pack(
            "<I4sIIII HHHH IIIIII", size, b"LfLe", number, 1_100_000_000 + number, 1_100_000_000 + number,
            event_id, 4, 1, 0, 0, 0, 56 + len(names), 0, 0, 0, 0,
        )
        body += header + names + strings + b"\0" * (size - 60 - len(names) - len(strings)) + struct.pack("<I", size)
    start, end, following = 48, 48 + len(body), len(records) + 1
    eof = struct.pack("<5I", 40, 0x11111111, 0x22222222, 0x33333333, 0x44444444) + struct.pack("<4I", start, end, following, 1)
    eof += struct.pack("<I", 40)
    total = end + len(eof) + 64
    return struct.pack("<I4sII4IIIII", 48, b"LfLe", 1, 1, start, end, following, 1, total, 0, 0, 48) + body + eof + b"\0" * 64


class LegacyEvtStringTests(unittest.TestCase):
    """W04: an unpaired UTF-16 surrogate in one insertion string does not end the walk of a pre-Vista log."""

    def test_bad_string_is_replaced_and_marked_and_later_records_are_read(self) -> None:
        from rapidtriage.artifacts.windows.eventlog.exports import collect_legacy_evt

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "AppEvent.Evt"
            path.write_bytes(legacy_evt((1000, "first"), (1001, "bad \ud800 name"), (1002, "third")))
            rows = list(collect_legacy_evt(path))
        events = {row.details["event_id"]: row.details for row in rows if row.artifact_type == "eventlog-event"}
        [file_row] = [row.details for row in rows if row.artifact_type == "eventlog-file"]
        self.assertEqual(sorted(events), ["1000", "1001", "1002"])
        self.assertEqual(file_row["native_parse_status"], "complete-active-record-walk")
        self.assertEqual(file_row["native_invalid_utf16_record_count"], 1)
        bad = events["1001"]
        self.assertEqual(bad["data"]["Insertion1"], "bad \ufffd name")
        self.assertEqual(bad["evt_string_status"], "invalid-utf16-replaced")
        self.assertEqual(bad["evt_invalid_utf16_strings_hex"], {"Insertion1": "bad \ud800 name".encode("utf-16-le", "surrogatepass").hex()})
        self.assertNotIn("evt_string_status", events["1002"])

    def test_default_triage_collection_keeps_the_marker_and_the_stored_bytes(self) -> None:
        from rapidtriage.artifacts.windows.eventlog.provider import (
            WindowsEventLogProvider,
        )

        with tempfile.TemporaryDirectory() as tmp:
            logs = Path(tmp) / "Windows" / "System32" / "config"
            logs.mkdir(parents=True)
            (logs / "AppEvent.Evt").write_bytes(legacy_evt((1000, "first"), (1001, "bad \ud800 name"), (1002, "third")))
            rows = list(WindowsEventLogProvider(record_detail="triage").collect(Path(tmp)))
        [bad] = [row.details for row in rows if row.artifact_type == "eventlog-event" and row.details.get("event_id") == "1001"]
        self.assertEqual(bad["evt_string_status"], "invalid-utf16-replaced")
        self.assertEqual(bad["evt_invalid_utf16_strings_hex"], {"Insertion1": "bad \ud800 name".encode("utf-16-le", "surrogatepass").hex()})


class ShimCacheHeaderCountTests(unittest.TestCase):
    """W05: a Windows 7 cache whose header counts one entry more than its table still decodes the table."""

    @staticmethod
    def rows(count: int) -> list[dict[str, object]]:
        import struct

        from rapidtriage.artifacts.windows.execution.shimcache import (
            build_native_shimcache_records,
        )
        from tests.test_parser_quality_registry import HiveWriter, Key

        paths = ["\\??\\C:\\Tools\\a.exe", "\\??\\C:\\Tools\\b.exe"]
        header = bytearray(128)
        struct.pack_into("<II", header, 0, 0xBADC0FEE, count)
        table, blobs, base = b"", b"", 128 + 48 * len(paths)
        for index, path in enumerate(paths):
            raw = path.encode("utf-16le")
            table += struct.pack("<HHIQQIIQQ", len(raw), len(raw) + 2, 0, base + len(blobs), 133485408000000000 + index * 10**7, 2, 0, 0, 0)
            blobs += raw + b"\0\0"
        root = Key("ROOT")
        root.path("ControlSet001\\Control\\Session Manager\\AppCompatCache").value("AppCompatCache", 3, bytes(header) + table + blobs)
        with tempfile.TemporaryDirectory() as tmp:
            hive = Path(tmp) / "SYSTEM"
            hive.write_bytes(HiveWriter().build(root))
            return [record.details | {"type": record.artifact_type} for record in build_native_shimcache_records(hive)]

    def test_header_count_one_too_high_decodes_both_entries_and_says_so(self) -> None:
        rows = self.rows(3)
        self.assertEqual([row["type"] for row in rows], ["shimcache-schema-entry"] * 2)
        self.assertEqual([row["cache_order"] for row in rows], [0, 1])
        self.assertTrue(all(row["timestamp"] for row in rows))
        self.assertEqual({row["cache_decode_status"] for row in rows}, {"fewer-entries-than-header"})
        self.assertEqual({row["cache_stopped_at_offset"] for row in rows}, {128 + 2 * 48})
        self.assertEqual({row["cache_decode_status"] for row in self.rows(2)}, {"decoded"})


def suspicious_tasks(tasks: dict[str, str]) -> tuple[dict[str, list[str]], set[str]]:
    """``({task uri: collector risk flags}, {task uri flagged by accounts.task_suspicious})``."""
    with tempfile.TemporaryDirectory() as tmp:
        rows = write_tasks(Path(tmp), tasks)
    risk = {row["details"]["task_uri"]: row["details"]["risk_flags"] for row in rows}
    flagged = {
        flag["evidence"]["task"]
        for line in flags_of({"windows-system": rows})
        for flag in line["flags"]
        if flag["id"] == "accounts.task_suspicious"
    }
    return risk, flagged


class TaskUserFolderVariableTests(unittest.TestCase):
    """W06: a task action stored as %APPDATA%, %TEMP% or %PUBLIC% is a user-writable path like its expanded form."""

    def test_environment_variable_paths_are_flagged(self) -> None:
        from rapidtriage.core.triage_rules.base import suspicious_command

        commands = {
            "Literal": "C:\\Users\\alice\\AppData\\Roaming\\Updater\\upd.exe",
            "AppData": "%APPDATA%\\Updater\\upd.exe",
            "Temp": "%TEMP%\\upd.exe",
            "Public": "%PUBLIC%\\upd.exe",
        }
        risk, flagged = suspicious_tasks({name: task_xml(name, command) for name, command in commands.items()})
        self.assertEqual(flagged, {f"\\{name}" for name in commands})
        for name in commands:
            self.assertIn("task-user-writable-path", risk[f"\\{name}"], name)
        self.assertEqual(suspicious_command("%windir%\\system32\\svchost.exe -k netsvcs"), [])
        self.assertEqual(suspicious_command('"%ProgramFiles%\\Vendor\\agent.exe"'), [])

    def test_excluded_folder_written_as_a_variable_stays_excluded(self) -> None:
        """The catalogue exclusions (\\AppData\\Local\\Microsoft\\ …) hold for a REG_EXPAND_SZ autostart as for its expanded form."""
        commands = {
            "OneDriveLiteral": '"C:\\Users\\alice\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe" /background',
            "OneDriveVar": '"%LOCALAPPDATA%\\Microsoft\\OneDrive\\OneDrive.exe" /background',
            "DropperVar": '"%LOCALAPPDATA%\\Dropper\\sub\\drop.exe"',
        }
        run_rows = [
            {"provider": "windows-registry-artifacts", "artifact_type": "registry-persistence-entry", "path": "NTUSER.DAT",
             "details": {"key_path": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "value_name": name, "command": command}}
            for name, command in commands.items()
        ]
        startup_rows = [
            {"provider": "windows-registry-artifacts", "artifact_type": "startup-item", "path": "NTUSER.DAT",
             "details": {"item_name": name, "command": command, "enabled": True}}
            for name, command in commands.items()
        ]
        for kind, rows, rule in (("registry", run_rows, "registry.run_user_path"), ("windows-registry", startup_rows, "execution.startup_user_path")):
            with self.subTest(rule):
                # WHY: only the DropperVar artifact counts: OneDrive is excluded in both forms.
                self.assertEqual(run_rules(kind, rows)["by_rule"].get(rule), 1)


MPLOG_LINES = (
    "2026-01-02T03:04:05.123Z DETECTIONEVENT MPSOURCE_REALTIME Trojan:Win32/Synthetic file:C:\\Users\\alice\\Downloads\\x.exe",
    "2026-01-02T03:04:06.000Z Process Exclusion added: C:\\Program Files\\Vendor Tool\\agent.exe",
    "2026-01-02T03:04:07.000Z Scan started by user",
)


def mplog_rows(raw: bytes) -> list[ArtifactRecord]:
    from rapidtriage.artifacts.windows.eventlog.mplog import collect_mplog_events

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "MPLog-20260102-030405.log"
        path.write_bytes(raw)
        return list(collect_mplog_events(path))


class MplogDecodeTests(unittest.TestCase):
    """W07: one stray trailing byte or one unpaired surrogate does not turn a UTF-16 MPLog into zero events."""

    def test_odd_tail_and_lone_surrogate_keep_the_events_and_say_so(self) -> None:
        text = "\r\n".join(MPLOG_LINES) + "\r\n"
        clean = b"\xff\xfe" + text.encode("utf-16-le")
        extra = "2026-01-02T03:04:08.000Z scan file:C:\\tmp\\a\ud800b.txt\r\n"
        cases = {
            "odd tail": (clean + b"2", 3, ["odd-trailing-byte-left-out:32"]),
            "lone surrogate": (b"\xff\xfe" + (text + extra).encode("utf-16-le", "surrogatepass"), 4, ["invalid-utf16-replaced"]),
            "clean": (clean, 3, []),
        }
        for name, (raw, expected, notes) in cases.items():
            with self.subTest(name):
                rows = mplog_rows(raw)
                events = [row.details for row in rows if row.artifact_type == "defender-mplog-event"]
                [file_row] = [row.details for row in rows if row.artifact_type == "defender-mplog-file"]
                self.assertEqual(len(events), expected)
                self.assertEqual((file_row["event_count"], file_row["decode_notes"]), (expected, notes))
                self.assertEqual(file_row["text_encoding"], "utf-16le")
        events = [row.details for row in mplog_rows(cases["lone surrogate"][0]) if row.artifact_type == "defender-mplog-event"]
        self.assertEqual(events[-1]["line_decode_status"], "invalid-utf16-replaced")
        self.assertNotIn("line_decode_status", events[0])

    def test_log_without_recognized_lines_still_has_a_file_row(self) -> None:
        [file_row] = [row.details for row in mplog_rows(b"\x00\x01garbage-not-a-log-line\x00")]
        self.assertEqual((file_row["coverage_status"], file_row["event_count"]), ("no-mplog-lines-recognized", 0))


class MplogPathTests(unittest.TestCase):
    """W08: the MPLog path runs to the end of its field, spaces included."""

    def test_path_with_spaces_and_following_fields(self) -> None:
        from rapidtriage.artifacts.windows.eventlog.mplog import mplog_path_from_body

        rows = mplog_rows(b"\xff\xfe" + ("\r\n".join(MPLOG_LINES) + "\r\n").encode("utf-16-le"))
        paths = [row.details["path"] for row in rows if row.artifact_type == "defender-mplog-event"]
        self.assertEqual(paths, ["C:\\Users\\alice\\Downloads\\x.exe", "C:\\Program Files\\Vendor Tool\\agent.exe", ""])
        for body, expected in (
            ("DETECTIONEVENT X file:C:\\Program Files\\a b\\x.exe;", "C:\\Program Files\\a b\\x.exe"),
            ("ProcessImageName: C:\\Program Files\\V\\MsMpEng.exe, TotalTime: 6, Count: 1", "C:\\Program Files\\V\\MsMpEng.exe"),
            ("file:C:\\a\\one.exe file:C:\\b\\two.exe", "C:\\a\\one.exe"),
            ("Quarantine C:\\Fixtures\\sample.exe  ", "C:\\Fixtures\\sample.exe"),
        ):
            self.assertEqual(mplog_path_from_body(body), expected, body)


class TaskEveryActionTests(unittest.TestCase):
    """W10: an action appended after a benign one is judged like a task's only action."""

    def test_appended_action_is_flagged(self) -> None:
        risk, flagged = suspicious_tasks(
            {
                "EvilOnly": task_xml("EvilOnly", "C:\\Users\\Public\\evil.exe"),
                "Appended": task_xml("Appended", "C:\\Program Files\\Vendor\\update.exe", "C:\\Users\\Public\\evil.exe"),
                "Benign": task_xml("Benign", "C:\\Program Files\\Vendor\\update.exe", "C:\\Program Files\\Vendor\\report.exe"),
            }
        )
        self.assertEqual(flagged, {"\\EvilOnly", "\\Appended"})
        self.assertIn("task-user-writable-path", risk["\\Appended"])
        self.assertEqual(risk["\\Benign"], [])


class SrumZeroDateTests(unittest.TestCase):
    """W11: a SRUM row whose TimeStamp holds OLE date 0.0 has no record time."""

    def test_ole_date_zero_is_not_a_time(self) -> None:
        from tests.test_srum_usage_rows import (
            ID_MAP_COLUMNS,
            NETWORK_USAGE,
            USAGE_COLUMNS,
            collect,
            usage_row,
        )

        _inventory, rows = collect(
            [("SruDbIdMapTable", ID_MAP_COLUMNS, []), (NETWORK_USAGE, USAGE_COLUMNS, [usage_row(1, 0.0, 5, 6), usage_row(2, 45000.25, 5, 6)])]
        )
        by_id = {row["row_fields"].get("AutoIncId"): row for row in rows}
        self.assertEqual((by_id[1]["timestamp"], by_id[1]["timestamp_source"]), ("", "not-decoded"))
        self.assertTrue(str(by_id[1]["row_fields"].get("TimeStamp", "")).startswith("1899-12-30"))
        self.assertEqual((by_id[2]["timestamp"], by_id[2]["timestamp_source"]), ("2023-03-15T06:00:00+00:00", "native-ese-row-field"))


class XpChromiumProfileTests(unittest.TestCase):
    """W09: a Chrome profile under the Windows XP folder Local Settings\\Application Data is collected."""

    def test_xp_chrome_history_is_read(self) -> None:
        import sqlite3

        from rapidtriage.artifacts.windows.browser.provider import (
            WindowsBrowserArtifactsProvider,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            history = root.joinpath(
                "Documents and Settings", "alice", "Local Settings", "Application Data", "Google", "Chrome", "User Data", "Default", "History"
            )
            history.parent.mkdir(parents=True)
            con = sqlite3.connect(history)
            con.execute(
                "CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER,"
                " last_visit_time INTEGER, hidden INTEGER)"
            )
            con.execute(
                "CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, from_visit INTEGER, transition INTEGER,"
                " visit_duration INTEGER)"
            )
            con.execute("INSERT INTO urls VALUES(1,'https://example.org/xp','XP visit',1,0,12900000000000000,0)")
            con.execute("INSERT INTO visits VALUES(1,1,12900000000000000,0,805306368,0)")
            con.commit()
            con.close()
            rows = [record for record in WindowsBrowserArtifactsProvider().collect(root) if record.artifact_type == "browser-history"]
        self.assertTrue(rows)
        self.assertTrue(all(row.details.get("browser") == "chrome" for row in rows), [row.details.get("browser") for row in rows])
        self.assertIn("https://example.org/xp", json.dumps([row.details for row in rows], default=str))


if __name__ == "__main__":
    unittest.main()
