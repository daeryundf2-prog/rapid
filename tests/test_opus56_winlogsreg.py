"""Regression tests of the Windows event log, registry, SAM and system collectors (synthetic evidence only)."""

from __future__ import annotations

import json
import os
import struct
import tempfile
import unittest
import zlib
from pathlib import Path
from typing import ClassVar
from unittest import mock

from rapidtriage.artifacts.windows import common as windows_common
from rapidtriage.artifacts.windows import eventlog, registry_depth
from rapidtriage.artifacts.windows.eventlog import WindowsEventLogProvider
from rapidtriage.artifacts.windows.os_account import WindowsOsAccountProvider
from rapidtriage.artifacts.windows.registry import WindowsRegistryProvider
from rapidtriage.artifacts.windows.system import WindowsSystemArtifactsProvider
from tests.test_legacy_evt import bounds, sample_record
from tests.test_parser_quality_eventlog import (
    BASE_TIME,
    SECURITY,
    Event,
    EvtxWriter,
    logon_event,
    write_evtx,
    wstr,
)
from tests.test_parser_quality_eventlog import filetime as event_filetime
from tests.test_parser_quality_registry import (
    REG_DWORD,
    REG_SZ,
    HiveWriter,
    Key,
    build_sam_hive,
    dword,
    sz,
    write_hive,
)

CAN_DENY = os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() != 0
CONFIG = "Windows/System32/config"


class TreeCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / "evidence"
        self.root.mkdir()

    def put(self, relative: str, data: bytes | str) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
        return path

    def deny(self, path: Path) -> None:
        mode = path.stat().st_mode
        path.chmod(0)
        self.addCleanup(path.chmod, mode)

    def rows(self, provider: object, *types: str) -> list[dict]:
        records = list(provider.collect(self.root))  # type: ignore[attr-defined]
        return [{"artifact_type": row.artifact_type, **row.details} for row in records if not types or row.artifact_type in types]

    def events(self, *types: str) -> list[dict]:
        return self.rows(WindowsEventLogProvider(evtx_engine="python"), *(types or ("eventlog-event",)))


def event_xml(*events: tuple[str, int, int, str, str, str]) -> str:
    rows = "".join(
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
        f'<Provider Name="{provider}"/><EventID>{event_id}</EventID><TimeCreated SystemTime="2026-05-01T10:00:00Z"/>'
        f"<EventRecordID>{record_id}</EventRecordID><Channel>{channel}</Channel><Computer>{computer}</Computer></System>{data}</Event>"
        for provider, event_id, record_id, channel, computer, data in events
    )
    return f"<Events>{rows}</Events>"


def event_data(**values: str) -> str:
    return "<EventData>" + "".join(f'<Data Name="{name}">{value}</Data>' for name, value in values.items()) + "</EventData>"


class EventFieldTests(TreeCase):
    def one(self, provider: str, event_id: int, channel: str, data: str) -> dict:
        self.put("events.xml", event_xml((provider, event_id, 1, channel, "PC1", data)))
        return self.events()[0]

    def test_print_job_fields_follow_the_documentprinted_order(self) -> None:
        params = ("12", "secret.docx", "alice", "\\\\PC1", "HP LaserJet", "USB001", "123456", "3")
        data = "<UserData><DocumentPrinted>" + "".join(f"<Param{i}>{v}</Param{i}>" for i, v in enumerate(params, 1)) + "</DocumentPrinted></UserData>"
        row = self.one("Microsoft-Windows-PrintService", 307, "Microsoft-Windows-PrintService/Operational", data)
        self.assertEqual(
            (row["document_name"], row["printer_name"], row["user_name"], row["job_id"]), ("secret.docx", "HP LaserJet", "alice", "12")
        )
        self.assertIn("Document=secret.docx; printer=HP LaserJet; user=alice; pages=3", row["event_message"])

    def test_service_state_event_is_not_a_print_job(self) -> None:
        row = self.one("Service Control Manager", 7036, "System", event_data(param1="Windows Update", param2="running"))
        self.assertEqual((row["document_name"], row["printer_name"]), ("", ""))

    def test_workstation_lock_names_the_locked_user(self) -> None:
        row = self.one(SECURITY, 4800, "Security", event_data(TargetUserName="alice", TargetLogonId="0x5"))
        self.assertEqual((row["user_name"], row["logon_id"]), ("alice", "0x5"))

    def test_group_member_without_a_name_is_shown_by_sid(self) -> None:
        sid = "S-1-5-21-1-2-3-1001"
        row = self.one(SECURITY, 4732, "Security", event_data(MemberName="-", MemberSid=sid, TargetUserName="Administrators"))
        self.assertIn(f"Member={sid}; group=Administrators", row["event_message"])

    def test_cleared_log_message_names_the_cleared_channel(self) -> None:
        writer = EvtxWriter()
        cleared = [("SubjectUserName", wstr("eve")), ("Channel", wstr("Microsoft-Windows-PowerShell/Operational"))]
        writer.build_chunk(
            [Event(record_id=1, provider="Microsoft-Windows-Eventlog", event_id=104, channel="System",
                   when=event_filetime(BASE_TIME), user_data=("LogFileCleared", cleared))]
        )
        write_evtx(self.root / "System.evtx", writer)
        row = self.events()[0]
        self.assertEqual(row["channel"], "System")
        self.assertIn("Channel=Microsoft-Windows-PowerShell/Operational; user=eve", row["event_message"])


class EventExportTests(TreeCase):
    ROW: ClassVar[dict[str, str | int]] = {
        "EventId": 4624, "EventRecordId": "1", "Channel": "Security", "Provider": SECURITY, "Computer": "PC",
        "TimeCreated": "2026-01-01T00:00:00Z",
        "Payload": json.dumps({"EventData": {"Data": [{"@Name": "TargetUserName", "#text": "alice"}, {"@Name": "LogonType", "#text": "10"}]}}),
    }

    def file_row(self) -> dict:
        return self.events("eventlog-file")[0]

    def test_evtxecmd_json_holds_one_object_per_line(self) -> None:
        self.put("x_EvtxECmd_Output.json", "\r\n".join(json.dumps(self.ROW) for _ in range(2)))
        rows = self.events()
        self.assertEqual(len(rows), 2)
        self.assertEqual((rows[0]["target_user_name"], rows[0]["logon_type"], rows[1]["source_line_number"]), ("alice", "10", 2))

    def test_concatenated_json_skips_only_the_damaged_object(self) -> None:
        good = json.dumps(self.ROW, indent=1)
        self.put("hayabusa.json", f"{good}\n{{\n \"EventId\": oops\n}}\n{good}")
        self.assertEqual(len(self.events()), 2)
        self.assertEqual((self.file_row()["export_read_status"], self.file_row()["export_failed_row_count"]), ("partial", 1))

    def test_nested_event_exports_keep_their_identity(self) -> None:
        dump = {"Event": {"System": {
            "Provider": {"#attributes": {"Name": SECURITY}}, "EventID": {"#text": 4624, "#attributes": {"Qualifiers": 0}},
            "EventRecordID": 7, "Channel": "Security", "Computer": "PC",
            "TimeCreated": {"#attributes": {"SystemTime": "2026-01-01T00:00:00Z"}},
        }, "EventData": {"TargetUserName": "bob"}}}
        velociraptor = {"System": {
            "Provider": {"Name": SECURITY}, "EventID": {"Value": 4624}, "EventRecordID": 9, "Channel": "Security",
            "Computer": "PC", "TimeCreated": {"SystemTime": 1767225600.0},
        }, "EventData": {"TargetUserName": "eve"}}
        self.put("Security.evtx.jsonl", json.dumps(dump) + "\n" + json.dumps(velociraptor))
        found = [(r["event_id"], r["record_id"], r["timestamp"], r["provider_name"], r["target_user_name"]) for r in self.events()]
        stamp = "2026-01-01T00:00:00+00:00"
        self.assertEqual(found, [("4624", "7", stamp, SECURITY, "bob"), ("4624", "9", stamp, SECURITY, "eve")])

    def test_event_viewer_csv_with_an_unnamed_message_column(self) -> None:
        header = "수준,날짜 및 시간,원본,이벤트 ID,작업 범주"
        self.put("events.csv", f"{header}\r\n정보,2026-01-02 오후 3:04:05,Service Control Manager,7036,없음,\"서비스, 실행\"\r\n".encode("utf-8-sig"))
        row = self.events()[0]
        self.assertEqual((row["event_id"], row["provider_name"], row["timestamp"]), ("7036", "Service Control Manager", "2026-01-02 오후 3:04:05"))
        self.assertEqual(row["event_message"], "서비스, 실행")

    def test_utf16_export_is_read(self) -> None:
        self.put("events.json", json.dumps([self.ROW]).encode("utf-16"))
        self.assertEqual([row["event_id"] for row in self.events()], ["4624"])

    def test_file_without_event_fields_is_not_a_complete_empty_log(self) -> None:
        self.put("winevt.csv", "a,b\n1,2\n")
        self.assertEqual(self.file_row()["export_read_status"], "not-an-event-log")


class EventLogFileTests(TreeCase):
    LOGS = "Windows/System32/winevt/Logs"

    def write_two_chunks(self, *, dirty: bool, second_id: int) -> None:
        writer = EvtxWriter()
        when = event_filetime(BASE_TIME)
        writer.build_chunk([logon_event(1, when, user="alice", logon_id=1)])
        writer.build_chunk([logon_event(second_id, when + 10_000_000, user="eve", logon_id=2)])
        raw = bytearray(writer.file_bytes(declared_chunks=1))
        raw[120] = int(dirty)
        for index in range(2):
            chunk = 4096 + index * 65536
            struct.pack_into("<I", raw, chunk + 124, zlib.crc32(raw[chunk : chunk + 120]))
        self.put(f"{self.LOGS}/Security.evtx", bytes(raw))

    def test_dirty_header_does_not_demote_the_newest_chunk(self) -> None:
        for dirty, second_id, state in ((True, 2, "live"), (False, 2, "inactive-chunk"), (True, 900, "inactive-chunk")):
            with self.subTest(dirty=dirty, second_id=second_id):
                self.write_two_chunks(dirty=dirty, second_id=second_id)
                self.assertEqual([row["evtx_record_state"] for row in self.events()], ["live", state])

    def test_damaged_logs_are_parser_errors(self) -> None:
        self.put(f"{self.LOGS}/System.evtx", b"\0" * 8192)
        self.put("WINDOWS/system32/config/SecEvent.evt", b"garbage" * 40)
        rows = self.events("eventlog-file")
        self.assertEqual({row["native_parse_status"] for row in rows}, {"invalid-file-signature", "invalid-file-header"})
        self.assertTrue(all(row["parser_error"] for row in rows))

    @unittest.skipUnless(CAN_DENY, "needs POSIX permissions")
    def test_denied_logs_are_reported_and_the_others_kept(self) -> None:
        writer = EvtxWriter()
        writer.build_chunk([logon_event(1, event_filetime(BASE_TIME), user="a", logon_id=1)])
        denied = write_evtx(self.root / self.LOGS / "Application.evtx", writer)
        write_evtx(self.root / self.LOGS / "Security.evtx", writer)
        record = sample_record(1)
        header, eof = bounds(48, 48 + len(record), 2, 1)
        legacy = self.put("SysEvent.evt", header + record + eof)
        self.deny(denied)
        self.deny(legacy)
        rows = self.events("eventlog-event", "eventlog-file")
        self.assertEqual(sum(row["artifact_type"] == "eventlog-event" for row in rows), 1)
        errors = {Path(row["source_path"]).name for row in rows if row.get("parser_error")}
        self.assertEqual(errors, {"Application.evtx", "SysEvent.evt"})

    def test_mplog_keeps_paths_with_spaces_and_a_cut_last_character(self) -> None:
        line = "\ufeff2024-01-01T00:00:00.000Z scan of C:\\Program Files\\Evil Co\\x.exe (sha1=ab)\r\n"
        self.put("MPLog-1.log", line.encode("utf-16-le") + b"2")
        row = self.events("defender-mplog-event")[0]
        self.assertEqual((row["path"], row["timestamp"]), ("C:\\Program Files\\Evil Co\\x.exe", "2024-01-01T00:00:00.000Z"))

    def test_partial_etl_scan_is_disclosed(self) -> None:
        with mock.patch.object(eventlog.file_rows, "ETL_SCAN_LIMIT", 16):
            self.put("a.etl", b"x" * 40)
            row = self.events("etl-trace-file")[0]
        self.assertFalse(row["validation_checks"]["bounded_scan_completed"])
        self.assertEqual(row["unscanned_bytes"], 24)


def reg_hex(kind: str, data: bytes, per_line: int = 20) -> str:
    parts = [f"{byte:02x}" for byte in data]
    chunks = [",".join(parts[i : i + per_line]) for i in range(0, len(parts), per_line)]
    return f"{kind}:" + ",\\\r\n  ".join(chunks)


class RegistryExportTests(TreeCase):
    EXPLORER = r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer"

    def export(self, *lines: str) -> None:
        self.put("x.reg", ("Windows Registry Editor Version 5.00\r\n\r\n" + "\r\n".join(lines) + "\r\n").encode("utf-16"))

    def test_run_commands_are_decoded_text(self) -> None:
        command = r"%APPDATA%\a\long\path\to\evil.exe"
        self.export(r"[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce]",
                    r'"a \"q\""="C:\\Program Files\\a.exe -x"', f'"Exp"={reg_hex("hex(2)", sz(command))}')
        values = {item["value_name"]: item for item in self.rows(WindowsRegistryProvider(), "registry-run-key")[0]["persistence_values"]}
        self.assertEqual(values["Exp"]["command"], command)
        self.assertEqual(values['a "q"']["command"], r"C:\Program Files\a.exe -x")
        self.assertEqual(values['a "q"']["executable_hint"], r"C:\Program Files\a.exe")

    def test_an_export_over_the_cap_is_reported(self) -> None:
        self.export("[HKEY_CURRENT_USER\\A]")
        with mock.patch.object(registry_depth.reg_export, "MAX_EXPORT_BYTES", 10):
            (row,) = self.rows(WindowsRegistryProvider(), "collection-error")
        self.assertEqual((row["truncated"], row["limit_kind"], row["rows_read"]), (True, "registry-export-bytes", 0))


class RegistryHiveTests(TreeCase):
    def hive(self, relative: str, root: Key, **kwargs: object) -> Path:
        return write_hive(self.root, relative, HiveWriter().build(root, **kwargs))  # type: ignore[arg-type]

    def test_a_dirty_hive_is_disclosed_without_newer_log_entries(self) -> None:
        blob = HiveWriter().build(Key("ROOT"), sequence=(8, 7))
        path = write_hive(self.root, f"{CONFIG}/SYSTEM", blob)
        self.assertEqual(self.rows(WindowsRegistryProvider(), "registry-hive")[0]["transaction_log_disclosure_status"], "dirty-hive-log-missing")
        path.with_name("SYSTEM.LOG1").write_bytes(blob[:512] + b"DIRT" + b"\xff" * 508)
        hive, summary = self.rows(WindowsRegistryProvider(), "registry-hive", "registry-summary")
        self.assertEqual(hive["transaction_log_disclosure_status"], "dirty-hive-log-not-replayed")
        self.assertEqual(len(summary["transaction_log_disclosures"]), 1)

    def test_a_lost_value_list_is_not_a_complete_walk(self) -> None:
        root = Key("ROOT")
        root.path("Select").value("Current", REG_DWORD, dword(1))
        blob = bytearray(HiveWriter().build(root))
        child = blob.index(b"nk", blob.index(b"nk") + 2)
        blob[child + 0x28 : child + 0x2C] = b"\xff" * 4
        write_hive(self.root, f"{CONFIG}/SYSTEM", bytes(blob))
        self.assertEqual(self.rows(WindowsRegistryProvider(), "registry-hive")[0]["hive_completeness_status"], "incomplete")

    def test_runonceex_sections_and_the_localsystem_run_key(self) -> None:
        software = Key("ROOT")
        software.path(r"Microsoft\Windows\CurrentVersion\RunOnceEx\0001").value("1", REG_SZ, sz("evil.exe"))
        self.hive(f"{CONFIG}/SOFTWARE", software)
        default = Key("ROOT")
        default.path(r"Software\Microsoft\Windows\CurrentVersion\Run").value("x", REG_SZ, sz("system.exe"))
        self.hive(f"{CONFIG}/DEFAULT", default)
        rows = self.rows(WindowsRegistryProvider(), "registry-persistence-entry")
        self.assertEqual(
            {(row["key_path"], row["command"]) for row in rows},
            {(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx\0001", "evil.exe"),
             (r"HKU\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Run", "system.exe")},
        )

    @unittest.skipUnless(CAN_DENY, "needs POSIX permissions")
    def test_denied_hives_are_reported(self) -> None:
        for provider in (WindowsRegistryProvider(), WindowsOsAccountProvider()):
            path = write_hive(self.root, f"{CONFIG}/SAM", build_sam_hive())
            self.deny(path)
            self.assertEqual([row["reason"] for row in self.rows(provider, "collection-error")], ["unreadable"])
            path.chmod(0o600)


class AccountTests(TreeCase):
    def test_administrators_are_found_by_rid(self) -> None:
        name, localized = ("Administrators".encode("utf-16-le"), "Administratore".encode("utf-16-le"))
        blob = build_sam_hive()
        self.assertIn(name, blob)
        blob = blob.replace(name, localized)
        write_hive(self.root, f"{CONFIG}/SAM", blob)
        rows = self.rows(WindowsOsAccountProvider(), "windows-sam-account", "windows-sam-group")
        self.assertTrue(any(row.get("admin_member") for row in rows))
        self.assertTrue(any(row.get("privileged_group") for row in rows))

    def test_profiles_of_older_windows_and_lower_case_hives(self) -> None:
        self.put("Documents and Settings/kim/ntuser.dat", b"x")
        row = self.rows(WindowsOsAccountProvider(), "windows-user-profile")[0]
        self.assertEqual((row["user_name"], row["ntuser_dat_present"]), ("kim", True))


class SystemCollectorTests(TreeCase):
    def system(self, *types: str) -> list[dict]:
        return self.rows(WindowsSystemArtifactsProvider(), *types)

    def test_rotated_setupapi_log_is_read(self) -> None:
        log = ">>>  [Device Install - USB\\VID_1234&PID_5678\\SER1]\n>>>  Section start 2024/03/05 10:15:00.000\n<<<  Section end 2024/03/05 10:15:01.000\n"
        self.put("Windows/INF/setupapi.dev.20240305_101500.log", log)
        row = self.system("usb-setupapi-device")[0]
        self.assertEqual((row["serial_number"], row["evidence_source"]), ("SER1", "setupapi.dev.20240305_101500.log"))

    def test_paths_match_without_case(self) -> None:
        self.put("WINDOWS/system32/DRIVERS/ETC/hosts", "1.2.3.4 a.b\n")
        self.assertEqual([row["host_name"] for row in self.system("hosts-entry")], ["a.b"])
        found = windows_common.evidence_path(self.root, "windows", "SYSTEM32", "missing")
        self.assertEqual((found.parent.is_dir(), found.exists()), (True, False))

if __name__ == "__main__":
    unittest.main()
