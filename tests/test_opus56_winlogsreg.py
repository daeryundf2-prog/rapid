"""Regression tests of the Windows event log, registry, SAM and system collectors (synthetic evidence only)."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import struct
import tempfile
import unittest
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import ClassVar
from unittest import mock

from rapidtriage.artifacts.windows import (
    eventlog,
    os_account,
    registry,
    system,
    system_extras,
)
from rapidtriage.artifacts.windows.eventlog import WindowsEventLogProvider
from rapidtriage.artifacts.windows.os_account import WindowsOsAccountProvider
from rapidtriage.artifacts.windows.registry import (
    NativeRegistryHive,
    WindowsRegistryProvider,
)
from rapidtriage.artifacts.windows.system import WindowsSystemArtifactsProvider
from tests.test_legacy_evt import bounds, sample_record
from tests.test_parser_quality_eventlog import (
    BASE_TIME,
    SECURITY,
    Event,
    EvtxWriter,
    hex64,
    logon_event,
    u32,
    write_evtx,
    wstr,
)
from tests.test_parser_quality_eventlog import filetime as event_filetime
from tests.test_parser_quality_registry import (
    REG_BINARY,
    REG_DWORD,
    REG_SZ,
    HiveWriter,
    Key,
    build_sam_hive,
    build_system_hive,
    dword,
    filetime,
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

    def test_rows_and_digest_come_from_one_read(self) -> None:
        path = self.put("events.json", json.dumps([self.ROW]))
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        real = eventlog.details_from_mapping

        def swap(*args: object, **kwargs: object) -> dict:
            path.write_text("[]", encoding="utf-8")
            return real(*args, **kwargs)

        with mock.patch.object(eventlog, "details_from_mapping", swap):
            rows = self.events("eventlog-event", "eventlog-file")
        self.assertEqual({row["source_hashes"]["sha256"] for row in rows}, {digest})


class EventLogFileTests(TreeCase):
    LOGS = "Windows/System32/winevt/Logs"

    def test_detection_spool_stays_outside_the_evidence(self) -> None:
        temp = self.root / "Users" / "a" / "Temp"
        temp.mkdir(parents=True)
        self.put("events.xml", "<Events></Events>")
        real, used = tempfile.TemporaryFile, []

        def spy(*args: object, **kwargs: object) -> object:
            used.append(Path(str(kwargs.get("dir") or tempfile.gettempdir())).resolve())
            return real(*args, **kwargs)  # type: ignore[call-overload]

        with mock.patch.object(tempfile, "tempdir", str(temp)), mock.patch.object(tempfile, "TemporaryFile", spy):
            self.events()
        self.assertFalse([path for path in used if path.is_relative_to(self.root)])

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

    def test_record_gaps_are_per_computer(self) -> None:
        rows = [(SECURITY, 4634, n, "Security", "PC1", "") for n in (1, 2, 5)] + [(SECURITY, 4634, n, "Security", "PC2", "") for n in (9000, 9001)]
        self.put("events.xml", event_xml(*rows))
        summary = self.events("eventlog-summary")[0]
        self.assertEqual([(gap["computer"], gap["missing_count"]) for gap in summary["record_sequence_gaps"]], [("PC1", 2)])
        self.assertEqual(summary["record_sequence_gap_count"], 1)

    def test_two_copies_of_a_log_make_one_logon_session(self) -> None:
        writer = EvtxWriter()
        when = event_filetime(BASE_TIME)
        logoff = [("TargetUserName", wstr("a")), ("TargetLogonId", hex64(5)), ("LogonType", u32(10))]
        writer.build_chunk(
            [logon_event(1, when, user="a", logon_id=5),
             Event(record_id=2, provider=SECURITY, event_id=4634, channel="Security", when=when + 10**7, data=logoff)]
        )
        for folder in ("a", "b"):
            write_evtx(self.root / folder / "Security.evtx", writer)
        sessions = self.events("eventlog-logon-session")
        self.assertEqual([(row["session_status"], row["event_ids"]) for row in sessions], [("closed", ["4624", "4634"])])
        self.assertEqual([Path(path).parent.name for path in sessions[0]["duplicate_source_files"]], ["b"])

    def test_mplog_keeps_paths_with_spaces_and_a_cut_last_character(self) -> None:
        line = "\ufeff2024-01-01T00:00:00.000Z scan of C:\\Program Files\\Evil Co\\x.exe (sha1=ab)\r\n"
        self.put("MPLog-1.log", line.encode("utf-16-le") + b"2")
        row = self.events("defender-mplog-event")[0]
        self.assertEqual((row["path"], row["timestamp"]), ("C:\\Program Files\\Evil Co\\x.exe", "2024-01-01T00:00:00.000Z"))

    def test_partial_etl_scan_is_disclosed(self) -> None:
        with mock.patch.object(eventlog, "ETL_SCAN_LIMIT", 16):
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

    def test_continued_values_are_whole_and_mru_follows_mrulistex(self) -> None:
        name = "a very long newest document name.docx"
        order = struct.pack("<4I", 5, 2, 0, 0xFFFFFFFF)
        self.export(f"[{self.EXPLORER}\\RecentDocs]", f'"0"={reg_hex("hex", sz("old.txt"))}', f'"5"={reg_hex("hex", sz(name))}',
                    f'"MRUListEx"={reg_hex("hex", order)}')
        row = self.rows(WindowsRegistryProvider(), "registry-user-activity")[0]["decoded_values"]
        self.assertEqual((row["5"]["activity_value"], row["5"]["mru_position"]), (name, 0))
        self.assertEqual(row["0"]["mru_position"], 2)

    def test_run_commands_are_decoded_text(self) -> None:
        command = r"%APPDATA%\a\long\path\to\evil.exe"
        self.export(r"[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce]",
                    r'"a \"q\""="C:\\Program Files\\a.exe -x"', f'"Exp"={reg_hex("hex(2)", sz(command))}')
        values = {item["value_name"]: item for item in self.rows(WindowsRegistryProvider(), "registry-run-key")[0]["persistence_values"]}
        self.assertEqual(values["Exp"]["command"], command)
        self.assertEqual(values['a "q"']["command"], r"C:\Program Files\a.exe -x")
        self.assertEqual(values['a "q"']["executable_hint"], r"C:\Program Files\a.exe")

    def test_a_key_after_a_cut_off_value_is_kept(self) -> None:
        self.export("[HKEY_CURRENT_USER\\A]", '"cut"=hex:01,02,\\', "[HKEY_CURRENT_USER\\B]", '"v"=dword:00000001')
        self.assertEqual([row["key"][-1] for row in self.rows(WindowsRegistryProvider(), "registry-key")], ["A", "B"])

    def test_long_values_say_how_much_is_missing(self) -> None:
        with mock.patch.object(registry, "MAX_EXPORT_ROW_VALUE_CHARS", 10):
            self.export("[HKEY_CURRENT_USER\\A]", '"v"="0123456789abcdef"')
            row = self.rows(WindowsRegistryProvider(), "registry-key")[0]
        self.assertEqual(row["truncated_value_chars"], {"v": 18})

    def test_an_export_over_the_cap_is_reported(self) -> None:
        self.export("[HKEY_CURRENT_USER\\A]")
        with mock.patch("rapidtriage.artifacts.windows.registry_depth.MAX_EXPORT_BYTES", 10):
            self.assertEqual([row["reason"] for row in self.rows(WindowsRegistryProvider(), "collection-error")], ["unparsed"])

    def test_dropped_export_values_reach_the_summary(self) -> None:
        self.export("[HKEY_CURRENT_USER\\A]", '"v"=hex:' + "00," * 40 + "\\", "  00")
        with mock.patch("rapidtriage.artifacts.windows.registry_depth.MAX_EXPORT_VALUE_CHARS", 20):
            summary = self.rows(WindowsRegistryProvider(), "registry-summary")[0]
        self.assertEqual(summary["export_decode_limits"][0]["oversized_export_value_count"], 1)

    def test_known_dlls_use_the_selected_control_set(self) -> None:
        dlls = r"\Control\Session Manager\KnownDLLs]"
        self.export(r"[HKEY_LOCAL_MACHINE\SYSTEM\Select]", '"Current"=dword:00000002',
                    r"[HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001" + dlls, '"a"="old.dll"',
                    r"[HKEY_LOCAL_MACHINE\SYSTEM\ControlSet002" + dlls, '"a"="evil.dll"')
        self.assertEqual([row["dll_name"] for row in self.rows(WindowsRegistryProvider(), "registry-known-dll")], ["evil.dll"])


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

    def test_deleted_korean_and_default_values_are_recovered(self) -> None:
        def cell(name: bytes, flags: int) -> bytes:
            return b"vk" + struct.pack("<HIIIHH", len(name), 0x80000004, 0x41, 1, flags, 0) + name

        payloads = (cell("보안프로그램".encode("utf-16-le"), 0), cell(b"", 0), cell("\ue000\ue001".encode("utf-16-le"), 0))
        path = self.hive("Users/a/NTUSER.DAT", Key("ROOT"), free_payloads=payloads)
        with NativeRegistryHive.open(path) as hive:
            found, _stats = registry.iter_registry_free_cell_candidates(hive)
        self.assertEqual([item["name"] for item in found], ["보안프로그램", "(default)"])

    def test_short_value_data_is_counted(self) -> None:
        root = Key("ROOT")
        root.value("v", REG_BINARY, b"x" * 40)
        blob = bytearray(HiveWriter().build(root))
        value = blob.index(b"vk")
        struct.pack_into("<I", blob, value + 4, 400)
        with NativeRegistryHive.from_bytes(bytes(blob)) as hive:
            hive.value_bytes(hive.values(hive.root)[0])
            self.assertEqual(dict(hive.errors), {"value-data-truncated": 1})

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

    def test_usb_first_install_is_property_0065(self) -> None:
        root = Key("ROOT")
        root.path("Select").value("Current", REG_DWORD, dword(1))
        group = root.path(
            r"ControlSet001\Enum\USBSTOR\Disk&Ven_A&Prod_B&Rev_1\SER1&0\Properties\{83da6326-97a6-4088-9453-a1923f573b29}"
        )
        for code, year in (("0064", 2025), ("0065", 2021)):
            stamp = filetime(datetime(year, 1, 1, tzinfo=timezone.utc)).to_bytes(8, "little")
            group.key(code).value("", 0x10, stamp)
        self.hive(f"{CONFIG}/SYSTEM", root)
        row = self.rows(WindowsRegistryProvider(), "windows-usb-device")[0]
        self.assertEqual((row["first_install_at"][:4], row["install_at"][:4]), ("2021", "2025"))
        self.assertEqual(row["first_install_source"], "FirstInstallDate(0065)")

    def test_rows_and_digest_come_from_one_read(self) -> None:
        for name, blob, provider in (
            ("SYSTEM", build_system_hive(), WindowsRegistryProvider()),
            ("SAM", build_sam_hive(), WindowsOsAccountProvider()),
        ):
            with self.subTest(name=name):
                path = write_hive(self.root, f"{CONFIG}/{name}", blob)
                with mock.patch.object(Path, "open", autospec=True, side_effect=Path.open) as opened:
                    rows = self.rows(provider)
                self.assertLessEqual(sum(call.args[0] == path for call in opened.call_args_list), 1)
                digests = {row["source_hashes"]["sha256"] for row in rows if (row.get("source_hashes") or {}).get("sha256")}
                self.assertEqual(digests, {hashlib.sha256(blob).hexdigest()})
                path.unlink()

    @unittest.skipUnless(CAN_DENY, "needs POSIX permissions")
    def test_denied_hives_are_reported(self) -> None:
        for provider in (WindowsRegistryProvider(), WindowsOsAccountProvider()):
            path = write_hive(self.root, f"{CONFIG}/SAM", build_sam_hive())
            self.deny(path)
            self.assertEqual([row["reason"] for row in self.rows(provider, "collection-error")], ["unreadable"])
            path.chmod(0o600)


class AccountTests(TreeCase):
    def test_exported_f_value_holds_acb_bits(self) -> None:
        raw = bytearray(0x50)
        struct.pack_into("<H", raw, 0x38, 0x215)
        flags = os_account.decode_sam_f_value(bytes(raw))["user_account_control_flags"]
        self.assertEqual(flags, ["ACCOUNTDISABLE", "PASSWD_NOTREQD", "NORMAL_ACCOUNT", "DONT_EXPIRE_PASSWORD"])

    def test_exported_v_layout_matches_the_native_layout(self) -> None:
        header, data = bytearray(0xCC), b""
        for name, offset in os_account.SAM_V_FIELDS:
            encoded = f"<{name}>".encode("utf-16-le")
            struct.pack_into("<II", header, offset, len(data), len(encoded))
            data += encoded
        fields = os_account.decode_sam_v_value(bytes(header) + data)["layout_string_fields"]
        self.assertEqual((fields["home_directory"], fields["logon_script"], fields["profile_path"]), ("<home_directory>", "<logon_script>", "<profile_path>"))

    def test_boot_and_shutdown_times(self) -> None:
        self.assertEqual(os_account.parse_timestamp_value("20240101120000.500000+540"), "2024-01-01T03:00:00+00:00")
        stamp = filetime(datetime(2024, 1, 1, tzinfo=timezone.utc)).to_bytes(8, "little")
        self.assertEqual(os_account.parse_timestamp_value("hex:" + ",".join(f"{byte:02x}" for byte in stamp)), "2024-01-01T00:00:00+00:00")

    def test_even_length_utf8_export_is_not_utf16(self) -> None:
        text = "[HKEY_LOCAL_MACHINE\\SYSTEM\\Select]\r\n\"Current\"=dword:00000001\r\n"
        for padding in ("", "\n"):
            self.assertEqual(os_account.decode_reg_export((text + padding).encode()), text + padding)

    def test_administrators_are_found_by_rid(self) -> None:
        name, localized = ("Administrators".encode("utf-16-le"), "Administratore".encode("utf-16-le"))
        blob = build_sam_hive()
        self.assertIn(name, blob)
        blob = blob.replace(name, localized)
        write_hive(self.root, f"{CONFIG}/SAM", blob)
        rows = self.rows(WindowsOsAccountProvider(), "windows-sam-account", "windows-sam-group")
        self.assertTrue(any(row.get("admin_member") for row in rows))
        self.assertTrue(any(row.get("privileged_group") for row in rows))

    def test_a_name_missing_from_v_comes_from_the_names_key(self) -> None:
        root = Key("ROOT")
        users = root.path(r"SAM\Domains\Account\Users")
        users.key("Names").key("ghost").value("", 0x3E9, b"")
        users.key("000003E9").value("F", REG_BINARY, bytes(0x50)).value("V", REG_BINARY, bytes(0xCC))
        write_hive(self.root, f"{CONFIG}/SAM", HiveWriter().build(root))
        self.assertEqual([row["user_name"] for row in self.rows(WindowsOsAccountProvider(), "windows-sam-account")], ["ghost"])

    def test_profiles_of_older_windows_and_lower_case_hives(self) -> None:
        self.put("Documents and Settings/kim/ntuser.dat", b"x")
        row = self.rows(WindowsOsAccountProvider(), "windows-user-profile")[0]
        self.assertEqual((row["user_name"], row["ntuser_dat_present"]), ("kim", True))

    @unittest.skipUnless(CAN_DENY, "needs POSIX permissions")
    def test_a_denied_profile_does_not_hide_the_next(self) -> None:
        for user in ("alice", "bob"):
            self.put(f"Users/{user}/NTUSER.DAT", b"x")
        self.deny(self.root / "Users" / "alice")
        rows = self.rows(WindowsOsAccountProvider())
        self.assertEqual([row["artifact_type"] for row in rows], ["collection-error", "windows-user-profile"])


TASK = (
    '<?xml version="1.0" encoding="UTF-16"?><Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
    "<Triggers><LogonTrigger><Enabled>true</Enabled><UserId>PC\\alice</UserId></LogonTrigger></Triggers>"
    "<Principals><Principal><UserId>S-1-5-18</UserId></Principal></Principals><Settings><Enabled>false</Enabled></Settings>"
    "<Actions><ComHandler><ClassId>{AB}</ClassId><Data>d</Data></ComHandler><Exec><Command>c.exe</Command></Exec></Actions></Task>"
)


class SystemCollectorTests(TreeCase):
    def system(self, *types: str) -> list[dict]:
        return self.rows(WindowsSystemArtifactsProvider(), *types)

    def test_task_account_state_and_com_action(self) -> None:
        self.put("Windows/System32/Tasks/x", TASK.encode("utf-16"))
        self.put("Windows/System32/Tasks/broken", TASK.replace("c.exe", "c\x01.exe").encode("utf-16"))
        broken, task = self.system("task-scheduler-task", "collection-error")
        self.assertEqual((task["user_id"], task["enabled"], task["actions"][0]["class_id"]), ("S-1-5-18", False, "{AB}"))
        self.assertEqual((broken["artifact_type"], broken["reason"]), ("collection-error", "unparsed"))

    def test_firewall_log_is_read_whole_and_never_as_utc_web_log(self) -> None:
        head = "#Version: 1.5\n#Time Format: Local\n#Fields: date time action protocol src-ip dst-ip\n"
        allowed = "2024-01-01 00:00:00 ALLOW TCP 1.1.1.1 2.2.2.2\n" * 600
        self.put("Windows/System32/LogFiles/Firewall/pfirewall.log", head + allowed + "2024-01-02 00:00:01 DROP TCP 6.6.6.6 2.2.2.2\n")
        rows = self.system("firewall-log", "web-server-log")
        self.assertEqual([row["artifact_type"] for row in rows], ["firewall-log"])
        self.assertEqual((rows[0]["entry_count"], rows[0]["blocked_count"], rows[0]["entry_time_zone"]), (601, 1, "local"))
        self.assertEqual(rows[0]["last_entry_time"], "2024-01-02 00:00:01")

    def test_hosts_entry_far_below_the_top_is_found(self) -> None:
        self.put("Windows/System32/drivers/etc/hosts", "\n" * 5001 + "6.6.6.6 bank.example\n")
        self.assertEqual([row["host_name"] for row in self.system("hosts-entry")], ["bank.example"])

    def test_defender_policy_counts_go_beyond_the_listed_entries(self) -> None:
        key = "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Defender\\"
        excluded = "".join(f'"C:\\\\p{index}"=dword:00000000\n' for index in range(300))
        self.put("Windows Defender.reg", f'{key}Exclusions\\Paths]\n{excluded}{key}Real-Time Protection]\n"DisableRealtimeMonitoring"=dword:00000001\n')
        profile = self.system("defender-policy-artifact")[0]["defender_policy_profile"]
        self.assertEqual((profile["exclusion_entry_count"], profile["disabled_protection_entry_count"], profile["entries_truncated"]), (300, 1, True))
        self.assertEqual(profile["exclusion_entries"][0]["name"], "C:\\p0")

    def test_rotated_setupapi_log_is_read(self) -> None:
        log = ">>>  [Device Install - USB\\VID_1234&PID_5678\\SER1]\n>>>  Section start 2024/03/05 10:15:00.000\n<<<  Section end 2024/03/05 10:15:01.000\n"
        self.put("Windows/INF/setupapi.dev.20240305_101500.log", log)
        row = self.system("usb-setupapi-device")[0]
        self.assertEqual((row["serial_number"], row["evidence_source"]), ("SER1", "setupapi.dev.20240305_101500.log"))

    def test_personal_wifi_profile_is_not_enterprise(self) -> None:
        review = system.wifi_profile_review_profile(Path("x"), {"use_one_x": "false", "authentication": "WPA2PSK"})
        self.assertFalse(review["enterprise_authentication_candidate"])

    def test_web_log_sample_is_disclosed(self) -> None:
        line = '1.1.1.1 - - [01/Jan/2024:00:00:00 +0900] "GET /a HTTP/1.1" 200 1\n'
        with mock.patch.object(system, "WEB_LOG_SAMPLE_CHARS", len(line) + 5):
            self.put("inetpub/a.log", line * 3)
            row = self.system("web-server-log")[0]
        self.assertEqual((row["scan_truncated"], row["parsed_row_count"]), (True, 1))

    @unittest.skipUnless(CAN_DENY, "needs POSIX permissions")
    def test_one_denied_file_does_not_end_the_collectors(self) -> None:
        downloads = "ProgramData/Microsoft/Network/Downloader"
        self.deny(self.put(f"{downloads}/qmgr.dat", b"x"))
        self.put(f"{downloads}/qmgr.db", b"x")
        self.put("Windows/System32/drivers/etc/hosts", "1.2.3.4 a.b\n")
        self.assertEqual(
            [row["artifact_type"] for row in self.system("collection-error", "bits-qmgr-transfer-candidate", "hosts-entry")],
            ["collection-error", "bits-qmgr-transfer-candidate", "hosts-entry"],
        )

    @unittest.skipUnless(CAN_DENY, "needs POSIX permissions")
    def test_a_denied_user_folder_does_not_hide_the_next_user(self) -> None:
        for user in ("alice", "bob"):
            self.put(f"Users/{user}/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/{user}.bat", b"x")
        self.deny(self.root / "Users" / "alice" / "AppData")
        rows = self.system("startup-item", "collection-error")
        self.assertEqual([row["item_name"] for row in rows if row["artifact_type"] == "startup-item"], ["bob.bat"])
        self.assertTrue([row for row in rows if row["artifact_type"] == "collection-error"])

    def test_paths_match_without_case(self) -> None:
        self.put("WINDOWS/system32/DRIVERS/ETC/hosts", "1.2.3.4 a.b\n")
        self.assertEqual([row["host_name"] for row in self.system("hosts-entry")], ["a.b"])
        found = system_extras.evidence_path(self.root, "windows", "SYSTEM32", "missing")
        self.assertEqual((found.parent.is_dir(), found.exists()), (True, False))

    def test_rows_and_digest_come_from_one_read(self) -> None:
        profile = "<WLANProfile><name>home</name></WLANProfile>"
        files = {
            "Windows/System32/spool/PRINTERS/1.SPL": b"C:\\a.docx",
            "ProgramData/Microsoft/Network/Downloader/qmgr.dat": b"http://a.example/x",
            "Windows/INF/setupapi.dev.log": b">>>  [Device Install - USB\\VID_1234&PID_5678\\S1]\n",
            "ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/{A}/p.xml": profile.encode(),
            "Users/a/thumbcache_96.db": b"CMMM" + bytes(64),
            "Windows/System32/Tasks/x": TASK.encode("utf-16"),
            "Windows Defender.reg": b'[HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths]\n"C:\\\\a"=dword:0\n',
            "ProgramData/Microsoft/Windows Defender/Support/MPLog-1.log": b"threat found\n",
            "ProgramData/Microsoft/Windows/WER/ReportArchive/r/Report.wer": b"EventType=APPCRASH\n",
            "Windows/System32/wbem/Repository/OBJECTS.DATA": b"__EventFilter",
            "Users/a/x.exe.Zone.Identifier": b"[ZoneTransfer]\nZoneId=3\n",
        }
        paths = {self.put(name, data): hashlib.sha256(data).hexdigest() for name, data in files.items()}
        with mock.patch.object(Path, "open", autospec=True, side_effect=Path.open) as opened:
            rows = self.system()
        reads = {path.name: sum(call.args[0] == path for call in opened.call_args_list) for path in paths}
        self.assertEqual({name: count for name, count in reads.items() if count > 1}, {})
        for path, digest in paths.items():
            found = {row["source_hashes"]["sha256"] for row in rows if row["source_path"] == str(path)}
            self.assertEqual(found, {digest}, path.name)

    def test_every_activity_row_is_emitted(self) -> None:
        path = self.put("Users/a/AppData/Local/ConnectedDevicesPlatform/L.a/ActivitiesCache.db", b"")
        connection = sqlite3.connect(path)
        connection.execute("CREATE TABLE Activity (Id TEXT, AppId TEXT, StartTime INTEGER)")
        connection.executemany("INSERT INTO Activity VALUES (?, 'app', ?)", [(str(n), 1_700_000_000 + n) for n in range(150)])
        connection.commit()
        connection.close()
        for limit, emitted in ((5000, 150), (20, 20)):
            with self.subTest(limit=limit), mock.patch.object(system, "ACTIVITY_ROW_LIMIT", limit):
                rows = self.system("activities-cache-row-candidate")
                database = self.system("activities-cache-db")[0]
                self.assertEqual(len(rows), emitted)
                self.assertEqual((database["timeline_row_count"], database["timeline_rows_truncated"]), (emitted, emitted < 150))
                self.assertLessEqual(len(database["sqlite_schema_inventory"]["tables"][0]["normalized_timeline_samples"]), 10)

    def test_antivirus_log_uses_one_date_order(self) -> None:
        row = "\t10:00:00\tDeleted\tPC\\u\tC:\\a.exe\tC:\\b.exe\tEICAR (Virus)\n"
        path = self.put("mcafee/OnAccessScanLog.txt", "".join(f"{day}/04/2024{row}" for day in (11, 13)))
        stamps = [record.details["timestamp"] for record in system_extras.mcafee_log_records(path, "p")]
        self.assertEqual(stamps, ["2024-04-11T10:00:00", "2024-04-13T10:00:00"])
        path.write_text(f"11/04/2024{row}", encoding="utf-8")
        only = next(iter(system_extras.mcafee_log_records(path, "p"))).details
        self.assertEqual(only["date_order_status"], "ambiguous-assumed-month-first")


if __name__ == "__main__":
    unittest.main()
