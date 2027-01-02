"""Event rows name what the event says, not what its record header says.

Expected values are worked out by hand from the published field order of each event.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from rapidtriage.artifacts.windows import eventlog
from rapidtriage.artifacts.windows.eventlog.detections import (
    build_builtin_detection_records,
)
from rapidtriage.artifacts.windows.eventlog.logon_sessions import (
    build_logon_session_records,
    logon_session_input_record,
)
from tests.test_parser_quality_eventlog import (
    BASE_TIME,
    SECURITY,
    Event,
    EvtxWriter,
    collect,
    events_of,
    filetime,
    hex64,
    sid,
    u32,
    write_evtx,
    wstr,
)

ALICE = "S-1-5-21-1-2-3-1001"
UMDF = "Microsoft-Windows-DriverFrameworks-UserMode"
RCM = "Microsoft-Windows-TerminalServices-RemoteConnectionManager"
PRINT_PARAMS = ("12", "계약서.hwp", "alice", "\\\\PC1", "HP LaserJet", "USB001", "20480", "3")


def native(provider: str, event_id: int, channel: str, *, user_sid: str | None = None, **parts: object) -> dict:
    writer = EvtxWriter()
    writer.build_chunk([Event(
        record_id=1, provider=provider, event_id=event_id, channel=channel, when=filetime(BASE_TIME), user_sid=user_sid, **parts,
    )])
    with tempfile.TemporaryDirectory() as tmp:
        rows, _ = collect(write_evtx(Path(tmp) / "One.evtx", writer))
    return events_of(rows)[0]


def exported(**fields: object) -> dict:
    return eventlog.details_from_mapping(
        fields, parser="windows-eventlog-json", source_format="json", source_path=Path("sample.json"), source_index=0, source_hashes={},
    )


class EventFieldMeaningTests(unittest.TestCase):
    def test_print_job_names_document_printer_and_user(self) -> None:
        names = [f"Param{index}" for index in range(1, 9)]
        rows = {
            "evtx": native(
                eventlog.PROVIDER_PRINT_SERVICE, 307, "Microsoft-Windows-PrintService/Operational", user_sid=ALICE,
                user_data=("DocumentPrinted", [(name, wstr(value)) for name, value in zip(names, PRINT_PARAMS)]),
            ),
            "flat": exported(EventID=307, ProviderName=eventlog.PROVIDER_PRINT_SERVICE, **dict(zip(names, PRINT_PARAMS))),
        }
        for source, row in rows.items():
            with self.subTest(source=source):
                self.assertEqual(
                    [row[key] for key in ("document_name", "printer_name", "user_name", "workstation_name", "job_id")],
                    ["계약서.hwp", "HP LaserJet", "alice", "\\\\PC1", "12"],
                )
                self.assertIn("bytes=20480; pages=3; job=12", row["event_message"])
        self.assertEqual(rows["evtx"]["user_sid"], ALICE)

    def test_positional_parameters_of_other_events_are_no_document(self) -> None:
        row = native(RCM, 1149, f"{RCM}/Operational", user_sid="S-1-5-20", user_data=(
            "EventXML", [("Param1", wstr("alice")), ("Param2", wstr("CORP")), ("Param3", wstr("10.0.0.5"))]))
        self.assertEqual((row["document_name"], row["printer_name"]), ("", ""))
        self.assertIn("User=alice; domain=CORP; source=10.0.0.5.", row["event_message"])
        # WHY: evidence: the record was written by NETWORK SERVICE; that is not alice's SID.
        self.assertEqual((row["user_sid"], row["record_user_sid"]), ("", "S-1-5-20"))
        rendering = exported(EventID=805, ProviderName=eventlog.PROVIDER_PRINT_SERVICE, Param1="12")
        self.assertEqual(rendering["message_rendering"]["status"], "no-template-available")
        self.assertIn('"Param1": "12"', rendering["event_message"])

    def test_cleared_log_is_the_one_the_event_names(self) -> None:
        row = native("Microsoft-Windows-Eventlog", 104, "System", user_sid=ALICE, user_data=("LogFileCleared", [
            ("SubjectUserName", wstr("관리자")), ("SubjectDomainName", wstr("PC1")), ("Channel", wstr("Application")),
        ]))
        self.assertIn("Channel=Application; user=관리자", row["event_message"])
        self.assertEqual((row["channel"], row["user_sid"]), ("System", ALICE))
        # WHY: evidence: a flat row whose only Channel is the log the event was written to does not say which log was cleared.
        flat = exported(EventID=104, Channel="System", ProviderName="Microsoft-Windows-Eventlog", SubjectUserName="관리자")
        self.assertNotIn("Channel=System", flat["event_message"])
        self.assertIn("Channel", flat["message_rendering"]["missing_fields"])

    def test_wmi_provider_is_the_loaded_one(self) -> None:
        row = native("Microsoft-Windows-WMI-Activity", 5857, "Microsoft-Windows-WMI-Activity/Operational", user_data=(
            "Operation_StartedOperational", [("ProviderName", wstr("CIMWin32"))]))
        self.assertIn("Provider=CIMWin32", row["event_message"])
        self.assertEqual(row["provider_name"], "Microsoft-Windows-WMI-Activity")

    def test_usb_driver_events_say_start_or_removal_only_by_request_code(self) -> None:
        def message(event_id: int, minor: int) -> str:
            return native(UMDF, event_id, f"{UMDF}/Operational", user_data=("UMDFHostDeviceRequest", [
                ("LifetimeId", wstr("{L}")), ("InstanceId", wstr("USBSTOR\\DISK\\1")),
                ("RequestMajorCode", u32(27)), ("RequestMinorCode", u32(minor)), ("Status", u32(0)),
            ]))["event_message"]

        start, removal, surprise = message(2100, 0), message(2100, 2), message(2102, 23)
        self.assertIn("Device=USBSTOR\\DISK\\1; lifetime={L}; major=27; minor=0; status=0.", start)
        self.assertIn("장치 시작(연결)", start)
        self.assertIn("장치 제거(분리)", removal)
        self.assertIn("예고 없는 제거(분리)", surprise)
        for event_id in (2101, 2105):
            self.assertIn("장치 시작(연결)", message(event_id, 0))
            self.assertNotIn("분리", message(event_id, 0))
        # WHY: wdm.h specification: IRP_MN_QUERY_CAPABILITIES (9) neither starts nor removes the device.
        self.assertNotIn("Operation=", message(2100, 9))
        loading = native(UMDF, 2004, f"{UMDF}/Operational", user_data=("X", [("InstanceId", wstr("USBSTOR\\DISK\\1"))]))
        self.assertIn("loading a driver", loading["event_message"])

    def test_created_process_and_its_user_come_from_the_event(self) -> None:
        row = native(SECURITY, 4688, "Security", data=[
            ("SubjectUserSid", sid(ALICE)), ("SubjectUserName", wstr("alice")), ("NewProcessId", hex64(0x1A2C)),
            ("NewProcessName", wstr("C:\\a.exe")), ("ProcessId", hex64(0x10)), ("TargetUserSid", sid("S-1-0-0")),
        ])
        # WHY: Security 4688 schema: 0x1a2c = 6700; 612 is the process that wrote the record, 0x10 the creator.
        self.assertEqual(
            [row[key] for key in ("user_sid", "process_id", "process_id_source", "record_process_id")],
            [ALICE, "6700", "event-data", "612"],
        )
        sysmon = native(eventlog.PROVIDER_SYSMON, 1, f"{eventlog.PROVIDER_SYSMON}/Operational", user_sid="S-1-5-18", data=[
            ("ProcessId", u32(6700)), ("Image", wstr("C:\\a.exe")), ("User", wstr("PC1\\alice")),
        ])
        self.assertEqual(
            [sysmon[key] for key in ("user_name", "user_sid", "record_user_sid", "process_id", "record_process_id")],
            ["PC1\\alice", "", "S-1-5-18", "6700", "612"],
        )
        system = native(eventlog.PROVIDER_SYSMON, 1, f"{eventlog.PROVIDER_SYSMON}/Operational", user_sid="S-1-5-18", data=[
            ("Image", wstr("C:\\a.exe")), ("User", wstr("NT AUTHORITY\\SYSTEM")),
        ])
        self.assertEqual((system["user_sid"], system["process_id"], system["record_process_id"]), ("S-1-5-18", "", "612"))

    def test_a_detection_keeps_the_account_that_wrote_the_record(self) -> None:
        """CFReDS 2015: BITS writes event 4 as SYSTEM about a job of the user "informant"; the SID is not that of the user."""
        provider = "Microsoft-Windows-Bits-Client"
        writer = EvtxWriter()
        writer.build_chunk([Event(
            record_id=1, provider=provider, event_id=4, channel=f"{provider}/Operational", when=filetime(BASE_TIME), user_sid="S-1-5-18",
            data=[("User", wstr("PC1\\informant")), ("jobTitle", wstr("update"))],
        )])
        with tempfile.TemporaryDirectory() as tmp:
            rows, _ = collect(write_evtx(Path(tmp) / "Bits.evtx", writer))
        [detection] = build_builtin_detection_records(rows)
        found = [*events_of(rows), detection.details]
        self.assertEqual({(row["user_name"], row["user_sid"], row["record_user_sid"]) for row in found}, {("PC1\\informant", "", "S-1-5-18")})

    def test_missing_sids_are_not_account_identifiers(self) -> None:
        event = {"EventID": 4624, "Channel": "Security", "TargetUserName": "sample"}
        valid = "S-1-5-21-1-2-3-1001"
        for missing in ("-", " N/A ", "null", "S-1-0-0", "unknown"):
            self.assertEqual(exported(**event, UserSid=missing)["user_sid"], "")
            self.assertEqual(exported(**event, TargetUserSid=missing, TargetSid=valid)["user_sid"], valid)
            self.assertEqual(exported(**event, TargetUserSid=valid, UserSid=missing)["user_sid"], valid)
        for written in (f"%{{{valid}}}", f"{valid} (LAB\\sample)"):
            self.assertEqual(exported(**event, TargetUserSid=written)["user_sid"], valid)

    def test_exported_logon_and_logoff_are_one_session_of_the_target_account(self) -> None:
        subject = {"SubjectUserName": "PC1$", "SubjectUserSid": "S-1-5-18"}
        target = {"TargetUserName": "alice", "TargetUserSid": ALICE, "TargetLogonId": "0x1a2b", "LogonType": "2"}
        header = {"Channel": "Security", "Computer": "PC1", "ProviderName": SECURITY}
        events = [
            {**header, "EventID": 4624, "TimeCreated": "2025-05-01T01:00:00Z", **subject, **target},
            {**header, "EventID": 4634, "TimeCreated": "2025-05-01T02:00:00Z", **target},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Windows/System32/winevt/Logs/Security.jsonl"
            path.parent.mkdir(parents=True)
            path.write_text("\n".join(map(json.dumps, events)), encoding="utf-8")
            rows = list(eventlog.WindowsEventLogProvider().collect(Path(tmp)))
        logon = next(row.details for row in rows if row.details.get("event_id") == "4624")
        self.assertEqual((logon["user_name"], logon["user_sid"]), ("alice", ALICE))
        sessions = [row.details for row in rows if row.artifact_type == "eventlog-logon-session"]
        self.assertEqual([(row["user_name"], row["duration_seconds"]) for row in sessions], [("alice", 3600)])

    def sessions(self, *events):
        inputs = []
        for index, fields in enumerate(events):
            header = {
                "Channel": "Security", "Computer": "PC1", "ProviderName": SECURITY, "EventRecordID": index + 1,
                "TimeCreated": f"2025-05-01T01:0{index}:00Z",
            }
            details = exported(**(header | fields))
            if fields.get("recovered"):
                details["evtx_record_state"] = "slack-recovered"
            record = eventlog.event_record(Path("Security.json"), "eventlog-event", details)
            inputs.append(logon_session_input_record(record))
        return [row.details for row in build_logon_session_records(Path("."), inputs)]

    def test_all_sessions_cite_one_resolution_of_the_evidence_root(self):
        root = Mock(spec=Path)
        root.resolve.return_value = Path("evidence").resolve()
        inputs = []
        for user in ("alice", "bob"):
            details = exported(EventID=4624, Channel="Security", ProviderName=SECURITY, TargetUserName=user)
            inputs.append(eventlog.event_record(Path("Security.json"), "eventlog-event", details))
        sessions = build_logon_session_records(root, inputs)
        root.resolve.assert_called_once_with()
        expected = str(root.resolve.return_value)
        self.assertEqual([(r.path, r.details["source_path"]) for r in sessions], [(expected, expected)] * 2)

    def test_same_logon_id_does_not_merge_accounts_or_transfer_privileges(self):
        target = {"TargetUserName": "가상", "TargetLogonId": "0x41", "TargetUserSid": ALICE}
        start = dict(target, EventID=4624, TargetDomainName="corp.example")
        end = dict(target, EventID=4634, TargetDomainName="LAB")
        other = "S-1-5-21-1-2-3-1002"
        privilege = dict(EventID=4672, SubjectUserName="가상", SubjectLogonId="0x41", SubjectUserSid=other)
        session, separate = self.sessions(start, privilege, end)
        self.assertEqual((session["event_ids"], session["duration_seconds"]), (["4624", "4634"], 120))
        self.assertNotIn("privileged-logon-session", session["risk_flags"])
        self.assertEqual(separate["event_ids"], ["4672"])
        self.assertNotEqual(separate["session_status"], "logoff-without-observed-logon")
        conflict = self.sessions(start, dict(end, TargetUserSid=other))
        self.assertEqual([row["duration_seconds"] for row in conflict], [None, None])

    def test_unknown_sid_cannot_choose_between_two_accounts(self):
        start = dict(EventID=4624, TargetUserName="가상", TargetLogonId="0x41", TargetDomainName="LAB",
                     EventRecordID=1, TimeCreated="2025-05-01T01:00:00Z")
        first = dict(start, TargetUserSid=ALICE)
        second = dict(start, TargetUserSid="S-1-5-21-1-2-3-1002")
        end = dict(start, EventID=4634, TargetUserSid="S-1-0-0", EventRecordID=2, TimeCreated="2025-05-01T01:02:00Z")
        rows = self.sessions(first, second, end)
        self.assertEqual([row["event_ids"] for row in rows], [["4624"], ["4624"], ["4634"]])
        rows = self.sessions(first, dict(second, recovered=True), end)
        self.assertEqual([row["session_status"] for row in rows], ["closed", "recovery-candidates-only"])
        self.assertEqual(rows[0]["duration_seconds"], 120)

    def test_missing_domain_on_one_sid_does_not_rule_it_out(self):
        start = dict(EventID=4624, TargetUserName="min", TargetLogonId="0x41", TargetDomainName="LAB", TargetUserSid=ALICE)
        other = dict(start, TargetUserSid="S-1-5-21-1-2-3-1002", TargetDomainName="")
        for domain in ("", "LAB"):
            with self.subTest(domain=domain):
                end = dict(start, EventID=4634, TargetUserSid="", TargetDomainName=domain)
                rows = self.sessions(start, other, end)
                self.assertEqual([row["event_ids"] for row in rows], [["4624"], ["4624"], ["4634"]])

    def test_reconnect_without_domain_stays_with_one_sid_across_aliases(self):
        start = dict(EventID=4624, TargetUserName="min", TargetLogonId="0x41", TargetDomainName="corp.acme.test", TargetUserSid=ALICE)
        end = dict(start, EventID=4634, TargetDomainName="ACME")
        reconnect = dict(EventID=4778, AccountName="min", LogonID="0x41")
        rows = self.sessions(start, reconnect, end)
        self.assertEqual([row["event_ids"] for row in rows], [["4624", "4778", "4634"]])

    def test_security_display_name_obeys_the_target_id_rule(self):
        for provider in ("Microsoft Windows security auditing.", "Microsoft Windows security auditing"):
            with self.subTest(provider=provider):
                start = dict(EventID=4624, ProviderName=provider, TargetUserName="min", SubjectLogonId="0x41")
                end = dict(EventID=4634, ProviderName=provider, TargetUserName="min", TargetLogonId="0x41")
                self.assertEqual([row["event_ids"] for row in self.sessions(start, end)], [["4624"], ["4634"]])
                rows = self.sessions(dict(start, TargetLogonId="0x41"), end)
                self.assertEqual([row["duration_seconds"] for row in rows], [60])

    def test_session_domains_and_subject_domain_are_significant_without_sid(self):
        start = dict(EventID=4624, TargetUserName="가상", TargetLogonId="0x41", TargetDomainName="DEV.A")
        end = dict(start, EventID=4634, TargetDomainName="DEV.B")
        privilege = dict(EventID=4672, SubjectUserName="가상", SubjectLogonId="0x41", SubjectDomainName="DEV.B")
        fields = [{"@Name": key, "#text": value} for key, value in privilege.items() if key.startswith("Subject")]
        nested = dict(EventID=4672, Payload=json.dumps({"EventData": {"Data": fields}}))
        for event in (privilege, nested):
            rows = self.sessions(start, event, end)
            self.assertEqual([row["event_ids"] for row in rows], [["4624"], ["4672", "4634"]])
        self.assertEqual(self.sessions(start, dict(end, TargetDomainName="DEV"))[0]["duration_seconds"], 60)

    def test_logon_type_and_subject_id_cannot_substitute_for_target_id(self):
        target = dict(TargetUserName="가상", LogonType="3")
        start = dict(target, EventID=4624, TargetLogonId="3")
        end = dict(target, EventID=4634)
        for pair in ((start, end), (dict(start, TargetLogonId="", SubjectLogonId="3"), dict(end, TargetLogonId="3")),
                     (dict(start, TargetLogonId="-"), dict(end, TargetLogonId="-", LogonType="2"))):
            with self.subTest(pair=pair):
                rows = self.sessions(*pair)
                self.assertEqual([row["event_ids"] for row in rows], [["4624"], ["4634"]])
                self.assertEqual(len({(row["session_key"], row["session_occurrence"]) for row in rows}), 2)

    def test_evtxecmd_rows_use_the_payload_and_not_the_subject_column(self) -> None:
        payload = {"EventData": {"Data": [
            {"@Name": "SubjectUserSid", "#text": "S-1-5-18"}, {"@Name": "SubjectUserName", "#text": "PC1$"},
            {"@Name": "TargetUserSid", "#text": ALICE}, {"@Name": "TargetUserName", "#text": "alice"},
            {"@Name": "LogonType", "#text": "10"}, {"@Name": "ProcessId", "#text": "0x2E4"},
        ]}}
        columns = {"EventId": 4624, "Channel": "Security", "Provider": SECURITY, "UserName": "WORKGROUP\\PC1$", "ProcessId": 4}
        row = exported(**columns, Payload=json.dumps(payload))
        # WHY: export format: 0x2e4 = 740; the ProcessId column of EvtxECmd is the record header's.
        self.assertEqual(
            [row[key] for key in ("user_name", "user_sid", "logon_type", "process_id", "record_process_id")],
            ["alice", ALICE, "10", "740", "4"],
        )
        short = exported(**columns, PayloadData1="Target: PC1\\alice")
        self.assertEqual((short["user_name"], short["target_domain_name"]), ("alice", "PC1"))
        cleared = exported(EventId=104, Channel="System", Provider="Microsoft-Windows-Eventlog", Payload=json.dumps(
            {"UserData": {"LogFileCleared": {"@xmlns": "x", "SubjectUserName": "alice", "Channel": "Application"}}}))
        self.assertIn("Channel=Application; user=alice", cleared["event_message"])

    def test_empty_json_values_are_no_text_and_zero_is(self) -> None:
        row = exported(EventID=4698, Channel="Security", ProviderName=SECURITY, TaskName=[], CommandLine=False, ShareName={}, Status=0, ServiceName=["a"])
        self.assertEqual([row[key] for key in ("task_name", "command_line", "share_name")], ["", "", ""])
        self.assertEqual((row["status_code"], row["service_name"]), ("0", "['a']"))
        self.assertIn("Task=; content=.", row["event_message"])
        for empty in ({}, [], False, "", None):
            row = exported(EventID=4624, Channel="Security", ProviderName=SECURITY, IpAddress=empty, SourceNetworkAddress="10.0.0.5")
            self.assertEqual(row["source_ip"], "10.0.0.5", empty)
            self.assertIn("source=10.0.0.5", row["event_message"])

    def test_group_member_is_not_replaced_by_the_group(self) -> None:
        row = exported(EventID=4732, Channel="Security", ProviderName=SECURITY, MemberSid=ALICE,
                       TargetUserName="Administrators", SubjectUserName="admin")
        self.assertIn(f"Member=; member_sid={ALICE}; group=Administrators; actor=admin.", row["event_message"])


if __name__ == "__main__":
    unittest.main()
