"""Phone evidence is named only for what it shows, and what was not read is said.

The column names of the Cellebrite sheets are those of the public report ``SMS-Messages.xlsx`` (Digital Corpora, Android 10
image), the ALEAPP ones those of its artifact modules. Every value here is made up.
"""

from __future__ import annotations

import csv
import json
import plistlib
import sqlite3
import tempfile
import unittest
from collections import Counter
from contextlib import closing
from pathlib import Path

from openpyxl import Workbook

from rapidtriage.artifacts.mobile.collector.provider import MobileExportProvider
from rapidtriage.artifacts.mobile.detect import (
    detect_artifact_type,
    detect_chat_service,
    is_chat_app_database_candidate,
)
from rapidtriage.artifacts.mobile.helpers import normalize_keys
from rapidtriage.artifacts.mobile.normalize import normalize_mobile_row
from rapidtriage.cli import main
from rapidtriage.core.run_report import run_outcome
from rapidtriage.core.silent_failure import build_phone_source_checks

SMS_HEADER = [
    "#", "Party", "Date", "Time", "All timestamps", "Direction", "Delivered-Date", "Delivered-Time", "Read-Date", "Read-Time", "Folder",
    "Status", "Source", "SMSC", "Message", "Deleted", "Tag Note", "Source file information", "Carved", "Manually decoded",
]  # fmt: skip


def sms_row(number: int, party: str, time: str, direction: str, text: str) -> list[object]:
    return [number, party, 45306.0625, time, "", direction, "", "", "", "", "", "", "", "", text, "", "", "phone.zip/mmssms.db : 0x10", "", ""]


def make_database(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as database:
        database.execute("CREATE TABLE sms (address TEXT, body TEXT)")
        database.commit()


class PhoneEvidence(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name) / "evidence"
        self.root.mkdir()
        self.provider = MobileExportProvider()

    def write(self, name: str, content: object) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
        return path

    def table(self, name: str, rows: list[list[object]]) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", newline="", encoding="utf-8-sig") as handle:
            csv.writer(handle, delimiter="\t" if path.suffix == ".tsv" else ",").writerows(rows)
        return path

    def workbook(self, name: str, sheets: dict[str, list[list[object]]]) -> Path:
        book = Workbook()
        book.remove(book.active)
        for title, rows in sheets.items():
            sheet = book.create_sheet(title)
            for row in rows:
                sheet.append(row)
        path = self.root / name
        book.save(path)
        return path

    def cellebrite(self) -> None:
        self.write("export-metadata.json", {"vendor_tool": "Cellebrite Physical Analyzer"})

    def collect(self, kind: str = "") -> list[dict[str, object]]:
        return [row.details for row in self.provider.collect(self.root) if not kind or row.artifact_type == kind]

    def kinds(self) -> Counter[str]:
        return Counter(row.artifact_type for row in self.provider.collect(self.root))

    def notes(self) -> str:
        return "\n".join(self.provider.collection_notes)


class DeviceFilesAreNoExport(PhoneEvidence):
    def test_settings_of_an_android_tree_make_no_calls_apps_or_pages(self) -> None:
        make_database(self.root / "data/data/com.android.providers.telephony/databases/mmssms.db")
        self.write("vendor/etc/powerhint.json", {"Actions": [{"PowerHint": "LAUNCH", "Node": "CPU", "Duration": 5000, "Value": "9999"}]})
        self.write("data/data/jp.naver.line.android/files/menu.json", {"menus": [{"app": "pay", "title": "Pay", "url": "https://line.me/pay"}]})
        self.write("data/user/0/com.example.app/files/config.json", {"items": [{"title": "Help", "url": "https://example.com", "version": "2"}]})
        self.write("sdcard/Android/data/com.example.app/files/config.json", {"items": [{"package": "com.example.app", "version": "2"}]})
        self.assertEqual({kind for kind in self.kinds() if kind.startswith("mobile-") and kind != "mobile-chat-database"}, set())
        self.assertIn("내보내기 표가 아니", self.notes())
        self.assertIn("4개", self.notes())

    def test_an_export_beside_the_tree_or_in_the_download_folder_is_still_read(self) -> None:
        make_database(self.root / "data/data/com.android.providers.telephony/databases/mmssms.db")
        rows: list[list[object]] = [["Number", "Date", "Call Type", "Duration"], ["010-1234-5678", "2024-01-15 10:30:00", "Incoming", "61"]]
        self.table("Calls.csv", rows)
        self.table("data/media/0/Download/Calls.csv", rows)
        self.assertEqual(self.kinds()["mobile-call"], 2)


class UnreadTables(PhoneEvidence):
    def test_a_json_named_after_messages_is_not_dropped_without_a_word(self) -> None:
        self.cellebrite()
        self.write("Messages.json", [{"Body": "안녕"}, {"Body": "그래"}])
        self.write("layout.json", [{"Color": "red"}])
        self.assertEqual(self.kinds()["mobile-message"], 0)
        self.assertIn("Messages.json: 2행", self.notes())
        self.assertNotIn("layout.json", self.notes())


class OneColumnIsNoEvidence(unittest.TestCase):
    def kind(self, row: dict[str, object], name: str = "table.json") -> str:
        return detect_artifact_type(normalize_keys(row), Path(name))

    def test_a_single_shared_name_gives_no_kind(self) -> None:
        for row, name in (
            ({"PowerHint": "LAUNCH", "Node": "CPU", "Duration": 5000}, "powerhint.json"),
            ({"Duration": 5, "EndTime": "2024-01-15T00:00:00Z"}, "jobs.json"),
            ({"package": "com.example.app"}, "rules.json"),
            ({"version": "3"}, "app/config.json"),
            ({"title": "Help"}, "browser/strings.json"),
            ({"url": "https://example.com"}, "links.json"),
            ({"email": "help@example.com"}, "about.json"),
            ({"path": "/a/b"}, "rules.json"),
            ({"mime": "image/png"}, "types.json"),
            ({"latitude": 37.5}, "values.json"),
            ({"message": "Settings"}, "_locales/en/messages.json"),
        ):
            with self.subTest(row=row, name=name):
                self.assertEqual(self.kind(row, name), "")

    def test_a_message_table_that_names_a_text_service_needs_no_time_or_person(self) -> None:
        for service in ("SMS", "iMessage", "WhatsApp"):
            self.assertEqual(self.kind({"Service": service, "Body": "안녕"}, "Messages.csv"), "mobile-message")
        self.assertEqual(self.kind({"Service": "SMS", "Body": "안녕"}, "settings.csv"), "")
        self.assertEqual(self.kind({"Service": "sync", "Body": "started"}, "Messages.csv"), "")

    def test_columns_that_belong_together_give_the_kind(self) -> None:
        for row, name, kind in (
            ({"Number": "010", "Date": "2024-01-15", "Duration": "61"}, "export.csv", "mobile-call"),
            ({"Parties": "From: +8210 Kim", "Timestamp": "2024-01-15T00:00:00Z", "Duration": "00:00:11"}, "export.csv", "mobile-call"),
            ({"Package": "com.example.app", "Version": "3"}, "export.csv", "mobile-app"),
            ({"URL": "https://example.com", "Visit Count": "3"}, "export.csv", "mobile-browser"),
            ({"URL": "https://example.com"}, "Browser History.csv", "mobile-browser"),
            ({"Name": "Kim", "Phone": "010"}, "export.csv", "mobile-contact"),
            ({"Path": "/a/b.txt", "MD5": "0" * 32}, "export.csv", "mobile-file"),
            ({"Latitude": "37.5", "Longitude": "127.0"}, "export.csv", "mobile-location"),
            ({"Body": "hi", "From": "+8210"}, "export.csv", "mobile-message"),
        ):
            with self.subTest(row=row, name=name):
                self.assertEqual(self.kind(row, name), kind)


class CellebriteTables(PhoneEvidence):
    def message(self, party: str, direction: str) -> dict[str, object]:
        row = dict(zip(SMS_HEADER, sms_row(1, party, "1/15/2024 1:30:00 AM(UTC+0)", direction, "hello"), strict=True))
        return normalize_mobile_row("mobile-message", normalize_keys(row), Path("SMS Messages.csv"))

    def test_party_names_the_sender_and_the_recipients(self) -> None:
        for party, direction, sender, recipient, people in (
            ("From:  \nTo:  +19195550100 Josh Example", "Outgoing", "", "+19195550100 Josh Example", ["+19195550100 Josh Example"]),
            ("From: 12025550101", "Incoming", "12025550101", "", ["12025550101"]),
            ("From: +821011112222 김 민수\nTo: +821033334444", "Incoming", "+821011112222 김 민수", "+821033334444", ["+821011112222 김 민수", "+821033334444"]),
            ("From: a\nTo: b\nTo: c", "Outgoing", "a", "b; c", ["a", "b", "c"]),
            ("From: a_x000d_\nTo: b\n c", "Outgoing", "a", "b; c", ["a", "b", "c"]),
            ("보낸 사람: a\n받는 사람: b", "수신", "a", "b", ["a", "b"]),
        ):
            with self.subTest(party):
                details = self.message(party, direction)
                self.assertEqual((details["sender"], details["recipient"], details["participants"]), (sender, recipient, people))
                self.assertTrue(details["validation_checks"]["participants_detected"])

    def test_a_party_without_a_role_is_only_the_other_side(self) -> None:
        details = self.message("+19195550100", "")
        self.assertEqual((details["sender"], details["recipient"], details["counterpart"]), ("", "", "+19195550100"))
        self.assertEqual(details["participants"], ["+19195550100"])

    def test_a_call_takes_the_other_side_of_the_parties(self) -> None:
        def call(parties: str, direction: str) -> dict[str, object]:
            row = {"Parties": parties, "Time": "1/15/2024 1:30:00 AM(UTC+0)", "Duration": "00:01:05", "Direction": direction}
            return normalize_mobile_row("mobile-call", normalize_keys(row), Path("Call Log.csv"))

        for parties, direction, number, name in (
            ("From: +821011112222 Kim", "Incoming", "+821011112222", "Kim"),
            ("To: 919-555-0100 Josh Example", "Outgoing", "919-555-0100", "Josh Example"),
            ("From: +8210 (owner)\nTo: +8211 Lee", "Outgoing", "+8211", "Lee"),
            ("From: +8210\nTo: +8211", "수신", "+8210", ""),
            # WHY: evidence fixture: Neither side is said to be the owner of the phone, and there is no direction.
            ("From: +8210\nTo: +8211", "", "", ""),
        ):
            with self.subTest(parties=parties, direction=direction):
                details = call(parties, direction)
                self.assertEqual((details["phone_number"], details["contact_name"]), (number, name))
                self.assertEqual(details["duration_seconds"], "65")
        self.assertEqual(call("From: +8210\nTo: +8211", "")["participants"], ["+8210", "+8211"])

    def test_a_report_workbook_is_known_by_its_sheets_and_read(self) -> None:
        self.workbook("Report.xlsx", {
            "SMS Messages": [
                [None, "SMS Messages (2)"], SMS_HEADER,
                sms_row(1, "From: +821011112222 Kim", "1/15/2024 1:30:00 AM(UTC+0)", "Incoming", "first"),
                sms_row(2, "To: +821011112222 Kim", "1/15/2024 1:31:00 AM(UTC+0)", "Outgoing", "second"),
            ],
            "Call Log": [
                [None, "Call Log (1)"], ["#", "Parties", "Date", "Time", "Duration", "Direction", "Source file information"],
                [1, "From: +821011112222 Kim", 45306.0625, "1/15/2024 1:32:00 AM(UTC+0)", "00:00:11", "Incoming", "calllog.db"],
            ],
            "Configurations": [[None, "Configurations (1)"], ["#", "Setting", "Stored"], [1, "x", "y"]],
        })  # fmt: skip
        records = [row for row in self.provider.collect(self.root)]
        messages = [row.details for row in records if row.artifact_type == "mobile-message"]
        self.assertEqual([row["message_text"] for row in messages], ["first", "second"])
        self.assertEqual([row["timestamp"] for row in messages], ["2024-01-15T01:30:00+00:00", "2024-01-15T01:31:00+00:00"])
        self.assertEqual([(row["sheet_name"], row["sheet_row"]) for row in messages], [("SMS Messages", 3), ("SMS Messages", 4)])
        self.assertEqual({row["source_tool"] for row in messages}, {"cellebrite"})
        self.assertEqual({row["source_format"] for row in messages}, {"xlsx"})
        calls = [row.details for row in records if row.artifact_type == "mobile-call"]
        self.assertEqual([(row["phone_number"], row["duration_seconds"], row["timestamp"]) for row in calls], [("+821011112222", "11", "2024-01-15T01:32:00+00:00")])
        self.assertIn("Configurations", self.notes())

    def test_an_ordinary_workbook_is_no_phone_export(self) -> None:
        self.workbook("budget.xlsx", {"Contacts": [["Name", "Phone"], ["Kim", "010-1234-5678"]]})
        self.assertEqual(self.collect(), [])

    def test_a_damaged_workbook_is_reported(self) -> None:
        self.cellebrite()
        (self.root / "Report.xlsx").write_bytes(b"PK\x03\x04 cut")
        self.assertEqual(self.kinds(), {"collection-error": 1})

    def test_a_table_with_the_report_columns_needs_no_sidecar(self) -> None:
        self.table("sms.csv", [SMS_HEADER, sms_row(1, "To: +8210", "1/15/2024 1:30:00 AM(UTC+0)", "Outgoing", "hi")])
        self.table("other.csv", [["Name", "Phone"], ["Kim", "010-1234-5678"]])
        self.assertEqual([row["recipient"] for row in self.collect("mobile-message")], ["+8210"])
        self.assertEqual(self.kinds()["mobile-contact"], 0)

    def test_korean_columns_that_say_what_they_hold(self) -> None:
        self.cellebrite()
        self.table("메시지.csv", [
            ["당사자", "날짜", "시간", "방향", "메시지", "상태", "삭제됨"],
            ["보낸 사람: +821011112222 Kim", "2024-01-15", "2024-01-15 10:30:00", "수신", "안녕", "읽음", ""],
        ])  # fmt: skip
        self.table("통화.csv", [["전화번호", "이름", "날짜", "통화 유형", "통화 시간"], ["010-1111-2222", "Kim", "2024-01-15 10:30:00", "발신", "0:01:05"]])
        message = self.collect("mobile-message")[0]
        self.assertEqual((message["sender"], message["direction"], message["message_text"]), ("+821011112222 Kim", "수신", "안녕"))
        self.assertEqual((message["timestamp"], message["timestamp_timezone"]), ("2024-01-15T10:30:00", "local-unknown"))
        call = self.collect("mobile-call")[0]
        self.assertEqual((call["phone_number"], call["contact_name"], call["call_type"], call["duration_seconds"]), ("010-1111-2222", "Kim", "발신", "65"))
        self.assertIn("날짜", call["raw"])

    def test_md_red_sheets_with_unknown_columns_are_named(self) -> None:
        """Sheet names and the account columns are those of the public screenshots of MD-RED 3 and MD-Explorer."""
        self.workbook("20240115_SM-X.xlsx", {
            "증거물 분석 정보": [["증거물 분석 정보"], ["분석 이미지", "항목", "내용"], ["SM-X", "통화 기록", "전체 2"]],
            "계정": [["계정"], ["순번", "태그", "App", "상태", "범위", "항목", "내용", "비고", "증거물"], [1, "", "네이버", "삭제", "네이버", "계정", "kim01", "", "SM-X"]],
            "통화 기록": [["통화 기록"], ["순번", "가나", "다라"], [1, "x", "y"], [2, "x", "y"]],
        })  # fmt: skip
        account = self.collect("mobile-account")[0]
        self.assertEqual((account["service"], account["account_identifier"], account["deleted_state"], account["source_tool"]), ("네이버", "kim01", "삭제", "md-red"))
        self.assertIn("통화 기록(2행", self.notes())
        self.assertIn("가나", self.notes())


class LeappTables(PhoneEvidence):
    def test_the_time_and_people_columns_of_the_modules(self) -> None:
        folder = "ALEAPP_Reports_1/_TSV Exports/"
        self.table(folder + "WhatsApp - Messages.tsv", [
            ["Message Timestamp", "Received Timestamp", "Message Direction", "Other Participant WA User Name", "Message", "Sending Party JID", "Other Participant JID"],
            ["2024-01-15 01:30:00+00:00", "", "Incoming", "Kim", "hi", "821011112222@s.whatsapp.net", "821011112222@s.whatsapp.net"],
            ["2024-01-15 01:31:00+00:00", "", "Outgoing", "Kim", "yes", "", "821011112222@s.whatsapp.net"],
        ])  # fmt: skip
        self.table(folder + "Viber - Messages.tsv", [
            ["Message Date", "Direction", "From Phone Number", "Message", "Recipients"],
            ["2024-01-15 01:30:00+00:00", "Incoming", "+821011112222", "hi", "+821033334444"],
        ])  # fmt: skip
        self.table(folder + "Call Logs.tsv", [["Call Date", "Partner", "Type", "Duration in Secs"], ["2024-01-15 01:30:00+00:00", "010", "Incoming", "65"]])
        self.table(folder + "SMS Index.tsv", [["Date (UTC)", "Address", "Body"], ["2024-01-15 01:30:00", "010", "hi"]])
        messages = self.collect("mobile-message")
        self.assertEqual([row["timestamp"] for row in messages if row["message_text"] == "yes"], ["2024-01-15T01:31:00+00:00"])
        self.assertEqual({row["timestamp"] for row in messages if row["message_text"] == "hi"}, {"2024-01-15T01:30:00+00:00"})
        sent = next(row for row in messages if row["message_text"] == "yes")
        self.assertEqual((sent["sender"], sent["direction"], sent["service"]), ("", "Outgoing", "WhatsApp"))
        self.assertEqual(sent["counterpart"], "821011112222@s.whatsapp.net")
        self.assertEqual({(row["sender"], row["recipient"]) for row in messages if row["service"] == "Viber"}, {("+821011112222", "+821033334444")})
        call = self.collect("mobile-call")[0]
        self.assertEqual((call["timestamp"], call["phone_number"], call["duration_seconds"]), ("2024-01-15T01:30:00+00:00", "010", "65"))

    def test_a_time_column_nobody_knows_is_named(self) -> None:
        self.cellebrite()
        self.table("messages.csv", [["From", "Body", "Composed Timestamp"], ["+8210", "hi", "2024-01-15 01:30:00+00:00"]])
        details = self.collect("mobile-message")[0]
        self.assertEqual((details["timestamp"], details["timestamp_status"]), ("", "time-column-unrecognized"))
        self.assertIn("composedtimestamp", details["timestamp_unread_raw"])


class MessengerNames(unittest.TestCase):
    def test_threads_db2_is_messenger(self) -> None:
        for path, service in (
            ("data/data/com.facebook.orca/databases/threads_db2", "Facebook Messenger"),
            ("threads_db2.csv", "Facebook Messenger"),
            ("data/data/com.instagram.android/databases/direct.db", "Instagram"),
            ("data/data/network.loki.messenger/databases/session.db", "Session"),
            ("Twitter/direct messages.csv", "X/Twitter"),
            ("threads/messages.csv", ""),
            ("direct messages.csv", ""),
        ):
            with self.subTest(path):
                self.assertEqual(detect_chat_service({}, Path(path)), service)

    def test_a_common_word_in_a_device_path_names_no_messenger(self) -> None:
        for path, expected in (
            ("data/data/com.example.shop/databases/session.db", False),
            ("data/data/com.example.shop/databases/main.db", False),
            ("data/data/com.google.android.apps.tycho/databases/sms.db", False),
            ("private/var/mobile/Library/SMS/sms.db", True),
            ("data/data/com.whatsapp/databases/msgstore.db", True),
            ("data/data/jp.naver.line.android/databases/naver_line.db", True),
            ("data/data/com.kakao.talk/databases/KakaoTalk.db", True),
        ):
            with self.subTest(path):
                self.assertEqual(is_chat_app_database_candidate(Path(path), device_path=True), expected)


class FolderOfTheExaminer(PhoneEvidence):
    def test_the_name_of_the_evidence_folder_names_no_messenger(self) -> None:
        self.root = self.root / "whatsapp case"
        make_database(self.root / "data/data/com.example.shop/databases/orders.db")
        make_database(self.root / "data/data/com.whatsapp/databases/msgstore.db")
        self.assertEqual([row["database_name"] for row in self.collect("mobile-chat-database")], ["msgstore.db"])


class UnreadPhoneSources(PhoneEvidence):
    def summary(self, *read: Path) -> dict[str, dict[str, object]]:
        list(self.provider.collect(self.root))
        payloads: dict[str, dict[str, object]] = {"mobile-export": {"summary": {
            "phone_sources": list(self.provider.phone_sources), "unread_containers": list(self.provider.unread_containers),
        }}}  # fmt: skip
        if read:
            payloads["mobile-native"] = {"summary": {"read_sources": [str(path) for path in read]}}
        return payloads

    def ios_tree(self) -> Path:
        sms = self.root / "private/var/mobile/Library/SMS/sms.db"
        make_database(sms)
        make_database(self.root / "private/var/mobile/Library/CallHistoryDB/CallHistory.storedata")
        make_database(self.root / "private/var/mobile/Containers/Shared/AppGroup/1/ChatStorage.sqlite")
        self.write("private/var/mobile/Containers/Data/Application/1/Library/config.json", {"items": [{"package": "a.b", "version": "1"}]})
        return sms

    def test_an_iphone_file_system_is_known_and_its_databases_are_said_to_be_unread(self) -> None:
        sms = self.ios_tree()
        payloads = self.summary()
        self.assertEqual([root["mobile_acquisition_root_kind"] for root in self.provider.acquisition_roots], ["ios-file-system"])
        self.assertNotIn("모바일 추출물 없음", self.notes())
        check = build_phone_source_checks(payloads)[0]
        self.assertEqual(check["level"], "warning")
        for word in ("3개", "문자(sms.db)", "통화(CallHistory.storedata)", "WhatsApp(ChatStorage.sqlite)"):
            self.assertIn(word, check["message"])
        left = build_phone_source_checks(self.summary(sms))[0]["message"]
        self.assertIn("2개", left)
        self.assertNotIn("sms.db", left)

    def test_nothing_is_said_when_all_was_read_or_no_phone_is_there(self) -> None:
        sms = self.root / "private/var/mobile/Library/SMS/sms.db"
        make_database(sms)
        self.assertEqual(build_phone_source_checks(self.summary(sms)), [])
        self.assertEqual(build_phone_source_checks({"browser": {"summary": {}}}), [])

    def test_android_databases_are_counted_and_named(self) -> None:
        base = self.root / "data/data"
        make_database(base / "com.android.providers.telephony/databases/mmssms.db")
        make_database(base / "com.facebook.orca/databases/threads_db2")
        make_database(base / "com.example/databases/other.db")
        (base / "com.example/databases/other.db-journal").write_bytes(b"")
        self.write("data/system/packages.xml", "<packages/>")
        message = build_phone_source_checks(self.summary())[0]["message"]
        for word in ("4개", "문자(mmssms.db)", "Facebook Messenger(threads_db2)", "설치한 앱(packages.xml)", "그 밖의 DB 1개"):
            self.assertIn(word, message)

    def test_an_itunes_backup_names_its_stores_and_its_password(self) -> None:
        for name, value in (("Info.plist", {"Device Name": "x"}), ("Manifest.plist", {"IsEncrypted": True})):
            (self.root / name).write_bytes(plistlib.dumps(value))
        (self.root / "Manifest.db").write_bytes(b"\x01" * 64)
        # WHY: evidence fixture: sha1("HomeDomain-Library/SMS/sms.db")
        stored = self.root / "3d/3d0d7e5fb2ce288813306e4d4636395e047a3d28"
        stored.parent.mkdir()
        stored.write_bytes(b"\x02" * 64)
        message = " ".join(str(check["message"]) for check in build_phone_source_checks(self.summary()))
        self.assertIn("문자(sms.db)", message)
        self.assertIn("암호가 걸린 아이폰 백업", message)
        source = next(row for row in self.provider.collect(self.root) if row.artifact_type == "ios-backup-source")
        self.assertEqual(source.details["ios_backup_root_profile"]["encrypted_backup_state"], "encrypted")

    def test_vendor_packages_are_said_to_be_closed(self) -> None:
        for name in ("Phone.ufd", "Phone.zip", "report.ufdr"):
            (self.root / name).write_bytes(b"x")
        message = build_phone_source_checks(self.summary())[0]["message"]
        for name in ("Phone.zip", "report.ufdr"):
            self.assertIn(name, message)

    def test_the_outcome_is_not_all_done_while_phone_sources_are_unread(self) -> None:
        self.ios_tree()
        checks = build_phone_source_checks(self.summary())
        summary = {"plan": {"outcome": "complete", "groups": []}, "silent_failure_detection": {"checks": checks}}
        self.assertNotIn("전부 완료", run_outcome(summary))
        self.assertIn("휴대폰", run_outcome(summary))
        self.assertEqual(run_outcome({**summary, "silent_failure_detection": {"checks": []}}), "전부 완료")


class PackedInputs(PhoneEvidence):
    def test_an_archive_as_the_evidence_path_stops(self) -> None:
        import io
        import tarfile
        import zipfile
        from contextlib import redirect_stderr

        with zipfile.ZipFile(self.root / "phone.zip", "w") as archive:
            archive.writestr("data/data/a.b/databases/x.db", b"x")
        (self.root / "renamed.bin").write_bytes((self.root / "phone.zip").read_bytes())
        with tarfile.open(self.root / "phone.tar", "w") as archive:
            archive.addfile(tarfile.TarInfo("a"), io.BytesIO(b""))
        (self.root / "phone.ufd").write_text("[Dumps]\nFileDump=phone.zip\n", encoding="utf-8")
        for name, word in (("phone.zip", "압축"), ("renamed.bin", "압축"), ("phone.tar", "압축"), ("phone.ufd", "UFED")):
            for command in (["run", "--mode", "seizure", "--output-dir"], ["artifacts", "--kind", "mobile-export", "--output"], ["files", "--output"]):
                with self.subTest(name=name, command=command[0]):
                    output = self.root.parent / f"out-{name}-{command[0]}"
                    errors = io.StringIO()
                    with redirect_stderr(errors):
                        try:
                            code = main([command[0], str(self.root / name), *command[1:], str(output)])
                        except SystemExit as stop:
                            code = int(stop.code or 0)
                    self.assertNotEqual(code, 0)
                    self.assertIn("먼저 풀", errors.getvalue())
                    self.assertIn(word, errors.getvalue())

    def test_a_single_report_as_the_evidence_path_of_a_run_stops(self) -> None:
        import io
        from contextlib import redirect_stderr

        table = self.table("sms.csv", [SMS_HEADER])
        errors = io.StringIO()
        with redirect_stderr(errors), self.assertRaises(SystemExit) as stop:
            main(["run", str(table), "--mode", "seizure", "--output-dir", str(self.root.parent / "out")])
        self.assertNotEqual(stop.exception.code, 0)
        self.assertIn("폴더를 지정", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
