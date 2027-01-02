from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.mobile.collector import MobileExportProvider
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.run.plan import unfinished_tasks
from rapidtriage.core.run.steps import _artifact_step
from rapidtriage.core.schema_validation import load_schema, validate


class PhoneExportTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.provider = MobileExportProvider()

    def put(self, name: str, text: str, encoding: str = "utf-8") -> None:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode(encoding))

    def rows(self, kind: str) -> list[dict[str, object]]:
        return [record.details for record in self.provider.collect(self.root) if record.artifact_type == kind]

    def facts(self, kind: str, *names: str) -> list[tuple[object, ...]]:
        return [tuple(row.get(name, "") for name in names) for row in self.rows(kind)]

    def test_standalone_tables_use_the_header_separator(self) -> None:
        self.put("messages.tsv", "date\ttext\tsender\n2026-03-10\thi\t01000000000\n")
        self.put("calls.csv", "number;date;duration;type\n01000000000;1773120000000;12;1\n")
        self.put("SMS.tsv", "date|text|sender\n2026-03-10|test|01000000000\n")
        self.assertEqual(self.facts("mobile-message", "message_text"), [("hi",)])
        self.assertEqual(self.facts("mobile-call", "call_type"), [("수신",)])
        self.assertIn("SMS.tsv", str(self.provider.not_read))

    def test_phone_table_separator_comes_from_the_header(self) -> None:
        self.put("x.ufd", "")
        for ext, sep in (("tsv", "\t"), ("csv", ";")):
            with self.subTest(ext=ext):
                self.put(f"SMS.{ext}", "address|date|type|body\n01000000000|1773120000000|1|".replace("|", sep)
                         + '"a,;\t""b""\nend"\n', "utf-16")
                self.put(f"calls.{ext}", "number|date|duration|type\n01000000000|1773120000000|12|1\n".replace("|", sep))
                self.assertEqual(self.facts("mobile-message", "message_text", "direction"), [('a,;\t"b"\nend', "incoming")])
                self.assertEqual(self.facts("mobile-call", "call_type"), [("수신",)])
            for path in self.root.glob(f"*.{ext}"):
                path.unlink()

    def test_unrecognized_separator_reaches_collection_results(self) -> None:
        self.put("x.ufd", "")
        self.put("SMS.csv", "address|date|body\n01000000000|2026-03-10|test\n")
        self.assertRegex(str(self.rows("collection-error")), "delimiter|separator")

    def test_an_empty_table_and_one_with_a_single_heading_are_read_in_full(self) -> None:
        self.put("x.ufd", "")
        for text, messages in (("", []), ("\ufeff\n\n", []), ("body\nhello\n", [("hello",)])):
            with self.subTest(text):
                self.put("SMS.csv", text)
                records = list(self.provider.collect(self.root))
                self.assertEqual([record.details for record in records if record.details.get("source_read_errors")], [])
                self.assertEqual(self.facts("mobile-message", "message_text"), messages)

    def test_the_direction_of_an_android_message(self) -> None:
        self.put("x.ufd", "")
        lines = "".join(f"0101111000{kind},,1773120000000,{kind},글{kind}\n" for kind in (1, 2, 3, 5, 9))
        self.put("SMS.csv", f"address,person,date,type,body\n{lines}")
        self.assertEqual(
            self.facts("mobile-message", "direction", "sender", "recipient", "counterpart"),
            [
                ("incoming", "01011110001", "", "01011110001"),
                ("outgoing", "", "01011110002", "01011110002"),
                ("draft", "", "01011110003", "01011110003"),
                ("failed", "", "01011110005", "01011110005"),
                ("unknown", "", "", "01011110009"),
            ],
        )

    def test_a_number_without_androids_columns_or_no_direction_at_all_stays_unknown(self) -> None:
        self.put("x.ufd", "")
        self.put("a/SMS.csv", "phone,timestamp,kind,type,body\n01011112222,2026-03-10 14:00:00,x,2,글\n")
        self.put("b/SMS.csv", "address,date,body\n01011112222,2026-03-10 14:00:00,글\n")
        self.put("c/SMS.csv", "address,date,type,body\n01011112222,2026-03-10 14:00:00,,글\n")
        self.put("d/문자.csv", "전화번호,일시,구분,내용\n01011112222,2026-03-10 14:00:00,SMS,글\n")
        self.assertEqual(self.facts("mobile-message", "direction", "sender", "recipient"), [("unknown", "", "")] * 4)

    def test_the_names_an_export_writes_itself_win(self) -> None:
        self.put("x.ufd", "")
        self.put("SMS.csv", "sender,recipient,address,date,type,body\n가,나,01011112222,1773120000000,2,글\n")
        self.assertEqual(self.facts("mobile-message", "sender", "recipient", "message_role_basis"), [("가", "나", "explicit-export-fields")])

    def test_the_type_of_a_call(self) -> None:
        self.put("x.ufd", "")
        lines = "".join(f"0101111000{kind},1773120000000,10,{kind},이름\n" for kind in (1, 2, 3, 5, 8))
        self.put("calls.csv", f"number,date,duration,type,name\n{lines}")
        self.put("log/calls.csv", "phone,date,duration,type\n01011112222,2026-03-10 14:00:00,10,1\n01011112222,2026-03-10 14:00:00,10,Incoming\n")
        self.assertEqual(
            [row[0] for row in self.facts("mobile-call", "call_type")],
            ["수신", "발신", "부재중", "거절", "알 수 없음 (값 8)", "알 수 없음 (값 1)", "Incoming"],
        )

    def test_the_party_columns_of_a_vendor_report(self) -> None:
        self.put("x.ufd", "")
        self.put("Calls.csv", '#,Parties,Timestamp,Duration,Direction,Deleted\n1,From: +821023456789 김영희,2026-03-10 14:00:00,00:03:12,Incoming,Yes\n'
                 '2,"To: 010-9876-5432 박철수\nFrom: +821055556666 홍길동 (owner)",2026-03-10 15:00:00,00:00:41,,\n')
        self.put("SMS Messages.csv", "#,Folder,Party,Timestamp,Message,Status,Deleted\n1,Inbox,From: +821023456789 김영희,2026-03-10 14:00:00,글,Read,\n"
                 "2,Sent,To: 010-9876-5432,2026-03-10 14:00:00,글,Sent,Yes\n3,Drafts,To: 010-9876-5432,2026-03-10 14:00:00,글,,\n4,,010-9876-5432,2026-03-10 14:00:00,글,Read,\n")
        self.put("Contacts.csv", '#,Name,Entries,Deleted\n1,김영희,"Phone-Mobile: 010-2345-6789\nPhone-Home: 02-345-6789\nEmail: yh@a.example",\n2,박철수,Phone-Mobile: +82 10-9876-5432,Yes\n')
        self.assertEqual(
            self.facts("mobile-call", "contact_name", "phone_number", "call_type", "deleted_state"),
            [("김영희", "+821023456789", "Incoming", "deleted"), ("박철수", "010-9876-5432", "outgoing", "")],
        )
        self.assertEqual(
            self.facts("mobile-message", "direction", "sender", "recipient", "deleted_state"),
            [("Inbox", "김영희 (+821023456789)", "", ""), ("Sent", "", "010-9876-5432", "deleted"), ("draft", "", "010-9876-5432", ""), ("unknown", "", "", "")],
        )
        self.assertEqual(
            self.facts("mobile-contact", "contact_name", "phone_number", "email", "deleted_state"),
            [("김영희", "010-2345-6789; 02-345-6789", "yh@a.example", ""), ("박철수", "+82 10-9876-5432", "", "deleted")],
        )
        self.assertEqual(self.provider.not_read, [])

    def test_standalone_messages_accept_numbers_in_sender_and_recipient_columns(self) -> None:
        for key in ("sender", "from", "recipient", "to"):
            with self.subTest(key=key):
                self.put("messages.csv", f"date,text,{key}\n2026-03-10,hi,01000000001\n")
                role = "sender" if key in ("sender", "from") else "recipient"
                self.assertEqual(self.facts("mobile-message", role, "message_text"), [("01000000001", "hi")])
        self.put("messages.csv", "date,text,sender\n2026-03-10,hi,a@example.test\n")
        self.assertEqual(self.rows("mobile-message"), [])

    def test_standalone_message_can_span_the_detection_sample(self) -> None:
        body = "가" * 9_999 + "\n계속"
        for encoding in ("utf-8", "utf-16", "cp949"):
            with self.subTest(encoding):
                self.put("문자.csv", f'날짜,본문,전화번호\n2026-03-10,"{body}",01000000001\n', encoding)
                self.assertEqual(self.facts("mobile-message", "message_text", "counterpart"), [(body, "01000000001")])

    def test_korean_tables_without_the_file_of_a_tool(self) -> None:
        head = "번호,이름,전화번호,구분,"
        for encoding in ("cp949", "utf-8-sig", "utf-16"):
            with self.subTest(encoding):
                self.put("폰/통화기록.csv", f"{head}통화일시,통화시간,삭제여부\n1,김영희,010-2345-6789,수신,2026-03-10 14:22:05,00:03:12,정상\n2,뷁훿,010-9876-5432,부재중,2026-03-10 14:40:00,00:00:00,삭제\n"
                         .replace("뷁훿", "박철수"), encoding)
                self.put("폰/문자메시지.csv", f"{head}일시,내용,삭제여부\n1,김영희,010-2345-6789,수신,2026-03-10 14:31:00,동백나무,정상\n", encoding)
                self.put("폰/연락처.csv", "이름,전화번호\n이순신,010-1111-2222\n", encoding)
                self.assertEqual(
                    self.facts("mobile-call", "contact_name", "phone_number", "call_type", "timestamp", "duration_seconds", "deleted_state"),
                    [("김영희", "010-2345-6789", "수신", "2026-03-10T14:22:05", "192", "live"), ("박철수", "010-9876-5432", "부재중", "2026-03-10T14:40:00", "0", "deleted")],
                )
                self.assertEqual(self.facts("mobile-message", "sender", "message_text", "direction"), [("김영희 (010-2345-6789)", "동백나무", "수신")])
                self.assertEqual(self.facts("mobile-contact", "contact_name", "phone_number"), [("이순신", "010-1111-2222")])
        self.assertEqual(self.rows("mobile-call")[0]["raw"]["전화번호"], "010-2345-6789")
        self.assertNotIn("phonenumber", self.rows("mobile-call")[0]["raw"])

    def test_a_word_wins_over_a_number_and_a_contradiction_settles_nothing(self) -> None:
        self.put("x.ufd", "")
        self.put("a/SMS.csv", "address,date,type,body,direction,folder\n010-1,2026-03-10 14:00:00,1,글,Outgoing,\n010-2,2026-03-10 14:00:00,1,글,,Sent\n010-3,2026-03-10 14:00:00,2,글,Sent,Inbox\n")
        self.put("b/문자.csv", "전화번호,일시,구분,송수신,내용\n010-4,2026-03-10 14:00:00,MMS,발신,글\n010-5,2026-03-10 14:00:00,MMS,S,글\n")
        self.assertEqual(
            self.facts("mobile-message", "direction", "recipient", "sender", "direction_written"),
            [("Outgoing", "010-1", "", ""), ("Sent", "010-2", "", ""), ("unknown", "", "", "Sent; Inbox; 2"), ("발신", "010-4", "", ""), ("unknown", "", "", "S; MMS")],
        )

    def test_everybody_in_a_party_cell_keeps_the_role_that_the_cell_writes(self) -> None:
        self.put("x.ufd", "")
        both = '"From: +821023456789 김영희\nTo: 010-1111-2222 박철수\nTo: 홍길동 (owner)"'
        self.put("SMS.csv", f"Folder,Party,Timestamp,Message,Status\nInbox,{both},2026-03-10 14:00:00,글,\nInbox,To: 010-1111-2222 박철수,2026-03-10 14:00:00,글,\n"
                 '"Inbox","김영희\n박철수",2026-03-10 14:00:00,글,\nInbox,From: kim19900101,2026-03-10 14:00:00,글,\nInbox,From: 2024 동창회 010-1234-5678,2026-03-10 14:00:00,글,\n')
        self.put("Calls.csv", f"Party,Timestamp,Duration,Direction\n{both},2026-03-10 14:00:00,00:00:10,Incoming\n")
        self.assertEqual(
            self.facts("mobile-message", "direction", "sender", "recipient", "phone_number"),
            [
                ("Inbox", "김영희 (+821023456789)", "박철수 (010-1111-2222)", "+821023456789"),
                ("unknown", "", "박철수 (010-1111-2222)", ""),
                ("Inbox", "", "", ""),
                ("Inbox", "kim19900101", "", ""),
                ("Inbox", "2024 동창회 (010-1234-5678)", "", "010-1234-5678"),
            ],
        )
        self.assertEqual(self.facts("mobile-call", "contact_name", "phone_number"), [("김영희", "+821023456789")])

    def test_a_chat_room_or_the_own_account_is_not_the_sender(self) -> None:
        self.put("x.ufd", "")
        self.put("messages.json", '[{"chat_id": 7, "display_name": "가족방", "direction": "incoming", "text": "글"}, {"chat_name": "김영희", "phone": "+8210", "direction": "incoming", "text": "글"}]')
        self.assertEqual(self.facts("mobile-message", "sender", "counterpart"), [("", "")] * 2)

    def test_the_columns_of_korean_call_lists(self) -> None:
        self.put("x.ufd", "")
        self.put("a/통화.csv", "날짜,통화시간,통화길이,전화번호,구분\n2026-03-10,14:22:05,00:03:12,010-1,발신\n")
        self.put("b/통화.csv", "날짜,통화시간,전화번호,구분\n2026-03-10,14:22:05,010-1,발신\n")
        self.put("c/통화.csv", "통화일시,통화시간,번호,구분,통화종류\n2026-03-10 14:22:05,3725초,114,발신,영상통화\n2026-03-10 14:22:05,3분 12초,010-2345-6789,발신,음성통화\n")
        self.put("d/통화.csv", "번호,통화일시,통화시간,전화번호,이름\n20260310001,2026-03-10 14:22:05,0초,,발신번호표시제한\n")
        self.put("e/통화내역.csv", "발신번호,수신번호,통화일시,통화시간\n010-1,010-2,2026-03-10 14:22:05,0초\n")
        self.assertEqual(
            self.facts("mobile-call", "timestamp", "duration_seconds", "duration_raw", "phone_number", "call_type", "caller", "callee"),
            [
                ("2026-03-10T14:22:05", "192", "00:03:12", "010-1", "발신", "", ""),
                ("2026-03-10", "", "14:22:05", "010-1", "발신", "", ""),
                ("2026-03-10T14:22:05", "3725", "3725초", "114", "발신 · 영상통화", "", ""),
                ("2026-03-10T14:22:05", "192", "3분 12초", "010-2345-6789", "발신 · 음성통화", "", ""),
                ("2026-03-10T14:22:05", "0", "0초", "", "", "", ""),
                ("2026-03-10T14:22:05", "0", "0초", "", "", "010-1", "010-2"),
            ],
        )

    def test_only_a_telephone_entry_of_a_contact_is_its_number(self) -> None:
        self.put("x.ufd", "")
        self.put("Contacts.csv", 'Name,Entries\n가,"Phone-Mobile 1: 010-7777-8888\nUser ID-Facebook Id: 100001234567890\nBirthday: 1990-01-01\nAddress-Postal Code: 06236\nEmail-Home 2: a@b.example"\n')
        self.put("연락처.csv", "이름,휴대폰번호,집전화\n나,010-1,02-2\n")
        self.assertEqual(self.facts("mobile-contact", "phone_number", "email"), [("010-7777-8888", "a@b.example"), ("010-1; 02-2", "")])

    def test_tables_of_an_extraction_that_are_no_calls_or_messages_are_told(self) -> None:
        self.put("x.ufd", "")
        self.put("일정.csv", "제목,시작일시,종료일시,장소\n가,2026-03-10 14:00:00,2026-03-10 15:00:00,나\n")
        self.put("녹음.csv", "파일명,시간,통화시간\n가.m4a,14:00:00,00:01:00\n")
        self.put("표.csv", "일시,앱,내용\n2026-03-10 14:00:00,KakaoTalk,가\n2026-03-10 14:00:00,당근,나\n")
        self.assertEqual({record.artifact_type for record in self.provider.collect(self.root)} & {"mobile-call", "mobile-message", "mobile-contact"}, set())
        self.assertEqual(len(self.provider.not_read), 3)
        self.put("Chat list.csv", "Time,App,Text,Sender\n2026-03-10 14:00:00,,가,나\n")
        self.assertEqual(self.facts("mobile-message", "sender"), [("나",)])

    def test_one_broken_byte_does_not_cost_the_rows_of_a_korean_table(self) -> None:
        self.put("x.ufd", "")
        text = "전화번호,일시,송수신,내용\n010-1,2026-03-10 14:00:00,발신,가나다\n".encode("cp949")
        (self.root / "문자.csv").write_bytes(text + b"010-2,2026-03-10 14:00:00,\xb9\xdf\xbd\xc5,\xb0")
        self.assertEqual(self.facts("mobile-message", "recipient"), [("010-1",), ("010-2",)])

    def test_other_tables_of_a_computer_are_no_phone_records(self) -> None:
        rest = "2026-03-10 14:00:00,010-1111-2222"
        self.put("문자발송결과.csv", f"일시,전화번호,구분,내용\n{rest},SMS,글\n")
        self.put("상담.csv", f"일시,전화번호,구분,내용\n{rest},수신,글\n")
        self.put("fw/messages.csv", "date,address,status,message\n2026-03-10,10.0.0.1,sent,port scan\n")
        self.put("pbx/calls.csv", f"date,number,extension,direction,duration\n{rest},12,in,3\n")
        self.put("mail/messages.csv", "Folder,Party,Date,Message\nInbox,a@b.example,2026-03-10,글\n")
        self.put("고객.csv", "이름,전화번호,메일\n이순신,010-1111-2222,a@b.example\n")
        self.put("계좌.csv", "거래일시,적요,출금액,입금액,잔액,상대계좌\n2026-03-10,가,0,1,2,3\n")
        self.put("메일.csv", "from,to,date,subject,body,type\na@b.example,c@d.example,2026-03-10,제목,글,1\n")
        self.put("영화.csv", "title,duration,type,date\n가,10,1,2026-03-10\n")
        self.put("빈.csv", "")
        self.assertEqual(list(self.provider.collect(self.root)), [])

    def test_no_row_of_a_long_export_is_left_out(self) -> None:
        self.put("x.ufd", "")
        self.put("Chats.csv", "Sender,Recipient,Timestamp,Message\n" + "가,나,2026-03-10T00:00:00+09:00,글\n" * 50_010)
        count = last = 0
        for record in self.provider.collect(self.root):
            if record.artifact_type == "mobile-message":
                count, last = count + 1, record.details["source_index"]
        self.assertEqual((count, last), (50_010, 50_009))

    def test_a_database_and_a_table_that_are_not_read_are_told(self) -> None:
        for name in ("data/data/com.android.providers.telephony/databases/mmssms.db", "Users/kim/Library/Messages/chat.db", "other/chat.db"):
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            with sqlite3.connect(self.root / name) as connection:
                connection.execute("CREATE TABLE sms (body)")
            connection.close()
        self.put("sms.db", "이것은 DB가 아님")
        self.put("tool/x.ufd", "")
        self.put("tool/이상한 표.csv", "가,나\n1,2\n")
        list(self.provider.collect(self.root))
        self.assertEqual(
            sorted(self.provider.not_read),
            [
                "내용을 읽지 않은 메시지·통화·연락처 DB: Android 문자 (data/data/com.android.providers.telephony/databases/mmssms.db)",
                "내용을 읽지 않은 메시지·통화·연락처 DB: Mac 메시지 (Users/kim/Library/Messages/chat.db)",
                "열 이름을 알아보지 못해 휴대폰 기록으로 내용을 읽지 않은 표: tool/이상한 표.csv",
            ],
        )
        step = _artifact_step("mobile-export", {"summary": {"artifact_count": 0, "not_read": self.provider.not_read}}, output=self.root)
        self.assertEqual((step["warning_level"], step["cap_disclosures"]), ("warning", ["not-read:mobile-export"]))
        self.assertEqual(sum("내용을 읽지 않은" in message for message in step["warning_messages"]), 3)

    def test_a_run_with_an_unread_message_database_is_not_complete(self) -> None:
        store = self.root / "evidence/폰/mmssms.db"
        store.parent.mkdir(parents=True)
        with sqlite3.connect(store) as connection:
            connection.execute("CREATE TABLE sms (body)")
        connection.close()
        output = self.root / "out"
        self.put("evidence/폰/sms.csv", "date,address,type,body\n2024-05-01 10:00:00,01000000000,1,hi\n")
        for resume in (False, True):
            with self.subTest(resume=resume):
                run_triage_mode(self.root / "evidence", mode="fraud", output_dir=output, resume=resume)
                plan = json.loads((output / "rapidtriage-run-plan.json").read_text(encoding="utf-8"))
                unfinished = unfinished_tasks(plan)
                self.assertEqual((plan["outcome"], [task["reason"] for task in unfinished]), ("partial", ["읽지 못한 자료가 있음"]))
                self.assertEqual([task["reused"] for task in unfinished], [resume])
        phone = json.loads((output / "artifacts/rapidtriage-artifacts-mobile-export.json").read_text(encoding="utf-8"))
        self.assertGreater(phone["summary"]["artifact_count"], 0)
        # WHY: evidence: a bookmark on a row is refused when the output does not fit this schema.
        validate(phone, load_schema("artifacts.schema.json"))


if __name__ == "__main__":
    unittest.main()
