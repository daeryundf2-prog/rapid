"""Phone databases read directly: synthetic databases with the publicly documented schemas."""

from __future__ import annotations

import hashlib
import plistlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from rapidtriage.artifacts.mobile_native import MobileNativeProvider, native_role
from rapidtriage.artifacts.mobile_native.ios_messages import typedstream_text
from rapidtriage.artifacts.mobile_native.times import apple_time, unix_time

TELEPHONY = "data/user_de/0/com.android.providers.telephony/databases/mmssms.db"
CALLS = "data/data/com.android.providers.contacts/databases/calllog.db"
CONTACTS = "data/data/com.android.providers.contacts/databases/contacts2.db"
IOS = "private/var/mobile/Library/"
APPLE = 978_307_200
T0 = 1_700_000_000  # 2023-11-14T22:13:20Z

ANDROID_SMS = """
CREATE TABLE sms (_id INTEGER PRIMARY KEY, thread_id INTEGER, address TEXT, date INTEGER, date_sent INTEGER, read INTEGER, type INTEGER, body TEXT);
CREATE TABLE threads (_id INTEGER PRIMARY KEY, recipient_ids TEXT);
CREATE TABLE canonical_addresses (_id INTEGER PRIMARY KEY, address TEXT);
CREATE TABLE pdu (_id INTEGER PRIMARY KEY, thread_id INTEGER, date INTEGER, date_sent INTEGER, msg_box INTEGER, read INTEGER, sub TEXT, sub_cs INTEGER, m_type INTEGER);
CREATE TABLE addr (_id INTEGER PRIMARY KEY, msg_id INTEGER, address TEXT, type INTEGER);
CREATE TABLE part (_id INTEGER PRIMARY KEY, mid INTEGER, seq INTEGER, ct TEXT, name TEXT, cl TEXT, text TEXT, _data TEXT);
"""
CALL_TABLE = "CREATE TABLE calls (_id INTEGER PRIMARY KEY, number TEXT, date INTEGER, duration INTEGER, type INTEGER, name TEXT, presentation INTEGER, features INTEGER{extra});"
IOS_SMS = """
CREATE TABLE message (ROWID INTEGER PRIMARY KEY, guid TEXT, text TEXT, attributedBody BLOB, handle_id INTEGER, service TEXT, date INTEGER, date_read INTEGER, is_from_me INTEGER, is_sent INTEGER, is_delivered INTEGER, error INTEGER);
CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT, service TEXT);
CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, guid TEXT, style INTEGER, chat_identifier TEXT, display_name TEXT);
CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER);
CREATE TABLE chat_handle_join (chat_id INTEGER, handle_id INTEGER);
INSERT INTO handle VALUES (1, '+821011112222', 'iMessage'), (2, '+821033334444', 'iMessage');
INSERT INTO chat VALUES (1, 'iMessage;-;+821011112222', 45, '+821011112222', ''), (2, 'iMessage;+;chat9', 43, 'chat9', '모임');
INSERT INTO chat_handle_join VALUES (1, 1), (2, 1), (2, 2);
"""


def typedstream(text: str) -> bytes:
    data = text.encode()
    length = bytes([len(data)]) if len(data) < 0x80 else b"\x81" + len(data).to_bytes(2, "little")
    head = b"\x04\x0bstreamtyped\x81\xe8\x03\x84\x01@\x84\x84\x84\x12NSAttributedString\x00\x84\x84\x08NSObject\x00\x85\x92"
    return head + b"\x84\x84\x84\x08NSString\x01\x94\x84\x01+" + length + data + b"\x86\x84\x02iI\x01"


class NativeCase(unittest.TestCase):
    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name).resolve() / "evidence"
        self.root.mkdir()

    def file(self, relative: str, data: bytes) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def database(self, relative: str, script: str, *rows: tuple[str, tuple]) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(path)) as connection:
            connection.executescript(script)
            for statement, values in rows:
                connection.execute(statement, values)
            connection.commit()
        return path

    def collect(self) -> tuple[MobileNativeProvider, list]:
        provider = MobileNativeProvider()
        return provider, list(provider.collect(self.root))

    def rows(self, artifact_type: str) -> list[dict]:
        return [record.details for record in self.collect()[1] if record.artifact_type == artifact_type]


class TimeTests(unittest.TestCase):
    def test_apple_seconds_and_nanoseconds_name_the_same_instant(self) -> None:
        seconds, nanos = apple_time(T0 - APPLE), apple_time((T0 - APPLE) * 1_000_000_000)
        self.assertEqual(seconds.iso, nanos.iso)
        self.assertEqual((seconds.encoding, nanos.encoding), ("apple-2001-s", "apple-2001-ns"))

    def test_unset_and_absurd_values_are_no_time(self) -> None:
        self.assertEqual(unix_time(0).iso, "")
        self.assertEqual(unix_time(10**17).status, "out-of-range")
        self.assertEqual(unix_time("abc").status, "unreadable")


class RoleTests(unittest.TestCase):
    def test_macos_copies_of_the_same_names_are_left_to_the_macos_collectors(self) -> None:
        self.assertEqual(native_role("private/var/mobile/Library/CallHistoryDB/CallHistory.storedata"), "ios-calls")
        self.assertEqual(native_role("Users/me/Library/Application Support/CallHistoryDB/CallHistory.storedata"), "")


class AndroidTests(NativeCase):
    def test_sms_direction_counterpart_and_both_times(self) -> None:
        self.database(TELEPHONY, ANDROID_SMS + f"""
            INSERT INTO canonical_addresses VALUES (5, '+821011112222');
            INSERT INTO threads VALUES (7, '5');
            INSERT INTO sms VALUES (1, 7, '+821011112222', {T0}000, {T0 - 3}000, 1, 1, '받은 글');
            INSERT INTO sms VALUES (2, 7, '+821011112222', {T0 + 60}123, 0, 1, 2, '보낸 글');
            INSERT INTO sms VALUES (3, 7, NULL, {T0 + 70}000, 0, 1, 3, '쓰던 글');
            INSERT INTO sms VALUES (4, 7, '+821011112222', {T0 + 80}000, 0, 1, 99, '모르는 종류');
        """)
        received, sent, draft, odd = self.rows("mobile-message")
        self.assertEqual((received["direction"], received["sender"], received["recipient"]), ("incoming", "+821011112222", ""))
        self.assertEqual((received["timestamp"], received["date_sent_at"]), ("2023-11-14T22:13:20+00:00", "2023-11-14T22:13:17+00:00"))
        self.assertEqual((sent["direction"], sent["sender"], sent["recipient"]), ("outgoing", "", "+821011112222"))
        self.assertTrue(sent["timestamp"].startswith("2023-11-14T22:14:20.123"))
        self.assertNotIn("date_sent_at", sent)
        self.assertEqual((draft["direction"], draft["counterpart"]), ("draft", "+821011112222"))
        self.assertEqual((odd["direction"], odd["direction_status"], odd["counterpart"]), ("unknown", "unknown", "+821011112222"))
        self.assertEqual((sent["source_table"], sent["source_row_id"], sent["timestamp_encoding"]), ("sms", 2, "unix-ms"))
        self.assertEqual((sent["android_user"], sent["mobile_acquisition_root"]), ("0", "."))

    def test_mms_group_text_attachment_and_encoded_subject(self) -> None:
        subject = "제목".encode().decode("latin-1")
        self.database(
            TELEPHONY,
            ANDROID_SMS + f"""
            INSERT INTO canonical_addresses VALUES (5, '+821011112222'), (6, '+821033334444');
            INSERT INTO threads VALUES (8, '5 6');
            INSERT INTO addr VALUES (1, 1, '+821011112222', 137), (2, 1, '+821099990000', 151), (3, 1, '+821033334444', 151);
            INSERT INTO addr VALUES (4, 2, 'insert-address-token', 137), (5, 2, '+821011112222', 151), (6, 2, '+821033334444', 151);
            INSERT INTO part VALUES (1, 1, 0, 'application/smil', NULL, NULL, '<smil/>', NULL), (2, 1, 0, 'text/plain', NULL, NULL, '사진이야', NULL),
                                    (3, 1, 0, 'image/jpeg', NULL, 'a.jpg', NULL, '/data/x/PART_1');
            INSERT INTO pdu VALUES (2, 8, {T0 + 5}, 0, 2, 1, NULL, NULL, 128);
            """,
            ("INSERT INTO pdu VALUES (1, 8, ?, ?, 1, 1, ?, 106, 132)", (T0, T0 - 2, subject)),
        )
        received, sent = self.rows("mobile-message")
        self.assertEqual((received["message_text"], received["attachments"], received["message_subject"]), ("사진이야", ["a.jpg"], "제목"))
        self.assertEqual((received["timestamp"], received["timestamp_encoding"]), ("2023-11-14T22:13:20+00:00", "unix-s"))
        self.assertEqual((received["sender"], received["counterpart"]), ("+821011112222", "+821011112222"))
        self.assertEqual((sent["sender"], sent["recipient"]), ("", "+821011112222, +821033334444"))

    def test_rows_only_in_the_wal_are_read_and_the_evidence_is_untouched(self) -> None:
        path = self.root / CALLS
        path.parent.mkdir(parents=True)
        connection = sqlite3.connect(path)
        self.addCleanup(connection.close)
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA wal_autocheckpoint=0")
        connection.executescript(CALL_TABLE.format(extra=""))
        connection.execute("INSERT INTO calls VALUES (1, '01011112222', ?, 11, 2, '', 1, 0)", (T0 * 1000,))
        connection.commit()
        files = sorted(path.parent.iterdir())
        before = {item.name: hashlib.sha256(item.read_bytes()).hexdigest() for item in files if not item.name.endswith("-shm")}
        self.assertIn("calllog.db-wal", before)
        (call,) = self.rows("mobile-call")
        self.assertEqual((call["duration_seconds"], call["direction"]), (11, "outgoing"))
        self.assertIn("source_snapshot", call)
        self.assertEqual(before, {name: hashlib.sha256((path.parent / name).read_bytes()).hexdigest() for name in before})
        self.assertEqual(files, sorted(path.parent.iterdir()))

    def test_call_types_withheld_number_and_samsung_message_log(self) -> None:
        self.database(CALLS, CALL_TABLE.format(extra=", logtype INTEGER, m_content TEXT, messageid TEXT") + f"""
            INSERT INTO calls VALUES (1, '01011112222', {T0}000, 65, 1, '홍길동', 1, 0, 100, NULL, NULL);
            INSERT INTO calls VALUES (2, '', {T0 + 9}000, 0, 3, NULL, 2, 0, 100, NULL, NULL);
            INSERT INTO calls VALUES (3, '01011112222', {T0 + 20}000, 0, 1, '홍길동', 1, 0, 300, '문자 사본', '44');
            INSERT INTO calls VALUES (4, '01011112222', {T0 + 30}000, 0, 77, NULL, 1, 1, 100, NULL, NULL);
        """)
        answered, missed, odd = self.rows("mobile-call")
        self.assertEqual((answered["call_type"], answered["call_status"], answered["duration_seconds"], answered["contact_name"]), ("수신", "answered", 65, "홍길동"))
        self.assertEqual((missed["call_type"], missed["risk_flags"], missed["number_status"]), ("부재중", ["missed-call"], "발신번호 표시 제한"))
        self.assertEqual((odd["call_type"], odd["direction"], odd["video_call"]), ("불명", "unknown", True))
        (message,) = self.rows("mobile-message")
        self.assertEqual((message["message_text"], message["message_kind"]), ("문자 사본", "samsung-message-log"))

    def test_contacts_join_numbers_and_show_deleted_ones(self) -> None:
        self.database(CONTACTS, f"""
            CREATE TABLE raw_contacts (_id INTEGER PRIMARY KEY, contact_id INTEGER, account_id INTEGER, display_name TEXT, deleted INTEGER);
            CREATE TABLE mimetypes (_id INTEGER PRIMARY KEY, mimetype TEXT);
            CREATE TABLE data (_id INTEGER PRIMARY KEY, raw_contact_id INTEGER, mimetype_id INTEGER, data1 TEXT);
            CREATE TABLE accounts (_id INTEGER PRIMARY KEY, account_name TEXT, account_type TEXT);
            CREATE TABLE deleted_contacts (contact_id INTEGER PRIMARY KEY, contact_deleted_timestamp INTEGER);
            INSERT INTO accounts VALUES (1, 'a@example.test', 'com.google');
            INSERT INTO mimetypes VALUES (1, 'vnd.android.cursor.item/phone_v2'), (2, 'vnd.android.cursor.item/email_v2');
            INSERT INTO raw_contacts VALUES (1, 11, 1, '홍길동', 0), (2, NULL, 1, '지운 사람', 1);
            INSERT INTO data VALUES (1, 1, 1, '010-1111-2222'), (2, 1, 2, 'hong@example.test');
            INSERT INTO deleted_contacts VALUES (12, {T0}000);
        """)
        live, deleted, trace = self.rows("mobile-contact")
        self.assertEqual((live["contact_name"], live["phone_number"], live["email"], live["account_name"]), ("홍길동", "010-1111-2222", "hong@example.test", "a@example.test"))
        self.assertEqual((deleted["deleted_state"], trace["deleted_state"], trace["timestamp"]), ("deleted", "deleted", "2023-11-14T22:13:20+00:00"))


class IosTests(NativeCase):
    def message(self, row_id: int, text: str | None, handle: int, date: int, from_me: int, body: bytes | None = None, read: int = 0) -> tuple[str, tuple]:
        return "INSERT INTO message VALUES (?,?,?,?,?,'iMessage',?,?,?,1,1,0)", (row_id, f"guid-{row_id}", text, body, handle, date, read, from_me)

    def test_attributed_body_group_and_direction(self) -> None:
        nanos = (T0 - APPLE) * 1_000_000_000
        long_text = "가" * 100
        self.database(
            IOS + "SMS/sms.db", IOS_SMS + "INSERT INTO chat_message_join VALUES (1, 1), (1, 2), (2, 3), (2, 4);",
            self.message(1, "안녕", 1, nanos, 0, read=nanos + 5_000_000_000),
            self.message(2, None, 1, nanos + 1_000_000_000, 1, typedstream(long_text)),
            self.message(3, None, 0, T0 - APPLE, 1, typedstream("모두에게")),
            self.message(4, None, 2, nanos, 0, b"broken"),
        )  # fmt: skip
        received, sent, group, unreadable = self.rows("mobile-message")
        self.assertEqual((received["sender"], received["counterpart"], received["read_at"]), ("+821011112222", "+821011112222", "2023-11-14T22:13:25+00:00"))
        self.assertEqual((sent["message_text"], sent["message_text_source"], sent["recipient"]), (long_text, "attributedBody", "+821011112222"))
        self.assertEqual((group["timestamp"], group["timestamp_encoding"]), ("2023-11-14T22:13:20+00:00", "apple-2001-s"))
        self.assertEqual((group["conversation_title"], group["recipient"]), ("모임", "+821011112222, +821033334444"))
        self.assertEqual((unreadable["message_text"], unreadable["message_text_source"]), ("", "attributed-body-unreadable"))

    def test_typedstream_refuses_a_cut_string(self) -> None:
        self.assertEqual(typedstream_text(typedstream("hello")), "hello")
        self.assertIsNone(typedstream_text(typedstream("hello")[:-9]))

    def test_calls_and_contacts(self) -> None:
        self.database(IOS + "CallHistoryDB/CallHistory.storedata", f"""
            CREATE TABLE ZCALLRECORD (Z_PK INTEGER PRIMARY KEY, ZDATE TIMESTAMP, ZDURATION FLOAT, ZADDRESS BLOB, ZORIGINATED INTEGER, ZANSWERED INTEGER, ZCALLTYPE INTEGER, ZSERVICE_PROVIDER TEXT);
            CREATE TABLE ZHANDLE (Z_PK INTEGER PRIMARY KEY, ZVALUE TEXT, ZNORMALIZEDVALUE TEXT);
            CREATE TABLE Z_2REMOTEPARTICIPANTHANDLES (Z_2REMOTEPARTICIPANTCALLS INTEGER, Z_4REMOTEPARTICIPANTHANDLES INTEGER);
            INSERT INTO ZHANDLE VALUES (4, 'friend@example.test', NULL);
            INSERT INTO Z_2REMOTEPARTICIPANTHANDLES VALUES (3, 4);
            INSERT INTO ZCALLRECORD VALUES (1, {T0 - APPLE}.5, 12.25, CAST('+821011112222' AS BLOB), 1, 1, 1, 'com.apple.Telephony');
            INSERT INTO ZCALLRECORD VALUES (2, {T0 - APPLE + 5}, 0, '+821011112222', 0, 0, 1, 'com.apple.Telephony');
            INSERT INTO ZCALLRECORD VALUES (3, {T0 - APPLE + 9}, 30, NULL, 0, 1, 8, 'com.apple.FaceTime');
        """)  # fmt: skip
        self.database(IOS + "AddressBook/AddressBook.sqlitedb", f"""
            CREATE TABLE ABPerson (ROWID INTEGER PRIMARY KEY, First TEXT, Last TEXT, Organization TEXT, CreationDate INTEGER);
            CREATE TABLE ABMultiValue (UID INTEGER PRIMARY KEY, record_id INTEGER, property INTEGER, value TEXT);
            INSERT INTO ABPerson VALUES (1, 'Gil', 'Hong', NULL, {T0 - APPLE});
            INSERT INTO ABMultiValue VALUES (1, 1, 3, '+821011112222'), (2, 1, 4, 'hong@example.test');
        """)
        dialed, missed, facetime = self.rows("mobile-call")
        self.assertEqual((dialed["phone_number"], dialed["direction"], dialed["duration_seconds"]), ("+821011112222", "outgoing", 12.25))
        self.assertEqual((missed["call_status"], missed["call_type"]), ("missed", "부재중(거절 포함)"))
        self.assertEqual((facetime["service"], facetime["phone_number"], facetime["video_call"]), ("FaceTime", "friend@example.test", True))
        (person,) = self.rows("mobile-contact")
        self.assertEqual((person["contact_name"], person["phone_number"], person["email"]), ("Gil Hong", "+821011112222", "hong@example.test"))


class SourceTests(NativeCase):
    def backup(self, files: dict[str, bytes], *, encrypted: bool = False) -> None:
        folder = self.root / "Backup"
        rows = []
        for logical, data in files.items():
            domain, _, relative = logical.partition("/")
            file_id = hashlib.sha1(f"{domain}-{relative}".encode(), usedforsecurity=False).hexdigest()
            self.file(f"Backup/{file_id[:2]}/{file_id}", data)
            rows.append(("INSERT INTO Files VALUES (?, ?, ?, 1)", (file_id, domain, relative)))
        self.file("Backup/Info.plist", plistlib.dumps({"Device Name": "sample"}))
        (folder / "Manifest.plist").write_bytes(plistlib.dumps({"IsEncrypted": encrypted}))
        self.database("Backup/Manifest.db", "CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER);", *rows)

    def test_plain_itunes_backup_with_a_separate_wal(self) -> None:
        scratch = self.root.parent / "sms.db"
        connection = sqlite3.connect(scratch)
        self.addCleanup(connection.close)
        connection.executescript("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;" + IOS_SMS)
        connection.execute("INSERT INTO message VALUES (1, 'g', 'hi', NULL, 1, 'SMS', ?, 0, 0, 0, 0, 0)", (T0 - APPLE,))
        connection.commit()
        self.backup({"HomeDomain/Library/SMS/sms.db": scratch.read_bytes(), "HomeDomain/Library/SMS/sms.db-wal": scratch.with_name("sms.db-wal").read_bytes()})
        (message,) = self.rows("mobile-message")
        self.assertEqual((message["sender"], message["message_text"]), ("+821011112222", "hi"))
        self.assertEqual((message["mobile_acquisition_root_kind"], message["source_logical_path"]), ("ios-backup", "HomeDomain/Library/SMS/sms.db"))
        self.assertEqual(message["source_hashes"]["sha256"], hashlib.sha256(Path(message["source_path"]).read_bytes()).hexdigest())

    def test_encrypted_backup_is_reported_in_korean(self) -> None:
        self.backup({"HomeDomain/Library/SMS/sms.db": b"\x01" * 64}, encrypted=True)
        provider, rows = self.collect()
        self.assertEqual((rows, provider.read_sources), ([], []))
        self.assertIn("암호가 걸린 iTunes 백업", provider.collection_notes[0])

    def test_unreadable_and_unknown_databases_are_not_counted_as_read(self) -> None:
        self.file(TELEPHONY, b"\x99" * 4096)
        self.database(CALLS, "CREATE TABLE other (x);")
        good = self.database(CONTACTS, "CREATE TABLE raw_contacts (_id INTEGER); CREATE TABLE data (_id INTEGER); CREATE TABLE mimetypes (_id INTEGER);")
        provider, rows = self.collect()
        errors = [row.details for row in rows if row.artifact_type == "collection-error"]
        self.assertEqual({Path(item["source_path"]).name for item in errors}, {"mmssms.db", "calllog.db"})
        self.assertTrue(all(item["parser_error"] and item["reason_ko"] for item in errors))
        self.assertEqual(provider.read_sources, [str(good)])

    def test_same_record_in_two_sources_and_in_an_export_is_marked(self) -> None:
        self.database(TELEPHONY, ANDROID_SMS + f"INSERT INTO sms VALUES (1, 7, '01011112222', {T0}000, 0, 1, 1, '같은 글'), (2, 7, '01011112222', {T0 + 1}000, 0, 1, 1, '다른 글');")
        self.database(CALLS, CALL_TABLE.format(extra=", logtype INTEGER, m_content TEXT") + f"INSERT INTO calls VALUES (9, '01011112222', {T0}000, 0, 1, '', 1, 0, 300, '같은 글');")
        self.file("report/case.ufd", b"")
        self.file("report/SMS Messages.csv", "Service,Timestamp,From,Body\nSMS,2023-11-14T22:13:21+00:00,01011112222,다른 글\n".encode())
        provider, rows = self.collect()
        first, second, copy = [row.details for row in rows if row.artifact_type == "mobile-message"]
        self.assertNotIn("is_duplicate", first)
        self.assertTrue(copy["is_duplicate"])
        self.assertEqual((copy["duplicate_of"]["source_table"], copy["duplicate_of"]["source_row_id"]), ("sms", 1))
        self.assertTrue(second["also_in_export"]["source_path"].endswith("SMS Messages.csv"))
        self.assertTrue(any("is_duplicate" in note for note in provider.collection_notes))

    def test_second_copy_of_one_file_adds_no_rows(self) -> None:
        path = self.database(TELEPHONY, ANDROID_SMS + f"INSERT INTO sms VALUES (1, 7, '01011112222', {T0}000, 0, 1, 1, '글');")
        self.file("sbin/mirror/" + TELEPHONY, path.read_bytes())
        self.assertEqual(len(self.rows("mobile-message")), 1)
        self.assertEqual(sorted(row["read_status"] for row in self.rows("mobile-native-source")), ["duplicate-file", "read"])


if __name__ == "__main__":
    unittest.main()
