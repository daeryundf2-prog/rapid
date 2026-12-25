"""Phone databases read directly: synthetic databases with the publicly documented schemas."""

from __future__ import annotations

import datetime as dt
import hashlib
import plistlib
import sqlite3
import struct
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from rapidtriage.artifacts.mobile_native import MobileNativeProvider, native_role
from rapidtriage.artifacts.mobile_native.android_xml import XmlFormatError, android_xml
from rapidtriage.artifacts.mobile_native.ios_messages import typedstream_text
from rapidtriage.artifacts.mobile_native.times import apple_time, unix_time

TELEPHONY = "data/user_de/0/com.android.providers.telephony/databases/mmssms.db"
CALLS = "data/data/com.android.providers.contacts/databases/calllog.db"
CONTACTS = "data/data/com.android.providers.contacts/databases/contacts2.db"
IOS = "private/var/mobile/Library/"
APPLE = 978_307_200
T0 = 1_700_000_000  # WHY: evidence fixture: 2023-11-14T22:13:20Z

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
        self.assertEqual(native_role("data/data/com.google.android.apps.tycho/databases/sms.db"), "")
        self.assertEqual(native_role("Library/Preferences/com.apple.wifi.known-networks.plist"), "")
        self.assertEqual(native_role("SystemPreferencesDomain/Library/Preferences/com.apple.wifi.known-networks.plist"), "ios-wifi")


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
            INSERT INTO ZHANDLE VALUES (4, 'friend@example.test', NULL), (5, '01011112222', '+821011112222');
            INSERT INTO Z_2REMOTEPARTICIPANTHANDLES VALUES (3, 4), (1, 5);
            INSERT INTO ZCALLRECORD VALUES (1, {T0 - APPLE}.5, 12.25, CAST('010-1111-2222' AS BLOB), 1, 1, 1, 'com.apple.Telephony');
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
        self.assertEqual((dialed["phone_number"], dialed["direction"], dialed["duration_seconds"]), ("010-1111-2222", "outgoing", 12.25))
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
        good = self.database(CONTACTS, """
            CREATE TABLE raw_contacts (_id INTEGER, contact_id INTEGER, display_name TEXT, deleted INTEGER);
            CREATE TABLE data (_id INTEGER, raw_contact_id INTEGER, mimetype_id INTEGER, data1 TEXT);
            CREATE TABLE mimetypes (_id INTEGER, mimetype TEXT);
        """)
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
        copy, first, second = [row.details for row in rows if row.artifact_type == "mobile-message"]
        self.assertNotIn("is_duplicate", first)
        self.assertTrue(copy["is_duplicate"])
        self.assertEqual((copy["duplicate_of"]["source_table"], copy["duplicate_of"]["source_row_id"]), ("sms", 1))
        self.assertTrue(second["also_in_export"]["source_path"].endswith("SMS Messages.csv"))
        self.assertTrue(any("is_duplicate" in note for note in provider.collection_notes))

    def test_a_magisk_mirror_adds_only_what_differs(self) -> None:
        self.file("data/system/packages.xml", b'<packages><package name="a.a" codePath="/data/app/a"/></packages>')
        self.file("sbin/.magisk/mirror/data/system/packages.xml", b'<packages><package name="a.a" codePath="/data/app/a"/><package name="b.b" codePath="/data/app/b"/></packages>')
        self.assertEqual([row["package"] for row in self.rows("mobile-app")], ["a.a", "b.b"])
        self.assertEqual([row.get("mirrored_row_count") for row in self.rows("mobile-native-source")], [None, 1])

    def test_second_copy_of_one_file_adds_no_rows(self) -> None:
        path = self.database(TELEPHONY, ANDROID_SMS + f"INSERT INTO sms VALUES (1, 7, '01011112222', {T0}000, 0, 1, 1, '글');")
        self.file("sbin/mirror/" + TELEPHONY, path.read_bytes())
        self.assertEqual(len(self.rows("mobile-message")), 1)
        self.assertEqual(sorted(row["read_status"] for row in self.rows("mobile-native-source")), ["duplicate-file", "read"])


def abx(*events: tuple) -> bytes:
    """A binary XML document of (``start``, name, {attribute: (type, value)}) and (``end``, name) events."""
    pool: list[str] = []
    out = bytearray(b"ABX\x00\x10")

    def interned(text: str) -> bytes:
        if text in pool:
            return struct.pack(">H", pool.index(text))
        pool.append(text)
        return b"\xff\xff" + struct.pack(">H", len(text.encode())) + text.encode()

    for event in events:
        if event[0] == "end":
            out += b"\x33" + interned(event[1])
            continue
        out += b"\x32" + interned(event[1])
        for name, (kind, value) in event[2].items():
            out += bytes([kind << 4 | 15]) + interned(name)
            if kind == 2:
                out += struct.pack(">H", len(value.encode())) + value.encode()
            elif kind == 3:
                out += interned(value)
            elif kind == 9:
                out += struct.pack(">q", value)
    return bytes(out + b"\x11")


class AndroidSystemTests(NativeCase):
    def test_text_and_binary_xml_read_the_same(self) -> None:
        text = android_xml(b'<packages><package name="a.b" ut="18bd0000000"/></packages>')
        binary = android_xml(abx(("start", "packages", {}), ("start", "package", {"name": (3, "a.b"), "ut": (9, 0x18BD0000000)}), ("end", "package"), ("end", "packages")))
        self.assertEqual([item.attrib for item in text], [item.attrib for item in binary])
        with self.assertRaises(XmlFormatError):
            android_xml(abx(("start", "packages", {}), ("start", "package", {"name": (3, "a.b")}), ("end", "package")))

    def test_installed_apps_and_one_that_is_gone(self) -> None:
        stamp = f"{T0 * 1000:x}"
        self.file("data/system/packages.xml", f"""<packages><package name="com.whatsapp" codePath="/data/app/x" it="{stamp}" ut="{stamp}" version="3" installer="com.android.vending"/>
            <package name="android" codePath="/system/framework" it="0" ut="0"/></packages>""".encode())
        self.database("data/data/com.android.vending/databases/localappstate.db", f"""
            CREATE TABLE appstate (package_name TEXT, title TEXT, first_download_ms INTEGER, account TEXT);
            INSERT INTO appstate VALUES ('com.whatsapp', 'WhatsApp', {T0}000, 'a@example.test'), ('com.gone', 'Gone App', {T0 + 60}000, 'a@example.test');
        """)
        user, system, kept, gone = self.rows("mobile-app")
        self.assertEqual((user["installed_at"], user["app_origin"], user["installer"]), ("2023-11-14T22:13:20+00:00", "user", "com.android.vending"))
        self.assertEqual((system["timestamp"], system["app_origin"]), ("", "system"))
        self.assertEqual((kept["install_state"], gone["install_state"], gone["app_name"]), ("installed", "not-installed", "Gone App"))
        self.assertEqual(gone["first_downloaded_at"], "2023-11-14T22:14:20+00:00")

    def test_store_record_without_a_package_list_says_unknown(self) -> None:
        self.database("data/data/com.android.vending/databases/localappstate.db", "CREATE TABLE appstate (package_name TEXT); INSERT INTO appstate VALUES ('com.gone');")
        (row,) = self.rows("mobile-app")
        self.assertEqual(row["install_state"], "unknown")
        self.assertNotIn("deleted_state", row)

    def test_wifi_and_bluetooth_give_no_secret(self) -> None:
        self.file("data/misc/wifi/WifiConfigStore.xml", """<WifiConfigStoreData><NetworkList><Network><WifiConfiguration>
            <string name="ConfigKey">&quot;우리집&quot;WPA_PSK</string><string name="SSID">&quot;우리집&quot;</string><string name="PreSharedKey">&quot;hunter2-secret&quot;</string>
            <string name="CreationTime">time=11-14 22:13:20.123</string><boolean name="HasEverConnected" value="true"/></WifiConfiguration></Network></NetworkList></WifiConfigStoreData>""".encode())
        self.file("data/misc/bluedroid/bt_config.conf", f"[Info]\nFileSource = Empty\n[Adapter]\nAddress = aa:aa:aa:aa:aa:aa\nName = 내폰\n[00:11:22:33:44:55]\nName = CAR\nTimestamp = {T0}\nLinkKey = deadbeefcafe\n[00:11:22:33:44:66]\nName = Passing\n".encode())
        rows = [record.details for record in self.collect()[1]]
        self.assertNotIn("hunter2", repr(rows))
        self.assertNotIn("deadbeef", repr(rows))
        (wifi,) = [row for row in rows if row.get("event_type") == "wifi-network"]
        self.assertEqual((wifi["ssid"], wifi["security"], wifi["password_stored"], wifi["has_ever_connected"]), ("우리집", "WPA_PSK", True, True))
        self.assertEqual((wifi["timestamp"], wifi["created_time_text"]), ("", "time=11-14 22:13:20.123"))
        adapter, car, passing = [row for row in rows if str(row.get("event_type")).startswith("bluetooth")]
        self.assertEqual((adapter["relation"], car["relation"], passing["relation"]), ("this-phone", "paired", "known"))
        self.assertEqual((car["device_name"], car["address"], car["timestamp"]), ("CAR", "00:11:22:33:44:55", "2023-11-14T22:13:20+00:00"))

    def test_wifi_name_left_after_the_network_was_removed(self) -> None:
        self.file("data/misc/wifi/WifiConfigStore.xml", b"""<WifiConfigStoreData><NetworkList/><MacAddressMap><map name="MacMapEntry"><string name="&quot;Cafe&quot;WPA_PSK">02:00:00:00:00:01</string></map></MacAddressMap>
            <OpenNetworkNotifierBlacklistConfigData><set name="SSIDSet"><string>Airport</string></set></OpenNetworkNotifierBlacklistConfigData></WifiConfigStoreData>""")
        removed, seen = self.rows("mobile-wifi")
        self.assertEqual((removed["ssid"], removed["relation"], removed["security"]), ("Cafe", "random-address-only", "WPA_PSK"))
        self.assertEqual((seen["ssid"], seen["relation"]), ("Airport", "seen"))

    def test_account_names_without_their_password(self) -> None:
        self.database("data/system_ce/0/accounts_ce.db", "CREATE TABLE accounts (_id INTEGER PRIMARY KEY, name TEXT, type TEXT, password TEXT); INSERT INTO accounts VALUES (1, 'a@example.test', 'com.google', 'tok-secret');")
        rows = [record.details for record in self.collect()[1]]
        self.assertEqual((rows[0]["service"], rows[0]["account_name"]), ("Google", "a@example.test"))
        self.assertNotIn("tok-secret", repr(rows))

    def test_chrome_visits_and_searches_come_from_the_shared_reader(self) -> None:
        webkit = (T0 + 11_644_473_600) * 1_000_000
        history = self.database("data/data/com.android.chrome/app_chrome/Default/History", f"""
            CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER, hidden INTEGER);
            CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, from_visit INTEGER, transition INTEGER);
            CREATE TABLE keyword_search_terms (keyword_id INTEGER, url_id INTEGER, term TEXT, normalized_term TEXT);
            INSERT INTO urls VALUES (1, 'https://www.google.com/search?q=x', 'x', 1, 0, {webkit}, 0);
            INSERT INTO visits VALUES (1, 1, {webkit}, 0, 1);
            INSERT INTO keyword_search_terms VALUES (2, 1, '검색한 말', '검색한 말');
        """)
        provider, _rows = self.collect()
        (visit,), (search,) = self.rows("browser-visit"), self.rows("browser-search")
        self.assertEqual((visit["timestamp"], visit["browser"], visit["platform"]), ("2023-11-14T22:13:20+00:00", "chrome", "android"))
        self.assertEqual(search["term"], "검색한 말")
        self.assertIn(str(history), provider.read_sources)

    def test_samsung_message_copy_is_a_duplicate_of_the_telephony_row(self) -> None:
        self.database(TELEPHONY, ANDROID_SMS + f"INSERT INTO sms VALUES (44, 7, '01011112222', {T0}000, 0, 1, 2, '같은 글');")
        self.database("data/data/com.samsung.android.messaging/databases/message_content.db", f"""
            CREATE TABLE messages (_id INTEGER PRIMARY KEY, conversation_id INTEGER, message_type INTEGER, message_box_type INTEGER, recipients TEXT, created_timestamp INTEGER, remote_message_uri TEXT, is_bin INTEGER);
            CREATE TABLE parts (_id INTEGER PRIMARY KEY, message_id INTEGER, text TEXT, content_type TEXT, file_name TEXT);
            INSERT INTO messages VALUES (1, 3, 10, 102, '01011112222', {T0}000, 'content://sms/44', 0), (2, 3, 13, 100, '01011112222', {T0 + 5}000, 'content://im/chat/1', 1);
            INSERT INTO parts VALUES (1, 1, '같은 글', 'text/plain', NULL), (2, 2, '채팅 글', 'text/plain', NULL);
        """)
        copy, chat, _original = self.rows("mobile-message")
        self.assertTrue(copy["is_duplicate"])
        self.assertEqual((copy["service"], copy["direction"], copy["provider_uri"]), ("SMS", "outgoing", "content://sms/44"))
        self.assertEqual((chat["service"], chat["direction"], chat["deleted_state"]), ("삼성 메시지(종류 미확인)", "incoming", "recently-deleted"))
        self.assertIn("확인하지 못했습니다", chat["schema_basis_ko"])

    def test_samsung_trash_names_the_original_path(self) -> None:
        self.database("data/data/com.samsung.android.providers.trash/databases/trash.db", f"""
            CREATE TABLE trashes (_id INTEGER PRIMARY KEY, _data TEXT, original_path TEXT, _display_name TEXT, date_deleted INTEGER);
            INSERT INTO trashes VALUES (1, '/storage/emulated/0/Android/.Trash/x/1.jpg', '/storage/emulated/0/DCIM/a.jpg', 'a.jpg', {T0}000);
        """)
        (row,) = self.rows("mobile-media")
        self.assertEqual((row["media_path"], row["deleted_state"], row["trashed_at"]), ("/storage/emulated/0/DCIM/a.jpg", "trashed", "2023-11-14T22:13:20+00:00"))


class IosSystemTests(NativeCase):
    def test_photos_trash_and_missing_location(self) -> None:
        self.database("private/var/mobile/Media/PhotoData/Photos.sqlite", f"""
            CREATE TABLE ZGENERICASSET (Z_PK INTEGER PRIMARY KEY, ZDIRECTORY TEXT, ZFILENAME TEXT, ZDATECREATED TIMESTAMP, ZTRASHEDSTATE INTEGER, ZTRASHEDDATE TIMESTAMP, ZLATITUDE FLOAT, ZLONGITUDE FLOAT, ZKIND INTEGER);
            INSERT INTO ZGENERICASSET VALUES (1, 'DCIM/100APPLE', 'IMG_0001.HEIC', {T0 - APPLE}, 0, NULL, 37.5, 127.0, 0), (2, 'DCIM/100APPLE', 'IMG_0002.MOV', {T0 - APPLE}, 1, {T0 - APPLE + 60}, -180.0, -180.0, 1);
        """)
        live, trashed = self.rows("mobile-media")
        self.assertEqual((live["timestamp"], live["latitude"], live["longitude"], live["deleted_state"]), ("2023-11-14T22:13:20+00:00", 37.5, 127.0, "live"))
        self.assertEqual((trashed["deleted_state"], trashed["trashed_at"], trashed["media_kind"]), ("trashed", "2023-11-14T22:14:20+00:00", "video"))
        self.assertNotIn("latitude", trashed)

    def test_wifi_lists_of_both_ios_generations(self) -> None:
        when = dt.datetime(2023, 11, 14, 22, 13, 20)
        self.file("private/var/preferences/SystemConfiguration/com.apple.wifi.plist", plistlib.dumps({"List of known networks": [
            {"SSID_STR": "OldNet", "BSSID": "0:1:22:33:44:55", "lastJoined": when, "addedAt": dt.datetime(2023, 1, 1)}]}))
        self.file("private/var/preferences/com.apple.wifi.known-networks.plist", plistlib.dumps({"wifi.network.ssid.NewNet": {
            "SSID": b"NewNet", "AddedAt": dt.datetime(2023, 1, 1), "JoinedBySystemAt": when, "BSSList": [{"BSSID": "a:b:c:d:e:f", "LastAssociatedAt": when}]}}))
        new, old = sorted(self.rows("mobile-wifi"), key=lambda row: row["ssid"])
        self.assertEqual((old["ssid"], old["bssid"], old["timestamp"], old["added_at"]), ("OldNet", "00:01:22:33:44:55", "2023-11-14T22:13:20+00:00", "2023-01-01T00:00:00+00:00"))
        self.assertEqual((new["ssid"], new["timestamp"], new["access_points"][0]["bssid"]), ("NewNet", "2023-11-14T22:13:20+00:00", "0a:0b:0c:0d:0e:0f"))

    def test_local_clocks_are_not_called_utc(self) -> None:
        self.file("private/var/containers/Shared/SystemGroup/x/Library/Preferences/com.apple.MobileBluetooth.devices.plist", plistlib.dumps({"00:11:22:33:44:55": {"Name": "CAR", "LastSeenTime": T0}}))
        log = """Tue Nov 14 22:13:20 2023 [72] <notice> (0x16) -[MIClientConnection x]: Install Successful for (Customer:net.whatsapp.WhatsApp)
Tue Nov 14 22:20:00 2023 [72] <notice> (0x16) -[MIUninstaller x]: Uninstalling identifier com.gone
Tue Nov 14 22:20:01 2023 [72] <notice> (0x16) -[MIUninstaller x]: Destroying container with identifier com.gone at /private/var/x
"""
        self.file("private/var/installd/Library/Logs/MobileInstallation/mobile_installation.log.0", log.encode())
        (device,) = self.rows("mobile-bluetooth")
        installed, removed, container = self.rows("mobile-app")
        for row in (device, installed, removed, container):
            self.assertEqual(row["timestamp_timezone"], "local-unknown")
            self.assertNotIn("+00:00", row["timestamp"])
        self.assertEqual((installed["package"], installed["installed_at"], installed["source_row_id"]), ("net.whatsapp.WhatsApp", "2023-11-14T22:13:20", 1))
        self.assertEqual((removed["event_type"], removed["package"], container["event_type"]), ("app-uninstalled", "com.gone", "app-container-removed"))

    def test_low_energy_devices_only_seen_are_not_called_paired(self) -> None:
        folder = "private/var/containers/Shared/SystemGroup/x/Library/Database/com.apple.MobileBluetooth.ledevices."
        self.database(folder + "paired.db", "CREATE TABLE PairedDevices (Uuid TEXT, Name TEXT, Address TEXT, LastSeenTime INTEGER); INSERT INTO PairedDevices VALUES ('U1', 'Watch', 'Random 7c:00:00:00:00:01', 12345);")
        self.database(folder + "other.db", "CREATE TABLE OtherDevices (Uuid TEXT, Name TEXT, Address TEXT, LastSeenTime INTEGER); INSERT INTO OtherDevices VALUES ('U2', 'TV', 'Public 7C:00:00:00:00:02', 12345);")
        seen, paired = sorted(self.rows("mobile-bluetooth"), key=lambda row: row["device_name"])
        self.assertEqual((seen["relation"], seen["address"], seen["address_type"], seen["timestamp"]), ("seen", "7C:00:00:00:00:02", "Public", ""))
        self.assertEqual((paired["relation"], paired["address"]), ("paired", "7C:00:00:00:00:01"))

    def test_safari_every_visit_and_the_search_words(self) -> None:
        self.database(IOS + "Safari/History.db", f"""
            CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT, visit_count INTEGER);
            CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL, title TEXT);
            INSERT INTO history_items VALUES (1, 'https://www.google.com/search?q=two+words', 2);
            INSERT INTO history_visits VALUES (1, 1, {T0 - APPLE}.25, 'a'), (2, 1, {T0 - APPLE + 60}, 'b');
        """)
        self.assertEqual([row["timestamp"][:19] for row in self.rows("browser-visit")], ["2023-11-14T22:13:20", "2023-11-14T22:14:20"])
        self.assertEqual({row["term"] for row in self.rows("browser-search")}, {"two words"})

    def test_accounts(self) -> None:
        self.database(IOS + "Accounts/Accounts3.sqlite", f"""
            CREATE TABLE ZACCOUNT (Z_PK INTEGER PRIMARY KEY, ZACCOUNTTYPE INTEGER, ZUSERNAME TEXT, ZDATE TIMESTAMP, ZIDENTIFIER TEXT);
            CREATE TABLE ZACCOUNTTYPE (Z_PK INTEGER PRIMARY KEY, ZACCOUNTTYPEDESCRIPTION TEXT, ZIDENTIFIER TEXT);
            INSERT INTO ZACCOUNTTYPE VALUES (4, 'iCloud', 'com.apple.account.AppleAccount'); INSERT INTO ZACCOUNT VALUES (1, 4, 'me@example.test', {T0 - APPLE}, 'ID');
        """)
        (row,) = self.rows("mobile-account")
        self.assertEqual((row["service"], row["account_name"], row["timestamp"]), ("iCloud", "me@example.test", "2023-11-14T22:13:20+00:00"))


class WhatsAppTests(NativeCase):
    PEER, GROUP = "821011112222@s.whatsapp.net", "82101111-1@g.us"

    def test_legacy_store_with_names_location_and_group(self) -> None:
        folder = "data/data/com.whatsapp/databases/"
        self.database(folder + "wa.db", f"CREATE TABLE wa_contacts (_id INTEGER PRIMARY KEY, jid TEXT, display_name TEXT, number TEXT); INSERT INTO wa_contacts VALUES (1, '{self.PEER}', '홍길동', '+821011112222');")
        self.database(folder + "msgstore.db", f"""
            CREATE TABLE messages (_id INTEGER PRIMARY KEY, key_remote_jid TEXT, key_from_me INTEGER, key_id TEXT, status INTEGER, data TEXT, timestamp INTEGER, received_timestamp INTEGER, media_wa_type TEXT, media_name TEXT, latitude REAL, longitude REAL, remote_resource TEXT);
            INSERT INTO messages VALUES (1, '-1', 0, '-1', -1, NULL, 0, 0, '-1', NULL, 0, 0, NULL),
                (2, '{self.PEER}', 1, 'A', 13, '보냄', {T0}000, 0, '0', NULL, 0, 0, NULL), (3, '{self.PEER}', 0, 'B', 0, NULL, {T0 + 5}000, {T0 + 6}000, '5', '역', 37.5, 127.0, NULL),
                (4, '{self.GROUP}', 0, 'C', 0, '모임 글', {T0 + 9}000, {T0 + 9}000, '0', NULL, 0, 0, '{self.PEER}');
        """)
        sent, place, group = self.rows("mobile-message")
        self.assertEqual((sent["direction"], sent["recipient"], sent["counterpart_name"], sent["counterpart_number"]), ("outgoing", self.PEER, "홍길동", "+821011112222"))
        self.assertEqual((place["latitude"], place["longitude"], place["message_kind"], place["received_at"]), (37.5, 127.0, "location", "2023-11-14T22:13:26+00:00"))
        self.assertEqual((group["sender"], group["conversation_id"], group["group_conversation"]), (self.PEER, self.GROUP, True))
        self.assertNotIn("latitude", sent)

    def test_modern_store_maps_hidden_ids_and_reads_calls(self) -> None:
        self.database("data/data/com.whatsapp/databases/msgstore.db", f"""
            CREATE TABLE jid (_id INTEGER PRIMARY KEY, user TEXT, server TEXT, raw_string TEXT); CREATE TABLE jid_map (lid_row_id INTEGER, jid_row_id INTEGER);
            CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER, subject TEXT);
            CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER, from_me INTEGER, key_id TEXT, sender_jid_row_id INTEGER, timestamp INTEGER, received_timestamp INTEGER, message_type INTEGER, text_data TEXT);
            CREATE TABLE message_location (message_row_id INTEGER, latitude REAL, longitude REAL, place_name TEXT);
            CREATE TABLE call_log (_id INTEGER PRIMARY KEY, jid_row_id INTEGER, from_me INTEGER, call_id TEXT, timestamp INTEGER, video_call INTEGER, duration INTEGER, call_result INTEGER);
            INSERT INTO jid VALUES (1, '821011112222', 's.whatsapp.net', '{self.PEER}'), (2, '99', 'lid', '99@lid'); INSERT INTO jid_map VALUES (2, 1);
            INSERT INTO chat VALUES (1, 2, NULL);
            INSERT INTO message VALUES (2, 1, 0, 'A', 0, {T0}000, {T0}000, 0, 'hi'), (3, 1, 1, 'B', 0, {T0 + 1}000, 0, 5, NULL);
            INSERT INTO message_location VALUES (3, 37.5, 127.0, 'Station');
            INSERT INTO call_log VALUES (1, 1, 1, 'c', {T0 + 9}000, 1, 33, 5), (2, 1, 0, 'd', {T0 + 99}000, 0, 0, 2);
        """)
        received, place = self.rows("mobile-message")
        self.assertEqual((received["sender"], received["message_text"], place["location_label"]), (self.PEER, "hi", "Station"))
        connected, unanswered = self.rows("mobile-call")
        self.assertEqual((connected["duration_seconds"], connected["video_call"], connected["direction"], connected["phone_number"]), (33, True, "outgoing", "+821011112222"))
        self.assertEqual((unanswered["call_status"], unanswered["call_type"]), ("not-connected", "수신(연결 안 됨)"))

    def test_ios_store(self) -> None:
        self.database("private/var/mobile/Containers/Shared/AppGroup/X/ChatStorage.sqlite", f"""
            CREATE TABLE ZWAMESSAGE (Z_PK INTEGER PRIMARY KEY, ZISFROMME INTEGER, ZMESSAGETYPE INTEGER, ZMESSAGEDATE TIMESTAMP, ZTEXT TEXT, ZFROMJID TEXT, ZTOJID TEXT, ZCHATSESSION INTEGER, ZGROUPMEMBER INTEGER, ZMEDIAITEM INTEGER, ZSTANZAID TEXT);
            CREATE TABLE ZWACHATSESSION (Z_PK INTEGER PRIMARY KEY, ZCONTACTJID TEXT, ZPARTNERNAME TEXT); CREATE TABLE ZWAGROUPMEMBER (Z_PK INTEGER PRIMARY KEY, ZMEMBERJID TEXT);
            CREATE TABLE ZWAMEDIAITEM (Z_PK INTEGER PRIMARY KEY, ZLATITUDE FLOAT, ZLONGITUDE FLOAT, ZMEDIALOCALPATH TEXT);
            INSERT INTO ZWACHATSESSION VALUES (1, '{self.PEER}', '홍길동'), (2, '{self.GROUP}', '모임'); INSERT INTO ZWAGROUPMEMBER VALUES (7, '{self.PEER}');
            INSERT INTO ZWAMEDIAITEM VALUES (1, 37.5, 127.0, NULL);
            INSERT INTO ZWAMESSAGE VALUES (1, 1, 0, {T0 - APPLE}, 'out', NULL, '{self.PEER}', 1, NULL, NULL, 'A'), (2, 0, 5, {T0 - APPLE + 5}, NULL, '{self.PEER}', NULL, 1, NULL, 1, 'B'), (3, 0, 0, {T0 - APPLE + 9}, 'g', '{self.GROUP}', NULL, 2, 7, NULL, 'C');
        """)
        sent, place, group = self.rows("mobile-message")
        self.assertEqual((sent["direction"], sent["counterpart_name"], sent["timestamp"]), ("outgoing", "홍길동", "2023-11-14T22:13:20+00:00"))
        self.assertEqual((place["latitude"], place["sender"]), (37.5, self.PEER))
        self.assertEqual((group["sender"], group["conversation_title"]), (self.PEER, "모임"))


if __name__ == "__main__":
    unittest.main()
