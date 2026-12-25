"""Copies, edits, damaged and unknown stores of phones; Google Messages and Facebook Messenger."""

from __future__ import annotations

import json
import plistlib
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path

from rapidtriage.artifacts.mobile_native import native_role
from tests.test_mobile_native import (
    ANDROID_SMS,
    APPLE,
    CALL_TABLE,
    CALLS,
    IOS,
    IOS_SMS,
    T0,
    TELEPHONY,
    NativeCase,
    typedstream,
)

BUGLE = "data/data/com.google.android.apps.messaging/databases/bugle_db"
BUGLE_SCHEMA = """
CREATE TABLE conversations (_id INTEGER PRIMARY KEY, name TEXT);
CREATE TABLE participants (_id INTEGER PRIMARY KEY, sub_id INTEGER, normalized_destination TEXT, send_destination TEXT, display_destination TEXT, full_name TEXT);
CREATE TABLE conversation_participants (_id INTEGER PRIMARY KEY, conversation_id INTEGER, participant_id INTEGER);
CREATE TABLE messages (_id INTEGER PRIMARY KEY, conversation_id INTEGER, sender_id INTEGER, sent_timestamp INTEGER, received_timestamp INTEGER,
  message_protocol INTEGER, message_status INTEGER, read INTEGER, sms_message_uri TEXT, mms_subject TEXT, self_id INTEGER);
CREATE TABLE parts (_id INTEGER PRIMARY KEY, message_id INTEGER, text TEXT, uri TEXT, content_type TEXT, file_name TEXT, latitude REAL, longitude REAL);
INSERT INTO conversations VALUES (4, '김영희');
INSERT INTO participants VALUES (1, 0, '+821099990000', NULL, NULL, NULL), (2, -2, '+821011112222', NULL, '010-1111-2222', '김영희');
INSERT INTO conversation_participants VALUES (1, 4, 2);
"""
MESSENGER = "data/data/com.facebook.orca/databases/"


class DuplicateTests(NativeCase):
    def sms(self, folder: str, *rows: tuple[int, str, int, int, str]) -> Path:
        script = ANDROID_SMS + "".join(f"INSERT INTO sms VALUES ({i}, 1, '{who}', {T0 + at}000, 0, 1, {kind}, '{text}');" for i, who, at, kind, text in rows)
        return self.database(folder + TELEPHONY, script)

    def marked(self) -> list[tuple[str, object]]:
        return [(Path(row["source_path"]).name, row["source_row_id"]) for row in self.rows("mobile-message") if row.get("is_duplicate")]

    def test_two_phones_with_the_same_message_are_two_records(self) -> None:
        self.sms("phone-a/", (1, "01011112222", 0, 1, "네"))
        self.sms("phone-b/", (1, "01011112222", 0, 1, "네"), (2, "01011112222", 5, 1, "아니요"))
        provider, rows = self.collect()
        self.assertFalse([row for row in rows if row.details.get("is_duplicate")])
        self.assertTrue(any("2개가 한 증거" in note for note in provider.collection_notes))

    def test_only_the_named_provider_row_of_equal_time_is_the_original(self) -> None:
        self.sms("", (1, "01011112222", 0, 1, "네"), (2, "01011112222", 0, 1, "네"), (3, "01011112222", 9, 2, "간다"))
        self.database(BUGLE, BUGLE_SCHEMA + f"""
            INSERT INTO messages VALUES (11, 4, 2, 0, {T0}123, 0, 100, 1, 'content://sms/2', NULL, 1), (12, 4, 1, 0, {T0 + 9}000, 0, 1, 1, 'content://sms/3', NULL, 1),
              (13, 4, 2, 0, {T0 + 50}000, 0, 100, 1, 'content://sms/1', NULL, 1);
            INSERT INTO parts VALUES (1, 11, '네', NULL, 'text/plain', NULL, NULL, NULL), (2, 12, '간다', NULL, 'text/plain', NULL, NULL, NULL),
              (3, 13, '번호를 다시 쓴 새 글', NULL, 'text/plain', NULL, NULL, NULL);
        """)
        rows = {row["source_row_id"]: row for row in self.rows("mobile-message") if row["source_path"].endswith("bugle_db")}
        self.assertEqual((rows[11]["duplicate_of"]["source_row_id"], rows[11]["duplicate_basis"]), (2, "provider-row-id"))
        self.assertEqual(rows[12]["duplicate_of"]["source_row_id"], 3)
        self.assertNotIn("is_duplicate", rows[13])

    def linked(self, *rows: tuple[int, str, int, int, str]) -> tuple[dict, dict]:
        """The telephony rows and the row of Google Messages that names ``sms/1``: 김영희, +0 s, incoming, '네'."""
        self.sms("", *rows)
        self.database(BUGLE, BUGLE_SCHEMA + f"""
            INSERT INTO messages VALUES (11, 4, 2, 0, {T0}123, 0, 100, 1, 'content://sms/1', NULL, 1);
            INSERT INTO parts VALUES (1, 11, '네', NULL, 'text/plain', NULL, NULL, NULL);
        """)
        found = self.rows("mobile-message")
        (copy,) = [row for row in found if row["source_path"].endswith("bugle_db")]
        return {row["source_row_id"]: row for row in found if row is not copy}, copy

    def test_a_linked_row_with_another_text_or_person_differs_on_both_sides(self) -> None:
        for number, (row, field) in enumerate((((1, "01011112222", 0, 1, "아니요"), "본문"), ((1, "01033334444", 0, 1, "네"), "상대"), ((1, "01011112222", 900, 1, "네"), "시각"))):
            with self.subTest(field):
                shutil.rmtree(self.root)
                self.root.mkdir()
                first, copy = self.linked(row)
                self.assertNotIn("is_duplicate", copy, number)
                self.assertEqual([item["fields_ko"] for item in copy["content_differs"]], [[field]])
                self.assertEqual((copy["content_differs"][0]["source_table"], copy["content_differs"][0]["source_row_id"]), ("sms", 1))
                self.assertEqual((first[1]["content_differs"][0]["source_table"], first[1]["content_differs"][0]["source_row_id"]), ("messages", 11))
                self.assertIn("단정할 수 없습니다", first[1]["content_differs_note_ko"])

    def test_a_linked_row_that_is_gone_is_said_only_when_the_whole_store_was_read(self) -> None:
        _first, copy = self.linked((2, "01099998888", 5, 1, "다른 글"))
        self.assertEqual(copy["provider_row_status"], "absent")
        self.assertIn("지워졌을 수 있습니다", copy["provider_row_note_ko"])
        (self.root / TELEPHONY).unlink()
        self.assertNotIn("provider_row_status", self.rows("mobile-message")[0])
        self.file(TELEPHONY, b"\x99" * 4096)
        self.assertNotIn("provider_row_status", self.rows("mobile-message")[0])
        # WHY: evidence fixture: An empty store of the same user beside the unreadable one proves nothing either.
        self.database("data/user_de/0/com.android.providers.telephony/databases/telephony/mmssms.db", ANDROID_SMS)
        self.assertNotIn("provider_row_status", self.rows("mobile-message")[0])

    def test_a_copy_without_a_link_needs_side_and_person_and_repeats_a_row_once(self) -> None:
        self.sms("", (1, "01011112222", 0, 1, "네"), (2, "01011112222", 1, 2, "네"))
        columns = ", logtype INTEGER, m_content TEXT"
        copies = [(1, "01011112222", 0, 1), (2, "01011112222", 0, 1), (3, "01033334444", 0, 1), (4, "01011112222", 1, 1), (5, "01011112222", 1, 2)]
        self.database(CALLS, CALL_TABLE.format(extra=columns) + "".join(f"INSERT INTO calls VALUES ({i}, '{who}', {T0 + at}000, 0, {kind}, '', 1, 0, 300, '네');" for i, who, at, kind in copies))
        self.assertEqual(self.marked(), [("calllog.db", 1), ("calllog.db", 5)])

    def test_an_export_row_that_names_another_person_or_side_is_another_record(self) -> None:
        self.sms("", (1, "01011112222", 0, 1, "네"), (2, "01011112222", 5, 1, "그래"), (3, "01011112222", 7, 1, "좋아"))
        self.file("report/case.ufd", b"")
        self.file("report/SMS Messages.csv", (
            "Service,Timestamp,From,To,Body\nSMS,2023-11-14T22:13:20+00:00,01033334444,,네\nSMS,2023-11-14T22:13:25+00:00,,01011112222,그래\n"
            "SMS,2023-11-14T22:13:27+00:00,01011112222,,좋아\n"
        ).encode())  # fmt: skip
        self.assertEqual([row["source_row_id"] for row in self.rows("mobile-message") if row.get("also_in_export")], [3])


class SummaryInfoTests(NativeCase):
    def message(self, summary: object, *, text: str | None = None, edited: int = 0, retracted: int = 0) -> dict:
        script = IOS_SMS + "ALTER TABLE message ADD COLUMN date_edited INTEGER; ALTER TABLE message ADD COLUMN date_retracted INTEGER; ALTER TABLE message ADD COLUMN message_summary_info BLOB;"
        blob = summary if isinstance(summary, bytes) else plistlib.dumps(summary, fmt=plistlib.FMT_BINARY)
        nanos = [value and (value - APPLE) * 10**9 for value in (T0, edited, retracted)]
        self.database(IOS + "SMS/sms.db", script, (
            "INSERT INTO message (ROWID, guid, text, handle_id, service, date, is_from_me, date_edited, date_retracted, message_summary_info) VALUES (1, 'g', ?, 1, 'iMessage', ?, 0, ?, ?, ?)",
            (text, *nanos, blob),
        ))  # fmt: skip
        (row,) = self.rows("mobile-message")
        return row

    def test_an_unsent_message_is_not_live(self) -> None:
        row = self.message({"rp": [0], "otr": {"0": {"lo": 0, "le": 9}}}, edited=T0 + 60)
        self.assertEqual((row["deleted_state"], row["retracted_at"]), ("retracted", "2023-11-14T22:14:20+00:00"))
        self.assertNotIn("edited_at", row)
        self.assertIn("전송을 취소", row["limitation_ko"])

    def test_one_unsent_part_leaves_the_rest(self) -> None:
        row = self.message({"rp": [1], "otr": {"0": {"lo": 0, "le": 2}, "1": {"lo": 2, "le": 3}}}, text="남은 글", edited=T0 + 60)
        self.assertEqual((row["deleted_state"], row["message_text"]), ("partly-retracted", "남은 글"))

    def test_texts_before_the_edit_are_listed_without_the_current_one(self) -> None:
        texts = [{"t": typedstream(text), "d": float(T0 - APPLE + at)} for text, at in (("처음", 0), ("둘째", 30), ("지금", 60))]
        row = self.message({"ec": {"0": texts}, "otr": {"0": {"lo": 0, "le": 2}}}, text="지금", edited=T0 + 60)
        self.assertEqual([(item["text"], item["written_at"]) for item in row["previous_versions"]], [("처음", "2023-11-14T22:13:20+00:00"), ("둘째", "2023-11-14T22:13:50+00:00")])
        self.assertEqual((row["deleted_state"], row["message_text"], row["edited_at"]), ("live", "지금", "2023-11-14T22:14:20+00:00"))

    def test_an_unreadable_summary_is_said(self) -> None:
        self.assertIn("알 수 없습니다", self.message(b"bplist00broken", text="글")["limitation_ko"])


class UnknownStoreTests(NativeCase):
    def test_samsung_log_kinds(self) -> None:
        kinds = ((1, 100), (2, 900), (3, 400), (4, 7777))
        script = "CREATE TABLE logs (_id INTEGER PRIMARY KEY, number TEXT, date INTEGER, duration INTEGER, type INTEGER, logtype INTEGER);"
        self.database("data/data/com.sec.android.provider.logsprovider/databases/logs.db", script + "".join(f"INSERT INTO logs VALUES ({i}, '01011112222', {T0 + i}000, 9, 1, {kind});" for i, kind in kinds))
        rows = self.rows("mobile-call")
        self.assertEqual([(row["direction"], row["call_type"]) for row in rows], [("incoming", "수신"), ("incoming", "수신(통화 종류 미확인)"), ("unknown", "불명"), ("unknown", "불명")])
        self.assertTrue(all("확인하지 못했습니다" in row["schema_basis_ko"] for row in rows))
        self.assertIn("7777", rows[3]["limitation_ko"])

    def test_a_missing_column_is_a_warning_and_the_source_stays_unread(self) -> None:
        self.database(TELEPHONY, ANDROID_SMS.replace("address TEXT, date INTEGER, date_sent INTEGER, read INTEGER, type INTEGER", "address TEXT, when_ms INTEGER, type INTEGER", 1)
                      + f"INSERT INTO sms VALUES (1, 7, '01011112222', {T0}000, 1, '글');")  # fmt: skip
        provider, rows = self.collect()
        (error,) = [row.details for row in rows if row.artifact_type == "collection-error"]
        self.assertIn("sms 표의 date", error["reason_ko"])
        self.assertEqual(provider.read_sources, [])
        (source,) = [row.details for row in rows if row.artifact_type == "mobile-native-source"]
        self.assertEqual((source["read_status"], source["missing_columns"]), ("partial", {"sms": ["date"]}))
        (message,) = [row.details for row in rows if row.artifact_type == "mobile-message"]
        self.assertEqual((message["message_text"], message["timestamp"]), ("글", ""))

    def test_tables_without_rowid_are_read_by_their_key(self) -> None:
        script = ANDROID_SMS.replace("body TEXT)", "body TEXT) WITHOUT ROWID", 1).replace("ct TEXT, name TEXT, cl TEXT, text TEXT, _data TEXT)", "ct TEXT, name TEXT, cl TEXT, text TEXT, _data TEXT) WITHOUT ROWID", 1)
        self.database(TELEPHONY, script + f"INSERT INTO sms VALUES (5, 7, '01011112222', {T0}000, 0, 1, 1, '글'), (3, 7, '01011112222', {T0}000, 0, 1, 1, '앞 글');")
        self.assertEqual([(row["source_row_id"], row["message_text"]) for row in self.rows("mobile-message")], [(3, "앞 글"), (5, "글")])

    def test_an_iphone_store_in_a_folder_named_databases(self) -> None:
        self.assertEqual(native_role("case7/databases/sms.db"), "ios-messages")
        self.assertEqual(native_role("data/user/0/com.google.android.apps.tycho/databases/sms.db"), "")


class WalTests(NativeCase):
    def live(self) -> tuple[Path, Path]:
        """A database whose second and third message are only in its log."""
        path = self.root / TELEPHONY
        work = self.root.parent / "work.db"
        path.parent.mkdir(parents=True)
        with closing(sqlite3.connect(work)) as connection:
            connection.executescript(ANDROID_SMS + "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")
            connection.execute("INSERT INTO sms VALUES (1, 7, '01011112222', ?, 0, 1, 1, '첫 글')", (T0 * 1000,))
            connection.commit()
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            for number in (2, 3):
                connection.execute("INSERT INTO sms VALUES (?, 7, '01011112222', ?, 0, 1, 1, '새 글')", (number, (T0 + number) * 1000))
                connection.commit()
            shutil.copyfile(work, path)
            shutil.copyfile(f"{work}-wal", f"{path}-wal")
        return path, Path(f"{path}-wal")

    def read(self) -> tuple[int, list[str], bool]:
        provider, rows = self.collect()
        errors = [row.details["reason_ko"] for row in rows if row.artifact_type == "collection-error"]
        return sum(row.artifact_type == "mobile-message" for row in rows), errors, bool(provider.read_sources)

    def test_a_whole_log_and_leftovers_of_an_older_one_are_no_damage(self) -> None:
        _path, wal = self.live()
        data = wal.read_bytes()
        self.assertEqual(self.read(), (3, [], True))
        frame = bytearray(data[32 : 32 + 24 + 4096])
        frame[8:16] = b"\x01" * 8
        wal.write_bytes(data + frame)
        self.assertEqual(self.read(), (3, [], True))

    def test_a_damaged_frame_is_reported(self) -> None:
        _path, wal = self.live()
        data = bytearray(wal.read_bytes())
        data[-100] ^= 0xFF
        wal.write_bytes(data)
        count, errors, whole = self.read()
        self.assertEqual((count, len(errors), whole), (2, 1, False))
        self.assertIn("1쪽이 깨져", errors[0])

    def test_a_damaged_header_is_reported(self) -> None:
        _path, wal = self.live()
        data = bytearray(wal.read_bytes())
        data[17] ^= 0xFF
        wal.write_bytes(data)
        count, errors, whole = self.read()
        self.assertEqual((count, len(errors), whole), (1, 1, False))


class GoogleMessagesTests(NativeCase):
    def test_protocols_sides_draft_and_notices(self) -> None:
        self.database(BUGLE, BUGLE_SCHEMA + f"""
            INSERT INTO messages VALUES (1, 4, 2, {T0 - 2}000, {T0}000, 3, 100, 1, NULL, NULL, 1), (2, 4, 1, {T0 + 1}000, {T0 + 1}000, 1, 1, 1, NULL, NULL, 1),
              (3, 4, 1, 0, {T0 + 2}000, 0, 3, 1, NULL, NULL, 1), (4, 4, 1, 0, {T0 + 3}000, 0, 100, 1, NULL, NULL, 1), (5, 4, 1, 0, {T0 + 4}000, 9, 200, 1, NULL, NULL, 1);
            INSERT INTO parts VALUES (1, 1, '여기야', NULL, 'text/plain', NULL, 37.5, 127.0), (2, 2, NULL, 'content://x/scratch/9.jpg', 'image/jpeg', NULL, NULL, NULL),
              (3, 3, '쓰던 글', NULL, 'text/plain', NULL, NULL, NULL), (4, 4, '어긋난 글', NULL, 'text/plain', NULL, NULL, NULL);
        """)
        _provider, rows = self.collect()
        received, sent, draft, odd = [row.details for row in rows if row.artifact_type == "mobile-message"]
        self.assertEqual((received["service"], received["direction"], received["sender"], received["counterpart_name"]), ("RCS", "incoming", "+821011112222", "김영희"))
        self.assertEqual((received["latitude"], received["date_sent_at"], received["own_address"]), (37.5, "2023-11-14T22:13:18+00:00", "+821099990000"))
        self.assertEqual((sent["service"], sent["direction"], sent["recipient"], sent["attachments"]), ("MMS", "outgoing", "+821011112222", ["9.jpg"]))
        self.assertEqual(draft["direction"], "draft")
        self.assertEqual(odd["direction"], "unknown")
        (source,) = [row.details for row in rows if row.artifact_type == "mobile-native-source"]
        self.assertEqual(source["skipped_rows"], {"내용이 없는 대화방 알림(상태 200)": 1})


class MessengerTests(NativeCase):
    def threads(self) -> None:
        def sender(user: str, name: str) -> str:
            return json.dumps({"user_key": f"FACEBOOK:{user}", "name": name})

        call = json.dumps({"event": "group_call_ended", "caller_id": "200", "video": True, "call_duration": 70})
        place = json.dumps([{"name": "현재 위치", "description": "", "href": "https://l.facebook.com/l.php?u=https%3A%2F%2Fmaps.google.com%2Fmaps%3Fq%3D37.5665%252C126.978%26z%3D1"}])
        insert = "INSERT INTO messages VALUES (?, ?, 'ONE_TO_ONE:200:100', ?, ?, ?, ?, ?, ?)"
        self.database(MESSENGER + "threads_db2", """
            CREATE TABLE messages (_id INTEGER PRIMARY KEY, msg_id TEXT, thread_key TEXT, text TEXT, sender TEXT, timestamp_ms INTEGER, msg_type INTEGER, shares TEXT, generic_admin_message_extensible_data TEXT);
            CREATE TABLE threads (thread_key TEXT, name TEXT);
            CREATE TABLE thread_users (user_key TEXT, name TEXT);
            CREATE TABLE thread_participants (thread_key TEXT, user_key TEXT);
            INSERT INTO threads VALUES ('ONE_TO_ONE:200:100', NULL);
            INSERT INTO thread_users VALUES ('FACEBOOK:100', '나'), ('FACEBOOK:200', '김영희');
            INSERT INTO thread_participants VALUES ('ONE_TO_ONE:200:100', 'FACEBOOK:100'), ('ONE_TO_ONE:200:100', 'FACEBOOK:200');
        """,
            (insert, (1, "m1", "안녕", sender("200", "김영희"), T0 * 1000, 0, None, None)),
            (insert, (2, "m2", None, sender("100", "나"), (T0 + 1) * 1000, 0, place, None)),
            (insert, (3, "m3", "통화함", sender("100", "나"), (T0 + 100) * 1000, 9, None, call)),
            (insert, (4, "m4", None, None, 0, -1, None, None)),
        )  # fmt: skip

    def test_threads_db2_sides_place_and_call(self) -> None:
        self.threads()
        self.file(MESSENGER + "threads_db2-uid", b"100")
        received, place = self.rows("mobile-message")
        self.assertEqual((received["service"], received["direction"], received["sender"], received["counterpart_name"]), ("Facebook Messenger", "incoming", "200", "김영희"))
        self.assertEqual((place["direction"], place["recipient"], place["latitude"], place["longitude"]), ("outgoing", "200", 37.5665, 126.978))
        (call,) = self.rows("mobile-call")
        self.assertEqual((call["direction"], call["phone_number"], call["duration_seconds"], call["video_call"]), ("outgoing", "200", 70, True))
        self.assertEqual((call["timestamp"], call["call_started_at"]), ("2023-11-14T22:15:00+00:00", "2023-11-14T22:13:50+00:00"))

    def test_without_the_account_file_the_side_is_unknown(self) -> None:
        self.threads()
        self.assertEqual({row["direction"] for row in self.rows("mobile-message")}, {"unknown"})

    def test_msys_messages_and_calls_say_what_is_unverified(self) -> None:
        self.database(MESSENGER + "msys_database_100", f"""
            CREATE TABLE messages (message_id TEXT, thread_key INTEGER, sender_id INTEGER, timestamp_ms INTEGER, text TEXT, is_admin_message INTEGER);
            CREATE TABLE contacts (id INTEGER, name TEXT);
            CREATE TABLE participants (thread_key INTEGER, contact_id INTEGER);
            CREATE TABLE client_messages (pk INTEGER, thread_pk INTEGER, sender_contact_pk INTEGER, display_ts_ms INTEGER, authoritative_ts_ms INTEGER, text TEXT);
            CREATE TABLE client_threads (pk INTEGER, thread_name TEXT, default_thread_name TEXT);
            CREATE TABLE client_participants (thread_pk INTEGER, contact_pk INTEGER);
            CREATE TABLE fb_transport_contacts (client_contact_pk INTEGER, server_contact_id INTEGER);
            CREATE TABLE call_log (call_timestamp_ms INTEGER, call_duration INTEGER, call_direction INTEGER, call_media_type INTEGER, thread_key INTEGER);
            INSERT INTO contacts VALUES (100, '나'), (200, '김영희');
            INSERT INTO participants VALUES (200, 100), (200, 200);
            INSERT INTO messages VALUES ('a', 200, 100, {T0}000, '보냄', 0), ('b', 200, 200, {T0 + 1}000, '받음', 0);
            INSERT INTO fb_transport_contacts VALUES (1, 100), (2, 200);
            INSERT INTO client_participants VALUES (9, 1), (9, 2);
            INSERT INTO client_threads VALUES (9, NULL, '김영희');
            INSERT INTO client_messages VALUES (1, 9, 2, -9223372036854775808, {T0 + 2}000, '비밀 대화');
            INSERT INTO call_log VALUES ({T0 + 3}000, 5, 2, 1, 200);
        """)
        sent, received, private = self.rows("mobile-message")
        self.assertEqual((sent["direction"], sent["recipient"]), ("outgoing", "200"))
        self.assertEqual((received["direction"], received["counterpart_name"]), ("incoming", "김영희"))
        self.assertEqual((private["direction"], private["sender"], private["timestamp"]), ("incoming", "200", "2023-11-14T22:13:22+00:00"))
        (call,) = self.rows("mobile-call")
        self.assertEqual((call["direction"], call["call_type_code"], call["phone_number"]), ("unknown", 2, "200"))
        self.assertTrue(all("확인하지 못했습니다" in row["schema_basis_ko"] for row in (sent, private, call)))
