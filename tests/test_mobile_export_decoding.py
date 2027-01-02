"""Mobile exports, iOS backup property lists and adb backups: attribution, epochs and damaged files.

Unix time 1700000000 is 2023-11-14T22:13:20Z. Android adb backup header: AOSP
services/backup PerformAdbBackupTask / PerformAdbRestoreTask (magic, version, compressed, encryption, then for
AES-256 user salt, checksum salt, PBKDF2 rounds, user IV, master-key blob; one line each).
"""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import plistlib
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.android.app_data_profile import (
    build_android_app_data_profile,
)
from rapidtriage.artifacts.email.sources import emlx_trailer_metadata
from rapidtriage.artifacts.macos import parse_launch_agent_plist
from rapidtriage.artifacts.mobile import adb_backup, detect, helpers, loaders, roots
from rapidtriage.artifacts.mobile.collector.exports import collect_mobile_export
from rapidtriage.artifacts.mobile.collector.ios_sources import (
    collect_ios_plist_metadata,
)
from rapidtriage.artifacts.mobile.correlation.media_timeline import (
    build_message_media_links,
)
from rapidtriage.artifacts.mobile.ios import backup as ios_backup
from rapidtriage.artifacts.mobile.normalize import normalize_mobile_row
from tests.test_r6_s2_adb_inner import ab, tar_bytes

INSTANT = "2023-11-14T22:13:20+00:00"


class _Temp(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, relative: str, data: bytes | str) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
        return path


class MediaLinkTests(unittest.TestCase):
    MEDIA = (
        {"media_path": "/sdcard/DCIM/Camera/IMG_0001.jpg", "sha256": "AB" * 32, "md5": "cd" * 16},
        {"media_path": "/sdcard/Pictures/holiday.png", "sha1": "ef" * 20},
        {"file_name": "Voice.M4A"},
    )

    def link(self, **message: object) -> list[tuple[str, str, list[str], str]]:
        message = {"message_id": "m1", "timestamp": INSTANT, "service": "Signal", **message}
        rows = build_message_media_links([message], self.MEDIA)
        self.assertEqual({(r["message_id"], r["message_timestamp"], r["service"]) for r in rows}, {("m1", INSTANT, "Signal")} if rows else set())
        return [(str(r["media_path"]), str(r["media_sha256"]), r["matched_by"], str(r["validation_status"])) for r in rows]

    def test_each_kind_of_reference_names_its_file_only(self) -> None:
        """A message names its attachment by full path, by file name below another folder, or by a digest; hex
        digests are case-insensitive. The other files must not be linked."""
        camera, picture = self.MEDIA[0]["media_path"], self.MEDIA[1]["media_path"]
        self.assertEqual(self.link(media_reference="/sdcard/DCIM/Camera/IMG_0001.jpg"), [(camera, "AB" * 32, ["path-reference"], "candidate")])
        self.assertEqual(self.link(media_reference="content/export/holiday.PNG"), [(picture, "", ["filename-reference"], "candidate")])
        self.assertEqual(self.link(attachment_name="voice.m4a"), [("", "", ["path-reference"], "candidate")])
        self.assertEqual(self.link(media_reference_sha256="ab" * 32), [(camera, "AB" * 32, ["hash-reference"], "candidate")])
        self.assertEqual(self.link(media_reference_sha256="EF" * 20), [(picture, "", ["hash-reference"], "candidate")])
        self.assertEqual(self.link(media_reference="IMG_0001.jpg", media_reference_sha256="ab" * 32)[0][2], ["path-reference", "hash-reference"])

    def test_unresolved_reference_is_kept_and_a_plain_message_has_no_link(self) -> None:
        self.assertEqual(self.link(media_reference="gone.jpg"), [("", "", ["unresolved-message-reference"], "unresolved-candidate")])
        self.assertEqual(self.link(text="IMG_0001.jpg"), [])

    def test_a_name_inside_another_name_is_another_file(self) -> None:
        """``1.jpg`` is not ``11.jpg``: a path or a name is matched at its ``/`` or ``\\`` borders."""
        media = [{"media_path": "/DCIM/11.jpg"}, {"media_path": "C:\\export\\DCIM\\IMG_1.jpg.thumb"}]
        for reference in ("1.jpg", "/DCIM/1.jpg", "IMG_1.jpg", "CIM/11.jpg.bak", "/"):
            with self.subTest(reference=reference):
                self.assertEqual([r["validation_status"] for r in build_message_media_links([{"media_reference": reference}], media)], ["unresolved-candidate"])
        rows = build_message_media_links([{"media_reference": "dcim\\11.jpg"}], media)
        self.assertEqual([(r["media_path"], r["matched_by"]) for r in rows], [("/DCIM/11.jpg", ["path-reference"])])

    def test_limit_counts_resolved_and_unresolved_links(self) -> None:
        messages = [{"message_id": str(n), "media_reference": ref} for n, ref in enumerate(("holiday.png", "gone.jpg", "voice.m4a"))]
        self.assertEqual([r["message_id"] for r in build_message_media_links(messages, self.MEDIA, limit=2)], ["0", "1"])
        self.assertEqual([r["message_id"] for r in build_message_media_links(messages, self.MEDIA, limit=1)], ["0"])


class NormalizerTests(unittest.TestCase):
    def test_epoch_units(self) -> None:
        for raw in (1_700_000_000, "1700000000", 1_700_000_000_000, "1700000000000000"):
            with self.subTest(raw=raw):
                self.assertEqual(helpers.normalize_timestamp(raw), INSTANT)
        self.assertEqual(helpers.normalize_timestamp(1_700_000_000_123), "2023-11-14T22:13:20.123000+00:00")
        self.assertEqual(helpers.normalize_timestamp("2023-11-14T22:13:20Z"), INSTANT)
        self.assertEqual(helpers.normalize_timestamp("2023-11-15T07:13:20+09:00"), "2023-11-15T07:13:20+09:00")
        self.assertEqual(helpers.normalize_timestamp("yesterday"), "yesterday")
        self.assertEqual(helpers.normalize_timestamp(None), "")

    def test_microseconds_since_1601(self) -> None:
        """Chromium ``base::Time`` (History ``urls.last_visit_time``, also on Android): microseconds since
        1601-01-01 UTC, 11644473600 s before 1970. Larger counts (FILETIME 100 ns, Cocoa ns) stay verbatim."""
        self.assertEqual(helpers.normalize_timestamp(13_344_473_600_000_000), INSTANT)
        self.assertEqual(helpers.normalize_timestamp("13344473600123456"), "2023-11-14T22:13:20.123456+00:00")
        for raw in ("133444736000000000", "721692800000000000"):
            with self.subTest(raw=raw):
                self.assertEqual(helpers.normalize_timestamp(raw), raw)

    def test_compact_dates_are_no_epoch(self) -> None:
        self.assertEqual(helpers.normalize_timestamp("20231114"), "2023-11-14T00:00:00")
        self.assertEqual(helpers.normalize_timestamp("2023-11-14"), "2023-11-14T00:00:00")
        self.assertEqual(helpers.normalize_timestamp("20231114221320"), "2023-11-14T22:13:20")
        for raw in ("20231314", "20230230", "20231114256199"):
            with self.subTest(raw=raw):
                self.assertEqual(helpers.normalize_timestamp(raw), raw)
        self.assertEqual(helpers.normalize_timestamp("12345678"), "1970-05-23T21:21:18+00:00")

    def test_app_names_that_contain_tor(self) -> None:
        for name, package, expected in (
            ("Tor Browser", "org.torproject.torbrowser", ["privacy-or-evasion-app"]),
            ("Orbot", "org.torproject.android", ["privacy-or-evasion-app"]),
            ("Play Store", "com.android.vending", []),
            ("Photo Editor", "com.example.storage", []),
        ):
            with self.subTest(name=name):
                self.assertEqual(helpers.app_risk_flags(name, package), expected)

    def test_compact_calendar_time_is_checked_as_a_date(self) -> None:
        good = helpers.csv_message_timestamp("20231114221320")
        self.assertEqual((good["timestamp"], good["timestamp_timezone"]), ("2023-11-14T22:13:20", "local-unknown"))
        for raw in ("20231314221320", "20230230221320", "20231114251320"):
            with self.subTest(raw=raw):
                self.assertEqual(helpers.csv_message_timestamp(raw), {"timestamp": "", "timestamp_raw": raw, "timestamp_status": "invalid-compact-calendar"})
        self.assertEqual(helpers.csv_message_timestamp("1700000000000"), {"timestamp": INSTANT})

    def test_participant_lists(self) -> None:
        for value, expected in (
            ('["+82 10-0000-0000", "", "이름, 직책"]', ["+82 10-0000-0000", "이름, 직책"]),
            ('{"a": "one", "b": null, "c": "two"}', ["one", "two"]),
            ("one; two|three,,four", ["one", "two", "three", "four"]),
            ("[broken, list", ["[broken", "list"]),
            ("a, b", ["a", "b"]),
            ("Kim, Minsu | Lee, Young", ["Kim, Minsu", "Lee, Young"]),
            ("Kim, Minsu\r\nLee, Young", ["Kim, Minsu", "Lee, Young"]),
            ('"Kim, Minsu" <kim@example.test>, "Lee; Young" <lee@example.test>', ['"Kim, Minsu" <kim@example.test>', '"Lee; Young" <lee@example.test>']),
            ("a@x.com, b@x.com;", ["a@x.com", "b@x.com"]),
            ("홍길동, 김철수;", ["홍길동", "김철수"]),
            ("+82 10-1111-2222, +82 10-3333-4444; +82 10-5555-6666", ["+82 10-1111-2222", "+82 10-3333-4444", "+82 10-5555-6666"]),
            ("8210@s.whatsapp.net, 8211@s.whatsapp.net\n홍길동", ["8210@s.whatsapp.net", "8211@s.whatsapp.net", "홍길동"]),
            ("a@x.com, Kim, Minsu; Lee, Young <b@x.com>, c@x.com", ["a@x.com", "Kim, Minsu", "Lee, Young <b@x.com>", "c@x.com"]),
            ('5" screen, Park', ['5" screen', "Park"]),
            (["Kim, Minsu", None, "Lee"], ["Kim, Minsu", "Lee"]),
            (None, []),
        ):
            with self.subTest(value=value):
                self.assertEqual(helpers.split_participants(value)[0], expected)

    def test_a_comma_beside_another_separator_parts_people_or_is_reported_as_open(self) -> None:
        for value, expected, comma_open in (
            ("홍길동(010-1111-2222), 김철수(010-3333-4444); 이영희", ["홍길동(010-1111-2222)", "김철수(010-3333-4444)", "이영희"], False),
            ("Kim, Minsu <kim@x.com>; Lee, Young <lee@x.com>", ["Kim, Minsu <kim@x.com>", "Lee, Young <lee@x.com>"], False),
            ('"Kim, Minsu", Park; Lee', ['"Kim, Minsu"', "Park", "Lee"], False),
            ("Alice, Bob; Carol", ["Alice", "Bob", "Carol"], True),
            ("홍길동(팀장), 김철수(대리); 이영희", ["홍길동(팀장)", "김철수(대리)", "이영희"], True),
            ("홍길동, 김철수, 박민수; 이영희", ["홍길동", "김철수", "박민수", "이영희"], True),
            ("Kim, Minsu; Lee, Young", ["Kim, Minsu", "Lee, Young"], True),
            ("Alice; Bob", ["Alice", "Bob"], False),
        ):
            with self.subTest(value=value):
                self.assertEqual(helpers.split_participants(value), (expected, comma_open))
                row = normalize_mobile_row("mobile-message", {"participants": value, "message": "hi"})
                self.assertEqual((row["participants"], row["participant_count"]), (expected, len(expected)))
                self.assertEqual(row.get("participants_status"), "comma-in-name-or-between-people" if comma_open else None)

    def test_coordinates_in_degrees_and_e7(self) -> None:
        """Google Location History stores ``latitudeE7``: degrees times 10**7 as an integer."""
        self.assertEqual(detect.mobile_decimal_location("375665350"), 37.566535)
        self.assertEqual(detect.mobile_decimal_location(-1_269_779_692), -126.9779692)
        self.assertEqual(detect.mobile_decimal_location("37.5"), 37.5)
        self.assertEqual(detect.mobile_decimal_location("0"), 0.0)
        for value in ("", "north", "9999999999", "200.5", "nan"):
            with self.subTest(value=value):
                self.assertIsNone(detect.mobile_decimal_location(value))

    def test_whatsapp_actor_shapes(self) -> None:
        """WhatsApp JIDs: user@s.whatsapp.net, group@g.us, list@broadcast. A group is never a person."""
        self.assertEqual([helpers.whatsapp_actor_shape(v) for v in ("821000000000@s.whatsapp.net", "1-2@g.us", "status@broadcast", "+82 10", "이름", "")],
                         ["user-jid", "group-jid", "broadcast-jid", "phone-or-export-actor", "display-name-or-export-actor", "missing"])

    def test_attachment_class_by_extension(self) -> None:
        cases = {"a.webp": "image", "clip.3gp": "video", "note.opus": "audio", "paper.pdf": "document", "blob.xyz": "metadata-only", "": "none"}
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(helpers.classify_whatsapp_media(name, ""), expected)
                self.assertEqual(helpers.classify_extended_messenger_attachment("", name), expected)
        self.assertEqual([helpers.classify_telegram_media(n, "") for n in ("x.mkv", "x.ogg", "x.zip", "x.bin")], ["video", "audio", "document", "metadata-only"])
        self.assertEqual([helpers.classify_signal_attachment(n, "") for n in ("x.mov", "x.jpeg", "x.docx", "x.bin")], ["video", "image", "document", "metadata-only"])

    def test_version_order_is_numeric(self) -> None:
        self.assertTrue(helpers.version_at_least("10.2.0", "9.9.9"))
        self.assertFalse(helpers.version_at_least("25.7.1", "25.7.2"))
        self.assertEqual(helpers.version_tuple("v2-beta3.1"), (2, 3, 1))


class ExportLoadingTests(_Temp):
    def test_damaged_json_lines_do_not_hide_the_rest(self) -> None:
        lines = ['{"sender": "a", "text": "one", "date": 1700000000}', '{"sender": "b", "text": "tw', "", "[1, 2]", '{"sender": "c", "text": "three", "date": 1700000060}']
        rows = loaders.load_rows(self.write("sms.jsonl", "\n".join(lines)))
        self.assertEqual([r["sender"] for r in rows], ["a", "c"])

    def test_nested_objects_keep_their_values(self) -> None:
        payload = {"export": {"messages": [{"id": 1, "from": {"name": "가"}, "text": "hi", "tags": ["x", "y"]}, "noise", {"id": 2, "text": "yo"}]}}
        rows = loaders.load_rows(self.write("chat.json", json.dumps(payload)))
        self.assertEqual(rows, [{"id": 1, "from.name": "가", "text": "hi", "tags": '["x", "y"]'}, {"id": 2, "text": "yo"}])
        self.assertEqual(loaders.load_rows(self.write("cut.json", json.dumps(payload)[:-4])), rows[:1])

    def test_a_json_export_cut_anywhere_gives_whole_records_and_the_reason(self) -> None:
        """At every length the rows are the first rows of the whole export, never a record with missing fields."""
        message = lambda n: {"id": n, "from": "Kim", "text": 'a "}],{[" \\ 가', "date": "2023-11-14T22:13:20", "text_entities": [{"type": "plain", "text": "x"}], "reply": {"id": 1}}
        chats = {"chats": {"list": [{"name": "A", "type": "personal_chat", "id": 7, "messages": [message(1), message(2)]}, {"name": "B", "type": "bot_chat", "id": 8, "messages": [message(1)]}]}}
        single = {"name": "A", "type": "personal_chat", "id": 7, "messages": [message(1), message(2)]}
        flat = {"sender": "Kim", "text": "hi", "date": 1, "attachments": [{"filename": "a.jpg"}]}
        for name, payload in (("full", chats), ("single", single), ("list", [message(1), message(2)]), ("row", flat)):
            text = json.dumps(payload, ensure_ascii=False)
            whole = [row for row in loaders.load_rows(self.write("a.json", text)) if "messages" not in row]
            previous = 0
            for length in range(1, len(text)):
                errors: list[str] = []
                rows = loaders.load_rows(Path("a.json"), stream=io.StringIO(text[:length]), errors=errors)
                kept = [row for row in rows if "messages" not in row]
                self.assertEqual((kept, len(errors)), (whole[: len(kept)] if name != "row" else whole[1 : 1 + len(kept)], 1), (name, length))
                self.assertGreaterEqual(len(kept), previous)
                previous = len(kept)
            self.assertEqual(previous, len(whole) - (name == "row"), name)

    def test_a_json_export_damaged_inside_a_string(self) -> None:
        errors: list[str] = []
        rows = loaders.load_rows(self.write("a.json", '[{"text": "one"}, {"text": "}, {\\q"}, {"text": "three"}]'), errors=errors)
        self.assertEqual((rows, len(errors)), ([{"text": "one"}], 1))

    def test_a_cut_export_is_always_reported(self) -> None:
        def collect(name: str, data: str) -> tuple[int, dict]:
            path = self.write(name, data)
            records = list(collect_mobile_export(path))
            (report,) = [r for r in records if r.artifact_type in ("mobile-export-source", "collection-error")]
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertTrue(all(r.details["source_hashes"]["sha256"] == digest for r in records), name)
            return sum(r.artifact_type == "mobile-message" for r in records), report.details

        row = '{"sender": "Kim", "text": "hi", "date": 1700000000}'
        limit = csv.field_size_limit(1_000)
        self.addCleanup(csv.field_size_limit, limit)
        for name, data, count in (
            ("a.json", f"[{row}, {row[:-9]}", 1),
            ("a.jsonl", f"{row}\n{row[:-9]}\n{row}", 2),
            ("a.csv", "sender,text\nKim,hi\nLee," + "x" * 2_000 + "\n" + (" " * 990 + "\n") * 2_000 + "Kim,later\n", 2),
        ):
            with self.subTest(name):
                messages, report = collect(name, data)
                self.assertEqual((messages, report["coverage_status"], len(report["source_read_errors"])), (count, "partial", 1))
        for name, data in (("b.json", f"[{row[:-9]}"), ("b.jsonl", row[:-9]), ("zero.json", "\0" * 600), ("b.csv", "sender,text\nLee," + "x" * 2_000)):
            with self.subTest(name):
                messages, report = collect(name, data)
                self.assertEqual((messages, report["collection_status"], len(report["source_read_errors"])), (0, "unreadable-partial", 1))
        self.assertEqual(list(collect_mobile_export(self.write("empty.json", ""))), [])

    def test_single_chat_telegram_export_names_its_chat(self) -> None:
        """"Export chat history" writes one chat object as the document; saved messages have no name."""
        messages = [{"id": 1, "type": "message", "date": "2023-11-14T22:13:20", "from": "Kim", "text": "hi"}]
        for chat, expected in (
            ({"name": "Lee", "type": "personal_chat", "id": 7, "messages": messages}, ("7", "Lee")),
            ({"type": "saved_messages", "id": 9, "messages": messages}, ("9", "")),
            ({"name": "Case 12", "type": "ufed", "id": 3, "messages": messages}, ("", "")),
        ):
            with self.subTest(chat=chat["type"]):
                rows = [r.details for r in collect_mobile_export(self.write("result.json", json.dumps(chat))) if r.artifact_type == "mobile-message"]
                self.assertEqual([(r["conversation_id"], r["conversation_title"], r["message_text"]) for r in rows], [(*expected, "hi")])

    def test_telegram_export_keeps_formatted_text_actions_and_media_in_the_chat(self) -> None:
        rich = ["안녕 ", {"type": "bold", "text": "친구"}, {"type": "text_link", "text": "!", "href": "https://example.test"}]
        chat = {"id": 7, "type": "private_supergroup", "name": "모임", "messages": [
            {"id": 11, "type": "message", "from": "봄", "text": rich},
            {"id": 12, "type": "service", "actor": "여름", "action": "pin_message", "message_id": 11},
            {"id": 13, "type": "message", "from": "가을", "photo": "photos/풍경.jpg", "text": ""},
            {"id": 14, "type": "message", "from": "겨울", "file": "files/눈.pdf"},
            {"id": 15, "type": "message", "from": "봄", "text": '["그대로"]'},
        ]}
        for payload in (chat, {"left_chats": {"list": [chat]}}):
            path = self.write("result.json", json.dumps(payload, ensure_ascii=False))
            rows = [r.details for r in collect_mobile_export(path) if r.artifact_type == "mobile-message"]
            self.assertEqual([row["message_id"] for row in rows], ["11", "12", "13", "14", "15"])
            self.assertEqual({(row["service"], row["conversation_id"]) for row in rows}, {("Telegram", "7")})
            self.assertEqual(rows[0]["message_text"], "안녕 친구!")
            self.assertEqual(rows[0]["message_text_sha256"], hashlib.sha256("안녕 친구!".encode()).hexdigest())
            self.assertEqual(rows[0]["raw"]["text"], rich)
            self.assertEqual((rows[1]["action"], rows[1]["actor"], rows[1]["action_target_message_id"]), ("pin_message", "여름", "11"))
            self.assertEqual(rows[1]["sender"], "")
            self.assertEqual(rows[2]["media_reference"], "photos/풍경.jpg")
            self.assertEqual((rows[3]["sender"], rows[3]["media_reference"]), ("겨울", "files/눈.pdf"))
            self.assertEqual(rows[4]["message_text"], '["그대로"]')

    def test_chat_fields_in_a_vendor_export_do_not_turn_other_records_into_telegram(self) -> None:
        common = {"chat_type": "private_group", "chat_id": 7, "date_unixtime": "1704067200"}
        data = [
            {**common, "id": 1, "type": "call", "call_type": "missed", "duration": 70},
            {**common, "id": 2, "type": "location", "latitude": 22.2, "longitude": 129.3},
            {**common, "id": 3, "type": "message", "app": "Signal", "text": "글", "message_id": "s7"},
        ]
        path = self.write("messages.json", json.dumps(data))
        call, place, message = list(collect_mobile_export(path))[:3]
        self.assertEqual((call.artifact_type, call.details["call_type"], call.details["duration_seconds"]), ("mobile-call", "missed", "70"))
        self.assertEqual((place.artifact_type, place.details["latitude"]), ("mobile-location", 22.2))
        self.assertEqual((message.details["service"], message.details["message_id"]), ("Signal", "s7"))

    def test_telegram_phone_call_retains_its_duration_and_other_services_keep_their_text(self) -> None:
        chat = {"id": 7, "type": "private_group", "messages": [
            {"id": 1, "type": "service", "actor": "봄", "action": "phone_call", "duration_seconds": 123},
            {"id": 2, "type": "message", "Service": "Signal", "text": ["가", "나"]},
        ]}
        call, message = list(collect_mobile_export(self.write("result.json", json.dumps(chat))))[:2]
        self.assertEqual((call.artifact_type, call.details["duration_seconds"]), ("mobile-call", "123"))
        self.assertEqual((call.details["service"], call.details["actor"], call.details["action"]), ("Telegram", "봄", "phone_call"))
        self.assertEqual((message.details["service"], message.details["message_text"]), ("Signal", '["가", "나"]'))

    def test_csv_quoting_bom_and_blank_rows(self) -> None:
        """RFC 4180: quoted fields may hold commas, quotes and line breaks. Excel writes a UTF-8 BOM first."""
        path = self.write("sms.csv", "\ufeffsender,text\r\na,\"one, \"\"two\"\"\r\nthree\"\r\n ,\r\nb,last\r\n")
        self.assertEqual(loaders.load_rows(path), [{"sender": "a", "text": 'one, "two"\r\nthree'}, {"sender": "b", "text": "last"}])

    def test_cells_beyond_the_csv_header_are_kept(self) -> None:
        """Python ``csv.DictReader`` hands surplus cells over as a list; a row of blank cells before one raised
        AttributeError and ended the export."""
        path = self.write("sms.csv", "sender,text,date\na,hi,1700000000,more\n,,,tail\n , ,, \nb,yo,1700000000\n")
        self.assertEqual(loaders.load_rows(path), [
            {"sender": "a", "text": "hi", "date": "1700000000", "csv_extra_fields": ["more"]},
            {"sender": "", "text": "", "date": "", "csv_extra_fields": ["tail"]},
            {"sender": "b", "text": "yo", "date": "1700000000"},
        ])
        rows = [r.details for r in collect_mobile_export(path) if r.artifact_type == "mobile-message"]
        self.assertEqual([r["message_text"] for r in rows], ["hi", "", "yo"])
        self.assertEqual(rows[0]["raw"]["csvextrafields"], ["more"])

    def test_a_long_csv_field_does_not_lose_the_file(self) -> None:
        """RFC 4180 sets no field length; Python's csv module stops at 131,072 characters by default."""
        path = self.write("sms.csv", "sender,text\na,hi\nb," + "x" * 140_000 + "\nc,yo\n")
        self.assertEqual([(r["sender"], len(r["text"])) for r in loaders.load_rows(path)], [("a", 2), ("b", 140_000), ("c", 2)])

    def test_duplicate_headers_keep_each_cell_and_report_the_collision(self) -> None:
        for heading in ("text", "Text ", "t_ext"):
            with self.subTest(heading=heading):
                path = self.write("messages.csv", f"sender,text,{heading}\n가,앞,\n나,앞,뒤\n다,,끝\n")
                records = list(collect_mobile_export(path))
                messages = [r.details for r in records if r.artifact_type == "mobile-message"]
                self.assertEqual([m["message_text"] for m in messages], ["앞", "앞", "끝"])
                self.assertEqual([m["raw"]["textcolumn3"] for m in messages], ["", "뒤", "끝"])
                self.assertEqual(messages[2]["raw"]["textcolumn2"], "")
                source = next(r.details for r in records if r.artifact_type == "mobile-export-source")
                self.assertEqual(source["coverage_status"], "partial")
                self.assertIn("2, 3", source["source_read_errors"][0])
        path = self.write("문자.csv", "날짜,내용,전화번호,전화번호\n2026-03-10,한줄,01000000001,\n")
        self.assertEqual(roots.phone_table_roots(self.root, [path], [])[0].path, path)

    def test_empty_spreadsheet_padding_is_not_a_read_error(self) -> None:
        from rapidtriage.core.artifacts import run_artifact_collection

        text = "날짜,내용,전화번호,,\r\n2026-03-10,한줄,01000000001,,\r\n"
        for encoding in ("utf-8-sig", "utf-16", "cp949"):
            with self.subTest(encoding):
                path = self.write("문자.csv", text.encode(encoding))
                summary = run_artifact_collection(self.root, kind="mobile-export", use_cache=False)["summary"]
                self.assertEqual((summary["collection_status"], summary["parser_error_count"]), ("completed", 0))
        path.write_bytes((text + "2026-03-11,둘,01000000002,앞,뒤\r\n").encode())
        records = list(collect_mobile_export(path))
        raw = [r.details["raw"] for r in records if r.artifact_type == "mobile-message"][-1]
        self.assertEqual((raw["column4"], raw["column5"]), ("앞", "뒤"))
        source = next(r.details for r in records if r.artifact_type == "mobile-export-source")
        self.assertIn("4, 5", source["source_read_errors"][0])

    def test_single_json_records_keep_the_same_kind_as_list_entries(self) -> None:
        for name, row, kind, field, value in (
            ("messages.json", {"text": "hello", "address": "5550001"}, "message", "message_text", "hello"),
            ("messages.json", {"body": "hi", "phone": None, "address": "555"}, "message", "message_text", "hi"),
            ("contacts.json", {"name": "Lee", "number": "555"}, "contact", "phone_number", "555"),
            ("calls.json", {"number": "555", "type": "missed"}, "call", "call_type", "missed"),
            ("contacts.json", {"name": "Kim", "phone": "", "email": ""}, "contact", "contact_name", "Kim"),
            ("contacts.json", {"name": "Kim", "mobile": ""}, "contact", "contact_name", "Kim"),
            ("contacts.json", {"phone": "", "mobile": "555"}, "contact", "phone_number", "555"),
            ("contacts.json", {"email": "", "number": "555"}, "contact", "phone_number", "555"),
            ("contacts.json", {"phone": "", "email_address": "a@example.test"}, "contact", "email", "a@example.test"),
            ("export.json", {"phone": "555", "duration": None}, "call", "phone_number", "555"),
            ("messages.json", {"body": "hi", "address": "555", "phone": "", "attachments": []}, "message", "message_text", "hi"),
            ("contacts_calls.json", {"name": "Kim", "phone": "555", "email": "a@example.test", "duration": None}, "contact", "email", "a@example.test"),
            ("messages.json", {"body": "hi", "address": "555", "phone": ""}, "message", "message_text", "hi"),
            ("export.json", {"phone": "555", "duration": None, "type": "missed"}, "call", "call_type", "missed"),
            ("export.json", {"phone": "555", "duration": "", "date": 1700000000}, "call", "phone_number", "555"),
        ):
            for payload in (row, [row], {"export": row}):
                with self.subTest(name=name, payload=payload):
                    records = collect_mobile_export(self.write(name, json.dumps(payload)))
                    self.assertEqual([r.details[field] for r in records if r.artifact_type == "mobile-" + kind], [value])

    def test_an_export_date_is_not_an_extra_call(self) -> None:
        for metadata in ({"date": "2024-01-02"}, {"metadata": {"date": "2024-01-02"}}):
            with self.subTest(metadata=metadata):
                payload = {**metadata, "calls": [{"number": "555", "type": "missed", "duration": 50}]}
                records = collect_mobile_export(self.write("calls.json", json.dumps(payload)))
                self.assertEqual([r.details["phone_number"] for r in records if r.artifact_type == "mobile-call"], ["555"])

    def test_a_single_sms_uses_the_export_hint_and_the_written_offset(self) -> None:
        row = {"text": "hello", "address": "5550001", "date": "Wed, 1 May 2024 01:30 +09:00(KST)"}
        path = self.write("part.json", json.dumps(row))
        records = collect_mobile_export(path, hint=Path("SMS/part.json"))
        self.assertEqual([r.details["timestamp"] for r in records if r.artifact_type == "mobile-message"], ["2024-04-30T16:30:00+00:00"])
        self.assertEqual(list(collect_mobile_export(path)), [])

    def test_csv_byte_damage_is_reported_without_losing_other_cells(self) -> None:
        text = "sender,text\n가,하나\n나,둘"
        for encoding in ("utf-8-sig", "utf-16", "cp949"):
            with self.subTest(encoding):
                path = self.write("messages.csv", text.encode(encoding)[:-1])
                records = list(collect_mobile_export(path))
                self.assertEqual([r.details["sender"] for r in records if r.artifact_type == "mobile-message"], ["가", "나"])
                source = next(r.details for r in records if r.artifact_type == "mobile-export-source")
                self.assertEqual(source["coverage_status"], "partial")
                self.assertIn("undecodable", source["source_read_errors"][0])
        path = self.write("messages.csv", text + "�")
        source = next(r.details for r in collect_mobile_export(path) if r.artifact_type == "mobile-export-source")
        self.assertNotIn("source_read_errors", source)

    def test_run_counts_partial_sources_even_when_they_yield_rows(self) -> None:
        from rapidtriage.core.artifacts import run_artifact_collection

        self.write("문자.csv", '전화번호,날짜,내용\n01000000001,2026-03-10,앞\n01000000002,2026-03-11,"뒤\n')
        self.write("cut.ab", ab(tar_bytes([("shared/0/note", b"one")]), compressed=True)[:-4])
        result = run_artifact_collection(self.root, kind="mobile-export", use_cache=False)
        summary = result["summary"]
        self.assertEqual((summary["collection_status"], summary["parser_error_count"]), ("unreadable-partial", 2))
        types = [r["artifact_type"] for r in result["artifacts"]]
        self.assertEqual((types.count("mobile-message"), types.count("android-backup-member")), (2, 1))

    def test_broken_first_message_still_identifies_a_damaged_phone_table(self) -> None:
        from rapidtriage.core.artifacts import run_artifact_collection

        self.write("문자.csv", '전화번호,날짜,내용\n01000000001,2026-03-10,"앞\n01000000002,2026-03-11,뒤\n')
        result = run_artifact_collection(self.root, kind="mobile-export", use_cache=False)
        self.assertEqual(result["summary"]["collection_status"], "unreadable-partial")
        messages = [r["details"] for r in result["artifacts"] if r["artifact_type"] == "mobile-message"]
        self.assertEqual([row["message_text"] for row in messages], ["앞", "뒤"])
        self.assertEqual(messages[0]["parser_confidence"], "low")
        self.assertNotIn("csv_recovered_line", messages[1])

    def test_quoted_heading_and_damaged_row_keep_the_table_separator(self) -> None:
        for sep in (",", ";", "\t"):
            with self.subTest(sep=sep):
                text = '"x,;\t"|sender|text\n1|a|"open\n2|b|end\n'.replace("|", sep)
                errors = []
                rows = list(loaders.csv_rows(io.StringIO(text), errors=errors))
                self.assertEqual(rows, [{"x,;\t": "1", "sender": "a", "text": "open"},
                                        {"x,;\t": "2", "sender": "b", "text": "end"}])
                self.assertEqual(len(errors), 1)
                self.assertIn("line 2", errors[0])

    def test_unclosed_csv_quote_does_not_join_different_messages(self) -> None:
        path = self.write("messages.csv", 'sender,text\n가,"하나\n계속"\n나,"둘\n다,셋\n')
        records = list(collect_mobile_export(path))
        messages = [r.details for r in records if r.artifact_type == "mobile-message"]
        self.assertEqual([r["message_text"] for r in messages], ["하나\n계속", "둘", "셋"])
        self.assertEqual([r.get("csv_recovered_line") for r in messages], [None, 4, None])
        source = next(r.details for r in records if r.artifact_type == "mobile-export-source")
        self.assertEqual(source["coverage_status"], "partial")
        self.assertRegex(source["source_read_errors"][0], r"line 4:.*1 additional row")
        self.assertEqual(source["source_hashes"]["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())

    def test_csv_recovery_preserves_a_long_tail_and_strict_multiline_records(self) -> None:
        for broken, merged in (('"그가 "내일" 보낸다"', 0), ('"끝나지 않음', 4970)):
            with self.subTest(broken=broken):
                text = "sender,text\r\n" + "".join(f"{i},{broken if i == 30 else i}\r\n" for i in range(1, 5001))
                errors: list[str] = []
                rows = list(loaders.csv_rows(iter(io.StringIO(text, newline="")), errors=errors))
                self.assertEqual([r["sender"] for r in rows], [str(i) for i in range(1, 5001)])
                self.assertEqual(rows[-1]["text"], "5000")
                self.assertEqual(len(errors), 1)
                self.assertRegex(errors[0], rf"line 31:.* {merged} additional row")
        text = 'sender,text\na,"bad\nb,"real\nmessage"\nc,ok\n'
        rows = loaders.load_rows(self.write("sms.csv", text))
        self.assertEqual(rows[1:], [{"sender": "b", "text": "real\nmessage"}, {"sender": "c", "text": "ok"}])

    def test_broken_call_name_keeps_the_following_call(self) -> None:
        data = '이름,전화번호,날짜,종류\r\n"김"사장,01012345678,2024-05-01,수신\r\n박,01023456789,2024-05-02,발신\r\n'
        records = list(collect_mobile_export(self.write("통화내역.csv", data.encode("cp949"))))
        calls = [r.details for r in records if r.artifact_type == "mobile-call"]
        self.assertEqual([r["phone_number"] for r in calls], ["01012345678", "01023456789"])
        self.assertEqual(calls[0]["parser_confidence"], "low")
        self.assertNotIn("csv_recovered_line", calls[1])
        self.assertNotIn("csv_recovered_line", calls[0]["raw"])
        source = next(r.details for r in records if r.artifact_type == "mobile-export-source")
        self.assertEqual(source["coverage_status"], "partial")
        self.assertIn("line 2", source["source_read_errors"][0])

    def test_a_csv_that_breaks_keeps_the_rows_before_it(self) -> None:
        path = self.write("sms.csv", "sender,text,date\na,hi,1700000000\nb," + "x" * 2_000 + ",1700000000\n")
        previous = csv.field_size_limit(1_000)
        self.addCleanup(csv.field_size_limit, previous)
        rows = list(collect_mobile_export(path))
        self.assertEqual([r.details["message_text"] for r in rows if r.artifact_type == "mobile-message"], ["hi"])
        (source,) = (r.details for r in rows if r.artifact_type == "mobile-export-source")
        self.assertEqual(source["coverage_status"], "partial")
        self.assertEqual(len(source["source_read_errors"]), 1)

    def test_full_telegram_export_has_a_row_per_message(self) -> None:
        """Telegram Desktop "Export Telegram data" (result.json): ``chats.list[]`` and ``left_chats.list[]`` are chats
        with ``name``, ``type``, ``id`` and ``messages``. Message ids start at 1 in every chat."""
        def chat(number: int, *texts: str) -> dict:
            return {"name": f"Chat {number}", "type": "personal_chat", "id": number, "messages": [
                {"id": n, "type": "message", "date": "2023-11-14T22:13:20", "from": "Kim", "text": text, "text_entities": [{"type": "plain", "text": text}]}
                for n, text in enumerate(texts, 1)]}

        payload = {"about": "x", "chats": {"about": "y", "list": [chat(7, "hi", "yo"), chat(8, "안녕")]}, "left_chats": {"list": [chat(9, "bye"), "noise"]}}
        rows = [r.details for r in collect_mobile_export(self.write("result.json", json.dumps(payload))) if r.artifact_type == "mobile-message"]
        self.assertEqual([(r["conversation_id"], r["conversation_title"], r["message_id"], r["message_text"]) for r in rows],
                         [("7", "Chat 7", "1", "hi"), ("7", "Chat 7", "2", "yo"), ("8", "Chat 8", "1", "안녕"), ("9", "Chat 9", "1", "bye")])

    def test_call_rows_from_the_file_name(self) -> None:
        """A call log without a call column is recognised by its file name; the same row in any other file is not a call."""
        body = "number,date,duration\n+8210,1700000000,61\n"
        rows = [r for r in collect_mobile_export(self.write("calls.csv", body)) if r.artifact_type == "mobile-call"]
        self.assertEqual([(r.details["phone_number"], r.details["timestamp"], r.details["duration_seconds"]) for r in rows], [("+8210", INSTANT, "61")])
        self.assertEqual(detect.detect_artifact_type({"number": "1", "date": "2"}, Path("notes.csv")), "")


class AcquisitionRootTests(_Temp):
    def detect(self) -> list[tuple[str, str, str]]:
        files = sorted(p for p in self.root.rglob("*") if p.is_file())
        return [(r.path.relative_to(self.root).as_posix(), r.kind, r.source_tool) for r in roots.detect_mobile_acquisition_roots(self.root, files)]

    def test_report_files_are_identified_by_content(self) -> None:
        self.write("ufed/report.xml", '<?xml version="1.0"?><project xmlns="http://pa.cellebrite.com/report/2.0">')
        self.write("oxy/report.xml", "<report><generator>Oxygen Forensic Detective</generator>")
        self.write("other/report.xml", "<report>quarterly numbers</report>")
        self.write("axiom/Case Information.txt", "Magnet AXIOM Process 8.0")
        self.write("plain/Case Information.txt", "Case 17, opened by a human")
        self.write("side/export-metadata.json", json.dumps({"tool": "unknown", "vendor": "MSAB XRY 10"}))
        self.write("bad/export-metadata.json", '{"tool": "ufed"')
        self.write("db/case.OFBR", "x")
        self.assertEqual(
            self.detect(),
            [
                ("axiom", "magnet-axiom", "axiom"),
                ("db", "oxygen-forensic", "oxygen"),
                ("oxy", "oxygen-forensic-report", "oxygen"),
                ("side", "xry-export-manifest", "xry"),
                ("ufed", "cellebrite-ufed-report", "cellebrite"),
            ],
        )

    def test_android_user_tree_and_ios_folder(self) -> None:
        """Android multi-user: /data/user/<n>/<package>. An iOS backup needs Manifest.db (SQLite) and a companion plist."""
        self.write("dump/data/user/10/com.example.app/databases/a.db", b"x")
        self.write("notes/data/user/readme/com.example.app/x", b"x")
        self.write("ios/Manifest.db", b"SQLite format 3\x00")
        self.write("ios/Info.plist", b"x")
        self.write("fake/Manifest.db", b"not sqlite at all")
        self.write("fake/Info.plist", b"x")
        self.write("alone/Manifest.db", b"SQLite format 3\x00")
        self.write("fake.ab", b"ANDROID something else")
        self.assertEqual(self.detect(), [("dump", "android-data-tree", "android-data"), ("ios", "ios-backup", "ios-backup")])

    def test_deepest_root_owns_the_file_and_hints_stay_relative(self) -> None:
        outer = roots.MobileAcquisitionRoot(self.root, "a", "outer", "x")
        inner = roots.MobileAcquisitionRoot(self.root / "in", "b", "inner", "x")
        single = roots.MobileAcquisitionRoot(self.root / "in" / "x.ab", "c", "single", "x", single_file=True)
        candidates = [inner, single, outer]
        self.assertEqual([roots.root_for_path(self.root / p, candidates).source_tool for p in ("a", "in/a", "in/x.ab")], ["outer", "inner", "single"])
        self.assertIsNone(roots.root_for_path(self.root.parent / "elsewhere", candidates))
        self.assertEqual(inner.relative_hint(self.root / "in" / "sms" / "a.csv").as_posix(), "in/sms/a.csv")
        self.assertEqual(inner.relative_hint(self.root / "other.csv").as_posix(), "other.csv")
        self.assertEqual(single.relative_hint(self.root / "in" / "x.ab").as_posix(), "x.ab")


class IosBackupTests(_Temp):
    def test_file_categories(self) -> None:
        """Manifest.db Files.domain / relativePath: the SMS store, camera roll and account data in HomeDomain."""
        for domain, path, expected in (
            ("HomeDomain", "Library/SMS/sms.db", "message-or-chat-store"),
            ("CameraRollDomain", "Media/DCIM/100APPLE/IMG_0001.HEIC", "media"),
            ("HomeDomain", "Library/Accounts/Accounts3.sqlite", "credential-or-account-candidate"),
            ("HomeDomain", "Library/Preferences/com.example.plist", "other"),
            ("CameraRollDomain", "Media/DCIM/100APPLE/Timeline.MOV", "media"),
            ("AppDomain-com.example.news", "Documents/offline.db", "other"),
            ("AppDomainGroup-group.com.linecorp.line", "Library/Application Support/Messages/Line.sqlite", "message-or-chat-store"),
            ("AppDomain-jp.naver.line", "Documents/a.db", "message-or-chat-store"),
        ):
            with self.subTest(path=path):
                self.assertEqual(ios_backup.build_ios_backup_file_profile(domain, path, "00" * 20, 1)["category"], expected)
                self.assertEqual("message-store-candidate" in helpers.ios_backup_file_risk_flags(domain, path), expected == "message-or-chat-store")

    def test_android_store_family(self) -> None:
        for name, expected in (("com.example.news/databases/timeline.db", "other"), ("jp.naver.line.android/databases/naver_line", "communication")):
            with self.subTest(name=name):
                path = self.write(name, b"x")
                self.assertEqual(build_android_app_data_profile(Path(name), "p", "database")["candidate_store_family"], expected, path)

    def test_encryption_flag_is_in_the_manifest_plist(self) -> None:
        """An iOS backup folder keeps ``IsEncrypted`` in Manifest.plist (libimobiledevice idevicebackup2.c reads it
        there); Info.plist and Status.plist have no such key."""
        manifest = self.write("Manifest.db", b"x")
        self.write("Info.plist", plistlib.dumps({"Device Name": "x"}))
        state = lambda: ios_backup.build_ios_backup_root_profile(manifest, [], {})["encrypted_backup_state"]
        self.assertEqual(state(), "not-indicated")
        for encrypted, expected in ((True, "encrypted-or-unknown"), (False, "not-indicated")):
            with self.subTest(encrypted=encrypted):
                self.write("Manifest.plist", plistlib.dumps({"IsEncrypted": encrypted, "Lockdown": {}}))
                self.assertEqual(state(), expected)

    def test_damaged_xml_plist_does_not_stop_the_collection(self) -> None:
        """plistlib raises expat's own error for cut XML, AttributeError for a bad date and LookupError for an encoding
        it does not know; a value nested thousands of levels deep exhausts the stack when it is shown."""
        whole = plistlib.dumps({"Device Name": "x"})
        document = b'<?xml version="1.0"?><plist version="1.0"><dict><key>a</key>%s</dict></plist>'
        for name, data in {
            "cut": whole[:-30],
            "date": document % b"<date>yesterday</date>",
            "encoding": whole.replace(b"UTF-8", b"KOI-9"),
        }.items():
            with self.subTest(name):
                path = self.write("Info.plist", data)
                self.assertEqual(ios_backup._read_ios_plist(path)[0], {})
                self.assertFalse(collect_ios_plist_metadata(path).details["validation_checks"]["plist_parseable"])
                self.assertEqual(parse_launch_agent_plist(data), {})
                self.assertEqual(emlx_trailer_metadata(data)["trailer_format"], "unparsed")
        deep = whole.replace(b"<string>x</string>", b"<array>" * 5_000 + b"</array>" * 5_000)
        path = self.write("Info.plist", deep)
        self.assertIsInstance(ios_backup._read_ios_plist(path)[0], dict)
        self.assertEqual(collect_ios_plist_metadata(path).artifact_type, "ios-backup-metadata")
        self.assertIn(emlx_trailer_metadata(deep)["trailer_format"], ("unparsed", "apple-property-list"))

    def test_plist_metadata_in_both_encodings_and_damaged(self) -> None:
        """Info.plist keys written by iTunes / Finder; Status.plist holds the snapshot state. A binary plist cut
        inside its trailer (32 bytes at the end) has no usable object table."""
        info = {"Device Name": "시험 폰", "Product Version": "17.1", "Last Backup Date": dt.datetime(2023, 11, 14, 22, 13, 20), "Applications": {}}
        for fmt in (plistlib.FMT_BINARY, plistlib.FMT_XML):
            metadata = ios_backup._read_ios_plist(self.write("Info.plist", plistlib.dumps(info, fmt=fmt)))[0]
            self.assertEqual((metadata["device_name"], metadata["product_version"], metadata["last_backup_date"]), ("시험 폰", "17.1", "2023-11-14T22:13:20+00:00"))
            self.assertEqual(metadata["available_key_count"], 4)
        cut = self.write("Info.plist", plistlib.dumps(info, fmt=plistlib.FMT_BINARY)[:-20])
        self.assertEqual(ios_backup._read_ios_plist(cut)[0], {})
        self.assertFalse(collect_ios_plist_metadata(cut).details["validation_checks"]["plist_parseable"])
        self.assertEqual(ios_backup._read_ios_plist(self.root / "Status.plist")[0], {})

    def test_root_profile_names_what_is_missing(self) -> None:
        manifest = self.write("Manifest.db", b"x")
        self.write("Status.plist", plistlib.dumps({"IsFullBackup": False, "SnapshotState": "finished"}))
        rows = [{"domain": "HomeDomain", "relativePath": "Library/SMS/sms.db"}, {"domain": "HomeDomain", "relativePath": "a"}, {"domain": "CameraRollDomain", "relativePath": "Media/DCIM/a.JPG"}]
        profile = ios_backup.build_ios_backup_root_profile(manifest, rows, {"opened_readonly": True, "files_table_present": True})
        self.assertEqual((profile["missing_required_files"], profile["validation_status"]), (["Info.plist"], "review-required"))
        self.assertEqual((profile["is_full_backup"], profile["snapshot_state"]), (False, "finished"))
        self.assertEqual(profile["top_domains"], [{"domain": "HomeDomain", "file_count": 2}, {"domain": "CameraRollDomain", "file_count": 1}])
        self.assertEqual(profile["category_counts"], {"media": 1, "message-or-chat-store": 1, "other": 1})
        self.assertEqual(ios_backup.build_ios_backup_scope_profile(rows, {})["top_domains"], profile["top_domains"])


class AdbBackupTests(_Temp):
    def test_header_fields_and_payload_position(self) -> None:
        encrypted = b"ANDROID BACKUP\n5\n1\nAES-256\nAA\nBB\n10000\nCC\nDD\n"
        handle = io.BytesIO(encrypted + b"payload")
        header = adb_backup.read_header(handle)
        self.assertEqual((header["backup_version"], header["compressed"], header["encryption"], header["pbkdf2_rounds"]), (5, True, "AES-256", 10000))
        self.assertEqual((header["payload_offset"], handle.read()), (len(encrypted), b"payload"))
        self.assertNotIn("AA", json.dumps(header))
        plain = io.BytesIO(b"ANDROID BACKUP\n3\n0\nnone\n\n\n\nbinary")
        self.assertEqual((adb_backup.read_header(plain)["compressed"], plain.read()), (False, b"\n\n\nbinary"))
        for damaged in (b"ANDROID BACKUP", b"ANDROID BACKUP\nx\n1\nnone\n", b"ANDROID BACKUP\n5\n1\n", b"ANDROID BACKUP\n5\n1\nAES-256\nAA\nBB\n", b"android backup\n5\n1\nnone\n"):
            with self.subTest(damaged=damaged), self.assertRaises(adb_backup.AdbBackupError):
                adb_backup.read_header(io.BytesIO(damaged))

    def test_member_names(self) -> None:
        """AOSP FullBackup: apps/<package>/<domain token>/<path> and shared/<volume>/<path>."""
        for name, expected in (
            ("apps/com.example/db/sub/a.db", ("com.example", "db", "sub/a.db")),
            ("apps/com.example/_manifest", ("com.example", "_manifest", "")),
            ("shared/0/DCIM/a.jpg", ("", "shared", "0/DCIM/a.jpg")),
            ("apps/com.example", ("", "", "apps/com.example")),
        ):
            with self.subTest(name=name):
                self.assertEqual(adb_backup.member_parts(name), expected)

    def test_member_times(self) -> None:
        self.assertEqual(adb_backup.member_mtime(1_700_000_000), "2023-11-14T22:13:20Z")
        for value in (0, -5, 1e300, float("nan"), "x"):
            with self.subTest(value=value):
                self.assertIsNone(adb_backup.member_mtime(value))

    def test_stream_cut_inside_a_member_keeps_the_members_before_it(self) -> None:
        """POSIX tar: 512-byte header, data padded to 512. The second member's data is cut, so the backup is
        partial and the first member is still reported with its whole hash."""
        payload = tar_bytes([("apps/com.example.a/f/one.txt", b"abc"), ("apps/com.example.b/f/two.txt", b"x" * 2000)])
        for compressed in (False, True):
            with self.subTest(compressed=compressed):
                path = self.write("cut.ab", ab(payload[: 1024 + 512 + 700], compressed=compressed))
                summary, *members = adb_backup.collect_adb_backup(path)
                self.assertEqual((summary.details["status"], summary.details["member_count"]), ("partial", 1))
                self.assertEqual([(m.details["package"], m.details["sha256"]) for m in members],
                                 [("com.example.a", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")])

    def test_tar_end_does_not_prove_that_the_compressed_backup_is_complete(self) -> None:
        payload = tar_bytes([("apps/com.example.a/f/1", b"one"), ("shared/0/2", b"two")])
        for padding in (0, 200_000):
            with self.subTest(padding=padding):
                data = ab(payload + bytes(padding), compressed=True)
                summary, *members = adb_backup.collect_adb_backup(self.write("cut.ab", data[:-4]))
                self.assertEqual((summary.details["status"], len(members)), ("partial", 2))
                self.assertIn("zlib", summary.details["status_reason"])
                whole = next(adb_backup.collect_adb_backup(self.write("whole.ab", data)))
                self.assertEqual(whole.details["status"], "completed")

    def test_backup_without_its_end_marker_is_partial(self) -> None:
        """AOSP PerformAdbBackupTask.finalizeBackup writes two zero blocks ("Standard 'tar' EOF sequence") last. A
        stream that ends at a member border, inside a header or in damaged bytes lost everything behind it."""
        payload = tar_bytes([("apps/com.example.a/f/1", b"hello"), ("apps/com.example.b/f/2", b"hello")])
        for name, data, status, count in (
            ("whole", payload, "completed", 2),
            ("one zero block", payload[: 2048 + 512], "completed", 2),
            ("zero before later member", payload[:1024] + bytes(512) + payload[1024:], "partial", 1),
            ("two zeros before later member", payload[:1024] + bytes(1024) + payload[1024:], "partial", 1),
            ("long padding before later member", payload[:1024] + bytes(200 * 1024) + payload[1024:], "partial", 1),
            ("member border", payload[:1024], "partial", 1),
            ("inside a header", payload[: 1024 + 100], "partial", 1),
            ("damaged header", payload[:1024] + b"\xff" * 512 + payload[1536:], "partial", 1),
        ):
            for compressed in (False, True):
                with self.subTest(name, compressed=compressed):
                    summary, *members = adb_backup.collect_adb_backup(self.write("a.ab", ab(data, compressed=compressed)))
                    self.assertEqual((summary.details["status"], summary.details["coverage_status"], len(members)),
                                     (status, "parsed" if status == "completed" else status, count))
                    self.assertEqual(bool(summary.details["status_reason"]), status == "partial")


if __name__ == "__main__":
    unittest.main()
