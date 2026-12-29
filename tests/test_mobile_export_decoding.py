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
            ("a.csv", "sender,text\nKim,hi\nLee," + "x" * 2_000 + "\n" + "Kim,later\n" * 200_000, 1),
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

    def test_telegram_pin_keeps_its_own_number(self) -> None:
        """Telegram Desktop (export_output_json.cpp): a service message writes the message it acts on as ``message_id``
        (pushReplyToMsgId); its own number is ``id``."""
        chat = {"name": "Bob", "type": "personal_chat", "id": 1, "messages": [
            {"id": 6, "type": "message", "date": "2024-01-01T10:01:00", "from": "Bob", "text": "the plan"},
            {"id": 7, "type": "service", "date": "2024-01-01T10:02:00", "actor": "Bob", "action": "pin_message", "message_id": 6, "text": ""},
            {"id": 8, "type": "service", "date": "2024-01-01T10:03:00", "actor": "Bob", "action": "create_group", "text": ""},
        ]}
        rows = [r.details for r in collect_mobile_export(self.write("result.json", json.dumps(chat))) if r.artifact_type == "mobile-message"]
        self.assertEqual([(r["message_id"], r["reply_to_message_id"]) for r in rows], [("6", ""), ("7", "6"), ("8", "")])

    def test_csv_quoting_bom_and_blank_rows(self) -> None:
        """RFC 4180: quoted fields may hold commas, quotes and line breaks. Excel writes a UTF-8 BOM first."""
        path = self.write("sms.csv", "\ufeffsender,text\r\na,\"one, \"\"two\"\"\r\nthree\"\r\n ,\r\nb,last\r\n")
        self.assertEqual(loaders.load_rows(path), [{"sender": "a", "text": 'one, "two"\r\nthree'}, {"sender": "b", "text": "last"}])

    def test_export_saved_in_cp949_or_utf16_keeps_its_text(self) -> None:
        """Excel writes "CSV" in the ANSI code page (cp949 in Korea) and "Unicode text" in UTF-16 with a byte order mark;
        undecodable bytes are U+FFFD only when the file does not decode in full, and the source row says so."""
        head = "Timestamp,Sender,Recipient,Message\r\n"
        line = "2024-01-01 10:00:00+09:00,+821011112222,+821033334444,{}\r\n"
        body = head + line.format("세시에 보자")
        latin = head + line.format("Café à demain") + line.format("Très bien")
        damaged_cp949 = body.encode("cp949").replace("세".encode("cp949"), b"\xff")
        for label, data, encoding, messages, read_errors in (
            ("cp949", body.encode("cp949"), "cp949", ["세시에 보자"], 0),
            ("utf-16", body.encode("utf-16"), "utf-16", ["세시에 보자"], 0),
            ("damaged utf-8", body.encode().replace("세".encode(), b"\xff\xfe\x80"), "utf-8", ["\ufffd\ufffd\ufffd시에 보자"], 1),
            # WHY: the UTF-8 bytes C3 A9 are a cp949 character too: one damaged byte must not turn every message into cp949.
            ("damaged latin utf-8", latin.encode().replace("é".encode(), b"\xc3A", 1), "utf-8", ["Caf\ufffdA à demain", "Très bien"], 1),
            ("none fits", damaged_cp949, "", [damaged_cp949.decode("utf-8", "replace").split(",")[-1].rstrip()], 1),
            # WHY: a UTF-16 file one byte short is still UTF-16; read as UTF-8 it split each message into several rows.
            ("utf-16 one byte short", latin.encode("utf-16")[:-1], "utf-16", ["Café à demain", "Très bien"], 1),
        ):
            with self.subTest(label):
                path = self.write("sms/messages.csv", data)
                rows = list(collect_mobile_export(path))
                (source,) = (r.details for r in rows if r.artifact_type == "mobile-export-source")
                self.assertEqual([r.details["message_text"] for r in rows if r.artifact_type == "mobile-message"], messages)
                self.assertEqual((source["source_encoding"], len(source.get("source_read_errors", []))), (encoding, read_errors))
                self.assertEqual(source["coverage_status"], "partial" if read_errors else "vendor-export-import")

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

    def test_full_telegram_export_owner_is_the_account_and_contacts_have_names(self) -> None:
        """Telegram Desktop "Export Telegram data": ``personal_information`` is the exporting account; ``contacts.list[]``
        writes names as ``first_name`` / ``last_name``."""
        payload = {
            "personal_information": {"user_id": 1, "first_name": "Kim", "last_name": "", "phone_number": "+82 10 9999 0000"},
            "contacts": {"list": [{"user_id": 2, "first_name": "Lee", "last_name": "Park", "phone_number": "+82 10 3333 4444", "date": "2023-05-01T09:00:00"}]},
            "chats": {"list": []},
        }
        rows = list(collect_mobile_export(self.write("result.json", json.dumps(payload))))
        self.assertEqual([(r.details["contact_name"], r.details["phone_number"]) for r in rows if r.artifact_type == "mobile-contact"],
                         [("Lee Park", "+82 10 3333 4444")])
        self.assertEqual([(r.details["account_identifier"], r.details["account_name"], r.details["phone_number"]) for r in rows if r.artifact_type == "mobile-account"],
                         [("1", "Kim", "+82 10 9999 0000")])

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
                metadata, problem = ios_backup._read_ios_plist(path)
                self.assertEqual(metadata, {})
                self.assertTrue(problem)
                self.assertFalse(collect_ios_plist_metadata(path).details["validation_checks"]["plist_parseable"])
                details, error = parse_launch_agent_plist(data)
                self.assertEqual(details, {})
                self.assertTrue(error)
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
            metadata, problem = ios_backup._read_ios_plist(self.write("Info.plist", plistlib.dumps(info, fmt=fmt)))
            self.assertEqual(problem, "")
            self.assertEqual((metadata["device_name"], metadata["product_version"], metadata["last_backup_date"]), ("시험 폰", "17.1", "2023-11-14T22:13:20+00:00"))
            self.assertEqual(metadata["available_key_count"], 4)
        cut = self.write("Info.plist", plistlib.dumps(info, fmt=plistlib.FMT_BINARY)[:-20])
        for path in (cut, self.root / "Status.plist"):
            metadata, problem = ios_backup._read_ios_plist(path)
            self.assertEqual(metadata, {})
            self.assertTrue(problem)
        self.assertFalse(collect_ios_plist_metadata(cut).details["validation_checks"]["plist_parseable"])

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

    def test_source_manifest_seals_the_scope_risk_counts(self) -> None:
        rows = [{"domain": "HomeDomain", "relativePath": "Library/SMS/sms.db"}, {"domain": "CameraRollDomain", "relativePath": "Media/DCIM/a.JPG"}]
        scope = ios_backup.build_ios_backup_scope_profile(rows, {})
        manifest = ios_backup.build_ios_backup_parser_manifest(
            artifact_type="ios-backup-source",
            source_tool="itunes-backup",
            source_format="manifest-db",
            source_index=0,
            source_hashes={"sha256": "0" * 64},
            source_path=self.write("Manifest.db", b"x"),
            details={"ios_backup_scope_profile": scope, "row_count": len(rows)},
        )
        self.assertEqual(scope["risk_counts"]["ios-backup-file"], 2)
        self.assertEqual(manifest["backup_scope"]["risk_flag_counts"], scope["risk_counts"])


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

    def test_backup_without_its_end_marker_is_partial(self) -> None:
        """AOSP PerformAdbBackupTask.finalizeBackup writes two zero blocks ("Standard 'tar' EOF sequence") last. A
        stream that ends at a member border, inside a header or in damaged bytes lost everything behind it."""
        payload = tar_bytes([("apps/com.example.a/f/1", b"hello"), ("apps/com.example.b/f/2", b"hello")])
        for name, data, status, count in (
            ("whole", payload, "completed", 2),
            ("one zero block", payload[: 2048 + 512], "partial", 2),
            ("one zero block before another member", payload[:1024] + bytes(512) + payload[1024:], "partial", 1),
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
                    if name.startswith("one zero block"):
                        self.assertEqual(summary.details["status_reason"], "tar-second-end-block-missing")


if __name__ == "__main__":
    unittest.main()
