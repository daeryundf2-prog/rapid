"""Desktop messenger values: V8 scalars, chat times, direction, gzip bodies and Zoom folders, whole and damaged.

Sources: v8/src/objects/value-serializer.cc (tags ``"`` one-byte, ``c`` two-byte, ``S`` UTF-8, ``I`` zigzag int32,
``U`` uint32, ``N`` double, ``D`` date in ms, ``o``/``{`` object, ``A``/``$`` dense and ``a``/``@`` sparse array,
varint = 7 bits per byte, low first), RFC 1952 (gzip members), Chromium local_storage_impl.cc (0x00 + UTF-16LE,
0x01 + Latin-1) and the message formats of the apps named in each test.
1700000000 s is 2023-11-14T22:13:20Z.
"""

from __future__ import annotations

import datetime as dt
import gzip
import json
import os
import re
import struct
import tempfile
import unittest
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from rapidtriage.artifacts.mobile import helpers
from rapidtriage.artifacts.windows.messenger import carving, classify, files, zoom
from rapidtriage.artifacts.windows.messenger.app_run import AppRun
from rapidtriage.artifacts.windows.messenger.apps import APPS, MessengerLimits
from rapidtriage.artifacts.windows.messenger.carved_stores import read_cache_store
from rapidtriage.artifacts.windows.messenger.file_stores import (
    read_encrypted_store,
    read_zoom_chat_logs,
)
from tests import messenger_fixtures as fx

INSTANT = "2023-11-14T22:13:20+00:00"
MISSING = carving._MISSING


class V8ScalarTests(unittest.TestCase):
    def test_scalars_and_the_position_behind_them(self) -> None:
        for raw, expected in (
            (b'"\x02\xe9a', "éa"),
            (b"\x00\x00c\x04" + "가a".encode("utf-16-le"), "가a"),
            (b"S\x03\xea\xb0\x80", "가"),
            (b"U\xff\xff\xff\xff\x0f", 0xFFFFFFFF),
            (b"I\xff\xff\xff\xff\x0f", -(2**31)),
            (b"I\xac\x02", 150),
            (b"D" + struct.pack("<d", 1_700_000_000_000.0), 1_700_000_000_000.0),
            (b"T", True),
            (b"F", False),
        ):
            with self.subTest(raw=raw):
                value, end = carving.decode_v8_value(raw + b"next", 0)
                self.assertEqual((value, type(value), end), (expected, type(expected), len(raw)))
        long = "x" * 300  # WHY: V8 format: length 300 = varint AC 02
        self.assertEqual(carving.decode_v8_value(b'"\xac\x02' + long.encode(), 0), (long, 303))

    def test_impossible_values_are_missing(self) -> None:
        for name, raw in {
            "two-byte string of odd size": b"c\x03abc",
            "string longer than the data": b'"\x10abc',
            "length never ends": b'"\xff\xff',
            "length over 35 bits": b'"' + b"\xff" * 8,
            "int over 35 bits": b"I" + b"\xff" * 8,
            "int without its value": b"I",
            "int that never ends": b"I\x80",
            "uint that never ends": b"U\xff\xff",
            "cut double": b"N" + bytes(7),
            "NaN": b"N" + struct.pack("<d", float("nan")),
            "bad UTF-8": b"S\x02\xff\xff",
            "control bytes, not text": b'"\x08' + bytes(range(1, 9)),
            "host object": b"\\x",
            "nothing": b"",
            "only padding": bytes(3),
        }.items():
            with self.subTest(name):
                self.assertIs(carving.decode_v8_value(raw, 0)[0], MISSING)

    def test_unknown_keys_and_containers_do_not_split_a_message(self) -> None:
        """All tags with their own operands stand between two known keys; a wrong operand count would end the
        group and give the text and its sender to two different rows."""
        between = b'"\x05other' + b"A\x03" + b"I\x02-_" + b"$\x00\x03"
        between += b'"\x06sparse' + b"a\x90\x03" + b"N" + struct.pack("<d", 1.0) + b"@\x01\x90\x03"
        between += b'"\x03ref' + b"^\x01" + b'"\x04when' + b"D" + struct.pack("<d", 5.0) + b'"\x04null0' + b'"\x04utf8' + b"S\x03\xea\xb0\x80"
        blob = b"\xff\x0fo" + b'"\x04text"\x05hello' + between + b'"\x06author"\x03Kim' + b"{\x07"
        self.assertEqual(carving._v8_gap_marks(between, 0, len(between)), [])
        groups = carving.v8_key_objects(blob + b"o" + b'"\x04text"\x05other' + b"{\x01")
        self.assertEqual([group for _position, group in groups], [{"text": "hello", "author": "Kim"}, {"text": "other"}])

    def test_gap_scanner_marks_only_whole_tokens(self) -> None:
        marks = carving._v8_gap_marks
        self.assertEqual(marks(b"o{\x01o", 0, 4), [1, -1, 1])
        for name, gap in {"map": b";", "cut string": b'"\x09ab', "cut double": b"N" + bytes(3), "operand missing": b"{", "endless varint": b"I" + b"\xff" * 12}.items():
            with self.subTest(name):
                self.assertIsNone(marks(gap, 0, len(gap)))

    def test_json_inside_json_is_opened_once(self) -> None:
        inner = {"text": "deep", "ts": "1"}
        value = {"payload": json.dumps({"events": [inner]}), "broken": "{not json", "list": [[{"n": 1}]]}
        found = list(carving.walk_dicts(value))
        self.assertIn(inner, found)
        self.assertIn({"n": 1}, found)
        self.assertEqual(len(found), 4)
        self.assertEqual(len(list(carving.walk_dicts([{"a": n} for n in range(50)], max_nodes=11))), 10)

    def test_local_storage_text(self) -> None:
        self.assertEqual(carving.localstorage_text(b"\x00" + "값x".encode("utf-16-le")), "값x")
        self.assertEqual(carving.localstorage_text(b"\x01caf\xe9"), "café")
        self.assertEqual(carving.localstorage_text(b"plain"), "plain")
        # WHY: a lone high surrogate is no UTF-16: the bytes are shown, nothing is raised or replaced.
        self.assertEqual(carving.localstorage_text(b"\x00\x00\xd8"), "\x00\x00\xd8")


class ChatTimeTests(unittest.TestCase):
    def test_units_and_offsets(self) -> None:
        for raw, expected in (
            (1_700_000_000, INSTANT), (1_700_000_000_000, INSTANT), (1_700_000_000_000_000, INSTANT), ("1700000000000", INSTANT), (1_700_000_000.0, INSTANT),
            ("2023-11-14T22:13:20.1234567Z", "2023-11-14T22:13:20.123456+00:00"),
            ("2023-11-15 07:13:20+09:00", INSTANT),
        ):
            with self.subTest(raw=raw):
                self.assertEqual(classify.parse_chat_time(raw), (expected, str(raw)))

    def test_iso_forms_that_python_3_10_does_not_read(self) -> None:
        """Python 3.10 ``datetime.fromisoformat`` reads only what ``isoformat`` writes: 3 or 6 fraction digits and a
        ``+HH:MM`` offset. The stub enforces that rule on every Python."""
        class Python310(dt.datetime):
            @classmethod
            def fromisoformat(cls, text: str) -> dt.datetime:
                if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{3}(\d{3})?)?([+-]\d\d:\d\d)?", text):
                    raise ValueError(text)
                return dt.datetime.fromisoformat(text)

        for raw, expected in (
            ("2023-11-14T22:13:20.5Z", "2023-11-14T22:13:20.500000+00:00"),
            ("2023-11-14T22:13:20.12Z", "2023-11-14T22:13:20.120000+00:00"),
            ("2023-11-14T22:13:20.1234567Z", "2023-11-14T22:13:20.123456+00:00"),
            ("2023-11-15T07:13:20+0900", INSTANT),
            ("2023-11-14T13:13:20.000-09", INSTANT),
            ("2023-11-14T22:13:20Z", INSTANT),
        ):
            with self.subTest(raw=raw), patch.object(classify, "dt", SimpleNamespace(datetime=Python310, timezone=dt.timezone)):
                self.assertEqual(classify.parse_chat_time(raw), (expected, raw))
            with self.subTest(mobile=raw), patch.object(helpers, "dt", SimpleNamespace(datetime=Python310, timezone=dt.timezone)):
                parsed = dt.datetime.fromisoformat(helpers.normalize_timestamp(raw))
                self.assertEqual(parsed.astimezone(dt.timezone.utc).isoformat(), expected)

    def test_other_numbers_are_not_times(self) -> None:
        """A FILETIME, a value in ns, a year before the apps existed, a flag and a plain number keep only the raw text."""
        for raw in (133_444_736_000_000_000, 1_700_000_000_000_000_000, 900_000_000, "1999-12-31T00:00:00Z", "2100-01-01T00:00:00Z", "soon", "2023-11-14"):
            with self.subTest(raw=raw):
                self.assertEqual(classify.parse_chat_time(raw), ("", str(raw)))
        self.assertEqual(classify.parse_chat_time(True), ("", ""))
        self.assertEqual(classify.parse_chat_time(None), ("", ""))


class ClassificationTests(unittest.TestCase):
    def one(self, record: dict, **options: object) -> dict:
        (candidate,) = classify.classify_object(record, max_text_chars=200, **options)
        return {"kind": candidate.artifact_type, **candidate.fields}

    def test_oversized_epoch_does_not_cost_the_message(self) -> None:
        huge = 10**400
        self.assertEqual(classify.parse_chat_time(huge), ("", str(huge)))
        row = self.one({"body": "kept", "author": "sender", "ts": huge})
        self.assertEqual((row["message_text"], row["timestamp"]), ("kept", ""))

    def test_direction_from_flag_id_or_owner(self) -> None:
        """WhatsApp Web ids are ``<fromMe>_<chat jid>_<id>``; otherwise a flag or the account owner decides."""
        base = {"body": "hi", "t": 1_700_000_000}
        for extra, owner, expected in (
            ({"isFromMe": "true", "from": "x"}, "", "outgoing"),
            ({"outgoing": 0, "from": "x"}, "", "incoming"),
            ({"is_sent": "received", "from": "x"}, "", "incoming"),
            ({"id": "true_821000000000@c.us_ABC"}, "", "outgoing"),
            ({"id": "false_1-2@g.us_ABC"}, "", "incoming"),
            ({"fromMe": "maybe", "author": "Me.Self"}, "me.self", "outgoing"),
            ({"author": "partner"}, "me.self", "incoming"),
            ({"author": "partner"}, "", "unknown"),
        ):
            with self.subTest(extra=extra):
                row = self.one({**base, **extra}, owner=owner)
                self.assertEqual((row["direction"], row["timestamp"]), (expected, INSTANT))
        self.assertEqual(self.one({**base, "id": "false_1-2@g.us_ABC"})["conversation_id"], "1-2@g.us")
        self.assertEqual(self.one({**base, "author": "partner"}, owner="me")["recipient"], "me")

    def test_deleted_message_keeps_its_row(self) -> None:
        """Teams sets ``deletetime`` (ms) and empties the body; an empty body without it is no message."""
        row = self.one({"content": "", "deletetime": 1_700_000_000_000, "from": "Kim", "composetime": "2023-11-14T22:13:20Z"})
        self.assertEqual((row["kind"], row["deleted_state"], row["sender"], row["message_text"]), ("chat-message", "deleted-in-app", "Kim", ""))
        self.assertEqual(classify.classify_object({"content": "", "deletetime": 0, "from": "Kim"}, max_text_chars=10), [])

    def test_files_inside_the_message_properties(self) -> None:
        """Teams keeps ``properties.files`` as a JSON string inside a JSON string."""
        files_json = json.dumps([{"fileName": "계약.pdf", "size": "2048", "objectUrl": "https://files.example/1"}, {"fileName": "x.bin", "size": "many", "objectUrl": "javascript:x"}, "junk"])
        rows = classify.classify_object(
            {"content": "see <b>file</b> &amp; reply", "from": {"displayName": "Kim"}, "conversationId": "c1", "properties": json.dumps({"files": files_json})}, max_text_chars=100
        )
        message, first, second = rows
        self.assertEqual((message.fields["message_text"], message.fields["sender"], message.fields["attachment_name"], message.fields["attachment_count"]), ("see file & reply", "Kim", "계약.pdf", 2))
        self.assertEqual((first.fields["file_name"], first.fields["file_size"], first.fields["url"], first.fields["conversation_id"]), ("계약.pdf", 2048, "https://files.example/1", "c1"))
        self.assertEqual((second.fields["file_name"], second.fields["file_size"], second.fields["url"]), ("x.bin", None, ""))

    def test_a_named_link_is_not_a_file(self) -> None:
        self.assertEqual(classify.classify_object({"name": "general", "url": "https://a.example/"}, max_text_chars=10), [])
        row = self.one({"localpath": "C:\\Users\\kim\\보고.hwp", "bytes": 5})
        self.assertEqual((row["kind"], row["file_name"], row["file_path"]), ("chat-attachment", "보고.hwp", "C:\\Users\\kim\\보고.hwp"))


class GzipTests(unittest.TestCase):
    def test_members_garbage_and_limits(self) -> None:
        """RFC 1952 2.2: a file is a series of members; ``consumed`` must point behind the last whole one so the
        next body in the same block file is found."""
        one, two = gzip.compress(b"first", mtime=0), gzip.compress(b"second", mtime=0)
        inflate = lambda data, cap=100: files._inflate_gzip(memoryview(data), cap)
        self.assertEqual(inflate(one + two + b"\x00tail"), (b"firstsecond", len(one + two), False))
        self.assertEqual(inflate(one + b"\x1f\x8b\x08" + b"\xff" * 20)[0], b"first")
        body, _consumed, truncated = inflate(one[:-9])
        self.assertTrue(b"first".startswith(body) and truncated)
        self.assertEqual(inflate(gzip.compress(b"a" * 1000), 10)[::2], (b"a" * 10, True))
        self.assertEqual(inflate(one + two, 5)[::2], (b"first", True))
        self.assertEqual(inflate(one + two, 7)[::2], (b"firstse", True))
        with self.assertRaises(zlib.error):
            inflate(b"\x1f\x8b\x08" + b"\xff" * 20)


class _Store(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def run_for(self, app_id: str, **limits: int) -> AppRun:
        spec = next(item for item in APPS if item.app_id == app_id)
        return AppRun(spec=spec, user="kim", root=self.root, limits=MessengerLimits(**limits))


class StoreTests(_Store):
    def test_bodies_behind_a_false_gzip_magic(self) -> None:
        """The three magic bytes also occur by chance in a block file; the real body after them must be read."""
        message = json.dumps([{"id": "9", "content": "본문", "timestamp": "2023-11-14T22:13:20.000000+00:00", "author": {"username": "kim"}, "channel_id": "77"}]).encode()
        prefix = b"\x00" * 10 + b"\x1f\x8b\x08\xff\xff\xff\xff" + b"\x00" * 9
        fx.write(self.root / "Cache" / "data_2", prefix + gzip.compress(message, mtime=0) + b"\x00" * 50)
        run = self.run_for("discord")
        read_cache_store(run, self.root / "Cache")
        (row,) = run.rows
        details = row.details
        self.assertEqual((details["message_text"], details["sender"], details["conversation_id"], details["timestamp"]), ("본문", "kim", "77", INSTANT))
        self.assertEqual((details["source_offset"], details["cache_body"], run.parse_errors), (len(prefix), "gzip", 0))

    def test_inflated_bytes_count_against_the_budget(self) -> None:
        body = gzip.compress(b'{"content":"x","author":"y"}' + b" " * 500, mtime=0)
        fx.write(self.root / "Cache" / "f_000001", body * 3)
        fx.write(self.root / "Cache" / "f_000002", body)
        run = self.run_for("discord", max_app_bytes=len(body) * 3 + 100)
        read_cache_store(run, self.root / "Cache")
        self.assertIn("app-byte-cap", run.capped)
        self.assertLessEqual(run.bytes_read, len(body) * 3 + 100)

    def test_encrypted_and_empty_databases(self) -> None:
        """SQLCipher files have no SQLite magic (the first 16 bytes are the salt); an empty file is neither."""
        run = self.run_for("wechat")
        read_encrypted_store(run, fx.write(self.root / "a.db", fx.pseudo_random(64)))
        read_encrypted_store(run, fx.write(self.root / "b.db", b""))
        read_encrypted_store(run, fx.write(self.root / "c.db", b"SQLite format 3\x00" + bytes(84)))
        self.assertEqual([(s["encryption_state"], s["bytes"]) for s in run.stores], [("encrypted-sqlcipher", 64), ("empty", 0), ("plaintext-sqlite", 100)])

    def test_newest_version_is_first_by_number(self) -> None:
        for name in ("app-4.9.0", "app-4.10.1", "app-4.10.0-beta", "current"):
            (self.root / "AppData/Local/slack" / name).mkdir(parents=True)
        fx.write(self.root / "AppData/Local/slack/app-9.9.9", b"a file")
        self.assertEqual(files._app_versions(self.root, self.run_for("slack").spec), ["4.10.1", "4.9.0"])

    def test_key_file_is_described_and_its_absence_stated(self) -> None:
        path = fx.write(self.root / "config.json", b'{"key":"secret-key-material"}')
        os.utime(path, (1_700_000_000, 1_700_000_000))
        present, absent = files._key_file_presence(self.root, ("config.json", "gone.json"))
        self.assertEqual((present["bytes"], present["modified"], present["content_read"]), (29, INSTANT, False))
        self.assertEqual(absent, {"name": "gone.json", "present": False})
        self.assertNotIn("secret", json.dumps(present))


class ZoomTests(_Store):
    def test_folder_name(self) -> None:
        for name, expected in (
            ("2023-11-14 22.13.20 회의", (dt.date(2023, 11, 14), 80_000)),
            ("2023-11-14", (dt.date(2023, 11, 14), None)),
            ("2023-02-30 10.00.00 x", (None, None)),
            ("weekly", (None, None)),
        ):
            with self.subTest(name=name):
                self.assertEqual(zoom._zoom_folder_start(name), expected)

    def rows(self, folder: str, text: str) -> list[tuple[str, str, str]]:
        fx.write(self.root / folder / "meeting_saved_chat.txt", text)
        run = self.run_for("zoom")
        read_zoom_chat_logs(run, self.root / folder)
        return [(r.details["local_timestamp"], r.details["timestamp"], r.details["message_text"]) for r in run.rows]

    def test_wall_clock_is_never_an_instant(self) -> None:
        """The saved chat has the local time of day only; the date comes from the folder, and midnight after a
        late start belongs to the next day, also when the first message is already past it."""
        text = "0:05:00 From Kim to Everyone:\n\tafter midnight\n9:00:00 From Kim : morning\n"
        self.assertEqual(self.rows("2023-11-14 23.50.00 Late", text), [("2023-11-15T00:05:00", "", "after midnight"), ("2023-11-15T09:00:00", "", "morning")])
        self.assertEqual(self.rows("no date", text)[0], ("00:05:00", "", "after midnight"))

    def test_message_cap(self) -> None:
        text = "".join(f"10:00:{n:02d} From A : m{n}\n" for n in range(5))
        self.assertEqual([m["text"] for m in zoom.parse_zoom_chat_log(text, max_messages=3)], ["m0", "m1", "m2"])


if __name__ == "__main__":
    unittest.main()
