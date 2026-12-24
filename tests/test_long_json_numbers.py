"""The JSON format does not limit the length of a number: one that Python cannot convert costs no row."""

from __future__ import annotations

import io
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts import clear_collect_cache
from rapidtriage.artifacts._export_rows import ExportRows
from rapidtriage.artifacts.email.sources import split_emlx
from rapidtriage.artifacts.kakaotalk_messages import message_attachments
from rapidtriage.artifacts.memory import volatility
from rapidtriage.artifacts.mobile.helpers import split_participants
from rapidtriage.artifacts.windows.eventlog import exports
from rapidtriage.artifacts.windows.messenger.carving import json_fragments
from rapidtriage.core.evidence_json import evidence_json, evidence_json_value
from rapidtriage.core.kakaotalk import parse_kakaotalk_last_chatlog_json
from tests.test_damaged_evidence_rows import DamagedEvidenceTest, write

LONG = "7" * 5_000


class LongNumberTests(DamagedEvidenceTest):
    def test_only_the_long_number_becomes_text(self) -> None:
        text = f'{{"a": [1, -{LONG}, 2.5, 1e3, null, "{LONG}"], "b": {LONG}}}'
        expected = {"a": [1, f"-{LONG}", 2.5, 1000.0, None, LONG], "b": LONG}
        self.assertEqual(evidence_json(text), expected)
        self.assertEqual(evidence_json(text.encode()), expected)
        self.assertEqual(evidence_json_value(f"..{text}]", 2), (expected, len(text) + 2))
        for damaged in (text[:-1], f"[{LONG}"):
            with self.assertRaises(json.JSONDecodeError):
                evidence_json(damaged)

    def test_a_document_with_one_keeps_its_rows(self) -> None:
        rows = [{"PID": 4}, {"PID": LONG}, {"PID": 8}]
        text = f'[{{"PID": 4}}, {{"PID": {LONG}}}, {{"PID": 8}}]'
        export = ExportRows(io.BytesIO(text.encode()), ".json")
        self.assertEqual((list(export), export.error), (rows, ""))
        problems: list[str] = []
        self.assertEqual(volatility.load_rows(Path("pslist.json"), io.BytesIO(text.encode()), problems), rows)
        self.assertEqual(problems, [])

    def test_event_log_exports(self) -> None:
        events = [f'{{"EventID": {number}, "Computer": "PC", "Extra": {LONG}}}' for number in range(4_000, 4_020)]
        for name, text in (("a.json", f'{{"events": [{",".join(events)}]}}'), ("a.jsonl", "\n".join(events))):
            path = self.root / name
            write(path, text)
            for whole in (0, exports.JSON_WHOLE_READ_BYTES):
                stats: dict[str, object] = {}
                with (
                    self.subTest(name=name, whole=whole),
                    patch.object(exports, "JSON_WHOLE_READ_BYTES", whole),
                    patch("rapidtriage.artifacts.windows.eventlog.json_export_stream.WINDOW_CHARS", 1_000),
                ):
                    rows = [row for _line, row in exports.iter_json_rows(path, stats)]
                    self.assertEqual([row["EventID"] for row in rows], list(range(4_000, 4_020)))
                    self.assertEqual({row["Extra"] for row in rows}, {LONG})
                    self.assertEqual(stats, {})

    def test_mobile_messages_around_one_are_kept(self) -> None:
        write(self.root / "cellebrite/export-metadata.json", '{"vendor_tool": "Cellebrite UFED"}')
        message = '{{"body": "{0}", "sender": "a", "recipient": "b", "timestamp": {1}}}'
        lines = [message.format("one", '"2024-01-01T00:00:00Z"'), message.format("two", LONG), message.format("three", 1_704_067_200)]
        for name, text in (("messages.jsonl", "\n".join(lines)), ("messages.json", f"[{','.join(lines)}]")):
            with self.subTest(name=name):
                path = self.root / "cellebrite" / name
                write(path, text)
                clear_collect_cache()
                _kept, summary, rows = self.collect("mobile-export")
                self.assertEqual(self.unread(rows), [])
                self.assertEqual(summary["collection_status"], "completed")
                for body in ("one", "two", "three"):
                    self.assertTrue(any(body in json.dumps(row["details"]) for row in rows), body)
                path.unlink()

    def test_values_that_hold_json(self) -> None:
        self.assertEqual(split_participants(f'["kim", {LONG}]'), ["kim", LONG])
        files, _references = message_attachments(f'{{"name": "a.pdf", "size": {LONG}}}', 18)
        self.assertNotIn("parse_error", files[0])
        self.assertEqual(parse_kakaotalk_last_chatlog_json(f'{{"message": "m", "logId": {LONG}}}')["_status"], "parsed")
        self.assertEqual([value for _at, value in json_fragments(f'x {{"content": "hello", "id": {LONG}}}', max_attempts=9, max_window=9_000)], [{"content": "hello", "id": LONG}])

    def test_rows_behind_one_are_kept_on_every_step(self) -> None:
        exports = {
            "windows-search-index": ("a-windows-search-index.jsonl", '{"System_ItemPathDisplay": "C:\\\\a", "System_Size": #}'),
            "windows-execution": ("a-srum.jsonl", '{"AppId": "C:\\\\a.exe", "BytesSent": #}'),
            "memory-volatility": ("windows.netscan.jsonl", '{"PID": 4, "LocalPort": 80, "Offset": #}'),
        }
        for kind, (name, row) in exports.items():
            for value in (LONG, f'"{LONG}"', "1e999", "NaN", "9" * 400):
                with self.subTest(kind=kind, value=value[:8]):
                    write(self.root / name, "\n".join(row.replace("#", number) for number in ("1", value, "3")))
                    clear_collect_cache()
                    kept, summary, _rows = self.collect(kind)
                    self.assertEqual((max(kept.values()), summary["collection_status"]), (3, "completed"))
                    (self.root / name).unlink()

    def test_a_media_sidecar_with_one_keeps_the_video(self) -> None:
        write(self.root / "voice.mp4", b"\0\0\0\x18ftypisom\0\0\0\0isomisom" + bytes(50))
        for value in (LONG, "9" * 400, "1e999", "NaN"):
            with self.subTest(value=value[:8]):
                write(self.root / "voice.mp4.ffprobe.json", f'{{"streams": [], "format": {{"duration": {value}, "size": {value}}}}}')
                clear_collect_cache()
                kept, _summary, _rows = self.collect("media-image")
                self.assertEqual(kept["media-video"], 1)

    def test_a_mail_whose_length_line_is_one_is_read(self) -> None:
        message, container = split_emlx(LONG.encode() + b"\nSubject: s\n\nhi")
        self.assertEqual((message, container["declared_length_within_file"]), (b"Subject: s\n\nhi", False))


if __name__ == "__main__":
    unittest.main()
