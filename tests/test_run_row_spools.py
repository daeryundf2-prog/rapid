"""Rows a run keeps in files give the bytes the in-memory rows gave."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core.docs import write_result
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.json_safe import json_default
from rapidtriage.core.json_stream import RowSpool, StoredArray
from rapidtriage.core.timeline import (
    EventSpool,
    run_timeline,
    spool,
    write_timeline_result,
)
from tests.test_db_timeline_parity import REFERENCE, make_inputs


class RowFileTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def test_a_payload_with_rows_in_a_file_is_written_like_one_with_lists(self) -> None:
        rows = [{"path": "C:\\한글\u2028\ud7ff", "size": 0, "times": [None, -0.5], "empty": {}}, {}, {"nested": [[], [{"a": True}]]}]
        plain = {"command": "files", "summary": {"n": 1, "raw": b"\x00", "none": []}, "candidates": rows, "inventory": [], "last": "끝"}
        reference = json.dumps(plain, ensure_ascii=False, indent=2, default=json_default) + "\n"
        with RowSpool(self.root / "rows.jsonl") as rows_file, RowSpool(self.root / "none.jsonl") as empty:
            for row in rows:
                rows_file.append(row)
            write_result({**plain, "candidates": rows_file, "inventory": empty}, self.root / "spooled.json")
        self.assertEqual((self.root / "spooled.json").read_text(encoding="utf-8"), reference)
        stored = StoredArray(self.root / "spooled.json", "candidates", len(rows))
        self.assertEqual((list(stored), stored[:2], stored[-1]), (rows, rows[:2], rows[-1]))
        write_result({**plain, "candidates": stored}, self.root / "stored.json")
        self.assertEqual((self.root / "stored.json").read_text(encoding="utf-8"), reference)

    def test_the_inventory_file_receives_the_signature_of_every_row(self) -> None:
        evidence = self.root / "evidence"
        evidence.mkdir()
        (evidence / "renamed.exe").write_bytes(b"\xff\xd8\xff\xe0 not a program")
        (evidence / "program.dll").write_bytes(b"MZ" + bytes(80))
        (evidence / "memo.txt").write_text("memo", encoding="utf-8")
        # WHY: measured on Linux (relatime), the first read after a write moves the access time of the evidence file, and
        # every row reports the time from before the read. One read ahead, a clock tick later, leaves both scans the same.
        time.sleep(0.02)
        for path in evidence.iterdir():
            path.read_bytes()
        listed = run_files_scan(evidence, categories=["documents"], inventory_all_files=True)
        with RowSpool(self.root / "inventory.jsonl") as inventory:
            spooled = run_files_scan(evidence, categories=["documents"], inventory_all_files=True, inventory_spool=inventory)
            self.assertEqual(list(spooled["inventory"]), listed["inventory"])
        self.assertEqual(spooled["file_signature_profile"], listed["file_signature_profile"])
        self.assertEqual(list(self.root.glob("inventory*")), [])

    def test_timeline_spools_remove_only_the_files_they_created(self) -> None:
        path = self.root / "rapidtriage-timeline-events.tmp.sqlite3"
        path.write_bytes(b"previous")
        with EventSpool(path) as first:
            self.assertLessEqual(len(first.path.name), len(path.name))
            with EventSpool(path) as second:
                self.assertNotEqual(first.path, second.path)
            self.assertTrue(first.path.is_file())
        self.assertEqual(path.read_bytes(), b"previous")
        self.assertEqual(list(self.root.iterdir()), [path])

    def test_events_merge_the_same_after_leaving_memory(self) -> None:
        outputs = make_inputs(self.root)
        written = []
        for recent in (spool.RECENT_EVENTS, 1):
            with mock.patch.object(spool, "RECENT_EVENTS", recent), EventSpool(self.root / "events.sqlite3") as events:
                payload = run_timeline(
                    root=self.root, files_inputs=[outputs["files"]], docs_inputs=[outputs["docs"]],
                    artifacts_inputs=[outputs["artifacts_mixed"], self.repeated_records()],
                    reference_time=REFERENCE, spool=events,
                )
                payload["generated_at"] = ""
                self.assertGreater(payload["summary"]["cross_record_merges"], 0)
                write_timeline_result(payload, outputs["timeline"])
            written.append(outputs["timeline"].read_bytes())
        self.assertEqual(written[0], written[1])
        self.assertFalse((self.root / "events.sqlite3").exists())

    def repeated_records(self) -> Path:
        """Two rows of one record and time, with another record between them."""
        rows = [
            {"artifact_type": "usn-record", "path": "C:\\a", "details": {"timestamp": stamp, "record_id": record, "entry_name": name}}
            for stamp, record, name in (
                ("2024-05-01T00:00:00Z", 1, "first"), ("2024-05-02T00:00:00Z", 2, "other"), ("2024-05-01T00:00:00Z", 1, "again"),
            )
        ]
        path = self.root / "repeated.json"
        path.write_text(json.dumps({"command": "artifacts", "kind": "repeated", "artifacts": rows}), encoding="utf-8")
        return path


class StoppedReaderTests(unittest.TestCase):
    def test_the_error_that_stops_a_reader_of_the_timeline_is_the_one_that_is_told(self) -> None:
        """Windows removes no file that a reader keeps open."""
        event = {"timestamp": "2024-01-01T00:00:00Z", "source": "a", "path": "b"}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.sqlite3"
            with self.assertRaisesRegex(OSError, "full"), EventSpool(path) as spool:
                for _number in range(3_000):
                    spool.append(dict(event))
                events = spool.encoded()
                next(events)
                raise OSError("the drive is full")
            self.assertFalse(path.exists())
            with self.assertRaises(sqlite3.ProgrammingError):
                list(events)


if __name__ == "__main__":
    unittest.main()
