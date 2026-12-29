"""A result written again over a complete one leaves the complete one when the new write fails part way."""

from __future__ import annotations

import errno
import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.docs.result_writer import write_result
from rapidtriage.core.json_stream import RowSpool
from rapidtriage.core.timeline import write_timeline_report, write_timeline_result


class FullDiskSpool(RowSpool):
    """Rows that end like a full disk after the first one."""

    def __iter__(self):
        yield from list(super().__iter__())[:1]
        raise OSError(errno.ENOSPC, "No space left on device")


class FullDiskEvents(list):
    """Timeline events that end like a full disk after the first one."""

    def __iter__(self):
        yield from list.__iter__(self[:1])
        raise OSError(errno.ENOSPC, "No space left on device")


class AtomicResultWriteTests(unittest.TestCase):
    def test_failed_timeline_rewrite_keeps_the_earlier_timeline_and_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp).resolve()
            events = [{"timestamp": "2026-12-28T00:00:00Z", "source": "files", "path": f"n{number}"} for number in range(3)]
            complete = {"command": "timeline", "summary": {"event_count": 3}, "events": events}
            for name, write in (
                ("rapidtriage-timeline.json", write_timeline_result),
                ("rapidtriage-timeline.md", write_timeline_report),
            ):
                with self.subTest(name):
                    output = folder / name
                    write(complete, output)
                    before = output.read_bytes()
                    with self.assertRaises(OSError):
                        write({**complete, "events": FullDiskEvents(events)}, output)
                    self.assertEqual(output.read_bytes(), before)
            self.assertEqual(json.loads((folder / "rapidtriage-timeline.json").read_bytes())["events"], events)
            self.assertEqual(sorted(path.name for path in folder.iterdir()), ["rapidtriage-timeline.json", "rapidtriage-timeline.md"])

    def test_timeline_writers_keep_their_escape_of_a_lone_surrogate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp).resolve()
            payload = {"command": "timeline", "generated_at": "x\ud800", "events": []}
            write_timeline_result(payload, folder / "timeline.json")
            write_timeline_report(payload, folder / "timeline.md")
            self.assertEqual(json.loads((folder / "timeline.json").read_bytes())["generated_at"], "x\ud800")
            self.assertIn("x%ud800", (folder / "timeline.md").read_text(encoding="utf-8"))

    def test_failed_rewrite_keeps_the_earlier_complete_result(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp).resolve()
            output = folder / "out" / "rapidtriage-files.json"
            complete = {"command": "files", "candidates": [{"n": number} for number in range(3)]}
            write_result(complete, output)
            before = output.read_bytes()
            with FullDiskSpool(folder / "spool.jsonl") as spool:
                for number in range(3):
                    spool.append({"n": number})
                for label, payload in (
                    ("rows end in a full disk", {"command": "files", "candidates": spool}),
                    ("not serializable", {"command": "files", "candidates": [{"n": 9}] * 1000, "summary": object()}),
                ):
                    with self.subTest(label):
                        with self.assertRaises((TypeError, OSError)):
                            write_result(payload, output)
                        self.assertEqual(output.read_bytes(), before)
                        self.assertEqual(json.loads(before), complete)
                        self.assertEqual([path.name for path in output.parent.iterdir()], [output.name])


if __name__ == "__main__":
    unittest.main()
