"""A result written again over a complete one leaves the complete one when the new write fails part way."""

from __future__ import annotations

import errno
import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.docs.result_writer import write_result
from rapidtriage.core.json_stream import RowSpool


class FullDiskSpool(RowSpool):
    """Rows that end like a full disk after the first one."""

    def __iter__(self):
        yield from list(super().__iter__())[:1]
        raise OSError(errno.ENOSPC, "No space left on device")


class AtomicResultWriteTests(unittest.TestCase):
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
