"""Approved inputs: a file that is not the approved one, or that changes while it is read, must be refused."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.approved_inputs import (
    approve_path,
    approved_directory,
    input_record,
    open_approved,
)


class ApprovedInputTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(os.path.realpath(temp.name))
        self.path = self.root / "rules.yaml"
        self.path.write_bytes(b"approved")

    def test_file_exchanged_for_one_of_equal_size_and_time(self) -> None:
        identity = approve_path(self.path)
        other = self.root / "other"
        other.write_bytes(b"replaced")
        os.utime(other, ns=(identity[3], identity[3]))
        os.replace(other, self.path)
        self.assertEqual(self.path.stat().st_mtime_ns, identity[3])
        with self.assertRaises(OSError), open_approved(self.path, identity) as stream:
            stream.read()

    def test_changes_during_the_read_are_reported(self) -> None:
        def grow() -> None:
            with self.path.open("ab") as handle:
                handle.write(b"!")

        def rewrite() -> None:
            self.path.write_bytes(b"REPLACED")
            os.utime(self.path, ns=(1_600_000_000_000_000_000,) * 2)

        for change in (grow, rewrite):
            self.path.write_bytes(b"approved")
            identity = approve_path(self.path)
            with self.subTest(change=change.__name__), self.assertRaises(OSError), open_approved(self.path, identity) as stream:
                self.assertEqual(stream.read(4), b"appr")
                change()
        self.path.write_bytes(b"approved")
        with open_approved(self.path) as stream:
            self.assertEqual(stream.read(), b"approved")

    @unittest.skipIf(os.name == "nt", "Windows does not replace an open file")
    def test_name_pointed_at_another_file_during_the_read(self) -> None:
        other = self.root / "other"
        other.write_bytes(b"replaced")
        with self.assertRaises(OSError), open_approved(self.path) as stream:
            self.assertEqual(stream.read(), b"approved")
            os.replace(other, self.path)

    def test_paths_that_do_not_name_one_file(self) -> None:
        sub = self.root / "sub"
        sub.mkdir()
        for path in (Path("rules.yaml"), sub / ".." / "rules.yaml"):
            with self.subTest(path=str(path)), self.assertRaises(OSError):
                approve_path(path)
        with self.assertRaises(OSError), open_approved(sub, approve_path(sub)):
            pass
        with self.assertRaises(OSError):
            approve_path(self.root / "missing.yaml")

    def test_directory_may_gain_entries_but_not_be_exchanged(self) -> None:
        folder = self.root / "feeds"
        folder.mkdir()
        identity = approve_path(folder)
        with approved_directory(folder, identity):
            (folder / "new.csv").write_bytes(b"x")
        folder.rename(self.root / "moved")
        folder.mkdir()
        with self.assertRaises(OSError), approved_directory(folder, identity):
            self.fail("an exchanged directory was opened")
        with self.assertRaises(OSError), approved_directory(self.path, approve_path(self.path)):
            self.fail("a file was opened as a directory")

    def test_directory_exchanged_while_open(self) -> None:
        folder = self.root / "feeds"
        folder.mkdir()
        identity = approve_path(folder)
        with self.assertRaises(OSError), approved_directory(folder, identity) as fd:
            if fd is None:
                folder.rename(self.root / "moved")
            else:
                os.rename(folder, self.root / "moved")
            folder.mkdir()

    def test_record_time_is_utc(self) -> None:
        # WHY: 1709251200 is 2024-03-01T00:00:00 UTC.
        os.utime(self.path, ns=(0, 1_709_251_200_000_000_000))
        record = input_record(self.path, "rules", approve_path(self.path), "d" * 64)
        self.assertEqual((record["size"], record["modified_at"]), (8, "2024-03-01T00:00:00+00:00"))


if __name__ == "__main__":
    unittest.main()
