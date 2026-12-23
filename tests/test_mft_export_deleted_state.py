"""Deleted state of $MFT and $UsnJrnl rows exported by other parsers.

MFTECmd writes ``InUse = fr.IsDeleted() == false`` (MFTECmd/Program.cs), so ``InUse=True`` is a live file.
FILE record header flags: bit 0 = in use (Microsoft Learn, FILE_RECORD_SEGMENT_HEADER). USN reasons: FILE_DELETE is
0x00000200 (Microsoft Learn, USN_RECORD_V2).
"""

from __future__ import annotations

import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path

from rapidtriage.artifacts.windows.filesystem.imports import build_filesystem_record
from rapidtriage.artifacts.windows.filesystem.trusted_diff import index_mft_rows
from rapidtriage.core.cross_tool.ntfs import compare_mft_fields, mft_field_index


class ImportedRowTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "export.csv"
        self.path.write_bytes(b"x")

    def deleted(self, family: str, row: Mapping[str, object]) -> object:
        return build_filesystem_record(self.path, family, {"EntryNumber": "50", "FileName": "a.txt", **row}, 0).details["deleted_hint"]

    def test_mft_rows(self) -> None:
        cases: list[tuple[dict[str, object], bool]] = [
            ({"InUse": "True"}, False),
            ({"InUse": "False"}, True),
            ({"in_use": False}, True),
            ({"IsInUse": "1"}, False),
            ({"InUse": "In Use"}, False),
            ({"InUse": "Deleted"}, True),
            ({"Deleted": "True", "InUse": "False"}, True),
            ({"Deleted": "False"}, False),
            ({"IsDeleted": "True"}, True),
            ({"is_deleted": False, "InUse": "False"}, False),
            ({"Flags": "1"}, False),
            ({"Flags": "0x0003"}, False),
            ({"Flags": "2"}, True),
            ({"Flags": "32"}, False),
            ({"Flags": "Deleted"}, True),
            ({}, False),
        ]
        for row, expected in cases:
            with self.subTest(row=row):
                self.assertIs(self.deleted("mft", row), expected)

    def test_usn_rows_follow_their_reason(self) -> None:
        cases: list[tuple[dict[str, object], bool]] = [
            ({"Reason": "FILE_DELETE | CLOSE"}, True),
            ({"UpdateReasons": "FileDelete|Close"}, True),
            ({"Reason": "0x80000200"}, True),
            ({"Reason": "0x80000100"}, False),
            ({"Reason": "FileCreate"}, False),
            ({"Reason": "DataExtend", "InUse": "False", "Flags": "0"}, False),
        ]
        for row, expected in cases:
            with self.subTest(row=row):
                self.assertIs(self.deleted("usn", row), expected)


class ComparedRowTests(unittest.TestCase):
    CASES = (
        ({"InUse": "True"}, "false"),
        ({"InUse": "False"}, "true"),
        ({"InUse": False}, "true"),
        ({"InUse": 0}, "true"),
        ({"Allocated": "1"}, "false"),
        ({"Allocated": "allocated"}, "false"),
        ({"InUse": "In Use"}, "false"),
        ({"InUse": "deleted"}, "true"),
        ({"Deleted": "False", "InUse": "False"}, "false"),
    )

    def test_live_file_agrees_with_an_mftecmd_row(self) -> None:
        rapid = {"mft_field_index": mft_field_index([{"record_number": 50, "file_path": "C:\\a.txt", "deleted_hint": False}])}
        for in_use, mismatches in (("True", 0), ("False", 1)):
            reference = {"mft_field_index": mft_field_index([{"EntryNumber": "50", "FullPath": "C:\\a.txt", "InUse": in_use}])}
            with self.subTest(in_use=in_use):
                self.assertEqual(compare_mft_fields(rapid, reference)["mismatch_count"], mismatches)

    def test_both_comparisons_read_the_same_state(self) -> None:
        for row, expected in self.CASES:
            with self.subTest(row=row):
                (cross_tool,) = {fields["deleted"] for fields in mft_field_index([{"EntryNumber": "50", **row}]).values()}
                (trusted,) = index_mft_rows([{"EntryNumber": "50", **row}]).values()
                self.assertEqual((cross_tool, trusted["deleted"]), (expected, expected))


if __name__ == "__main__":
    unittest.main()
