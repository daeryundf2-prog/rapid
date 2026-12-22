"""Paths of $MFT rows in the comparisons with other parsers.

MFTECmd writes FileName and ParentPath in two columns and joins them for its own FullPath (MFTRecordOut.cs, FileListEntry).
"""

from __future__ import annotations

import unittest

from rapidtriage.artifacts.windows.filesystem.trusted_diff import index_mft_rows
from rapidtriage.core.cross_tool.ntfs import mft_field_index
from rapidtriage.core.cross_tool.row_keys import candidate_keys


class ComparedPathTests(unittest.TestCase):
    """The volume root is "." in MFTECmd paths and the empty first part in the native reader's."""

    def test_same_name_in_another_folder_is_a_mismatch(self) -> None:
        reference = {"EntryNumber": "50", "FileName": "a.txt", "ParentPath": ".\\Users\\kim"}
        for path, matches in (("\\Users\\kim\\a.txt", True), (".\\Users\\kim\\a.txt", True), ("\\Users\\lee\\a.txt", False)):
            rapid = {"record_number": 50, "file_path": path}
            with self.subTest(path=path):
                (left,), (right,) = ({fields["file_path"] for fields in mft_field_index([row]).values()} for row in (rapid, reference))
                self.assertEqual((right, left == right), ("/users/kim/a.txt", matches))
                self.assertEqual(f"mft-record:50:{right}" in candidate_keys(rapid), matches)
                (left,), (right,) = (index_mft_rows([row]).values() for row in (rapid, reference))
                self.assertEqual(left["file_path"] == right["file_path"], matches)
        self.assertIn("mft-record:50:/users/kim/a.txt", candidate_keys(reference))

    def test_full_path_columns_are_kept(self) -> None:
        (fields,) = {id(item): item for item in mft_field_index([{"EntryNumber": "50", "FullPath": "C:\\x\\a.txt", "FileName": "a.txt", "ParentPath": ".\\y"}]).values()}.values()
        self.assertEqual(fields["file_path"], "c:/x/a.txt")


if __name__ == "__main__":
    unittest.main()
