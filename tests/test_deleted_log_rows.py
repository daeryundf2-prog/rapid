"""The rows of the deleted-file log are read from the log at each look-up."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core.extraction_failures import log_index
from rapidtriage.core.extraction_failures.deleted_listing import (
    SOURCE_MFT,
    load_deleted_listing,
    write_deleted_log,
)


class DeletedLogRowsTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name) / "fs"
        self.root.mkdir()

    def check(self) -> None:
        paths = ["사진/가.jpg", "b.txt", "사진/가.JPG", "c.txt"]
        write_deleted_log(self.root.parent, SOURCE_MFT, [{"output_path": path, "record": at} for at, path in enumerate(paths)])
        rows = load_deleted_listing(self.root).rows
        self.addCleanup(rows.close)
        self.assertIn(b'"record": 2', rows["사진/가.jpg"], "the last line of a path counts")
        self.assertIn(b'"record": 1', rows["b.txt"])
        self.assertNotIn("d.txt", rows)
        found = dict(rows.entries())
        self.assertEqual(list(found), ["b.txt", "사진/가.jpg", "c.txt"])
        self.assertTrue(all(rows[key] == line for key, line in found.items()))

    def test_a_path_has_the_last_line_that_names_it(self) -> None:
        self.check()

    def test_files_whose_paths_share_a_hash_are_all_listed(self) -> None:
        with patch.object(log_index, "_HASH_MASK", 0):
            self.check()

    def test_the_log_can_be_replaced_after_close(self) -> None:
        write_deleted_log(self.root.parent, SOURCE_MFT, [{"output_path": "a", "record": 1}])
        rows = load_deleted_listing(self.root).rows
        rows.close()
        write_deleted_log(self.root.parent, SOURCE_MFT, [{"output_path": "a", "record": 1}])
        self.assertIn(b'"record": 1', rows["a"])


if __name__ == "__main__":
    unittest.main()
