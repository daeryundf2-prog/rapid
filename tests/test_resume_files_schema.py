"""The file list a --resume merged passes its own output schema, so its rows can be bookmarked and followed."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core import case
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.incremental import EvidenceDeltaContext, merge_delta_files_payload


class ResumedFileListSchemaTests(unittest.TestCase):
    def test_merged_rows_validate_and_can_be_bookmarked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp).resolve()
            source = work / "evidence"
            (source / "Documents").mkdir(parents=True)
            (source / "Documents" / "old.txt").write_text("invoice old\n", encoding="utf-8")
            (source / "Documents" / "mid.txt").write_text("invoice mid\n", encoding="utf-8")
            previous = run_files_scan(source)
            (source / "Documents" / "mid.txt").unlink()
            (source / "Documents" / "new.txt").write_text("invoice new\n", encoding="utf-8")
            scope = work / "scope"
            (scope / "Documents").mkdir(parents=True)
            shutil.copy2(source / "Documents" / "new.txt", scope / "Documents" / "new.txt")
            delta = EvidenceDeltaContext(
                scope, source, 1, frozenset({"Documents/new.txt"}), frozenset({"Documents/mid.txt"}), frozenset(),
                frozenset({"Documents/old.txt"}), True, True, (), {"entries": [{"relative_path": "Documents/new.txt"}]},
            )
            merged = merge_delta_files_payload(previous, run_files_scan(scope), delta=delta)
            output = work / "rapidtriage-files.json"
            output.write_text(json.dumps(merged), encoding="utf-8")

            loaded = case.load_source_payload(output)
            names = [row["name"] for row in loaded["candidates"]]
            self.assertCountEqual(names, ["old.txt", "new.txt"])
            self.assertEqual(
                {row["name"]: row["incremental_reuse"]["decision"] for row in loaded["candidates"]},
                {"old.txt": "reused-unchanged-evidence", "new.txt": "recollected-added-evidence"},
            )
            bookmarks: dict[str, object] = {"bookmarks": []}
            case.upsert_bookmark(
                bookmarks, source_path=output, source_payload=loaded, source_pointer=f"/candidates/{names.index('old.txt')}",
                bookmark_id=None, tags=[], remove_tags=[], note=None, review_status=None, include_in_report=None,
            )
            self.assertEqual(bookmarks["bookmarks"][0]["snapshot"]["path"], str(source / "Documents" / "old.txt"))


if __name__ == "__main__":
    unittest.main()
