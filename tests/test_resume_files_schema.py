"""The file list a --resume recollected passes its own output schema, so its rows can be bookmarked and followed."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.core import case
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.run import run_triage_mode


class ResumedFileListSchemaTests(unittest.TestCase):
    def test_recollected_rows_validate_and_can_be_bookmarked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp).resolve()
            source = work / "evidence"
            (source / "Documents").mkdir(parents=True)
            (source / "Documents" / "old.txt").write_text("invoice old\n", encoding="utf-8")
            (source / "Documents" / "mid.txt").write_text("invoice mid\n", encoding="utf-8")
            run_triage_mode(source, mode="fraud", output_dir=work / "run")
            (source / "Documents" / "mid.txt").unlink()
            (source / "Documents" / "new.txt").write_text("invoice new\n", encoding="utf-8")
            run_triage_mode(source, mode="fraud", output_dir=work / "run", resume=True)
            output = work / "run" / "rapidtriage-files.json"
            loaded = case.load_source_payload(output)
            names = [row["name"] for row in loaded["candidates"]]
            self.assertCountEqual(names, ["old.txt", "new.txt"])
            self.assertEqual(names, [row["name"] for row in run_files_scan(source)["candidates"]])
            self.assertNotIn("incremental_delta", loaded)
            bookmarks: dict[str, object] = {"bookmarks": []}
            case.upsert_bookmark(
                bookmarks, source_path=output, source_payload=loaded, source_pointer=f"/candidates/{names.index('old.txt')}",
                bookmark_id=None, tags=[], remove_tags=[], note=None, review_status=None, include_in_report=None,
            )
            self.assertEqual(bookmarks["bookmarks"][0]["snapshot"]["path"], str(source / "Documents" / "old.txt"))


if __name__ == "__main__":
    unittest.main()
