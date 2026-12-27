"""A document of 0 bytes that Sleuth Kit writes no copy of is in the document list, as it is in the file list."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.docs import run_docs_search
from rapidtriage.core.extraction_failures.stage_files import (
    ADS_MAP_NAME,
    ZERO_BYTE_LISTING_NAME,
)


class ListedEmptyDocumentTests(unittest.TestCase):
    def test_empty_document_known_from_the_listing_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp).resolve()
            root = stage / "filesystem"
            (root / "Docs").mkdir(parents=True)
            (root / "Docs" / "copied.txt").write_bytes(b"")
            (stage / ADS_MAP_NAME).write_text("{}", encoding="utf-8")
            names = ("Docs/빈 문서.docx", "Docs/copied.txt", "Docs/program.exe")
            rows = [{"inode": 40 + at, "relative_path": name, "size": 0, "timestamps": {"mtime": "2024-01-02T03:04:05+00:00"}} for at, name in enumerate(names)]
            (stage / ZERO_BYTE_LISTING_NAME).write_text(json.dumps({"files": rows}), encoding="utf-8")
            texts: list[tuple[str, str, str]] = []
            payload = run_docs_search(root, ["문서"], text_sink=lambda *seen: texts.append(seen))
        found = {Path(row["path"]).name: row for row in payload["candidates"]}
        self.assertEqual(sorted(found), ["copied.txt", "빈 문서.docx"])
        listed = found["빈 문서.docx"]
        self.assertEqual(
            (listed["size"], listed["text_status"], listed["text_reason"], listed["modified_at"], listed["matched"]),
            (0, "no-text", "파일 크기가 0바이트", "2024-01-02T03:04:05+00:00", False),
        )
        self.assertEqual({error for _path, _text, error in texts}, {""})
        self.assertEqual(payload["summary"]["candidate_count"], 2)


if __name__ == "__main__":
    unittest.main()
