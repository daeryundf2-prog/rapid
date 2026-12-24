"""A keyword search cut at its limit shows the first hits of the evidence, whichever keyword they belong to."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.api.app.runops.text_scan import (
    search_binary_file,
    search_plain_text_file,
    search_text_content,
)
from rapidtriage.core.source_reader.search import search_preview_text

TEXT = "계좌 b. 송금 c. " + "송금 " * 5


class SearchHitOrderTests(unittest.TestCase):
    def test_the_first_hits_are_kept(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "one-line.txt"
            path.write_text(TEXT, encoding="utf-8")
            keywords = ["송금", "계좌"]
            for name, matches in {
                "extracted text": search_text_content(TEXT, keywords, limit=2, context=5),
                "text file": search_plain_text_file(path, keywords, limit=2, context=5)[0],
                "bytes": search_binary_file(path, keywords, limit=2, context=5)[0],
                "command line": search_preview_text(TEXT, keywords, relative_path="a", limit=2, context=5),
            }.items():
                with self.subTest(name):
                    self.assertEqual([match["keyword"] for match in matches], ["계좌", "송금"])
                    self.assertEqual(matches[0]["offset"], 0)


if __name__ == "__main__":
    unittest.main()
