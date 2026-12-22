"""Search page answers against the generated rows they come from (plan search-2026-10-13 §3)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.search_index.build import build_search_index, index_meta
from rapidtriage.core.search_index.engine import Budget, QueryRequest, run_query
from rapidtriage.core.search_index.schema import INDEX_FILE_NAME
from tests.search_index_fixture import write_kind


class IndexedRowsCase(unittest.TestCase):
    """A run with one artifact output, indexed."""

    def build(self, rows: list[dict[str, object]], kind: str = "sample") -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.run_dir = Path(temp.name) / "run"
        self.run_dir.mkdir()
        rows = [{"artifact_type": "sample-row", "path": f"/ev/{index}.dat", **row} for index, row in enumerate(rows)]
        self.summary = {"root": "/ev", "output_dir": str(self.run_dir), "outputs": {f"artifacts_{kind}": str(write_kind(self.run_dir, kind, rows))}}
        self.index = self.run_dir / INDEX_FILE_NAME
        self.result = build_search_index(self.run_dir, self.summary)

    def query(self, q: str, **options) -> dict[str, object]:
        return run_query(self.index, index_meta(self.index) or {}, QueryRequest(q=q, **options), budget=Budget(15))

    def found(self, q: str, **options) -> list[int]:
        return sorted(int(row["locator"].rsplit("/", 1)[1]) for row in self.query(q, **options)["rows"])


class IndexedTextTests(IndexedRowsCase):
    def test_text_behind_a_nul_character_is_searchable(self) -> None:
        self.build([{"details": {"message": "앞부분\x00숨은단어 뒤"}}, {"details": {"message": "무관"}}])
        for keyword in ("앞부분", "숨은단어", "hidden OR 숨은단어"):
            with self.subTest(keyword=keyword):
                self.assertEqual(self.found(keyword), [0])
                self.assertEqual(self.found(keyword, aggregates=False), [0])

    def test_a_value_that_starts_with_a_time_is_searchable(self) -> None:
        self.build([
            {"details": {"message": "2024-05-01 10:22 회의록공유 바랍니다"}},
            {"details": {"message": "2024-05-01T10:22:33.1234567+09:00", "line": "2024-05-01 10:22:33 ERROR 접속실패"}},
        ])
        self.assertEqual(self.found("회의록공유"), [0])
        self.assertEqual(self.found("접속실패"), [1])
        self.assertEqual(self.found("33.1234567"), [])


if __name__ == "__main__":
    unittest.main()
