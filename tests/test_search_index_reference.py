"""Search page answers against the generated rows they come from (plan search-2026-10-13 §3)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.search_index.build import build_search_index, index_meta
from rapidtriage.core.search_index.engine import (
    Budget,
    QueryRequest,
    run_hashes,
    run_query,
)
from rapidtriage.core.search_index.schema import INDEX_FILE_NAME
from tests.search_index_fixture import write_analysis, write_kind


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

    def test_a_digest_shown_in_a_row_is_found_as_a_keyword(self) -> None:
        digest = "a1" * 32
        self.build([
            {"details": {"message": "행", "sha256": digest}},
            {"details": {"message": f"본문의 {digest} 값"}},
            {"details": {"message": "행"}},
        ])
        for query, expected in ((digest, [0, 1]), (digest.upper(), [0, 1]), (f"행 {digest}", [0]), (f"행 -{digest}", [2])):
            with self.subTest(query=query):
                self.assertEqual(self.found(query), expected)
                self.assertEqual(self.found(query, aggregates=False), expected)

    def test_letters_whose_case_is_not_ignored_are_named_in_a_warning(self) -> None:
        self.build([{"details": {"message": "Иванов"}}, {"details": {"message": "иванов"}}])
        warned = self.query("иванов")
        self.assertEqual(warned["page"]["total"], 1)
        self.assertTrue(any("대소문자" in warning for warning in warned["query"]["parsed"]["warnings"]))
        for quiet in ("급여", "kim", "漢字"):
            self.assertFalse(any("대소문자" in warning for warning in self.query(quiet)["query"]["parsed"]["warnings"]), quiet)


class PathQueryTests(IndexedRowsCase):
    def test_a_path_typed_as_shown_matches_with_and_without_its_drive(self) -> None:
        self.build([
            {"path": "C:\\Users\\kim\\Desktop\\계약서.txt"},
            {"path": "/ev/Users/kim/Desktop/메모.txt"},
            {"path": "D:\\Users\\kim\\Desktop\\다른.txt"},
        ])
        for query, expected in (
            ("path:C:\\Users\\kim\\*.txt", [0, 1]),
            ("under:C:\\Users\\kim", [0, 1]),
            ("path:C:/Users/kim/desktop/계약서.txt", [0]),
            ("under:D:/Users", [1, 2]),
        ):
            with self.subTest(query=query):
                self.assertEqual(self.found(query), expected)
                self.assertEqual(self.found(query, aggregates=False), expected)

    def test_a_row_outside_the_evidence_folder_keeps_its_own_path(self) -> None:
        self.build([{"path": "/ev/a.txt"}, {"path": "/ev-copy/b.txt"}])
        self.assertEqual([row["path"] for row in self.query("type:sample-row")["rows"]], ["/a.txt", "/ev-copy/b.txt"])


class FacetTests(IndexedRowsCase):
    def test_a_facet_count_equals_the_rows_its_filter_shows(self) -> None:
        names = ("Admin", "admin", "ADMIN", "admin", "bsh", "김경리")
        self.build([{"details": {"user_name": name, "computer": f"PC-{name}", "message": "행"}} for name in names])
        facets = self.query("행")["facets"]
        self.assertEqual(facets["actor"], [{"key": "admin", "count": 4}, {"key": "bsh", "count": 1}, {"key": "김경리", "count": 1}])
        for field in ("actor", "computer"):
            for facet in facets[field]:
                with self.subTest(field=field, key=facet["key"]):
                    self.assertEqual(len(self.found(f'행 {field}:"{facet["key"]}"')), facet["count"])


class PagingTests(IndexedRowsCase):
    def pages(self, q: str, **options) -> list[int]:
        """Every row of the query, asked page by page through cursors the request body accepts."""
        found: list[int] = []
        cursor = None
        while True:
            page = self.query(q, cursor=cursor, **options)
            found += [int(row["locator"].rsplit("/", 1)[1]) for row in page["rows"]]
            cursor = page["page"]["next_cursor"]
            if cursor is None:
                self.assertEqual(page["page"]["total"], len(found))
                return found
            self.assertLessEqual(len(cursor), 4096)

    def test_path_order_pages_past_a_very_long_path(self) -> None:
        folder = "/ev/" + "긴이름/" * 1500
        self.build([{"path": f"{folder}{name}.txt", "details": {"message": "행"}} for name in "dbca"])
        for collapse in (True, False):
            with self.subTest(collapse=collapse):
                self.assertEqual(self.pages("행", sort="path", limit=1, collapse=collapse), [3, 1, 2, 0])


class HashLookupTests(IndexedRowsCase):
    def test_a_digest_reports_every_row_that_has_it(self) -> None:
        digest = "ab" * 32
        self.build([{"details": {"message": "행", "sha256": digest}} for _ in range(5)])
        result = run_hashes(self.index, index_meta(self.index) or {}, [("sha256", digest)], budget=Budget(15), docs_per_hash=2)
        self.assertEqual((len(result["matched"][0]["docs"]), result["matched"][0]["doc_count"]), (2, 5))


class IncrementalTests(IndexedRowsCase):
    def test_indexing_an_analysis_again_does_not_count_its_cuts_twice(self) -> None:
        self.build([{"details": {"message": "가" * 2000}}])
        analysis_id = "20251018T000000-ffffffff"
        write_analysis(self.run_dir, analysis_id, "carve", [{"artifact_type": "carve-row", "path": "x", "details": {"text": "z" * 40000}}])
        rebuilt = build_search_index(self.run_dir, self.summary)
        self.assertEqual(rebuilt["skipped"], {"value-truncated": 1, "text-truncated": 2})
        for _ in range(2):
            refreshed = build_search_index(self.run_dir, self.summary, mode="incremental", analysis_ids=[analysis_id])
            self.assertEqual(refreshed["skipped"], rebuilt["skipped"])
            self.assertEqual(refreshed["skipped_fields"], rebuilt["skipped_fields"])


if __name__ == "__main__":
    unittest.main()
