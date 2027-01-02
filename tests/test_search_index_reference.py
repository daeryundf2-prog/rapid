"""Search page answers against the generated rows they come from (plan search-2026-10-13 §3)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core.artifact_profiles import hoist_constant_blocks
from rapidtriage.core.search_index.build import build_search_index, index_meta
from rapidtriage.core.search_index.engine import (
    Budget,
    QueryRequest,
    SearchOptions,
    run_count,
    run_hashes,
    run_query,
)
from rapidtriage.core.search_index.schema import INDEX_FILE_NAME
from tests.search_index_fixture import write_analysis, write_kind


class IndexedRowsCase(unittest.TestCase):
    """A run with one artifact output, indexed."""

    def build(self, rows: list[dict[str, object]], kind: str = "sample", *, hoist: bool = False) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.run_dir = Path(temp.name) / "run"
        self.run_dir.mkdir()
        rows = [{"artifact_type": "sample-row", "path": f"/ev/{index}.dat", **row} for index, row in enumerate(rows)]
        rows, profiles = hoist_constant_blocks(rows) if hoist else (rows, None)
        output = write_kind(self.run_dir, kind, rows, profiles=profiles)
        self.summary = {"root": "/ev", "output_dir": str(self.run_dir), "outputs": {f"artifacts_{kind}": str(output)}}
        self.index = self.run_dir / INDEX_FILE_NAME
        self.result = build_search_index(self.run_dir, self.summary)

    def query(self, q: str, **options) -> dict[str, object]:
        return run_query(self.index, index_meta(self.index) or {}, QueryRequest(q=q, **options), budget=Budget(15))

    def found(self, q: str, **options) -> list[int]:
        return sorted(int(row["locator"].rsplit("/", 1)[1]) for row in self.query(q, **options)["rows"])


class IndexedTextTests(IndexedRowsCase):
    def test_only_unresolved_exclusions_mark_the_returned_rows(self) -> None:
        tail = " 가" * 900
        self.build([
            {"artifact_type": "decision", "details": {"message": "승인 완료" + tail + "반려"}},
            {"artifact_type": "decision", "details": {"message": "승인 완료 반려" + tail}},
            {"artifact_type": "decision", "details": {"message": "승인 완료"}},
            {"details": {"message": "powershell hidden" + tail}},
        ])
        cases = [
            ("-반려", [0, 2, 3], [0, 3], False),
            ("-반려 -malware", [0, 2, 3], [0, 3], False),
            ("승인 -반려", [0, 2], [0], False),
            ('"승인 완료" AND NOT "반려"', [0, 2], [0], False),
            ("type:decision -(반려 OR malware)", [0, 2], [0], False),
            ("(승인 OR powershell) -re:/반./", [0, 2, 3], [0, 3], False),
            ("powershell -malware", [3], [3], False),
            ("승인 OR -반려", [0, 1, 2, 3], [3], False),
            ("type:decision (승인 OR -반려)", [0, 1, 2], [], True),
            ("type:decision 승인", [0, 1, 2], [], True),
            ("type:decision NOT NOT 승인", [0, 1, 2], [], True),
            ("type:decision -승인", [], [], True),
            ("type:decision -re:/승. 완료/", [], [], True),
            ("type:decision 미확인", [], [], False),
            ("type:decision (미확인 AND -승인)", [], [], True),
            ("-type:decision powershell", [3], [], True),
        ]
        counts = run_count(self.index, index_meta(self.index), [{"q": q} for q, *_ in cases], SearchOptions(), offset=0, budget=Budget(15))
        for (q, expected, flagged, exact), item in zip(cases, counts["items"], strict=True):
            with self.subTest(q=q):
                self.assertEqual((item["count"], item["count_exact"]), (len(expected), exact))
                for full in (False, True):
                    result = self.query(q, aggregates=full)
                    self.assertEqual([row["locator"] for row in result["rows"]], [f"/artifacts/{i}" for i in expected])
                    marks = [row["locator"] for row in result["rows"] if row["flags"]["exclusion_unverified"]]
                    self.assertEqual(marks, [f"/artifacts/{i}" for i in flagged])
                    notices = [text for text in item["warnings"] if "제외어" in text]
                    self.assertEqual([text for text in result["query"]["parsed"]["warnings"] if "제외어" in text], notices)
                    self.assertEqual(len(notices), int(bool(flagged)))
                    if notices:
                        self.assertIn(f"{len(flagged)}건", notices[0])
                    if full:
                        self.assertEqual(result["page"]["total_exact"], exact)
                        self.assertEqual(result["facets"]["exact"], exact)
                    else:
                        self.assertEqual(result["truncated"], not exact)

    def test_exclusion_count_is_for_the_result_across_pages(self) -> None:
        self.build([{"details": {"message": "powershell hidden " + "z" * 1300}}] * 10)
        for full in (False, True):
            page = self.query("powershell -malware", aggregates=full, limit=3)
            seen = []
            while True:
                self.assertTrue(any("10건" in note and "제외어" in note for note in page["query"]["parsed"]["warnings"]))
                seen.extend(row["locator"] for row in page["rows"] if row["flags"]["exclusion_unverified"])
                if not (cursor := page["page"]["next_cursor"]):
                    break
                page = self.query("powershell -malware", aggregates=full, limit=3, cursor=cursor)
            self.assertEqual(seen, [f"/artifacts/{i}" for i in range(10)])

    def test_exclusion_on_an_index_without_the_truncation_summary(self) -> None:
        self.build([{"details": {"message": "승인" + " 가" * 900}}])
        meta = index_meta(self.index)
        del meta["summary"]["truncated_by_domain"]
        result = run_query(self.index, meta, QueryRequest("승인 -반려"), budget=Budget(15))
        self.assertTrue(result["rows"][0]["flags"]["exclusion_unverified"])
        self.assertFalse(result["page"]["total_exact"])

    def test_interrupted_negative_keeps_checked_rows_inside_the_last_batch(self) -> None:
        from rapidtriage.core.search_index.engine.budget import Interrupted
        from rapidtriage.core.search_index.regex_guard import GuardedRegex, RowTimeout

        self.build([{"details": {"message": "검토용"}}] * 5)
        outcomes = [None, (0, 1), RowTimeout(), None, Interrupted("시간 한도")]
        with mock.patch.object(GuardedRegex, "search", side_effect=outcomes):
            result = self.query("검토용 NOT re:/제./")
        self.assertFalse(result["page"]["total_exact"])
        self.assertEqual(
            [(row["locator"], row["flags"]["exclusion_unverified"]) for row in result["rows"]],
            [("/artifacts/0", False), ("/artifacts/2", True), ("/artifacts/3", False)],
        )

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

    def test_a_literal_drive_path_does_not_match_another_drive_or_folder(self) -> None:
        self.build([
            {"path": r"C:\logs\current.txt"},
            {"path": "/ev/logs/current.txt"},
            {"path": r"D:\logs\current.txt"},
            {"path": "/ev/old/logs/current.txt"},
        ])
        for aggregates in (True, False):
            with self.subTest(aggregates=aggregates):
                self.assertEqual(self.found(r"path:C:\logs\current.txt", aggregates=aggregates), [0, 1])
                self.assertEqual(self.found("path:logs/current.txt", aggregates=aggregates), [0, 1, 2, 3])


class DisclosureTests(IndexedRowsCase):
    def warnings(self, q: str) -> str:
        return "\n".join(self.query(q)["query"]["parsed"]["warnings"])

    def test_a_keyword_of_a_kind_that_is_not_indexed_is_named(self) -> None:
        self.build([{"details": {"message": "포트 4624 열림", "logon": "4624", "blob": "0a1b2c3d" * 4 + "ff", "when": "2024-05-01T10:22:33Z"}}])
        for keyword, told in (
            ("4624", "5자리 이하 숫자"), ('"2024-05-01"', "값 전체가 시각"), ("0a1b2c3d", "24자 이상 16진수"),
            ("포트", ""), ("462400", ""), ("facade", ""), ("a1" * 32, ""),
        ):
            with self.subTest(keyword=keyword):
                self.assertEqual("값 전체가" in self.warnings(keyword), bool(told))
                self.assertIn(told, self.warnings(keyword))
        self.assertIn("정규식", self.warnings("없는낱말"))
        self.assertNotIn("정규식", self.warnings("포트"))

    def test_a_value_all_rows_of_a_large_type_share_is_named(self) -> None:
        rows = [{"details": {"message": f"행{index}", "vendor": "공통제조사", "owner": "소유\ud800자", "parser_name": "숨은파서"}} for index in range(4)]
        with mock.patch("rapidtriage.core.search_index.build_inputs.SMALL_TYPE_ROWS", 3):
            self.build(rows, hoist=True)
        self.assertEqual(self.found("행2"), [2])
        self.assertEqual(self.found("공통제조사"), [])
        self.assertIn("sample-row 유형의 모든 행에 있는 값(vendor)", self.warnings("공통제조"))
        self.assertNotIn("모든 행", self.warnings("숨은파서") + self.warnings("행2"))
        self.assertIn("sample-row 유형의 모든 행에 있는 값(owner)", self.warnings("소유%ud800자"))

    def test_an_outdated_index_gives_its_reasons_and_the_action(self) -> None:
        self.build([{"details": {"message": "행"}}])
        result = run_query(self.index, index_meta(self.index) or {}, QueryRequest(q="행"), budget=Budget(15), stale_reasons=["색인 형식이 바뀌었습니다"])
        self.assertEqual((result["index"]["stale"], result["index"]["stale_reasons"]), (True, ["색인 형식이 바뀌었습니다"]))
        self.assertTrue(any("색인 형식이 바뀌었습니다" in text and "다시 만드세요" in text for text in result["query"]["parsed"]["warnings"]))


class FacetTests(IndexedRowsCase):
    def test_a_facet_list_says_how_many_values_it_leaves_out(self) -> None:
        self.build([{"details": {"user_name": f"user{index:02d}", "message": "행"}} for index in range(23)])
        facets = self.query("행")["facets"]
        self.assertEqual((len(facets["actor"]), facets["unlisted_values"]["actor"], facets["unlisted_values"]["domain"]), (20, 3, 0))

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
    def test_cut_text_and_uncertain_clock_cannot_rule_each_other_out(self) -> None:
        self.build([{"details": {"message": "정상자료"}}])
        analysis_id = "20251018T000000-aaaaaaaa"
        write_analysis(self.run_dir, analysis_id, "ocr-batch", [
            {"path": "통지.png", "details": {"text": "가" * 35000 + "끝표시", "timestamp": "2025-05-28"}},
        ])
        build_search_index(self.run_dir, self.summary, mode="incremental", analysis_ids=[analysis_id])
        cases = [
            ("in:analysis 끝표시 time:2025-05-28", False),
            ("in:analysis NOT 끝표시 afterhours:true", False),
            ("in:analysis 끝표시 time:2024-05-28", True),
            ("in:files 끝표시 afterhours:true", True),
        ]
        counts = run_count(self.index, index_meta(self.index), [{"q": q} for q, _ in cases],
                           SearchOptions(), offset=0, budget=Budget(15))
        for (q, exact), item in zip(cases, counts["items"], strict=True):
            with self.subTest(q=q):
                page = self.query(q)["page"]
                self.assertEqual((page["total"], page["total_exact"]), (0, exact))
                self.assertEqual((item["count"], item["count_exact"]), (0, exact))
                self.assertEqual(self.query(q, aggregates=False)["truncated"], not exact)

    def test_cut_ocr_does_not_lower_totals_outside_its_scope(self) -> None:
        self.build([{"details": {"message": "정상자료"}}])
        analysis_id = "20251018T000000-aaaaaaaa"
        write_analysis(self.run_dir, analysis_id, "ocr-batch", [
            {"artifact_type": "ocr-batch-row", "path": "통지.png", "details": {"text": "가" * 35000 + "끝표시"}},
        ])
        build_search_index(self.run_dir, self.summary, mode="incremental", analysis_ids=[analysis_id])
        terms = [
            ("in:docs 끝표시", 0, True),
            ("type:sample-row 정상자료", 1, True),
            ("(in:docs OR in:artifacts) 정상자료", 1, True),
            ("in:media NOT (끝표시 AND in:docs)", 1, True),
            ("in:analysis 끝표시", 0, False),
            ("in:media NOT 끝표시", 1, False),
            ("in:docs OR 끝표시", 0, False),
        ]
        counts = run_count(self.index, index_meta(self.index), [{"q": q} for q, _, _ in terms],
                           SearchOptions(), offset=0, budget=Budget(15))
        for (q, count, exact), item in zip(terms, counts["items"], strict=True):
            with self.subTest(q=q):
                page = self.query(q)["page"]
                self.assertEqual((page["total"], page["total_exact"]), (count, exact))
                self.assertEqual((item["count"], item["count_exact"]), (count, exact))
                self.assertEqual(any("잘린 행" in text for text in item["warnings"]), not exact)

    def test_ocr_text_keeps_its_searchable_tail_after_refresh(self) -> None:
        self.build([{"details": {"message": "첨부"}}])
        analysis_id = "20251018T000000-aaaaaaaa"
        text = "가" * 31000 + "통지완료"
        write_analysis(self.run_dir, analysis_id, "ocr-batch", [
            {"artifact_type": "ocr-batch-row", "path": "통지.png", "details": {"text": text, "text_length": len(text)}},
        ])
        for mode in ("full", "incremental"):
            build_search_index(self.run_dir, self.summary, mode=mode, analysis_ids=[analysis_id])
            self.assertEqual(self.found("통지완료"), [0])
            self.assertTrue(self.query("통지완료")["page"]["total_exact"])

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
