"""Search results against a brute-force reference over generated Korean and English rows.

The reference is ``normalize("NFC", value).casefold()`` and ``in``, the comparison
docs/rapidtriage-known-limitations.md (Search And OCR) promises for unified search.
"""

from __future__ import annotations

import json
import random
import tempfile
import unicodedata
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core.artifact_profiles import hoist_constant_blocks
from rapidtriage.core.case_db import open_case_database
from rapidtriage.core.run.persist import CASE_DB_FILE_NAME
from rapidtriage.core.search import run_unified_search

WORDS = (
    "급여대장", "급여대장을", "2024급여", "홍길동이송금했다", "진정서(배○현)", "ㅋㅋㅋ", "가각간", "漢字検索",
    "PowerShell", "powershell.exe", "KIM.LEE+tag@Example.com", "010-1234-5678", "+82-10-1234-5678",
    "C:\\Users\\kim\\문서\\급여.xlsx", "\\\\server\\공유$\\a_b%c.txt", "https://ex.com/a?b=c&d=%EA%B0%80",
    "straße", "STRASSE", "ﬁle", "İstanbul", "Ångström", "ИП", "Иванов", "ΟΔΟΣ", "ｶﾅ", "ＡＢＣ",
    "₿0.5", "송금₿0.5", "오케이🥲좋아", "don't", '"인용"', "tab\tkim", "line\nkim", "1,234,567원", "Ი",
)
JOINERS = (" ", "", " / ", "을 ")


def reference(value: str) -> str:
    return unicodedata.normalize("NFC", value).casefold()


def generated_text(source: random.Random, words: int = 5) -> str:
    chosen = [source.choice(WORDS) for _ in range(source.randint(1, words))]
    return source.choice(JOINERS).join(unicodedata.normalize("NFD", word) if source.random() < 0.3 else word for word in chosen)


def generated_keyword(source: random.Random, texts: list[str]) -> str:
    text = unicodedata.normalize("NFC", source.choice(texts))
    start = source.randrange(len(text))
    keyword = text[start : start + source.randint(1, 9)].strip()
    return source.choice((str, str, str.upper, str.lower, lambda value: unicodedata.normalize("NFD", value)))(keyword)


class UnifiedSearchReferenceTests(unittest.TestCase):
    def indexed_run(self, texts: list[str]) -> dict[str, object]:
        """A run whose artifact rows hold ``texts``, imported into its case DB."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        rows = [{"artifact_type": "sample-row", "path": f"{index}.dat", "details": {"message": text}} for index, text in enumerate(texts)]
        output = root / "rows.json"
        output.write_text(json.dumps({"artifacts": rows}, ensure_ascii=False), encoding="utf-8")
        db_path = root / CASE_DB_FILE_NAME
        summary = {"root": str(root), "output_dir": str(root), "outputs": {"artifacts_sample": str(output), "case_db": str(db_path)}}
        open_case_database(db_path).import_run_output(summary, case_id="reference", hash_files=False)
        return summary

    def found(self, summary: dict[str, object], keyword: str) -> set[int]:
        result = run_unified_search(summary, [keyword], sources=["artifacts"], limit=0, include_ocr=False, include_analysis=False, scan_budget_seconds=0)
        self.assertEqual(result["backend"], "fts", result.get("index_error"))
        return {int(match["pointer"].rsplit("/", 1)[1]) for match in result["matches"]}

    def test_a_symbol_newer_than_the_sqlite_unicode_tables_is_found_inside_a_word(self) -> None:
        texts = ["송금₿0.5", "오케이🥲좋아", "무관"]
        summary = self.indexed_run(texts)
        for keyword, expected in (("₿0.5", {0}), ("🥲좋아", {1}), ("🥲", {1})):
            with self.subTest(keyword=keyword):
                self.assertEqual(self.found(summary, keyword), expected)

    def test_a_character_with_a_longer_caseless_form_is_found(self) -> None:
        texts = ["Hauptstraße 7", "HAUPTSTRASSE 7", "secret ﬁle.txt", "무관"]
        summary = self.indexed_run(texts)
        for keyword, expected in (("straße", {0, 1}), ("strasse", {0, 1}), ("straße 7", {0, 1}), ("secret file", {2}), ("file", {2})):
            with self.subTest(keyword=keyword):
                self.assertEqual(self.found(summary, keyword), expected)

    def test_text_past_the_fts5_token_size_is_found(self) -> None:
        texts = ["가" * 11000 + "끝단어", "ab" * 17000 + "zq77", "무관"]
        summary = self.indexed_run(texts)
        self.assertEqual(self.found(summary, "끝단어"), {0})
        self.assertEqual(self.found(summary, "zq77"), {1})

    def test_the_index_finds_every_row_the_reference_finds(self) -> None:
        source = random.Random(20261223)
        texts = [generated_text(source) for _ in range(60)]
        summary = self.indexed_run(texts)
        for _ in range(120):
            keyword = generated_keyword(source, texts)
            if not keyword:
                continue
            expected = {index for index, text in enumerate(texts) if reference(keyword) in reference(text)}
            with self.subTest(keyword=keyword):
                self.assertEqual(expected - self.found(summary, keyword), set())


class CaseSearchReferenceTests(unittest.TestCase):
    """``case-search`` answers against the imported rows."""

    def import_texts(self, texts: list[str], indicators: list[str] | None = None) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        data = {
            "artifacts_sample": {"artifacts": [{"artifact_type": "sample-row", "path": f"a{i}", "details": {"message": t}} for i, t in enumerate(texts)]},
            "files": {"candidates": [{"path": f"f{i}/{t}", "extension": ".txt"} for i, t in enumerate(texts)]},
            "timeline": {"events": [{"timestamp": "2024-05-01T00:00:00+00:00", "event_type": "sample", "path": f"t{i}", "summary": t} for i, t in enumerate(texts)]},
            "indicators": {"indicators": [{"type": "url", "value": value} for value in indicators or []]},
        }
        outputs = {}
        for name, payload in data.items():
            output = root / f"{name}.json"
            output.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
            outputs[name] = str(output)
        self.database = open_case_database(root / "case.db")
        self.database.import_run_output({"root": str(root), "output_dir": str(root), "outputs": outputs}, case_id="case", hash_files=False)

    def search(self, *keywords: str, **options) -> dict[str, object]:
        return self.database.search_case(case_id="case", keywords=list(keywords), **options)

    def test_every_row_the_reference_finds_is_found_with_its_keywords(self) -> None:
        source = random.Random(7)
        texts = [generated_text(source).replace("\\", "/") for _ in range(25)]
        self.import_texts(texts)
        with self.database.connect() as connection:
            first = {name: connection.execute(f"SELECT MIN(id) FROM {table}").fetchone()[0] for name, table in (("artifacts", "artifact"), ("files", "file_record"), ("timeline", "event"))}
        missing = []
        for _ in range(40):
            keywords = [keyword for keyword in (generated_keyword(source, texts), generated_keyword(source, texts)) if keyword]
            result = self.search(*keywords, limit=1000)
            for name, base in first.items():
                found = {int(match["target_id"]) - base: {reference(word) for word in match["matched_keywords"]} for match in result["matches"] if match["source"] == name}
                for index, text in enumerate(texts):
                    expected = {reference(keyword) for keyword in keywords if reference(keyword) in reference(text)}
                    if expected - found.get(index, set()):
                        missing.append((name, keywords, text))
        self.assertEqual(missing, [])

    def test_a_hit_on_the_exact_word_does_not_hide_the_word_inside_others(self) -> None:
        self.import_texts(["급여 대장", "2024급여대장을 보냄", "무관"])
        result = self.search("급여")
        self.assertEqual(result["summary"]["source_counts"], {"artifacts": 2, "files": 2, "timeline": 2})
        self.assertEqual(result["summary"]["keyword_counts"], {"급여": 6})

    def import_documents(self, texts: list[str]) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        paths = [root / f"{index}.txt" for index in range(len(texts))]
        for path, text in zip(paths, texts):
            path.write_text(text, encoding="utf-8")
        output = root / "docs.json"
        output.write_text(json.dumps({"candidates": [{"path": str(path), "kind": "txt"} for path in paths]}), encoding="utf-8")
        self.database = open_case_database(root / "case.db")
        self.database.import_run_output({"root": str(root), "output_dir": str(root), "outputs": {"docs": str(output)}}, case_id="case", hash_files=False)

    def test_a_document_lists_every_keyword_it_holds(self) -> None:
        self.import_documents(["급여대장 " + "채움 " * 200 + "비밀번호 ab"])
        result = self.search("급여대장", "비밀번호", "ab", "없음")
        self.assertEqual(result["matches"][0]["matched_keywords"], ["급여대장", "비밀번호", "ab"])
        self.assertEqual(result["summary"]["keyword_counts"], {"급여대장": 1, "비밀번호": 1, "ab": 1, "없음": 0})

    def test_a_short_keyword_in_capital_letters_outside_a_z_is_found(self) -> None:
        self.import_documents(["поставщик ИП Иванов", "ип петров", "계약 AB", "무관"])
        for keyword, count in (("ИП", 2), ("ип", 2), ("ab", 1), ("계약", 1)):
            with self.subTest(keyword=keyword):
                self.assertEqual(self.search(keyword)["summary"]["source_counts"], {"documents": count})

    def test_a_short_keyword_past_the_document_scan_budget_is_reported_as_partial(self) -> None:
        self.import_documents(["무관", "무관", "계약 AB"])
        with mock.patch("rapidtriage.core.case_db.search.documents.DOCUMENT_SUBSTRING_SCAN_BUDGET", 2):
            for keywords, partial in ((["계약"], True), (["계약 AB"], False)):
                with self.subTest(keywords=keywords):
                    result = self.search(*keywords)
                    plan = {row["source"]: row for row in result["large_case_search_plan"]["sources"]}
                    self.assertEqual(plan["documents"]["partial_coverage_warning"], partial)
                    self.assertEqual("일부 행만 검색했습니다: 문서" in " ".join(result["warnings"]), partial)
                    self.assertEqual("documents" in result["reportability_decision"]["partial_sources"], partial)

    def test_a_source_filter_is_applied_before_the_window_is_cut(self) -> None:
        self.import_texts(["evil evil evil"] * 20, indicators=["https://long.example/" + "a/" * 40 + "evil"])
        with mock.patch("rapidtriage.core.case_db.database.case_database.CASE_SEARCH_STABLE_WINDOW", 5):
            result = self.search("evil", sources=["indicators"], limit=3)
            self.assertEqual([match["source"] for match in result["matches"]], ["indicators"])
            self.assertEqual(self.search("evil", sources=["artifacts"], limit=3)["summary"]["source_counts"], {"artifacts": 3})

    def test_a_value_every_row_of_a_type_shares_is_found(self) -> None:
        rows = [{"provider": "p", "artifact_type": "browser-history", "path": f"/ev/{i}", "details": {
            "title": "공유제목단어", "user": "alice", "visit": f"v{i}", "coverage_status": "boilerplate-text"}} for i in range(4)]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            hoisted, profiles = hoist_constant_blocks(rows)
            self.assertNotIn("title", hoisted[0]["details"])
            output = root / "rows.json"
            output.write_text(json.dumps({"artifacts": hoisted, "artifact_type_profiles": profiles}, ensure_ascii=False), encoding="utf-8")
            db_path = root / CASE_DB_FILE_NAME
            summary = {"root": str(root), "output_dir": str(root), "outputs": {"artifacts_browser": str(output), "case_db": str(db_path)}}
            database = open_case_database(db_path)
            database.import_run_output(summary, case_id="case", hash_files=False)
            for keyword, expected in (("공유제목단어", 4), ("alice", 4), ("v2", 1), ("boilerplate-text", 0)):
                with self.subTest(keyword=keyword):
                    self.assertEqual(len(self.found_web(summary, keyword)), expected)
                    result = database.search_case(case_id="case", keywords=[keyword])
                    self.assertEqual(result["summary"]["match_count"], expected)

    def found_web(self, summary: dict[str, object], keyword: str) -> list[object]:
        result = run_unified_search(summary, [keyword], sources=["web"], include_ocr=False, include_analysis=False)
        self.assertEqual(result["backend"], "fts", result.get("index_error"))
        return result["matches"]
    def test_a_keyword_the_index_cannot_look_up_is_disclosed_as_a_bounded_scan(self) -> None:
        self.import_texts(["★ 중요", "무관"])
        plan = {row["source"]: row for row in self.search("★")["large_case_search_plan"]["sources"]}
        self.assertEqual(self.search("★")["summary"]["source_counts"], {"artifacts": 1, "files": 1, "timeline": 1})
        self.assertIsNotNone(plan["artifacts"]["scan_candidate_limit"])
        self.assertTrue(any("★" in note for note in plan["artifacts"]["notes"]))

    def test_every_page_of_a_bounded_scan_is_cut_from_the_rows_of_the_first_page(self) -> None:
        self.import_texts(["★ 가", "★ 나", "★ 다", "무관", "★ 라", "★ 마", "★ 바"])
        cursors = "rapidtriage.core.case_db.search.cursors"
        with mock.patch(f"{cursors}.CASE_DB_SEARCH_MIN_SCAN_ROWS", 1), mock.patch(f"{cursors}.CASE_DB_SEARCH_SCAN_OVERSAMPLE", 1):
            shown: list[tuple[str, str]] = []
            limits: list[int] = []
            pools: list[int] = []
            cursor = ""
            while len(limits) < 20:
                result = self.search("★", limit=2, cursor=cursor)
                shown.extend((match["source"], match["target_id"]) for match in result["matches"])
                limits.append(result["options"]["scan_candidate_limit"])
                pools.append(result["summary"]["total_returnable_count"])
                cursor = result["summary"]["next_cursor"]
                if not cursor:
                    break
        self.assertEqual(set(limits), {3})
        self.assertEqual(len(set(pools)), 1)
        self.assertEqual(len(shown), len(set(shown)))
        self.assertEqual(len(shown), pools[0])
        self.assertGreater(len(limits), 2)

    def test_pages_past_the_stable_window_are_cut_from_the_first_page_pool(self) -> None:
        self.import_texts([f"evil {index}" for index in range(12)])
        with mock.patch("rapidtriage.core.case_db.database.case_database.CASE_SEARCH_STABLE_WINDOW", 5):
            shown: list[tuple[str, str]] = []
            pools: list[int] = []
            cursor = ""
            while len(pools) < 30:
                result = self.search("evil", limit=2, cursor=cursor)
                shown.extend((match["source"], match["target_id"]) for match in result["matches"])
                pools.append(result["summary"]["total_returnable_count"])
                cursor = result["summary"]["next_cursor"]
                if not cursor:
                    break
        self.assertEqual(set(pools), {15})
        self.assertEqual(len(shown), len(set(shown)))
        self.assertEqual(len(shown), 15)
        self.assertIn("출처마다 앞 5건까지만 페이지로 넘겨 볼 수 있어", " ".join(result["warnings"]))


class ScanLimitTests(unittest.TestCase):
    """``limit`` counts the rows the result shows, on both backends."""

    def scan(self, rows: list[dict[str, object]], **options) -> list[str]:
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "files.json"
            output.write_text(json.dumps({"candidates": rows}, ensure_ascii=False), encoding="utf-8")
            result = run_unified_search(
                {"outputs": {"files": str(output)}}, ["급여"], sources=["files"], limit=2, include_ocr=False,
                include_analysis=False, scan_budget_seconds=0, **options,
            )
        self.assertEqual(result["backend"], "scan")
        return [match["path"] for match in result["matches"]]

    def test_rows_the_filters_drop_do_not_use_the_limit(self) -> None:
        rows = [{"path": f"/ev/a/급여{index}.pdf"} for index in range(5)] + [{"path": f"/ev/b/급여{index}.docx"} for index in range(3)]
        self.assertEqual(self.scan(rows, extensions=["docx"]), ["/ev/b/급여0.docx", "/ev/b/급여1.docx"])
        self.assertEqual(self.scan(rows, path_contains="/b/"), ["/ev/b/급여0.docx", "/ev/b/급여1.docx"])

    def test_hidden_known_good_rows_do_not_use_the_limit(self) -> None:
        rows = [{"path": f"/ev/급여{index}.pdf", "known_good_status": "known-good-feed-match"} for index in range(5)]
        rows.append({"path": "/ev/급여장부.pdf"})
        self.assertEqual(self.scan(rows, hide_known_good=True), ["/ev/급여장부.pdf"])


if __name__ == "__main__":
    unittest.main()
