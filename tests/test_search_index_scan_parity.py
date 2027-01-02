"""Unified search promises the same matches from the case DB index as from a scan of the outputs."""

from __future__ import annotations

import json
import re
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.run.persist import CASE_DB_FILE_NAME, build_run_case_db
from rapidtriage.core.search import run_unified_search
from tests.test_invalid_unicode_names import NAMES, PAIR

FILES = [
    {
        "path": f"C:/Users/kim/{name}", "name": name, "extension": Path(name).suffix, "size": 1000 + number, "categories": ["documents"],
        "modified_at": f"2024-05-0{number + 1}T10:20:30+00:00", "file_signature": {"detected": kind, "mismatch": number == 1},
    }
    for number, (name, kind) in enumerate((("급여대장.xlsx", "zip-ooxml"), ("photo.jpg", "windows-pe"), ("메모.txt", "text")))
]
EVENTS = [
    {
        "timestamp": f"2024-05-0{number + 1}T00:00:00Z", "timestamp_kind": "visited", "timezone": "UTC", "event_type": "browser-visit",
        "source": "artifacts", "path": "C:/Users/kim/History", "summary": f"visit {number}",
        "details": {"title": title, "url": f"https://bank{number}.example/이체?id={number}", "source_record": {"row_index": number}},
        "labels": ["visited", "last-visit"], "record_key": f"History|row={number}|",
    }
    for number, title in enumerate(("인터넷뱅킹 이체 완료", "Straße \"quoted\" title", "세 번째"))
]
FILES += [{"path": f"C:\\ev\\{name}", "name": name, "extension": Path(name).suffix, "size": 1, "categories": ["documents"]} for name in NAMES]
EVENTS += [{**EVENTS[0], "path": f"C:\\ev\\{name}", "event_type": "file-opened", "summary": f"opened {name}", "details": {"title": name}} for name in NAMES]


class IndexScanParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.output_dir = Path(folder.name).resolve() / "run"
        cls.output_dir.mkdir()
        outputs = {"files": str(cls.output_dir / "files.json"), "timeline": str(cls.output_dir / "timeline.json")}
        (cls.output_dir / "files.json").write_text(json.dumps({"command": "files", "candidates": FILES}), encoding="utf-8")
        (cls.output_dir / "timeline.json").write_text(json.dumps({"command": "timeline", "events": EVENTS}), encoding="utf-8")
        record = build_run_case_db(cls.output_dir, outputs, root="C:/")
        assert record["status"] == "completed", record
        cls.summary = {"root": "C:/", "outputs": {**outputs, "case_db": str(cls.output_dir / CASE_DB_FILE_NAME)}}

    def search(self, keyword: str, *, index: bool, limit: int = 500) -> dict[str, object]:
        payload = run_unified_search(self.summary, [keyword], include_ocr=False, use_case_db=index, limit=limit)
        self.assertEqual(payload["backend"], "fts" if index else "scan")
        return payload

    def test_regex_uses_unicode61_candidates_without_losing_dotless_i(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = root / "files.json"
            names = ["shell", "ſhell", "Kim", "fıle", "fİle", "file", "ordinary"]
            rows = [{"name": name, "path": f"C:/data/{name}"} for name in names]
            files.write_text(json.dumps({"command": "files", "candidates": rows}), encoding="utf-8")
            outputs = {"files": str(files)}
            self.assertEqual(build_run_case_db(root, outputs, root="C:/")["status"], "completed")
            outputs["case_db"] = str(root / CASE_DB_FILE_NAME)
            for pattern, count in (("shell", 2), ("kim", 1), ("file", 3)):
                scan, indexed = [
                    run_unified_search({"outputs": outputs}, [pattern], sources=["files"], search_mode="regex",
                                       include_ocr=False, use_case_db=use_index)
                    for use_index in (False, True)
                ]
                self.assertEqual(indexed["backend"], "fts")
                self.assertEqual(len(scan["matches"]), count)
                self.assertEqual([r["pointer"] for r in indexed["matches"]], [r["pointer"] for r in scan["matches"]])
                self.assertEqual(indexed["scanned"]["files"]["rows"], count)

    def test_verbose_regex_optional_letters_are_not_required_by_fts(self) -> None:
        for pattern in ("(?x)급여표 ?대장", "(?x)(임시) # optional\n ?급여대장"):
            hits = []
            for indexed in (False, True):
                result = run_unified_search(self.summary, [pattern], sources=["files"], search_mode="regex",
                                            include_ocr=False, use_case_db=indexed)
                self.assertEqual(result["backend"], "fts" if indexed else "scan")
                hits.append([row["pointer"] for row in result["matches"]])
            self.assertEqual(hits, [["/candidates/0"], ["/candidates/0"]])

    def test_every_word_and_word_part_of_a_row_gives_the_same_matches(self) -> None:
        words = {word for row in [*FILES, *EVENTS] for word in re.findall(r"[^\s\"{}\[\],]+", json.dumps(row, ensure_ascii=False))}
        words |= {word[1:-1] for word in words if len(word) > 4} | {"STRASSE", "이체 완료"}
        for word in sorted(words):
            with self.subTest(word=word):
                found = [[(m["source"], m["pointer"], m["metadata"]) for m in self.search(word, index=index)["matches"]] for index in (True, False)]
                self.assertEqual(found[0], found[1])
        self.assertEqual(len(self.search("windows-pe", index=True)["matches"]), 1)
        self.assertEqual(len(self.search("뱅킹", index=True)["matches"]), 1)

    def test_a_name_that_is_not_valid_unicode_is_found_and_told_from_its_plain_text(self) -> None:
        for index in (True, False):
            for keyword in ("doc%ud800", "doc\ud800"):
                matches = self.search(keyword, index=index)["matches"]
                expected = sorted((source, f"C:\\ev\\{name}") for source in ("files", "timeline") for name in PAIR)
                self.assertEqual(sorted((match["source"], match["path"]) for match in matches), expected)

    def test_a_result_is_truncated_only_when_a_further_match_was_left_out(self) -> None:
        for index in (True, False):
            for limit, cut in ((2, True), (3, False), (4, False)):
                with self.subTest(index=index, limit=limit):
                    payload = self.search("browser-visit", index=index, limit=limit)
                    self.assertEqual((len(payload["matches"]), payload["truncated"]), (min(limit, 3), cut))
                    self.assertEqual(payload["truncated_reasons"], ["limit"] if cut else [])
                    self.assertEqual(any("건을 넘어" in text for text in payload["warnings"]), cut)

    def test_an_index_of_an_older_version_says_what_it_misses_and_what_to_do(self) -> None:
        self.assertEqual(self.search("뱅킹", index=True)["warnings"], [])
        database = CaseDatabase(self.output_dir / CASE_DB_FILE_NAME)
        with database.connect() as connection:
            saved = connection.execute("SELECT key, value FROM schema_info WHERE key LIKE 'import_revision:%'").fetchall()
            connection.execute("DELETE FROM schema_info WHERE key LIKE 'import_revision:%'")
        payload = self.search("뱅킹", index=True)
        self.assertEqual(payload["matches"], [])
        (warning,) = payload["warnings"]
        self.assertIn("--rebuild-search-indexes", warning)
        self.assertIn(str(self.output_dir / CASE_DB_FILE_NAME), warning)
        database.rebuild_search_indexes("run")
        payload = self.search("뱅킹", index=True)
        self.assertEqual((len(payload["matches"]), payload["warnings"]), (1, []))
        self.assertEqual(len(saved), 1)


if __name__ == "__main__":
    unittest.main()
