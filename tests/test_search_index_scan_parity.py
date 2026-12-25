"""Unified search promises the same matches from the case DB index as from a scan of the outputs."""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.cli import main
from rapidtriage.core import search_budget
from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.run.persist import CASE_DB_FILE_NAME, build_run_case_db
from rapidtriage.core.search import run_unified_search
from rapidtriage.core.search_budget import SCAN_BUDGET_ENV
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
INVENTORY = [
    {"path": f"C:/Users/kim/News/{name}", "name": name, "extension": Path(name).suffix, "size": 5, "categories": categories, "inventory_only": True}
    for name, categories in (("alt.2600.cardz.dbx", ["other"]), ("가로챈자료", []), ("interception", ["other"]))
]
EVENTS += [{**EVENTS[0], "path": f"C:\\ev\\{name}", "event_type": "file-opened", "summary": f"opened {name}", "details": {"title": name}} for name in NAMES]


class IndexScanParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.output_dir = Path(folder.name).resolve() / "run"
        cls.output_dir.mkdir()
        outputs = {"files": str(cls.output_dir / "files.json"), "timeline": str(cls.output_dir / "timeline.json")}
        (cls.output_dir / "files.json").write_text(json.dumps({"command": "files", "candidates": FILES, "inventory": INVENTORY}), encoding="utf-8")
        (cls.output_dir / "timeline.json").write_text(json.dumps({"command": "timeline", "events": EVENTS}), encoding="utf-8")
        record = build_run_case_db(cls.output_dir, outputs, root="C:/")
        assert record["status"] == "completed", record
        cls.summary = {"root": "C:/", "outputs": {**outputs, "case_db": str(cls.output_dir / CASE_DB_FILE_NAME)}}

    def search(self, keyword: str, *, index: bool, limit: int = 500) -> dict[str, object]:
        payload = run_unified_search(self.summary, [keyword], include_ocr=False, include_analysis=False, use_case_db=index, limit=limit)
        self.assertEqual(payload["backend"], "fts" if index else "scan")
        return payload

    def test_every_word_and_word_part_of_a_row_gives_the_same_matches(self) -> None:
        words = {word for row in [*FILES, *EVENTS, *(item["path"] for item in INVENTORY)] for word in re.findall(r"[^\s\"{}\[\],]+", json.dumps(row, ensure_ascii=False))}
        words |= {word[1:-1] for word in words if len(word) > 4} | {"STRASSE", "이체 완료"}
        for word in sorted(words):
            with self.subTest(word=word):
                found = [[(m["source"], m["pointer"], m["metadata"]) for m in self.search(word, index=index)["matches"]] for index in (True, False)]
                self.assertEqual(found[0], found[1])
        self.assertEqual(len(self.search("windows-pe", index=True)["matches"]), 1)
        self.assertEqual(len(self.search("뱅킹", index=True)["matches"]), 1)

    def test_a_file_outside_the_selected_categories_is_found_by_its_name(self) -> None:
        for index in (True, False):
            for keyword, position, kind in (("cardz", 0, "other"), ("챈자료", 1, "other"), ("INTERCEPTION", 2, "other")):
                with self.subTest(index=index, keyword=keyword):
                    [match] = self.search(keyword, index=index)["matches"]
                    self.assertEqual(("files", f"/inventory/{position}", kind), (match["source"], match["pointer"], match["kind"]))
                    self.assertEqual(INVENTORY[position], match["metadata"])

    def test_the_command_line_prints_why_a_result_is_not_complete(self) -> None:
        for budget, shown in (("0.000001", True), ("0", False)):
            output = io.StringIO()
            with self.subTest(budget=budget), patch.dict(os.environ, {SCAN_BUDGET_ENV: budget}), contextlib.redirect_stdout(output):
                summary = self.output_dir / "rapidtriage-run-summary.json"
                summary.write_text(json.dumps(self.summary), encoding="utf-8")
                main(["search", str(self.output_dir), "-k", "cardz", "--no-ocr", "--output", str(self.output_dir / "search.json")])
                self.assertEqual(shown, "시간 제한" in output.getvalue(), output.getvalue())

    def test_a_budget_below_one_clock_step_is_spent_at_once(self) -> None:
        """Windows: ``time.monotonic`` stands still for about 16 ms."""
        with patch.object(search_budget, "CLOCK_STEP_SECONDS", 0.015625), patch.object(search_budget.time, "monotonic", return_value=100.0):
            for seconds, scanned in ((0.000001, False), (0, True), (20, True)):
                with self.subTest(seconds=seconds):
                    budget = search_budget.SearchBudget(seconds)
                    self.assertEqual((budget.start_source("files").tick(), budget.truncated), (scanned, not scanned))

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
