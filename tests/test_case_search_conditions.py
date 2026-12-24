"""A search condition holds before the result limit cuts, and a condition nobody can meet is refused."""

from __future__ import annotations

import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.cli import main
from rapidtriage.core.case_db import CaseDatabase, CaseDatabaseError
from rapidtriage.core.case_db.database.case_database import CASE_SEARCH_STABLE_WINDOW
from rapidtriage.core.case_db.search import row_filter
from rapidtriage.core.search import SearchError, run_unified_search

ROWS = CASE_SEARCH_STABLE_WINDOW + 200


class CaseSearchConditionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        base = Path(temp.name)
        files = [{"path": f"/ev/invoice/invoice_{index:05d}.pdf", "extension": ".pdf", "size": 10} for index in range(ROWS)]
        rows = [
            {"artifact_type": "note", "path": f"/ev/{index}", "details": {"text": "invoice", "status": "deleted" if index == ROWS - 1 else "live"}}
            for index in range(ROWS)
        ]
        (base / "files.json").write_text(json.dumps({"command": "files", "candidates": files}), encoding="utf-8")
        (base / "notes.json").write_text(json.dumps({"command": "artifacts", "artifacts": rows}), encoding="utf-8")
        cls.summary = {
            "command": "run", "root": "/ev",
            "outputs": {"files": str(base / "files.json"), "artifacts_notes": str(base / "notes.json")},
        }
        cls.database = CaseDatabase(base / "case.db")
        cls.database.initialize()
        cls.database.import_run_output(cls.summary, case_id="C1", hash_files=False)
        cls.last_file = str(ROWS)
        cls.database.mark_review(
            case_id="C1", target_type="file_record", target_id=cls.last_file, status="relevant", verification_status="verified"
        )

    def found(self, **conditions: object) -> list[str]:
        result = self.database.search_case(case_id="C1", keywords=["invoice"], **conditions)
        self.assertEqual(result["warnings"], [])
        return [f"{match['target_type']}:{match['target_id']}" for match in result["matches"]]

    def test_a_marked_row_behind_the_first_window_is_found(self) -> None:
        expected = [f"file_record:{self.last_file}"]
        self.assertEqual(self.found(review_status="relevant"), expected)
        self.assertEqual(self.found(verification_status="verified"), expected)
        self.assertEqual(self.found(review_status="relevant", verification_status="unverified"), [])

    def test_unmarked_rows_leave_the_marked_one_out(self) -> None:
        found = self.found(review_status="unreviewed", sources=["files"], limit=0)
        self.assertEqual(len(found), ROWS - 1)
        self.assertNotIn(f"file_record:{self.last_file}", found)

    def test_a_metadata_condition_behind_the_first_window_is_found(self) -> None:
        self.assertEqual(self.found(metadata_filters=["status=deleted"]), [f"artifact:{ROWS}"])

    def test_rows_that_were_not_read_are_named(self) -> None:
        with mock.patch.object(row_filter.CaseRowFilter, "within_budget", autospec=True) as budget:
            budget.side_effect = lambda self, source, examined: examined < 5 or self.cut_sources.add(source) or False
            result = self.database.search_case(case_id="C1", keywords=["invoice"], metadata_filters=["status=deleted"], sources=["artifacts"])
        self.assertIn("일부 행만 검색했습니다: 아티팩트·지표", " ".join(result["warnings"]))

    def test_conditions_without_a_known_value_are_refused(self) -> None:
        for conditions in (
            {"sources": ["documnts"]}, {"sources": [" "]}, {"review_status": "relvant"}, {"review_status": ""},
            {"verification_status": "verifed"}, {"metadata_filters": [" "]},
        ):
            with self.subTest(conditions=conditions), self.assertRaises(CaseDatabaseError):
                self.database.search_case(case_id="C1", keywords=["invoice"], **conditions)
        for sources in (["documnts"], [" "]):
            with self.subTest(sources=sources), self.assertRaisesRegex(SearchError, "documents"):
                run_unified_search(self.summary, ["invoice"], sources=sources)
        docs = run_unified_search(self.summary, ["invoice"], sources=["docs"])
        self.assertEqual(docs["options"]["sources"], ["documents"])

    def test_every_source_the_console_offers_can_be_searched_and_saved(self) -> None:
        frontend = Path(__file__).resolve().parents[1] / "frontend" / "src" / "api"
        offered = re.search(r"SEARCH_SOURCES[^=]*= \[(.*?)\n\];", (frontend / "keywordPacks.ts").read_text(encoding="utf-8"), re.DOTALL)
        questions = (frontend / "questionSearch.ts").read_text(encoding="utf-8")
        chosen = re.search(r"SOURCE_OF_COLLECTION[^=]*= \{(.*?)\n\};", questions, re.DOTALL)
        sources = {
            *re.findall(r'id: "(\w+)"', offered.group(1)),
            *re.findall(r': "(\w+)"', chosen.group(1)),
            *re.findall(r'sources\.push\("(\w+)"\)', questions),
        }
        self.assertTrue({"documents", "web"} <= sources, sources)
        for scope in (*([source] for source in sorted(sources)), sorted(sources), []):
            with self.subTest(scope=scope):
                run_unified_search(self.summary, ["invoice"], sources=scope)
                saved = self.database.save_search(case_id="C1", name="범위", keywords=["invoice"], sources=scope)
                self.assertEqual(saved["filters"]["sources"], sorted(scope))
        with self.assertRaises(CaseDatabaseError):
            self.database.save_search(case_id="C1", name="범위", keywords=["invoice"], sources=["documnts"])

    def test_the_command_line_prints_the_warnings(self) -> None:
        with mock.patch.object(row_filter.CaseRowFilter, "within_budget", return_value=True), mock.patch(
            "rapidtriage.core.case_db.database.case_database.partial_search_warning", return_value="일부 행만 검색했습니다"
        ), mock.patch("builtins.print") as printed:
            main(["case-search", str(self.database.path), "--case-id", "C1", "-k", "invoice", "--review-status", "relevant"])
        lines = [str(call.args[0]) for call in printed.call_args_list]
        self.assertEqual(lines[:2], ["Case search matches: 1", "주의: 일부 행만 검색했습니다"])


if __name__ == "__main__":
    unittest.main()
