"""The case-DB report export says when its item cap cut the selection, and reads its targets without a query per mark."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core.case_db import open_case_database
from rapidtriage.core.sample_case import run_sample_workflow


class CaseDbExportScopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory()
        run_sample_workflow(Path(cls.temp.name) / "sample", read_only=True)
        cls.database_path = Path(cls.temp.name) / "sample" / "run-output" / "rapidtriage-case.db"
        cls.database = open_case_database(cls.database_path)
        with sqlite3.connect(cls.database_path) as connection:
            artifacts = [str(row[0]) for row in connection.execute("SELECT id FROM artifact ORDER BY id LIMIT 12")]
            events = [str(row[0]) for row in connection.execute("SELECT id FROM event ORDER BY id LIMIT 3")]
        targets = [{"target_type": "artifact", "target_id": target_id} for target_id in artifacts]
        cls.database.mark_reviews_batch(
            case_id="run-output", targets=targets[:8], status="relevant", include_in_report=True, reviewer="kim"
        )
        cls.database.mark_reviews_batch(
            case_id="run-output", targets=targets[8:], status="needs-review", include_in_report=True, reviewer="kim"
        )
        cls.database.mark_reviews_batch(
            case_id="run-output",
            targets=[{"target_type": "event", "target_id": target_id} for target_id in events],
            status="relevant",
            include_in_report=True,
            reviewer="kim",
        )
        # WHY: a second version of one verdict mark, so the export's history read has more than one row per target.
        cls.database.mark_review(
            case_id="run-output", target_type="artifact", target_id=artifacts[0], status="relevant", note="다시 봄",
            include_in_report=True, reviewer="lee",
        )
        cls.selected = len(artifacts) + len(events)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()

    def test_a_capped_export_reports_the_whole_selection_and_that_it_was_cut(self) -> None:
        export = self.database.export_reviewed_items(case_id="run-output", max_items=5)
        summary = export["summary"]
        self.assertEqual(len(export["items"]), 5)
        # WHY: the 5,000 cap used to cut the verdict list silently: the counts described only the exported rows.
        self.assertEqual(
            (summary["exported_item_count"], summary["matched_item_count"], summary["max_items"], summary["truncated"]),
            (5, self.selected, 5, True),
        )
        self.assertEqual(summary["review_status_counts"], {"relevant": 11, "needs-review": 4})
        self.assertEqual(sum(summary["verification_status_counts"].values()), self.selected)
        markdown = export["report_generation_package"]["markdown_document"]
        self.assertIn(f"선택된 보고서 후보: {self.selected}건 (이 내보내기에는 앞의 5건만 담음;", markdown)
        # WHY: the examiner reads this evidence report body; its labels are Korean like the rest of the report (r16 #8).
        self.assertNotIn("Selected report candidates", markdown)

    def test_an_uncut_export_says_so(self) -> None:
        summary = self.database.export_reviewed_items(case_id="run-output")["summary"]
        self.assertEqual((summary["exported_item_count"], summary["matched_item_count"], summary["truncated"]), (15, 15, False))

    def test_the_export_reads_targets_and_histories_per_type_not_per_mark(self) -> None:
        statements: list[str] = []
        real_connect = sqlite3.connect

        def traced_connect(*args: object, **kwargs: object) -> sqlite3.Connection:
            connection = real_connect(*args, **kwargs)
            connection.set_trace_callback(statements.append)
            return connection

        with mock.patch("rapidtriage.core.case_db.database.sqlite3.connect", traced_connect):
            export = self.database.export_reviewed_items(case_id="run-output")
        history_reads = [sql for sql in statements if "FROM review_mark_history" in sql or "JOIN review_mark_history" in sql]
        artifact_reads = [sql for sql in statements if "FROM artifact" in sql and "WHERE" in sql and "case_id" in sql]
        # WHY: two queries per exported verdict mark before (15 marks: 15 history reads, 15 target reads).
        self.assertLessEqual(len(history_reads), 2)
        self.assertLessEqual(len(artifact_reads), 2)
        histories = {item["target_id"]: item["review_history"] for item in export["items"] if item["target_type"] == "artifact"}
        self.assertTrue(any(len(rows) >= 2 for rows in histories.values()))
        for rows in histories.values():
            self.assertEqual([row["version"] for row in rows], sorted(row["version"] for row in rows))
        self.assertTrue(all(item["source"] != "unknown" for item in export["items"]))


if __name__ == "__main__":
    unittest.main()
