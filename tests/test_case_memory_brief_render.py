"""Token budgets and verdict notifications for case-memory briefs."""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.case_memory import (
    MemoryDraft,
    MemorySource,
    build_brief,
    estimate_tokens,
    write_entries,
)


class CaseMemoryBriefRenderTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = CaseDatabase(Path(temp.name) / "case.db")
        self.db.initialize()
        self.case_id = "sample"
        self.db.create_case(case_id=self.case_id)

    def write(self, drafts):
        with self.db.write_transaction() as conn:
            return write_entries(conn, self.case_id, drafts, author="operator")

    def brief(self, **options):
        with closing(sqlite3.connect(self.db.path)) as conn:
            return build_brief(conn, self.case_id, **options)

    def test_stale_source_warnings_fit_minimum_budget(self):
        sources = [
            MemorySource("analysis", "sample", f"/rows/{n}", "analysis_row", f"sample/{n}", "a" * 64)
            for n in range(5)
        ]
        self.write([MemoryDraft("fact", "sample", sources=[source]) for source in sources])
        for source in sources:
            self.db.mark_review(case_id=self.case_id, target_type=source.target_type,
                                target_id=source.target_id, status="excluded", reviewer="sample-reviewer")

        brief = self.brief(budget=500)
        self.assertEqual(len(brief["stale"]), 5)
        self.assertEqual(estimate_tokens(brief["text"]), brief["estimated_tokens"])
        self.assertLessEqual(brief["estimated_tokens"], 500)
        self.assertIn("판정 변경 5건", brief["text"])
        displayed = brief["text"].count("작성 당시")
        self.assertIn(f"외 {5 - displayed}건", brief["text"])
        self.assertEqual(len(brief["entries"]) + brief["omitted_count"], 5)

    def test_since_summarizes_changes_that_exceed_the_budget(self):
        before = self.brief(budget=2000)["brief_id"]
        for batch in range(20):
            self.write([MemoryDraft("open_item", f"sample {batch}-{n} " + "메모" * 30) for n in range(50)])

        delta = self.brief(since=before, budget=2000)
        self.assertEqual(estimate_tokens(delta["text"]), delta["estimated_tokens"])
        self.assertLessEqual(delta["estimated_tokens"], 2000)
        self.assertEqual(len(delta["changes_since"]), 1000)
        shown = delta["text"].count(" → created ")
        self.assertGreater(shown, 0)
        self.assertEqual(delta["omitted_count"], 1000 - shown)
        self.assertIn(f"생략 {1000 - shown}건", delta["text"])
        self.assertIn("memory-brief", delta["text"])

    def test_since_reports_only_verdict_changes_after_the_note_and_watermark(self):
        before = self.brief()["brief_id"]
        source = MemorySource("analysis", "sample", "/rows/5", "analysis_row", "sample/5", "a" * 64)
        mark = dict(case_id=self.case_id, target_type=source.target_type, target_id=source.target_id)
        self.db.mark_review(**mark, status="relevant", reviewer="operator")
        self.write([MemoryDraft("fact", "sample", sources=[source])])

        created = self.brief(since=before)
        self.assertEqual([change["type"] for change in created["changes_since"]], ["memory"])
        self.db.mark_review(**mark, status="excluded", reviewer="operator")
        stale = self.brief(since=created["brief_id"])
        self.assertEqual([(c["was"], c["now"]) for c in stale["changes_since"]], [("relevant", "excluded")])

        self.db.mark_review(**mark, note="additional tag check", reviewer="operator")
        edited = self.brief(since=stale["brief_id"])
        self.assertEqual(edited["changes_since"], [])
        self.db.mark_review(**mark, status="relevant", reviewer="second-operator")
        restored = self.brief(since=edited["brief_id"])
        self.assertEqual([(c["was"], c["now"], c["by"]) for c in restored["changes_since"]],
                         [("excluded", "relevant", "second-operator")])
