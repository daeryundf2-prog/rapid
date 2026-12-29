import unittest
from pathlib import Path

from rapidtriage.core.search_index.flatteners import flatten_doc
from rapidtriage.core.search_index.row_values import BuildContext, doc_time


class SearchEvidenceTests(unittest.TestCase):
    def test_modified_time_requires_evidence_origin(self):
        ctx = BuildContext(Path(), [], lambda *_: "", {})
        row = dict(path="sample.txt", modified_at="2025-05-28T09:00:00+09:00")
        for origin in ("acquisition-copy", "", "filesystem", "listing"):
            doc = flatten_doc(ctx, 0, dict(row, modified_at_origin=origin), "결재완료")
            self.assertEqual(doc.times, [doc_time("2025-05-28T00:00:00Z", "", "modified")] if origin in ("listing", "filesystem") else [])

    def test_offset_only_applies_to_naive_timestamps(self):
        value = "2025-05-28T09:00:00"
        expected = doc_time(value + "+09:00", "", "modified")
        self.assertEqual(doc_time(value, "+09:00", "modified"), expected)
        self.assertEqual(doc_time(value + "+09:00", "-07:00", "modified"), expected)
        self.assertEqual(doc_time(value, "+09:60", "modified").wall, value)

    def test_sql_near_searches_to_end_of_indexed_text(self):
        import sqlite3

        from rapidtriage.core.search_index.engine.sql_functions import (
            register_functions,
        )

        db = sqlite3.connect(":memory:")
        register_functions(db)
        for repeats in (999, 1000, 5000):
            text = "승인 " * repeats + "중간 단계 검토 승인 확정"
            self.assertEqual(db.execute("SELECT sx_near(?, '승인', '확정', 1, 0)", (text,)).fetchone(), (1,))
        db.close()

    def test_submillisecond_boundary_is_not_exact(self):
        from tests.test_search_redo import OutputTests

        run = OutputTests()
        run.setUp()
        self.addCleanup(run.doCleanups)
        run.save("files", candidates=[{"path": "sample", "fs_modified_at": "2025-05-28T00:00:00.0000001Z"}])
        run.build()
        result = run.query("time:[2025-05-28T00:00:00.0000005Z .. 2025-05-28T00:00:01Z]")
        self.assertFalse(result["page"]["total_exact"])
        self.assertIn("밀리초", " ".join(result["query"]["parsed"]["warnings"]))

    def test_near_span_uses_the_matching_pair(self):
        from rapidtriage.core.search_index.engine.rows import build_snippet

        text = "담당 " + "검토 ß " * 100 + "담당 확정"
        _, _, first = build_snippet(text, [("near", "담당"), ("near", "확정")], [], highlight=True,
                                    case_sensitive=False, near_terms=[("담당", "확정", 1)])
        self.assertEqual(first, text.rindex("담당"))

    def test_attachment_name_retains_original_spelling(self):
        import unicodedata

        from rapidtriage.core.docs.mail_text import attachment_at

        name = unicodedata.normalize("NFD", "보고.txt")
        self.assertEqual(attachment_at("[첨부: 보고.txt]\n본문", 15, [name]), name)

    def test_word_uses_ascii_case_and_unicode_boundaries(self):
        from rapidtriage.core.search_index.engine import sx_word

        self.assertEqual([sx_word(text, "Sim") for text in ("xSim ſim", "ſim", "가Sim", "Sim", "sIM")], [0, 0, 0, 1, 1])

    def test_long_first_alternative_precedes_shorter_later_hit(self):
        import re

        from rapidtriage.core.search_index.regex_guard import GuardedRegex

        text = "제출 " + "접수" + "가" * 480 + "반려 재심완료"
        for pattern in (r"접수.{480}반려|재심완료", r"접수.*반려|재심완료"):
            self.assertEqual(GuardedRegex(re.compile(pattern)).search(text), (3, 487))
