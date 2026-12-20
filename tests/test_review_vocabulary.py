"""The review vocabulary has one source: ``rapidtriage/core/review_vocabulary.json``.

The 보고 checklist (``api/app/run_review.py``), the undo comparison (``core/case_db/review_undo.py``)
and the console (``frontend/src/contracts/reviewVocabulary.ts``) all read it; the console side is
covered by ``reviewVocabulary.test.ts``.
"""

from __future__ import annotations

import json
import unittest
from importlib import resources
from pathlib import Path

CONTRACT = Path(__file__).resolve().parent.parent / "rapidtriage" / "core" / "review_vocabulary.json"


def load_contract() -> dict[str, object]:
    return json.loads(CONTRACT.read_text(encoding="utf-8"))


class ReviewVocabularyContractTests(unittest.TestCase):
    def test_contract_ships_inside_the_package(self) -> None:
        self.assertTrue(resources.files("rapidtriage.core").joinpath("review_vocabulary.json").is_file())

    def test_python_vocabulary_is_the_contract(self) -> None:
        from rapidtriage.core import review_vocabulary

        contract = load_contract()
        self.assertEqual(review_vocabulary.VERDICT_SHOWN_AS, contract["verdict_statuses"])
        self.assertEqual(review_vocabulary.VERDICT_STATUSES, frozenset(contract["verdict_statuses"]))
        self.assertEqual(review_vocabulary.UNNAMED_REVIEWERS, frozenset(contract["unnamed_reviewers"]))

    def test_checklist_counts_every_contract_verdict_by_an_unnamed_reviewer(self) -> None:
        from rapidtriage.api.app import run_review

        contract = load_contract()
        for status in contract["verdict_statuses"]:
            for reviewer in contract["unnamed_reviewers"]:
                with self.subTest(status=status, reviewer=reviewer):
                    counts = {"included": 0, "included_bookmarks": 0, "relevant_left_out": 0, "unnamed": 0, "unnamed_included": 0}
                    reviewers: dict[str, int] = {}
                    run_review._tally(
                        counts, reviewers, status=status, included=True, decided_by=f" {reviewer} ", count=2, bookmark=False
                    )
                    self.assertEqual((counts["unnamed"], counts["unnamed_included"], reviewers), (2, 2, {"": 2}))
        counts = {"included": 0, "included_bookmarks": 0, "relevant_left_out": 0, "unnamed": 0, "unnamed_included": 0}
        reviewers = {}
        run_review._tally(counts, reviewers, status="unreviewed", included=False, decided_by="", count=1, bookmark=False)
        run_review._tally(counts, reviewers, status="relevant", included=False, decided_by="kim", count=1, bookmark=False)
        self.assertEqual((counts["unnamed"], reviewers), (0, {"kim": 1}))

    def test_undo_reads_each_stored_status_as_the_console_shows_it(self) -> None:
        from rapidtriage.core.case_db.review_undo import _same_value

        for stored, shown in load_contract()["verdict_statuses"].items():
            with self.subTest(stored=stored):
                self.assertTrue(_same_value("status", shown, stored))
        self.assertFalse(_same_value("status", "relevant", "excluded"))


if __name__ == "__main__":
    unittest.main()
