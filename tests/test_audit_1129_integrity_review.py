"""Codex audit 2026-11-29, group A: review-write integrity and the evidence hash label.

* #2 (P1) an undo restores exactly the state before the version it undoes: a requested status
  that differs is refused and nothing is written, so the history never credits a verdict the
  write did not put back.
* #6 every persisted mark change advances the version token, so two editors who both saw the
  original state of an assignment-only mark cannot both write (the second gets a conflict).
* #7 renaming an applied tag is a change of the marks that carry it: their version advances
  (with a history row), so a name-based edit read before the rename is refused and no second
  tag with the old name appears.
* #8 clearing a row's only verdict answers the clear's real history version, and Z undoes it.
* #9 an evidence hash check records the algorithm it compared (MD5 / SHA-1 / SHA-256).
"""

from __future__ import annotations

import contextlib
import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.case_db import (
    CaseDatabase,
    ReviewConflictError,
    ReviewUndoVersionError,
    review_mark_history_entries,
    update_case_tag,
)
from tests.test_review_mark_conflict import (
    CASE_ID,
    HAS_FASTAPI,
    _history_count,
    _make_case_db,
    _row,
)

if HAS_FASTAPI:
    from fastapi.testclient import TestClient

    from rapidtriage.api.app import create_app
    from rapidtriage.api.app.run_review import hidden_mark_versions, review_map_entries
    from rapidtriage.core.case_db.run_locator import RunLocatorIndex
    from rapidtriage.core.jobs import RunJobStore

TOKEN = "audit-1129-token"


class AuditReviewWriteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.path = _make_case_db(Path(self.temp.name), file_count=4)
        self.database = CaseDatabase(self.path)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _mark(self, target_id: str, expected: int | None = None, undo: int | None = None, **changes: object):
        target: dict[str, object] = {"target_type": "file_record", "target_id": target_id}
        if expected is not None:
            target["expected_version"] = expected
        if undo is not None:
            target["undo_of_version"] = undo
        return self.database.mark_reviews_batch(case_id=CASE_ID, targets=[target], keep_tags=True, **changes)[
            "marks"
        ][0]

    def _history(self, target_id: str) -> list[dict[str, object]]:
        with contextlib.closing(sqlite3.connect(self.path)) as connection:
            return review_mark_history_entries(connection, CASE_ID, "file_record", target_id)

    # --- #2 -------------------------------------------------------------------------------

    def test_undo_with_a_status_other_than_the_one_it_restores_is_refused(self) -> None:
        first = self._mark("1", status="excluded", reviewer="operator-a")
        second = self._mark("1", first["version"], status="relevant", reviewer="operator-b")
        before = _history_count(self.path)
        with self.assertRaises(ReviewUndoVersionError) as raised:
            self._mark("1", second["version"], second["version"], status="needs-review", reviewer="operator-b")
        self.assertIn("excluded", str(raised.exception))
        self.assertEqual(_history_count(self.path), before)
        self.assertEqual(_row(self.path, "1")["status"], "relevant")

    def test_undo_that_omits_fields_its_version_changed_restores_them_from_history(self) -> None:
        first = self._mark("1", status="excluded", include_in_report=True, reviewer="operator-a")
        second = self._mark("1", first["version"], status="relevant", include_in_report=False, reviewer="operator-b")
        undone = self._mark("1", second["version"], second["version"], reviewer="operator-b")
        self.assertEqual((undone["status"], undone["include_in_report"]), ("excluded", True))
        undo = self._history("1")[0]
        self.assertEqual((undo["status_after"], undo["restored_reviewer"]), ("excluded", "operator-a"))

    def test_undo_naming_the_console_reading_of_a_stored_verdict_stores_the_exact_value(self) -> None:
        # The console shows a stored ``not-relevant`` as 제외 and sends ``excluded`` back on Z.
        first = self._mark("1", status="not-relevant", reviewer="operator-a")
        second = self._mark("1", first["version"], status="relevant", reviewer="operator-b")
        undone = self._mark("1", second["version"], second["version"], status="excluded", reviewer="operator-b")
        self.assertEqual(undone["status"], "not-relevant")

    def test_a_target_undone_twice_in_one_batch_is_refused(self) -> None:
        marked = self._mark("1", status="relevant", reviewer="operator-a")
        target = {"target_type": "file_record", "target_id": "1", "expected_version": marked["version"],
                  "undo_of_version": marked["version"]}
        before = _history_count(self.path)
        with self.assertRaises(ReviewUndoVersionError):
            self.database.mark_reviews_batch(
                case_id=CASE_ID, targets=[target, dict(target)], keep_tags=True, status="unreviewed"
            )
        self.assertEqual(_history_count(self.path), before)

    def test_undo_restoring_the_prior_status_names_that_verdict_and_its_author(self) -> None:
        first = self._mark("1", status="excluded", reviewer="operator-a")
        second = self._mark("1", first["version"], status="relevant", reviewer="operator-b")
        self._mark("1", second["version"], second["version"], status="excluded", reviewer="operator-b")
        undo, _, restored = self._history("1")[:3]
        self.assertEqual(undo["status_after"], "excluded")
        self.assertEqual(undo["restored_version"], first["version"])
        self.assertEqual(undo["restored_reviewer"], "operator-a")
        self.assertEqual(restored["status_after"], undo["status_after"])

    def test_one_conflicting_undo_in_a_batch_writes_no_member(self) -> None:
        a = self._mark("1", status="excluded", reviewer="operator-a")
        a2 = self._mark("1", a["version"], status="relevant", reviewer="operator-b")
        b = self._mark("2", status="relevant", reviewer="operator-b")
        before = _history_count(self.path)
        with self.assertRaises(ReviewUndoVersionError):
            self.database.mark_reviews_batch(
                case_id=CASE_ID,
                targets=[
                    {"target_type": "file_record", "target_id": "2", "expected_version": b["version"],
                     "undo_of_version": b["version"]},
                    {"target_type": "file_record", "target_id": "1", "expected_version": a2["version"],
                     "undo_of_version": a2["version"]},
                ],
                keep_tags=True,
                status="unreviewed",
                reviewer="operator-b",
            )
        self.assertEqual(_history_count(self.path), before)
        self.assertEqual(_row(self.path, "2")["status"], "relevant")

    # --- #6 -------------------------------------------------------------------------------

    def test_assignment_only_writes_advance_the_version_and_a_stale_one_conflicts(self) -> None:
        first = self._mark("2", 0, assignee="operator-a")
        self.assertGreater(first["version"], 0)
        with self.assertRaises(ReviewConflictError):
            self._mark("2", 0, assignee="operator-b")
        self.assertEqual(_row(self.path, "2")["assignee"], "operator-a")
        second = self._mark("2", first["version"], priority="high")
        self.assertGreater(second["version"], first["version"])
        self.assertEqual(second["previous_version"], first["version"])

    # --- #8 -------------------------------------------------------------------------------

    def test_clearing_the_only_verdict_returns_its_history_version_and_z_undoes_it(self) -> None:
        marked = self._mark("3", status="relevant", reviewer="kim")
        cleared = self._mark("3", marked["version"], status="unreviewed", reviewer="kim")
        self.assertEqual(cleared["version"], marked["version"] + 1)
        self.assertEqual(cleared["previous_version"], marked["version"])
        restored = self._mark("3", cleared["version"], cleared["version"], status="relevant", reviewer="kim")
        self.assertEqual(restored["status"], "relevant")
        undo = self._history("3")[0]
        self.assertEqual(undo["undone_version"], cleared["version"])
        self.assertEqual(undo["restored_version"], marked["version"])

    @unittest.skipUnless(HAS_FASTAPI, "fastapi is required for the review-map helpers")
    def test_the_review_map_lists_hidden_marks_with_their_versions(self) -> None:
        marked = self._mark("1", status="relevant", reviewer="kim")
        cleared = self._mark("1", marked["version"], status="unreviewed", reviewer="kim")
        assigned = self._mark("2", 0, assignee="operator-a")
        active = self._mark("3", status="excluded", reviewer="kim")
        with contextlib.closing(sqlite3.connect(self.path)) as connection:
            connection.row_factory = sqlite3.Row
            hidden, truncated = hidden_mark_versions(connection, CASE_ID, limit=10, index=RunLocatorIndex(connection, CASE_ID, {}))
            listed, _ = review_map_entries(connection, CASE_ID, {}, limit=10)
        self.assertFalse(truncated)
        self.assertEqual(
            sorted((entry["target_id"], entry["version"]) for entry in hidden),
            [("1", cleared["version"]), ("2", assigned["version"])],
        )
        self.assertEqual([(entry["target_id"], entry["version"]) for entry in listed], [("3", active["version"])])

    # --- #7 -------------------------------------------------------------------------------

    def test_renaming_an_applied_tag_invalidates_a_stale_name_based_edit(self) -> None:
        tagged = self._mark("4", tags=["first-label"], reviewer="kim")
        with self.database.write_transaction() as connection:
            tag = connection.execute("SELECT id FROM case_tag WHERE name = ?", ("first-label",)).fetchone()
            update_case_tag(connection, CASE_ID, int(tag["id"]), name="second-label", actor="lee")
        history = self._history("4")
        self.assertEqual(history[0]["author"], "lee")
        self.assertEqual(history[0]["tags_after"], ["second-label"])
        # The renamer is the mark's last writer; the verdict (status_by) is untouched.
        self.assertEqual(_row(self.path, "4")["reviewer"], "lee")
        with self.assertRaises(ReviewConflictError):
            self._mark("4", tagged["version"], tags=["first-label"], reviewer="kim")
        with contextlib.closing(sqlite3.connect(self.path)) as connection:
            names = [row[0] for row in connection.execute(
                "SELECT name FROM case_tag WHERE name IN ('first-label', 'second-label') ORDER BY name"
            )]
        self.assertEqual(names, ["second-label"])


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for RapidTriage API tests")
class AuditEvidenceHashAlgorithmTests(unittest.TestCase):
    """#9: the evidence row names the algorithm the expected value was compared with."""

    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.temp = Path(self._temp.name)
        app = create_app(RunJobStore(), auth_token=TOKEN, cases_db_path=self.temp / "workspace" / "rapidtriage-cases.db")
        self.client = TestClient(app, headers={"X-RapidTriage-Token": TOKEN})
        self.payload = b"\xeb\x3c\x90A1129SYN" + bytes(range(256)) * 64
        created = self.client.post("/api/cases", json={"case_number": "A1129", "name": "감사 합성 사건"})
        self.assertEqual(created.status_code, 201, created.text)
        self.case_id = created.json()["case"]["case_id"]

    def tearDown(self) -> None:
        self.client.app.state.case_workspace.join_hash_jobs()
        self.client.close()
        self._temp.cleanup()

    def test_each_expected_algorithm_is_recorded_with_the_match(self) -> None:
        data = self.payload
        url = f"/api/cases/{self.case_id}/evidence"
        for number, name in enumerate(("md5", "sha1", "sha256"), start=1):
            # One copy per evidence item: a case registers each path once.
            image = self.temp / f"A1129-{number}.img"
            image.write_bytes(data)
            expected = hashlib.new(name, data).hexdigest()
            added = self.client.post(url, json={"evidence_number": f"E-{number}", "source_type": "raw",
                                                "path": str(image), "verify_hash": True,
                                                "expected_hash": expected})
            self.assertEqual(added.status_code, 201, added.text)
        self.client.app.state.case_workspace.join_hash_jobs()
        rows = {item["evidence_number"]: item for item in self.client.get(url).json()["evidence"]}
        for number, name in enumerate(("md5", "sha1", "sha256"), start=1):
            row = rows[f"E-{number}"]
            self.assertEqual(row["hash_status"], "matched", row)
            self.assertEqual(row["hash_compared_algorithm"], name, row)


if __name__ == "__main__":
    unittest.main()
