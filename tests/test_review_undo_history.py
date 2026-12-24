"""Z (undo) writes in the review history (design viewer-keys re-review P2, P2-D1, P3-D1).

Z puts a row back to its state before a verdict. The stored mark names the examiner who
pressed Z as its writer and verdict setter (forensic: the actor is whoever wrote), and the
history row of that write says it was an undo: ``kind = "undo"``, the ``undone_version`` and
that version's ``undone_reviewer``, and the verdict it put back -- ``restored_version`` /
``restored_reviewer`` / ``restored_at``. Only the mark's current version can be undone.
"""

from __future__ import annotations

import contextlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from rapidtriage.api.app.run_review import review_map_entries, split_batch_targets
from rapidtriage.core.case_db import (
    CaseDatabase,
    CaseDatabaseError,
    ReviewUndoVersionError,
    review_mark_history_entries,
    verdict_undo,
)
from tests.test_review_mark_conflict import (
    CASE_ID,
    HAS_FASTAPI,
    _history_count,
    _make_case_db,
    _row,
)

if HAS_FASTAPI:
    from tests.test_rapidtriage_api import api_test_client

UNDO_COLUMNS = ("kind", "undone_version", "undone_reviewer", "restored_version", "restored_reviewer", "restored_at")


class ReviewUndoHistoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.path = _make_case_db(Path(self.temp.name))
        self.database = CaseDatabase(self.path)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _batch(self, target: dict[str, object], target_id: str = "1", **fields: object) -> dict[str, object]:
        return self.database.mark_reviews_batch(
            case_id=CASE_ID,
            targets=[{"target_type": "file_record", "target_id": target_id, **target}],
            keep_tags=True,
            **fields,
        )

    def _undo(self, version: int, status: str, reviewer: str = "kim", target_id: str = "1") -> dict[str, object]:
        """What the console's Z sends: it expects the version its verdict stored and undoes that one."""
        return self._batch(
            {"expected_version": version, "undo_of_version": version}, target_id, status=status, reviewer=reviewer
        )

    def _entries(self, target_id: str = "1") -> list[dict[str, object]]:
        with contextlib.closing(sqlite3.connect(self.path)) as connection:
            return review_mark_history_entries(connection, CASE_ID, "file_record", target_id)

    def test_lee_verdict_then_kim_r_then_kim_z_names_lee_as_the_restored_verdict(self) -> None:
        # The console scenario of re-review P2-D1: lee 제외 v1 → kim R v2 → kim Z.
        lee = self._batch({}, status="excluded", reviewer="lee")["marks"][0]
        kim = self._batch({"expected_version": lee["version"]}, status="relevant", reviewer="kim")["marks"][0]
        self._undo(int(kim["version"]), "excluded")
        undo, cancelled, restored = self._entries()[:3]
        self.assertEqual(
            (undo["kind"], undo["author"], undo["undone_version"], undo["undone_reviewer"]),
            ("undo", "kim", 2, "kim"),
        )
        self.assertEqual(
            (undo["restored_version"], undo["restored_reviewer"], undo["restored_at"]),
            (1, "lee", restored["changed_at"]),
        )
        self.assertEqual((cancelled["author"], cancelled["status_after"]), ("kim", "relevant"))
        self.assertEqual((restored["author"], restored["status_after"]), ("lee", "excluded"))
        # The writer stays whoever pressed Z.
        row = _row(self.path, "1")
        self.assertEqual((row["status"], row["reviewer"], row["status_by"]), ("excluded", "kim", "kim"))
        with contextlib.closing(sqlite3.connect(self.path)) as connection:
            connection.row_factory = sqlite3.Row
            entries, _ = review_map_entries(connection, CASE_ID, {}, limit=10)
        self.assertEqual(
            entries[0]["undo_of"],
            {
                "undone_version": 2,
                "undone_reviewer": "kim",
                "restored_version": 1,
                "restored_reviewer": "lee",
                "restored_at": restored["changed_at"],
                "actor": "kim",
            },
        )

    def test_undo_back_to_no_verdict_restores_none(self) -> None:
        mine = self._batch({}, status="relevant", reviewer="kim")["marks"][0]
        self._undo(int(mine["version"]), "unreviewed")
        newest = self._entries()[0]
        self.assertEqual(
            (newest["kind"], newest["undone_reviewer"], newest["restored_version"], newest["restored_reviewer"]),
            ("undo", "kim", None, ""),
        )

    def test_a_restored_verdict_put_back_by_an_earlier_z_still_names_its_author(self) -> None:
        self._batch({}, status="excluded", reviewer="lee")
        self._undo(int(self._batch({}, status="relevant", reviewer="kim")["marks"][0]["version"]), "excluded")
        again = self._batch({}, status="needs-review", reviewer="kim")["marks"][0]
        self._undo(int(again["version"]), "excluded")
        newest = self._entries()[0]
        self.assertEqual((newest["undone_version"], newest["restored_version"], newest["restored_reviewer"]), (4, 1, "lee"))

    def test_undo_by_kim_of_lees_verdict_is_recorded_as_an_undo(self) -> None:
        verdict = self._batch({}, status="relevant", reviewer="lee")["marks"][0]
        lee_version = int(verdict["version"])
        self._undo(lee_version, "unreviewed")
        newest, older = self._entries()[:2]
        self.assertEqual(
            (newest["kind"], newest["undone_version"], newest["undone_reviewer"], newest["author"]),
            ("undo", lee_version, "lee", "kim"),
        )
        self.assertEqual((newest["status_before"], newest["status_after"]), ("relevant", "unreviewed"))
        self.assertEqual((older["kind"], older["undone_version"], older["undone_reviewer"]), ("", None, ""))
        row = _row(self.path, "1")
        self.assertEqual((row["reviewer"], row["status_by"]), ("kim", "kim"))

    def test_undo_version_given_as_text_by_the_api_split(self) -> None:
        direct, _ = split_batch_targets(
            [{"target_type": "file_record", "target_id": "1", "expected_version": 1, "undo_of_version": 1}]
        )
        self.assertEqual(direct[0]["undo_of_version"], "1")
        self._batch({}, status="excluded", reviewer="lee")
        self.database.mark_reviews_batch(case_id=CASE_ID, targets=direct, keep_tags=True, status="unreviewed", reviewer="kim")
        self.assertEqual(self._entries()[0]["undone_reviewer"], "lee")

    def test_bad_undo_version_writes_nothing(self) -> None:
        self._batch({}, status="relevant", reviewer="lee")
        before = _history_count(self.path)
        for bad in (0, "x", True):
            with self.assertRaises(CaseDatabaseError):
                self._batch({"undo_of_version": bad}, status="unreviewed", reviewer="kim")
        self.assertEqual(_history_count(self.path), before)
        self.assertEqual(_row(self.path, "1")["status"], "relevant")

    def test_only_the_current_version_can_be_undone(self) -> None:
        # Re-review P3-D1: a version that does not exist or was superseded is refused, nothing written.
        self._batch({}, status="excluded", reviewer="lee")
        self._batch({}, status="relevant", reviewer="kim")
        self._batch({}, status="needs-review", reviewer="lee")
        self._batch({}, status="relevant", reviewer="kim", target_id="2")
        before = _history_count(self.path)
        for stale in (999, 1, 2, "4"):
            with self.subTest(stale=stale), self.assertRaises(ReviewUndoVersionError):
                # Target 2 is a valid undo: the whole batch is refused all the same.
                self.database.mark_reviews_batch(
                    case_id=CASE_ID,
                    targets=[
                        {"target_type": "file_record", "target_id": "2", "undo_of_version": 1},
                        {"target_type": "file_record", "target_id": "1", "undo_of_version": stale},
                    ],
                    keep_tags=True,
                    status="unreviewed",
                    reviewer="kim",
                )
        self.assertEqual(_history_count(self.path), before)
        self.assertEqual((_row(self.path, "1")["status"], _row(self.path, "2")["status"]), ("needs-review", "relevant"))
        self.assertEqual(self._undo(3, "relevant")["marks"][0]["version"], 4)

    def test_two_verdicts_are_undone_one_after_the_other(self) -> None:
        self._batch({}, status="relevant", reviewer="kim")
        self._batch({}, status="needs-review", reviewer="kim")
        self.assertEqual(self._undo(2, "relevant")["marks"][0]["status"], "relevant")
        with self.assertRaises(ReviewUndoVersionError):
            self._batch({"expected_version": 3, "undo_of_version": 2}, status="relevant", reviewer="kim")
        undone = self._batch({"expected_version": 3, "undo_of_version": 1}, status="unreviewed", reviewer="kim")
        self.assertEqual(undone["marks"][0]["status"], "unreviewed")
        self.assertEqual([entry["undone_version"] for entry in self._entries()[:2]], [1, 2])
        with self.assertRaises(ReviewUndoVersionError):
            self._batch({"expected_version": 4, "undo_of_version": 1}, status="unreviewed", reviewer="kim")

    def test_a_later_note_stays_when_the_verdict_before_it_is_undone(self) -> None:
        self._batch({}, status="relevant", reviewer="kim")
        self._batch({}, note="나중 메모", reviewer="lee")
        mark = self._batch({"expected_version": 2, "undo_of_version": 1}, status="unreviewed", reviewer="kim")["marks"][0]
        self.assertEqual((mark["status"], mark["note"]), ("unreviewed", "나중 메모"))

    def test_a_later_verdict_keeps_the_earlier_one_from_being_undone(self) -> None:
        self._batch({}, status="relevant", reviewer="kim")
        self._batch({}, note="메모", reviewer="lee")
        self._batch({}, status="excluded", reviewer="lee")
        with self.assertRaises(ReviewUndoVersionError):
            self._batch({"expected_version": 3, "undo_of_version": 1}, status="unreviewed", reviewer="kim")

    def test_a_db_from_before_the_columns_reads_and_migrates(self) -> None:
        self._batch({}, status="relevant", reviewer="lee")
        with contextlib.closing(sqlite3.connect(self.path)) as connection:
            for column in UNDO_COLUMNS:
                connection.execute(f"ALTER TABLE review_mark_history DROP COLUMN {column}")
            connection.commit()
        with contextlib.closing(sqlite3.connect(f"{self.path.as_uri()}?mode=ro", uri=True)) as connection:
            (entry,) = review_mark_history_entries(connection, CASE_ID, "file_record", "1")
        self.assertEqual(
            tuple(entry[column] for column in UNDO_COLUMNS), ("", None, "", None, "", "")
        )
        self._batch({"undo_of_version": 1}, status="unreviewed", reviewer="kim")
        self.assertEqual(self._entries()[0]["kind"], "undo")

    def test_a_db_with_only_the_first_undo_columns_reads_its_undo_rows(self) -> None:
        # 9ff479c4 DBs carry kind / undone_* but not restored_*: their undo rows still read as undos.
        self._batch({}, status="excluded", reviewer="lee")
        self._undo(int(self._batch({}, status="relevant", reviewer="kim")["marks"][0]["version"]), "excluded")
        with contextlib.closing(sqlite3.connect(self.path)) as connection:
            for column in UNDO_COLUMNS[3:]:
                connection.execute(f"ALTER TABLE review_mark_history DROP COLUMN {column}")
            connection.commit()
        with contextlib.closing(sqlite3.connect(f"{self.path.as_uri()}?mode=ro", uri=True)) as connection:
            newest = review_mark_history_entries(connection, CASE_ID, "file_record", "1")[0]
            undo = verdict_undo(connection, CASE_ID, "file_record", "1")
        self.assertEqual((newest["kind"], newest["undone_version"], newest["restored_version"]), ("undo", 2, None))
        self.assertEqual(undo and (undo["undone_version"], undo["actor"]), (2, "kim"))

    def test_the_review_map_names_the_undo_that_set_the_verdict(self) -> None:
        self._batch({}, status="excluded", reviewer="lee")
        mine = self._batch({}, status="relevant", reviewer="kim")["marks"][0]
        version = int(mine["version"])
        self._undo(version, "excluded")
        # A note afterwards does not hide it: the verdict is still the undo's.
        self._batch({}, note="메모", reviewer="park")
        with contextlib.closing(sqlite3.connect(self.path)) as connection:
            connection.row_factory = sqlite3.Row
            entries, _ = review_map_entries(connection, CASE_ID, {}, limit=10)
            self.assertEqual(
                (entries[0]["undo_of"]["undone_version"], entries[0]["undo_of"]["restored_reviewer"]), (version, "lee")
            )
            self.assertEqual(verdict_undo(connection, CASE_ID, "file_record", "2"), None)
        # A new verdict replaces it.
        self._batch({}, status="needs-review", reviewer="lee")
        with contextlib.closing(sqlite3.connect(self.path)) as connection:
            connection.row_factory = sqlite3.Row
            entries, _ = review_map_entries(connection, CASE_ID, {}, limit=10)
        self.assertNotIn("undo_of", entries[0])

    def test_undo_restores_the_tags_the_undone_version_changed(self) -> None:
        """QC-by-horon #4: kim relevant + ["keep-me"] (v1), lee excluded + [] (v2), kim Z of v2."""
        self.database.mark_reviews_batch(
            case_id=CASE_ID, targets=[{"target_type": "file_record", "target_id": "1"}],
            status="relevant", tags=["keep-me"], reviewer="kim",
        )
        self.database.mark_reviews_batch(
            case_id=CASE_ID, targets=[{"target_type": "file_record", "target_id": "1"}],
            status="excluded", tags=[], reviewer="lee",
        )
        undone = self.database.mark_reviews_batch(
            case_id=CASE_ID, targets=[{"target_type": "file_record", "target_id": "1", "undo_of_version": 2}],
            reviewer="kim",
        )["marks"][0]
        self.assertEqual((undone["status"], undone["tags"], undone["version"]), ("relevant", ["keep-me"], 3))
        newest = self._entries()[0]
        self.assertEqual((newest["kind"], newest["restored_version"]), ("undo", 1))
        self.assertIn("tags", newest["changed_fields"])
        # WHY: the console's keep_tags Z also restores them; a different explicit value would misstate the verdict.
        self._batch({}, status="needs-review", tags=["other"], reviewer="lee")
        before = _history_count(self.path)
        with self.assertRaises(ReviewUndoVersionError):
            self._batch({"undo_of_version": 4}, status="relevant", tags=["wrong"], reviewer="kim")
        self.assertEqual(_history_count(self.path), before)
        self.assertEqual(self._undo(4, "relevant")["marks"][0]["tags"], ["keep-me"])
        # WHY: a verdict that left the tags alone keeps them through its undo, even without keep_tags.
        self._batch({}, status="excluded", reviewer="lee")
        kept = self.database.mark_reviews_batch(
            case_id=CASE_ID, targets=[{"target_type": "file_record", "target_id": "1", "undo_of_version": 6}],
            reviewer="kim",
        )["marks"][0]
        self.assertEqual((kept["status"], kept["tags"]), ("relevant", ["keep-me"]))


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for RapidTriage API tests")
class ReviewUndoApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.path = _make_case_db(root)
        self.client = api_test_client(case_db_roots=[root])

    def tearDown(self) -> None:
        self.client.close()
        self.temp.cleanup()

    def _batch(self, target: dict[str, object], **body: object):
        return self.client.post(
            "/api/case-db/review-batch",
            json={
                "database": str(self.path),
                "case_id": CASE_ID,
                "targets": [{"target_type": "file_record", "target_id": "1", **target}],
                **body,
            },
        )

    def test_a_stale_or_unknown_undo_version_is_422_and_writes_nothing(self) -> None:
        self.assertEqual(self._batch({}, status="excluded", reviewer="lee").status_code, 200)
        self.assertEqual(self._batch({}, status="relevant", reviewer="kim").status_code, 200)
        before = _history_count(self.path)
        for stale in (999, 1):
            refused = self._batch({"undo_of_version": stale}, status="unreviewed", reviewer="kim")
            self.assertEqual(refused.status_code, 422, refused.text)
            self.assertIn(f"v{stale}", refused.json()["detail"])
        self.assertEqual(_history_count(self.path), before)
        accepted = self._batch({"expected_version": 2, "undo_of_version": 2}, status="excluded", reviewer="kim")
        self.assertEqual(accepted.status_code, 200, accepted.text)
        with contextlib.closing(sqlite3.connect(self.path)) as connection:
            newest = review_mark_history_entries(connection, CASE_ID, "file_record", "1")[0]
        self.assertEqual(
            (newest["undone_reviewer"], newest["restored_version"], newest["restored_reviewer"]), ("kim", 1, "lee")
        )


if __name__ == "__main__":
    unittest.main()
