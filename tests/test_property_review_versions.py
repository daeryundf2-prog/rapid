"""Per-mark optimistic versions and exact verdict undo (#126)."""

import json
import tempfile
import unittest
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from rapidtriage.api.app import run_review
from rapidtriage.core.case_db import CaseDatabase, ReviewConflictError
from rapidtriage.core.case_db.review_tools import update_case_tag
from tests.test_review_mark_conflict import CASE_ID, _history_count, _make_case_db, _row

STATUSES = st.sampled_from(("relevant", "excluded", "not-relevant", "needs-review"))
STATES = st.fixed_dictionaries({
    "status": STATUSES,
    "include_in_report": st.booleans(),
    "verification_status": st.sampled_from(("unverified", "verified")),
    "note": st.text(alphabet="ab가", max_size=6),
})


def write(database, version, *, undo=False, **fields):
    target = {"target_type": "file_record", "target_id": "1", "expected_version": version}
    if undo:
        target["undo_of_version"] = version
    return database.mark_reviews_batch(case_id=CASE_ID, targets=[target], keep_tags=True, **fields)["marks"][0]


class ReviewVersionProperties(unittest.TestCase):
    @settings(max_examples=15, derandomize=True, database=None, deadline=None)
    @given(states=st.lists(STATES, min_size=1, max_size=5), data=st.data())
    def test_stale_edits_never_overwrite_or_append_history(self, states, data):
        with tempfile.TemporaryDirectory() as tmp:
            path = _make_case_db(Path(tmp))
            database = CaseDatabase(path)
            for index, fields in enumerate(states):
                # Include the index so even consecutive identical draws are distinct edits.
                fields = {**fields, "note": f"{index}-{fields['note']}"}
                stored = write(database, index, **fields)
                self.assertEqual(stored["version"], index + 1)
                stale = data.draw(st.integers(0, index))
                with self.assertRaises(ReviewConflictError):
                    write(database, stale, note="stale edit")
                self.assertEqual(_history_count(path), index + 1)
                row = _row(path, "1")
                self.assertEqual({key: row[key] for key in fields}, fields)

    @unittest.skipUnless(hasattr(run_review, "hidden_mark_versions"), "PR #126 adds persisted hidden mark versions and exact undo")
    @settings(max_examples=14, derandomize=True, database=None, deadline=None)
    @given(prior=st.lists(STATES, min_size=1, max_size=4), final=STATES, clear=st.booleans())
    def test_undo_restores_previous_review_fields_even_after_clearing(self, prior, final, clear):
        with tempfile.TemporaryDirectory() as tmp:
            path = _make_case_db(Path(tmp))
            database = CaseDatabase(path)
            for index, fields in enumerate(prior):
                previous = {**fields, "note": f"{index}-{fields['note']}"}
                write(database, index, **previous)
            if clear:
                final = {"status": "unreviewed", "include_in_report": False, "verification_status": "unverified", "note": ""}
            version = len(prior) + 1
            self.assertEqual(write(database, version - 1, **final)["version"], version)
            self.assertEqual(write(database, version, undo=True)["version"], version + 1)
            restored = _row(path, "1")
            self.assertEqual({key: restored[key] for key in previous}, previous)


    @unittest.skipUnless(hasattr(run_review, "hidden_mark_versions"), "PR #126 versions assignment-only writes")
    @settings(max_examples=12, derandomize=True, database=None, deadline=None)
    @given(changes=st.lists(st.sampled_from(("assignee", "priority", "due_at")), min_size=1, max_size=5))
    def test_assignment_only_edits_invalidate_the_previous_version(self, changes):
        with tempfile.TemporaryDirectory() as tmp:
            path = _make_case_db(Path(tmp))
            database = CaseDatabase(path)
            for index, field in enumerate(changes):
                # Make each generated operation a change even when it repeats the same field.
                if field == "priority":
                    value = ("high", "low")[changes[:index].count(field) % 2]
                elif field == "assignee":
                    value = f"operator-{index}"
                else:
                    value = f"2026-01-0{index + 1}"
                self.assertEqual(write(database, index, **{field: value})["version"], index + 1)
                with self.assertRaises(ReviewConflictError):
                    write(database, index, assignee="stale operator")
                self.assertEqual(_row(path, "1")[field], value)
                self.assertEqual(_history_count(path), index + 1)

    @unittest.skipUnless(hasattr(run_review, "hidden_mark_versions"), "PR #126 versions marks affected by tag renames")
    @settings(max_examples=10, derandomize=True, database=None, deadline=None)
    @given(names=st.lists(st.text(alphabet="abcd가나", min_size=1, max_size=6), min_size=2, max_size=5, unique=True))
    def test_each_rename_invalidates_earlier_name_based_edits(self, names):
        with tempfile.TemporaryDirectory() as tmp:
            path = _make_case_db(Path(tmp))
            database = CaseDatabase(path)
            version = write(database, 0, tags=[names[0]])["version"]
            for old, new in zip(names, names[1:]):
                with database.write_transaction() as connection:
                    tag_id = connection.execute("SELECT id FROM case_tag WHERE name = ?", (old,)).fetchone()[0]
                    update_case_tag(connection, CASE_ID, tag_id, name=new, actor="renamer")
                with self.assertRaises(ReviewConflictError):
                    write(database, version, tags=[old])
                version += 1
                row = _row(path, "1")
                self.assertEqual(json.loads(row["tags_json"]), [new])
                self.assertEqual(row["reviewer"], "renamer")
                self.assertEqual(_history_count(path), version)
