"""A replay bookmark follows its saved row digest when the original output is reordered."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core import review_carryover as carry
from rapidtriage.core.case import create_or_update_case_payload, save_case_payload


class ReplayBookmarkReorderTests(unittest.TestCase):
    def setUp(self):
        # WHY: provenance: these are bookmarks of earlier versions, which do not name the content of the output they were saved on.
        self.enterContext(mock.patch("rapidtriage.core.case_db.output_contents.output_mark", return_value=""))
        # WHY: timestamp: the files are written again within the second of the bookmark; the rule on their times has its own test.
        self.enterContext(mock.patch("rapidtriage.core.bookmark_state._older_than_output", return_value=False))
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.original = Path(temp.name).resolve() / "original"
        self.replay = self.original.with_name("replay")
        self.original.mkdir()
        self.replay.mkdir()

    def write_rows(self, folder, ids):
        rows = [
            {
                "artifact_type": "eventlog-event",
                "provider": "eventlog",
                "supported": True,
                "path": str(folder / "sample.evtx"),
                "details": {"record_id": identifier},
            }
            for identifier in ids
        ]
        payload = {
            "command": "artifacts",
            "kind": "eventlog",
            "root": str(folder),
            "generated_at": "2026-01-01T00:00:00Z",
            "provider": {
                "name": "eventlog",
                "description": "",
                "target_platform": "windows",
                "supported": True,
            },
            "summary": {
                "artifact_count": len(rows),
                "artifact_type_counts": {"eventlog-event": len(rows)},
            },
            "artifacts": rows,
        }
        source = folder / "events.json"
        source.write_text(json.dumps(payload), encoding="utf-8")
        return source

    def bookmark(self, pointer):
        source = self.write_rows(self.original, [0, 1])
        case = self.original / carry.CASE_JSON_FILE_NAME
        mark = create_or_update_case_payload(
            case,
            source_path=source,
            source_pointer=pointer,
            note="reviewed",
            review_status="relevant",
            include_in_report=True,
        )
        save_case_payload(case, mark)

    def replay_bookmark(self, original_ids, replay_ids):
        self.write_rows(self.original, original_ids)
        self.write_rows(self.replay, replay_ids)
        record = carry.carry_review_decisions(
            original_output=self.original,
            recorded_output_dir=str(self.original),
            recorded_root=str(self.original),
            replay_output=self.replay,
            replay_summary={"root": str(self.replay)},
        )
        (decision,) = record["case_bookmarks"]
        return decision

    def test_reordered_original_carries_the_unique_reviewed_row(self):
        self.bookmark("/artifacts/0")
        decision = self.replay_bookmark([1, 0], [0, 1])
        self.assertTrue(decision["carried"], decision)
        self.assertEqual(decision["replay_pointer"], "/artifacts/0")
        (mark,) = json.loads(
            (self.replay / carry.CASE_JSON_FILE_NAME).read_text(encoding="utf-8")
        )["bookmarks"]
        self.assertEqual(mark["reference"]["pointer"], "/artifacts/0")
        self.assertEqual(
            (
                mark["note"],
                mark["review"]["status"],
                mark["review"]["include_in_report"],
            ),
            ("reviewed", "relevant", True),
        )

    def test_moved_row_carries_after_its_original_index_disappears(self):
        self.bookmark("/artifacts/1")
        decision = self.replay_bookmark([1], [1, 0])
        self.assertTrue(decision["carried"], decision)
        self.assertEqual(decision["replay_pointer"], "/artifacts/0")

    def test_original_duplicates_leave_the_moved_bookmark_ambiguous(self):
        self.bookmark("/artifacts/0")
        decision = self.replay_bookmark([1, 0, 0], [1, 0])
        self.assertFalse(decision["carried"])
        self.assertEqual(decision["reason"], "original-row-ambiguous")
        self.assertFalse((self.replay / carry.CASE_JSON_FILE_NAME).exists())

    def test_replay_duplicates_leave_the_moved_bookmark_ambiguous(self):
        self.bookmark("/artifacts/0")
        decision = self.replay_bookmark([1, 0], [1, 0, 0])
        self.assertFalse(decision["carried"])
        self.assertEqual(decision["reason"], "row-ambiguous")
        self.assertFalse((self.replay / carry.CASE_JSON_FILE_NAME).exists())

    def test_ambiguous_bookmarks_never_write_a_replay_case(self):
        self.bookmark("/artifacts/0")
        for original_ids, replay_ids in (([1, 0, 0], [1, 0]), ([1, 0], [1, 0, 0])):
            with self.subTest(original=original_ids, replay=replay_ids):
                decision = self.replay_bookmark(original_ids, replay_ids)
                self.assertFalse(decision["carried"], decision)
                self.assertFalse((self.replay / carry.CASE_JSON_FILE_NAME).exists())

    def test_moved_bookmark_only_writes_the_reviewed_row(self):
        self.bookmark("/artifacts/0")
        decision = self.replay_bookmark([1, 0], [1, 0])
        case_path = self.replay / carry.CASE_JSON_FILE_NAME
        if decision["carried"]:
            self.assertEqual(decision["replay_pointer"], "/artifacts/1")
            (mark,) = json.loads(case_path.read_text(encoding="utf-8"))["bookmarks"]
            self.assertEqual(mark["reference"]["pointer"], "/artifacts/1")
            self.assertEqual(mark["review"]["status"], "relevant")
            self.assertTrue(mark["review"]["include_in_report"])
            self.assertEqual(mark["note"], "reviewed")
        else:
            self.assertFalse(case_path.exists())
