import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core.case import create_or_update_case_payload, save_case_payload
from rapidtriage.core.review_carryover import (
    CASE_JSON_FILE_NAME,
    carry_review_decisions,
)
from tests.test_rapidtriage_bookmark_tags import _timeline_payload


class LegacyBookmarkReplayTests(unittest.TestCase):
    def setUp(self):
        # WHY: timestamp: the files are written again within the second of the bookmark; the rule on their times has its own test.
        self.enterContext(mock.patch("rapidtriage.core.bookmark_state._older_than_output", return_value=False))

    def test_missing_original_digest_cannot_certify_a_replaced_row(self):
        with tempfile.TemporaryDirectory() as directory:
            original, replay = (Path(directory).resolve() / name for name in ("original", "replay"))
            source = original / "timeline.json"
            original.mkdir()
            replay.mkdir()
            timeline = _timeline_payload()
            event = dict(timeline["events"][0], details={"record_id": 10})
            timeline["events"] = [event]
            source.write_text(json.dumps(timeline), encoding="utf-8")
            case = original / CASE_JSON_FILE_NAME
            saved = create_or_update_case_payload(
                case, source_path=source, source_pointer="/events/0", note="Reviewed event 10",
                review_status="relevant",
            )
            for name in ("row_sha256", "output_content"):
                del saved["bookmarks"][0]["reference"][name]
            save_case_payload(case, saved)
            event["details"] = {"record_id": 12}
            replacement = json.dumps(timeline)
            source.write_text(replacement, encoding="utf-8")
            (replay / source.name).write_text(replacement, encoding="utf-8")

            report = carry_review_decisions(
                original_output=original, recorded_output_dir=str(original), recorded_root="",
                replay_output=replay, replay_summary={},
            )
            entry, = report["case_bookmarks"]
            self.assertFalse(entry["carried"])
            self.assertEqual(entry["reason"], "original-row-digest-missing")
            self.assertFalse((replay / CASE_JSON_FILE_NAME).exists())
            self.assertEqual(entry["note"], "Reviewed event 10")
