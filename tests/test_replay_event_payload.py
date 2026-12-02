"""Replay the bookmarks of a default event collection against the same selection."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from rapidtriage.core import case
from rapidtriage.core import review_carryover as carry
from rapidtriage.core.artifacts import run_artifact_collection


class ReplayEventPayloadTests(unittest.TestCase):
    pointers = ("/artifacts/0", "/artifacts/0/details", "/artifacts/0/details/event_data")

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        self.selection = base / "selection"
        self.original = base / "original"
        self.replay = base / "replay"
        for folder in (self.selection, self.original, self.replay):
            folder.mkdir()

    def write_event(self, value):
        event = {"EventID": 9000, "ProviderName": "Fixture", "Channel": "Application",
                 "Message": "plain", "artifact_id": value}
        (self.selection / "events.json").write_text(json.dumps([event]), encoding="utf-8")

    def collect(self, folder):
        payload = run_artifact_collection(
            self.selection, kind="eventlog", use_cache=False, collector_options={"evtx_engine": "python"},
        )
        output = folder / "events.json"
        output.write_text(json.dumps(payload), encoding="utf-8")
        return output

    def bookmark_original(self):
        self.write_event("a")
        output = self.collect(self.original)
        case_path = self.original / carry.CASE_JSON_FILE_NAME
        for pointer in self.pointers:
            case.save_case_payload(case_path, case.create_or_update_case_payload(
                case_path, source_path=output, source_pointer=pointer, note=pointer, include_in_report=True,
            ))

    def replay_decisions(self):
        self.collect(self.replay)
        return carry.carry_review_decisions(
            original_output=self.original, recorded_output_dir=str(self.original), recorded_root=str(self.selection),
            replay_output=self.replay, replay_summary={"root": str(self.selection)},
        )["case_bookmarks"]

    def test_changed_payload_does_not_inherit_review(self):
        self.bookmark_original()
        self.write_event("b")
        decisions = self.replay_decisions()
        self.assertCountEqual([d["note"] for d in decisions], self.pointers)
        for decision in decisions:
            with self.subTest(pointer=decision["note"]):
                self.assertFalse(decision["carried"], decision)
                self.assertEqual(decision["reason"], "row-changed")
        self.assertFalse((self.replay / carry.CASE_JSON_FILE_NAME).exists())

    def test_unchanged_payload_keeps_review(self):
        self.bookmark_original()
        decisions = self.replay_decisions()
        self.assertEqual([d.get("match") for d in decisions], ["same-pointer"] * len(self.pointers))
        stored = case.load_case_payload(self.replay / carry.CASE_JSON_FILE_NAME)["bookmarks"]
        self.assertCountEqual(
            [(b["reference"]["pointer"], b["note"], b["review"]["include_in_report"]) for b in stored],
            [(p, p, True) for p in self.pointers],
        )
