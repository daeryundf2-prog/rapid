"""Saved review decisions must follow their evidence when a run is replayed."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from rapidtriage.core import case
from rapidtriage.core import review_carryover as carry


class ReplayBookmarkTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.original = Path(folder.name).resolve() / "original"
        self.replay = self.original.with_name("replay")
        self.original.mkdir()
        self.replay.mkdir()

    def write_events(self, folder, details):
        rows = [
            {"artifact_type": "eventlog-event", "provider": "eventlog", "path": "sample.evtx",
             "supported": True, "details": item}
            for item in details
        ]
        source = folder / "events.json"
        source.write_text(json.dumps({
            "command": "artifacts", "kind": "eventlog", "root": "selection",
            "generated_at": "2026-01-01T00:00:00Z",
            "provider": {"name": "eventlog", "description": "", "target_platform": "windows", "supported": True},
            "summary": {"artifact_count": len(rows), "artifact_type_counts": {"eventlog-event": len(rows)}},
            "artifacts": rows,
        }), encoding="utf-8")
        return source

    def replay_bookmark(self, saved, original, replay, pointer="/artifacts/0"):
        source = self.write_events(self.original, saved)
        case_file = self.original / carry.CASE_JSON_FILE_NAME
        case.save_case_payload(case_file, case.create_or_update_case_payload(
            case_file, source_path=source, source_pointer=pointer,
            note="selected", include_in_report=True,
        ))
        self.write_events(self.original, original)
        self.write_events(self.replay, replay)
        record = carry.carry_review_decisions(
            original_output=self.original, recorded_output_dir=str(self.original), recorded_root="selection",
            replay_output=self.replay, replay_summary={"root": "selection"},
        )
        (decision,) = record["case_bookmarks"]
        return decision

    def assert_unmatched(self, decision, reason):
        self.assertFalse(decision["carried"], decision)
        self.assertEqual(decision["reason"], reason)
        self.assertFalse((self.replay / carry.CASE_JSON_FILE_NAME).exists())

    def test_deleted_event_does_not_pass_review_to_similar_payload(self):
        a, b = ({"data": {"artifact_id": key}} for key in ("a", "b"))
        decision = self.replay_bookmark([a, b], [b, a], [b])
        self.assert_unmatched(decision, "row-changed")

    def test_distinct_originals_with_same_normalized_identity_remain_ambiguous(self):
        a, b = ({"native_evtx_engine": engine} for engine in ("python", "rust"))
        decision = self.replay_bookmark([a, b], [b, a], [b])
        self.assert_unmatched(decision, "row-ambiguous")

    def test_nested_payload_id_survives_reordering(self):
        a, b = ({"data": {"artifact_id": key}} for key in ("a", "b"))
        decision = self.replay_bookmark([a, b], [b, a], [b, a], "/artifacts/0/details/data")
        self.assertTrue(decision["carried"], decision)
        self.assertEqual(decision["replay_pointer"], "/artifacts/1/details/data")

    def test_escaped_separator_marks_the_literal_key_after_replay(self):
        old = {"a/b": {"value": 1}, "a": {"b": {"value": 1}}}
        new = {"a/b": {"value": 1}, "a": {"b": {"value": 2}}}
        pointer = "/artifacts/0/details/a~1b"
        decision = self.replay_bookmark([old], [old], [new], pointer)
        self.assertTrue(decision["carried"], decision)
        self.assertEqual(decision["replay_pointer"], pointer)
        (stored,) = case.load_case_payload(self.replay / carry.CASE_JSON_FILE_NAME)["bookmarks"]
        self.assertTrue(stored["review"]["include_in_report"])
        self.assertEqual(stored["reference"]["row_sha256"], case.source_row_sha256({"value": 1}))

    def test_escaped_tilde_cannot_substitute_a_different_reviewed_object(self):
        # ~01 denotes the literal "~1". A second decode would select "/" instead.
        old = {"~1": {"value": 1}, "/": {"value": 2}}
        new = {"~1": {"value": 2}, "/": {"value": 1}}
        decision = self.replay_bookmark([old], [old], [new], "/artifacts/0/details/~01")
        self.assert_unmatched(decision, "row-changed")

    def test_empty_pointer_tokens_remain_keys_during_lookup(self):
        row = {"": {"": {"value": 1}, "value": 2}}
        pointer = "/artifacts/0/details//"
        decision = self.replay_bookmark([row], [row], [row], pointer)
        self.assertTrue(decision["carried"], decision)
        (stored,) = case.load_case_payload(self.replay / carry.CASE_JSON_FILE_NAME)["bookmarks"]
        self.assertEqual(stored["reference"]["row_sha256"], case.source_row_sha256({"value": 1}))

    def test_old_export_bookmark_accepts_only_the_same_source_guid(self):
        from rapidtriage.artifacts.windows.eventlog import details_from_mapping

        guid = "{00000000-0000-0000-0000-000000000001}"
        other = "{00000000-0000-0000-0000-000000000002}"
        fields = dict(EventID=9000, ProviderName="Fixture", ProviderGuid=guid, Message="plain")
        details = details_from_mapping(
            fields, parser="windows-eventlog-json", source_format="json",
            source_path=Path("sample.json"), source_index=0, source_hashes={},
        )
        legacy = dict(details)
        del legacy["provider_guid"]
        for candidate, expected in (
            ({**details, "provider_guid": other}, "row-changed"),
            ({**details, "provider_guid": other, "data": {**fields, "ProviderGuid": other}}, "row-changed"),
            (details, "same-pointer"),
        ):
            with self.subTest(candidate_guid=candidate["provider_guid"], expected=expected):
                decision = self.replay_bookmark([legacy], [legacy], [candidate])
                self.assertEqual(decision.get("match") or decision.get("reason"), expected)
