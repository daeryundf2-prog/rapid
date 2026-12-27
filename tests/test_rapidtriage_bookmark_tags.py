from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.case import (
    CaseBookmarkError,
    create_or_update_case_payload,
    load_case_payload,
    save_case_payload,
)


def _apply(case_json: Path, **kwargs) -> dict[str, object]:
    payload = create_or_update_case_payload(case_json, **kwargs)
    save_case_payload(case_json, payload)
    return payload

TIMELINE_EVENT = {
    "timestamp": "2024-03-01T08:45:00+00:00",
    "source": "artifacts",
    "event_type": "browser-download",
    "path": "/cases/case-001/evidence.zip",
    "input_file": "/cases/case-001/artifacts.json",
    "summary": "Browser download: evidence.zip",
    "details": {},
}


def _timeline_payload() -> dict[str, object]:
    return {
        "command": "timeline",
        "generated_at": "2024-03-03T00:00:00+00:00",
        "root": "/cases/case-001",
        "inputs": {"files": [], "docs": [], "artifacts": []},
        "summary": {
            "input_file_count": 0,
            "event_count": 1,
            "source_counts": {"artifacts": 1},
            "event_type_counts": {"browser-download": 1},
            "earliest_event_at": "2024-03-01T08:45:00+00:00",
            "latest_event_at": "2024-03-01T08:45:00+00:00",
        },
        "events": [TIMELINE_EVENT],
    }


class BookmarkTagToggleTests(unittest.TestCase):
    def test_explicit_new_verdict_reassigns_id_without_copying_old_review_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            case = Path(tmp_dir) / "case.json"
            source = Path(tmp_dir) / "timeline.json"
            timeline = _timeline_payload()
            source.write_text(json.dumps(timeline), encoding="utf-8")
            target = {"source_path": source, "source_pointer": "/events/0", "bookmark_id": "decision"}
            _apply(case, **target, review_status="relevant", include_in_report=True, note="first", tags=["p1"])
            timeline["events"] = [dict(TIMELINE_EVENT, details={"record_id": 2})]
            source.write_text(json.dumps(timeline), encoding="utf-8")
            updated = _apply(case, **target, review_status="needs-review", tags=["p2"])
            # WHY: evidence: the output was written anew, so the first decision stays by itself and waits for the examiner.
            earlier, bookmark = updated["bookmarks"]
            self.assertEqual((earlier["bookmark_id"], earlier["note"], earlier["tags"]), ("decision-2", "first", ["p1"]))
            self.assertEqual(bookmark["bookmark_id"], "decision")
            self.assertEqual(bookmark["review"]["status"], "needs-review")
            self.assertFalse(bookmark["review"]["include_in_report"])
            self.assertEqual((bookmark["note"], bookmark["tags"]), ("", ["p2"]))

    def test_explicit_new_verdict_moves_the_id_to_another_row_of_the_same_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            case, source = Path(tmp_dir) / "case.json", Path(tmp_dir) / "timeline.json"
            timeline = _timeline_payload()
            timeline["events"] = [TIMELINE_EVENT, dict(TIMELINE_EVENT, details={"record_id": 2})]
            timeline["summary"]["event_count"] = 2  # type: ignore[index]
            source.write_text(json.dumps(timeline), encoding="utf-8")
            _apply(case, source_path=source, source_pointer="/events/0", bookmark_id="decision", review_status="relevant", note="first", tags=["p1"])
            updated = _apply(case, source_path=source, source_pointer="/events/1", bookmark_id="decision", review_status="needs-review", tags=["p2"])
            (bookmark,) = updated["bookmarks"]
            self.assertEqual((bookmark["note"], bookmark["tags"]), ("", ["p2"]))
            self.assertEqual(bookmark["review_history"][0]["note"], "first")
            self.assertIn("reference", bookmark["review_history"][-1]["changed_fields"])

    def test_generated_bookmark_id_must_also_be_unique(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            case = Path(tmp_dir) / "case.json"
            source = Path(tmp_dir) / "timeline.json"
            timeline = _timeline_payload()
            source.write_text(json.dumps(timeline), encoding="utf-8")
            target = {"source_path": source, "source_pointer": "/events/0"}
            original = create_or_update_case_payload(case, **target)
            generated = original["bookmarks"][0]["bookmark_id"]
            timeline["events"] = [dict(TIMELINE_EVENT, details={"record_id": 2})]
            source.write_text(json.dumps(timeline), encoding="utf-8")
            _apply(case, bookmark_id=generated, **target)
            source.write_text(json.dumps(_timeline_payload()), encoding="utf-8")
            ids = [bookmark["bookmark_id"] for bookmark in _apply(case, **target)["bookmarks"]]
            self.assertEqual(ids, [f"{generated}-2", generated])

    def test_bookmark_id_cannot_move_review_to_a_different_row(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            case = Path(tmp_dir) / "case.json"
            source = Path(tmp_dir) / "timeline.json"
            timeline = _timeline_payload()
            first = dict(TIMELINE_EVENT, details={"record_id": 1})
            second = dict(TIMELINE_EVENT, details={"record_id": 2})
            timeline["events"] = [first, second]
            timeline["summary"]["event_count"] = 2
            source.write_text(json.dumps(timeline), encoding="utf-8")
            _apply(case, source_path=source, source_pointer="/events/0", bookmark_id="A",
                   note="reviewed first event", review_status="relevant", include_in_report=True)
            saved = case.read_bytes()
            with self.assertRaises(CaseBookmarkError):
                _apply(case, source_path=source, source_pointer="/events/1", bookmark_id="A", tags=["p1"])
            self.assertEqual(case.read_bytes(), saved)

            # WHY: a row digest can match before the conflicting ID appears later in the bookmark list.
            _apply(case, source_path=source, source_pointer="/events/1", bookmark_id="B")
            saved = case.read_bytes()
            with self.assertRaises(CaseBookmarkError):
                _apply(case, source_path=source, source_pointer="/events/0", bookmark_id="B")
            self.assertEqual(case.read_bytes(), saved)

            timeline["events"].reverse()
            source.write_text(json.dumps(timeline), encoding="utf-8")
            updated = _apply(case, source_path=source, source_pointer="/events/1", bookmark_id="A", tags=["p1"])
            earlier, _b, new = updated["bookmarks"]
            self.assertEqual((earlier["reference"]["pointer"], earlier["note"]), ("/events/0", "reviewed first event"))
            self.assertEqual((new["bookmark_id"], new["reference"]["pointer"], new["note"]), ("A", "/events/1", ""))

    def test_remove_tags_toggles_priority_tag_off(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            case_json = root / "case.json"
            timeline_json = root / "timeline.json"
            timeline_json.write_text(json.dumps(_timeline_payload()), encoding="utf-8")

            # Assign p1 + p3 priority tags.
            payload = _apply(
                case_json,
                case_id="case-001",
                title="Case",
                source_path=timeline_json,
                source_pointer="/events/0",
                tags=["p1", "p3"],
            )
            (bookmark,) = payload["bookmarks"]
            self.assertEqual(sorted(bookmark["tags"]), ["p1", "p3"])

            # Toggle p1 off via remove_tags while keeping p3.
            payload = _apply(
                case_json,
                source_path=timeline_json,
                source_pointer="/events/0",
                remove_tags=["p1"],
            )
            (bookmark,) = payload["bookmarks"]
            self.assertEqual(bookmark["tags"], ["p3"])
            # Removal is recorded in review history.
            history = bookmark["review_history"]
            self.assertTrue(any(entry.get("action") == "updated" for entry in history))

    def test_remove_tags_does_not_clear_other_tags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            case_json = root / "case.json"
            timeline_json = root / "timeline.json"
            timeline_json.write_text(json.dumps(_timeline_payload()), encoding="utf-8")

            _apply(
                case_json,
                source_path=timeline_json,
                source_pointer="/events/0",
                tags=["keep-me", "p5"],
            )
            payload = _apply(
                case_json,
                source_path=timeline_json,
                source_pointer="/events/0",
                remove_tags=["p5"],
            )
            (bookmark,) = payload["bookmarks"]
            self.assertEqual(bookmark["tags"], ["keep-me"])

    def test_add_and_remove_tags_in_same_request(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            case_json = root / "case.json"
            timeline_json = root / "timeline.json"
            timeline_json.write_text(json.dumps(_timeline_payload()), encoding="utf-8")

            _apply(
                case_json,
                source_path=timeline_json,
                source_pointer="/events/0",
                tags=["p1"],
            )
            payload = _apply(
                case_json,
                source_path=timeline_json,
                source_pointer="/events/0",
                tags=["p2"],
                remove_tags=["p1"],
            )
            (bookmark,) = payload["bookmarks"]
            self.assertEqual(bookmark["tags"], ["p2"])

    def test_case_persists_to_disk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            case_json = root / "case.json"
            timeline_json = root / "timeline.json"
            timeline_json.write_text(json.dumps(_timeline_payload()), encoding="utf-8")

            payload = _apply(
                case_json,
                source_path=timeline_json,
                source_pointer="/events/0",
                tags=["p4"],
            )
            case_json.write_text(json.dumps(payload), encoding="utf-8")
            payload = _apply(
                case_json,
                source_path=timeline_json,
                source_pointer="/events/0",
                remove_tags=["p4"],
            )
            (bookmark,) = payload["bookmarks"]
            self.assertEqual(bookmark["tags"], [])
            self.assertIsInstance(load_case_payload(case_json), dict)


if __name__ == "__main__":
    unittest.main()
