"""EventData values are evidence even when they resemble output metadata."""

import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.case import (
    create_or_update_case_payload,
    load_case_payload,
    save_case_payload,
)
from rapidtriage.core.review_carryover import (
    CASE_JSON_FILE_NAME,
    carry_review_decisions,
)


def write_events(folder, root, field, values):
    folder.mkdir()
    source = str(root / "sample.evtx")
    rows = [
        {
            "provider": "eventlog",
            "artifact_type": "eventlog-event",
            "supported": True,
            "path": source,
            "details": {"source_path": source, field: value},
        }
        for value in values
    ]
    payload = {
        "command": "artifacts",
        "kind": "eventlog",
        "root": str(root),
        "generated_at": "2025-01-01T00:00:00+00:00",
        "provider": {
            "name": "eventlog",
            "description": "fixture",
            "target_platform": "windows",
            "supported": True,
        },
        "summary": {
            "artifact_count": len(rows),
            "artifact_type_counts": {"eventlog-event": len(rows)},
        },
        "artifacts": rows,
    }
    path = folder / "events.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


class EventPayloadReplayTests(unittest.TestCase):
    def test_a_relocated_run_keeps_literal_event_names_and_values(self):
        for field in ("data", "event_data", "binxml_event_data_fields"):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as temp:
                base = Path(temp).resolve()
                old_root, new_root = base / "source", base / "relocated"
                old, new = base / "original", base / "replay"
                reviewed = {"artifact_id": "A", str(old_root): [f"observed {old_root}"]}
                changed_id = {**reviewed, "artifact_id": "B"}
                changed_key = {
                    "artifact_id": "A",
                    str(new_root): [f"observed {old_root}"],
                }
                changed_value = {
                    "artifact_id": "A",
                    str(old_root): [f"observed {new_root}"],
                }
                path = write_events(old, old_root, field, [reviewed])
                case = old / CASE_JSON_FILE_NAME
                save_case_payload(
                    case,
                    create_or_update_case_payload(
                        case,
                        source_path=path,
                        source_pointer="/artifacts/0",
                        note="reviewed A",
                        review_status="relevant",
                    ),
                )
                replaced = {"artifact_id": "B", str(new_root): [f"observed {new_root}"]}
                write_events(
                    new,
                    new_root,
                    field,
                    [replaced, changed_id, changed_key, changed_value, reviewed],
                )
                report = carry_review_decisions(
                    original_output=old,
                    recorded_output_dir=str(old),
                    recorded_root=str(old_root),
                    replay_output=new,
                    replay_summary={"root": str(new_root)},
                )
                (decision,) = report["case_bookmarks"]
                self.assertTrue(decision["carried"], decision)
                (bookmark,) = load_case_payload(new / CASE_JSON_FILE_NAME)["bookmarks"]
                self.assertEqual(bookmark["reference"]["pointer"], "/artifacts/4")
                self.assertEqual(
                    (bookmark["note"], bookmark["review"]["status"]),
                    ("reviewed A", "relevant"),
                )

    def test_nested_event_bookmarks_keep_literal_evidence(self):
        for suffix in ("details", "details/data", "details/data/a~1b/~01"):
            with self.subTest(suffix=suffix), tempfile.TemporaryDirectory() as temp:
                base = Path(temp).resolve()
                root, old, new = base / "root", base / "old", base / "new"

                def data(value):
                    return {"a/b": {"~1": {"artifact_id": value}}}

                path = write_events(old, root, "data", [data("A")])
                write_events(new, root, "data", [data("B")])
                case = old / CASE_JSON_FILE_NAME
                save_case_payload(case, create_or_update_case_payload(
                    case, source_path=path, source_pointer=f"/artifacts/0/{suffix}",
                    note="reviewed A", review_status="relevant",
                ))
                report = carry_review_decisions(
                    original_output=old, recorded_output_dir=str(old),
                    recorded_root=str(root), replay_output=new, replay_summary={"root": str(root)},
                )
                decision, = report["case_bookmarks"]
                self.assertFalse(decision["carried"], decision)
                self.assertEqual(decision["reason"], "row-changed")
                self.assertFalse((new / CASE_JSON_FILE_NAME).exists())
