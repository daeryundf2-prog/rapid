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


def write_events(folder, root, field, values, *, record_ids=None):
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
    if record_ids is not None:
        for row, record_id in zip(rows, record_ids, strict=True):
            row["details"]["record_id"] = record_id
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

    def test_nested_verdicts_follow_the_parent_event(self):
        def write(folder, source_root, events):
            return write_events(
                folder, source_root, "data", [{"result": result} for _, result in events],
                record_ids=[record_id for record_id, _ in events],
            )

        original_events = [(101, "ok"), (202, "ok")]
        for order in ((0, 1), (1, 0)):
            for changed in (True, False):
                with self.subTest(order=order, changed=changed), tempfile.TemporaryDirectory() as temp:
                    root = Path(temp).resolve()
                    old, new = root / "original", root / "replay"
                    replay_events = [(101, "changed"), (202, "ok")] if changed else original_events[::-1]

                    source = write(old, root, original_events)
                    write(new, root, replay_events)
                    case = old / CASE_JSON_FILE_NAME
                    for slot in order:
                        save_case_payload(case, create_or_update_case_payload(
                            case, source_path=source, source_pointer=f"/artifacts/{slot}/details/data",
                            note=f"event {original_events[slot][0]}",
                            review_status=("relevant", "not-relevant")[slot],
                        ))
                    report = carry_review_decisions(
                        original_output=old, recorded_output_dir=str(old), recorded_root=str(root),
                        replay_output=new, replay_summary={"root": str(root)},
                    )
                    decisions = {
                        item["note"]: (item["carried"], item.get("match") or item["reason"], item.get("replay_pointer"))
                        for item in report["case_bookmarks"]
                    }
                    if changed:
                        expected = {
                            "event 101": (False, "row-changed", None),
                            "event 202": (True, "same-pointer", "/artifacts/1/details/data"),
                        }
                        saved = {("/artifacts/1/details/data", "event 202", "not-relevant")}
                    else:
                        expected = {
                            "event 101": (True, "pointer-corrected", "/artifacts/1/details/data"),
                            "event 202": (True, "pointer-corrected", "/artifacts/0/details/data"),
                        }
                        saved = {
                            ("/artifacts/0/details/data", "event 202", "not-relevant"),
                            ("/artifacts/1/details/data", "event 101", "relevant"),
                        }
                    bookmarks = load_case_payload(new / CASE_JSON_FILE_NAME)["bookmarks"]
                    self.assertEqual({
                        (b["reference"]["pointer"], b["note"], b["review"]["status"]) for b in bookmarks
                    }, saved)
                    self.assertEqual(decisions, expected)

    def test_nested_bookmark_cannot_relocate_from_indistinguishable_parents(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            old, new = root / "original", root / "replay"
            data = {"result": "ok"}
            source = write_events(old, root, "data", [data, data], record_ids=[101, 101])
            write_events(new, root, "data", [data, data], record_ids=[202, 101])
            case = old / CASE_JSON_FILE_NAME
            save_case_payload(case, create_or_update_case_payload(
                case, source_path=source, source_pointer="/artifacts/0/details/data",
                review_status="relevant",
            ))
            report = carry_review_decisions(
                original_output=old, recorded_output_dir=str(old), recorded_root=str(root),
                replay_output=new, replay_summary={"root": str(root)},
            )
            decision, = report["case_bookmarks"]
            self.assertFalse(decision["carried"])
            self.assertEqual(decision["reason"], "row-ambiguous")
            self.assertFalse((new / CASE_JSON_FILE_NAME).exists())
