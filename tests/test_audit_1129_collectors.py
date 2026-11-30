"""Merge audit 2026-11-29, group D: AI agent collectors and the snapshot candidate count.

#13 a hub event reads the same from the SQLite store as from its JSONL mirror (embedded NUL, row
text limit). #14 a launchd ``Program`` names the executable. #15 an unfinished migration journal is
not a completed move on the timeline. #16 the snapshot candidate cap marks the count partial.
#17 a brief's or receipt's name markers match whatever their case.
"""

from __future__ import annotations

import json
import plistlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.ai_agent_records import TEXT_LIMIT
from rapidtriage.core.evidence import discover_snapshot_candidates, identify_evidence
from tests.test_ai_agent_cataly import SCHEMA
from tests.test_ai_agent_cataly import STATE as CATALY_STATE
from tests.test_ai_agent_dori import HOME, by_type
from tests.test_ai_agents import AgentFixture

AT_MS = 1_710_000_000_000
AT_UTC = "2024-03-09T16:00:00+00:00"


class HubEventTextTests(AgentFixture):
    def test_store_and_mirror_give_one_text_and_one_truncation_flag(self):
        texts = ["unit\0second", "\0" + "가" * TEXT_LIMIT + "tail"]
        db_path = self.root / CATALY_STATE / "cataly.db"
        db_path.parent.mkdir(parents=True)
        with sqlite3.connect(db_path) as db:
            db.executescript(SCHEMA)
            for index, text in enumerate(texts, start=1):
                db.execute("INSERT INTO events (id,at_ms,job,subject,kind,severity,text,urgent,dry) VALUES "
                           "(?,?,'j','s','k','info',?,0,0)", (index, AT_MS, text))
        db.close()
        self.lines(f"{CATALY_STATE}/logs/events.jsonl",
                   *({"id": index, "at_ms": AT_MS, "kind": "k", "job": "j", "subject": "s", "severity": "info",
                      "text": text, "urgent": False, "dry": False} for index, text in enumerate(texts, start=1)))
        rows = [row.details for row in self.rows("cataly-hub") if row.artifact_type == "agent-hub-event"]
        stored = [row for row in rows if row.get("source_table") == "events"]
        mirrored = [row for row in rows if row.get("source_table") != "events"]
        self.assertEqual(len(stored), 2)
        self.assertEqual([r["text"] for r in stored], [r["text"] for r in mirrored])
        self.assertEqual(stored[0]["text"], "unit\0second")
        self.assertEqual(
            ["text-length-limit" in r["flags"] for r in stored + mirrored], [False, True, False, True]
        )
        self.assertEqual(len(stored[1]["text"]), TEXT_LIMIT)


class DoriNameAndTimelineTests(AgentFixture):
    def test_launchd_program_names_the_executable(self):
        plist = {"Label": "com.o.dori-x", "Program": "/fixture/actual", "ProgramArguments": ["label", "argument"]}
        self.write("Users/o/Library/LaunchAgents/com.o.dori-x.plist", plistlib.dumps(plist))
        self.write("Users/o/Library/LaunchAgents/com.o.dori-y.plist",
                   plistlib.dumps({"Label": "com.o.dori-y", "ProgramArguments": ["/bin/y", "argument"]}))
        services = {s["service_label"]: s["command_line"] for s in by_type(self.rows("dori-state"))["agent-service"]}
        self.assertEqual(services, {"com.o.dori-x": "/fixture/actual", "com.o.dori-y": "/bin/y"})
        self.assertNotIn("argument", json.dumps(services))

    def test_an_unfinished_migration_is_its_start_not_a_completed_move(self):
        from rapidtriage.core.artifacts import run_artifact_collection
        from rapidtriage.core.timeline import extract_artifact_events

        for phase in ("hold", "opened", "switched"):
            self.write(f"{HOME}/migrate/{phase}-lane.json", {"name": f"{phase}-lane", "kind": "lane", "phase": phase,
                                                             "from": {"runtime": "herdr", "id": "w1:p3"}, "to": "hc",
                                                             "at": AT_MS})
        payload = run_artifact_collection(self.root, kind="dori-state", records_path=self.root.parent / "rows.jsonl",
                                          preview_limit=1)
        events = extract_artifact_events(payload, self.root.parent / "artifacts-dori-state.json")
        self.assertEqual(
            sorted((e["details"]["phase"], e["timestamp_kind"]) for e in events),
            [("hold", "started"), ("opened", "started"), ("switched", "started")],
        )

    def test_brief_and_receipt_markers_match_whatever_their_case(self):
        for name in ("lane.migrate-1710000000000.md", "LANE2.MIGRATE-1710000000000.MD", "lane3.HANDOFF.MD"):
            self.write(f"{HOME}/briefs/{name}", b"# fixture\n")
        self.write(f"{HOME}/receipts/o__r_4@DEF5678-0F8FAD5B-D9CB-469F-A165-70867728950E.NOVERDICT.TXT", b"x")
        found = by_type(self.rows("dori-state"))
        self.assertEqual(
            sorted((b["lane_key"], b["brief_kind"], b["timestamp_utc"]) for b in found["agent-brief"]),
            [("LANE2", "migrate", AT_UTC), ("lane", "migrate", AT_UTC), ("lane3", "handoff", None)],
        )
        (receipt,) = found["agent-review-receipt"]
        self.assertEqual((receipt["pr_file_key"], receipt["sha"]), ("o__r_4", "DEF5678"))


class SnapshotCandidateCapTests(unittest.TestCase):
    def test_the_candidate_cap_marks_the_count_as_a_lower_bound(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for index in range(51):
                (root / f"snapshot-{index:03d}").mkdir()
            profile = identify_evidence(root).recovery_unlock_profile["snapshot_workflow"]
            self.assertEqual((profile["candidate_count"], profile["scan_truncated"]), (50, True))
            self.assertEqual(profile["scan_stop_reason"], "candidate-limit")
            # Exactly at the cap with nothing left unseen: the count is complete.
            exact = discover_snapshot_candidates(root, limit=51)
            self.assertEqual((len(exact.candidates), exact.truncated, exact.stop_reason), (51, False, ""))
            budget = discover_snapshot_candidates(root, entry_budget=10)
            self.assertEqual((budget.truncated, budget.stop_reason), (True, "entry-budget"))


if __name__ == "__main__":
    unittest.main()
