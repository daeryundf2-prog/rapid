"""Generated collector inputs for merged audit findings 13–17 (PR #129)."""

import datetime as dt
import json
import plistlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from rapidtriage.artifacts import get_artifact_collector
from rapidtriage.artifacts.ai_agent_records import TEXT_LIMIT
from rapidtriage.core.artifacts import run_artifact_collection
from rapidtriage.core.evidence import discover_snapshot_candidates
from rapidtriage.core.timeline import extract_artifact_events
from tests.test_ai_agent_cataly import SCHEMA, STATE
from tests.test_ai_agent_dori import HOME, by_type


@st.composite
def mixed_case(draw, word):
    upper = draw(st.lists(st.booleans(), min_size=len(word), max_size=len(word)))
    return "".join(char.upper() if flag else char for char, flag in zip(word, upper))


class CollectorFidelityProperties(unittest.TestCase):
    @settings(max_examples=24, derandomize=True, database=None)
    @given(
        encoding=st.sampled_from(["UTF-8", "UTF-16le", "UTF-16be"]),
        unit=st.sampled_from(["a", "갓", "🌱"]),
        size=st.sampled_from([2, 17, TEXT_LIMIT - 1, TEXT_LIMIT, TEXT_LIMIT + 1, TEXT_LIMIT + 3]),
        nul_position=st.integers(min_value=0, max_value=TEXT_LIMIT + 2),
    )
    def test_store_and_mirror_preserve_text_up_to_the_same_character_limit(self, encoding, unit, size, nul_position):
        nul = min(nul_position, size - 1)
        message = unit * nul + "\0" + unit * (size - nul - 1)
        event = {"id": 1, "at_ms": 1_710_000_000_000, "kind": "sample", "job": "job", "subject": "event",
                 "severity": "info", "text": message, "urgent": False, "dry": False}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = root / STATE
            (store / "logs").mkdir(parents=True)
            with closing(sqlite3.connect(store / "cataly.db")) as db:
                db.execute(f"PRAGMA encoding='{encoding}'")
                db.executescript(SCHEMA)
                db.execute("INSERT INTO events(id, at_ms, kind, job, subject, severity, text, urgent, dry) "
                           "VALUES (:id, :at_ms, :kind, :job, :subject, :severity, :text, :urgent, :dry)", event)
                db.commit()
            (store / "logs" / "events.jsonl").write_text(json.dumps(event, ensure_ascii=False) + "\n", encoding="utf-8")
            events = by_type(get_artifact_collector("cataly-hub").collect(root))["agent-hub-event"]
            self.assertCountEqual([row.get("source_table") == "events" for row in events], [True, False])
            for row in events:
                self.assertEqual(row["text"], message[:TEXT_LIMIT])
                self.assertEqual("text-length-limit" in row["flags"], size > TEXT_LIMIT)

    @settings(max_examples=16, derandomize=True, database=None)
    @given(
        program=st.sampled_from([None, "", "/sample/bin/tool", "/sample/bin/실행"]),
        arguments=st.lists(st.text(alphabet="abcdef자료", min_size=1, max_size=8), min_size=1, max_size=5),
    )
    def test_service_names_only_the_selected_executable(self, program, arguments):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            service = root / HOME / "disabled-launchd" / "test.dori-job.plist"
            service.parent.mkdir(parents=True)
            plist = {"Label": "test.dori-job", "ProgramArguments": arguments}
            if program is not None:
                plist["Program"] = program
            service.write_bytes(plistlib.dumps(plist))
            row, = by_type(get_artifact_collector("dori-state").collect(root))["agent-service"]
            self.assertEqual(row["command_line"], program or arguments[0])

    @settings(max_examples=16, derandomize=True, database=None)
    @given(marker=mixed_case("migrate"), suffix=mixed_case("md"), receipt=mixed_case("noverdict.txt"),
           key=st.text(alphabet="abcDEF자료", min_size=1, max_size=10))
    def test_filename_markers_ignore_case_but_keep_captured_spelling(self, marker, suffix, receipt, key):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            brief = root / HOME / "briefs" / f"{key}.{marker}-1710000000000.{suffix}"
            brief.parent.mkdir(parents=True)
            brief.write_bytes(b"# sample")
            tail = root / HOME / "receipts" / f"{key}@Abcdef0-00000000-0000-4000-8000-000000000001.{receipt}"
            tail.parent.mkdir(parents=True)
            tail.write_bytes(b"sample")
            rows = by_type(get_artifact_collector("dori-state").collect(root))
            brief_row, = rows["agent-brief"]
            receipt_row, = rows["agent-review-receipt"]
            self.assertEqual((brief_row["lane_key"], brief_row["brief_kind"]), (key, "migrate"))
            self.assertEqual((receipt_row["pr_file_key"], receipt_row["sha"]), (key, "Abcdef0"))

    @settings(max_examples=12, derandomize=True, database=None)
    @given(phase=st.sampled_from(["hold", "opened", "switched"]),
           seconds=st.integers(min_value=1_700_000_000, max_value=1_800_000_000))
    def test_journal_time_describes_the_start_in_every_phase(self, phase, seconds):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            journal = root / HOME / "migrate" / "sample.json"
            journal.parent.mkdir(parents=True)
            journal.write_text(
                json.dumps({"name": "sample", "kind": "lane", "phase": phase, "at": seconds * 1000}),
                encoding="utf-8",
            )
            payload = run_artifact_collection(root, kind="dori-state")
            events = extract_artifact_events(payload, root.parent / "artifacts-dori-state.json")
            event, = [event for event in events if event["details"]["artifact_type"] == "agent-migration"]
            self.assertEqual((event["timestamp_kind"], event["details"]["phase"]), ("started", phase))
            self.assertEqual(dt.datetime.fromisoformat(event["timestamp"]), dt.datetime.fromtimestamp(seconds, dt.timezone.utc))

    @settings(max_examples=32, derandomize=True, database=None)
    @given(count=st.integers(0, 12), limit=st.integers(0, 10), budget=st.integers(0, 14))
    def test_snapshot_truncation_reports_the_first_bound_that_left_work_unseen(self, count, limit, budget):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for number in range(count):
                (root / f"snapshot-{number}").mkdir()
            result = discover_snapshot_candidates(root, limit=limit, entry_budget=budget)
            self.assertEqual(len(result.candidates), min(count, limit, budget))
            self.assertEqual(result.entries_seen, min(count, limit + 1, budget))
            self.assertEqual(result.truncated, count > min(limit, budget))
            if not result.truncated:
                self.assertEqual(result.stop_reason, "")
            else:
                self.assertEqual(result.stop_reason, "entry-budget" if budget <= limit else "candidate-limit")
