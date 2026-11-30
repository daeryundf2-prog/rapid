"""A run keeps its identity while changed summary bytes acquire an attributable revision (#127)."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from rapidtriage.core.jobs import RunJobStore


class ImportRevisionProperties(unittest.TestCase):
    @settings(max_examples=18, derandomize=True, database=None, deadline=None)
    @given(counts=st.lists(st.integers(0, 4), min_size=2, max_size=6))
    def test_reimports_keep_the_first_owner_and_run_id(self, counts):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            store = RunJobStore()
            run_ids = set()
            for index, count in enumerate(counts):
                (folder / "rapidtriage-run-summary.json").write_text(
                    json.dumps({"mode": "seizure", "outputs": {}, "file_count": count}), encoding="utf-8"
                )
                job = store.import_completed_run(folder, owner=f"operator-{index}")
                run_ids.add(job.run_id)
                self.assertEqual(job.owner, "operator-0")
                self.assertEqual(job.summary["file_count"], count)
            self.assertEqual(len(run_ids), 1)

    @unittest.skipUnless(hasattr(RunJobStore, "import_revisions"), "PR #127 adds the import revision log")
    @settings(max_examples=18, derandomize=True, database=None, deadline=None)
    @given(notes=st.lists(st.sampled_from(["one", "two", "기록\u2028끝"]), min_size=2, max_size=7))
    def test_persisted_revision_chain_contains_exactly_the_byte_changes(self, notes):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            folder = base / "run"
            folder.mkdir()
            state = base / "state" / "runs.json"
            store = RunJobStore(state_path=state)
            digests = []
            for index, note in enumerate(notes):
                data = json.dumps({"mode": "seizure", "outputs": {}, "note": note}, ensure_ascii=False).encode()
                digests.append(hashlib.sha256(data).hexdigest())
                (folder / "rapidtriage-run-summary.json").write_bytes(data)
                job = store.import_completed_run(folder, owner=f"operator-{index}")
            history = RunJobStore(state_path=state).import_revisions(job.run_id)
            changes = [(digests[i-1], digest, f"operator-{i}", notes[i-1]) for i, digest in enumerate(digests)
                       if i and digest != digests[i-1]]
            self.assertEqual(
                [(row["summary_sha256"], row["reimport_summary_sha256"], row["reimport_actor"],
                  row["summary"]["note"]) for row in history], changes
            )
