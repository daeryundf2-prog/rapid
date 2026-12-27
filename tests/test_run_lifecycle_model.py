"""Conformance of one persisted artifact stage and a bookmarked event to run_lifecycle.tla."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hypothesis import settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, initialize, rule

from rapidtriage.artifacts.windows import eventlog
from rapidtriage.core.artifacts import materialize_artifact_payload
from rapidtriage.core.case import (
    build_stable_bookmark_key,
    create_or_update_case_payload,
    load_case_payload,
    save_case_payload,
)
from rapidtriage.core.input_root import resolve_input_root
from rapidtriage.core.review_carryover import (
    CASE_JSON_FILE_NAME,
    carry_review_decisions,
)
from rapidtriage.core.run import RUN_PROFILES, record_run_checkpoint, run_triage_mode
from rapidtriage.core.run.artifact_collection import collect_artifact_stages
from rapidtriage.core.run.incremental_indexing import (
    build_run_evidence_identity,
    build_run_input_fingerprint,
)
from rapidtriage.core.run.stage_reuse import run_stage_reuse_bindings
from tests.evtx_engine_corpus import ansi, wstr
from tests.test_parser_quality_eventlog import Event, EvtxWriter


class RunLifecycleModel(RuleBasedStateMachine):
    def __init__(self):
        super().__init__()
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name).resolve()
        self.output = self.base / "original"
        self.artifacts = self.output / "artifacts"
        self.case = self.output / CASE_JSON_FILE_NAME
        self.key = None
        self.producers = {}
        self.complete = False

        # WHY: provenance: the model is about bookmarks of earlier versions, which do not name the content of their output.
        self.no_mark = patch("rapidtriage.core.case_db.output_contents.output_mark", return_value="")
        self.no_mark.start()
        # WHY: timestamp: the files are written again within the second of the bookmark; the rule on their times has its own test.
        self.no_times = patch("rapidtriage.core.bookmark_state._older_than_output", return_value=False)
        self.no_times.start()

    def teardown(self):
        self.no_times.stop()
        self.no_mark.stop()
        self.temp.cleanup()

    @initialize(root=st.booleans(), revision=st.booleans(), native_requested=st.booleans())
    def start(self, root, revision, native_requested):
        self.collect(root, revision, native_requested, resume=False)
        self.resume_checkpoint()
        self.bookmark(False)

    def collect(self, root, revision, native_requested, *, resume):
        source = self.base / f"source-{int(root)}"
        source_file = source / "Windows/System32/winevt/Logs/sample.evtx"
        # WHY: Fixed size and timestamps let a revision change only the EVTX bytes, independently of relocation.
        ids = [10 + 2 * revision, 11 + 2 * revision]
        labels = [wstr("first"), ansi("자료".encode("cp949") if revision else b"last")]
        writer = EvtxWriter()
        writer.build_chunk(
            [
                Event(
                    record_id=i,
                    provider="fixture",
                    event_id=17,
                    channel="System",
                    when=133801632000000000 + i,
                    computer="sample.invalid",
                    data=[("Label", label)],
                )
                for i, label in zip(ids, labels, strict=True)
            ]
        )
        source_file.parent.mkdir(parents=True, exist_ok=True)
        fixed_ns = 1_700_000_000_000_000_000
        source_file.write_bytes(writer.file_bytes())
        os.utime(source_file, ns=(fixed_ns, fixed_ns))
        inputs = resolve_input_root(source)
        evidence = build_run_evidence_identity(str(source), input_kind=inputs.kind, scan_root=source)
        fingerprint = build_run_input_fingerprint(source, evidence_identity=evidence)
        request = "rust" if native_requested else "python"
        options = {"eventlog": {"evtx_engine": request}}
        bindings = run_stage_reuse_bindings(
            evidence_identity=evidence,
            input_fingerprint=fingerprint["fingerprint"],
            mode="seizure",
            input_kind=inputs.kind,
            artifact_kinds=["eventlog"],
            max_file_count=100,
            rule_set=None,
            collector_options=options,
            known_good={},
            extract={},
        )
        # WHY: EVTX provenance uses file offsets, but the decoder sees offsets relative to the first chunk.
        calls = []

        def observe(cls, engine):
            decode_record = cls.decode_record

            def decode(decoder, offset, size):
                before = len(calls)
                file_offset = 4096 + offset
                result = decode_record(decoder, offset, size)
                producer = engine
                if engine == "rust":
                    # WHY: Fallback decodes earlier EVTX records to warm the cache. Attribute only the current offset.
                    if (file_offset, "python") in calls[before:]:
                        producer = "python"
                    del calls[before:]
                calls.append((file_offset, producer))
                return result

            return patch.object(cls, "decode_record", decode)

        with observe(eventlog.EvtxChunkDecoder, "python"), observe(eventlog.NativeEvtxChunkDecoder, "rust"):
            outputs, _ = collect_artifact_stages(
                inputs,
                ["eventlog"],
                artifacts_dir=self.artifacts,
                resume=resume,
                rule_set=None,
                collector_options=options,
                reuse_bindings=bindings,
            )
        _, self.path, reused = outputs["eventlog"]
        key = (root, revision, request)
        assert reused == (resume and self.complete and key == self.key)
        if reused:
            assert not calls
        else:
            assert len(calls) == len(ids)
            self.producers = dict(calls)
        self.root = source
        self.key = key
        self.complete = True
        checkpoints = []
        record_run_checkpoint(checkpoints, "artifacts-eventlog", self.path, reused=reused)
        assert checkpoints[0]["status"] == ("reused" if reused else "completed")
        self.payload = materialize_artifact_payload(json.loads(self.path.read_text(encoding="utf-8")), payload_path=self.path)
        rows = self.payload["artifacts"]
        (file_row,) = (row for row in rows if row["artifact_type"] == "eventlog-file")
        file_details = file_row["details"]
        assert file_details["source_hashes"]["sha256"] == hashlib.sha256(writer.file_bytes()).hexdigest()
        assert file_row["details"].get("native_evtx_engine_requested", "python") == request
        assert self.payload["root"] == str(source)
        assert all(Path(row["path"]).is_relative_to(source) for row in rows)
        self.event_slots = [i for i, row in enumerate(rows) if row["artifact_type"] == "eventlog-event"]
        assert [int(rows[i]["details"]["record_id"]) for i in self.event_slots] == ids
        # WHY: The fallback offset divides the two decoders' records within this single synthetic EVTX chunk.
        file_engine = file_details.get("native_evtx_engine", "python")
        boundary = file_details.get("native_evtx_engine_python_fallback_first_record_offset")
        if file_engine == "rust" and revision:
            assert boundary == rows[self.event_slots[1]]["details"]["evtx_record_offset"]
            assert file_details["native_evtx_engine_python_fallback_first_record_id"] == ids[1]
            assert file_details["native_evtx_engine_python_fallback_chunk_count"] == 1
        else:
            assert boundary is None
        for i in self.event_slots:
            event = rows[i]["details"]
            assert event["source_path"] == file_details["source_path"] == str(source_file)
            offset = event["evtx_record_offset"]
            inherited = "python" if boundary is not None and offset >= boundary else file_engine
            assert event.get("native_evtx_engine", inherited) == self.producers[offset]

    @rule(root=st.booleans(), revision=st.booleans(), native_requested=st.booleans())
    def resume(self, root, revision, native_requested):
        self.collect(root, revision, native_requested, resume=True)

    @rule()
    def resume_checkpoint(self):
        root, revision, request = self.key
        self.collect(root, revision, request == "rust", resume=True)

    @rule(lose_fingerprint=st.booleans())
    def resume_published_run(self, lose_fingerprint):
        # WHY: The public resume path reads the saved evidence fingerprint before calculating collector bindings.
        # WHY: a run refuses the folder that holds the results of another evidence source.
        output = self.base / f"public-run-{int(self.key[0])}"
        options = {"eventlog": {"evtx_engine": self.key[2]}}
        skip = [kind for kind in RUN_PROFILES["seizure"].artifacts_kinds if kind != "eventlog"]
        args = dict(mode="seizure", output_dir=output, case_db=False, skip_tasks=skip, collector_options=options)
        run_triage_mode(self.root, **args)
        if lose_fingerprint:
            (output / "rapidtriage-run-fingerprint.json").unlink()
        resumed = run_triage_mode(self.root, resume=True, **args)
        assert ("artifacts-eventlog" in resumed["safety"]["reused_outputs"]) == (not lose_fingerprint)
        path = Path(resumed["outputs"]["artifacts_eventlog"])
        rows = materialize_artifact_payload(json.loads(path.read_text(encoding="utf-8")), payload_path=path)["artifacts"]
        assert [row["details"]["record_id"] for row in rows if row["artifact_type"] == "eventlog-event"] == [
            self.payload["artifacts"][i]["details"]["record_id"] for i in self.event_slots
        ]

    @rule()
    def partial_checkpoint(self):
        checkpoint = json.loads(self.path.read_text(encoding="utf-8"))
        checkpoint["summary"]["collection_status"] = "cancelled-partial"
        self.path.write_text(json.dumps(checkpoint), encoding="utf-8")
        self.complete = False

    @rule(second=st.booleans())
    def bookmark(self, second):
        self.slot = self.event_slots[int(second)]
        self.reviewed = self.payload["artifacts"][self.slot]
        self.note = "review event " + str(self.reviewed["details"]["record_id"])
        payload = create_or_update_case_payload(
            self.case,
            bookmark_id="decision",
            source_path=self.path,
            source_pointer=f"/artifacts/{self.slot}",
            note=self.note,
            review_status="relevant",
        )
        save_case_payload(self.case, payload)
        self.has_digest = True

    @rule()
    def load_legacy_bookmark(self):
        payload = load_case_payload(self.case)
        (bookmark,) = payload["bookmarks"]
        reference, snapshot = bookmark["reference"], bookmark["snapshot"]
        reference.pop("row_sha256", None)
        reference["stable_key"] = build_stable_bookmark_key(
            source_command=reference["command"],
            source_file=reference["file"],
            source_path=snapshot["path"],
            source_hash=snapshot["hash"],
            source_timestamp=snapshot["timestamp"],
            artifact_key=snapshot["artifact_key"],
            summary=snapshot["summary"],
        )
        save_case_payload(self.case, payload)
        self.has_digest = False

    @rule(layout=st.sampled_from(("same", "moved", "absent", "ambiguous")))
    def replay(self, layout):
        rows = self.payload["artifacts"]
        current = rows[self.slot]
        others = [row for i, row in enumerate(rows) if i != self.slot]
        projected = {
            "same": rows,
            "moved": others + [current],
            "absent": others,
            "ambiguous": others + [current, current],
        }[layout]
        with tempfile.TemporaryDirectory(dir=self.base) as temp:
            dest = Path(temp)
            path = dest / self.path.relative_to(self.output)
            path.parent.mkdir()
            path.write_text(json.dumps({**self.payload, "artifacts": projected}), encoding="utf-8")
            record = carry_review_decisions(
                original_output=self.output,
                recorded_output_dir=str(self.output),
                recorded_root=str(self.root),
                replay_output=dest,
                replay_summary={"root": str(self.root)},
            )
            (decision,) = record["case_bookmarks"]
            matches = [i for i, row in enumerate(projected) if row == self.reviewed]
            expected = None
            if self.has_digest and current == self.reviewed:
                if self.slot in matches:
                    expected = self.slot
                elif len(matches) == 1:
                    (expected,) = matches
            assert decision["carried"] == (expected is not None)
            replay_case = dest / CASE_JSON_FILE_NAME
            if expected is None:
                assert not replay_case.exists()
            else:
                (bookmark,) = load_case_payload(replay_case)["bookmarks"]
                assert bookmark["reference"]["pointer"] == f"/artifacts/{expected}"
                assert (bookmark["note"], bookmark["review"]["status"]) == (
                    self.note,
                    "relevant",
                )
                assert projected[expected] == self.reviewed


TestRunLifecycle = RunLifecycleModel.TestCase
TestRunLifecycle.settings = settings(max_examples=24, stateful_step_count=9, deadline=None)

class PartialCheckpointReviewTests(unittest.TestCase):
    def test_review_and_replay_leave_partial_stage_incomplete(self):
        model = RunLifecycleModel()
        self.addCleanup(model.teardown)
        model.start(False, False, False)
        model.partial_checkpoint()
        model.bookmark(False)
        model.replay("same")
        self.assertFalse(model.complete)
        model.resume_checkpoint()
