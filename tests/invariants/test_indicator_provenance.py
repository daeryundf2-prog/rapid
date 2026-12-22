"""Exercise the doctor-only indicator worker across the run's stage cache."""

import hashlib
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from rapidtriage.cli import main
from rapidtriage.core import docs, indicator_kernel, run


class IndicatorLifecycleContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        base = Path(temp.name)
        source = base / "source"
        source.mkdir()
        # ASCII-only field with an unambiguous match in the synthetic worker.
        address = "192.0.2.42"
        (source / f"{address}.txt").write_text(f"fixture {address}", encoding="utf-8")
        output = base / "output"
        replay = base / "replay"
        audit = output / "rapidtriage-run-audit.json"
        worker = base / "worker"
        worker.write_bytes(b"synthetic indicator worker A")
        cls.old_digest = hashlib.sha256(worker.read_bytes()).hexdigest()
        profile = replace(run.RUN_PROFILES["fraud"], artifacts_kinds=())
        calls = []

        def scan_batch(texts, **kwargs):
            # The worker boundary returns independent spans and counts actual input scalars.
            calls.extend(texts)
            hits = {}
            for index, text in enumerate(texts):
                if address in text:
                    start = text.index(address)
                    hits[index] = [(1, start, start + len(address))]
            return hits

        def invoke(destination, *args):
            stderr = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
                code = main(["run", str(source), "--output-dir", str(destination), *args])
            if code != 0:
                raise RuntimeError(f"run returned {code}")
            return stderr.getvalue()

        def observed(destination):
            content = (destination / "rapidtriage-indicators.json").read_bytes()
            receipt = json.loads((destination / audit.name).read_text(encoding="utf-8"))
            record, = [entry for entry in receipt["integrity"]["generated_outputs"] if entry["label"] == "indicators"]
            if record["sha256"] != hashlib.sha256(content).hexdigest():
                raise AssertionError("indicator file no longer matches the run receipt")
            indicators = json.loads(content)
            summary = json.loads((destination / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))
            return indicators, summary["disclosures"]["indicators"]["kernel"]

        options = ("--mode", "fraud", "--read-only", "--no-case-db")
        with (
            patch.dict(run.RUN_PROFILES, {"fraud": profile}),
            patch.object(docs.manifest, "all_providers", return_value=[]),
            patch.dict(os.environ, {indicator_kernel.WORKER_ENV: "1"}),
            patch.object(indicator_kernel, "worker_path", return_value=worker),
            patch.object(indicator_kernel, "scan_batch", side_effect=scan_batch),
        ):
            with patch.object(run.stages, "build_indicator_summary", side_effect=KeyboardInterrupt):
                try:
                    invoke(output, *options)
                except KeyboardInterrupt:
                    pass
                else:
                    raise AssertionError("indicator stage did not interrupt the fresh run")
            cls.pre_resume_calls = len(calls)
            invoke(output, *options, "--resume")
            cls.produced, cls.disclosed = observed(output)
            cls.producer_count = len(calls) - cls.pre_resume_calls
            cls.matched = address
            calls.clear()
            worker.write_bytes(b"synthetic indicator worker B")
            cls.new_digest = hashlib.sha256(worker.read_bytes()).hexdigest()
            # Same input, different build. Persisted counters still belong to A.
            invoke(output, *options, "--resume")
            cls.reused, cls.reused_disclosure = observed(output)
            cls.reuse_calls = len(calls)
            options_record = json.loads(audit.read_text(encoding="utf-8"))["provenance"]["options"]
            cls.reused_outputs = options_record["reused_outputs"]
            cls.replay_warnings = invoke(replay, "--replay-audit", str(audit))
            cls.replayed, cls.replay_disclosure = observed(replay)
            cls.replay_count = len(calls) - cls.reuse_calls

    def test_stage_counters_follow_the_scalars_actually_scanned(self):
        self.assertEqual(self.pre_resume_calls, 0)
        self.assertGreater(self.producer_count, 0)
        self.assertIn(self.matched, [row["value"] for row in self.produced["indicators"]])
        self.assertEqual(self.produced["indicator_kernel"]["native_rows"], self.producer_count)
        self.assertEqual(self.disclosed, self.produced["indicator_kernel"])
        self.assertIn("indicators", self.reused_outputs)
        self.assertEqual(self.reuse_calls, 0)
        self.assertEqual(self.reused["indicators"], self.produced["indicators"])
        self.assertEqual(self.reused_disclosure, self.disclosed)
        self.assertGreater(self.replay_count, 0)
        self.assertEqual(self.replay_disclosure["native_rows"], self.replay_count)
        self.assertIn(self.matched, [row["value"] for row in self.replayed["indicators"]])

    @unittest.expectedFailure
    def test_replaying_reused_worker_output_discloses_build_change(self):
        # Build-difference family (#213). Main omits this doctor worker from the run audit.
        self.assertIn(self.old_digest[:12], self.replay_warnings)
        self.assertIn(self.new_digest[:12], self.replay_warnings)
