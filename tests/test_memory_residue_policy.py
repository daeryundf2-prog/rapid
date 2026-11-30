"""Memory residue selection is shared by run plans, CLI replay and the web job queue."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from rapidtriage.cli.parser import build_parser
from rapidtriage.core.jobs import RunRequest
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.run.plan import (
    MEMORY_RESIDUE_TASK,
    REASON_OPTION_OFF,
    REASON_PRE_RUN,
    build_run_plan,
    find_task,
    plan_preview,
)


class MemoryResiduePolicyTests(unittest.TestCase):
    def test_run_and_preview_follow_the_profile_and_explicit_overrides(self) -> None:
        for mode, default in (("seizure", True), ("hacking", True), ("recovery", True), ("fraud", False)):
            for override in (None, True, False):
                with self.subTest(mode=mode, override=override):
                    enabled = default if override is None else override
                    task = find_task(build_run_plan(mode=mode, memory_residue=override), MEMORY_RESIDUE_TASK)
                    self.assertEqual(task["group"], "memory")
                    self.assertEqual(task["status"], "queued" if enabled else "skipped")
                    self.assertEqual(task["reason"], None if enabled else REASON_OPTION_OFF)
                    preview = plan_preview(mode, memory_residue=override)
                    group = next(group for group in preview["groups"] if group["id"] == "memory")
                    row = next(row for row in group["tasks"] if row["id"] == MEMORY_RESIDUE_TASK)
                    self.assertEqual(row["default_on"], enabled)

    def test_task_and_group_skips_win_over_opt_in(self) -> None:
        for targets in ({"skip_tasks": [MEMORY_RESIDUE_TASK]}, {"skip_groups": ["memory"]}):
            plan = build_run_plan(mode="fraud", memory_residue=True, actor="web", **targets)
            task = find_task(plan, MEMORY_RESIDUE_TASK)
            self.assertEqual(task["status"], "skipped")
            self.assertEqual(task["reason"], REASON_PRE_RUN)
            self.assertEqual(task["requested_by"]["actor"], "web")

    def test_cli_and_persisted_requests_keep_three_distinct_states(self) -> None:
        parser = build_parser()
        for flags, expected in (([], None), (["--memory-residue"], True), (["--no-memory-residue"], False)):
            args = parser.parse_args(["run", ".", "--mode", "fraud", *flags])
            self.assertIs(args.kakaotalk_memory, expected)
            request = RunRequest(root=".", mode="fraud", memory_residue=expected)
            self.assertIs(RunRequest.from_dict(request.to_dict()).memory_residue, expected)
        self.assertTrue(RunRequest.from_dict({"root": ".", "mode": "fraud"}).memory_residue)

    def test_resume_rebuilds_dependent_outputs_when_residue_selection_changes(self) -> None:
        from rapidtriage.artifacts import get_artifact_collector

        provider = get_artifact_collector(MEMORY_RESIDUE_TASK)
        with TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            source.mkdir()
            output = Path(tmp) / "out"
            with patch.object(type(provider), "collect", autospec=True, return_value=[]) as collect:
                first = run_triage_mode(source, mode="fraud", output_dir=output, memory_residue=True)
                self.assertIn(f"artifacts_{MEMORY_RESIDUE_TASK}", first["outputs"])
                collect.assert_called_once()
                second = run_triage_mode(source, mode="fraud", output_dir=output, resume=True)
                collect.assert_called_once()
                receipt_path = Path(second["outputs"][f"artifacts_{MEMORY_RESIDUE_TASK}"])
                receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
                self.assertEqual(receipt["summary"]["collection_status"], "skipped")
                self.assertEqual(receipt["summary"]["artifact_count"], 0)
                self.assertEqual(Path(receipt["records_path"]).read_bytes(), b"")
                self.assertFalse(second["safety"]["memory_residue"])
                self.assertNotIn("manifest", second["safety"]["reused_outputs"])
                self.assertNotIn("timeline", second["safety"]["reused_outputs"])
