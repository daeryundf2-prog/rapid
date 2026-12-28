"""Results of a finished run, after a second run in the same folder stopped half way."""

from __future__ import annotations

import contextlib
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts import get_artifact_collector
from rapidtriage.core.case_report import build_case_report_markdown
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.jobs.execution import poke_run_control
from rapidtriage.core.report_disclosures import collect_disclosures
from rapidtriage.core.report_sections import key_limits
from rapidtriage.core.run import later_run, run_triage_mode
from rapidtriage.core.run import pipeline as run_pipeline
from rapidtriage.core.run import stages as run_stages
from rapidtriage.core.run.later_run import (
    CHECK_LABEL,
    EARLIER_RESULT_NOTICE,
    OUTCOME_LABEL,
    RERUN_RUNNING,
    RERUN_STOPPED,
    STATE_UNKNOWN,
    UNKNOWN_STATE_NOTICE,
)
from rapidtriage.core.run.plan import append_control_request
from rapidtriage.core.run_report import PLAN_OUTCOME_TEXT

_KILLED_WHILE_CANCELLED = """
import os, sys
from pathlib import Path
from rapidtriage.core.jobs.execution import poke_run_control
from rapidtriage.core.run import run_triage_mode, stages
from rapidtriage.core.run.plan import append_control_request
evidence, output = map(Path, sys.argv[1:])
def killed(*_args, **_options):
    append_control_request(output, "cancel_all", (), actor="web")
    poke_run_control(output)
    os._exit(9)
stages._run_docs_stage = killed
run_triage_mode(evidence, mode="fraud", output_dir=output, overwrite=True)
"""


class LaterRunTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.evidence, self.output = Path(folder.name) / "evidence", Path(folder.name) / "out"
        self.evidence.mkdir()
        (self.evidence / "memo.txt").write_text("invoice", encoding="utf-8")

    def run_mode(self, source: Path | None = None, **options: object) -> dict[str, object]:
        with contextlib.redirect_stderr(io.StringIO()):
            return run_triage_mode(source or self.evidence, mode="fraud", output_dir=self.output, **options)  # type: ignore[arg-type]

    def first_limit(self, summary: dict[str, object]) -> str:
        return key_limits(collect_disclosures(summary), [], summary, None)[0]

    def report(self) -> str:
        return (self.output / "rapidtriage-run-report.md").read_text(encoding="utf-8")

    def verdicts(self) -> list[str]:
        """What the written report says beside its two verdict labels."""
        return [
            found.group(1)
            for name in (OUTCOME_LABEL, CHECK_LABEL)
            if (found := re.search(rf"^\| {name} \| (.*) \|$", self.report(), re.MULTILINE)) is not None
        ]

    def cancelling(self, stage: object) -> object:
        """``stage``, before which the examiner cancels everything."""

        def run_stage(*args: object, **options: object) -> object:
            append_control_request(self.output, "cancel_all", (), actor="web")
            poke_run_control(self.output)
            return stage(*args, **options)  # type: ignore[operator]

        return run_stage

    def test_a_second_run_that_stops_takes_the_verdict_out_of_every_report(self) -> None:
        first = self.run_mode()
        listed = RunJobStore().import_completed_run(self.output)
        places = f"| {OUTCOME_LABEL} | `{self.output.resolve()}"
        self.assertIn(PLAN_OUTCOME_TEXT["complete"], self.report())
        self.assertEqual(len(self.verdicts()), 2)
        self.assertNotIn(EARLIER_RESULT_NOTICE, " ".join([*self.verdicts(), self.first_limit(first)]))

        for options in ({"overwrite": True}, {"resume": True}):
            with self.subTest(options):
                seen: list[str | None] = []

                def stopping(*_args: object, _seen: list[str | None] = seen, **_options: object) -> None:
                    _seen.append(listed.plan_outcome)
                    raise MemoryError

                with mock.patch.object(run_stages, "_run_docs_stage", stopping), self.assertRaises(MemoryError):
                    self.run_mode(**options)
                self.assertEqual([*seen, listed.plan_outcome], [RERUN_RUNNING, RERUN_STOPPED])
                self.assertIn(places, self.report())
                self.assertEqual(self.report().count(f"> **{EARLIER_RESULT_NOTICE}"), 1)
                self.assertEqual(self.verdicts(), [EARLIER_RESULT_NOTICE] * 2)
                self.assertNotIn(PLAN_OUTCOME_TEXT["complete"], self.report())
                imported = RunJobStore().import_completed_run(self.output)
                self.assertEqual(imported.plan_outcome, RERUN_STOPPED)
                for summary in (first, imported.summary):
                    self.assertTrue(self.first_limit(summary or {}).startswith(EARLIER_RESULT_NOTICE))

        healed = self.run_mode(resume=True)
        self.assertEqual(listed.plan_outcome, "complete")
        self.assertNotIn(EARLIER_RESULT_NOTICE, self.report())
        self.assertNotIn(EARLIER_RESULT_NOTICE, self.first_limit(healed))

    def test_a_progress_file_that_was_held_for_a_moment_is_read_again(self) -> None:
        self.run_mode()
        listed = RunJobStore().import_completed_run(self.output)
        with mock.patch.object(run_stages, "_run_docs_stage", side_effect=MemoryError()), self.assertRaises(MemoryError):
            self.run_mode(overwrite=True)
        with (
            mock.patch.object(later_run, "read_run_progress", return_value=None),
            mock.patch.object(later_run, "_READ_AGAIN_SECONDS", (0, 0)),
        ):
            self.assertEqual(listed.plan_outcome, STATE_UNKNOWN)
            self.assertIn(UNKNOWN_STATE_NOTICE, build_case_report_markdown(run_summary=listed.summary or {}, case_payload={}, submission_manifest={}))
        self.assertEqual(listed.plan_outcome, RERUN_STOPPED)

    def test_a_folder_that_is_out_of_reach_is_not_called_complete(self) -> None:
        self.run_mode()
        listed = RunJobStore().import_completed_run(self.output)
        away = self.output.rename(self.output.with_name("away"))
        self.assertEqual(listed.plan_outcome, STATE_UNKNOWN)
        self.assertEqual((listed.stated_failure or {})["cause"], UNKNOWN_STATE_NOTICE)
        for name in ("rapidtriage-case.db", "rapidtriage-case-report.md"):
            self.output.mkdir(exist_ok=True)
            (self.output / name).touch()
            self.assertEqual(listed.plan_outcome, STATE_UNKNOWN)
        markdown = build_case_report_markdown(run_summary=listed.summary or {}, case_payload={}, submission_manifest={})
        self.assertIn(UNKNOWN_STATE_NOTICE, markdown)
        shutil.rmtree(self.output)
        away.rename(self.output)
        (self.output / "rapidtriage-run-progress.json").unlink()
        self.assertEqual((listed.plan_outcome, listed.stated_failure), ("complete", None))

    def test_a_clock_that_was_set_back_hides_no_stopped_run(self) -> None:
        self.run_mode()
        path = self.output / "rapidtriage-run-summary.json"
        summary = json.loads(path.read_text(encoding="utf-8"))
        path.write_text(json.dumps({**summary, "generated_at": "2099-01-01T00:00:00+00:00"}), encoding="utf-8")
        with mock.patch.object(run_stages, "_run_docs_stage", side_effect=MemoryError()), self.assertRaises(MemoryError):
            self.run_mode(overwrite=True)
        imported = RunJobStore().import_completed_run(self.output)
        self.assertEqual(imported.plan_outcome, RERUN_STOPPED)
        self.assertTrue(self.first_limit(imported.summary or {}).startswith(EARLIER_RESULT_NOTICE))

    def test_a_run_during_which_the_clock_was_set_back_is_no_later_run_of_itself(self) -> None:
        path = self.output / "rapidtriage-run-summary.json"
        with mock.patch.object(type(get_artifact_collector("browser")), "collect", side_effect=ValueError("synthetic")):
            self.run_mode()
            summary = {**json.loads(path.read_text(encoding="utf-8")), "generated_at": "2000-01-01T00:00:00+00:00"}
            path.write_text(json.dumps(summary), encoding="utf-8")
            listed = RunJobStore().import_completed_run(self.output)
            for said in (str((listed.stated_failure or {})["cause"]), self.first_limit(summary)):
                self.assertNotIn("다시 처리했고", said)
            self.assertEqual(listed.plan_outcome, "partial")
            self.run_mode(overwrite=True)
        for said in (str((listed.stated_failure or {})["cause"]), self.first_limit(summary)):
            self.assertIn("다시 처리했고", said)
        with mock.patch.object(run_stages, "_run_docs_stage", side_effect=MemoryError()), self.assertRaises(MemoryError):
            self.run_mode(overwrite=True)
        self.assertEqual(listed.plan_outcome, RERUN_STOPPED)

    def test_a_cancelled_second_run_writes_its_own_summary_and_report(self) -> None:
        for module, stage in ((run_pipeline, "prepare_run_input_root"), (run_stages, "_run_docs_stage")):
            with self.subTest(stage):
                first = self.run_mode(overwrite=True)
                listed = RunJobStore().import_completed_run(self.output)
                with mock.patch.object(module, stage, self.cancelling(getattr(module, stage))):
                    cancelled = self.run_mode(overwrite=True)
                self.assertGreater(str(cancelled["generated_at"]), str(first["generated_at"]))
                self.assertTrue(self.verdicts()[0].startswith(PLAN_OUTCOME_TEXT["cancelled"]), self.verdicts())
                self.assertNotIn(PLAN_OUTCOME_TEXT["complete"], self.report())
                self.assertEqual(RunJobStore().import_completed_run(self.output).plan_outcome, "cancelled")
                self.assertEqual(listed.plan_outcome, RERUN_STOPPED)
                self.assertIn("취소", (listed.stated_failure or {})["cause"])
                self.assertTrue(self.first_limit(first).startswith(EARLIER_RESULT_NOTICE))

    def test_a_second_run_that_leaves_steps_undone_takes_the_complete_from_the_first(self) -> None:
        first = self.run_mode()
        listed = RunJobStore().import_completed_run(self.output)
        with mock.patch.object(type(get_artifact_collector("browser")), "collect", side_effect=ValueError("synthetic")):
            self.run_mode(overwrite=True)
        self.assertEqual((listed.plan_outcome, (listed.stated_failure or {})["code"]), ("partial", "partial"))
        self.assertIn("다시 처리했고", self.first_limit(first))
        again = RunJobStore().import_completed_run(self.output)
        self.assertEqual(again.plan_outcome, "partial")
        self.assertNotIn("다시 처리했고", self.first_limit(again.summary or {}))
        self.run_mode(overwrite=True)
        self.assertEqual((listed.plan_outcome, again.plan_outcome), ("complete", "partial"))

    def test_a_second_run_that_is_killed_while_it_is_cancelled_counts_as_stopped(self) -> None:
        first = self.run_mode()
        killed = subprocess.run(
            [sys.executable, "-c", _KILLED_WHILE_CANCELLED, str(self.evidence), str(self.output)], capture_output=True, timeout=120
        )
        self.assertEqual(killed.returncode, 9, killed.stderr)
        self.assertEqual(self.verdicts(), [EARLIER_RESULT_NOTICE] * 2)
        for summary in (first, RunJobStore().import_completed_run(self.output).summary):
            self.assertTrue(self.first_limit(summary or {}).startswith(EARLIER_RESULT_NOTICE))

    def test_carving_reads_a_single_file_that_no_other_reader_opens(self) -> None:
        dump = self.evidence.with_name("memory.dmp")
        dump.write_bytes(bytes(4096))
        self.assertIn("carving", self.run_mode(dump, carve=True))


if __name__ == "__main__":
    unittest.main()
