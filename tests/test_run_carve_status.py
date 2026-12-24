import errno
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.cli import main
from rapidtriage.core.carving import (
    CARVE_CHECKPOINT_NAME,
    SCAN_CHUNK_BYTES,
    CarvingError,
    run_bounded_carving,
)
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.run.plan import find_group, find_task
from tests.schema_validation import validate


class RunCarveStatusTests(unittest.TestCase):
    def test_run_reports_partial_carving_until_resume_finishes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "input"
            root.mkdir()
            pdf = b"%PDF-1.4\nsynthetic\n%%EOF"
            with (root / "sample.bin").open("wb") as stream:
                stream.write(pdf)
                stream.truncate(SCAN_CHUNK_BYTES + 32)
            out = root.parent / "run"
            args = ["run", str(root), "--mode", "recovery", "--carve", "--output-dir", str(out)]

            def read(name):
                return json.loads((out / name).read_text(encoding="utf-8"))

            with patch.object(tempfile, "TemporaryFile", side_effect=OSError(errno.ENOSPC, "synthetic quota")):
                code = main(args)
            carve = read("carving/rapidtriage-carve.json")
            self.assertEqual(carve["status"], "partial")
            self.assertEqual(carve["summary"]["candidate_count"], 0)
            self.assertIn("synthetic quota", carve["skipped"][0]["reason"])
            self.assertFalse(read(Path("carving") / CARVE_CHECKPOINT_NAME)["complete"])
            plan = read("rapidtriage-run-plan.json")
            self.assertEqual(find_task(plan, "carve")["status"], "partial")
            self.assertEqual(find_group(plan, "carve")["status"], "partial")
            self.assertEqual(plan["outcome"], "partial")
            self.assertEqual(read("rapidtriage-run-summary.json")["carving"]["status"], "partial")
            checks = read("rapidtriage-run-checkpoints.json")["checkpoints"]
            self.assertEqual(next(row["status"] for row in checks if row["stage"] == "carve"), "partial")
            self.assertEqual(code, 1)

            self.assertEqual(main([*args, "--resume"]), 0)
            summary = read("rapidtriage-run-summary.json")
            self.assertEqual(summary["plan"]["resumed_from"]["outcome"], "partial")
            self.assertEqual(summary["plan"]["outcome"], "complete")
            self.assertEqual(find_task(summary["plan"], "carve")["status"], "completed")
            self.assertEqual(summary["carving"]["status"], "complete")
            carve = read("carving/rapidtriage-carve.json")
            self.assertTrue(carve["resume"]["resumed_from_checkpoint"])
            self.assertEqual([(row["kind"], row["size"]) for row in carve["entries"]], [("pdf", len(pdf))])
            self.assertTrue(read(Path("carving") / CARVE_CHECKPOINT_NAME)["complete"])


class RunCarvePermissionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / "input"
        self.root.mkdir()
        self.out = self.root.parent / "out"
        self.pdf = b"%PDF-1.4\nsynthetic\n%%EOF"
        self.visible = self.root / "visible.bin"
        self.visible.write_bytes(self.pdf)

    def run_carve(self, *extra):
        return main(["run", str(self.root), "--mode", "recovery", "--carve",
                     "--output-dir", str(self.out), *extra])

    def read(self, name):
        return json.loads((self.out / name).read_text(encoding="utf-8"))

    def test_run_resume_keeps_previous_candidate_when_new_sources_fill_cap(self):
        hidden = self.root / "a-hidden"
        hidden.mkdir()
        collection = hidden / "collection.bin"
        collection.write_bytes((self.pdf + b"\n") * 250)
        hidden.chmod(0o111)
        try:
            try:
                list(hidden.iterdir())
            except PermissionError:
                pass
            else:
                self.skipTest("directory enumeration requires enforced POSIX permissions")
            self.assertEqual(self.run_carve(), 1)
            report = self.read("carving/rapidtriage-carve.json")
            retained, = report["entries"]
            self.assertEqual(retained["source_path"], str(self.visible))
        finally:
            hidden.chmod(0o700)

        self.assertEqual(self.run_carve("--resume"), 0)
        report = self.read("carving/rapidtriage-carve.json")
        self.assertIn(retained, report["entries"])
        self.assertTrue(report["resume"]["resumed_from_checkpoint"])
        self.assertEqual(report["status"], "complete")
        self.assertEqual(sum(row["source_path"] == str(collection) for row in report["entries"]), 249)
        self.assertEqual(report["skipped"], [])

    def test_carving_summary_validates_against_the_run_summary_schema(self):
        self.assertEqual(self.run_carve(), 0)
        summary = self.read("rapidtriage-run-summary.json")
        self.assertEqual(summary["carving"]["status"], "complete")
        validate(summary, json.loads(
            (Path(__file__).resolve().parents[1] / "rapidtriage/schemas/run-summary.schema.json").read_text(encoding="utf-8")
        ))

    def test_unlisted_directory_stays_pending_until_resume_can_enumerate_it(self):
        locked = self.root / "locked"
        locked.mkdir()
        hidden = locked / "known.bin"
        hidden.write_bytes(self.pdf)
        locked.chmod(0o111)
        self.addCleanup(locked.chmod, 0o700)
        try:
            list(locked.iterdir())
        except PermissionError:
            pass
        else:
            self.skipTest("directory enumeration requires enforced POSIX permissions")
        self.assertEqual(hidden.read_bytes(), self.pdf)
        for args in ((), ("--resume",)):
            self.assertEqual(self.run_carve(*args), 1)
            report = self.read("carving/rapidtriage-carve.json")
            self.assertEqual(report["status"], "partial")
            self.assertEqual([row["source_path"] for row in report["entries"]], [str(self.visible)])
            self.assertEqual([row["path"] for row in report["skipped"]], [str(locked)])
            self.assertIn(f"[Errno {errno.EACCES}]", report["skipped"][0]["reason"])
            self.assertFalse(self.read(Path("carving") / CARVE_CHECKPOINT_NAME)["complete"])
            plan = self.read("rapidtriage-run-plan.json")
            self.assertEqual((find_task(plan, "carve")["status"], plan["outcome"]), ("partial", "partial"))
        locked.chmod(0o700)
        extra = self.root / "new.bin"
        extra.write_bytes(self.pdf)
        with self.assertRaisesRegex(CarvingError, "input source changed"):
            run_bounded_carving(self.root, self.out / "carving", resume=True)
        extra.unlink()
        resumed = run_bounded_carving(self.root, self.out / "carving", resume=True)
        self.assertTrue(resumed["resume"]["resumed_from_checkpoint"])
        self.assertEqual(resumed["status"], "complete")
        self.assertEqual(self.run_carve("--resume"), 0)
        report = self.read("carving/rapidtriage-carve.json")
        self.assertCountEqual([row["source_path"] for row in report["entries"]], [str(self.visible), str(hidden)])
        self.assertEqual(report["skipped"], [])
        self.assertTrue(self.read(Path("carving") / CARVE_CHECKPOINT_NAME)["complete"])
        self.assertEqual(self.read("rapidtriage-run-plan.json")["outcome"], "complete")

    def run_with_unreadable_file(self):
        denied = self.root / "unreadable.bin"
        denied.write_bytes(self.pdf)
        denied.chmod(0)
        self.addCleanup(denied.chmod, 0o600)
        try:
            denied.read_bytes()
        except PermissionError:
            pass
        else:
            self.skipTest("file reads require enforced POSIX permissions")
        self.assertEqual(self.run_carve(), 1)
        return denied

    def test_partial_task_and_report_count_retained_candidates(self):
        denied = self.run_with_unreadable_file()
        carve = self.read("carving/rapidtriage-carve.json")
        self.assertEqual([row["source_path"] for row in carve["entries"]], [str(self.visible)])
        self.assertEqual([row["path"] for row in carve["skipped"]], [str(denied)])
        self.assertIn(f"[Errno {errno.EACCES}]", carve["skipped"][0]["reason"])

        plan = self.read("rapidtriage-run-plan.json")
        task = find_task(plan, "carve")
        self.assertEqual((task["status"], task["artifact_count"], task["rows_so_far"]), ("partial", 1, 1))
        summary = self.read("rapidtriage-run-summary.json")["carving"]
        self.assertEqual(summary["summary"]["candidate_count"], 1)
        self.assertEqual(summary["skipped"], carve["skipped"])
        markdown = (self.out / "rapidtriage-run-report.md").read_text(encoding="utf-8")
        row = next(line for line in markdown.splitlines() if "| 카빙 |" in line)
        self.assertIn("| 일부 완료 | 1 |", row)
        self.assertIn(f"- `{self.root.name} › /{denied.name}`", markdown)

    def test_imported_job_exposes_partial_plan_until_complete_reimport(self):
        denied = self.run_with_unreadable_file()
        state = self.out.parent / "catalog.json"
        store = RunJobStore(state_path=state)
        self.addCleanup(store._executor.shutdown)
        imported = store.import_completed_run(self.out)

        def assert_partial(job):
            public = job.to_dict()
            self.assertNotIn("summary", public)
            self.assertTrue(public["partial_output_policy"]["partial_outputs_possible"])
            self.assertEqual((public["status"], public["plan_outcome"]), ("completed", "partial"))

        assert_partial(imported)
        reopened = RunJobStore(state_path=state)
        self.addCleanup(reopened._executor.shutdown)
        assert_partial(reopened.list()[0])
        denied.chmod(0o600)
        self.assertEqual(self.run_carve("--resume"), 0)
        updated = reopened.import_completed_run(self.out).to_dict()
        self.assertEqual(updated["run_id"], imported.run_id)
        self.assertEqual((updated["status"], updated["plan_outcome"]), ("completed", "complete"))
        self.assertFalse(updated["partial_output_policy"]["partial_outputs_possible"])
