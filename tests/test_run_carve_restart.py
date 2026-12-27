"""``run --carve --resume``: carving starts over when the evidence changed and says so; any other refusal stops the run."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock

from rapidtriage.api.app.run_problems import summary_problem_items
from rapidtriage.core.carving import (
    CARVE_CHECKPOINT_NAME,
    CARVE_RESUME_AUDIT,
    checkpoint,
    run_bounded_carving,
)
from rapidtriage.core.carving import run as carving_run
from rapidtriage.core.report_disclosures import collect_disclosures
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.run.profiles import RunModeError
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

PDF = b"%PDF-1.4\nsynthetic\n%%EOF"
RESTARTED = "카빙을 처음부터 다시 했습니다"


class RunCarveRestartTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.evidence, self.output = self.base / "evidence", self.base / "out"
        self.evidence.mkdir()
        for name in ("a.bin", "b.bin"):
            (self.evidence / name).write_bytes(PDF)
        self.carving = self.output / "carving"

    def run_mode(self, **options: object) -> dict[str, object]:
        with contextlib.redirect_stderr(io.StringIO()):
            return run_triage_mode(self.evidence, mode="recovery", output_dir=self.output, carve=True, case_db=False, **options)  # type: ignore[arg-type]

    def report(self) -> dict[str, object]:
        return json.loads((self.carving / "rapidtriage-carve.json").read_text(encoding="utf-8"))

    def carved(self) -> list[str]:
        return [Path(row["source_path"]).name for row in self.report()["entries"]]  # type: ignore[attr-defined]

    def said(self, summary: dict[str, object]) -> str:
        """The sentences about carving, each of them in the problem list and in the run report."""
        shown = [str(item["message"]) for item in summary_problem_items(summary)]
        found = collect_disclosures(summary)
        report = (self.output / "rapidtriage-run-report.md").read_text(encoding="utf-8")
        sentences = [*(finding.text for finding in found.affecting if finding.step == "carve"), *(text for text in found.reading if "카빙" in text)]
        for sentence in sentences:
            self.assertTrue(any(sentence in message for message in shown), sentence)
            self.assertIn(sentence, report)
        return "\n".join(sentences)

    @contextlib.contextmanager
    def unreadable(self, name: str):
        opened = carving_run._open_source

        def refuse(path: Path, stamp: object):
            if path.name == name:
                raise PermissionError(13, "synthetic: no permission", str(path))
            return opened(path, stamp)

        with mock.patch.object(carving_run, "_open_source", refuse), mock.patch.object(checkpoint, "_open_source", refuse):
            yield

    def test_changed_evidence_is_carved_from_the_start_and_said(self) -> None:
        def replace() -> None:
            (self.evidence / "a.bin").write_bytes(b"no document here")

        def remove() -> None:
            (self.evidence / "a.bin").unlink()

        def add() -> None:
            (self.evidence / "c.bin").write_bytes(PDF)

        for change, expected in ((replace, ["b.bin"]), (remove, ["b.bin"]), (add, ["b.bin", "c.bin"])):
            with self.subTest(change.__name__):
                shutil.rmtree(self.output, ignore_errors=True)
                (self.evidence / "c.bin").unlink(missing_ok=True)
                self.run_mode()
                change()
                summary = self.run_mode(resume=True)
                self.assertEqual(sorted(self.carved()), expected)
                self.assertIn(RESTARTED, self.said(summary))
                audit = [json.loads(line)["event"] for line in (self.carving / CARVE_RESUME_AUDIT).read_text(encoding="utf-8").splitlines()]
                self.assertEqual(audit, ["restarted-from-start"])
                again = self.run_mode(resume=True)
                self.assertTrue(self.report()["resume"]["resumed_from_checkpoint"])  # type: ignore[index]
                self.assertIn(RESTARTED, self.said(again))
                self.assertFalse((self.carving / "carved").exists())

    def test_a_file_that_was_unread_and_is_gone_now_is_named(self) -> None:
        with self.unreadable("a.bin"):
            self.assertEqual(self.run_mode()["carving"]["status"], "partial")  # type: ignore[index]
        (self.evidence / "a.bin").unlink()
        for _resume in range(2):
            summary = self.run_mode(resume=True)
            self.assertEqual((summary["carving"]["status"], self.carved()), ("complete", ["b.bin"]))  # type: ignore[index]
            self.assertRegex(self.said(summary), r"앞 카빙에서 내용을 확인하지 못한 1개가 .*a\.bin")

    def refusing(self, folder: Path) -> Callable[..., object]:
        scandir = os.scandir

        def refuse(path: str | Path | int = ".") -> object:
            if not isinstance(path, int) and Path(path) == folder:
                raise PermissionError(13, "synthetic: no permission", str(path))
            return scandir(path)

        return refuse

    def test_a_folder_that_was_not_listed_and_is_gone_now_is_named(self) -> None:
        folder = self.evidence / "locked"
        folder.mkdir()
        (folder / "inside.bin").write_bytes(PDF)
        with mock.patch.object(os, "scandir", self.refusing(folder)):
            self.assertEqual(self.run_mode()["carving"]["status"], "partial")  # type: ignore[index]
        shutil.rmtree(folder)
        for _resume in range(2):
            self.assertRegex(self.said(self.run_mode(resume=True)), r"앞 카빙에서 내용을 확인하지 못한 1개가 .*locked")

    def test_a_folder_whose_files_were_never_searched_is_not_forgotten(self) -> None:
        """Its content is listed at the resume, the run is killed before it is searched, and then the folder goes or is replaced."""
        folder = self.evidence / "locked"
        for replaced in (False, True):
            with self.subTest(replaced=replaced):
                folder.mkdir()
                (folder / "inside.bin").write_bytes(PDF)
                with mock.patch.object(os, "scandir", self.refusing(folder)):
                    self.run_mode()
                with mock.patch.object(carving_run, "_scan_sources", side_effect=KeyboardInterrupt("synthetic: killed")), self.assertRaises(KeyboardInterrupt):
                    self.run_mode(resume=True)
                shutil.rmtree(folder)
                if replaced:
                    folder.mkdir()
                    (folder / "inside.bin").write_bytes(b"other")
                self.assertRegex(self.said(self.run_mode(resume=True)), r"앞 카빙에서 내용을 확인하지 못한 1개가 .*inside\.bin")
                shutil.rmtree(folder, ignore_errors=True)
                shutil.rmtree(self.output)

    def test_an_unread_file_is_not_forgotten_when_its_folder_cannot_be_listed_at_the_restart(self) -> None:
        folder = self.evidence / "locked"
        folder.mkdir()
        for name in ("c.bin", "other.bin"):
            (folder / name).write_bytes(PDF)
        with self.unreadable("c.bin"):
            self.run_mode()
        (folder / "c.bin").unlink()
        (self.evidence / "a.bin").write_bytes(b"changed")
        with mock.patch.object(os, "scandir", self.refusing(folder)):
            self.assertEqual(self.run_mode(resume=True)["carving"]["status"], "partial")  # type: ignore[index]
        self.assertRegex(self.said(self.run_mode(resume=True)), r"앞 카빙에서 내용을 확인하지 못한 1개가 .*c\.bin")

    def test_a_file_that_was_searched_after_the_restart_and_goes_later_is_not_called_unread(self) -> None:
        for stopped in (False, True):
            with self.subTest(stopped=stopped), tempfile.TemporaryDirectory() as folder:
                root, output = Path(folder).resolve() / "evidence", Path(folder).resolve() / "out"
                root.mkdir()
                for name in "abc":
                    (root / f"{name}.bin").write_bytes(b"%PDF-1.4\n" + name.encode() + b"\n%%EOF")
                options = {"resume": True, "restart_changed": True}
                with mock.patch.object(carving_run, "_scan_sources", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
                    run_bounded_carving(root, output)
                (root / "a.bin").write_bytes(b"%PDF-1.4\nother\n%%EOF")
                # WHY: evidence: every file is searched here, also when the run is stopped before its report.
                stop = mock.patch.object(carving_run, "_skipped_rows", side_effect=KeyboardInterrupt) if stopped else contextlib.nullcontext()
                with stop, self.assertRaises(KeyboardInterrupt) if stopped else contextlib.nullcontext():
                    run_bounded_carving(root, output, **options)
                (root / "b.bin").unlink()
                restarted = run_bounded_carving(root, output, **options)["resume"]["restarted"]  # type: ignore[index]
                self.assertEqual([Path(name).name for name in restarted["unread_and_replaced"]], ["a.bin"])

    def test_a_folder_that_was_not_listed_and_is_another_one_now_is_named(self) -> None:
        folder = self.evidence / "locked"
        folder.mkdir()
        with mock.patch.object(os, "scandir", self.refusing(folder)):
            self.run_mode()
        folder.rename(self.output.parent / "elsewhere")
        folder.mkdir()
        self.assertRegex(self.said(self.run_mode(resume=True)), r"앞 카빙에서 내용을 확인하지 못한 1개가 .*locked")

    def test_every_unread_file_that_was_replaced_and_every_lost_candidate_is_counted(self) -> None:
        for name in ("a.bin", "c.bin", "d.bin", "e.bin"):
            (self.evidence / name).write_bytes(PDF.replace(b"synthetic", name.encode()))
        opened = self.unreadable
        with opened("b.bin"), opened("c.bin"):
            self.run_mode()
        for name in ("b.bin", "c.bin"):
            (self.evidence / name).write_bytes(PDF + b" other")
        for name in ("d.bin", "e.bin"):
            (self.evidence / name).unlink()
        summary = self.run_mode(resume=True)
        said = self.said(summary)
        self.assertEqual(sorted(self.carved()), ["a.bin", "b.bin", "c.bin"])
        self.assertIn("달라진 것 2개, 없어진 것 2개", said)
        # WHY: provenance: d.bin and e.bin gave a candidate each before; b.bin and c.bin could not be read.
        self.assertRegex(said, r"후보 2건은 같은 내용이 이 결과에 없습니다.*d\.bin@0.*e\.bin@0")
        # WHY: provenance: a renamed file is found again by its content; what was lost before stays named.
        (self.evidence / "a.bin").rename(self.evidence / "f.bin")
        said = self.said(self.run_mode(resume=True))
        self.assertRegex(said, r"후보 2건은 같은 내용이 이 결과에 없습니다.*d\.bin@0.*e\.bin@0")
        self.assertRegex(said, r"확인하지 못한 2개가 .*b\.bin.*c\.bin")
        self.assertRegex(said, r"확인하지 못한 2개가 .*b\.bin.*c\.bin")

    def test_an_equal_copy_is_not_called_other_evidence(self) -> None:
        self.run_mode()
        (self.base / "copy").write_bytes(PDF)
        (self.base / "copy").replace(self.evidence / "a.bin")
        said = self.said(self.run_mode(resume=True))
        self.assertIn(RESTARTED, said)
        self.assertIn("내용이 같아도", said)

    def test_a_refusal_that_no_changed_evidence_explains_stops_the_run(self) -> None:
        def damaged_checkpoint() -> contextlib.AbstractContextManager[None]:
            (self.carving / CARVE_CHECKPOINT_NAME).write_text("{", encoding="utf-8")
            return contextlib.nullcontext()

        def other_options() -> contextlib.AbstractContextManager[None]:
            state = json.loads((self.carving / CARVE_CHECKPOINT_NAME).read_text(encoding="utf-8"))
            (self.carving / CARVE_CHECKPOINT_NAME).write_text(json.dumps({**state, "config_fingerprint": "0"}), encoding="utf-8")
            return contextlib.nullcontext()

        def no_checkpoint() -> contextlib.AbstractContextManager[None]:
            (self.carving / CARVE_CHECKPOINT_NAME).unlink()
            return contextlib.nullcontext()

        def unreadable_source() -> contextlib.AbstractContextManager[None]:
            return self.unreadable("a.bin")

        for refusal in (damaged_checkpoint, other_options, no_checkpoint, unreadable_source):
            with self.subTest(refusal.__name__):
                shutil.rmtree(self.output, ignore_errors=True)
                self.run_mode()
                before = (self.carving / "rapidtriage-carve.json").read_bytes()
                with refusal(), self.assertRaisesRegex(RunModeError, "cannot resume"):
                    self.run_mode(resume=True)
                self.assertEqual((self.carving / "rapidtriage-carve.json").read_bytes(), before)

    def test_extracts_of_the_earlier_evidence_are_not_mixed_with_a_new_carving(self) -> None:
        self.run_mode()
        (self.carving / "carved").mkdir()
        (self.carving / "carved" / "earlier.pdf").write_bytes(PDF)
        (self.evidence / "a.bin").unlink()
        with self.assertRaisesRegex(RunModeError, "input source changed"):
            self.run_mode(resume=True)


if __name__ == "__main__":
    unittest.main()
