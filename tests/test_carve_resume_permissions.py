"""Carve resume across directory permission changes on synthetic inputs."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from rapidtriage.cli import main
from rapidtriage.core.run.plan import find_task


@unittest.skipUnless(os.name == "posix" and os.geteuid() != 0, "requires enforced POSIX permissions")
class CarveResumePermissionTests(unittest.TestCase):
    pdf = b"%PDF-1.4\nsynthetic\n%%EOF"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.root = self.base / "input"
        self.sub = self.root / "sub"
        self.sub.mkdir(parents=True)
        self.addCleanup(self.sub.chmod, 0o700)
        (self.root / "visible.bin").write_bytes(self.pdf)

    def cli(self, args):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            try:
                return main(args)
            except SystemExit as exc:
                return exc.code

    def run_case(self, *flags, dest="out"):
        return self.cli(["run", str(self.root), "--mode", "recovery", "--carve",
                         "--output-dir", str(self.base / dest), *flags])

    def count(self, dest="out"):
        report = self.base / dest / "carving/rapidtriage-carve.json"
        return json.loads(report.read_bytes())["summary"]["candidate_count"]

    def restarted(self, dest="out"):
        """Whether the report says that carving started over, and the unread files it says are gone or replaced."""
        found = json.loads((self.base / dest / "rapidtriage-run-summary.json").read_bytes())["carving"].get("restarted")
        markdown = (self.base / dest / "rapidtriage-run-report.md").read_text(encoding="utf-8")
        self.assertEqual("카빙을 처음부터 다시 했습니다" in markdown, bool(found))
        gone = [Path(name).name for name in found["unread_and_replaced"]] if found else []
        for name in gone:
            self.assertIn(name, markdown)
        return bool(found), gone

    def test_listing_failure_does_not_reopen_a_known_directory(self):
        self.assertEqual(self.run_case(), 0)
        self.assertEqual(self.run_case(dest="control"), 0)
        self.sub.chmod(0o111)
        self.assertEqual(self.run_case("--resume"), 1)
        self.sub.chmod(0o700)
        (self.sub / "late.bin").write_bytes(self.pdf)
        # WHY: evidence: the folder was listed before, so the file is new: both start over instead of adding it to the old rows.
        self.assertEqual((self.run_case("--resume", dest="control"), self.count("control")), (0, 2))
        self.assertEqual((self.run_case("--resume"), self.count()), (0, 2))
        self.assertEqual([self.restarted(dest) for dest in ("control", "out")], [(True, [])] * 2)

    def test_replacement_at_pending_filename_starts_over_and_is_said(self):
        pending = self.sub / "pending.bin"
        pending.write_bytes(self.pdf)
        self.sub.chmod(0o444)
        with os.scandir(self.sub) as entries:
            original_inode = next(entries).inode()
        self.assertGreater(original_inode, 0)
        self.assertEqual((self.run_case(), self.count()), (1, 1))
        self.assertEqual((self.run_case("--resume"), self.count()), (1, 1))
        self.sub.chmod(0o700)
        pending.rename(self.base / "original.bin")
        pending.write_bytes(self.pdf.replace(b"synthetic", b"replacement"))
        self.assertNotEqual(pending.stat().st_ino, original_inode)
        self.assertEqual((self.run_case("--resume"), self.count()), (0, 2))
        self.assertEqual(self.restarted(), (True, ["pending.bin"]))

    def test_a_folder_that_is_unlisted_later_leaves_a_checkpoint_that_still_resumes(self):
        (self.sub / "pending.bin").write_bytes(self.pdf)
        self.sub.chmod(0o444)
        self.assertEqual((self.run_case(), self.count()), (1, 1))
        self.sub.chmod(0o000)
        self.assertEqual((self.run_case("--resume"), self.count()), (2, 1))
        self.sub.chmod(0o700)
        self.assertEqual((self.run_case("--resume"), self.count()), (0, 2))
        self.assertEqual(self.restarted(), (False, []))

    def test_a_proven_change_starts_over_while_another_file_cannot_be_read(self):
        for name in ("a", "z"):
            folder = self.root / name
            folder.mkdir()
            self.addCleanup(folder.chmod, 0o700)
            (folder / "file.bin").write_bytes(self.pdf)
        for changed, unread in (("a", "z"), ("z", "a")):
            with self.subTest(changed=changed):
                dest = f"out-{changed}"
                self.assertEqual((self.run_case(dest=dest), self.count(dest)), (0, 3))
                (self.root / changed / "file.bin").write_bytes(self.pdf + changed.encode())
                (self.root / unread).chmod(0o444)
                self.assertEqual((self.run_case("--resume", dest=dest), self.count(dest)), (1, 2))
                self.assertEqual(self.restarted(dest), (True, []))
                (self.root / unread).chmod(0o700)
                # WHY: evidence: the folder could not be listed when carving started over, so its files are found, not changed.
                self.assertEqual((self.run_case("--resume", dest=dest), self.count(dest)), (0, 3))
                report = json.loads((self.base / dest / "carving/rapidtriage-carve.json").read_bytes())["resume"]
                self.assertTrue(report["resumed_from_checkpoint"])

    def test_a_link_that_cannot_be_read_now_is_not_called_changed(self):
        (self.base / "outside.bin").write_bytes(self.pdf)
        (self.sub / "out.lnk").symlink_to(self.base / "outside.bin")
        self.assertEqual((self.run_case(), self.count()), (0, 1))
        self.sub.chmod(0o444)
        self.assertEqual((self.run_case("--resume"), self.count()), (2, 1))
        self.sub.chmod(0o700)
        self.assertEqual((self.run_case("--resume"), self.count()), (0, 1))
        self.assertEqual(self.restarted(), (False, []))

    def test_a_change_only_the_content_shows_starts_over_beside_an_unlisted_folder(self):
        self.assertEqual(self.run_case(), 0)
        visible = self.root / "visible.bin"
        info = visible.stat()
        with visible.open("r+b") as stream:
            stream.write(b"%PDF-9")
        os.utime(visible, ns=(info.st_atime_ns, info.st_mtime_ns))
        self.sub.chmod(0o000)
        self.assertEqual(self.run_case("--resume"), 1)
        self.assertEqual(self.restarted(), (True, []))

    def test_non_sources_do_not_block_a_pending_pdf(self):
        (self.sub / "hidden.bin").write_bytes(self.pdf)
        (self.sub / "unused.link").symlink_to("absent")
        (self.sub / "directory.link").symlink_to(self.root, target_is_directory=True)
        os.mkfifo(self.sub / "unused.fifo")
        self.sub.chmod(0o444)
        self.assertEqual((self.run_case(), self.count()), (1, 1))
        self.sub.chmod(0o700)
        self.assertEqual((self.run_case(dest="fresh"), self.count("fresh")), (0, 2))
        self.assertEqual((self.run_case("--resume"), self.count()), (0, 2))

    def test_a_pending_entry_that_is_gone_is_named_and_a_link_in_its_place_is_not_followed(self):
        pending = self.sub / "hidden.bin"
        pending.write_bytes(self.pdf)
        self.sub.chmod(0o444)
        self.assertEqual((self.run_case(), self.count()), (1, 1))
        self.sub.chmod(0o700)
        pending.rename(self.base / "original.bin")
        self.assertEqual((self.run_case("--resume"), self.count()), (0, 1))
        self.assertEqual(self.restarted(), (True, ["hidden.bin"]))
        for target in ("absent", self.base / "original.bin"):
            with self.subTest(target=str(target)):
                pending.unlink(missing_ok=True)
                pending.symlink_to(target)
                self.assertEqual((self.run_case("--resume"), self.count()), (0, 1))
                self.assertEqual(self.restarted(), (True, ["hidden.bin"]))

    def test_restored_listing_explains_unverifiable_single_file_spelling(self):
        stored = self.sub / "Sample.bin"
        stored.write_bytes(self.pdf)
        alias = self.sub / "sample.bin"
        if not alias.exists() or not alias.samefile(stored):
            self.skipTest("requires a case-insensitive filesystem")
        output = self.base / "out"
        args = ["carve", str(alias), "--extract", "--output-dir", str(output)]
        self.sub.chmod(0o111)
        self.assertEqual(self.cli(args), 0)
        report = output / "rapidtriage-carve.json"
        original = report.read_bytes()
        self.sub.chmod(0o700)
        self.assertEqual(self.cli([*args, "--resume"]), 2)
        audit = json.loads((output / "rapidtriage-carve.resume-audit.jsonl").read_bytes())
        self.assertIn("spelling", audit["reason"])
        self.assertIn("new output directory", audit["reason"])
        self.assertEqual(report.read_bytes(), original)

    def test_partial_plan_links_to_carve_report_and_explains_retained_rows(self):
        self.sub.chmod(0o111)
        self.assertEqual(self.run_case(), 1)
        out = self.base / "out"
        task = find_task(json.loads((out / "rapidtriage-run-plan.json").read_bytes()), "carve")
        self.assertEqual((task["status"], task["artifact_count"], task["requested_by"]), ("partial", 1, None))
        with self.subTest(field="output"):
            self.assertIsInstance(task["output"], dict)
            details = out / task["output"]["path"]
            self.assertEqual(details, out / "carving/rapidtriage-carve.json")
            self.assertIn(str(self.sub), [row["path"] for row in json.loads(details.read_bytes())["skipped"]])
        with self.subTest(field="markdown"):
            markdown = (out / "rapidtriage-run-report.md").read_text(encoding="utf-8")
            self.assertNotIn("취소 시점까지 수집", markdown)
            self.assertIn(task["reason"], markdown)
