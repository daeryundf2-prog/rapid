"""``--resume`` after the evidence changed: the same result as a full run, and older merged results are not read as complete."""

from __future__ import annotations

import contextlib
import functools
import importlib.util
import io
import json
import os
import shutil
import stat
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from rapidtriage.api.app.run_problems import summary_problem_items
from rapidtriage.core.deliverable_verify import verify_deliverable
from rapidtriage.core.files import candidates
from rapidtriage.core.hash_cache import reset_hash_cache
from rapidtriage.core.merged_results import (
    MERGE_MANIFEST_NAME,
    MERGE_SCOPE_NAME,
    MERGED_RESULT_KEY,
    MERGED_RESULT_NOTICE,
)
from rapidtriage.core.report_disclosures import collect_disclosures
from rapidtriage.core.report_sections import key_limits
from rapidtriage.core.run import input_proof, run_triage_mode
from rapidtriage.core.run import stages as run_stages
from rapidtriage.core.run.profiles import OutputFolderRefused
from rapidtriage.core.search_index.build import build_search_index
from rapidtriage.core.search_index.schema import INDEX_FILE_NAME
from rapidtriage.core.search_index.staleness import index_meta, stale_reasons
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir
from tests.ewf_writer import write_e01
from tests.ntfs_volume_gen import build_disk_image
from tests.run_comparison import result_differences, result_rows
from tests.windows_artifact_fixtures import build_windows_artifact_fixture

DOCUMENTS = "Users/alice/Documents"
CHANGED = "증거가 바뀌어 처음부터 읽습니다."
MAIL = "From: a@example.com\r\nTo: b@example.com\r\nSubject: {0}\r\nDate: Mon, 1 Jan 2024 10:00:00 +0900\r\n\r\ninvoice {0}\r\n"
LONG = "invoice contract payment transfer account number customer list quarter report budget approval meeting " * 20


def put(path: Path, data: str | bytes, when: int = 1_700_000_000) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
    os.utime(path, (when, when))


def build_evidence(root: Path) -> None:
    """Files that only a pass over the whole folder reads right: duplicates, mail in an archive, a user profile, summaries."""
    root.mkdir()
    build_windows_artifact_fixture(root)
    documents = root / DOCUMENTS
    for name, data in {
        "note.txt": LONG + "one", "copy.txt": LONG + "one", "near.txt": LONG + "two", "other.txt": "password 1234",
        "tool.xyz": b"\0\1binary", "blob.bin": b"\2" * 300, "fake.jpg": b"MZ\x90\0" + bytes(200), "mail.eml": MAIL.format("one"),
        "many/a.txt": "memo http://host.example/ 192.0.2.1", "many/b.txt": "memo b",
    }.items():
        put(documents / name, data)
    with zipfile.ZipFile(documents / "mail.zip", "w") as archive:
        archive.writestr(zipfile.ZipInfo("in/mail.eml", (2024, 1, 1, 0, 0, 0)), MAIL.format("zipped"))
    os.utime(documents / "mail.zip", (1_700_000_000, 1_700_000_000))


def add_and_move(root: Path) -> None:
    put(root / DOCUMENTS / "added.txt", "new invoice http://added.example", 1_700_001_000)
    put(root / DOCUMENTS / "tool2.xyz", b"\5\6", 1_700_001_000)
    (root / DOCUMENTS / "near.txt").rename(root / DOCUMENTS / "renamed.txt")
    (root / DOCUMENTS / "many").rename(root / "Users/alice/moved")


def change(root: Path) -> None:
    put(root / DOCUMENTS / "other.txt", "password 9999", 1_700_002_000)
    put(root / DOCUMENTS / "fake.jpg", b"\xff\xd8\xff\xe0" + bytes(200), 1_700_002_000)
    put(root / "Windows/System32/winevt/Logs/Broken.evtx", b"ElfFile\0" + b"\xff" * 400, 1_700_002_000)


def delete(root: Path) -> None:
    for name in (f"{DOCUMENTS}/note.txt", f"{DOCUMENTS}/blob.bin", "Windows/System32/winevt/Logs/Security.xml"):
        (root / name).unlink()


class ResumeChangedEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.evidence, self.output = self.base / "evidence", self.base / "out"
        self.options: dict[str, object] = {}
        # WHY: reading the synthetic evidence on APFS advances atime between the two runs being compared.
        # Model a noatime mount and still compare every recorded time, including those of changed files.
        access_times: dict[tuple[int, ...], str | None] = {}
        stat_time = candidates._stat_time_iso

        def mounted_time(entry: os.stat_result, field: str) -> str | None:
            value = stat_time(entry, field)
            if field != "st_atime":
                return value
            key = (entry.st_dev, entry.st_ino, entry.st_mtime_ns, entry.st_size)
            return access_times.setdefault(key, value)

        mount = mock.patch.object(candidates, "_stat_time_iso", mounted_time)
        mount.start()
        self.addCleanup(mount.stop)

    def run_mode(self, source: Path | None = None, **options: object) -> dict[str, object]:
        # WHY: provenance: the digest cache and its counts belong to one process; each run of an examiner starts a new one.
        reset_hash_cache()
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            summary = run_triage_mode(source or self.evidence, mode="fraud", output_dir=self.output, **self.options, **options)  # type: ignore[arg-type]
        self.errors = errors.getvalue()
        return summary

    def full_result(self, source: Path | None = None) -> dict[str, object]:
        """The rows of a run of the evidence as it is now, in an empty folder at the path of the resumed one."""
        kept = self.output.rename(self.base / "resumed")
        try:
            self.run_mode(source)
            return result_rows(self.output)
        finally:
            shutil.rmtree(self.output)
            kept.rename(self.output)

    def assert_as_full_run(self, source: Path | None = None, *, kept_outputs: bool = False) -> None:
        found = result_differences(result_rows(self.output), self.full_result(source), image=source is not None)
        if kept_outputs:
            # WHY: provenance: the summary and the plan say of a kept output that it was kept, not how its collection went.
            found = [line for line in found if not line.startswith(("/rapidtriage-run-summary.json/", "/rapidtriage-run-plan.json/"))]
        self.assertEqual(found, [])

    def merge_as_an_earlier_version(self) -> None:
        """Make the results look like those merged from the changed files: marked, without the other files."""
        for path in [self.output / "rapidtriage-files.json", *(self.output / "artifacts").glob("*.json")]:
            payload = json.loads(path.read_text(encoding="utf-8"))
            payload[MERGED_RESULT_KEY] = {"mode": "delta-merged"}
            payload.pop("inventory", None)
            path.write_text(json.dumps(payload), encoding="utf-8")
        (self.output / MERGE_MANIFEST_NAME).write_text("{}", encoding="utf-8")

    def test_every_change_gives_the_rows_of_a_full_run(self) -> None:
        build_evidence(self.evidence)
        self.run_mode()
        for step in (add_and_move, change, delete):
            with self.subTest(step.__name__):
                step(self.evidence)
                summary = self.run_mode(resume=True)
                self.assertIn(CHANGED, self.errors)
                self.assertIn(CHANGED, collect_disclosures(summary).reading)
                self.assert_as_full_run()
        again = self.run_mode(resume=True)
        self.assertIn("files", again["safety"]["reused_outputs"])  # type: ignore[index]
        self.assertNotIn(CHANGED, collect_disclosures(again).reading)
        self.assert_as_full_run(kept_outputs=True)

    def test_a_folder_on_either_side_of_the_fingerprint_limit(self) -> None:
        self.options = {"carve": True}
        self.evidence.mkdir()
        for number in range(6):
            put(self.evidence / f"{number}.{'txt' if number % 2 else 'xyz'}", f"memo {number}")
        for limit in (6, 7, 8):
            limited = functools.partial(input_proof.build_run_input_fingerprint, max_files=limit)
            with self.subTest(limit=limit), mock.patch.object(input_proof, "build_run_input_fingerprint", limited):
                self.run_mode()
                put(self.evidence / f"added{limit}.xyz", b"\1")
                self.run_mode(resume=True)
                self.assert_as_full_run()
                (self.evidence / f"added{limit}.xyz").unlink()

    def test_unchanged_evidence_gives_the_rows_of_a_full_run_after_an_interruption(self) -> None:
        for name, large in (("small files", False), ("a file above the hash limit", True)):
            with self.subTest(name):
                shutil.rmtree(self.evidence, ignore_errors=True)
                build_evidence(self.evidence)
                if large:
                    put(self.evidence / "large.bin", b"\0A" * (9 << 20))
                with mock.patch.object(run_stages, "_run_docs_stage", side_effect=KeyboardInterrupt("synthetic: killed")), self.assertRaises(KeyboardInterrupt):
                    self.run_mode()
                self.run_mode(resume=True)
                self.assert_as_full_run(kept_outputs=not large)
                shutil.rmtree(self.output)

    @unittest.skipUnless(importlib.util.find_spec("pyewf") and importlib.util.find_spec("dissect"), "the native E01 readers are not installed")
    def test_an_image_whose_copy_was_cut_short_is_read_whole_on_resume(self) -> None:
        disk, image = self.base / "disk.raw", self.base / "disk.E01"
        build_disk_image(disk, bulk_files=40, bulk_dirs=3)
        write_e01(image, disk.read_bytes())
        with mock.patch.dict(os.environ, {"RAPIDTRIAGE_NATIVE_MAX_EXTRACT_FILES": "20"}):
            cut = self.run_mode(image)
        whole = self.run_mode(image, resume=True)
        self.assertGreater(whole["summary"]["scanned_file_count"], cut["summary"]["scanned_file_count"])  # type: ignore[index]
        self.assert_as_full_run(image)

    def test_results_an_earlier_version_merged_are_named_and_read_again(self) -> None:
        self.evidence.mkdir()
        for name in ("a.txt", "b.xyz", "c.bin"):
            put(self.evidence / name, name)
        summary = self.run_mode()
        self.merge_as_an_earlier_version()

        # WHY: provenance: a resume of that version on unchanged evidence kept the rows, and its summary no longer says it.
        self.assertEqual(key_limits(collect_disclosures(summary), [], summary, None)[0], MERGED_RESULT_NOTICE)
        self.assertIn("merged-result", {item["reason_id"] for item in summary_problem_items(summary)})

        healed = self.run_mode(resume=True)
        self.assertIn("이전 버전이", self.errors)
        self.assertNotIn(MERGED_RESULT_NOTICE, [finding.text for finding in collect_disclosures(healed).affecting])
        self.assert_as_full_run()

    def named(self, summary: dict[str, object]) -> bool:
        return MERGED_RESULT_NOTICE in [finding.text for finding in collect_disclosures(summary).affecting]

    def test_merged_results_are_named_until_every_output_was_written_again(self) -> None:
        self.evidence.mkdir()
        put(self.evidence / "a.txt", "a")
        for stage in ("stages._run_artifacts_stage", "stages._run_files_stage", "stages._run_persist_stage", "report_stage.write_run_checkpoints", "report_stage.write_result"):
            for options in ({"resume": True}, {"overwrite": True}):
                with self.subTest(killed_at=stage, **options):
                    summary = self.run_mode()
                    self.merge_as_an_earlier_version()
                    with mock.patch(f"rapidtriage.core.run.{stage}", side_effect=KeyboardInterrupt("synthetic: killed")), self.assertRaises(KeyboardInterrupt):
                        self.run_mode(**options)
                    self.assertTrue(self.named(summary))
                    whole = self.run_mode(resume=True)
                    self.assertFalse(self.named(whole))
                    self.assertEqual(verify_deliverable(self.output)["verdict"], "passed")
                    self.assert_as_full_run()
                    shutil.rmtree(self.output)

    def test_a_merge_that_was_stopped_before_its_end_is_named(self) -> None:
        """An earlier version writes the scope file when it starts to merge, the manifest when its run ends."""
        self.evidence.mkdir()
        put(self.evidence / "a.txt", "a")
        summary = self.run_mode()
        self.merge_as_an_earlier_version()
        (self.output / MERGE_MANIFEST_NAME).rename(self.output / MERGE_SCOPE_NAME)
        self.assertTrue(self.named(summary))
        self.assertFalse(self.named(self.run_mode(resume=True)))
        self.assert_as_full_run()

    def test_legacy_work_folders_holding_the_evidence_are_never_removed(self) -> None:
        for name in ("incremental-delta-scope", "rapidtriage-run-replaces-merged"):
            with self.subTest(name=name):
                folder = self.output / name / "case"
                put(folder / "note.txt", "evidence")
                with self.assertRaises(OutputFolderRefused):
                    self.run_mode(folder, resume=True)
                self.assertEqual((folder / "note.txt").read_bytes(), b"evidence")

    def test_what_a_merge_left_in_the_evidence_is_not_read_as_evidence(self) -> None:
        self.evidence.mkdir()
        put(self.evidence / "a.txt", "a")
        self.output, self.options = self.evidence / "case-out", {"allow_output_in_evidence": True}
        self.run_mode()
        self.merge_as_an_earlier_version()
        put(self.output / "incremental-delta-scope" / "copied.txt", "a")
        kept = self.output / "incremental-delta-scope"

        def refuse(path: Path, **options: object) -> None:
            if path == kept:
                raise PermissionError(13, "synthetic: read-only", str(path))
            remove(path, **options)  # type: ignore[arg-type]

        remove = shutil.rmtree
        for options, removal in (({"resume": True}, remove), ({"overwrite": True}, remove), ({"resume": True}, refuse)):
            with self.subTest(**options, removal=removal.__name__), mock.patch.object(shutil, "rmtree", removal):
                self.run_mode(**options)
                files = json.loads((self.output / "rapidtriage-files.json").read_text(encoding="utf-8"))
                names = {Path(row["path"]).name for row in [*files["candidates"], *files["inventory"]]}
                self.assertFalse(names & {"copied.txt", MERGE_MANIFEST_NAME}, names)
                self.merge_as_an_earlier_version()
                put(self.output / "incremental-delta-scope" / "copied.txt", "a")

    def test_a_leftover_that_cannot_be_deleted_does_not_stop_the_run_or_change_the_evidence(self) -> None:
        self.evidence.mkdir()
        evidence = self.evidence / "a.txt"
        put(evidence, "a")
        self.run_mode()
        self.merge_as_an_earlier_version()
        scope = self.output / "incremental-delta-scope"
        scope.mkdir()
        os.link(evidence, scope / "a.txt")
        evidence.chmod(stat.S_IREAD)
        self.addCleanup(lambda: [path.chmod(stat.S_IWRITE) for path in (evidence, scope / "a.txt") if path.exists()])
        before = evidence.stat()
        remove = shutil.rmtree

        def as_windows_does(path: Path, *args: object, **options: object) -> None:
            if Path(path) == scope:
                raise PermissionError("synthetic: read-only")
            remove(path, *args, **options)  # type: ignore[arg-type]

        with mock.patch.object(shutil, "rmtree", as_windows_does), self.assertLogs("rapidtriage.core.merged_results", "WARNING"):
            self.run_mode(resume=True)
        self.assertEqual((evidence.stat().st_mode, evidence.stat().st_mtime_ns), (before.st_mode, before.st_mtime_ns))
        self.assertFalse((self.output / MERGE_MANIFEST_NAME).exists())

    def test_carving_starts_over_when_a_file_was_replaced_by_an_equal_copy(self) -> None:
        self.options = {"carve": True}
        self.evidence.mkdir()
        put(self.evidence / "a.txt", "memo")
        self.run_mode()
        put(self.base / "copy", "memo")
        (self.base / "copy").replace(self.evidence / "a.txt")
        summary = self.run_mode(resume=True)
        self.assertTrue(summary["safety"]["resume_effective"])  # type: ignore[index]
        self.assertEqual(summary["carving"]["status"], "complete")  # type: ignore[index]

    def test_whole_results_beside_the_manifest_of_an_earlier_merge_are_not_named(self) -> None:
        self.evidence.mkdir()
        put(self.evidence / "a.xyz", "a")
        summary = self.run_mode()
        (self.output / MERGE_MANIFEST_NAME).write_text("{}", encoding="utf-8")
        self.assertNotIn(MERGED_RESULT_NOTICE, [finding.text for finding in collect_disclosures(summary).affecting])

    def test_an_output_marked_as_merged_is_not_reused_without_the_manifest(self) -> None:
        self.evidence.mkdir()
        put(self.evidence / "a.xyz", "a")
        self.run_mode()
        self.merge_as_an_earlier_version()
        (self.output / MERGE_MANIFEST_NAME).unlink()
        self.run_mode(resume=True)
        self.assert_as_full_run(kept_outputs=True)

    def test_a_search_index_of_the_earlier_evidence_stays_stale_after_an_update(self) -> None:
        self.evidence.mkdir()
        put(self.evidence / "a.txt", "invoice")
        summary = self.run_mode()
        build_search_index(self.output, summary)
        self.assertEqual(stale_reasons(index_meta(self.output / INDEX_FILE_NAME) or {}, summary, self.output), [])
        put(self.evidence / "b.txt", "added invoice")
        summary = self.run_mode(resume=True)
        build_search_index(self.output, summary, mode="incremental")
        self.assertTrue(stale_reasons(index_meta(self.output / INDEX_FILE_NAME) or {}, summary, self.output))


if __name__ == "__main__":
    unittest.main()
