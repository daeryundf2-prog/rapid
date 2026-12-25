"""Run receipts and classification share the captured revision of each folder feed."""

import hashlib
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import run
from rapidtriage.core.files import load_known_good_hash_feeds


class FolderFeedTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.input = self.base / "evidence"
        self.input.mkdir()
        self.output = self.base / "output"
        self.folder = self.base / "feeds"
        nested = self.folder / "subdir"
        nested.mkdir(parents=True)
        self.feeds = []
        for dirname, name in ((self.folder, "first"), (nested, "second")):
            data = name.encode()
            (self.input / f"{name}.txt").write_bytes(data)
            feed = dirname / f"{name}.sha256"
            feed.write_text(hashlib.sha256(data).hexdigest() + "\n", encoding="utf-8")
            self.feeds.append(feed)

    def run_case(self, **kwargs):
        return run.run_triage_mode(
            self.input, mode="fraud", output_dir=self.output,
            known_good_hash_feeds=[self.folder], hide_known_good=True,
            case_db=False, read_only=True, **kwargs,
        )

    def read_output(self, filename):
        return json.loads((self.output / filename).read_text(encoding="utf-8"))

    def test_folder_receipt_classification_and_resume_bind_each_member(self):
        self.run_case()
        audit = self.read_output("rapidtriage-run-audit.json")
        records = audit["provenance"]["options"]["known_good_hash_feed_files"]
        self.assertEqual([Path(record["path"]) for record in records], self.feeds)
        for record, feed in zip(records, self.feeds):
            data = feed.read_bytes()
            self.assertEqual(Path(record["archived_copy"]).read_bytes(), data)
            self.assertEqual(record["sha256"], hashlib.sha256(data).hexdigest())
            self.assertEqual(record["size"], len(data))
        files = self.read_output("rapidtriage-files.json")
        suppressed = files["known_good_suppressed_candidates"]
        self.assertEqual({row["name"] for row in suppressed}, {"first.txt", "second.txt"})
        self.assertEqual({row["known_good_match"]["feed_name"] for row in suppressed},
                         {feed.name for feed in self.feeds})

        self.feeds[0].write_text("0" * 64 + "\n", encoding="utf-8")
        self.run_case(resume=True)
        newer = self.read_output("rapidtriage-files.json")
        self.assertNotEqual(newer["stage_reuse"], files["stage_reuse"])
        self.assertEqual([row["name"] for row in newer["known_good_suppressed_candidates"]], ["second.txt"])

    def test_replaced_member_during_run_is_recorded_as_failure(self):
        # Checked by identity (a replaced file is a new inode), not by reading it again
        # (PR #198 review P2): the run classified with the archived bytes it hashed.
        build_bindings = run.stage_reuse.run_stage_reuse_bindings

        def replace_member(**kwargs):
            feed = self.feeds[0]
            original = feed.stat()
            revision = feed.with_name("revision.tmp")
            revision.write_bytes(b"0" * 64 + b"\n")
            os.utime(revision, ns=(original.st_atime_ns, original.st_mtime_ns))
            revision.replace(feed)
            return build_bindings(**kwargs)

        with patch.object(run.stages, "run_stage_reuse_bindings", side_effect=replace_member):
            with self.assertRaisesRegex((ValueError, OSError), "changed|identity|revision"):
                self.run_case()
        progress = self.read_output("rapidtriage-run-progress.json")
        self.assertEqual(progress["status"], "failed")
        self.assertIn(self.feeds[0].name, str(progress["error"]))
        self.assertTrue((self.output / "rapidtriage-run-audit.json").is_file())

    def test_each_member_is_opened_once_and_not_per_path_component(self):
        # PR #198 review P2: 10k members took 85.7 s (6.0 s before) — every member walked its
        # path components several times and was hashed again before the receipt.
        deep = self.base.joinpath(*(f"level{index}" for index in range(8)), "feeds")
        deep.mkdir(parents=True)
        for index in range(40):
            (deep / f"member{index:02d}.sha256").write_text(f"{index:064x}\n", encoding="utf-8")
        real_open = os.open
        opens: list[str] = []

        def counting_open(path, *args, **kwargs):
            opens.append(str(path))
            return real_open(path, *args, **kwargs)

        with patch("os.open", side_effect=counting_open):
            observed: dict = {}
            records = run.feed_archive.archive_known_good_feeds([deep], self.output / "archive", observed=observed)
            _outputs, notes = run.feed_archive.verified_feed_outputs(records, observed)
        self.assertEqual(notes, [])
        self.assertEqual(len(records), 40)
        member_opens = [name for name in opens if Path(name).name.startswith("member")]
        self.assertEqual(len(member_opens), 40)
        self.assertLess(len(opens), 40 * 3 + 100)

    def test_classification_reads_archives_without_reopening_sources(self):
        records = run.feed_archive.archive_known_good_feeds([self.folder], self.output / "archive")
        for feed in self.feeds:
            feed.unlink()
        index = load_known_good_hash_feeds([], archived=records)
        self.assertEqual(index["feed_paths"], self.feeds)
        self.assertEqual(index["hashes"]["sha256"], {hashlib.sha256(name).hexdigest()
                                                     for name in (b"first", b"second")})

    def test_a_zip_feed_is_parsed_from_its_archived_copy_without_a_temp_copy(self):
        # PR #198 review P3: the zip was spooled again to TMPDIR after hashing.
        digest = hashlib.sha256(b"zipped").hexdigest()
        with zipfile.ZipFile(self.folder / "bundle.zip", "w") as bundle:
            bundle.writestr("list.sha256", digest + "\n")
        records = run.feed_archive.archive_known_good_feeds([self.folder], self.output / "archive")
        with patch("tempfile.SpooledTemporaryFile", side_effect=AssertionError("temp copy")):
            index = load_known_good_hash_feeds([], archived=records)
        self.assertIn(digest, index["hashes"]["sha256"])

    def test_revised_archive_refuses_classification(self):
        bindings = run.stage_reuse.run_stage_reuse_bindings

        def change_archive(**kwargs):
            archive = self.output / run.KNOWN_GOOD_FEED_ARCHIVE_DIR_NAME
            files = sorted(archive.glob("*.sha256"))
            if files:
                files[0].write_bytes(b"revised synthetic archive")
            return bindings(**kwargs)

        with patch.object(run.stages, "run_stage_reuse_bindings", side_effect=change_archive):
            with self.assertRaisesRegex((ValueError, OSError), "changed"):
                self.run_case()
        progress = self.read_output("rapidtriage-run-progress.json")
        self.assertEqual(progress["status"], "failed")
        self.assertIn("feed", str(progress["error"]))

    def test_cli_feed_below_a_linked_folder_runs(self):
        # PR #198 review P2: a link above the feed (``/home`` on a server, a NAS mount) gave
        # NotADirectoryError; the folder is resolved as the API resolves it, the feed kept by name.
        linked = self.base / "link"
        linked.symlink_to(self.base, target_is_directory=True)
        member = linked / "feeds" / "first.sha256"
        run.run_triage_mode(
            self.input, mode="fraud", output_dir=self.output, known_good_hash_feeds=[member, linked / "feeds"],
            hide_known_good=True, case_db=False, read_only=True,
        )
        audit = self.read_output("rapidtriage-run-audit.json")
        paths = [record["path"] for record in audit["provenance"]["options"]["known_good_hash_feed_files"]]
        self.assertEqual(paths, [str(self.feeds[0]), *map(str, self.feeds)])

    def test_cli_feed_that_is_itself_a_link_names_the_real_path(self):
        link = self.base / "kg-link.sha256"
        link.symlink_to(self.feeds[0])
        with self.assertRaisesRegex(OSError, "give the real file"):
            run.feed_archive.archive_known_good_feeds([link], self.output / "archive")

    def test_folder_member_link_is_refused(self):
        link = self.folder / "alias.sha256"
        link.symlink_to(self.feeds[0])
        with self.assertRaisesRegex((ValueError, OSError), "link"):
            self.run_case()
        self.assertIn(link.name, str(self.read_output("rapidtriage-run-progress.json")["error"]))

    def test_a_link_that_is_not_a_feed_is_skipped_and_recorded(self):
        # PR #198 review P3: a mirror's ``latest`` link or a linked note failed the whole run.
        outside = self.base / "outside.md"
        outside.write_text("not a feed\n", encoding="utf-8")
        (self.folder / "latest").symlink_to(self.folder / "subdir", target_is_directory=True)
        (self.folder / "README.md").symlink_to(outside)
        self.run_case()
        audit = self.read_output("rapidtriage-run-audit.json")
        options = audit["provenance"]["options"]
        self.assertEqual(sorted(options["known_good_feed_skipped_links"]),
                         [str(self.folder / "README.md"), str(self.folder / "latest")])
        self.assertEqual([Path(record["path"]) for record in options["known_good_hash_feed_files"]], self.feeds)

    def test_feed_change_during_output_inventory_fails_the_run_after_writing_its_receipt(self):
        # PR #198 review P2: a failed run still leaves the audit record naming what changed.
        inventory = run.receipt.audited_run_outputs

        def inventory_with_revision(*args, **kwargs):
            result = inventory(*args, **kwargs)
            self.feeds[0].write_text("1" * 64 + "\n", encoding="utf-8")
            return result

        with patch.object(run.report_stage, "audited_run_outputs", side_effect=inventory_with_revision):
            with self.assertRaisesRegex(OSError, "changed"):
                self.run_case()
        self.assertEqual(self.read_output("rapidtriage-run-progress.json")["status"], "failed")
        notes = self.read_output("rapidtriage-run-audit.json")["provenance"]["notes"]
        self.assertIn(f"{run.feed_archive.FEED_CHANGED_NOTE}: {self.feeds[0]}", notes)

    def test_an_unrelated_file_in_the_feed_folder_does_not_fail_the_run(self):
        # PR #198 review P2: opening the folder in Finder writes .DS_Store (folder mtime changes).
        inventory = run.receipt.audited_run_outputs

        def inventory_with_finder(*args, **kwargs):
            result = inventory(*args, **kwargs)
            (self.folder / ".DS_Store").write_bytes(b"synthetic finder state")
            (self.folder / "subdir" / ".DS_Store").write_bytes(b"synthetic finder state")
            return result

        with patch.object(run.report_stage, "audited_run_outputs", side_effect=inventory_with_finder):
            self.run_case()
        self.assertEqual(self.read_output("rapidtriage-run-progress.json")["status"], "completed")
        notes = self.read_output("rapidtriage-run-audit.json")["provenance"]["notes"]
        self.assertFalse([note for note in notes if note.startswith(run.feed_archive.FEED_CHANGED_NOTE)])

    def test_retry_after_an_unrelated_file_appears_in_the_feed_folder_is_accepted(self):
        from rapidtriage.api.app.models import RunCreateRequest
        from rapidtriage.api.app.run_inputs import (
            check_retry_paths,
            run_request_from_body,
        )
        from rapidtriage.core.jobs import RunJob

        saved = {key: os.environ.pop(key) for key in ("RAPIDTRIAGE_ANALYSIS_ROOTS", "RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS")
                 if key in os.environ}
        self.addCleanup(os.environ.update, saved)
        env = patch.dict(os.environ, {"RAPIDTRIAGE_ANALYSIS_ROOTS": str(self.base)})
        env.start()
        self.addCleanup(env.stop)
        request = run_request_from_body(RunCreateRequest(
            root=str(self.input), mode="fraud", output_dir=str(self.output), known_good_hash_feeds=[str(self.folder)],
        ))
        self.assertIn(str(self.folder), request.approved_inputs)
        (self.folder / ".DS_Store").write_bytes(b"synthetic finder state")
        for resume in (False, True):
            retried = check_retry_paths(RunJob(run_id="synthetic", request=request), resume=resume)
            self.assertEqual(retried.known_good_hash_feeds, request.known_good_hash_feeds)
