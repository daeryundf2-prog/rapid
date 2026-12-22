"""Resume may pin a previously unreadable synthetic source before extracting it."""

import errno
import hashlib
import json
import tempfile
import unittest
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import carving


class CarveUnreadableRetryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / "sources"
        self.root.mkdir()
        self.blocked = self.root / "first.bin"
        self.healthy = self.root / "later.bin"
        self.blocked.write_bytes(b"%PDF-1.4\nfirst\n%%EOF")
        self.healthy.write_bytes(b"%PDF-1.4\nlater\n%%EOF")
        self.output = self.root.parent / "carve"
        self.checkpoint = self.output / carving.CARVE_CHECKPOINT_NAME

    def carve(self, resume=False):
        return carving.run_bounded_carving(self.root, self.output, kinds=["pdf"], extract=True, resume=resume)

    @contextmanager
    def unreadable(self):
        open_source = carving._open_source

        def open_readable(path, stamp):
            if path == self.blocked:
                raise PermissionError(errno.EACCES, "synthetic read permission")
            return open_source(path, stamp)

        with ExitStack() as stack:
            for module in (carving.checkpoint, carving.run, carving.scan):
                stack.enter_context(patch.object(module, "_open_source", side_effect=open_readable))
            yield

    def test_list_only_directory_keeps_candidate_and_retries_unstatable_file(self):
        sub = self.root / "list-only"
        sub.mkdir()
        other = self.blocked.rename(sub / "other.bin")
        self.addCleanup(sub.chmod, 0o700)
        sub.chmod(0o444)
        self.assertEqual(list(sub.iterdir()), [other])
        try:
            other.stat()
        except PermissionError:
            pass
        else:
            self.skipTest("directory search requires enforced POSIX permissions")

        partial = self.carve()
        self.assertEqual(partial["status"], "partial")
        self.assertEqual([row["source_path"] for row in partial["entries"]], [str(self.healthy)])
        self.assertEqual([row["path"] for row in partial["skipped"]], [str(other)])
        self.assertIn(f"[Errno {errno.EACCES}]", partial["skipped"][0]["reason"])
        self.assertFalse(json.loads(self.checkpoint.read_bytes())["complete"])

        sub.chmod(0o700)
        resumed = self.carve(resume=True)
        self.assertTrue(resumed["resume"]["resumed_from_checkpoint"])
        self.assertEqual(resumed["status"], "complete")
        self.assertEqual(resumed["skipped"], [])
        self.assertCountEqual([row["source_path"] for row in resumed["entries"]], [str(other), str(self.healthy)])
        self.assertTrue(json.loads(self.checkpoint.read_bytes())["complete"])

    def test_permission_restored_pins_then_extracts_only_the_pending_source(self):
        with self.unreadable():
            for resume in (False, True):
                report = self.carve(resume=resume)
                self.assertEqual(report["status"], "partial")
                self.assertEqual([row["source_path"] for row in report["entries"]], [str(self.healthy)])
                self.assertEqual([row["path"] for row in report["skipped"]], [str(self.blocked)])
                self.assertIn("synthetic read permission", report["skipped"][0]["reason"])
                state = json.loads(self.checkpoint.read_text(encoding="utf-8"))
                self.assertEqual(state["completed_sources"], [self.healthy.name])
                self.assertFalse(state["complete"])
        scan = carving._scan_source
        scanned = []

        def check_pin(path, **kwargs):
            scanned.append(path)
            state = json.loads(self.checkpoint.read_text(encoding="utf-8"))
            self.assertEqual(state["scanned_sha256"][path.name], hashlib.sha256(path.read_bytes()).hexdigest())
            return scan(path, **kwargs)

        with patch.object(carving.run, "_scan_source", side_effect=check_pin):
            complete = self.carve(resume=True)
        self.assertEqual(scanned, [self.blocked])
        self.assertEqual(complete["status"], "complete")
        self.assertEqual(complete["skipped"], [])
        self.assertEqual(complete["summary"]["extracted_count"], 2)
        self.assertCountEqual((p.read_bytes() for p in (self.output / "carved").iterdir()),
                              [self.healthy.read_bytes(), self.blocked.read_bytes()])

    def test_changed_previously_unreadable_source_is_refused(self):
        with self.unreadable():
            self.carve()
        previous = self.checkpoint.read_bytes()
        self.blocked.write_bytes(b"%PDF-1.4\nreplaced\n%%EOF")
        with self.assertRaisesRegex(carving.CarvingError, "input source changed"):
            self.carve(resume=True)
        self.assertEqual(self.checkpoint.read_bytes(), previous)
        self.assertEqual(len(list((self.output / "carved").iterdir())), 1)

    def test_pinned_pending_file_denied_on_resume_keeps_digest_and_retries_in_order(self):
        with patch.object(carving.run, "_scan_source", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.carve()
        hashes = json.loads(self.checkpoint.read_text(encoding="utf-8"))["scanned_sha256"]
        with self.unreadable():
            partial = self.carve(resume=True)
        self.assertEqual(partial["status"], "partial")
        self.assertEqual([row["source_path"] for row in partial["entries"]], [str(self.healthy)])
        self.assertIn("synthetic read permission", partial["skipped"][0]["reason"])
        self.assertEqual(json.loads(self.checkpoint.read_text(encoding="utf-8"))["scanned_sha256"], hashes)
        with patch.object(carving.run, "_scan_source", wraps=carving._scan_source) as scans:
            recovered = self.carve(resume=True)
        self.assertEqual([call.args[0] for call in scans.call_args_list], [self.blocked])
        self.output.rename(self.output.with_name("recovered"))
        fresh = self.carve()
        for field in ("entries", "summary", "skipped", "status"):
            self.assertEqual(recovered[field], fresh[field])

    def test_completed_file_denied_on_resume_is_audited_without_reusing_outputs(self):
        self.carve()
        saved = self.checkpoint.read_bytes()
        with self.unreadable():
            with self.assertRaisesRegex(carving.CarvingError, "synthetic read permission"):
                self.carve(resume=True)
        self.assertEqual(self.checkpoint.read_bytes(), saved)
        event = json.loads((self.output / carving.CARVE_RESUME_AUDIT).read_text(encoding="utf-8"))
        self.assertIn(str(self.blocked), event["reason"])
        self.assertEqual(self.carve(resume=True)["status"], "complete")

    def test_restoring_permission_after_cap_keeps_failure_visible(self):
        options = dict(kinds=["pdf"], extract=True, max_candidates=1)
        with self.unreadable():
            partial = carving.run_bounded_carving(self.root, self.output, **options)
        self.assertEqual(partial["status"], "partial")
        resumed = carving.run_bounded_carving(self.root, self.output, resume=True, **options)
        self.assertEqual(resumed["status"], "partial")
        self.assertEqual(resumed["skipped"][0]["path"], str(self.blocked))
        self.assertEqual(resumed["skipped"][0]["retry_blocked"], "candidate-cap-reached")
        state = json.loads(self.checkpoint.read_text(encoding="utf-8"))
        self.assertFalse(state["complete"])
        self.assertEqual(state["completed_sources"], [self.healthy.name])
