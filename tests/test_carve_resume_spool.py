"""Carve resume regressions for synthetic temporary-storage failures."""

import contextlib
import errno
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.cli import main
from rapidtriage.core import carving


class CarveSpoolRetryTests(unittest.TestCase):
    def test_cli_retries_failed_spool_without_repeating_healthy_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / "sources"
            root.mkdir()
            first = root / "first.bin"
            first.write_bytes(b"%PDF-1.4\nsmall\n%%EOF")
            pending = root / "second.bin"
            pdf = b"%PDF-1.4\nspooled\n%%EOF"
            with pending.open("wb") as handle:
                handle.write(pdf)
                handle.truncate(carving.SCAN_CHUNK_BYTES + 32)
            output = root.parent / "carve"
            checkpoint = output / carving.CARVE_CHECKPOINT_NAME
            args = ["carve", str(root), "--output-dir", str(output), "--extract", "--kind", "pdf", "--json"]

            for options in (args, [*args, "--resume"]):
                with patch.object(tempfile, "TemporaryFile", side_effect=OSError(errno.ENOSPC, "synthetic quota")):
                    with contextlib.redirect_stdout(io.StringIO()) as stdout:
                        self.assertEqual(main(options), 1)
                partial = json.loads(stdout.getvalue())
                self.assertEqual(partial["status"], "partial")
                self.assertEqual([row["path"] for row in partial["skipped"]], [str(pending)])
                self.assertIn("synthetic quota", partial["skipped"][0]["reason"])
                state = json.loads(checkpoint.read_text(encoding="utf-8"))
                self.assertFalse(state["complete"])
                self.assertEqual(state["completed_sources"], [first.name])
                self.assertEqual(state["skipped"], partial["skipped"])

            with patch.object(carving.run, "_scan_source", wraps=carving._scan_source) as scans:
                with contextlib.redirect_stdout(io.StringIO()) as stdout:
                    self.assertEqual(main([*args, "--resume"]), 0)
            complete = json.loads(stdout.getvalue())
            self.assertEqual([call.args[0] for call in scans.call_args_list], [pending])
            self.assertEqual(complete["status"], "complete")
            self.assertEqual(complete["skipped"], [])
            self.assertEqual(complete["summary"]["scanned_file_count"], 2)
            self.assertCountEqual([p.read_bytes() for p in (output / "carved").iterdir()], [first.read_bytes(), pdf])
            self.assertTrue(json.loads(checkpoint.read_text(encoding="utf-8"))["complete"])
