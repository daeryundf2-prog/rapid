"""An upgrade must recollect overlays missing from a pre-versioned run."""

import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts import generic
from rapidtriage.core import run
from tests.carving_r3_fixtures import pe


class ResumeOverlayVersionsTests(unittest.TestCase):
    def test_resume_recollects_pre_versioned_rows_then_reuses_current_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "input"
            root.mkdir()
            output = Path(tmp) / "output"
            payload = io.BytesIO()
            with zipfile.ZipFile(payload, "w") as archive:
                archive.writestr("note.txt", b"synthetic")
            for gap in (0, 16384):
                (root / f"overlay-{gap}.exe").write_bytes(pe() + bytes(gap) + payload.getvalue())

            def collect(resume=False):
                run.run_triage_mode(
                    root, mode="seizure", output_dir=output, resume=resume, read_only=True,
                    case_db=False, skip_groups=("messaging", "mobile"),
                )
                summary_path, = output.glob("analyses/run-triage-flags-*/summary.json")
                summary = json.loads(summary_path.read_text(encoding="utf-8"))
                self.assertFalse(summary["rule_errors"])
                progress = json.loads((output / run.RUN_PROGRESS_FILE_NAME).read_text(encoding="utf-8"))
                return summary["by_rule"].get("archives.sfx_exe", 0), progress["providers"]["generic-documents"]["status"]

            # The previous collector emitted no overlay rows and wrote unversioned cache keys.
            with patch.object(generic, "pe_zip_overlay_profile", return_value=None), patch.object(
                run, "COLLECTOR_REUSE_VERSIONS", {}
            ):
                self.assertEqual(collect(), (0, "completed"))
            self.assertEqual(collect(resume=True), (2, "completed"))
            self.assertEqual(collect(resume=True), (2, "reused"))
