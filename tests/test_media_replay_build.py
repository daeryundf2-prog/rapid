import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from PIL import Image

from rapidtriage.core import mediascan_engine, run
from rapidtriage.core.native_engines import package_source_identity
from tests.test_d16_run import run_cli


class MediaReplayBuildTests(unittest.TestCase):
    def test_replay_compares_the_python_package_and_interpreter_that_produced_reused_images(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            # WHY: a JPEG with no frame is unreadable evidence and must be retried instead of reusing the earlier build.
            Image.new("RGB", (4, 3)).save(source / "frame.jpg")
            output = root / "original"
            audit = output / "rapidtriage-run-audit.json"
            profile = replace(run.RUN_PROFILES["fraud"], artifacts_kinds=("media-image",))
            current = package_source_identity()
            old = dict(current, package_source_sha256="a" * 64, python_version="3.0.synthetic")
            args = ("--mode", "fraud", "--read-only", "--no-case-db")
            with (
                patch.dict(os.environ, {"RAPIDTRIAGE_MEDIASCAN_ENGINE": "python"}),
                patch.dict(run.RUN_PROFILES, {"fraud": profile}), redirect_stdout(io.StringIO()),
            ):
                with patch.object(run.receipt, "package_source_identity", return_value=old), patch.object(
                    run.artifact_collection, "package_source_identity", return_value=old
                ), patch.object(
                    mediascan_engine, "package_source_identity", return_value=old
                ):
                    run_cli(source, output, *args)
                run_cli(source, output, *args, "--resume")
                build = json.loads(audit.read_bytes())["provenance"]["options"]["tool_build"]
                self.assertEqual(build["package_source_sha256"], current["package_source_sha256"])
                entry = next(e for e in build["native_engines"] if e["engine"] == "mediascan")
                self.assertIsNone(entry["executed_this_run"])
                self.assertEqual(entry["row_builds"][0]["package_source_sha256"], old["package_source_sha256"])
                with redirect_stderr(io.StringIO()) as notices:
                    run_cli(source, root / "replay", "--replay-audit", str(audit))
                self.assertIn("aaaaaaaaaaaa", notices.getvalue())
                self.assertIn("3.0.synthetic", notices.getvalue())
