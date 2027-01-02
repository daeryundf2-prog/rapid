"""The staged speech helper with the models it is published with; CI sets RAPIDTRIAGE_REQUIRE_TINYASR=1."""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from dashcam_tools import offline_stt as stt


@unittest.skipUnless(os.environ.get("RAPIDTRIAGE_REQUIRE_TINYASR") == "1", "downloads the published models")
class PublishedModelTests(unittest.TestCase):
    def test_the_staged_helper_runs_the_pinned_models_and_hears_nothing_in_silence(self) -> None:
        helper = stt._runtime()
        self.assertIsNotNone(helper, "scripts/build-tinyasr.py did not stage the helper")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "모델"
            stt.install_tinyasr_models(root)
            heard = subprocess.run(
                [str(helper), *(str(root / asset.filename) for asset in stt.ASSETS)],
                input=bytes(4 * 16_000 * 5), capture_output=True, check=False,
            )
        self.assertEqual((heard.returncode, heard.stdout), (0, b""), heard.stderr)


if __name__ == "__main__":
    unittest.main()
