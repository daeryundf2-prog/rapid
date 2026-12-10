"""Default copy/decode thread count of the Rust E01 extraction (``e01_extract_threads``)."""

from __future__ import annotations

import os
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import e01_extract_engine

SEGMENTS = [Path("image.E01")]


class ExtractThreadsTests(unittest.TestCase):
    def threads(self, *, env: str = "", seek_penalty: bool) -> int:
        with (
            patch.dict(os.environ, {e01_extract_engine.E01_EXTRACT_THREADS_ENV: env}),
            patch.object(e01_extract_engine, "incurs_seek_penalty", return_value=seek_penalty),
        ):
            return e01_extract_engine.e01_extract_threads(SEGMENTS)

    def test_a_hard_disk_source_copies_on_one_thread(self) -> None:
        self.assertEqual(self.threads(seek_penalty=True), 1)

    def test_a_solid_state_source_keeps_the_parallel_default(self) -> None:
        self.assertEqual(self.threads(seek_penalty=False), max(1, min(os.cpu_count() or 1, 8)))

    def test_the_environment_setting_wins_over_the_drive(self) -> None:
        self.assertEqual(self.threads(env="3", seek_penalty=True), 3)

    def test_the_probe_answers_without_raising_for_a_local_path(self) -> None:
        self.assertIsInstance(e01_extract_engine.incurs_seek_penalty(Path(__file__)), bool)


if __name__ == "__main__":
    unittest.main()
