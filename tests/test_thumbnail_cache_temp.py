"""A thumbnail whose cache write fails is still served, and leaves no temp file in the output's thumbs folder."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.api.app.thumbnail import cached_thumbnail


class ThumbnailCacheTempFileTests(unittest.TestCase):
    def test_a_failed_cache_replace_removes_its_temp_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "synthetic.jpg"
            source.write_bytes(b"synthetic")
            output = base / "out"
            output.mkdir()
            busy = OSError("synthetic: cache file held by another reader")
            with patch("rapidtriage.api.app.thumbnail.os.replace", side_effect=busy):
                cache, data = cached_thumbnail(source, 64, output, lambda _path, _size: b"jpeg", identity="synthetic")
            self.assertIsNone(cache)
            self.assertEqual(data, b"jpeg")
            self.assertEqual(list(output.rglob("*.tmp")), [])


if __name__ == "__main__":
    unittest.main()
