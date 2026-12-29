"""Extraction must be bound to the source and every recovered byte."""

import os
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.disk_image.extraction import raw_image_source_signature
from rapidtriage.core.e01.segments import e01_source_signature


class CheckpointTests(unittest.TestCase):
    def test_same_metadata_does_not_establish_same_source(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for suffix, signature in (("E", lambda paths: e01_source_signature(paths[0])), ("0", raw_image_source_signature)):
            parts = [root / f"part.{suffix}0{i}" for i in (1, 2)]
            for part in parts:
                part.write_bytes(b"current")
            before = signature(parts)
            last = parts[-1]
            stamp = last.stat().st_mtime_ns
            last.write_bytes(b"updated")
            os.utime(last, ns=(stamp, stamp))
            self.assertNotEqual(signature(parts), before)
