import lzma
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.filesystem import (
    collect_signature_mismatch_artifacts,
)
from tests.triage_cases import collector_rule_hits


class SfxArchiveOnlyTests(unittest.TestCase):
    def test_renamed_xz_has_only_the_container_mismatch_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "renamed-xz.ExE").write_bytes(lzma.compress(b"fixture"))
            rows = list(collect_signature_mismatch_artifacts(root))
            self.assertEqual(len(rows), 1)
            self.assertEqual(collector_rule_hits(rows, "archives.ext_mismatch_container"), {0})
            self.assertEqual(collector_rule_hits(rows, "archives.sfx_exe"), set())
