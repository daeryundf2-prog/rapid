import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.filesystem import (
    collect_signature_mismatch_artifacts,
)
from tests.test_r5_l3_archives import alz_archive
from tests.triage_cases import collector_rule_hits


class ArchiveStructureTests(unittest.TestCase):
    def test_only_structurally_supported_alz_and_cab_mismatches_get_flags(self):
        cab = bytes.fromhex(
            "4d534346000000004e000000000000002c00000000000000030101000100000000000000"
            "4500000001000000"
            "010000000000000000002100000020006e6f74652e74787400"
            "000000000100010078"
        )
        alz = alz_archive([("note.txt", b"synthetic", False)])
        controls = {"complete-alz.jpg": alz, "empty-alz.jpg": alz_archive([]), "complete-cab.jpg": cab}
        candidates = {
            "alz-marker.ExE": alz[:4], "cab-marker.JPG": cab[:8],
            "missing-end.jpg": alz[:-1], "missing-block.jpg": cab[:-1],
            "bad-record.jpg": alz[:8] + b"????" + alz[12:],
            "bad-offset.jpg": cab[:16] + bytes(4) + cab[20:],
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, data in (controls | candidates).items():
                (root / name).write_bytes(data)
            rows = list(collect_signature_mismatch_artifacts(root))
        self.assertCountEqual([Path(row.path).name for row in rows], controls | candidates)
        hits = collector_rule_hits(rows, "archives.ext_mismatch_container")
        self.assertEqual({Path(rows[i].path).name for i in hits}, set(controls))
        self.assertFalse(collector_rule_hits(rows, "archives.sfx_exe"))
        for row in rows:
            if Path(row.path).name in candidates:
                evidence = row.details["archive_structure"]
                self.assertEqual(evidence["status"], "candidate")
                self.assertTrue(evidence["reason"])
