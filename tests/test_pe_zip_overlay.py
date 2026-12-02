import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from rapidtriage.artifacts.generic import collect_archive_inventory
from tests.carving_r3_fixtures import pe
from tests.triage_cases import collector_rule_hits


class PeZipOverlayTests(unittest.TestCase):
    def test_zip_member_starts_past_the_pe_sections(self):
        image = pe()
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as archive:
            archive.writestr("note.txt", b"synthetic")
        payload = out.getvalue()
        samples = {
            "installer-overlay.ExE": image + payload,
            "installer-far.exe": image + bytes(16384) + payload,
            "unpacked.exe": image,
            "resource.exe": image[:-len(payload)] + payload,
            "no-image.exe": b"MZ is only text" + payload,
            "truncated.exe": image + payload[:30],
        }
        expected = {"installer-overlay.ExE": len(image), "installer-far.exe": len(image) + 16384}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, data in samples.items():
                (root / name).write_bytes(data)
            for name in expected:
                with zipfile.ZipFile(root / name) as archive:
                    self.assertEqual(archive.read("note.txt"), b"synthetic")
            records = list(collect_archive_inventory(root))
            hits = collector_rule_hits(records, "archives.sfx_exe")
            self.assertEqual({Path(records[i].path).name for i in hits}, set(expected))
            self.assertEqual(len(records), len(expected))
            for row in records:
                profile = row.details["archive_inventory_profile"]
                self.assertEqual(row.details["archive_format"], "zip")
                self.assertEqual(profile["pe_image_end"], len(image))
                self.assertEqual(profile["archive_offset"], expected[Path(row.path).name])
