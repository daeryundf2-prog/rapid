import struct
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.filesystem import collect_ads_stream_artifacts
from tests.carving_r3_fixtures import pe
from tests.triage_cases import collector_rule_hits


class AdsPeEvidenceTests(unittest.TestCase):
    def test_pe_signature_at_dos_pointer_is_required(self):
        image = pe()
        invalid = bytearray(image)
        struct.pack_into("<I", invalid, 0x3C, 0xFFFFFFF0)
        # Grow the DOS stub and move both sections with the headers.
        gap = 8192
        distant = bytearray(image[:0x80] + bytes(gap) + image[0x80:])
        struct.pack_into("<I", distant, 0x3C, gap + 0x80)
        optional = gap + 0x98
        struct.pack_into("<I", distant, optional + 60, gap + 0x400)
        for index, raw_offset in enumerate((0x400, 0x600)):
            struct.pack_into("<I", distant, optional + 240 + 40 * index + 20, gap + raw_offset)
        streams = {
            "Zone.Identifier.backup": b"MZ is a label in these notes.",
            "invalid": invalid,
            "truncated-header": image[:0x84],
            "truncated-table": image[:0x98 + 240 + 79],
            "truncated-section": image[:-512],
            "zONE.iDENTIFIER2": image,
            "distant": distant,
            "zOnE.iDeNtIfIeR": image,
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "host.txt").write_bytes(b"synthetic")
            for name, data in streams.items():
                (root / f"host.txt:{name}").write_bytes(data)
            records = list(collect_ads_stream_artifacts(root))
            self.assertCountEqual([row.details["stream_name"] for row in records], streams)
            offsets = {
                row.details["stream_name"]: row.details["pe_signature_offset"]
                for row in records if "pe_signature_offset" in row.details
            }
            self.assertEqual(offsets, {"zONE.iDENTIFIER2": 0x80, "distant": gap + 0x80, "zOnE.iDeNtIfIeR": 0x80})
            hits = collector_rule_hits(records, "ntfs.ads_executable")
            self.assertEqual({records[i].details["stream_name"] for i in hits}, {"zONE.iDENTIFIER2", "distant"})
