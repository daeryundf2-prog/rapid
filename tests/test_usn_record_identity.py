"""The file ID on disk determines which rename records may be paired."""

import unittest

from rapidtriage.artifacts.windows.filesystem.usn_records import parse_usn_record_at
from tests.ntfs_synthetic import usn_v3


class JournalTests(unittest.TestCase):
    def test_empty_or_cut_journal_is_not_a_negative_finding(self):
        import tempfile
        from pathlib import Path

        from rapidtriage.artifacts.windows.filesystem import WindowsFilesystemProvider
        from tests.ntfs_synthetic import rename_volume

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "$MFT").write_bytes(rename_volume()[0])
        for data in (b"", bytes(4096), b"cut"):
            (root / "$J").write_bytes(data)
            records = WindowsFilesystemProvider().collect(root)
            self.assertEqual([r.details["time_stomping_suspected"] for r in records if r.artifact_type == "mft-record"], [None] * 3)

    def test_timeline_retains_each_filetime_tick(self):
        from pathlib import Path

        from rapidtriage.artifacts.windows.filesystem.usn_rows import (
            build_native_usn_record,
        )
        from rapidtriage.core.timeline.detail_events import iter_artifact_detail_events

        for i in (1, 2):
            raw = usn_v3("a", 256 * i, 42, 5, i, 133485408000000000 + i)
            row = build_native_usn_record(Path("$J"), parse_usn_record_at(raw, 0), i, source_hashes={"sha256": "a" * 64})
            events = list(iter_artifact_detail_events("usn-record", row.details))
            self.assertEqual(events[0]["timestamp"], f"2024-01-01T00:00:00.000000{i}Z")

    def test_deleted_generation_wraps_past_zero(self):
        from rapidtriage.artifacts.windows.filesystem.mft_paths import (
            same_mft_generation,
        )
        from rapidtriage.artifacts.windows.filesystem.mft_timestamps import mft_file_key

        self.assertTrue(same_mft_generation(65535, 1, False))
        self.assertFalse(same_mft_generation(65535, 1, True))
        self.assertEqual(mft_file_key({"record_number_candidate": 32, "sequence_number": 1, "in_use": False}), (32, 65535))
