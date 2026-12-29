"""The file ID on disk determines which rename records may be paired."""

import unittest

from rapidtriage.artifacts.windows.filesystem.usn_records import parse_usn_record_at
from rapidtriage.artifacts.windows.filesystem.usn_replay import usn_rename_pair_preview
from tests.ntfs_synthetic import ticks, usn_v3


class RenameTests(unittest.TestCase):
    def pairs(self, *changes):
        records = []
        data = b""
        for i, (name, reason, reference) in enumerate(changes, 1):
            offset = len(data)
            data += usn_v3(name, reason, reference, 5, i, ticks(i))
            records.append(parse_usn_record_at(data, offset))
        return [(p["old_name"], p["new_name"]) for p in usn_rename_pair_preview(records)["pairs"]]

    def test_all_bits_of_the_file_id_must_match(self):
        wide = 2**64 + 42
        for other in (42, 2**65 + 42, wide + 1):
            self.assertEqual(self.pairs(("a", 4096, wide), ("b", 8192, other)), [])
        self.assertEqual(self.pairs(("a", 4096, wide), ("b", 8192, wide)), [("a", "b")])

    def test_cumulative_close_is_not_a_rename(self):
        self.assertEqual(self.pairs(("a", 4096, 42), ("b", 8192, 42), ("b", 0x80003000, 42)), [("a", "b")])

    def test_a_second_rename_before_the_close_is_a_pair_of_its_own(self):
        changes = [("a", 4096, 42), ("b", 8192, 42), ("b", 0x3000, 42), ("c", 8192, 42), ("c", 0x80002000, 42)]
        self.assertEqual(self.pairs(*changes), [("a", "b"), ("b", "c")])
        self.assertEqual(self.pairs(("a", 4096, 42), ("b", 0x3000, 42)), [("a", "b")])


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

    def test_only_directories_leading_to_the_root_can_supply_a_parent_path(self):
        from rapidtriage.artifacts.windows.filesystem.mft_paths import (
            resolve_mft_bounded_path,
        )
        from rapidtriage.artifacts.windows.filesystem.usn_paths import (
            usn_bounded_mft_path_correlation,
            usn_parent_name_path_candidate,
        )

        # WHY: Record format: the folder is gone and a file has its record, so the generation is wrong, not the folder.
        reused = {32: {"path": r"\new.txt", "status": "", "chain": [{"sequence_number": 9, "in_use": True, "directory": False}]}}
        row = {"file_name": "gone.txt", "parent_file_reference_number": (3 << 48) | 32}
        self.assertEqual(usn_bounded_mft_path_correlation(row, reused)["status"], "unresolved-mft-parent-sequence-mismatch")
        self.assertEqual(usn_parent_name_path_candidate(row, reused)["status"], "unresolved-parent-sequence-mismatch")

        for directory, parent in ((False, 5), (True, 32), (True, 5)):
            nodes = {
                5: {"record_number": 5, "name": ".", "directory": True, "parent_record_number": 5},
                32: {"record_number": 32, "name": "alpha", "directory": directory, "parent_record_number": parent},
            }
            cache = {32: resolve_mft_bounded_path(32, nodes)}
            row = {"file_name": "gone.txt", "parent_file_reference_number": 32}
            expected = r"\alpha\gone.txt" if directory and parent == 5 else ""
            for correlate in (usn_bounded_mft_path_correlation, usn_parent_name_path_candidate):
                self.assertEqual(correlate(row, cache)["path_candidate"], expected)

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
