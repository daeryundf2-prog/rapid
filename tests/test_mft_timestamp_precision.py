"""Synthetic NTFS timestamp pairs at the on-disk 100 ns precision."""

import struct
import unittest

from rapidtriage.artifacts.windows.filesystem import (
    mft_timestamp_stomping_analysis,
    parse_file_name_attribute,
    parse_standard_information,
)


class MftTimestampPrecisionTests(unittest.TestCase):
    def analyze(self, si_tick: int, fn_tick: int):
        si = parse_standard_information(struct.pack("<4Q", *([si_tick] * 4)))
        fn = parse_file_name_attribute(bytes(8) + struct.pack("<4Q", *([fn_tick] * 4)) + bytes(32))
        return mft_timestamp_stomping_analysis(si, [fn])

    def test_submicrosecond_si_is_not_whole_second_precision(self) -> None:
        base = 133485408000000000
        analysis = self.analyze(base + 10_000_001, base + 10)
        self.assertEqual(analysis["anomaly_indicators"], [])
        self.assertEqual(analysis["mismatch_count"], 4)

    def test_backdating_one_tick_is_detected(self) -> None:
        base = 133485408000000000
        analysis = self.analyze(base + 1, base + 2)
        self.assertIn("created_at:sia-earlier-than-fna", analysis["anomaly_indicators"])

    def test_missing_fn_ticks_leave_precision_undetermined(self) -> None:
        analysis = self.analyze(133485408000000000, 0)
        self.assertEqual(analysis["anomaly_indicators"], [])
        self.assertEqual(analysis["coverage_status"], "insufficient-sia-fna-timestamps")
