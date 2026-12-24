"""Evidence image regressions of the opus-5.6 review: the partition that is read."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.e01 import partitions as e01_partitions


class TempCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()


class PartitionTests(TempCase):
    def test_efi_partition_does_not_win_over_an_unnamed_larger_one(self) -> None:
        text = (
            "GUID Partition Table (EFI)\nUnits are in 512-byte sectors\n\n"
            "002:  000       0000002048   0000206847   0000204800   EFI system partition\n"
            "004:  002       0000239616   0976773119   0976533504   ?? ??? ???\n"
        )
        self.assertEqual(e01_partitions.mmls_first_filesystem(text), 239616)
        self.assertEqual(e01_partitions.mmls_first_filesystem(text.splitlines()[3]), 2048)

    def test_a_korean_windows_partition_wins_over_a_small_one_with_an_english_name(self) -> None:
        text = (
            "GUID Partition Table (EFI)\nUnits are in 512-byte sectors\n\n"
            "004:  000       0000002048   0000206847   0000204800   EFI 시스템 파티션\n"
            "005:  001       0000206848   0000239615   0000032768   Microsoft reserved partition\n"
            "006:  002       0000239616   0900000000   0899760385   기본 데이터 파티션\n"
            "007:  003       0900000001   0901000000   0001000000   Basic data partition\n"
        )
        self.assertEqual(e01_partitions.mmls_first_filesystem(text), 239616)

    def test_a_small_unreadable_name_does_not_win_over_a_larger_unnamed_partition(self) -> None:
        text = (
            "004:  000       0000002048   0000034815   0000032768   Microsoft ?? ???\n"
            "005:  001       0000034816   0900000000   0899965185   Macintosh HD\n"
        )
        self.assertEqual(e01_partitions.mmls_first_filesystem(text), 34816)


if __name__ == "__main__":
    unittest.main()
