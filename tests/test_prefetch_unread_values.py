"""What a damaged, renamed or unknown Prefetch file says: a value that was not read is not another value."""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.prefetch import WindowsPrefetchProvider
from rapidtriage.core.timeline.detail_events import iter_artifact_detail_events
from rapidtriage.core.user_activity import classify_row
from tests.test_r3_prefetch_decoding import BURST, LAYOUTS, build_pf, two_volumes

VOLUME_ENTRY = LAYOUTS[30][5]


def prefetch(**changes: object) -> bytearray:
    values = {
        "version": 30, "executable": "LAB.EXE", "paths": [r"C:\Lab\A.DLL", r"C:\Lab\B.DLL"], "run_times": BURST[:2], "run_count": 2,
        "volumes": two_volumes(),
    }
    return bytearray(build_pf(**{**values, **changes}))


class PrefetchValueTests(unittest.TestCase):
    def rows(self, blob: bytes, name: str = "LAB.EXE-1A2B3C4D.pf") -> list[dict]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Windows" / "Prefetch" / name
            path.parent.mkdir(parents=True)
            path.write_bytes(bytes(blob))
            return [record.to_dict() for record in WindowsPrefetchProvider().collect(Path(tmp))]

    def file_row(self, blob: bytes, name: str = "LAB.EXE-1A2B3C4D.pf") -> dict:
        [row] = [row for row in self.rows(blob, name) if row["artifact_type"] == "prefetch-file"]
        return row

    def test_name_of_a_file_of_unknown_version_is_no_execution(self) -> None:
        row = self.file_row(struct.pack("<I4s", 99, b"SCCA") + bytes(76))
        self.assertIsNone(row["details"]["run_count"])
        self.assertEqual(row["details"]["executable_hint"], "LAB.EXE")
        self.assertIsNone(classify_row("prefetch-file", "windows-prefetch", row))
        self.assertIsNotNone(classify_row("prefetch-file", "windows-prefetch", self.file_row(prefetch())))

    def test_second_slot_does_not_become_the_last_run(self) -> None:
        intact = self.file_row(prefetch())["details"]
        blob = prefetch()
        struct.pack_into("<Q", blob, 0x80, 2**64 - 1)
        damaged = self.file_row(blob)["details"]
        self.assertEqual((damaged["last_run_at"], damaged["timestamp"], damaged.get("run_time_1")), ("", "", None))
        self.assertEqual(damaged["run_time_2"], intact["run_time_2"])
        self.assertEqual(damaged["last_run_time_slot_status"], ["unreadable", "decoded"])
        self.assertEqual(damaged["last_run_filetimes"], [2**64 - 1, intact["last_run_filetimes"][1]])
        runs = {e["timestamp_kind"] for e in iter_artifact_detail_events("prefetch-file", damaged) if str(e["timestamp_kind"]).startswith("run")}
        self.assertEqual(runs, {"run-2"})
        struct.pack_into("<Q", blob, 0x80, 0)
        self.assertEqual(self.file_row(blob)["details"]["last_run_time_slot_status"], ["empty", "decoded"])

    def test_hash_is_the_one_in_the_header(self) -> None:
        for name, hint, noted in (("LAB.EXE-copy.pf", "", False), ("LAB.EXE-1A2B3C4D.pf", "1A2B3C4D", False), ("LAB.EXE-00000001.pf", "00000001", True)):
            details = self.file_row(prefetch(), name)["details"]
            with self.subTest(name=name):
                self.assertEqual((details["prefetch_hash"], details["filename_prefetch_hash_hint"]), ("1A2B3C4D", hint))
                self.assertEqual("prefetch_hash_note" in details, noted)

    def test_load_order_is_the_index_of_the_metrics_entry(self) -> None:
        def order(blob: bytes) -> list[tuple[str, object]]:
            return [(row["details"]["referenced_path"], row["details"]["load_order_index"])
                    for row in self.rows(blob) if row["artifact_type"] == "prefetch-reference"]

        blob = prefetch()
        self.assertEqual(order(blob), [(r"C:\Lab\A.DLL", 0), (r"C:\Lab\B.DLL", 1)])
        struct.pack_into("<I", blob, LAYOUTS[30][0] + 12, 0xFFFFFFFF)
        self.assertEqual(order(blob), [(r"C:\Lab\B.DLL", 1)])
        struct.pack_into("<I", blob, 0x54, len(blob))
        self.assertEqual(order(blob), [(r"C:\Lab\A.DLL", None), (r"C:\Lab\B.DLL", None)])

    def test_reference_count_is_read_inside_the_section_only(self) -> None:
        blob = prefetch()
        start, _count, size = struct.unpack_from("<III", blob, 0x6C)
        struct.pack_into("<II", blob, start + 20, size, 8)
        blob += struct.pack("<II", 0, 37)
        struct.pack_into("<I", blob, 0x0C, len(blob))
        details = self.file_row(blob)["details"]
        first, second = details["volumes"]
        self.assertEqual((first["file_reference_count"], first["file_reference_status"]), (None, "declared-out-of-bounds"))
        self.assertEqual((first["volume_serial_number"], second["file_reference_count"]), ("A8F6F975", 0))
        self.assertFalse(details["prefetch_validation_checks"]["full_volume_table_decoded"])

    def test_directory_table_read_in_part_is_not_the_whole_table(self) -> None:
        blob = prefetch()
        self.assertTrue(self.file_row(blob)["details"]["prefetch_validation_checks"]["full_volume_table_decoded"])
        start, count, _size = struct.unpack_from("<III", blob, 0x6C)
        struct.pack_into("<I", blob, start + VOLUME_ENTRY * (count - 1) + 32, 2)
        details = self.file_row(blob)["details"]
        last = details["volumes"][-1]
        self.assertEqual((last["directory_table_status"], last["directory_strings_decoded"], last["directory_table_unread_offset"]), ("partial", 1, len(blob)))
        self.assertFalse(details["prefetch_validation_checks"]["full_volume_table_decoded"])

    def test_volume_10_does_not_count_for_volume_1(self) -> None:
        device = r"\Device\HarddiskVolume"
        volumes = [(f"{device}{number}", *volume[1:]) for number, volume in zip((1, 10), two_volumes())]
        details = self.file_row(prefetch(volumes=volumes, paths=[rf"{device}10\Lab\a.dll", rf"{device}1\b.dll", rf"{device}10\c.dll"]))["details"]
        self.assertEqual([volume["referenced_path_count"] for volume in details["volume_candidates"]], [1, 2])


if __name__ == "__main__":
    unittest.main()
