"""AppCompatCache of Windows XP, 2003, Vista, 2008, 7 and 2008 R2.

Layouts: libyal winreg-kb "Application compatibility cache"; EricZimmerman/AppCompatCacheParser ``WindowsXP.cs``,
``VistaWin2k3Win2k8.cs``, ``Windows7.cs``, ``EntryTable.cs``; mandiant/ShimCacheParser ``read_nt5_entries`` (file size
or flags). The decoder gave the entry counts, paths and flags of the ``SampleTests.cs`` files of AppCompatCacheParser.
"""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.execution.shimcache import (
    build_native_shimcache_records,
    decode_shimcache_value_data,
)
from tests.test_parser_quality_registry import REG_BINARY, HiveWriter, Key
from tests.test_shimcache_entry_layouts import MODIFIED, MODIFIED_TEXT

NT52, NT61 = 0xBADC0FFE, 0xBADC0FEE
UPDATED_TEXT = "2024-01-01T00:00:01.0000005+00:00"


def table_cache(signature: int, bits: int, entries: list[tuple[str, int, int]]) -> bytes:
    """Cache of ``(path, first flag word, second flag word)``: header, table, UTF-16 paths."""
    header = struct.pack("<II", signature, len(entries)).ljust(8 if signature == NT52 else 128, b"\0")
    layout = {(NT52, 32): "<HHIQII", (NT52, 64): "<HHIQQII", (NT61, 32): "<HHIQIIII", (NT61, 64): "<HHIQQIIQQ"}[signature, bits]
    offset = len(header) + struct.calcsize(layout) * len(entries)
    table = paths = b""
    for path, low, high in entries:
        text = path.encode("utf-16-le")
        place = (0, offset + len(paths)) if bits == 64 else (offset + len(paths),)
        data = (0, 0) if signature == NT61 else ()
        table += struct.pack(layout, len(text), len(text) + 2, *place, MODIFIED, low, high, *data)
        paths += text + b"\0\0"
    return header + table + paths


def winxp_cache(slots: dict[int, tuple[str, int]], recent_first: list[int]) -> bytes:
    """``{slot: (path, file size)}``: 400 byte header with the slot order, then 96 slots of 552 bytes."""
    header = struct.pack(f"<4I{len(recent_first)}I", 0xDEADBEEF, 96, len(recent_first), 0, *recent_first).ljust(400, b"\0")
    body = bytearray(96 * 552)
    for slot, (path, size) in slots.items():
        text = (path + "\0remnant").encode("utf-16-le").ljust(528, b"\0")
        body[slot * 552 : (slot + 1) * 552] = text + struct.pack("<QQQ", MODIFIED, size, MODIFIED + 10_000_000)
    return header + bytes(body)


class EntryTableTests(unittest.TestCase):
    def test_vista_and_windows_7_entries(self) -> None:
        stored = [("\\??\\C:\\a.exe", 3, 0), ("\\??\\C:\\Windows\\b.exe", 1, 0), ("\\??\\C:\\c.exe", 2, 0x100)]
        for signature, name in ((NT52, "nt5.2"), (NT61, "nt6.1")):
            for bits in (32, 64):
                with self.subTest(name=name, bits=bits):
                    rows, profile = decode_shimcache_value_data(table_cache(signature, bits, stored))
                    self.assertEqual((profile["format"], profile["entry_bits"], profile["decode_status"]), (name, bits, "decoded"))
                    self.assertEqual([row["path"] for row in rows], [path for path, _low, _high in stored])
                    self.assertEqual([row["exec_flag"] for row in rows], [True, False, True])
                    self.assertEqual([row["cache_order"] for row in rows], [0, 1, 2])
                    self.assertEqual({row["last_mod_date"] for row in rows}, {MODIFIED_TEXT})
                    self.assertFalse(any("size_bytes" in row for row in rows))

    def test_windows_2003_stores_the_file_size_instead_of_flags(self) -> None:
        for bits in (32, 64):
            with self.subTest(bits=bits):
                rows, profile = decode_shimcache_value_data(table_cache(NT52, bits, [("C:\\a.exe", 2, 0), ("C:\\b.exe", 0x5002, 1)]))
                self.assertEqual(profile["flag_words"], "file-size")
                self.assertEqual([row["size_bytes"] for row in rows], [2, 0x1_0000_5002])
                self.assertFalse(any("exec_flag" in row for row in rows))

    def test_zero_words_say_neither_size_nor_flags(self) -> None:
        [row], profile = decode_shimcache_value_data(table_cache(NT52, 32, [("C:\\a.exe", 0, 0)]))
        self.assertEqual(profile["flag_words"], "undetermined")
        self.assertFalse({"exec_flag", "size_bytes"} & set(row))

    def test_a_damaged_entry_is_reported_and_its_neighbours_stay(self) -> None:
        for damaged_index in (0, 1):
            with self.subTest(damaged_index=damaged_index):
                value = bytearray(table_cache(NT61, 64, [("C:\\a.exe", 2, 0), ("C:\\b.exe", 2, 0), ("C:\\c.exe", 2, 0)]))
                struct.pack_into("<Q", value, 128 + damaged_index * 48 + 8, 0x7FFFFFFF)
                rows, _profile = decode_shimcache_value_data(bytes(value))
                expected = [("C:\\a.exe", "decoded"), ("C:\\b.exe", "decoded"), ("C:\\c.exe", "decoded")]
                expected[damaged_index] = ("", "path-out-of-bounds")
                self.assertEqual([(row["path"], row["entry_decode_status"]) for row in rows], expected)

    def test_a_cut_value_reports_the_missing_entries(self) -> None:
        value = table_cache(NT61, 64, [("C:\\a.exe", 2, 0), ("C:\\b.exe", 2, 0)])
        rows, profile = decode_shimcache_value_data(value[: 128 + 40])
        self.assertEqual((rows, profile["decode_status"], profile["expected_entry_count"]), ([], "entry-layout-undetermined", 2))
        count_too_high = bytearray(value)
        struct.pack_into("<I", count_too_high, 4, 3)
        rows, profile = decode_shimcache_value_data(bytes(count_too_high))
        self.assertEqual(profile["expected_entry_count"], 3)
        self.assertNotEqual(profile["decode_status"], "decoded")

    def test_an_empty_cache_is_only_a_header(self) -> None:
        for signature in (NT52, NT61):
            rows, profile = decode_shimcache_value_data(table_cache(signature, 64, []).ljust(16, b"\0"))
            self.assertEqual((rows, profile["decode_status"]), ([], "no-entries"))


class WindowsXpTests(unittest.TestCase):
    def test_slots_in_the_order_of_the_header(self) -> None:
        rows, profile = decode_shimcache_value_data(winxp_cache({0: ("\\??\\C:\\old.exe", 29184), 3: ("\\??\\C:\\new.exe", 13824), 5: ("C:\\unlisted.exe", 1)}, [3, 0]))
        self.assertEqual((profile["format"], profile["decode_status"], profile["entry_count"]), ("winxp", "decoded", 2))
        self.assertEqual(
            [(row["cache_order"], row["path"], row["size_bytes"], row["last_mod_date"], row["cache_entry_updated_at"]) for row in rows],
            [(0, "\\??\\C:\\new.exe", 13824, MODIFIED_TEXT, UPDATED_TEXT), (1, "\\??\\C:\\old.exe", 29184, MODIFIED_TEXT, UPDATED_TEXT)],
        )
        self.assertFalse(any("exec_flag" in row for row in rows))

    def test_bad_slot_numbers_are_reported(self) -> None:
        rows, _profile = decode_shimcache_value_data(winxp_cache({0: ("C:\\a.exe", 1), 1: ("C:\\b.exe", 1)}, [0, 96, 0, 1]))
        self.assertEqual([row["path"] for row in rows], ["C:\\a.exe", "", "", "C:\\b.exe"])
        self.assertEqual([row.get("entry_decode_status") for row in rows], [None, "slot-out-of-bounds", "slot-repeated", None])


class RowTests(unittest.TestCase):
    def rows(self, key: str, value: bytes) -> list[dict[str, object]]:
        root = Key("ROOT")
        root.path(f"ControlSet001\\Control\\Session Manager\\{key}").value("AppCompatCache", REG_BINARY, value)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "SYSTEM"
            path.write_bytes(HiveWriter().build(root))
            records = list(build_native_shimcache_records(path))
        self.assertEqual({record.artifact_type for record in records}, {"shimcache-schema-entry"})
        return [record.details for record in records]

    def test_windows_xp_row_names_its_own_key(self) -> None:
        [row] = self.rows("AppCompatibility", winxp_cache({2: ("\\??\\C:\\new.exe", 13824)}, [2]))
        self.assertEqual(row["source_key"], "SYSTEM\\ControlSet001\\Control\\Session Manager\\AppCompatibility")
        self.assertEqual((row["executable_path"], row["raw_preview"]), ("C:\\new.exe", "\\??\\C:\\new.exe"))
        self.assertEqual((row["size_bytes"], row["timestamp"], row["cache_entry_updated_at"]), (13824, MODIFIED_TEXT, UPDATED_TEXT))
        self.assertEqual((row["value_format"], row["exec_flag"]), ("winxp", ""))

    def test_windows_7_row(self) -> None:
        row, share = self.rows("AppCompatCache", table_cache(NT61, 64, [("\\??\\C:\\a.exe", 5, 0), ("\\??\\UNC\\srv\\s\\b.exe", 2, 0)]))
        self.assertEqual((share["executable_path"], share["raw_preview"]), ("\\\\srv\\s\\b.exe", "\\??\\UNC\\srv\\s\\b.exe"))
        self.assertEqual((row["executable_path"], row["exec_flag"], row["value_format"]), ("C:\\a.exe", False, "nt6.1"))
        self.assertEqual((row["cache_decode_status"], row["entry_decode_status"]), ("decoded", "decoded"))


if __name__ == "__main__":
    unittest.main()
