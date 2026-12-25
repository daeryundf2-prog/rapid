"""What rows of execution artifacts say about the limits of their reading and the meaning of their values."""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows.execution import amcache, string_scan
from rapidtriage.artifacts.windows.execution.amcache import build_native_amcache_records
from rapidtriage.artifacts.windows.execution.bam_dam import (
    build_native_bam_dam_records,
)
from rapidtriage.artifacts.windows.execution.registry_export import (
    collect_execution_reg_exports,
)
from rapidtriage.artifacts.windows.execution.shimcache import (
    build_native_shimcache_records,
)
from tests.test_parser_quality_registry import REG_BINARY, REG_SZ, HiveWriter, Key, sz
from tests.test_shimcache_entry_layouts import WIN10_HEADERS, win10_entry
from tests.test_srum_usage_rows import (
    NETWORK_USAGE,
    USAGE_COLUMNS,
    collect,
    usage_row,
)

SID = "S-1-5-21-1-2-3-1001"
PROGRAM_PATHS = b"".join(b"C:\\Windows\\tool%02d.exe\0" % number for number in range(40))


def rows_of(build, name: str, content: bytes) -> dict[str, list[dict[str, object]]]:
    """Row details by artifact type of a hive file with ``content``."""
    found: dict[str, list[dict[str, object]]] = {}
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / name
        path.write_bytes(content)
        for record in build(path):
            found.setdefault(record.artifact_type, []).append(record.details)
    return found


class UndecodableHiveTests(unittest.TestCase):
    def assert_neighbourhood(self, row: dict[str, object], strings: int) -> None:
        self.assertEqual(len(row["nearby_offsets"]), 25)
        self.assertEqual((row["nearby_string_count"], row["cluster_window_bytes"]), (strings, 4096))

    def test_a_shimcache_string_row_says_where_its_neighbours_lie_and_how_many_there_are(self) -> None:
        rows = rows_of(build_native_shimcache_records, "SYSTEM", PROGRAM_PATHS)["shimcache-string-candidate"]
        self.assertEqual(rows[0]["nearby_offsets"][:2], [0, len(b"C:\\Windows\\tool00.exe\0")])
        self.assert_neighbourhood(rows[0], 40)

    def test_a_bam_string_row_says_how_many_neighbours_its_cut_list_has(self) -> None:
        rows = rows_of(build_native_bam_dam_records, "SYSTEM", SID.encode() + b"\0" + PROGRAM_PATHS)["bam-string-candidate"]
        self.assert_neighbourhood(rows[0], 41)

    def test_the_amcache_hive_row_says_how_much_of_the_hive_was_searched(self) -> None:
        cap = 1024 * 1024
        content = b"C:\\Windows\\before.exe\0".ljust(cap, b"\0") + b"C:\\Windows\\behind.exe\0"
        with mock.patch.object(amcache, "MAX_HIVE_STRING_SCAN_BYTES", cap), mock.patch.object(string_scan, "MAX_HIVE_STRING_SCAN_BYTES", cap):
            (hive,) = rows_of(build_native_amcache_records, "Amcache.hve", content)["amcache-hive"]
        self.assertEqual(hive["path_candidates"], ["C:\\Windows\\before.exe"])
        self.assertEqual(hive["legal_limitations"], ["The string scan reads at most the first 1 MiB of the hive."])


class DecodedRowTests(unittest.TestCase):
    def test_a_bam_time_is_not_stated_as_an_execution_without_a_caveat(self) -> None:
        root = Key("ROOT")
        settings = root.path(f"ControlSet001\\Services\\bam\\State\\UserSettings\\{SID}")
        settings.value("\\Device\\HarddiskVolume3\\a.exe", REG_BINARY, struct.pack("<Q", 133_485_408_000_000_000) + bytes(16))
        (row,) = rows_of(build_native_bam_dam_records, "SYSTEM", HiveWriter().build(root))["bam-schema-entry"]
        self.assertEqual((row["timestamp_label"], row["timestamp"][:10]), ("last_execution", "2024-01-01"))
        self.assertIn("activity window", row["execution_caveat"])

    def test_a_shimcache_entry_says_that_its_order_needs_confirmation(self) -> None:
        root = Key("ROOT")
        key = root.path("ControlSet001\\Control\\Session Manager\\AppCompatCache")
        key.value("AppCompatCache", REG_BINARY, WIN10_HEADERS["win10"] + win10_entry("C:\\a.exe"))
        (row,) = rows_of(build_native_shimcache_records, "SYSTEM", HiveWriter().build(root))["shimcache-schema-entry"]
        self.assertEqual((row["executable_path"], row["cache_order"]), ("C:\\a.exe", 0))
        self.assertIn("confirm the order of the entries", row["execution_caveat"])

    def test_an_amcache_entry_says_that_the_meaning_of_its_fields_needs_confirmation(self) -> None:
        root = Key("ROOT")
        root.path("Root\\InventoryApplicationFile\\a.exe|1").value("LowerCaseLongPath", REG_SZ, sz("c:\\a.exe"))
        (row,) = rows_of(build_native_amcache_records, "Amcache.hve", HiveWriter().build(root))["amcache-schema-row"]
        self.assertEqual(row["executable_path"], "c:\\a.exe")
        self.assertIn("confirm the meaning of the fields", row["execution_caveat"])

    def test_a_srum_row_says_that_the_meaning_of_its_table_needs_confirmation(self) -> None:
        _inventory, (row,) = collect([(NETWORK_USAGE, USAGE_COLUMNS, [usage_row(1, 45292.75, 7, 9)])])
        self.assertEqual(row["table_name"], NETWORK_USAGE)
        self.assertIn("What a table records is taken from its GUID", row["execution_caveat"])

    def test_an_exported_userassist_key_has_the_caveat_of_a_decoded_value(self) -> None:
        key = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count"
        text = f'Windows Registry Editor Version 5.00\r\n\r\n[{key}]\r\n"P:\\\\n.rkr"=hex:{",".join(["00"] * 16)}\r\n'
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "export.reg").write_text(text, encoding="utf-16", newline="")
            caveats = {record.artifact_type: record.details["execution_caveat"] for record in collect_execution_reg_exports(Path(tmp))}
        self.assertEqual(set(caveats), {"userassist-entry", "userassist-schema-entry"})
        self.assertIn("not other ways a program starts", caveats["userassist-entry"])
        self.assertEqual(caveats["userassist-entry"], caveats["userassist-schema-entry"])


if __name__ == "__main__":
    unittest.main()
