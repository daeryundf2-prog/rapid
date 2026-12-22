"""Named fields of Amcache rows: Root\\File and Root\\Programs (Windows 8 to 10 1511).

Value numbers: EricZimmerman/AmcacheParser ``AmcacheOld.cs``, fox-it/dissect.target ``amcache.py`` (AMCACHE_FILE_KEYS,
AMCACHE_PROGRAM_KEYS), log2timeline/plaso ``winreg_plugins/amcache.py``.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.execution.amcache import build_native_amcache_records
from rapidtriage.artifacts.windows.execution.registry_export import (
    collect_execution_reg_exports,
)
from tests.registry_hive_gen import REG_QWORD
from tests.test_parser_quality_registry import (
    REG_DWORD,
    REG_SZ,
    HiveWriter,
    Key,
    dword,
    sz,
)

SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
PROGRAM_ID = "0006a5b1c2d3e4f5061728394a5b6c7d8e9f00001234"
VOLUME = "{11111111-2222-3333-4444-555555555555}"
NEW_YEAR_2024 = 133_485_408_000_000_000


def rows_of(root: Key) -> list[dict[str, object]]:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "Amcache.hve"
        path.write_bytes(HiveWriter().build(root))
        records = list(build_native_amcache_records(path))
    return [record.details for record in records if record.artifact_type == "amcache-schema-row"]


class LegacyAmcacheTests(unittest.TestCase):
    def test_numbered_file_values_become_named_fields(self) -> None:
        root = Key("ROOT")
        for volume in (VOLUME, VOLUME.replace("1", "9")):
            entry = root.path(f"Root\\File\\{volume}\\20000a1b2")
            entry.value("0", REG_SZ, sz("Tool Suite")).value("1", REG_SZ, sz("Example Corp")).value("5", REG_SZ, sz("1.2.3.4"))
            entry.value("6", REG_DWORD, dword(4096)).value("f", REG_DWORD, dword(1_704_067_200))
            entry.value("11", REG_QWORD, NEW_YEAR_2024.to_bytes(8, "little"))
            entry.value("12", REG_QWORD, (NEW_YEAR_2024 - 10_000_000).to_bytes(8, "little"))
            entry.value("17", REG_QWORD, (NEW_YEAR_2024 + 10_000_000).to_bytes(8, "little"))
            entry.value("15", REG_SZ, sz("C:\\Tools\\a.exe")).value("100", REG_SZ, sz(PROGRAM_ID))
            entry.value("101", REG_SZ, sz("0000" + SHA1))
        first, second = rows_of(root)
        expected = {
            "executable_path": "C:\\Tools\\a.exe",
            "sha1": SHA1,
            "product_name": "Tool Suite",
            "publisher": "Example Corp",
            "version": "1.2.3.4",
            "size_bytes": "4096",
            "program_id": PROGRAM_ID,
            "link_date_raw": "1704067200",
            "link_date": "2024-01-01T00:00:00+00:00",
            "file_modified_at": "2024-01-01T00:00:00+00:00",
            "file_created_at": "2023-12-31T23:59:59+00:00",
            "file_modified_second_at": "2024-01-01T00:00:01+00:00",
        }
        self.assertEqual({name: first[name] for name in expected}, expected)
        self.assertEqual(first["key_name"], f"{VOLUME}\\20000a1b2")
        self.assertNotEqual(first["key_name"], second["key_name"])

    def test_numbered_program_values_become_named_fields(self) -> None:
        """In Root\\Programs "f" is a product code, not a link date."""
        root = Key("ROOT")
        entry = root.path(f"Root\\Programs\\{PROGRAM_ID}")
        entry.value("0", REG_SZ, sz("Example Tool")).value("1", REG_SZ, sz("7.1")).value("2", REG_SZ, sz("Example Corp"))
        entry.value("f", REG_SZ, sz("{22222222-2222-3333-4444-555555555555}"))
        [row] = rows_of(root)
        self.assertEqual(
            [row[name] for name in ("program_name", "version", "publisher", "program_id", "product_name", "link_date")],
            ["Example Tool", "7.1", "Example Corp", PROGRAM_ID, "", ""],
        )


class AmcacheHashScopeTests(unittest.TestCase):
    def test_a_hash_of_the_first_31457280_bytes_says_so(self) -> None:
        """NVISO Labs, "Amcache contains SHA-1 Hash - It Depends!" (2022): RegistryExplorer.exe (larger than 31,457,280
        bytes) is stored as 0f487a4b..., the SHA-1 of its first 31,457,280 bytes; the whole file is E50B8FA6..."""
        stored = "0f487a4beec16dba123cbc860638223abb51d432"
        for size, partial in ((31_457_280, False), (31_457_281, True)):
            with self.subTest(size=size):
                root = Key("ROOT")
                entry = root.path("Root\\InventoryApplicationFile\\registryexplorer|1234567890abcdef")
                entry.value("FileId", REG_SZ, sz("0000" + stored)).value("Size", REG_QWORD, size.to_bytes(8, "little"))
                [row] = rows_of(root)
                self.assertEqual((row["sha1"], row["size_bytes"], "31,457,280" in row["sha1_note"]), (stored, str(size), partial))


class AmcacheExportTests(unittest.TestCase):
    def test_exported_inventory_entry_keeps_path_and_hash(self) -> None:
        """AmcacheParser ``AmcacheNew.cs``: LowerCaseLongPath is the file, ProgramId its program, FileId ``0000`` + SHA-1."""
        key = "HKEY_LOCAL_MACHINE\\AMCACHE\\Root\\InventoryApplicationFile\\a.exe|1234567890abcdef"
        lines = [
            "Windows Registry Editor Version 5.00",
            "",
            f"[{key}]",
            f'"ProgramId"="{PROGRAM_ID}"',
            f'"FileId"="0000{SHA1}"',
            '"LowerCaseLongPath"="c:\\\\tools\\\\a.exe"',
            '"Name"="a.exe"',
            "",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "export.reg").write_text("\r\n".join(lines), encoding="utf-16", newline="")
            [row] = [record.details for record in collect_execution_reg_exports(Path(tmp))]
        self.assertEqual(
            (row["executable_path"], row["sha1"], row["program_name"]), ("c:\\tools\\a.exe", SHA1, "a.exe")
        )


if __name__ == "__main__":
    unittest.main()
