"""Binary values of BAM and UserAssist keys in .reg exports.

A BAM ``UserSettings\\<SID>`` value is named by the program and is REG_BINARY data that begins with the last-run FILETIME
(RegRipper plugins/bam.pl; the SYSTEM hive reader ``decode_bam_dam_schema_native`` reads the same 8 bytes).
FILETIME: [MS-DTYP] §2.3.3.
"""

from __future__ import annotations

import codecs
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.execution.registry_export import (
    collect_execution_reg_exports,
)
from rapidtriage.artifacts.windows.registry import WindowsRegistryProvider

SID_KEY = "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings\\S-1-5-21-1-2-3-1001"
COUNT_KEY = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count"
NEW_YEAR_2024 = (133_485_408_000_000_000).to_bytes(8, "little") + bytes(16)


def binary(raw: bytes) -> str:
    return "hex:" + ",".join(f"{byte:02x}" for byte in raw)


class ExecutionExportTests(unittest.TestCase):
    def test_registry_and_execution_collect_mixed_case_export_names(self) -> None:
        text = f'Windows Registry Editor Version 5.00\r\n\r\n[{SID_KEY}]\r\n"calc.exe"={binary(NEW_YEAR_2024)}\r\n'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            names = ["보관.REG", "실행.Reg", "일반.reg"]
            for name in names + ["복사.reg.bak"]:
                (root / name).write_bytes(text.encode("utf-16"))
            registry = WindowsRegistryProvider().collect(root)
            self.assertCountEqual([Path(row.path).name for row in registry if row.artifact_type == "registry-key"], names)
            self.assertCountEqual([Path(row.path).name for row in collect_execution_reg_exports(root)], names)

    def collect(self, key: str, *values: tuple[str, str]) -> list[dict[str, object]]:
        lines = [f'"{name}"={literal}' for name, literal in values]
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "export.reg").write_text(
                "\r\n".join(["Windows Registry Editor Version 5.00", "", f"[{key}]", *lines, ""]), encoding="utf-16", newline=""
            )
            return [{"artifact_type": row.artifact_type, **row.details} for row in collect_execution_reg_exports(Path(tmp))]

    def bam(self, *literals: str) -> dict[str, object]:
        names = ("notepad.exe", "calc.exe")
        values = [(f"\\\\Device\\\\HarddiskVolume3\\\\Windows\\\\{name}", literal) for name, literal in zip(names, literals)]
        row = self.collect(SID_KEY, ("Version", "dword:00000001"), *values)[0]
        self.assertEqual(row["executable_path"], "\\Device\\HarddiskVolume3\\Windows\\notepad.exe")
        return row

    def test_bam_binary_value_starts_with_the_last_run_time(self) -> None:
        row = self.bam(binary(NEW_YEAR_2024))
        self.assertEqual((row["timestamp"], row["timestamp_source"]), ("2024-01-01T00:00:00+00:00", "bam_value_filetime"))

    def test_each_program_value_is_a_row_as_in_a_hive(self) -> None:
        later = (133_485_408_000_000_000 + 600_000_000).to_bytes(8, "little") + bytes(16)
        app = "Microsoft.WindowsCalculator_8wekyb3d8bbwe"
        rows = self.collect(
            SID_KEY,
            ("Version", "dword:00000001"),
            ("SequenceNumber", "dword:00000009"),
            ("\\\\Device\\\\HarddiskVolume3\\\\a.exe", binary(NEW_YEAR_2024)),
            (app, binary(later)),
            ("\\\\Device\\\\HarddiskVolume3\\\\c.com", binary(bytes(24))),
        )
        self.assertEqual(
            [(row["executable_path"], row["timestamp"], row["user_sid"]) for row in rows],
            [
                ("\\Device\\HarddiskVolume3\\a.exe", "2024-01-01T00:00:00+00:00", "S-1-5-21-1-2-3-1001"),
                (app, "2024-01-01T00:01:00+00:00", "S-1-5-21-1-2-3-1001"),
                ("\\Device\\HarddiskVolume3\\c.com", "", "S-1-5-21-1-2-3-1001"),
            ],
        )
        self.assertEqual(rows[1]["values"], {app: later.hex(), "Version": "1", "SequenceNumber": "9"})
        self.assertEqual(len({row["bam_dam_row_manifest_hash"] for row in rows}), 3)

    def test_key_without_programs_keeps_its_row(self) -> None:
        (row,) = self.collect(SID_KEY, ("Version", "dword:00000001"))
        self.assertEqual((row["executable_path"], row["timestamp"]), ("", ""))

    def test_time_of_another_program_is_not_used(self) -> None:
        for literal in (binary(bytes(24)), binary(NEW_YEAR_2024[:7]), "hex:00,1ff,00"):
            with self.subTest(literal=literal):
                row = self.bam(literal, binary(NEW_YEAR_2024))
                self.assertEqual((row["timestamp"], row["timestamp_source"]), ("", ""))

    def test_string_data_is_unescaped(self) -> None:
        """Microsoft Support, "Reg files": string data doubles backslashes; regedit writes a quote as ``\\"``."""
        key = "HKEY_LOCAL_MACHINE\\AMCACHE\\Root\\InventoryApplicationFile\\a.exe|1"
        [row] = self.collect(key, ("Path", '"C:\\\\Tools\\\\a.exe"'), ("Name", '"the \\"tool\\""'))
        self.assertEqual((row["executable_path"], row["program_name"]), ("C:\\Tools\\a.exe", 'the "tool"'))

    def test_damaged_octets_are_shown_as_written(self) -> None:
        row = self.bam("hex:00,1ff,00")
        self.assertIn("hex:00,1ff,00", row["values"].values())

    def userassist(self, name: str) -> dict[str, object]:
        """The ``userassist-schema-entry`` row of one Count value named ``name`` (plain text)."""
        literal = codecs.encode(name, "rot_13").replace("\\", "\\\\")
        rows = self.collect(COUNT_KEY, (literal, binary(bytes(16))))
        return next(row for row in rows if row["artifact_type"] == "userassist-schema-entry")

    def test_userassist_folder_ids_become_their_documented_paths(self) -> None:
        """Microsoft Learn KNOWNFOLDERID: UserPinned and Programs lie directly below %APPDATA%, which already ends in Roaming."""
        for name, path in (
            ("{9E3995AB-1F9C-4F13-B827-48B24B6C7174}\\TaskBar\\a.lnk", "%AppData%\\Microsoft\\Internet Explorer\\Quick Launch\\User Pinned\\TaskBar\\a.lnk"),
            ("{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}\\a.lnk", "%AppData%\\Microsoft\\Windows\\Start Menu\\Programs\\a.lnk"),
        ):
            with self.subTest(name=name):
                self.assertEqual(self.userassist(name)["display_path"], path)

    def test_userassist_event_name_is_not_part_of_the_program_path(self) -> None:
        """winreg-kb "User Assist": version 3 names are ``UEME_RUNPATH:<path>`` (executed programs)."""
        row = self.userassist("UEME_RUNPATH:C:\\Tools\\a.exe")
        self.assertEqual((row["decoded_name"], row["executable_path"]), ("UEME_RUNPATH:C:\\Tools\\a.exe", "C:\\Tools\\a.exe"))
        rows = self.collect(COUNT_KEY, ("HRZR_EHACNGU:P:\\\\Gbbyf\\\\n.rkr", binary(bytes(16))))
        self.assertEqual({row["executable_path"] for row in rows}, {"C:\\Tools\\a.exe"})

    def test_damaged_userassist_value_keeps_its_row(self) -> None:
        rows = self.collect(COUNT_KEY, ("P:\\\\n.rkr", "hex:00,1ff"), ("P:\\\\o.rkr", binary(bytes(16))))
        self.assertEqual(
            [(row["raw_value_name"], row["timestamp"]) for row in rows if row["artifact_type"] == "userassist-schema-entry"],
            [("P:\\n.rkr", ""), ("P:\\o.rkr", "")],
        )


if __name__ == "__main__":
    unittest.main()
