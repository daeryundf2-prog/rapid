"""Shell Link header flags and StringData ([MS-SHLLINK] §2.1.1 LinkFlags, §2.1.2 FileAttributesFlags, §2.4 StringData)."""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.windows.recent_files import parse_lnk_metadata_from_bytes
from rapidtriage.artifacts.windows.system_extras.startup import shortcut_fields

# WHY: names and order of the specification table, bit 0 first; None is an unused bit.
LINK_FLAGS = (
    "HasLinkTargetIDList", "HasLinkInfo", "HasName", "HasRelativePath", "HasWorkingDir", "HasArguments", "HasIconLocation",
    "IsUnicode", "ForceNoLinkInfo", "HasExpString", "RunInSeparateProcess", None, "HasDarwinID", "RunAsUser", "HasExpIcon",
    "NoPidlAlias", None, "RunWithShimLayer", "ForceNoLinkTrack", "EnableTargetMetadata", "DisableLinkPathTracking",
    "DisableKnownFolderTracking", "DisableKnownFolderAlias", "AllowLinkToLink", "UnaliasOnSave", "PreferEnvironmentPath",
    "KeepLocalIDListForUNCTarget",
)
FILE_ATTRIBUTES = (
    "READONLY", "HIDDEN", "SYSTEM", None, "DIRECTORY", "ARCHIVE", None, "NORMAL", "TEMPORARY", "SPARSE_FILE", "REPARSE_POINT",
    "COMPRESSED", "OFFLINE", "NOT_CONTENT_INDEXED", "ENCRYPTED",
)
STRUCTURE_FLAGS = 0x7F


def link(flags: int, *, attributes: int = 0, strings: bytes = b"") -> dict:
    clsid = bytes.fromhex("0114020000000000c000000000000046")
    header = struct.pack("<I16sII", 0x4C, clsid, flags, attributes).ljust(0x4C, b"\0")
    return parse_lnk_metadata_from_bytes(header + strings + bytes(4))


class LinkFlagTests(unittest.TestCase):
    def test_every_documented_link_flag_has_its_name(self) -> None:
        for bit, name in enumerate(LINK_FLAGS):
            flag = 1 << bit
            if name is None or flag & STRUCTURE_FLAGS:
                continue
            with self.subTest(flag=name):
                self.assertEqual(link(flag)["link_flag_names"], [name])

    def test_every_documented_file_attribute_has_its_name(self) -> None:
        for bit, name in enumerate(FILE_ATTRIBUTES):
            if name:
                with self.subTest(attribute=name):
                    self.assertEqual(link(0x80, attributes=1 << bit)["file_attribute_names"], [name])


class StringDataTests(unittest.TestCase):
    def test_truncated_path_is_a_fragment_not_the_target(self) -> None:
        for flags, encoding in ((0x08, "ascii"), (0x88, "utf-16le")):
            with self.subTest(encoding=encoding):
                path = r"..\Docs\plan.txt"
                header = struct.pack("<I16sI", 0x4C, bytes.fromhex("0114020000000000c000000000000046"), flags).ljust(0x4C, b"\0")
                raw = header + struct.pack("<H", len(path + ".bak")) + path.encode(encoding)
                details = parse_lnk_metadata_from_bytes(raw)
                self.assertEqual(details["relative_path"], path)
                self.assertEqual(details["string_data_truncated_fields"], ["relative_path"])
                self.assertEqual((details["target_path"], details["target_path_source"]), ("", ""))

    def test_undecodable_ansi_byte_does_not_disappear_from_the_target(self) -> None:
        # Pin the reader to cp949 and cp1252, independent of the test host's ANSI code page.
        with patch("rapidtriage.artifacts.windows.recent_files.values.os") as host:
            host.name = "posix"
            row = link(8, strings=b"\x06\0a\x81.txt")
        self.assertEqual(row["relative_path"], "a\ufffd.txt")
        self.assertEqual(row["target_path"], "")
        self.assertEqual(row["string_data_invalid_fields"], ["relative_path"])

    def test_invalid_path_units_do_not_become_a_target(self) -> None:
        for unit in (b"\x00\x00", b"\x00\xd8"):
            raw = "..\\a".encode("utf-16le") + unit + "b.txt".encode("utf-16le")
            with self.subTest(unit=unit):
                details = link(0x88, strings=struct.pack("<H", len(raw) // 2) + raw)
                self.assertTrue(details["relative_path"].endswith("b.txt"))
                self.assertFalse(details["validation_checks"]["has_target_path"])
                self.assertTrue(details["lnk_incomplete"])

    def test_white_space_around_the_arguments_is_kept(self) -> None:
        """Padding hides arguments in the Windows dialog (ZDI-CAN-25373); the stored string is the evidence."""
        arguments = " \t\r\n" * 60 + "/c calc.exe "
        for flags, raw in ((0x20, arguments.encode("ascii")), (0xA0, arguments.encode("utf-16-le"))):
            with self.subTest(unicode=bool(flags & 0x80)):
                details = link(flags, strings=struct.pack("<H", len(arguments)) + raw)
                self.assertEqual(details["command_line_arguments"], arguments)

    def test_startup_item_keeps_arguments_behind_long_padding(self) -> None:
        arguments = " " * 1200 + "/c calc.exe"
        header = struct.pack("<I16sII", 0x4C, bytes.fromhex("0114020000000000c000000000000046"), 0xA0, 0).ljust(0x4C, b"\0")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.lnk"
            path.write_bytes(header + struct.pack("<H", len(arguments)) + arguments.encode("utf-16-le") + bytes(4))
            self.assertEqual(shortcut_fields(path)["command_line_arguments"], arguments)

    def test_a_string_cut_by_the_file_end_is_named(self) -> None:
        path, arguments = "..\\secret\\plan.docx", "/safe"
        strings = b"".join(struct.pack("<H", len(text)) + text.encode("utf-16-le") for text in (path, arguments))
        whole = link(0xA8, strings=strings)
        self.assertEqual((whole["relative_path"], whole["string_data_truncated_fields"]), (path, []))
        header = struct.pack("<I16sII", 0x4C, bytes.fromhex("0114020000000000c000000000000046"), 0xA8, 0).ljust(0x4C, b"\0")
        cut = parse_lnk_metadata_from_bytes(header + strings[:22])
        self.assertEqual((cut["relative_path"], cut["command_line_arguments"]), ("..\\secret\\", ""))
        self.assertEqual(cut["string_data_truncated_fields"], ["relative_path", "command_line_arguments"])


if __name__ == "__main__":
    unittest.main()
