"""Shell Link header flags and StringData ([MS-SHLLINK] §2.1.1 LinkFlags, §2.1.2 FileAttributesFlags, §2.4 StringData)."""

from __future__ import annotations

import struct
import unittest

from rapidtriage.artifacts.windows.recent_files import parse_lnk_metadata_from_bytes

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
    def test_white_space_around_the_arguments_is_kept(self) -> None:
        """Padding hides arguments in the Windows dialog (ZDI-CAN-25373); the stored string is the evidence."""
        arguments = " \t\r\n" * 60 + "/c calc.exe "
        for flags, raw in ((0x20, arguments.encode("ascii")), (0xA0, arguments.encode("utf-16-le"))):
            with self.subTest(unicode=bool(flags & 0x80)):
                details = link(flags, strings=struct.pack("<H", len(arguments)) + raw)
                self.assertEqual(details["command_line_arguments"], arguments)


if __name__ == "__main__":
    unittest.main()
