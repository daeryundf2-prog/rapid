"""Disk type and parent of a VHD (Microsoft, Virtual Hard Disk Image Format Specification 1.0)."""

from __future__ import annotations

import struct
import subprocess
import tempfile
import unittest
import uuid
from pathlib import Path

from rapidtriage.core.virtual_disk import (
    VirtualDiskExtractionError,
    build_virtual_disk_chain_profile,
    extract_virtual_disk_to_directory,
)


def vhd(kind: int, parent: str = "") -> bytes:
    """Footer (big-endian, "Hard Disk Footer Format") and, except for a fixed disk, its copy and the dynamic header."""
    fixed = kind == 2
    footer = struct.pack(">8sIIQI4sI4sQQHBBI", b"conectix", 2, 0x10000, 0xFFFFFFFFFFFFFFFF if fixed else 512, 0, b"win ", 0xA0000,
                         b"Wi2k", 1 << 20, 1 << 20, 30, 4, 17, kind)
    footer = (footer + struct.pack(">I", ~sum(footer) & 0xFFFFFFFF) + bytes(16)).ljust(512, b"\0")
    if fixed:
        return bytes(1 << 20) + footer
    header = struct.pack(">8sQQIIII16sII", b"cxsparse", 0xFFFFFFFFFFFFFFFF, 1536, 0x10000, 1, 2 << 20, 0, bytes(16), 0, 0)
    header += parent.encode("utf-16-be").ljust(512, b"\0")
    return footer + header.ljust(1024, b"\0") + b"\xff" * 512 + footer


def vhdx(flags: int, parent: dict[str, str] | None = None, *, damaged_table: bool = False) -> bytes:
    """A VHDX as [MS-VHDX] lays it out: region tables at 192 and 256 KiB (2.2.3), metadata region (2.6) at 2 MiB."""

    def guid(text: str) -> bytes:
        return uuid.UUID(text).bytes_le

    items = [(guid("caa16737-fa36-4d43-b3b6-33f0aa44e76b"), struct.pack("<II", 32 << 20, flags))]
    if parent is not None:
        strings, entries = b"", b""
        start = 20 + 12 * len(parent)
        for key, value in parent.items():
            texts = key.encode("utf-16-le"), value.encode("utf-16-le")
            at = start + len(strings)
            entries += struct.pack("<IIHH", at, at + len(texts[0]), len(texts[0]), len(texts[1]))
            strings += texts[0] + texts[1]
        header = guid("b04aefb7-d19e-4a81-b789-25b8e9445913") + struct.pack("<HH", 0, len(parent))
        items.append((guid("a8d35f2d-b30b-454d-abf7-d3d84834ab0c"), header + entries + strings))
    rows, data = b"", b""
    for name, item in items:
        rows += name + struct.pack("<IIII", 0x10000 + len(data), len(item), 4, 0)
        data += item
    metadata = (struct.pack("<8sHH20x", b"metadata", 0, len(items)) + rows).ljust(0x10000, b"\0") + data
    region = struct.pack("<4sIII", b"regi", 0, 2, 0)
    region += guid("2dc27766-f623-4200-9d64-115e9bfd4a08") + struct.pack("<QII", 3 << 20, 1 << 20, 1)
    region += guid("8b7ca206-4790-4b9a-b8fe-575f050f886e") + struct.pack("<QII", 2 << 20, 1 << 20, 1)
    region = region.ljust(0x10000, b"\0")
    image = b"vhdxfile".ljust(0x30000, b"\0") + (bytes(0x10000) if damaged_table else region) + region
    return image.ljust(2 << 20, b"\0") + metadata


class VhdParentTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.disk = Path(temp.name) / "server.vhd"

    def profile(self, data: bytes) -> dict[str, object]:
        self.disk.write_bytes(data)
        return build_virtual_disk_chain_profile(self.disk)

    def test_differencing_disk_is_named_with_its_parent(self) -> None:
        for data in (vhd(4, "\uae30\ubcf8.vhd"), b"\0" * 512 + vhd(4, "\uae30\ubcf8.vhd")[512:]):
            profile = self.profile(data)
            self.assertEqual((profile["vhd_disk_type"], profile["vhd_parent_name"]), ("differencing", "\uae30\ubcf8.vhd"))
            self.assertTrue(profile["suspected_snapshot_or_differencing_member"])
            self.assertEqual(profile["chain_validation_status"], "review-required")
            self.assertIn("\uae30\ubcf8.vhd", " ".join(profile["warnings"]))

    def test_disks_without_a_parent(self) -> None:
        for kind, name in ((2, "fixed"), (3, "dynamic")):
            with self.subTest(name):
                profile = self.profile(vhd(kind))
                self.assertEqual((profile["vhd_disk_type"], profile["vhd_parent_name"]), (name, ""))
                self.assertFalse(profile["suspected_snapshot_or_differencing_member"])
                self.assertEqual(profile["chain_validation_status"], "not-detected")
        self.assertEqual(self.profile(b"no footer")["vhd_disk_type"], "unknown")

    def test_vhdx_parent(self) -> None:
        self.disk = self.disk.with_suffix(".vhdx")
        paths = {
            "parent_linkage": "{83ed0ec1-24c8-49a6-a959-5e4bd1288016}",
            "relative_path": ".\\\uae30\ubcf8.vhdx",
            "absolute_win32_path": "\\\\?\\D:\\vm\\\uae30\ubcf8.vhdx",
        }
        for damaged in (False, True):
            profile = self.profile(vhdx(2, paths, damaged_table=damaged))
            self.assertEqual((profile["vhd_disk_type"], profile["vhd_parent_name"]), ("differencing", paths["absolute_win32_path"]))
            self.assertTrue(profile["suspected_snapshot_or_differencing_member"])
            self.assertIn("This VHDX is a differencing disk", profile["warnings"][0])
        self.assertEqual(self.profile(vhdx(2, {"relative_path": "base.vhdx"}))["vhd_parent_name"], "base.vhdx")
        for flags, name in ((0, "dynamic"), (1, "fixed")):
            with self.subTest(name):
                profile = self.profile(vhdx(flags))
                self.assertEqual((profile["vhd_disk_type"], profile["vhd_parent_name"]), (name, ""))
                self.assertFalse(profile["suspected_snapshot_or_differencing_member"])
        for data in (b"vhdxfile", vhdx(0)[: (2 << 20) + 40], b"no header"):
            self.assertEqual(self.profile(data)["vhd_disk_type"], "unknown")

    def test_truncated_vhdx_metadata_does_not_invent_a_disk_type_or_a_parent_path(self) -> None:
        self.disk = self.disk.with_suffix(".vhdx")
        image = vhdx(2, {"relative_path": "base.vhdx"})
        metadata = 2 << 20
        for length in (4, 7):
            with self.subTest(length=length):
                cut = image[:metadata + 0x10000 + length]
                self.assertEqual(self.profile(cut)["vhd_disk_type"], "unknown")
                short = bytearray(image)
                struct.pack_into("<I", short, metadata + 32 + 20, length)
                self.assertEqual(self.profile(short)["vhd_disk_type"], "unknown")
        profile = self.profile(image[:-4])
        self.assertEqual((profile["vhd_disk_type"], profile["vhd_parent_name"]), ("differencing", ""))

    def test_a_refused_differencing_vhdx_names_its_parent(self) -> None:
        """qemu block/vhdx.c refuses a VHDX with a parent ("not supported")."""
        self.disk = self.disk.with_suffix(".vhdx")
        self.disk.write_bytes(vhdx(2, {"relative_path": "base.vhdx"}))

        def runner(command):
            return subprocess.CompletedProcess(command, int(command[:2] == ["qemu-img", "convert"]), "", "Operation not supported")

        with self.assertRaisesRegex(VirtualDiskExtractionError, "base.vhdx"):
            extract_virtual_disk_to_directory(self.disk, self.disk.parent / "stage", runner=runner, tool_resolver=lambda name: name)

    def test_recovery_from_a_differencing_disk_carries_the_warning(self) -> None:
        self.disk.write_bytes(vhd(4, "base.vhd"))

        def runner(command):
            if command[:2] == ["qemu-img", "convert"]:
                Path(command[-1]).write_bytes(bytes(1024))
            if command[0] == "tsk_recover":
                (Path(command[-1]) / "a.txt").write_text("x", encoding="utf-8")
            return subprocess.CompletedProcess(command, 0, "{}", "")

        result = extract_virtual_disk_to_directory(
            self.disk, self.disk.parent / "stage", runner=runner, tool_resolver=lambda name: f"/usr/bin/{name}"
        )
        self.assertTrue([warning for warning in result.warnings if "base.vhd" in warning])


if __name__ == "__main__":
    unittest.main()
