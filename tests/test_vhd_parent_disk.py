"""Disk type and parent of a VHD (Microsoft, Virtual Hard Disk Image Format Specification 1.0)."""

from __future__ import annotations

import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.virtual_disk import (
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
