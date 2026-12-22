"""AppCompatCache entries of Windows 8.0, 8.1, 10 and 11.

Layouts: libyal winreg-kb "Application Compatibility Cache", EricZimmerman/AppCompatCacheParser ``Windows8x.cs`` and
``Windows10.cs``, fox-it/dissect.target ``shimcache.py`` (WIN81_ENTRY_DATA, WIN10_ENTRY_DATA).
"""

from __future__ import annotations

import struct
import unittest

from rapidtriage.artifacts.windows.execution.shimcache import decode_shimcache_value_data

MODIFIED = 133485408000000005
MODIFIED_TEXT = "2024-01-01T00:00:00.0000005+00:00"


def entry(signature: bytes, body: bytes) -> bytes:
    return signature + struct.pack("<II", 0x11223344, len(body)) + body


def text(value: str) -> bytes:
    encoded = value.encode("utf-16-le")
    return struct.pack("<H", len(encoded)) + encoded


def win8_entry(path: str, *, flags: int, modified: int = MODIFIED, package: str = "", signature: bytes = b"10ts", data: bytes = b"") -> bytes:
    """Path, package, insertion flags, shim flags, last modified FILETIME, data size, data."""
    return entry(signature, text(path) + text(package) + struct.pack("<IIQI", flags, 0x01000000, modified, len(data)) + data)


def win10_entry(path: str, *, modified: int = MODIFIED, data: bytes = b"") -> bytes:
    """Path, last modified FILETIME, data size, data."""
    return entry(b"10ts", text(path) + struct.pack("<QI", modified, len(data)) + data)


WIN8_HEADER = struct.pack("<I", 0x80).ljust(0x80, b"\0")
WIN10_HEADERS = {"win10": struct.pack("<I", 0x30).ljust(0x30, b"\0"), "win10-creators-update": struct.pack("<I", 0x34).ljust(0x34, b"\0")}


class Windows8EntryTests(unittest.TestCase):
    def test_last_modified_time_follows_the_two_flag_words(self) -> None:
        for signature, name in ((b"00ts", "win8"), (b"10ts", "win8.1")):
            for package in ("", "Microsoft.App_1.0_x64"):
                with self.subTest(name=name, package=package):
                    first = win8_entry("C:\\a.exe", flags=0x102, signature=signature, package=package, data=b"\x01\x00\x00\x00")
                    second = win8_entry("C:\\b.exe", flags=0x1, signature=signature, package=package)
                    entries, profile = decode_shimcache_value_data(WIN8_HEADER + first + second)
                    self.assertEqual((profile["format"], profile["decode_status"]), (name, "decoded"))
                    self.assertEqual(
                        [(item["path"], item["exec_flag"], item["last_mod_date"]) for item in entries],
                        [("C:\\a.exe", True, MODIFIED_TEXT), ("C:\\b.exe", False, MODIFIED_TEXT)],
                    )


class Windows10EntryTests(unittest.TestCase):
    def test_entry_without_a_file_time_is_kept_in_its_place(self) -> None:
        """AppCompatCacheParser gives every entry a position; a zero FILETIME only means that no time is stored."""
        entries = [win10_entry("C:\\a.exe"), win10_entry("C:\\no-time.exe", modified=0), win10_entry("C:\\c.exe")]
        for name, header in WIN10_HEADERS.items():
            with self.subTest(name=name):
                rows, profile = decode_shimcache_value_data(header + b"".join(entries))
                self.assertEqual((profile["format"], profile["entry_count"]), (name, 3))
                self.assertEqual(
                    [(row["cache_order"], row["path"], row["last_mod_date"]) for row in rows],
                    [(0, "C:\\a.exe", MODIFIED_TEXT), (1, "C:\\no-time.exe", ""), (2, "C:\\c.exe", MODIFIED_TEXT)],
                )


if __name__ == "__main__":
    unittest.main()
