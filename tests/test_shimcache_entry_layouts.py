"""AppCompatCache entries of Windows 8.0, 8.1, 10 and 11.

Layouts: libyal winreg-kb "Application Compatibility Cache", EricZimmerman/AppCompatCacheParser ``Windows8x.cs`` and
``Windows10.cs``, fox-it/dissect.target ``shimcache.py`` (WIN81_ENTRY_DATA, WIN10_ENTRY_DATA).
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

    def test_header_size_names_the_layout_when_a_later_entry_starts_at_0x80(self) -> None:
        """winreg-kb: the first DWORD is the header size (0x30, 0x34 Windows 10, 0x80 Windows 8); an entry at 0x80 says nothing."""
        for name, header in WIN10_HEADERS.items():
            with self.subTest(name=name):
                first = "C:\\".ljust((0x80 - len(header) - len(win10_entry(""))) // 2, "a")
                value = header + win10_entry(first) + win10_entry("C:\\b.exe")
                self.assertEqual(value[0x80:0x84], b"10ts")
                rows, profile = decode_shimcache_value_data(value)
                self.assertEqual((profile["format"], profile["decode_status"]), (name, "decoded"))
                self.assertEqual([(row["path"], row["last_mod_date"]) for row in rows], [(first, MODIFIED_TEXT), ("C:\\b.exe", MODIFIED_TEXT)])

    def test_executed_flag_is_data_tag_0x100(self) -> None:
        """AppCompatCacheParser 2026.10 ``Windows10.cs`` DataTags: aligned (tag, size, value) records, 0x100 anywhere means executed."""
        machine, executed, other = (struct.pack("<II", tag, size) + value for tag, size, value in (
            (0x800, 2, b"\x64\x86\0\0"), (0x100, 4, b"\1\0\0\0"), (0x20, 4, b"\1\0\0\0")))
        for data, expected in (
            (machine + executed + other, True),
            (machine + other, False),
            (b"", False),
            (machine + struct.pack("<II", 0x20, 400), None),
        ):
            with self.subTest(data=data.hex()):
                [row], _profile = decode_shimcache_value_data(WIN10_HEADERS["win10"] + win10_entry("C:\\a.exe", data=data))
                self.assertEqual(row.get("exec_flag"), expected)
                self.assertEqual(row.get("exec_flag_source"), None if expected is None else "entry-data-tag-0x100")


class DamagedEntryTests(unittest.TestCase):
    """AppCompatCacheParser reports a path size past the entry and an entry past the value; neither is a path."""

    def rows(self, value: bytes) -> list[dict[str, object]]:
        root = Key("ROOT")
        root.path("ControlSet001\\Control\\Session Manager\\AppCompatCache").value("AppCompatCache", REG_BINARY, value)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "SYSTEM"
            path.write_bytes(HiveWriter().build(root))
            records = list(build_native_shimcache_records(path))
        return [record.details for record in records if record.artifact_type == "shimcache-schema-entry"]

    def test_path_size_past_the_entry_is_reported_and_the_next_entry_read(self) -> None:
        damaged = bytearray(win10_entry("C:\\b.exe"))
        struct.pack_into("<H", damaged, 12, 0x7FFE)
        rows = self.rows(WIN10_HEADERS["win10"] + win10_entry("C:\\a.exe") + bytes(damaged) + win10_entry("C:\\c.exe"))
        self.assertEqual(
            [(row["cache_order"], row["executable_path"], row["timestamp"], row["entry_decode_status"]) for row in rows],
            [
                (0, "C:\\a.exe", MODIFIED_TEXT, "decoded"),
                (1, "", "", "path-length-out-of-bounds"),
                (2, "C:\\c.exe", MODIFIED_TEXT, "decoded"),
            ],
        )

    def test_a_damaged_header_size_keeps_the_entries_and_is_named(self) -> None:
        """winreg-kb: the first DWORD is the header size; the "00ts" and "10ts" entries behind it are whole without it."""
        win8, win10 = (win8_entry, {"flags": 0x2}), (win10_entry, {})
        cases = [("win8", WIN8_HEADER, win8_entry, {"flags": 0x2, "signature": b"00ts"}), ("win8.1", WIN8_HEADER, *win8)]
        cases += [(name, header, *win10) for name, header in WIN10_HEADERS.items()]
        for name, header, build, options in cases:
            # WHY: format: the second Windows 10 entry starts at 0x80, where the first of Windows 8.1 is.
            first = "C:\\a.exe" if header is WIN8_HEADER else "C:\\".ljust((0x80 - len(header) - len(win10_entry(""))) // 2, "a")
            body = build(first, **options) + build("C:\\b.exe", **options)
            sizes = [0, 0xFFFFFFFF, *([0x30] if name == "win10-creators-update" else [])]
            for size in sizes:
                with self.subTest(name=name, size=hex(size)):
                    rows = self.rows(struct.pack("<I", size) + header[4:] + body)
                    self.assertEqual(
                        [(row["value_format"], row["cache_order"], row["executable_path"], row["timestamp"]) for row in rows],
                        [(name, 0, first, MODIFIED_TEXT), (name, 1, "C:\\b.exe", MODIFIED_TEXT)],
                    )
                    self.assertEqual({row["cache_header_status"] for row in rows}, {"header-size-damaged"})
                    self.assertTrue(all("shimcache-header-damaged" in row["risk_flags"] and hex(size) in row["cache_header_note_ko"] for row in rows))
            for row in self.rows(header + body):
                self.assertFalse({"cache_header_status", "cache_header_note_ko"} & set(row))
                self.assertNotIn("shimcache-header-damaged", row["risk_flags"])

    def test_a_whole_windows_10_header_is_never_read_as_windows_8_1(self) -> None:
        """Its first entry is damaged, and the "10ts" at 0x80 is the second one."""
        for name, header in WIN10_HEADERS.items():
            with self.subTest(name=name):
                value = header + (b"\xff" * (0x80 - len(header))) + win10_entry("C:\\b.exe")
                rows, profile = decode_shimcache_value_data(value)
                self.assertEqual((rows, profile["format"], profile["decode_status"]), ([], "unknown", "unrecognized-magic"))

    def test_packaged_app_fields_are_not_a_path(self) -> None:
        """First packaged entry of ``Win10.bin`` (AppCompatCacheParser): package fields, no file time."""
        stored = "0000000b\t0006000200000000\t000a000000000000\t8664\twindows.immersivecontrolpanel\tcw5n1h2txyewy\tneutral"
        [row] = self.rows(WIN10_HEADERS["win10"] + win10_entry(stored, modified=0))
        self.assertEqual((row["executable_path"], row["raw_preview"]), ("", stored))
        self.assertEqual(row["packaged_app"], "windows.immersivecontrolpanel_cw5n1h2txyewy")

    def test_a_cache_cut_at_a_damaged_entry_says_where(self) -> None:
        first = win10_entry("C:\\a.exe")
        [row] = self.rows(WIN10_HEADERS["win10"] + first + b"\0" * 12 + win10_entry("C:\\c.exe"))
        self.assertEqual((row["cache_decode_status"], row["cache_stopped_at_offset"]), ("entry-magic-mismatch", 0x30 + len(first)))
        [row] = self.rows(WIN10_HEADERS["win10"] + first)
        self.assertEqual((row["cache_decode_status"], row["cache_stopped_at_offset"]), ("decoded", ""))

    def test_the_zero_filled_end_of_the_value_is_not_damage(self) -> None:
        """``Win80.bin`` and ``Win10.bin`` of AppCompatCacheParser end with 6,886 and 11,350 zero bytes."""
        for value in (WIN8_HEADER + win8_entry("C:\\a.exe", flags=2), WIN10_HEADERS["win10"] + win10_entry("C:\\a.exe")):
            [row] = self.rows(value + bytes(4096))
            self.assertEqual((row["cache_decode_status"], row["cache_stopped_at_offset"]), ("decoded", ""))

    def test_fewer_entries_than_the_windows_10_header_counts(self) -> None:
        for name, count_offset in (("win10", 0x24), ("win10-creators-update", 0x28)):
            with self.subTest(name=name):
                header = bytearray(WIN10_HEADERS[name])
                struct.pack_into("<I", header, count_offset, 2)
                body = win10_entry("C:\\a.exe")
                [row] = self.rows(bytes(header) + body + bytes(64))
                self.assertEqual((row["cache_decode_status"], row["cache_stopped_at_offset"]), ("fewer-entries-than-header", len(header) + len(body)))
                self.assertEqual({row["cache_decode_status"] for row in self.rows(bytes(header) + body * 2)}, {"decoded"})


if __name__ == "__main__":
    unittest.main()
