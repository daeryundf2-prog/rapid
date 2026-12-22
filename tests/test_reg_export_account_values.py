"""Values of a .reg export used for accounts and services, and names of exported alternate data streams.

.reg syntax: Microsoft Learn, "Distributing Registry Changes" (hex(2) = REG_EXPAND_SZ as UTF-16LE octets,
hex(b) = REG_QWORD, dword in hexadecimal). FILETIME: [MS-DTYP] §2.3.3.
"""

from __future__ import annotations

import struct
import unittest

from rapidtriage.artifacts.windows.filesystem.ads import parse_ads_export_name
from rapidtriage.artifacts.windows.os_account.reg_hints import parse_registry_hints
from rapidtriage.artifacts.windows.os_account.values import (
    decode_reg_expand_sz,
    decode_sid_list,
    parse_reg_binary,
    parse_timestamp_value,
)

UNIX_EPOCH_FILETIME = 116_444_736_000_000_000  # WHY: [MS-DTYP] / Win32 documentation constant for 1970-01-01


def octets(raw: bytes, width: int = 0) -> str:
    """Comma-separated octets, wrapped with "\\" after ``width`` octets as regedit does."""
    items = [f"{byte:02x}" for byte in raw]
    if not width:
        return ",".join(items)
    return ",\\\r\n  ".join(",".join(items[index : index + width]) for index in range(0, len(items), width))


class TimestampTests(unittest.TestCase):
    def test_each_exported_form_of_one_moment(self) -> None:
        """2024-01-01T00:00:00Z is Unix time 1704067200."""
        seconds = 1_704_067_200
        ticks = UNIX_EPOCH_FILETIME + seconds * 10_000_000
        forms = {
            "qword": "hex(b):" + octets(struct.pack("<Q", ticks)),
            "decimal filetime": str(ticks),
            "hex filetime": hex(ticks),
            "dword": f"dword:{seconds:08x}",
            "decimal unix": f'"{seconds}"',
            "iso": "2024-01-01T00:00:00Z",
            "cim datetime": "20240101000000.000000+000",
        }
        for name, value in forms.items():
            with self.subTest(form=name):
                self.assertEqual(parse_timestamp_value(value), "2024-01-01T00:00:00+00:00")

    def test_values_without_a_time(self) -> None:
        for value in ("", '""', "hex(b):" + octets(b"\x00" * 8), "hex(b):00,01", "dword:00000001", "0", "never", "20241301000000.000000+000"):
            with self.subTest(value=value):
                self.assertEqual(parse_timestamp_value(value), "")


class ExpandStringTests(unittest.TestCase):
    def test_utf16_octets_become_text(self) -> None:
        text = "%SystemRoot%\\한글 폴더\\svc.exe -k"
        self.assertEqual(decode_reg_expand_sz(octets((text + "\x00").encode("utf-16-le"))), text)

    def test_value_cut_inside_a_character_keeps_the_text_before_it(self) -> None:
        self.assertEqual(decode_reg_expand_sz(octets("C:\\a".encode("utf-16-le")[:-1])), "C:\\")

    def test_text_that_is_not_octets_is_kept_as_written(self) -> None:
        self.assertEqual(decode_reg_expand_sz("25,00,zz,00"), "25,00,zz,00")

    def test_wrapped_image_path_of_a_service(self) -> None:
        path = "%SystemRoot%\\System32\\svchost.exe -k netsvcs -p"
        export = (
            "Windows Registry Editor Version 5.00\r\n\r\n"
            "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Synthetic]\r\n"
            f'"ImagePath"=hex(2):{octets((path + chr(0)).encode("utf-16-le"), 24)}\r\n'
            '"Start"=dword:00000002\r\n'
        )
        (service,) = parse_registry_hints(export)["services"].values()
        self.assertEqual((service["service_name"], service["image_path"], service["start_type"]), ("Synthetic", path, "2"))


class BinaryTests(unittest.TestCase):
    def test_wrapped_octets(self) -> None:
        raw = bytes(range(60))
        self.assertEqual(parse_reg_binary("hex:" + octets(raw, 25)), raw)
        self.assertEqual(parse_reg_binary("hex(3):" + octets(raw)), raw)

    def test_sid_list_stops_at_the_truncated_sid(self) -> None:
        """[MS-DTYP] §2.4.2.2: revision, count, 6-byte big-endian authority, little-endian sub-authorities."""
        administrators = bytes.fromhex("01020000000000052000000020020000")
        system = bytes.fromhex("010100000000000512000000")
        self.assertEqual(decode_sid_list(administrators + system, 2), ["S-1-5-32-544", "S-1-5-18"])
        self.assertEqual(decode_sid_list(system + administrators, 2), ["S-1-5-18", "S-1-5-32-544"])
        self.assertEqual(decode_sid_list(administrators + system[:-1], 2), ["S-1-5-32-544"])
        self.assertEqual(decode_sid_list(administrators + system, 1), ["S-1-5-32-544"])


class StreamNameTests(unittest.TestCase):
    """[MS-FSCC] §2.1.5: "filename:streamname:streamtype"; an empty stream name is the file's own data."""

    def test_named_streams(self) -> None:
        cases = {
            "report.docx:payload.exe:$DATA": ("report.docx", "payload.exe", "$DATA"),
            "report.docx:payload.exe:$data": ("report.docx", "payload.exe", "$DATA"),
            "setup.exe:Zone.Identifier": ("setup.exe", "Zone.Identifier", "named-stream-export"),
            "setup.exe.Zone.Identifier": ("setup.exe", "Zone.Identifier", "sidecar-export"),
            "보고서.hwp.zone.identifier": ("보고서.hwp", "Zone.Identifier", "sidecar-export"),
        }
        for name, expected in cases.items():
            with self.subTest(name=name):
                parsed = parse_ads_export_name(name)
                self.assertEqual((parsed["host_name"], parsed["stream_name"], parsed["stream_type"]), expected)

    def test_names_without_an_alternate_stream(self) -> None:
        for name in ("report.docx", "report.docx::$DATA", "report.docx:", ":stream", ".Zone.Identifier", "a:$DATA", "Zone.Identifier"):
            with self.subTest(name=name):
                self.assertIsNone(parse_ads_export_name(name))


if __name__ == "__main__":
    unittest.main()
