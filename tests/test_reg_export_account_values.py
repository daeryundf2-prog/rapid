"""Values of a .reg export used for accounts and services, and names of exported alternate data streams.

.reg syntax: Microsoft Learn, "Distributing Registry Changes" (hex(2) = REG_EXPAND_SZ as UTF-16LE octets,
hex(b) = REG_QWORD, dword in hexadecimal). FILETIME: [MS-DTYP] §2.3.3.
CIM datetime: Microsoft Learn, "CIM_DATETIME" (yyyymmddHHMMSS.mmmmmmsUUU, UUU = minutes that the originating time zone
deviates from UTC, "***" = not specified).
"""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts._shared import parse_hex_bytes
from rapidtriage.artifacts.windows.filesystem.ads import parse_ads_export_name
from rapidtriage.artifacts.windows.os_account.provider import (
    collect_registry_export_hints,
)
from rapidtriage.artifacts.windows.os_account.reg_hints import parse_registry_hints
from rapidtriage.artifacts.windows.os_account.values import (
    decode_reg_expand_sz,
    decode_sid_list,
    parse_reg_binary,
    parse_timestamp_value,
)
from rapidtriage.artifacts.windows.registry_depth import decode_export_bytes

UNIX_EPOCH_FILETIME = 116_444_736_000_000_000  # WHY: [MS-DTYP] FILETIME timestamp of 1970-01-01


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

    def test_cim_offset_is_subtracted_in_minutes(self) -> None:
        cases = {
            "20240101090000.000000+540": "2024-01-01T00:00:00+00:00",
            "20231231190000.000000-300": "2024-01-01T00:00:00+00:00",
            "20240101053000.000000+330": "2024-01-01T00:00:00+00:00",
            "20240101090000.000000+***": "",
            "20240101090000.000000": "",
            "00010101000000.000000+060": "",
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(parse_timestamp_value(value), expected)

    def test_shutdown_time_is_a_binary_filetime(self) -> None:
        """SYSTEM\\...\\Control\\Windows\\ShutdownTime: REG_BINARY, one 8-byte FILETIME."""
        ticks = struct.pack("<Q", UNIX_EPOCH_FILETIME + 1_704_067_200 * 10_000_000)
        key = "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Windows]\r\n"
        for literal, expected in (
            ("hex:" + octets(ticks), {"2024-01-01T00:00:00+00:00"}),
            ("hex(3):" + octets(ticks), {"2024-01-01T00:00:00+00:00"}),
            ("hex:" + octets(ticks[:7]), set()),
            ("hex:" + octets(ticks + ticks), set()),
        ):
            with self.subTest(literal=literal):
                self.assertEqual(parse_registry_hints(f'{key}"ShutdownTime"={literal}\r\n')["shutdown_times"], expected)


class ExportEncodingTests(unittest.TestCase):
    """regedit writes UTF-16LE with a BOM (version 5.00) or ANSI text (REGEDIT4)."""

    def test_delete_directives_and_comments_are_not_services_or_devices(self) -> None:
        text = (
            "[-HKLM\\SYSTEM\\ControlSet002\\Services\\Gone]\n"
            '[HKLM\\SYSTEM\\MountedDevices]\n'
            '"\\\\DosDevices\\\\E:"=-\n'
            '; "old"="comment"\n'
            '@="default"\n'
            '"\\\\DosDevices\\\\F:"=hex:01,02,03,04,00,00,10,00,00,00,00,00\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "devices.reg").write_text(text, encoding="utf-16")
            rows = list(collect_registry_export_hints(Path(tmp)))
        self.assertEqual(rows[0].details["service_count"], 0)
        self.assertEqual(rows[0].details["mounted_device_count"], 1)
        self.assertEqual([r.details["drive_letter"] for r in rows[1:]], [r"\DosDevices\F:"])

    def test_mounted_devices_export_counts_the_value_and_not_its_key(self) -> None:
        text = (
            "Windows Registry Editor Version 5.00\r\n\r\n"
            "[HKEY_LOCAL_MACHINE\\SYSTEM\\MountedDevices]\r\n"
            '"\\\\DosDevices\\\\E:"=hex:01,02,03,04,00,00,10,00,00,00,00,00\r\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            for extra in ("", '\r\n[HKEY_LOCAL_MACHINE\\SYSTEM\\Select]\r\n"Current"=dword:00000001\r\n'):
                with self.subTest(extra=extra):
                    Path(tmp, "mounted.reg").write_text(text + extra, encoding="utf-16")
                    summary, device = collect_registry_export_hints(Path(tmp))
                    self.assertEqual(summary.details["mounted_device_count"], 1)
                    self.assertEqual(device.details["drive_letter"], r"\DosDevices\E:")

    def test_single_system_branch_is_collected_for_each_control_set(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for control_set in (r"SYSTEM\CurrentControlSet", r"SYSTEM\ControlSet001", r"SYSTEM\controlset002", r"Offline\ControlSet001"):
                for key, name, field, expected in (
                    (r"Control\ComputerName\ComputerName", "ComputerName", "computer_names", ["Lab"]),
                    (r"Control\TimeZoneInformation", "TimeZoneKeyName", "time_zones", ["Lab"]),
                    (r"Services\Sample", "DisplayName", "service_count", 1),
                ):
                    with self.subTest(control_set=control_set, key=key):
                        text = f'[HKEY_LOCAL_MACHINE\\{control_set}\\{key}]\r\n"{name}"="Lab"\r\n'
                        Path(tmp, "system.REG").write_text(text, encoding="utf-16")
                        rows = list(collect_registry_export_hints(Path(tmp)))
                        self.assertEqual([r.details[field] for r in rows if r.artifact_type == "windows-os-account-summary"], [expected])

    def test_text_without_a_bom_is_not_read_as_utf16(self) -> None:
        text = "REGEDIT4\r\n\r\n[HKEY_LOCAL_MACHINE\\X]\r\n"
        self.assertEqual(len(text) % 2, 0)
        self.assertEqual(decode_export_bytes(text.encode()), text)
        korean = text.replace("X", "한글")
        for encoding in ("cp949", "utf-8", "utf-8-sig", "utf-16"):
            with self.subTest(encoding=encoding):
                self.assertEqual(decode_export_bytes(korean.encode(encoding)), korean)
        self.assertEqual(decode_export_bytes(text.encode("utf-16-le")), text)

    def test_expand_string_octets_of_an_ansi_export(self) -> None:
        path = "%SystemRoot%\\한글.exe"
        for header, encoding in (("REGEDIT4", "cp949"), ("Windows Registry Editor Version 5.00", "utf-16-le")):
            export = (
                f"{header}\r\n\r\n[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Synthetic]\r\n"
                f'"ImagePath"=hex(2):{octets((path + chr(0)).encode(encoding))}\r\n'
            )
            with self.subTest(header=header):
                (service,) = parse_registry_hints(export)["services"].values()
                self.assertEqual(service["image_path"], path)


class DamagedValueTests(unittest.TestCase):
    """An octet is two hexadecimal digits; "1ff" or "zz" is not one."""

    def test_octets_that_are_not_bytes(self) -> None:
        for text in ("43,1ff,00", "43,zz,00", "43,-1,00"):
            with self.subTest(text=text):
                self.assertEqual(parse_hex_bytes(text), b"")
                self.assertEqual(parse_reg_binary("hex:" + text), b"")
                self.assertEqual(decode_reg_expand_sz(text), text)

    def test_one_damaged_value_is_reported_and_the_others_are_decoded(self) -> None:
        windows = "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Windows"
        service = "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Synthetic"
        user = "HKEY_LOCAL_MACHINE\\SAM\\SAM\\Domains\\Account\\Users\\000003E9"
        export = (
            "Windows Registry Editor Version 5.00\r\n\r\n"
            f'[{windows}]\r\n"ShutdownTime"=hex:00,1ff,00,00,00,00,00,00\r\n"LastBootUpTime"="20240101090000.000000+***"\r\n\r\n'
            f'[{service}]\r\n"ImagePath"=hex(2):43,1ff,00\r\n"DisplayName"="hex: 1ff"\r\n\r\n'
            f'[{user}]\r\n"F"=hex:02,00,zz\r\n"V"=hex:00,00,\\\r\n  1ff,00\r\n"UserName"="probe"\r\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "damaged.reg").write_text(export, encoding="utf-16", newline="")
            records = list(collect_registry_export_hints(Path(tmp)))
        summary = next(row.details for row in records if row.artifact_type == "windows-os-account-summary")
        self.assertEqual((summary["shutdown_times"], summary["last_boot_times"]), ([], []))
        self.assertEqual(
            [(row["key"], row["value_name"], row["reason"]) for row in summary["undecoded_values"]],
            [
                (windows, "ShutdownTime", "damaged-hex-octets"),
                (windows, "LastBootUpTime", "cim-datetime-without-valid-utc-offset"),
                (service, "ImagePath", "damaged-hex-octets"),
                (user, "F", "damaged-hex-octets"),
                (user, "V", "hex-octets-cut-off"),
            ],
        )
        account = next(row.details for row in records if row.artifact_type == "windows-account-lifecycle")
        self.assertEqual(account["user_name"], "probe")

    def test_value_that_starts_on_the_next_line_is_whole(self) -> None:
        """The .reg files in the .NET folders of Windows 7 (CFReDS 2015 Data Leakage PC) break the line after ``hex:\\``."""
        hints = parse_registry_hints(
            "REGEDIT4\r\n\r\n[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Windows]\r\n"
            '"ShutdownTime"=hex:\\\r\n  00,80,3e,d5,\\\r\n  de,b1,\\\r\n  9d,01\r\n'
            '"Names"=hex(7):\\\r\n  41,00,\\\r\n  00,00\r\n"Cut"=hex:\\\r\n"Next"=dword:00000001\r\n'
        )
        self.assertEqual([row["value_name"] for row in hints["undecoded_values"]], ["Cut"])
        self.assertEqual(hints["shutdown_times"], {"1970-01-01T00:00:00+00:00"})

    def test_undamaged_export_has_no_report(self) -> None:
        self.assertEqual(parse_registry_hints('[HKEY_LOCAL_MACHINE\\X]\r\n"a"=hex:\r\n"b"=hex(7):00,00\r\n"c"=hex:01,\\\r\n  02\r\n')["undecoded_values"], [])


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
