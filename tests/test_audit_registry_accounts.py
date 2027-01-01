"""Registry, SAM account, ShellBags and Windows system rows against their format specifications.

regf: M. Suhanov, "Windows registry file format specification" (github.com/msuhanov/regf). SAM: [MS-SAMR] and the
structures of dissect.target ``plugins/os/windows/sam.py``. Each test cites the source of its expected value.
"""

from __future__ import annotations

import struct
import tempfile
import unittest
import weakref
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.windows.os_account.native_sam import decode_sam_group_c
from rapidtriage.artifacts.windows.registry import (
    NativeRegistryHive,
    WindowsRegistryProvider,
    collect_reg_export,
    collect_registry_hive,
    iter_registry_free_cell_candidates,
)
from tests.registry_engine_diff import open_engine, rust_module
from tests.test_parser_quality_registry import (
    REG_BINARY,
    REG_DWORD,
    REG_QWORD,
    REG_SZ,
    HiveWriter,
    Key,
    dword,
    sz,
    write_hive,
)

UNIX_EPOCH_FILETIME = 116_444_736_000_000_000


def engines() -> list[str]:
    return ["python", *(["rust"] if rust_module() is not None else [])]


def octets(raw: bytes) -> str:
    """Octets of a ``hex:`` value, wrapped with "\\" after every 25 as regedit does at 80 columns."""
    items = [f"{byte:02x}" for byte in raw]
    return ",\\\r\n  ".join(",".join(items[index : index + 25]) for index in range(0, len(items), 25))


class CollectorTestCase(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def hive_rows(self, relative: str, blob: bytes) -> dict[str, list[dict[str, object]]]:
        rows: dict[str, list[dict[str, object]]] = {}
        for record in collect_registry_hive(write_hive(self.root, relative, blob)):
            rows.setdefault(record.artifact_type, []).append(record.details)
        return rows

    def export_rows(self, body: str) -> dict[str, dict[str, object]]:
        """User activity rows of a version 5.00 export, by key."""
        path = self.root / "export.reg"
        path.write_bytes(b"\xff\xfe" + f"Windows Registry Editor Version 5.00\r\n\r\n{body}\r\n".encode("utf-16-le"))
        return {
            str(record.details["key"]): record.details
            for record in collect_reg_export(path)
            if record.artifact_type == "registry-user-activity"
        }


class TimeZoneTransitionTests(unittest.TestCase):
    def test_transition_rules_are_time_fields(self) -> None:
        """The values are the TIME_FIELDS of RTL_TIME_ZONE_INFORMATION (weekday last), not a SYSTEMTIME.

        Structure: geoffchappell.com "RTL_TIME_ZONE_INFORMATION", vergiliusproject.com ``_TIME_FIELDS``. The octets are
        the Eastern Standard Time key printed in Microsoft Q&A 151635: DST from the second Sunday of March 02:00 to the
        first Sunday of November 02:00.
        """
        from rapidtriage.artifacts.windows.registry.timezone import timezone_fields

        fields = timezone_fields(
            {
                "DaylightStart": bytes.fromhex("00000300020002000000000000000000"),
                "StandardStart": bytes.fromhex("00000B00010002000000000000000000"),
            }
        )
        rule = {"year": 0, "day_of_week": 0, "day_semantics": "week-of-month (5 = last)", "hour": 2, "minute": 0}
        self.assertEqual(fields["daylight_start"], {**rule, "month": 3, "day": 2})
        self.assertEqual(fields["standard_start"], {**rule, "month": 11, "day": 1})

    def test_weekday_is_the_last_field(self) -> None:
        from rapidtriage.artifacts.windows.registry.timezone import (
            timezone_transition_rule,
        )

        rule = timezone_transition_rule(struct.pack("<8H", 0, 4, 1, 23, 59, 59, 999, 4))
        assert rule is not None
        self.assertEqual([rule[name] for name in ("month", "day", "hour", "minute", "day_of_week")], [4, 1, 23, 59, 4])


class UsbInstallDateTests(CollectorTestCase):
    def test_first_install_is_property_101(self) -> None:
        """devpkey.h: {83da6326-97a6-4088-9453-a1923f573b29} 100 = InstallDate (last installed), 101 = FirstInstallDate,
        102 = LastArrivalDate, 103 = LastRemovalDate; the registry names the subkeys in hexadecimal."""
        root = Key("ROOT")
        root.path("Select").value("Current", REG_DWORD, dword(1))
        instance = root.path("ControlSet001\\Enum\\USBSTOR\\Disk&Ven_A&Prod_B&Rev_1\\SN1&0")
        for index, code in enumerate((100, 101, 102, 103)):
            instance.path(f"Properties\\{{83da6326-97a6-4088-9453-a1923f573b29}}\\{code:04X}").value(
                "", 0xFFFF0010, struct.pack("<Q", UNIX_EPOCH_FILETIME + index * 864_000_000_000)
            )
        (row,) = self.hive_rows("Windows/System32/config/SYSTEM", HiveWriter().build(root))["windows-usb-device"]
        self.assertEqual(
            [row[name] for name in ("install_at", "first_install_at", "last_arrival_at", "last_removal_at")],
            [f"1970-01-0{day}T00:00:00+00:00" for day in (1, 2, 3, 4)],
        )


def sam_v(**fields: bytes) -> bytes:
    """A SAM ``V`` value: (offset, length, unknown) descriptors in the first 0xCC bytes, then the data."""
    header = bytearray(0xCC)
    data = b""
    for name, raw in fields.items():
        descriptor = {"user_name": 0x0C, "full_name": 0x18, "lm": 0x9C, "nt": 0xA8}[name]
        struct.pack_into("<II", header, descriptor, len(data), len(raw))
        data += raw + b"\x00" * (-len(raw) % 4)
    return bytes(header) + data


class SamHashPresenceTests(unittest.TestCase):
    def test_empty_entries_of_both_revisions_are_not_hashes(self) -> None:
        """dissect.target sam.py: revision 1 (SAM_HASH) is a 4-byte header plus the hash, revision 2 (SAM_HASH_AES)
        a 24-byte header (pek, revision, data offset, salt) plus the hash, and a data offset of 0 means no hash."""
        from rapidtriage.artifacts.windows.os_account.native_sam import (
            decode_native_sam_v,
        )

        cases = {
            "rc4 empty": (struct.pack("<HH", 1, 1), False),
            "rc4 hash": (struct.pack("<HH", 1, 1) + b"\xaa" * 16, True),
            "aes empty": (struct.pack("<HHI", 1, 2, 0) + b"\x00" * 16, False),
            "aes hash": (struct.pack("<HHI", 1, 2, 16) + b"\xbb" * 16 + b"\xcc" * 32, True),
            "nothing": (b"", False),
        }
        for name, (entry, present) in cases.items():
            with self.subTest(entry=name):
                decoded = decode_native_sam_v(sam_v(lm=entry, nt=entry))
                self.assertEqual((decoded["lm_hash_present"], decoded["nt_hash_present"]), (present, present))

    def test_entry_outside_the_value_is_undetermined(self) -> None:
        from rapidtriage.artifacts.windows.os_account.native_sam import (
            decode_native_sam_v,
        )

        raw = sam_v(nt=struct.pack("<HHI", 1, 2, 16) + b"\xbb" * 48)[:-40]
        self.assertIsNone(decode_native_sam_v(raw)["nt_hash_present"])


class SamNameTests(CollectorTestCase):
    def test_account_keeps_its_names_entry_when_v_is_missing(self) -> None:
        """The type field of the default value of ``Users\\Names\\<name>`` is the RID (chntpw, dissect.target)."""
        from rapidtriage.artifacts.windows.os_account.native_sam import (
            collect_native_sam_records,
        )

        root = Key("ROOT")
        users = root.path("SAM\\Domains\\Account\\Users")
        users.path("Names\\kim").value("", 1001, b"")
        users.path("000003E9").value("F", REG_BINARY, b"\x00" * 0x50)
        records, found = collect_native_sam_records(write_hive(self.root, "SAM", HiveWriter().build(root)))
        self.assertTrue(found)
        self.assertEqual([record.details["user_name"] for record in records], ["kim"])


class ExportedAccountControlTests(unittest.TestCase):
    def test_f_value_holds_samr_user_account_codes(self) -> None:
        """[MS-SAMR] 2.2.1.12: the bits stored at F+0x38 are USER_ACCOUNT codes, not the UF_ flags of
        userAccountControl (disabled is 0x1, a normal account 0x10, auto-locked 0x400)."""
        from rapidtriage.artifacts.windows.os_account.sam_values import (
            decode_sam_f_value,
        )

        cases = {
            0x0010: ["NORMAL_ACCOUNT"],
            0x0011: ["ACCOUNTDISABLE", "NORMAL_ACCOUNT"],
            0x0214: ["PASSWD_NOTREQD", "NORMAL_ACCOUNT", "DONT_EXPIRE_PASSWORD"],
            0x0410: ["LOCKOUT", "NORMAL_ACCOUNT"],
            0x0012: ["HOMEDIR_REQUIRED", "NORMAL_ACCOUNT"],
        }
        for acb, expected in cases.items():
            raw = bytearray(0x50)
            struct.pack_into("<IIH", raw, 0x30, 1001, 513, acb)
            with self.subTest(acb=hex(acb)):
                self.assertCountEqual(decode_sam_f_value(bytes(raw))["user_account_control_flags"], expected)

    def test_disabled_account_of_an_export(self) -> None:
        from rapidtriage.artifacts.windows.os_account.reg_hints import (
            parse_registry_hints,
        )

        key = "HKEY_LOCAL_MACHINE\\SAM\\SAM\\Domains\\Account\\Users\\000003E9"
        for acb, disabled in ((0x0215, True), (0x0214, False)):
            raw = bytearray(0x50)
            struct.pack_into("<IIH", raw, 0x30, 1001, 513, acb)
            text = f'Windows Registry Editor Version 5.00\r\n\r\n[{key}]\r\n"F"=hex:{octets(bytes(raw))}\r\n'
            with self.subTest(acb=hex(acb)):
                account = parse_registry_hints(text)["account_lifecycle_hints"][key]
                self.assertEqual(account["account_disabled_hint"], disabled)
                self.assertNotIn("LOCKOUT", account["uac_flags"])


class ExportedAccountNameTests(unittest.TestCase):
    def test_name_is_not_taken_from_other_strings_of_v(self) -> None:
        """dissect.target sam.py user_V: the user name is the entry at 0x0C. Without it the first text in V is
        the full name or a comment, so the account has no known name."""
        from rapidtriage.artifacts.windows.os_account.reg_hints import (
            parse_registry_hints,
        )

        key = "HKEY_LOCAL_MACHINE\\SAM\\SAM\\Domains\\Account\\Users\\000003E9"
        for name, expected in (("kim", "kim"), ("", "")):
            raw = sam_v(user_name=name.encode("utf-16-le"), full_name="Backup operator".encode("utf-16-le"))
            text = f'Windows Registry Editor Version 5.00\r\n\r\n[{key}]\r\n"V"=hex:{octets(raw)}\r\n'
            with self.subTest(name=name):
                account = parse_registry_hints(text)["account_lifecycle_hints"][key]
                self.assertEqual(account["user_name"], expected)
                self.assertIn("Backup operator", str(account["sam_binary_fields"]["V"]))

    def test_names_key_names_the_account_with_its_rid(self) -> None:
        """The type of the default value of ``Users\\Names\\<name>`` is the RID, so both keys are one account."""
        from rapidtriage.artifacts.windows.os_account.reg_hints import (
            consolidate_account_lifecycle_hints,
            parse_registry_hints,
        )

        users = "HKEY_LOCAL_MACHINE\\SAM\\SAM\\Domains\\Account\\Users"
        raw = sam_v(full_name="Backup operator".encode("utf-16-le"))
        text = f'Windows Registry Editor Version 5.00\r\n\r\n[{users}\\000003E9]\r\n"V"=hex:{octets(raw)}\r\n\r\n[{users}\\Names\\kim]\r\n@=hex(3e9):\r\n'
        accounts = consolidate_account_lifecycle_hints(parse_registry_hints(text)["account_lifecycle_hints"])
        self.assertEqual([(account["user_name"], account["rid"]) for account in accounts], [("kim", "000003E9")])


class ExportedNameEscapeTests(unittest.TestCase):
    def test_backslashes_of_names_and_strings_are_escaped(self) -> None:
        """Microsoft Learn, "Distributing Registry Changes": a backslash in a .reg name or string is written twice."""
        from rapidtriage.artifacts.windows.os_account.reg_hints import (
            parse_registry_hints,
        )

        hints = parse_registry_hints(
            "Windows Registry Editor Version 5.00\r\n\r\n"
            "[HKEY_LOCAL_MACHINE\\SYSTEM\\MountedDevices]\r\n"
            '"\\\\DosDevices\\\\E:"=hex:01,02,03,04,00,00,10,00,00,00,00,00\r\n'
            '"\\\\??\\\\Volume{a03fc990-3c72-11f0-90f3-8cb0e992a14a}"=hex:01,02,03,04,00,00,10,00,00,00,00,00\r\n\r\n'
            "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Agent]\r\n"
            '"ImagePath"="\\"C:\\\\Program Files\\\\Agent\\\\agent.exe\\" -k"\r\n'
        )
        devices = hints["mounted_devices"].values()
        self.assertEqual([device["drive_letter"] for device in devices if device["drive_letter"]], ["\\DosDevices\\E:"])
        self.assertIn("\\??\\Volume{a03fc990-3c72-11f0-90f3-8cb0e992a14a}", [device["volume_guid"] for device in devices])
        (service,) = hints["services"].values()
        self.assertEqual(service["image_path"], '"C:\\Program Files\\Agent\\agent.exe" -k')


class ExportContinuationTests(CollectorTestCase):
    def test_wrapped_binary_value_is_read_to_its_end(self) -> None:
        """regedit wraps a hex value at 80 columns with ",\\"; the value goes on in the next lines."""
        import hashlib

        key = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs"
        data = "2024년 예산 최종 보고서.xlsx\0".encode("utf-16-le") + bytes(range(60))
        activity = self.export_rows(f'[{key}]\r\n"3"=hex:{octets(data)}\r\n')[key]
        payload = activity["decoded_values"]["3"]["binary_payload"]
        self.assertEqual((payload["byte_count"], payload["sha256"]), (len(data), hashlib.sha256(data).hexdigest()))
        self.assertEqual(activity["normalized_activity_rows"][0]["display_value"], "2024년 예산 최종 보고서.xlsx")

    def test_value_cut_off_in_the_middle_keeps_the_next_key(self) -> None:
        """A truncated value ends where the next key or value begins; it is not joined with it."""
        from rapidtriage.artifacts.windows.registry_depth import iter_export_keys

        text = '[HKEY_CURRENT_USER\\A]\n"x"=hex:01,02,\\\n"y"=dword:00000005\n"z"=hex:03,\\\n[HKEY_CURRENT_USER\\B]\n"v"=dword:00000007\n'
        self.assertEqual(
            [(key, values) for key, values, _line in iter_export_keys(text.splitlines())],
            [("HKEY_CURRENT_USER\\A", {"x": b"\x01\x02", "y": 5, "z": b"\x03"}), ("HKEY_CURRENT_USER\\B", {"v": 7})],
        )


class ExportStringTests(CollectorTestCase):
    def test_strings_and_names_are_unescaped(self) -> None:
        """Microsoft Learn, "Distributing Registry Changes": backslash and quote are escaped with a backslash."""
        paths = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths"
        cache = "HKEY_CURRENT_USER\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache"
        run = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        rows = self.export_rows(
            f'[{paths}]\r\n"url1"="C:\\\\Users\\\\kim\\\\자료"\r\n\r\n'
            f'[{cache}]\r\n"C:\\\\Tools\\\\a.exe.FriendlyAppName"="A Tool"\r\n\r\n'
            f'[{run}]\r\n"Agent"="\\"C:\\\\Program Files\\\\Agent\\\\agent.exe\\" -q"\r\n'
        )
        self.assertEqual(rows[paths]["normalized_activity_rows"][0]["display_value"], "C:\\Users\\kim\\자료")
        self.assertEqual(
            rows[cache]["normalized_activity_rows"][0]["display_value"], "C:\\Tools\\a.exe.FriendlyAppName -> A Tool"
        )
        self.assertEqual(rows[run]["normalized_activity_rows"][0]["display_value"], '"C:\\Program Files\\Agent\\agent.exe" -q')
        self.assertEqual(rows[run]["decoded_values"]["Agent"]["executable_hint"], "C:\\Program Files\\Agent\\agent.exe")


class ExportMruTests(CollectorTestCase):
    EXPLORER = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer"

    def positions(self, key: str, body: str) -> dict[str, tuple[object, object]]:
        activity = self.export_rows(f"[{key}]\r\n{body}")[key]
        return {row["value_name"]: (row["mru_position"], row["display_value"]) for row in activity["normalized_activity_rows"]}

    def test_order_comes_from_the_mru_list(self) -> None:
        """MRUListEx holds the value names as DWORDs, most recent first, ended by 0xFFFFFFFF (libfwsi/winreg-kb
        "MRU keys"); the number of a value is only the slot it was stored in. Position 0 is the most recent, as in
        the rows of a native hive."""
        order = struct.pack("<4I", 7, 2, 0, 0xFFFFFFFF)
        names = {"0": "old.txt", "2": "mid.txt", "7": "new.txt", "9": "a.c"}
        body = "".join(f'"{slot}"=hex:{octets(sz(name))}\r\n' for slot, name in names.items())
        self.assertEqual(
            self.positions(f"{self.EXPLORER}\\RecentDocs", f'{body}"MRUListEx"=hex:{octets(order)}\r\n'),
            {"0": (2, "old.txt"), "2": (1, "mid.txt"), "7": (0, "new.txt"), "9": (None, "a.c")},
        )

    def test_run_dialog_letters(self) -> None:
        """RunMRU: MRUList names the values by letter, most recent first; each command ends in "\\1"."""
        self.assertEqual(
            self.positions(
                f"{self.EXPLORER}\\RunMRU", '"a"="cmd\\\\1"\r\n"b"="\\\\\\\\nas\\\\share\\\\1"\r\n"MRUList"="ba"\r\n'
            ),
            {"a": (1, "cmd"), "b": (0, "\\\\nas\\share")},
        )

    def test_typed_urls_are_numbered_from_the_most_recent(self) -> None:
        key = "HKEY_CURRENT_USER\\Software\\Microsoft\\Internet Explorer\\TypedURLs"
        self.assertEqual(
            self.positions(key, '"url1"="https://a.example/"\r\n"url2"="https://b.example/"\r\n'),
            {"url1": (0, "https://a.example/"), "url2": (1, "https://b.example/")},
        )


class AnsiExportTests(unittest.TestCase):
    def test_string_octets_of_a_regedit4_export(self) -> None:
        """A REGEDIT4 file holds REG_EXPAND_SZ and REG_MULTI_SZ octets in the ANSI code page, version 5.00 in UTF-16LE."""
        from rapidtriage.artifacts.windows.registry_depth import iter_export_keys

        path, items = "%SystemRoot%\\한글.exe", ["첫째", "two"]
        for header, encoding in (("REGEDIT4", "cp949"), ("Windows Registry Editor Version 5.00", "utf-16-le")):
            text = (
                f"{header}\r\n\r\n[HKEY_CURRENT_USER\\Network\\Z]\r\n"
                f'"Path"=hex(2):{octets((path + chr(0)).encode(encoding))}\r\n'
                f'"List"=hex(7):{octets((chr(0).join(items) + chr(0) * 2).encode(encoding))}\r\n'
            )
            with self.subTest(header=header):
                ((_key, values, _line),) = iter_export_keys(text.splitlines())
                self.assertEqual((values["Path"], values["List"]), (path, items))


class ShortIntegerTests(CollectorTestCase):
    def test_integer_value_without_its_bytes_is_not_zero(self) -> None:
        """regf "Key value": the data size may be 0 (value isn't set). REG_DWORD needs 4 bytes and REG_QWORD 8."""
        root = Key("ROOT")
        for name, value_type, data in (
            ("dword-empty", REG_DWORD, b""),
            ("dword-short", REG_DWORD, b"\x02\x00"),
            ("big-endian-short", 5, b"\x02"),
            ("qword-short", REG_QWORD, b"\x01\x02\x03\x04"),
            ("dword", REG_DWORD, dword(2)),
            ("big-endian", 5, b"\x00\x00\x00\x02"),
            ("qword", REG_QWORD, struct.pack("<Q", 2**40)),
        ):
            root.value(name, value_type, data)
        blob = HiveWriter().build(root)
        for engine in engines():
            with self.subTest(engine=engine):
                hive = open_engine(blob, engine)
                self.assertEqual(
                    dict(hive.values_dict(hive.root)),
                    {
                        "dword-empty": b"",
                        "dword-short": b"\x02\x00",
                        "big-endian-short": b"\x02",
                        "qword-short": b"\x01\x02\x03\x04",
                        "dword": 2,
                        "big-endian": 2,
                        "qword": 2**40,
                    },
                )
                hive.close()

    def test_exported_integers(self) -> None:
        """The same rule for the hex(4), hex(5) and hex(b) literals of a .reg export."""
        from rapidtriage.artifacts.windows.registry_depth import decode_export_value

        cases = {"hex(4):02,00,00,00": 2, "hex(5):00,00,00,02": 2, "hex(b):02,00,00,00,00,00,00,00": 2}
        cases |= {"hex(4):": b"", "hex(5):02": b"\x02", "hex(b):02,00": b"\x02\x00"}
        for literal, expected in cases.items():
            with self.subTest(literal=literal):
                self.assertEqual(decode_export_value(literal), expected)

    def test_service_without_start_bytes_is_not_a_boot_service(self) -> None:
        root = Key("ROOT")
        root.path("Select").value("Current", REG_DWORD, dword(1))
        root.path("ControlSet001\\Services\\Damaged").value("Start", REG_DWORD, b"").value("ImagePath", REG_SZ, sz("C:\\x.exe"))
        (row,) = self.hive_rows("Windows/System32/config/SYSTEM", HiveWriter().build(root))["windows-service-config"]
        self.assertEqual((row["start"], row["start_label"], row["autostart"]), (None, "", False))


class DamagedOctetTests(CollectorTestCase):
    def test_damaged_octets_are_not_regrouped(self) -> None:
        """An octet is two hexadecimal digits; "1ff" is not one, and dropping the comma would shift every later byte."""
        from rapidtriage.artifacts.windows.registry_depth import decode_export_value

        self.assertEqual(decode_export_value("hex:43,1ff,00"), "hex:43,1ff,00")
        key = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs"
        (row,) = self.export_rows(f'[{key}]\r\n"0"=hex:43,1ff,00\r\n')[key]["normalized_activity_rows"]
        self.assertEqual((row["display_value"], row["binary_payload_byte_count"]), ("hex:43,1ff,00", 0))


class TruncatedDataTests(CollectorTestCase):
    def damaged(self) -> bytes:
        """One value of declared size 4000 in a 64-byte cell; one key with a value count of 50 and a list of 2."""
        root = Key("ROOT")
        root.path("Short").value("Blob", REG_BINARY, bytes(range(64)))
        root.path("List").value("a", REG_DWORD, dword(1)).value("b", REG_DWORD, dword(2))
        blob = bytearray(HiveWriter().build(root))
        hive = NativeRegistryHive.from_bytes(bytes(blob))
        assert hive is not None
        value = hive.values(hive.open_key("Short"))[0]
        struct.pack_into("<I", blob, 4096 + int(value.offset) + 8, 4000)
        struct.pack_into("<I", blob, 4096 + int(hive.open_key("List").offset) + 4 + 36, 50)
        hive.close()
        return bytes(blob)

    def test_data_and_lists_cut_by_their_cell_are_counted(self) -> None:
        """regf "Key value"/"Key values list": the cell must hold ``data size`` bytes and ``number of values`` offsets."""
        for engine in engines():
            with self.subTest(engine=engine):
                hive = open_engine(self.damaged(), engine)
                self.assertEqual(len(hive.values(hive.open_key("List"))), 2)
                (value,) = hive.values(hive.open_key("Short"))
                self.assertEqual(hive.value_bytes(value)[:64], bytes(range(64)))
                self.assertEqual(dict(hive.errors), {"value-list-truncated": 1, "value-data-truncated": 1})
                hive.close()

    def test_hive_with_a_cut_value_list_is_not_complete(self) -> None:
        (row,) = self.hive_rows("Windows/System32/config/DRIVERS", self.damaged())["registry-hive"]
        self.assertEqual((row["hive_completeness_status"], row["key_tree_status"]), ("incomplete", "partial"))


class DeletedValueNameTests(CollectorTestCase):
    def test_names_without_latin_letters_and_default_values_are_kept(self) -> None:
        """regf "Key value": a name is UTF-16LE unless VALUE_COMP_NAME is set, and a name length of 0 is the default
        value; both are as valid in a free cell as an ASCII name."""
        payloads = []
        for name in ("최근경로", "", "Ascii"):
            writer = HiveWriter()
            writer.write_value(name, REG_DWORD, dword(7))
            payloads.append(bytes(writer.cells[4:]))
        blob = HiveWriter().build(Key("ROOT"), free_payloads=tuple(payloads))
        for engine in engines():
            with self.subTest(engine=engine):
                from rapidtriage.artifacts.windows.registry import (
                    iter_registry_free_cell_candidates,
                )

                hive = open_engine(blob, engine)
                cells, stats = iter_registry_free_cell_candidates(hive)
                self.assertEqual([cell["name"] for cell in cells], ["최근경로", "", "Ascii"])
                self.assertEqual(stats["free_vk"], 3)
                hive.close()

    def test_filler_is_not_a_default_value(self) -> None:
        """A type outside the predefined 0-11 with no name is overwritten space, not a value."""
        payload = b"vk" + b"\x00" * 10 + b"\xff" * 4 + b"\x00" * 4
        blob = HiveWriter().build(Key("ROOT"), free_payloads=(payload,))
        self.assertNotIn("registry-value-recovery-candidate", self.hive_rows("NTUSER.DAT", blob))


class DeletedValueDataTests(CollectorTestCase):
    def test_data_of_a_reused_cell_belongs_to_the_live_value(self) -> None:
        """regf "Cell": a negative size is an allocated cell. Once the freed data cell of a deleted value has been
        allocated again, its content is the data of the live value that owns it now."""
        writer = HiveWriter()
        live = sz("C:\\Live\\current.exe")
        root = Key("ROOT").value("Current", REG_SZ, live)
        blob = writer.build(root)
        hive = NativeRegistryHive.from_bytes(blob)
        assert hive is not None
        data_offset = int(hive.values(hive.root)[0].data_offset)
        hive.close()

        def deleted(offset: int, size: int) -> bytes:
            return b"vk" + struct.pack("<HIIIHH", 3, size, offset, REG_SZ, 1, 0) + b"Old"

        for name, offset, size in (("whole", data_offset, len(live)), ("inside", data_offset + 8, 16)):
            with self.subTest(reused=name):
                blob = HiveWriter().build(root, free_payloads=(deleted(offset, size),))
                (row,) = self.hive_rows("NTUSER.DAT", blob)["registry-value-recovery-candidate"]
                self.assertEqual((row["name"], row["decoded_data_preview"]), ("Old", ""))
                self.assertEqual(row["value_data_state"], "reused-by-allocated-cell")

    def test_data_still_in_free_space_is_previewed(self) -> None:
        writer = HiveWriter()
        first = writer.build(Key("ROOT"), free_payloads=(sz("C:\\Old\\gone.exe"),))
        data_cell = first.index(sz("C:\\Old\\gone.exe")) - 4 - 4096
        size = len(sz("C:\\Old\\gone.exe"))
        vk = b"vk" + struct.pack("<HIIIHH", 3, size, data_cell, REG_SZ, 1, 0) + b"Old"
        blob = HiveWriter().build(Key("ROOT"), free_payloads=(sz("C:\\Old\\gone.exe"), vk))
        (row,) = self.hive_rows("NTUSER.DAT", blob)["registry-value-recovery-candidate"]
        self.assertEqual((row["decoded_data_preview"], row["value_data_state"]), ("C:\\Old\\gone.exe", "free-cell"))


class UsbSerialAttributionTests(CollectorTestCase):
    def test_two_devices_reporting_one_serial_keep_their_own_mounts(self) -> None:
        """A serial is unique only within one device ID (Microsoft Learn, "Instance IDs"); MountedDevices and the
        device interface names carry ``USBSTOR#<device ID>#<instance ID>#``."""
        devices = {"Disk&Ven_Alpha&Prod_One&Rev_1": "E:", "Disk&Ven_Beta&Prod_Two&Rev_2": "F:"}
        root = Key("ROOT")
        root.path("Select").value("Current", REG_DWORD, dword(1))
        guid = "{53f56307-b6bf-11d0-94f2-00a0c91efb8b}"
        interfaces = root.path(f"ControlSet001\\Control\\DeviceClasses\\{guid}")
        for index, (device, letter) in enumerate(devices.items(), start=1):
            root.path(f"ControlSet001\\Enum\\USBSTOR\\{device}\\1234567890&0")
            path = f"USBSTOR#{device}#1234567890&0#{guid}"
            root.path("MountedDevices").value(f"\\DosDevices\\{letter}", REG_BINARY, f"_??_{path}".encode("utf-16-le"))
            interfaces.key(f"##?#{path}", stamp=UNIX_EPOCH_FILETIME + index * 864_000_000_000)
        rows = self.hive_rows("Windows/System32/config/SYSTEM", HiveWriter().build(root))["windows-usb-device"]
        self.assertEqual(
            {row["device_class_id"]: (row["drive_letters"], row["device_interface_last_written_at"]) for row in rows},
            {
                "Disk&Ven_Alpha&Prod_One&Rev_1": (["E:"], ["1970-01-02T00:00:00+00:00"]),
                "Disk&Ven_Beta&Prod_Two&Rev_2": (["F:"], ["1970-01-03T00:00:00+00:00"]),
            },
        )


class TransactionLogHeaderTests(CollectorTestCase):
    def header(self, content: bytes) -> dict[str, object]:
        from rapidtriage.artifacts.windows.registry.transaction_logs import (
            parse_registry_transaction_log_header,
        )

        path = self.root / "SYSTEM.LOG1"
        path.write_bytes(content)
        return parse_registry_transaction_log_header(path)

    def test_flags_and_sequence_come_from_their_own_fields(self) -> None:
        """regf "Base block": flags at 144, last written time at 12. "Log entries": size at 4, flags at 8, sequence
        number at 12."""
        base = bytearray(1024)
        struct.pack_into("<4sIIQ", base, 0, b"regf", 90, 90, 0x01DA0000DEADBEEF)
        struct.pack_into("<I", base, 144, 1)
        struct.pack_into("<4sIII", base, 512, b"HvLE", 512, 0, 90)
        header = self.header(bytes(base))
        self.assertEqual((header["sequence_number"], header["hive_sequence_hint"], header["flags"]), (90, 90, 1))
        header = self.header(struct.pack("<4sIII", b"HvLE", 512, 1, 91).ljust(512, b"\x00"))
        self.assertEqual((header["sequence_number"], header["hive_sequence_hint"], header["flags"]), (91, 0, 1))


class LegacyLogDisclosureTests(CollectorTestCase):
    def disclosure(self, sequence: tuple[int, int], log: bytes) -> tuple[object, object]:
        path = "Windows/System32/config/SYSTEM"
        write_hive(self.root, f"{path}.LOG1", log)
        (row,) = self.hive_rows(path, HiveWriter(minor_version=3).build(Key("ROOT"), sequence=sequence))["registry-hive"]
        return row["transaction_log_disclosure_status"], row["transaction_log_disclosure"]

    @staticmethod
    def dirt_log() -> bytes:
        log = bytearray(1024 + 4096)
        struct.pack_into("<4sII", log, 0, b"regf", 8, 8)
        log[512:516] = b"DIRT"
        return bytes(log)

    def test_dirt_log_of_a_dirty_hive_is_not_called_older(self) -> None:
        """regf "Old format": a DIRT log has no sequenced entries; it applies when the hive is dirty."""
        status, message = self.disclosure((8, 7), self.dirt_log())
        self.assertEqual(status, "dirty-hive-log-not-replayed")
        self.assertNotIn("새로운 시퀀스는 없습니다", str(message))

    def test_dirt_log_of_a_clean_hive_has_nothing_to_add(self) -> None:
        self.assertEqual(self.disclosure((8, 8), self.dirt_log())[0], "present-not-replayed")

    def test_unreadable_log_makes_no_claim_about_sequences(self) -> None:
        status, message = self.disclosure((8, 8), b"\xff" * 1024)
        self.assertEqual(status, "present-not-replayed")
        self.assertNotIn("새로운 시퀀스는 없습니다", str(message))


class DirtyHiveTests(unittest.TestCase):
    def test_dirty_state(self) -> None:
        """regf "Dirty state of a hive": dirty when the sequence numbers differ or the base block checksum is wrong."""
        from rapidtriage.artifacts.windows.registry import parse_registry_hive_header

        for name, sequence, damage, dirty, valid in (
            ("clean", (7, 7), False, False, True),
            ("mid write", (8, 7), False, True, True),
            ("first write", (1, 0), False, True, True),
            ("damaged base block", (7, 7), True, True, False),
        ):
            header = bytearray(HiveWriter().build(Key("ROOT"), sequence=sequence)[:4096])
            if damage:
                header[40] ^= 0x10
            with self.subTest(state=name):
                parsed = parse_registry_hive_header(bytes(header))
                self.assertEqual((parsed["dirty"], parsed["base_block_checksum_valid"]), (dirty, valid))


class ShellItemFileReferenceTests(unittest.TestCase):
    def test_reference_without_a_sequence_number_is_no_mft_record(self) -> None:
        """libfwsi "File entry extension block 0xbeef0004": the file reference is an NTFS one; a FAT or exFAT volume
        and a virtual folder leave the sequence number 0, which no NTFS record in use has ([MS-FSCC] file ID)."""
        from rapidtriage.artifacts.windows.shellbags import decode_shell_item_entry

        for reference, expected in (((3 << 48) | 0x1234, (0x1234, 3)), (0x1234, (None, None)), (0, (None, None))):
            block = bytearray(0x2E)
            struct.pack_into("<HI", block, 2, 9, 0xBEEF0004)
            struct.pack_into("<Q", block, 0x14, reference)
            block += "폴더\0".encode("utf-16-le")
            struct.pack_into("<H", block, 0, len(block))
            body = b"\x31\x00" + b"\x00" * 8 + b"\x10\x00" + b"DIR\x00" + bytes(block)
            decoded = decode_shell_item_entry(struct.pack("<H", len(body) + 2) + body)
            with self.subTest(reference=hex(reference)):
                self.assertEqual(decoded["name"], "폴더")
                self.assertEqual((decoded.get("mft_entry"), decoded.get("mft_sequence")), expected)


TASK_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <LogonTrigger><UserId>PC\\kim</UserId></LogonTrigger>
    <BootTrigger><Enabled>false</Enabled></BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="Other"><UserId>PC\\other</UserId><RunLevel>LeastPrivilege</RunLevel></Principal>
    <Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal>
  </Principals>
  <Actions Context="Author"><Exec><Command>C:\\x.exe</Command></Exec></Actions>
</Task>"""


class TaskTests(CollectorTestCase):
    def tasks(self, **files: bytes) -> list:
        from rapidtriage.artifacts.windows.system import collect_task_scheduler

        for name, content in files.items():
            path = self.root / "Windows" / "System32" / "Tasks" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        return list(collect_task_scheduler(self.root))

    def test_task_runs_as_the_principal_of_its_actions(self) -> None:
        """[MS-TSCH] 2.5.7/2.5.8: the Context of Actions names the Principal the task runs as; the UserId of a
        LogonTrigger is the user whose logon starts it."""
        (record,) = self.tasks(Task=TASK_XML.encode("utf-16"))
        self.assertEqual((record.details["user_id"], record.details["run_level"]), ("S-1-5-18", "HighestAvailable"))

    def test_trigger_without_enabled_is_enabled(self) -> None:
        """[MS-TSCH] 2.5.3 triggerBaseType: Enabled has the default "true"."""
        (record,) = self.tasks(Task=TASK_XML.encode("utf-16"))
        self.assertEqual([trigger["enabled"] for trigger in record.details["trigger_details"]], [True, False])
        profile = record.details["task_temporal_profile"]
        self.assertEqual((profile["enabled_trigger_count"], profile["disabled_trigger_count"]), (1, 1))

    def test_a_task_switched_off_as_a_whole_is_named(self) -> None:
        """[MS-TSCH] 2.5.6 settingsType: Enabled has the default "true", Hidden "false"; a trigger has its own Enabled."""
        for settings, expected in (("", (True, False)), ("<Settings><Enabled>false</Enabled><Hidden>true</Hidden></Settings>", (False, True))):
            with self.subTest(settings):
                (record,) = self.tasks(Task=TASK_XML.replace("<Actions", settings + "<Actions").encode("utf-16"))
                self.assertEqual((record.details["enabled"], record.details["hidden"]), expected)

    def test_com_handler_action_names_its_class(self) -> None:
        """[MS-TSCH] 2.5.8.2 comHandlerActionType: the task runs the COM class ClassId, there is no command."""
        class_id = "{58FB76B9-AC85-4E55-AC04-427593B1D060}"
        content = TASK_XML.replace(
            "<Exec><Command>C:\\x.exe</Command></Exec>", f"<ComHandler><ClassId>{class_id}</ClassId></ComHandler>"
        )
        (record,) = self.tasks(Task=content.encode("utf-16"))
        (action,) = record.details["actions"]
        self.assertEqual((action["action_type"], action["class_id"], record.details["command"]), ("ComHandler", class_id, ""))

    def test_damaged_task_is_reported_beside_its_neighbour(self) -> None:
        good = TASK_XML.encode("utf-16")
        records = self.tasks(Damaged=good[: len(good) // 2], Good=good)
        self.assertEqual(
            [(Path(record.path).name, record.artifact_type) for record in records],
            [("Damaged", "collection-error"), ("Good", "task-scheduler-task")],
        )
        self.assertEqual(records[0].details["reason"], "invalid-task-xml")


class TaskRepetitionTests(CollectorTestCase):
    def test_repetition_interval_of_a_trigger(self) -> None:
        """[MS-TSCH] 2.5.4 repetitionType: Repetition/Interval is an xs:duration; the rule accounts.task_suspicious reads
        ``repetition_interval`` of each trigger."""
        from rapidtriage.artifacts.windows.system import collect_task_scheduler

        path = self.root / "Windows" / "System32" / "Tasks" / "Minute"
        path.parent.mkdir(parents=True)
        path.write_bytes(
            TASK_XML.replace(
                "<UserId>PC\\kim</UserId>", "<Repetition><Interval>PT1M</Interval><Duration>P1D</Duration></Repetition>"
            ).encode("utf-16")
        )
        (record,) = collect_task_scheduler(self.root)
        self.assertEqual([item["repetition_interval"] for item in record.details["trigger_details"]], ["PT1M", ""])


class ExportControlSetTests(unittest.TestCase):
    def test_select_names_the_control_set_of_an_export(self) -> None:
        """``Select\\Current`` is the number of the control set in use; a hive export has no CurrentControlSet link."""
        from rapidtriage.artifacts.windows.registry_depth import (
            DepthStats,
            iter_depth_rows,
        )
        from rapidtriage.artifacts.windows.registry_depth.reg_export import (
            export_sources,
        )

        system = "HKEY_LOCAL_MACHINE\\SYSTEM"
        lines = [f"[{system}\\Select]", '"Current"=dword:00000002']
        for number, dll in ((1, "old.dll"), (2, "current.dll")):
            lines += [f"[{system}\\ControlSet00{number}\\Control\\Session Manager\\KnownDLLs]", f'"x"="{dll}"']
        (source,) = export_sources(lines)
        (row,) = iter_depth_rows(source, DepthStats())
        self.assertEqual((row.fields["dll_name"], row.fields["control_set"]), ("current.dll", "ControlSet002"))


class HostsFileTests(CollectorTestCase):
    def rows(self, text: str) -> list[dict[str, object]]:
        from rapidtriage.artifacts.windows.system.network import collect_hosts_file

        path = self.root / "Windows" / "System32" / "drivers" / "etc" / "hosts"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode())
        return [record.details for record in collect_hosts_file(self.root)]

    def test_entry_below_thousands_of_lines_is_found(self) -> None:
        """Malware hides hosts entries below blank or comment lines (MITRE ATT&CK T1565.001); the resolver reads them all."""
        entry, summary = self.rows("# note\r\n" * 6000 + "\r\n" * 6000 + "203.0.113.9 bank.example\r\n")
        self.assertEqual((entry["line_number"], entry["host_name"]), (12001, "bank.example"))
        self.assertEqual((summary["entry_count"], summary["scan_truncated"]), (1, False))

    def test_address_kinds(self) -> None:
        """127.0.0.0/8 and ::1 are loopback (RFC 1122, RFC 4291), fc00::/7 is private (RFC 4193), fe80::/10 link-local."""
        kinds = {
            "127.0.0.2": "loopback-or-null",
            "::": "loopback-or-null",
            "0.0.0.0": "loopback-or-null",
            "172.31.0.1": "private-address",
            "172.32.0.1": "routable-address",
            "fd12::1": "private-address",
            "fe80::1": "private-address",
            "2001:db8::1": "routable-address",
            "not-an-address": "unrecognized-address",
        }
        rows = self.rows("".join(f"{address} name{index}\r\n" for index, address in enumerate(kinds)))
        self.assertEqual({row["address"]: row["redirect_kind"] for row in rows[:-1]}, kinds)
        flagged = {row["address"] for row in rows[:-1] if "hosts-redirects-to-routable-address" in row["risk_flags"]}
        self.assertEqual(flagged, {"172.32.0.1", "2001:db8::1"})


class FirewallLogTests(CollectorTestCase):
    def test_every_entry_is_counted(self) -> None:
        """pfirewall.log grows to its configured size (4,096 KB by default), far beyond 500 lines."""
        from rapidtriage.artifacts.windows.system.network import collect_firewall_logs

        head = "#Version: 1.5\r\n#Software: Microsoft Windows Firewall\r\n#Time Format: Local\r\n#Fields: date time action protocol src-ip dst-ip\r\n\r\n"
        lines = [f"2024-05-01 10:00:00 {'DROP' if index % 3 else 'ALLOW'} TCP 10.0.0.1 10.0.0.2" for index in range(3000)]
        path = self.root / "Windows" / "System32" / "LogFiles" / "Firewall" / "pfirewall.log"
        path.parent.mkdir(parents=True)
        path.write_bytes((head + "\r\n".join(lines)).encode())
        (record,) = collect_firewall_logs(self.root)
        self.assertEqual((record.details["entry_count"], record.details["blocked_count"]), (3000, 2000))
        self.assertEqual(len(record.details["sample_entries"]), 20)


class DefenderPolicyTests(unittest.TestCase):
    def test_exclusion_names_and_totals(self) -> None:
        """An exclusion is stored as the *name* of a value, which a .reg export writes with doubled backslashes."""
        from rapidtriage.artifacts.windows.system.defender import (
            defender_policy_profile,
        )

        key = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths"
        body = "\r\n".join(f'"C:\\\\Temp\\\\{index}"=dword:00000000' for index in range(2500))
        profile = defender_policy_profile(f"Windows Registry Editor Version 5.00\r\n\r\n[{key}]\r\n{body}\r\n")
        self.assertEqual(profile["policy_entries"][0]["name"], "C:\\Temp\\0")
        self.assertEqual((profile["policy_entry_count"], profile["exclusion_entry_count"]), (2500, 2500))
        self.assertTrue(profile["entries_truncated"])
        self.assertLess(len(profile["policy_entries"]), 2500)


class ProfileSidTests(unittest.TestCase):
    def test_profile_name_is_matched_whole(self) -> None:
        """ProfileList maps one SID to one folder: "kim" is not the profile of "kim2" or "kim.PC"."""
        import re

        from rapidtriage.artifacts.windows.system.profile_attribution import (
            profile_sid_candidates,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lines = []
            for rid, folder in ((1001, "kim2"), (1002, "kim lee"), (1003, "kim.PC"), (1004, "kim")):
                lines += [f"[HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-21-1-2-3-{rid}]"]
                lines += [f'"ProfileImagePath"="C:\\Users\\{folder}"']
            (root / "software-profilelist.reg").write_text("\n".join(lines), encoding="utf-8")
            found = {name: [item["sid"] for item in profile_sid_candidates(root, name, root / "Users" / name)] for name in ("kim", "kim lee")}
        self.assertEqual(found, {"kim": ["S-1-5-21-1-2-3-1004"], "kim lee": ["S-1-5-21-1-2-3-1002"]})
        self.assertTrue(all(re.fullmatch(r"S-1-5-21-1-2-3-\d+", sid) for sids in found.values() for sid in sids))


class ProfileHiveTests(CollectorTestCase):
    def test_distinguishes_profile_paths_with_the_same_basename(self) -> None:
        from rapidtriage.artifacts.windows.registry.mounts import (
            RegistryCollectionContext,
        )

        software = Key("ROOT")
        profiles = software.path(r"Microsoft\Windows NT\CurrentVersion\ProfileList")
        for rid, profile in enumerate((r"C:\Users\Lab", r"C:\Profiles\Lab", r"C:\Else\Other", r"C:\Archive\Other"), 1001):
            profiles.path(f"S-1-5-21-1-2-3-{rid}").value("ProfileImagePath", REG_SZ, sz(profile))
        write_hive(self.root, "Windows/System32/config/SOFTWARE", HiveWriter().build(software))
        context = RegistryCollectionContext(self.root)
        self.assertEqual(context.user_sid_for_hive(self.root / "Users/Lab/NTUSER.DAT"), ("S-1-5-21-1-2-3-1001", "software-profilelist"))
        self.assertEqual(context.user_sid_for_hive(self.root / "Users/Other/NTUSER.DAT"), ("", ""))

    def test_sid_comes_from_the_profile_list_of_a_real_size_hive(self) -> None:
        """ProfileList\\<SID>\\ProfileImagePath of the SOFTWARE hive; that hive is tens of megabytes on any system."""
        from rapidtriage.artifacts.windows.system.profile_attribution import (
            windows_user_profile_attribution,
        )

        root = Key("ROOT")
        profiles = root.path("Microsoft\\Windows NT\\CurrentVersion\\ProfileList")
        for rid, folder in ((1001, "lee"), (1002, "Kim")):
            profiles.path(f"S-1-5-21-1-2-3-{rid}").value("ProfileImagePath", 2, sz(f"C:\\Users\\{folder}"))
        root.path("Filler").value("Blob", REG_BINARY, b"\x00" * (3 * 1024 * 1024))
        write_hive(self.root, "Windows/System32/config/SOFTWARE", HiveWriter().build(root))
        found = windows_user_profile_attribution(self.root / "Users" / "kim" / "a.db", root=self.root)
        self.assertEqual((found["sid"], found["sid_correlation_status"]), ("S-1-5-21-1-2-3-1002", "profilelist-match"))

    def test_string_scan_does_not_join_two_profiles(self) -> None:
        from rapidtriage.artifacts.windows.system.profile_attribution import (
            profile_sid_candidates,
        )

        text = "".join(f"\0ProfileList\\S-1-5-21-1-2-3-{rid}\0ProfileImagePath\0C:\\Users\\{name}\0" for rid, name in ((1001, "lee"), (1002, "kim")))
        path = self.root / "Windows" / "System32" / "config" / "SOFTWARE"
        path.parent.mkdir(parents=True)
        path.write_bytes(text.encode("utf-16-le"))
        self.assertEqual({item["sid"] for item in profile_sid_candidates(self.root, "kim", self.root / "Users")}, {"S-1-5-21-1-2-3-1002"})

    def test_profile_list_requires_a_unique_matching_directory(self) -> None:
        from rapidtriage.artifacts.windows.registry import RegistryCollectionContext

        software = Key("ROOT")
        profiles = software.path(r"Microsoft\Windows NT\CurrentVersion\ProfileList")
        paths = (r"C:\Profiles\Lee", r"C:\Users\Kim", r"%SystemDrive%\Users\KIM", "D:/USERS/Park/")
        for rid, path in enumerate(paths, 1001):
            profiles.path(f"S-1-5-21-1-2-3-{rid}").value("ProfileImagePath", REG_SZ, sz(path))
        write_hive(self.root, "Windows/System32/config/SOFTWARE", HiveWriter().build(software))
        context = RegistryCollectionContext(self.root)
        self.assertEqual(context.user_sid_for_hive(self.root / "Users/Lee/NTUSER.DAT"), ("", ""))
        self.assertEqual(context.user_sid_for_hive(self.root / "Users/Kim/NTUSER.DAT"), ("", ""))
        classes = self.root / "Users/park/AppData/Local/Microsoft/Windows/UsrClass.dat"
        self.assertEqual(context.user_sid_for_hive(classes), ("S-1-5-21-1-2-3-1004", "software-profilelist"))


class RunningWindowsTests(CollectorTestCase):
    @staticmethod
    def system(name: str, day: int) -> bytes:
        root = Key("ROOT")
        root.path("Select").value("Current", REG_DWORD, dword(1))
        control = root.path("ControlSet001\\Control")
        control.path("ComputerName\\ComputerName").value("ComputerName", REG_SZ, sz(name))
        control.path("TimeZoneInformation").value("TimeZoneKeyName", REG_SZ, sz(f"{name} Standard Time"))
        ticks = UNIX_EPOCH_FILETIME + (day - 1) * 864_000_000_000
        control.path("Windows").value("ShutdownTime", REG_BINARY, struct.pack("<Q", ticks))
        return HiveWriter().build(root)

    def test_case_facts_come_from_the_installed_windows(self) -> None:
        """``Windows.old`` holds the previous installation and ``config\\RegBack`` older copies of the hives (Microsoft
        Learn, "The system registry is no longer backed up to the RegBack folder"); both sort before ``config\\SYSTEM``."""
        from rapidtriage.artifacts.windows.registry import WindowsRegistryProvider

        for folder, name, day in (("Windows", "NOW", 20), ("Windows/System32/config/RegBack", "BACKUP", 2), ("Windows.old/Windows", "OLD", 1)):
            relative = folder if "RegBack" in folder else f"{folder}/System32/config"
            write_hive(self.root, f"{relative}/SYSTEM", self.system(name, day))
        records = list(WindowsRegistryProvider().collect(self.root))
        summary = next(record.details for record in records if record.artifact_type == "registry-summary")
        self.assertEqual((summary["computer_name"], summary["last_shutdown_at"]), ("NOW", "1970-01-20T00:00:00+00:00"))
        self.assertEqual(summary["timezone"]["time_zone_key_name"], "NOW Standard Time")
        zones = [record.details["time_zone_key_name"] for record in records if record.artifact_type == "windows-timezone"]
        self.assertEqual(zones[0], "NOW Standard Time")
        self.assertEqual(len(zones), 3)

    def test_sid_of_a_profile_comes_from_the_installed_windows(self) -> None:
        from rapidtriage.artifacts.windows.system.profile_attribution import (
            windows_user_profile_attribution,
        )

        for folder, machine in (("Windows", 2), ("Windows.old/Windows", 1)):
            root = Key("ROOT")
            profile = root.path(f"Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-21-{machine}-2-3-1001")
            profile.value("ProfileImagePath", 2, sz("C:\\Users\\kim"))
            write_hive(self.root, f"{folder}/System32/config/SOFTWARE", HiveWriter().build(root))
        found = windows_user_profile_attribution(self.root / "Users" / "kim" / "a.db", root=self.root)
        self.assertEqual(found["sid"], "S-1-5-21-2-2-3-1001")
        old = windows_user_profile_attribution(self.root / "Windows.old" / "Users" / "kim" / "a.db", root=self.root)
        self.assertEqual([item["sid"] for item in old["sid_candidates"]], ["S-1-5-21-1-2-3-1001"])


class EarlierInstallationSidTests(CollectorTestCase):
    def test_user_hive_gets_the_sid_of_its_own_installation(self) -> None:
        """A new installation creates new account SIDs; ``Windows.old\\Users\\kim`` belongs to the ProfileList of
        ``Windows.old\\Windows``, not to that of the running Windows."""
        from rapidtriage.artifacts.windows.registry import RegistryCollectionContext

        def profile_list(machine: int) -> bytes:
            root = Key("ROOT")
            profile = root.path(f"Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-21-{machine}-2-3-1001")
            profile.value("ProfileImagePath", 2, sz("C:\\Users\\kim"))
            return HiveWriter().build(root)

        write_hive(self.root, "Windows/System32/config/SOFTWARE", profile_list(2))
        context = RegistryCollectionContext(self.root)
        hives = {
            folder: write_hive(self.root, f"{folder}Users/kim/NTUSER.DAT", HiveWriter().build(Key("ROOT")))
            for folder in ("", "Windows.old/")
        }
        found = {folder: context.user_sid_for_hive(path)[0] for folder, path in hives.items()}
        self.assertEqual(found, {"": "S-1-5-21-2-2-3-1001", "Windows.old/": ""})
        write_hive(self.root, "Windows.old/Windows/System32/config/SOFTWARE", profile_list(1))
        context = RegistryCollectionContext(self.root)
        self.assertEqual(context.user_sid_for_hive(hives["Windows.old/"])[0], "S-1-5-21-1-2-3-1001")


class NetworkKeyClassificationTests(unittest.TestCase):
    def test_only_the_network_key_of_a_user_is_a_mapped_drive(self) -> None:
        """Mapped drives are ``HKCU\\Network\\<letter>``; ``Control\\Network\\{4D36E972-...}`` lists network adapters."""
        from rapidtriage.artifacts.windows.registry.user_activity import (
            classify_user_activity_key,
        )

        adapter = "Control\\Network\\{4D36E972-E325-11CE-BFC1-08002BE10318}\\{5D95F948}\\Connection"
        self.assertIsNone(classify_user_activity_key(f"HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\{adapter}"))
        for user in ("HKEY_CURRENT_USER", "HKEY_USERS\\S-1-5-21-1-2-3-1001"):
            found = classify_user_activity_key(f"{user}\\Network\\Z")
            assert found is not None
            self.assertEqual(found["category"], "network-share")


class DomainGroupTests(unittest.TestCase):
    # WHY: public evidence of the format: C value of SAM\\Domains\\Account\\Groups\\00000201 in the hive test_data/SAM of github.com/libyal/winreg-kb.
    GROUP_C = bytes.fromhex(
        "020001000102000007000000910000000000000000000000b000000002000100b00000000800000000000000b80000001c00"
        "000000000000d400000064000000030000000100148090000000a00000001400000044000000020030000200000002c01400"
        "0e00050101010000000000010000000002c01400ffff1f0001010000000000050700000002004c0003000000000014001100"
        "0200010100000000000100000000000018001f000f0001020000000000052000000020020000000018001f000f0001020000"
        "00000005200000002402000001020000000000052000000020020000010200000000000520000000200200004e006f006e00"
        "65004f007200640069006e00610072007900200075007300650072007300f4010000f5010000e9030000"
    ).ljust(380, b"\x00")

    def test_members_of_a_domain_group(self) -> None:
        """winreg-kb "Domains", Groups C value data: RID at 4, descriptors at 32, 44 and 56 relative to offset 68; the
        member array has room for 25 RIDs and three are in use."""
        self.assertEqual(
            decode_sam_group_c(self.GROUP_C),
            {"rid": 513, "group_name": "None", "comment": "Ordinary users", "member_count": 3, "member_rids": [500, 501, 1001]},
        )


class MergedFreeCellTests(CollectorTestCase):
    @staticmethod
    def cell(payload: bytes, *, free: bool = False) -> bytes:
        size = -(-(len(payload) + 4) // 8) * 8
        return struct.pack("<i", size if free else -size) + payload.ljust(size - 4, b"\x00")

    @staticmethod
    def with_free_bin(hive: bytes, cells: bytes) -> bytes:
        """``hive`` with one more bin that is a single free cell holding ``cells``."""
        size = 4096 - 32
        body = struct.pack("<i", size) + cells[4:].ljust(size - 4, b"\x00")
        header = b"hbin" + struct.pack("<2I", len(hive) - 4096, 4096) + bytes(20)
        blob = bytearray(hive + header + body)
        struct.pack_into("<I", blob, 0x28, len(blob) - 4096)
        checksum = 0
        for (word,) in struct.iter_unpack("<I", blob[:0x1FC]):
            checksum ^= word
        struct.pack_into("<I", blob, 0x1FC, checksum)
        return bytes(blob)

    def test_cells_inside_a_joined_free_cell_are_listed(self) -> None:
        """regf "Unallocated cell": adjacent unallocated cells are coalesced, "this is why a single unallocated cell may
        contain multiple remnant records"; yarp RegistryRecover.py scans the whole free cell for nk and vk."""

        def vk(name: bytes, value_type: int = REG_DWORD) -> bytes:
            return b"vk" + struct.pack("<HIIIHH", len(name), 0x80000004, 7, value_type, 1, 0) + name

        nk = bytearray(b"nk" + struct.pack("<HQ", 0x20, UNIX_EPOCH_FILETIME + 10_000_000) + bytes(64))
        struct.pack_into("<H", nk, 0x48, 4)
        cells = [
            self.cell(vk(b"First"), free=True),
            self.cell(bytes(nk) + b"Gone"),
            self.cell(b"\x01" * 20),
            self.cell(vk(b"Second"), free=True),
            self.cell(vk(b"BadType", 0x12345)),
            self.cell(b"text vk inside a string"),
        ]
        plain = HiveWriter().build(Key("ROOT"))
        blob = self.with_free_bin(plain, b"".join(cells))
        hive = write_hive(self.root, "SOFTWARE", blob)
        for engine in engines():
            with self.subTest(engine):
                opened = open_engine(blob, engine)
                try:
                    found, stats = iter_registry_free_cell_candidates(opened)
                finally:
                    opened.close()
                self.assertEqual(
                    [(item["name"], item["cell_scan_method"]) for item in found],
                    [("First", "hbin-walk"), ("Gone", "merged-free-cell"), ("Second", "merged-free-cell")],
                )
                self.assertEqual(found[1]["cell_offset"], len(plain) + 32 + len(cells[0]))
                self.assertEqual(found[1]["last_written_at"], "1970-01-01T00:00:01+00:00")
                self.assertEqual((stats["merged_free_nk"], stats["merged_free_vk"]), (1, 1))
        rows = [
            record.details["name"] for record in collect_registry_hive(hive) if record.artifact_type == "registry-deleted-cell-candidate"
        ]
        self.assertEqual(rows, ["First", "Gone", "Second"])

    def test_cells_inside_a_cell_that_was_joined_twice_are_listed(self) -> None:
        """A cell joined with its right neighbour covers it with its size; its own left neighbour then absorbs both. yarp
        RegistryRecover.py goes on right after the name of a record: it finds 203,765 records in the COMPONENTS hive of
        the CFReDS 2015 "Data Leakage Case" PC image, 61,349 of them before this rule."""

        def vk(name: bytes) -> bytes:
            return b"vk" + struct.pack("<HIIIHH", len(name), 0x80000004, 7, REG_DWORD, 1, 0) + name

        left, middle, right = (self.cell(vk(name), free=True) for name in (b"Left", b"Middle", b"Right"))
        joined = struct.pack("<i", len(middle) + len(right)) + middle[4:] + right
        blob = self.with_free_bin(HiveWriter().build(Key("ROOT")), left + joined)
        for engine in engines():
            with self.subTest(engine):
                opened = open_engine(blob, engine)
                try:
                    found, _stats = iter_registry_free_cell_candidates(opened)
                finally:
                    opened.close()
                self.assertEqual([item["name"] for item in found], ["Left", "Middle", "Right"])

    def test_a_components_hive_lists_a_part_of_its_deleted_cells_and_says_so(self) -> None:
        """CFReDS "Data Leakage Case" (2015) PC image: COMPONENTS has 203,668 deleted cells (yarp: 203,765), all other hives
        about 3,500. Only COMPONENTS is limited; cells with their own free cell come before those of a joined one."""

        def vk(name: bytes) -> bytes:
            return self.cell(b"vk" + struct.pack("<HIIIHH", len(name), 0x80000004, 7, REG_DWORD, 1, 0) + name, free=True)

        blob = self.with_free_bin(HiveWriter().build(Key("ROOT")), vk(b"First") + vk(b"Joined"))
        blob = self.with_free_bin(blob, vk(b"Second") + vk(b"Last"))
        for name in ("COMPONENTS", "SOFTWARE"):
            write_hive(self.root, name, blob)
        with patch("rapidtriage.artifacts.windows.registry.provider.MAX_COMPONENTS_RECOVERY_CELLS", 2):
            records = list(WindowsRegistryProvider().collect(self.root))
        for artifact_type in ("registry-deleted-cell-candidate", "registry-value-recovery-candidate"):
            rows = [(Path(row.path).name, row.details["name"]) for row in records if row.artifact_type == artifact_type]
            self.assertEqual(
                rows,
                [("COMPONENTS", "First"), ("COMPONENTS", "Second")]
                + [("SOFTWARE", name) for name in ("First", "Joined", "Second", "Last")],
            )
        hives = {Path(row.path).name: row.details for row in records if row.artifact_type == "registry-hive"}
        walk = hives["COMPONENTS"]["native_walk"]
        self.assertEqual((walk["free_cell_candidate_count"], walk["free_cell_shown_count"]), (4, 2))
        self.assertIn("4개를 찾았고 그중 2개만", hives["COMPONENTS"]["deleted_cell_row_disclosure"])
        self.assertNotIn("deleted_cell_rows_truncated", hives["SOFTWARE"])
        summary = records[-1].details
        self.assertEqual((summary["deleted_cell_found_count"], summary["deleted_cell_candidate_count"]), (8, 6))
        self.assertEqual([(row["found"], row["shown"]) for row in summary["deleted_cell_row_limits"]], [(4, 2)])

    def test_the_summary_does_not_keep_every_deleted_cell_row(self) -> None:
        """CFReDS "Data Leakage Case" (2015) PC image: COMPONENTS alone gives more than 100,000 deleted cell rows of 8 KB;
        the collector kept each one for the summary and ended with MemoryError at 1.5 GB."""
        free = [
            self.cell(b"vk" + struct.pack("<HIIIHH", 4, 0x80000004, 7, REG_DWORD, 1, 0) + b"Old%d" % index, free=True)
            for index in range(3)
        ]
        write_hive(self.root, "SOFTWARE", self.with_free_bin(HiveWriter().build(Key("ROOT")), b"".join(free)))
        alive: list[weakref.ref] = []
        summary = {}
        for record in WindowsRegistryProvider().collect(self.root):
            if record.artifact_type in {"registry-deleted-cell-candidate", "registry-value-recovery-candidate"}:
                alive.append(weakref.ref(record))
            elif record.artifact_type == "registry-summary":
                summary = record.details
                self.assertEqual([ref() for ref in alive], [None] * 6)
        self.assertEqual([row["name"] for row in summary["deleted_cell_candidates"]], ["Old0", "Old1", "Old2"])
        self.assertEqual([row["value_type"] for row in summary["value_recovery_candidates"]], ["REG_DWORD"] * 3)
        self.assertEqual(summary["summary_list_totals"]["value_recovery_candidates"], 3)
        self.assertEqual([item["count"] for item in summary["native_report_grade_status_counts"]], [3])


class CollectorLimitTests(CollectorTestCase):
    def test_every_app_package_folder_has_a_row(self) -> None:
        """Windows keeps one folder per user and package below ``AppData\\Local\\Packages``; five users pass 500 folders."""
        from rapidtriage.artifacts.windows.system import (
            collect_activity_notification_uwp_artifacts,
        )

        for user in ("kim", "lee"):
            for number in range(260):
                (self.root / f"Users/{user}/AppData/Local/Packages/App{number:03}_8wekyb3d8bbwe").mkdir(parents=True)
        rows = [record.details for record in collect_activity_notification_uwp_artifacts(self.root)]
        self.assertEqual(len(rows), 520)
        self.assertEqual({row["profile_attribution"]["profile_name"] for row in rows}, {"kim", "lee"})
        self.assertEqual(rows[-1]["profile_attribution"]["relative_path"], str(Path("AppData/Local/Packages/App259_8wekyb3d8bbwe")))

    def test_every_recall_snapshot_has_a_row(self) -> None:
        """Recall takes a snapshot every few seconds; 2,000 files are a few hours."""
        from rapidtriage.artifacts.windows.system.recall import (
            collect_windows_recall_artifacts,
        )

        store = self.root / "Users/kim/AppData/Local/CoreAIPlatform.00/UKP/{1}"
        (store / "ImageStore").mkdir(parents=True)
        (store / "ukg.db").write_bytes(b"")
        for number in range(2_001):
            (store / f"ImageStore/{number}.jpg").write_bytes(b"\xff\xd8\xff\xd9")
        rows = list(collect_windows_recall_artifacts(self.root))
        self.assertEqual((len(rows), rows[-1].artifact_type), (2_002, "windows-recall-database"))

    def test_recall_snapshots_have_no_extension_and_other_pictures_are_not_recall(self) -> None:
        """TotalRecall (totalrecall_original_2024/totalrecall.py) renames each file of ImageStore to add ``.jpg``."""
        from rapidtriage.artifacts.windows.system.recall import windows_recall_path_role

        root = Path("cases/recall")
        expected = {
            "Users/kim/AppData/Local/CoreAIPlatform.00/UKP/{1}/ImageStore/1b2c": "snapshot",
            "Users/kim/Pictures/product-recall.png": "",
            "Users/kim/Pictures/a.png": "",
        }
        self.assertEqual({name: windows_recall_path_role(root / name, root) for name in expected}, expected)


if __name__ == "__main__":
    unittest.main()
