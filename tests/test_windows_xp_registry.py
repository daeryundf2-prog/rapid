"""Registry traces that only Windows XP writes, or that sit one key below the usual place.

Formats: XP names the volume of a removable disk ``STORAGE#RemovableMedia#<ParentIdPrefix>&RM#`` in MountedDevices; its file
dialogs keep text paths in ``OpenSaveMRU`` / ``LastVisitedMRU`` with one letter per value; ``ACMru\\<field>\\000`` is the
newest search. RunOnceEx: Microsoft KB 232509 (commands in section subkeys) and KB 232487 (``Depend``).
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.registry import WindowsRegistryProvider
from rapidtriage.artifacts.windows.registry.reg_export import collect_reg_export
from rapidtriage.artifacts.windows.remote_access import WindowsRemoteAccessProvider
from tests.test_parser_quality_registry import (
    REG_BINARY,
    REG_DWORD,
    REG_SZ,
    HiveWriter,
    Key,
    dword,
    sz,
    write_hive,
)

CONFIG = "WINDOWS/system32/config"
EXPLORER = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer"
RUN = "Microsoft\\Windows\\CurrentVersion"
SID = "S-1-5-21-1-2-3-1003"
VOLUME = "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"


class WindowsXpRegistryTests(unittest.TestCase):
    def rows(self, hives: dict[str, Key], artifact_type: str) -> list[dict[str, object]]:
        with tempfile.TemporaryDirectory() as tmp:
            for relative, root in hives.items():
                write_hive(Path(tmp), relative, HiveWriter().build(root))
            return [record.details for record in WindowsRegistryProvider().collect(Path(tmp)) if record.artifact_type == artifact_type]

    def test_drive_letter_of_a_usb_stick_is_found_by_its_parent_id_prefix(self) -> None:
        root = Key("ROOT")
        root.path("Select").value("Current", REG_DWORD, dword(1))
        usbstor = "ControlSet001\\Enum\\USBSTOR"
        for product, serial, prefix in (("Cruzer", "ABC123&0", "7&326659cd&0"), ("Other", "DEF456&0", "7&111111cd&0")):
            root.path(f"{usbstor}\\Disk&Ven_SanDisk&Prod_{product}&Rev_1.00\\{serial}").value("ParentIdPrefix", REG_SZ, sz(prefix))
        device = f"\\??\\STORAGE#RemovableMedia#7&326659cd&0&RM#{VOLUME}"
        root.path("MountedDevices").value("\\DosDevices\\E:", REG_BINARY, device.encode("utf-16-le"))
        devices = self.rows({f"{CONFIG}/system": root}, "windows-usb-device")
        self.assertEqual({row["product"]: row["drive_letters"] for row in devices}, {"Cruzer": ["E:"], "Other": []})
        mount = self.rows({f"{CONFIG}/system": root}, "windows-mounted-device")[0]
        self.assertEqual(
            (mount["removable_usb"], mount["usb_serial_number"], mount["usb_vendor"], mount["usb_product"]),
            (True, "ABC123&0", "SanDisk", "Cruzer"),
        )

    def test_user_hive_below_documents_and_settings_names_its_user(self) -> None:
        software = Key("ROOT")
        software.path(f"Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\{SID}").value(
            "ProfileImagePath", REG_SZ, sz("%SystemDrive%\\Documents and Settings\\bob")
        )
        user = Key("ROOT")
        user.path("Software\\Microsoft\\Internet Explorer\\TypedURLs").value("url1", REG_SZ, sz("http://a.example/"))
        hives = {f"{CONFIG}/software": software, "Documents and Settings/bob/NTUSER.DAT": user}
        self.assertEqual([row["user_sid"] for row in self.rows(hives, "registry-user-activity")], [SID])
        del hives[f"{CONFIG}/software"]
        self.assertEqual([row["hive_mount"] for row in self.rows(hives, "registry-user-activity")], ["HKU\\bob"])

    def test_file_dialogs_and_searches_of_windows_xp(self) -> None:
        user = Key("ROOT")
        user.path(f"{EXPLORER}\\ComDlg32\\OpenSaveMRU\\txt").value("a", REG_SZ, sz("E:\\old.txt")).value(
            "b", REG_SZ, sz("E:\\견적.txt")
        ).value("MRUList", REG_SZ, sz("ba"))
        user.path(f"{EXPLORER}\\ComDlg32\\LastVisitedMRU").value("a", REG_BINARY, sz("NOTEPAD.EXE") + sz("E:\\secret")).value(
            "MRUList", REG_SZ, sz("a")
        )
        user.path("Software\\Microsoft\\Search Assistant\\ACMru\\5603").value("000", REG_SZ, sz("newest")).value(
            "001", REG_SZ, sz("older")
        )
        rows = self.rows({"Documents and Settings/bob/NTUSER.DAT": user}, "registry-user-activity")
        self.assertEqual(
            {(row["user_activity_category"], row["activity_value"], row["mru_position"], bool(row["timestamp"])) for row in rows},
            {
                ("file-dialog-mru", "E:\\old.txt", 1, False),
                ("file-dialog-mru", "E:\\견적.txt", 0, True),
                ("file-dialog-folder-mru", "E:\\secret", 0, True),
                ("search-assistant", "newest", 0, True),
                ("search-assistant", "older", 1, False),
            },
        )
        self.assertEqual([row["program"] for row in rows if "program" in row], ["NOTEPAD.EXE"])


class RunKeyTests(unittest.TestCase):
    def test_exported_string_cut_at_a_line_break_is_marked(self) -> None:
        key = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        text = f'Windows Registry Editor Version 5.00\r\n\r\n[{key}]\r\n"a"="cmd.exe /c x\r\npowershell -enc AAAA"\r\n"b"="C:\\\\b\\\\"\r\n'
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "run.reg").write_bytes(text.encode("utf-16"))
            [run] = [row.details for row in WindowsRegistryProvider().collect(Path(tmp)) if row.artifact_type == "registry-run-key"]
        self.assertEqual(run["cut_value_names"], ["a"])

    def test_run_once_ex_commands_are_below_the_key(self) -> None:
        root = Key("ROOT")
        root.path(f"{RUN}\\RunOnceEx\\0001").value("", REG_SZ, sz("Section title")).value("a", REG_SZ, sz("||c:\\evil.exe"))
        root.path(f"{RUN}\\RunOnceEx\\0001\\Depend").value("1", REG_SZ, sz("c:\\evil.dll"))
        with tempfile.TemporaryDirectory() as tmp:
            write_hive(Path(tmp), "Windows/System32/config/SOFTWARE", HiveWriter().build(root))
            rows = [r.details for r in WindowsRegistryProvider().collect(Path(tmp)) if r.artifact_type == "registry-persistence-entry"]
        self.assertEqual(
            {(str(row["key_path"]).rpartition("RunOnceEx\\")[2], row["command"], row["persistence_category"]) for row in rows},
            {("0001", "||c:\\evil.exe", "RunOnceEx"), ("0001\\Depend", "c:\\evil.dll", "RunOnceEx")},
        )

    def test_exported_expandable_command_is_read_as_text(self) -> None:
        """An export writes REG_EXPAND_SZ as octets: UTF-16LE in version 5.00, the ANSI code page in REGEDIT4."""
        command = "%windir%\\powershell.exe -File C:\\한글.ps1"
        for header, codec, encoding in (("Windows Registry Editor Version 5.00", "utf-16-le", "utf-16"), ("REGEDIT4", "cp949", "cp949")):
            for leaf in ("Run", "RunOnce"):
                octets = ",".join(f"{octet:02x}" for octet in (command + "\0").encode(codec))
                text = f'{header}\r\n\r\n[HKEY_CURRENT_USER\\Software\\{RUN}\\{leaf}]\r\n"a"=hex(2):{octets}\r\n'
                with self.subTest(header=header, leaf=leaf), tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / "run.reg"
                    path.write_bytes(text.encode(encoding))
                    rows = {record.artifact_type: record.details for record in collect_reg_export(path)}
                    self.assertEqual(rows["registry-run-key"]["persistence_values"][0]["command"], command)
                    self.assertIn("suspicious-value:powershell", rows["registry-run-key"]["risk_flags"])
                    self.assertEqual(rows["registry-user-activity"]["normalized_activity_rows"][0]["display_value"], command)


CLIENT = "Software\\Microsoft\\Terminal Server Client"


class RemoteDesktopHistoryTests(unittest.TestCase):
    """``Servers\\<computer>\\UsernameHint`` and the ``Default`` list, whose ``MRU0`` is the newest entry."""

    def destinations(self, root: Path) -> dict[str, dict[str, object]]:
        records = WindowsRemoteAccessProvider().collect(root)
        return {str(r.details["destination"]): r.details for r in records if r.artifact_type == "rdp-destination"}

    def test_user_hive_names_the_computers_and_accounts(self) -> None:
        user = Key("ROOT")
        user.path(f"{CLIENT}\\Servers\\SRV-DC01").value("UsernameHint", REG_SZ, sz("CORP\\관리자"))
        user.path(f"{CLIENT}\\Default").value("MRU0", REG_SZ, sz("10.0.0.9:3390")).value("MRU1", REG_SZ, sz("srv-dc01"))
        with tempfile.TemporaryDirectory() as tmp:
            write_hive(Path(tmp), "Users/alice/NTUSER.DAT", HiveWriter().build(user))
            rows = self.destinations(Path(tmp))
        self.assertEqual(
            {name: (row["username_hint"], row["mru_position"], row["user"], row["timestamp_label"]) for name, row in rows.items()},
            {"SRV-DC01": ("CORP\\관리자", 1, "alice", "last_written"), "10.0.0.9:3390": ("", 0, "alice", "last_written_mru_head")},
        )
        self.assertTrue(all(row["timestamp"] for row in rows.values()))

    def test_export_lists_the_typed_computers_too(self) -> None:
        for header, encoding in (("Windows Registry Editor Version 5.00", "utf-16"), ("REGEDIT4", "cp949")):
            text = (
                f"{header}\r\n\r\n"
                f'[HKEY_CURRENT_USER\\{CLIENT}\\Default]\r\n"MRU0"="10.0.0.9"\r\n\r\n'
                f'[HKEY_CURRENT_USER\\{CLIENT}\\Servers\\srv]\r\n"UsernameHint"="CORP\\\\관리자"\r\n'
            )
            with self.subTest(header=header), tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / "rdp.reg").write_bytes(text.encode(encoding))
                rows = self.destinations(Path(tmp))
                self.assertEqual({name: row["username_hint"] for name, row in rows.items()}, {"10.0.0.9": "", "srv": "CORP\\관리자"})


if __name__ == "__main__":
    unittest.main()
