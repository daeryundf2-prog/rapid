import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.execution.registry_export import (
    collect_execution_reg_exports,
)
from rapidtriage.artifacts.windows.execution.srum_export import collect_srum_imports
from rapidtriage.artifacts.windows.os_account.reg_hints import parse_registry_hints
from rapidtriage.artifacts.windows.registry.reg_export import collect_reg_export
from rapidtriage.artifacts.windows.system.tasks import collect_task_scheduler
from tests.test_amcache_row_fields import (
    REG_SZ,
    HiveWriter,
    Key,
    build_native_amcache_records,
    sz,
)

CV = r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion"
IE = r"HKEY_CURRENT_USER\Software\Microsoft\Internet Explorer"
AM = r"HKEY_LOCAL_MACHINE\AMCACHE\Root"


class ExportFieldsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def task(self, xml):
        path = self.root / "Windows/System32/Tasks/X"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            f'<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">{xml}</Task>'
        )
        return next(collect_task_scheduler(self.root)).details

    def test_task_data(self):
        row = self.task(
            r'<Data><doc xmlns="urn:lab"><Author>other</Author><Date>2020-01-01</Date><URI>\Archive</URI></doc></Data><Actions><Exec><Command>tool.exe</Command></Exec></Actions>'
        )
        self.assertEqual(
            (
                row["author"],
                row["task_uri"],
                row["task_temporal_profile"]["registration_date"],
            ),
            ("", r"\X", ""),
        )
        row = self.task(
            "<Actions><ComHandler><Data><Command>helper.exe</Command></Data></ComHandler></Actions>"
        )
        self.assertFalse(row["command"])

    def test_task_namespace(self):
        row = self.task(
            r"<RegistrationInfo><URI>\Microsoft\WindowsTools\Lab</URI></RegistrationInfo><Actions><Exec><Command>C:\Users\operator\tool.exe</Command></Exec></Actions>"
        )
        self.assertIn("task-user-writable-path", row["risk_flags"])
        self.assertNotIn("task-microsoft-path-user-payload", row["risk_flags"])

    def registry(self, text, execution=False, ansi=False):
        path = self.root / "export.reg"
        header = "REGEDIT4" if ansi else "Windows Registry Editor Version 5.00"
        path.write_text(f"{header}\n\n{text}\n", encoding="cp949" if ansi else "utf-16")
        return list(
            collect_execution_reg_exports(self.root)
            if execution
            else collect_reg_export(path)
        )

    def commands(self, text, ansi=False):
        rows = self.registry(text, ansi=ansi)
        return (
            [
                item["command"]
                for r in rows
                for item in r.details.get("persistence_values", [])
            ],
            [
                item["display_value"]
                for r in rows
                for item in r.details.get("normalized_activity_rows", [])
            ],
        )

    def test_delete_directives(self):
        self.assertEqual(
            self.commands(
                f'[{CV}\\Run]\n"Lab"=-\n"Text"="-"\n[-{CV}\\RunOnce]\n[{CV}\\Explorer\\TypedPaths]\n"url1"=-'
            ),
            (["-"], ["-"]),
        )

    def test_sections(self):
        self.assertEqual(
            self.commands(
                f'[{CV}\\RunOnceEx]\n"Title"="Label"\n"Flags"=dword:00000001\n[{CV}\\RunOnceEx\\0001]\n@="Install"\n"1"="Setup.exe"\n"Depend"="lib.dll"'
            ),
            (["Setup.exe"], ["Setup.exe"]),
        )

    def test_expand(self):
        command = r"%TEMP%\Report.exe"
        raw = (command + "\0").encode("utf-16le").hex(",")
        self.assertEqual(
            self.commands(f'[{CV}\\Run]\n"Lab"=hex(2):{raw}'), ([command], [command])
        )
        command = r"%TEMP%\한글.exe"
        raw = (command + "\0").encode("cp949").hex(",")
        self.assertEqual(
            self.commands(f'[{CV}\\Run]\n"Lab"=hex(2):{raw}', ansi=True), ([command], [command])
        )

    def test_run_keys_of_other_hives(self):
        for key in [
            r"HKEY_LOCAL_MACHINE\OFFLINE\Microsoft\Windows\CurrentVersion\Run",
            r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx\0001",
        ]:
            with self.subTest(key):
                self.assertEqual(self.commands(f'[{key}]\n"a"="tool.exe"'), (["tool.exe"], ["tool.exe"]))

    def test_key_without_values(self):
        self.assertEqual(self.commands(f"[{IE}\\TypedURLs]"), ([], [f"{IE}\\TypedURLs"]))

    def test_order_lists_of_every_history_key(self):
        order = "00,00,00,00,ff,ff,ff,ff"
        name = "report.txt\0".encode("utf-16le").hex(",")
        for key in ["ComDlg32\\LastVisitedPidlMRULegacy", "RecentDocs\\.txt"]:
            rows = self.registry(f'[{CV}\\Explorer\\{key}]\n"MRUListEx"=hex:{order}\n"0"=hex:{name}')
            values = [
                (item["display_value"], item["mru_position"])
                for row in rows
                for item in row.details.get("normalized_activity_rows", [])
            ]
            self.assertEqual(values, [("report.txt", 0)])

    def test_deleted_accounts(self):
        profiles = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
        name = r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName"
        hints = parse_registry_hints(
            f'[{profiles}\\S-1-5-21-1-2-3-1001]\n[-{profiles}\\S-1-5-21-1-2-3-1002]\n"X"="y"\n[{name}]\n"ComputerName"=-'
        )
        self.assertEqual(hints["profile_sids"], {"S-1-5-21-1-2-3-1001"})
        self.assertEqual(hints["computer_names"], set())

    def test_url_time(self):
        rows = self.registry(
            f'[{IE}\\TypedURLs]\n"url1"="https://a.test"\n[{IE}\\TypedURLsTime]\n"URL1"=hex:00,c0,89,76,45,3c,da,01'
        )
        urls = [v for r in rows for v in r.details.get("normalized_activity_rows", [])]
        self.assertEqual(len(urls), 1)
        self.assertEqual(urls[0]["timestamp"], "2024-01-01T00:00:00+00:00")

    def test_only_unique_typed_url_pairs_have_times(self):
        urls = f'[{IE}\\TypedURLs]\n"url1"="https://a.test"\n"url2"="https://unique.test"'
        times = f'[{IE}\\TypedURLsTime]\n"url1"=hex:01,c0,89,76,45,3c,da,01\n"url2"=hex:00,c0,89,76,45,3c,da,01'
        more = '"url1"="https://b.test"'
        later = '"URL1"=hex:00,ed,ba,77,45,3c,da,01'
        for text, count in (
            (f"{urls}\n{more}\n{times}", 3),
            (f"{times}\n{later}\n{urls}", 2),
            (f"{urls}\n{times}\n[{IE}\\TypedURLs]\n{more}\n[{IE}\\TypedURLsTime]\n{later}", 3),
        ):
            rows = self.registry(text)
            items = [item for row in rows for item in row.details.get("normalized_activity_rows", [])]
            self.assertEqual(len(items), count)
            self.assertEqual([item["timestamp"] for item in items if item.get("timestamp")], ["2024-01-01T00:00:00+00:00"])

    def test_equal_repetition_keeps_the_time(self):
        pair = f'[{IE}\\TypedURLs]\n"url1"="https://a.test"\n[{IE}\\TypedURLsTime]\n"url1"=hex:00,c0,89,76,45,3c,da,01\n'
        items = [item for row in self.registry(pair * 2) for item in row.details.get("normalized_activity_rows", [])]
        self.assertEqual([item.get("timestamp") for item in items], ["2024-01-01T00:00:00+00:00"] * 2)

    def test_unrelated_run(self):
        self.assertEqual(
            self.commands(
                '[HKEY_CURRENT_USER\\Software\\Vendor\\CurrentVersion\\Run]\n"Lab"="viewer.exe"'
            ),
            ([], []),
        )

    def test_mru_command(self):
        self.assertEqual(
            self.commands(f'[{CV}\\Run]\n"MRUList"="tool.exe"\n"lab"="two.exe"'),
            (["tool.exe", "two.exe"], ["tool.exe", "two.exe"]),
        )

    def test_program(self):
        (row,) = self.registry(
            f'[{AM}\\Programs\\abc]\n"0"="Tool"\n"1"="1.0"\n"2"="Publisher"', True
        )
        self.assertEqual(
            [
                row.details.get(k)
                for k in ["program_name", "publisher", "version", "program_id"]
            ],
            ["Tool", "Publisher", "1.0", "abc"],
        )
        (row,) = self.registry(f"[{AM}\\Programs]", True)
        self.assertEqual(row.details["program_id"], "")

    def test_hash_scope(self):
        raw = (31457281).to_bytes(8, "little").hex(",")
        (row,) = self.registry(
            f'[{AM}\\InventoryApplicationFile\\file]\n"FileId"="0000{"a" * 40}"\n"Size"=hex(b):{raw}',
            True,
        )
        self.assertIn("31,457,280", row.details.get("sha1_note", ""))

    def test_optional_flags(self):
        root = Key("ROOT")
        for section, field in [
            ("InventoryDriverBinary", "DriverName"),
            ("InventoryDriverPackage", "Inf"),
            ("InventoryDeviceContainer", "ModelName"),
        ]:
            root.path(f"Root\\{section}\\key").value(field, REG_SZ, sz("sample"))
        path = self.root / "Amcache.hve"
        path.write_bytes(HiveWriter().build(root))
        fields = {
            k: v
            for row in (r.details for r in build_native_amcache_records(path))
            for k, v in row.items()
            if k
            in {"is_connected", "is_active", "driver_in_box", "driver_is_kernel_mode"}
        }
        self.assertEqual(list(fields.values()), [None] * 4)

    def srum(self, **values):
        (self.root / "srum.json").write_text(
            json.dumps([{"AppId": 7, "BytesSent": 0, **values}])
        )
        return next(collect_srum_imports(self.root))

    def test_split_srum_clock(self):
        for fields in ({"날짜": "2024-01-01", "시간": "오후 2:30"}, {"Date": "2024-01-01", "Time": "14:30:00"}):
            row = self.srum(**fields).details
            self.assertEqual(row["timestamp"], "2024-01-01T14:30:00")
            self.assertEqual(row["timestamp_timezone"], "local-unknown")
            self.assertEqual(row["timestamp_status"], "zone-unrecorded")
        row = self.srum(Date="2024-01-01", Time="14:30:00", Timestamp="2024-01-02T09:00:00Z")
        self.assertEqual(row.details["timestamp"], "2024-01-02T09:00:00+00:00")

    def test_user_sid(self):
        self.assertEqual(self.srum(UserSid="S-1-5-18").details["user"], "S-1-5-18")
        row = self.srum(UserSid="S-1-5-18", UserName="operator")
        self.assertEqual(
            (row.details["user"], row.details["user_sid"]), ("operator", "S-1-5-18")
        )
        self.assertEqual(self.srum(UserSid="S-1-5-18", UserName=" ").details["user"], "S-1-5-18")

    def test_app_name(self):
        self.assertEqual(
            self.srum(ExeInfo="  ", ApplicationName="Report.exe").details["app_id"],
            "Report.exe",
        )

    def test_network_schema(self):
        row = self.srum(BytesSent="", BytesRecvd="", UserName="LAB")
        self.assertEqual(row.artifact_type, "srum-network-usage")
        self.assertEqual(row.details["bytes_sent"], "")
        self.assertFalse(row.details["validation_checks"]["has_network_counters"])
        mixed = self.srum(BytesSent="", CpuTime="")
        self.assertEqual(mixed.details["srum_table_family"], "unknown")
        self.assertEqual(mixed.artifact_type, "srum-app-resource-usage")
