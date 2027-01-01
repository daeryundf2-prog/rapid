import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.execution.registry_export import (
    collect_execution_reg_exports,
)
from rapidtriage.artifacts.windows.registry.reg_export import collect_reg_export
from rapidtriage.artifacts.windows.system.tasks import collect_task_scheduler

CV = r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion"


class ExportFieldsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def task(self, xml):
        path = self.root / "Windows/System32/Tasks/X"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f'<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">{xml}</Task>', encoding="utf-8")
        return next(collect_task_scheduler(self.root)).details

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
        return list(collect_execution_reg_exports(self.root) if execution else collect_reg_export(path))

    def commands(self, text, ansi=False):
        rows = self.registry(text, ansi=ansi)
        return (
            [item["command"] for r in rows for item in r.details.get("persistence_values", [])],
            [item["display_value"] for r in rows for item in r.details.get("normalized_activity_rows", [])],
        )

    def test_order_lists_of_every_history_key(self):
        order = "00,00,00,00,ff,ff,ff,ff"
        name = "report.txt\0".encode("utf-16le").hex(",")
        for key in ["ComDlg32\\LastVisitedPidlMRULegacy", "RecentDocs\\.txt"]:
            rows = self.registry(f'[{CV}\\Explorer\\{key}]\n"MRUListEx"=hex:{order}\n"0"=hex:{name}')
            values = [(item["display_value"], item["mru_position"]) for row in rows for item in row.details.get("normalized_activity_rows", [])]
            self.assertEqual(values, [("report.txt", 0)])

    def test_mru_command(self):
        self.assertEqual(
            self.commands(f'[{CV}\\Run]\n"MRUList"="tool.exe"\n"lab"="two.exe"'),
            (["tool.exe", "two.exe"], ["tool.exe", "two.exe"]),
        )
