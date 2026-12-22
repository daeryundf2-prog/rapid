"""Synthetic (no real case data) registry/execution rows for the 설치 프로그램 (installed-programs)
reference view: rapidtriage/core/installed_programs.py."""

from __future__ import annotations

import unittest

from rapidtriage.core.installed_programs import (
    MATCH_EXACT_PATH,
    MATCH_NAME_ONLY,
    MATCH_NONE,
    RISK_TAG_REMOTE_ACCESS,
    STATUS_INSTALLED,
    STATUS_REMOVED,
    STATUS_TRACE_ONLY,
    build_installed_program_rows,
    hidden_system_component_count,
)


class InstalledProgramRowsTest(unittest.TestCase):
    def test_installed_program_joins_matching_execution_row_by_path(self) -> None:
        registry_rows = [
            {
                "display_name": "AnyDesk",
                "publisher": "AnyDesk Software GmbH",
                "install_date": "2023-01-01",
                "install_location": r"C:\Program Files\AnyDesk\AnyDesk.exe",
                "program_key": "AnyDesk",
            }
        ]
        execution_rows = [
            {
                "artifact_type": "userassist-schema-entry",
                "executable_path": r"C:\Program Files\AnyDesk\AnyDesk.exe",
                "run_counter": 5,
                "timestamp": "2023-02-01T00:00:00Z",
            }
        ]
        rows = build_installed_program_rows(registry_rows, execution_rows)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row.name, "AnyDesk")
        self.assertEqual(row.status, STATUS_INSTALLED)
        self.assertEqual(row.match_basis, MATCH_EXACT_PATH)
        self.assertEqual(row.run_count, 5)
        self.assertEqual(row.last_run, "2023-02-01T00:00:00Z")
        self.assertEqual(row.linked_trace_count, 1)
        self.assertIn(RISK_TAG_REMOTE_ACCESS, row.risk_tags)
        self.assertFalse(row.is_system_component)

    def test_presence_rows_give_no_run_time(self) -> None:
        """Amcache ``timestamp`` is a key's last write and ShimCache's the file's modified time; neither is a run."""
        path = r"C:\Program Files\AnyDesk\AnyDesk.exe"
        registry_rows = [{"display_name": "AnyDesk", "install_location": path}]
        presence = [
            {"artifact_type": kind, "executable_path": path, "timestamp": "2025-01-01T00:00:00+00:00"}
            for kind in ("amcache-schema-row", "shimcache-schema-entry")
        ]
        [row] = build_installed_program_rows(registry_rows, presence)
        self.assertEqual((row.last_run, row.run_count, row.linked_trace_count), ("", 0, 2))
        run = {"artifact_type": "bam-schema-entry", "executable_path": path, "timestamp": "2024-06-01T00:00:00+00:00"}
        [row] = build_installed_program_rows(registry_rows, [*presence, run])
        self.assertEqual((row.last_run, row.linked_trace_count), ("2024-06-01T00:00:00+00:00", 3))

    def test_shimcache_lists_programs_and_not_the_parts_of_windows(self) -> None:
        """NIST CFReDS "Data Leakage Case": ShimCache of a normal Windows 7 holds system files, shell DLLs and setup parts."""
        paths = (
            r"C:\Windows\System32\svchost.exe",
            r"C:\Windows\SysWOW64\shdocvw.dll",
            r"C:\Program Files\Microsoft Office\Office15\msoshext.dll",
            r"C:\Users\INFORM~1\AppData\Local\Temp\GUMA150.tmp\GoogleUpdateSetup.exe",
            r"C:\Program Files\CCleaner\CCleaner64.exe",
            r"C:\Users\informant\Downloads\icloudsetup.exe",
        )
        rows = build_installed_program_rows([], [{"artifact_type": "shimcache-schema-entry", "executable_path": path} for path in paths])
        self.assertEqual([(row.name, row.status) for row in rows], [("ccleaner64", STATUS_TRACE_ONLY), ("icloudsetup", STATUS_TRACE_ONLY)])

    def test_removed_program_status_from_explicit_uninstall_evidence(self) -> None:
        registry_rows = [
            {
                "display_name": "Old Backup Tool",
                "publisher": "Example Corp",
                "install_date": "2021-01-01",
                "uninstall_time": "2022-06-01T00:00:00Z",
            }
        ]
        rows = build_installed_program_rows(registry_rows, [])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].status, STATUS_REMOVED)
        self.assertEqual(rows[0].uninstall_time, "2022-06-01T00:00:00Z")
        self.assertEqual(rows[0].match_basis, MATCH_NONE)

    def test_execution_only_row_with_no_registry_row_is_trace_only(self) -> None:
        execution_rows = [
            {
                "artifact_type": "prefetch-file",
                "executable_hint": "oldtool.exe",
                "run_count": 3,
                "timestamp": "2020-05-01T00:00:00Z",
            }
        ]
        rows = build_installed_program_rows([], execution_rows)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row.name, "oldtool")
        self.assertEqual(row.status, STATUS_TRACE_ONLY)
        self.assertEqual(row.run_count, 3)
        self.assertEqual(row.match_basis, MATCH_NAME_ONLY)
        self.assertEqual(row.linked_trace_count, 1)

    def test_system_component_is_flagged_and_counted_as_hidden(self) -> None:
        registry_rows = [
            {
                "display_name": "Windows SDK",
                "publisher": "Microsoft Corporation",
                "install_date": "2023-01-01",
            },
            {
                "display_name": "AnyDesk",
                "publisher": "AnyDesk Software GmbH",
                "install_date": "2023-01-01",
            },
        ]
        rows = build_installed_program_rows(registry_rows, [])
        self.assertEqual(len(rows), 2)
        by_name = {row.name: row for row in rows}
        self.assertTrue(by_name["Windows SDK"].is_system_component)
        self.assertFalse(by_name["AnyDesk"].is_system_component)
        self.assertEqual(hidden_system_component_count(rows), 1)


if __name__ == "__main__":
    unittest.main()
