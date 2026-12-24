"""Synthetic (no real case data) registry/execution rows for the 설치 프로그램 (installed-programs)
reference view: rapidtriage/core/installed_programs.py."""

from __future__ import annotations

import unittest

from rapidtriage.core.installed_programs import (
    MATCH_EXACT_PATH,
    MATCH_INSTALL_FOLDER,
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

    def test_file_and_key_times_are_not_reported_as_the_last_run(self) -> None:
        registry_rows = [{"display_name": "Tool", "install_location": r"C:\Tools\tool.exe"}]
        path = {"executable_path": r"C:\Tools\tool.exe"}
        execution_rows = [
            {**path, "artifact_type": "shimcache-schema-entry", "timestamp": "2024-05-01T00:00:00Z"},
            {**path, "artifact_type": "amcache-schema-row", "timestamp": "2024-06-01T00:00:00Z"},
            {**path, "artifact_type": "bam-schema-entry", "timestamp": "2023-01-01T00:00:00Z"},
        ]
        row = build_installed_program_rows(registry_rows, execution_rows)[0]
        self.assertEqual((row.last_run, row.linked_trace_count), ("2023-01-01T00:00:00Z", 3))
        self.assertEqual(build_installed_program_rows(registry_rows, execution_rows[:2])[0].last_run, "")

    def test_install_folder_joins_the_programs_below_it(self) -> None:
        registry_rows = [{"display_name": "AnyDesk", "install_location": "C:\\Program Files\\AnyDesk\\"}]
        execution_rows = [
            {
                "artifact_type": "bam-schema-entry",
                "executable_path": r"\Device\HarddiskVolume3\Program Files\AnyDesk\AnyDesk.exe",
                "timestamp": "2024-01-01T00:00:00Z",
            },
            {
                "artifact_type": "prefetch-file",
                "executable_hint": "ANYDESK.EXE",
                "executable_reference_path": r"\VOLUME{01d0-aa}\PROGRAM FILES\ANYDESK\ANYDESK.EXE",
                "run_count": 4,
                "timestamp": "2024-01-02T00:00:00Z",
            },
            {"artifact_type": "bam-schema-entry", "executable_path": r"C:\Program Files\AnyDesk2\x.exe"},
        ]
        rows = build_installed_program_rows(registry_rows, execution_rows)
        self.assertEqual((rows[0].match_basis, rows[0].linked_trace_count), (MATCH_INSTALL_FOLDER, 2))
        self.assertEqual((rows[0].last_run, rows[0].run_count), ("2024-01-02T00:00:00Z", 4))
        self.assertEqual([row.name for row in rows[1:]], ["x"])

    def test_shared_folder_and_uninstaller_join_nothing(self) -> None:
        registry_rows = [
            {"display_name": "Loose", "install_location": r"C:\Program Files"},
            {"display_name": "Inno A", "uninstall_string": r"C:\A\unins000.exe"},
        ]
        execution_rows = [{"artifact_type": "bam-schema-entry", "executable_path": r"C:\Program Files\B\unins000.exe"}]
        rows = build_installed_program_rows(registry_rows, execution_rows)
        self.assertEqual([row.match_basis for row in rows[:2]], [MATCH_NONE, MATCH_NONE])

    def test_one_launch_seen_by_two_sources_is_counted_once(self) -> None:
        path = r"C:\T\t.exe"
        execution_rows = [
            {"artifact_type": "userassist-schema-entry", "executable_path": path, "run_counter": 5},
            {"artifact_type": "prefetch-file", "executable_hint": "T.EXE", "executable_reference_path": path, "run_count": 5},
        ]
        rows = build_installed_program_rows([{"display_name": "T", "install_location": path}], execution_rows)
        self.assertEqual((len(rows), rows[0].run_count), (1, 5))

    def test_msi_product_is_listed_once(self) -> None:
        registry_rows = [
            {"display_name": "Pkg", "display_version": "1.0", "program_key": "{GUID}"},
            {"display_name": "Pkg", "display_version": "1.0", "state_source": "msi-product"},
            {"display_name": "Other", "display_version": "1.0", "state_source": "msi-product"},
        ]
        self.assertEqual([row.name for row in build_installed_program_rows(registry_rows, [])], ["Pkg", "Other"])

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
