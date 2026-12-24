"""Installed-program and user-activity views: runs and users the joined views lost or counted twice (synthetic rows)."""

from __future__ import annotations

import unittest

from rapidtriage.core.installed_programs import (
    MATCH_NONE,
    build_installed_program_rows,
)
from rapidtriage.core.user_activity import classify_user


class InstalledProgramJoinTests(unittest.TestCase):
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
        self.assertEqual((rows[0].match_basis, rows[0].linked_trace_count), ("install-folder", 2))
        self.assertEqual((rows[0].last_run, rows[0].run_count), ("2024-01-02T00:00:00Z", 4))
        self.assertEqual(len(rows), 2)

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


class UserActivityUserTests(unittest.TestCase):
    def test_user_a_webcache_row_names_is_direct(self) -> None:
        self.assertEqual(classify_user({"webcache_user": "alice"})[:2], ("alice", True))


if __name__ == "__main__":
    unittest.main()
