"""Unit tests for the 설치 프로그램 API-time aggregation (rapidtriage/core/installed_programs.py)
and its run-output scan cache (rapidtriage/api/app/routes_installed_programs.py): synthetic rows only."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.api.app import routes_installed_programs as routes
from rapidtriage.core.installed_programs import (
    STATUS_INSTALLED,
    STATUS_TRACE_ONLY,
    build_installed_program_rows,
    build_installed_program_summary,
    filter_installed_program_rows,
)

# WHY: synthetic artifact rows only -- one user-installed program, one Microsoft system component, both
# with a matching execution-trace row, plus one trace-only (unmatched) row.
REGISTRY_ROWS = [
    {
        "display_name": "AnyDesk",
        "publisher": "AnyDesk Software GmbH",
        "install_location": r"C:\Program Files\AnyDesk\AnyDesk.exe",
        "install_date": "2024-01-01",
    },
    {
        "display_name": "Windows SDK",
        "publisher": "Microsoft Corporation",
        "install_location": r"C:\Program Files\Windows Kits\sdk.exe",
        "install_date": "2024-01-02",
    },
]
EXECUTION_ROWS = [
    {
        "artifact_type": "amcache-schema-row",
        "executable_path": r"C:\Program Files\AnyDesk\AnyDesk.exe",
        "run_counter": 3,
        "timestamp": "2024-02-01T00:00:00Z",
    },
    {
        "artifact_type": "amcache-schema-row",
        "executable_path": r"C:\Program Files\Windows Kits\sdk.exe",
        "run_counter": 1,
        "timestamp": "2024-02-02T00:00:00Z",
    },
    {
        "artifact_type": "amcache-schema-row",
        "executable_path": r"C:\Portable\tool.exe",
        "run_counter": 2,
        "timestamp": "2024-02-03T00:00:00Z",
    },
]


class BuildInstalledProgramSummaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rows = build_installed_program_rows(REGISTRY_ROWS, EXECUTION_ROWS)

    def test_system_components_left_out_by_default(self) -> None:
        summary = build_installed_program_summary(self.rows)
        # WHY: AnyDesk (installed artifact row) + the trace-only portable tool; Windows SDK (Microsoft) is hidden.
        self.assertEqual(summary["total"], 2)
        self.assertEqual(summary["hidden_system_component_count"], 1)

    def test_include_system_counts_every_row(self) -> None:
        summary = build_installed_program_summary(self.rows, include_system=True)
        self.assertEqual(summary["total"], 3)
        self.assertEqual(summary["hidden_system_component_count"], 1)

    def test_status_counts_split_installed_and_trace_only(self) -> None:
        summary = build_installed_program_summary(self.rows)
        by_status = {item["status"]: item["count"] for item in summary["status_counts"]}
        self.assertEqual(by_status.get(STATUS_INSTALLED), 1)
        self.assertEqual(by_status.get(STATUS_TRACE_ONLY), 1)

    def test_risk_tag_counts_match_remote_access_keyword(self) -> None:
        summary = build_installed_program_summary(self.rows)
        by_tag = {item["tag"]: item["count"] for item in summary["risk_tag_counts"]}
        self.assertEqual(by_tag.get("외부 접속·파일 전송 가능"), 1)


class FilterInstalledProgramRowsTests(unittest.TestCase):
    def test_hides_system_components_unless_included(self) -> None:
        rows = build_installed_program_rows(REGISTRY_ROWS, EXECUTION_ROWS)
        visible = filter_installed_program_rows(rows)
        self.assertTrue(all(not row.is_system_component for row in visible))
        self.assertEqual(len(filter_installed_program_rows(rows, include_system=True)), len(rows))


class InstalledProgramsRowsCacheTests(unittest.TestCase):
    def setUp(self) -> None:
        routes._INSTALLED_PROGRAMS_CACHE.clear()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.output = Path(self.tmp.name) / "artifacts.jsonl"
        self.output.write_text("{}\n", encoding="utf-8")

    def test_unchanged_outputs_are_scanned_once_and_a_changed_output_is_scanned_again(self) -> None:
        scans = mock.Mock(return_value=[])
        with (
            mock.patch.object(routes, "get_output_path", return_value=str(self.output)),
            mock.patch.object(routes, "_scan_installed_program_rows", scans),
        ):
            routes._installed_program_rows(object(), "run-a")
            routes._installed_program_rows(object(), "run-a")
            self.assertEqual(scans.call_count, 1)
            self.output.write_text("{}\n{}\n", encoding="utf-8")
            routes._installed_program_rows(object(), "run-a")
            self.assertEqual(scans.call_count, 2)

    def test_prefetch_output_changes_the_cached_trace_only_programs(self) -> None:
        pf = self.output.with_name("prefetch.json")
        store = mock.Mock()
        paths = {"artifacts_windows-prefetch": pf}
        store.output_path.side_effect = lambda _, name: paths[name]
        store.read_output.side_effect = lambda _, name: json.loads(paths[name].read_text(encoding="utf-8"))
        for name in ("lab.exe", "second.exe"):
            details = {"executable_hint": name, "run_count": 4}
            pf.write_text(json.dumps({"artifacts": [{"artifact_type": kind, "details": details}
                                                     for kind in ("prefetch-file", "prefetch-reference")]}), encoding="utf-8")
            rows, unread = routes._installed_program_rows(store, "prefetch-only")
            self.assertEqual(unread, {})
            self.assertEqual([(r.name, r.status, r.run_count, r.linked_trace_count) for r in rows],
                             [(name[:-4], STATUS_TRACE_ONLY, 4, 1)])

    def test_prefetch_rows_can_change_or_disappear_without_a_new_preview(self) -> None:
        preview = self.output.with_suffix(".json")
        preview.write_text(json.dumps({"records_file": self.output.name, "record_count": 1}), encoding="utf-8")
        store = mock.Mock()
        store.output_path.side_effect = lambda _, name: {"artifacts_windows-prefetch": preview}[name]
        store.read_output.side_effect = lambda run, name: json.loads(store.output_path(run, name).read_text(encoding="utf-8"))

        for name in ("first", "second"):
            row = {"artifact_type": "prefetch-file", "details": {"executable_hint": f"{name}.exe", "run_count": 1}}
            self.output.write_text(json.dumps(row) + "\n", encoding="utf-8")
            rows, unread = routes._installed_program_rows(store, "stream")
            self.assertEqual(unread, {})
            self.assertEqual([r.name for r in rows], [name])

        self.output.unlink()
        rows, unread = routes._installed_program_rows(store, "stream")
        self.assertEqual(rows, [])
        self.assertIn("windows-prefetch", unread)

    def test_the_cache_keeps_a_bounded_number_of_runs(self) -> None:
        with (
            mock.patch.object(routes, "get_output_path", return_value=str(self.output)),
            mock.patch.object(routes, "_scan_installed_program_rows", return_value=[]),
        ):
            for index in range(routes._INSTALLED_PROGRAMS_CACHE_MAX + 3):
                routes._installed_program_rows(object(), f"run-{index}")
        self.assertEqual(len(routes._INSTALLED_PROGRAMS_CACHE), routes._INSTALLED_PROGRAMS_CACHE_MAX)


if __name__ == "__main__":
    unittest.main()
