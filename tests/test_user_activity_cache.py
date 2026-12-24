from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.api.app import routes_user_activity as routes


class ActivityRowsCacheTests(unittest.TestCase):
    def setUp(self) -> None:
        routes._ACTIVITY_CACHE.clear()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.output = Path(self.tmp.name) / "artifacts.jsonl"
        self.output.write_text("{}\n", encoding="utf-8")

    def test_unchanged_outputs_are_scanned_once_and_a_changed_output_is_scanned_again(self) -> None:
        scans = mock.Mock(return_value=([], {}, []))
        with (
            mock.patch.object(routes, "get_output_path", return_value=str(self.output)),
            mock.patch.object(routes, "_scan_activity_rows", scans),
        ):
            routes._activity_rows(object(), "run-a")
            routes._activity_rows(object(), "run-a")
            self.assertEqual(scans.call_count, 1)
            self.output.write_text("{}\n{}\n", encoding="utf-8")
            routes._activity_rows(object(), "run-a")
            self.assertEqual(scans.call_count, 2)

    def test_the_cache_keeps_a_bounded_number_of_runs(self) -> None:
        with (
            mock.patch.object(routes, "get_output_path", return_value=str(self.output)),
            mock.patch.object(routes, "_scan_activity_rows", return_value=([], {}, [])),
        ):
            for index in range(routes._ACTIVITY_CACHE_MAX + 3):
                routes._activity_rows(object(), f"run-{index}")
        self.assertEqual(len(routes._ACTIVITY_CACHE), routes._ACTIVITY_CACHE_MAX)


if __name__ == "__main__":
    unittest.main()
