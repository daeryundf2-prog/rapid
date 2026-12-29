"""Capped evidence lists keep their true count: Prefetch referenced paths and SRUM row candidates."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows.execution import srum_database
from rapidtriage.artifacts.windows.prefetch.review import (
    prefetch_execution_depth_manifest,
)
from rapidtriage.artifacts.windows.srum_ese import analyze_srudb_native


class CappedCandidateCountTests(unittest.TestCase):
    def test_prefetch_manifest_counts_every_referenced_path(self) -> None:
        details = {"referenced_paths": [f"\\VOLUME{{1}}\\F{index}.DLL" for index in range(200)], "referenced_path_count": 250}
        manifest = prefetch_execution_depth_manifest(details)
        self.assertEqual(manifest["referenced_file_metrics"]["referenced_path_count"], 250)
        cited = next(ref for ref in manifest["citation_refs"] if ref["kind"] == "prefetch-reference-candidates")
        self.assertEqual(cited["referenced_path_count"], 250)
        reference = prefetch_execution_depth_manifest({**details, "referenced_path": "\\VOLUME{1}\\F0.DLL"})
        self.assertEqual(reference["referenced_file_metrics"]["referenced_path_count"], 1)

    def test_srum_inventory_discloses_the_row_candidates_it_leaves_out(self) -> None:
        def with_candidates(path: Path, **options: object) -> dict[str, object]:
            native = analyze_srudb_native(path, **options)
            rows = [{"app_id": f"synthetic{index}.exe", "source_offset": 4096 * index} for index in range(25)]
            return {**native, "native_srum_row_candidates": rows}

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "SRUDB.dat"
            path.write_bytes(b"\x00" * 8192)
            with mock.patch.object(srum_database, "analyze_srudb_native", side_effect=with_candidates):
                details = srum_database.build_srum_database_inventory_record(path).details
        self.assertEqual(details["native_srum_row_candidate_count"], 25)
        self.assertEqual(len(details["native_srum_row_candidates"]), 20)
        self.assertEqual(details["native_srum_row_candidates_emitted"], 20)
        self.assertIs(details["native_srum_row_candidates_truncated"], True)


if __name__ == "__main__":
    unittest.main()
