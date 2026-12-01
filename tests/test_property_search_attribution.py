"""An indexed artifact hit and its row pointer must belong to the acquisition being searched."""

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from rapidtriage.core.case_db import open_case_database
from rapidtriage.core.run.persist import CASE_DB_FILE_NAME
from rapidtriage.core.search import run_unified_search


class SearchAttributionProperties(unittest.TestCase):
    def check_acquisitions(self, row_counts, import_order):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            db_path = root / CASE_DB_FILE_NAME
            db = open_case_database(db_path)
            summaries = {}
            for acquisition in import_order:
                folder = root / str(acquisition)
                folder.mkdir()
                output = folder / "rows.json"
                rows = [{"artifact_type": "sample", "path": f"{acquisition}/{index}.txt",
                         "details": {"message": "sharedword"}} for index in range(row_counts[acquisition])]
                output.write_text(json.dumps({"artifacts": rows}), encoding="utf-8")
                summary = {"root": str(folder), "output_dir": str(root),
                           "outputs": {"artifacts_sample": str(output), "case_db": str(db_path)}}
                db.import_run_output(summary, case_id="synthetic", hash_files=False)
                summaries[acquisition] = summary
            for acquisition, summary in summaries.items():
                expected = [(f"{acquisition}/{index}.txt", f"/artifacts/{index}") for index in range(row_counts[acquisition])]
                for indexed in (False, True):
                    result = run_unified_search(summary, ["sharedword"], sources=["artifacts"],
                                                include_analysis=False, include_ocr=False, use_case_db=indexed)
                    self.assertEqual(result["backend"], "fts" if indexed else "scan")
                    self.assertCountEqual([(row["path"], row["pointer"]) for row in result["matches"]], expected)

    @settings(max_examples=4, derandomize=True, database=None, deadline=None)
    @given(st.integers(1, 4))
    def test_single_acquisition_returns_matching_index_and_scan_pointers(self, count):
        self.check_acquisitions([count], [0])

    @unittest.skipUnless(importlib.util.find_spec("rapidtriage.core.case_db.run_attribution"),
                         "PR #163 attributes indexed rows to the acquisition")
    @settings(max_examples=8, derandomize=True, database=None, deadline=None)
    @given(st.lists(st.integers(1, 3), min_size=2, max_size=3), st.data())
    def test_import_order_cannot_change_which_output_owns_a_hit(self, counts, data):
        self.check_acquisitions(counts, data.draw(st.permutations(range(len(counts)))))
