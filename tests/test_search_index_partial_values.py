"""Queries over small synthetic runs with partial or unusual recorded values."""

import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.search_index.build import build_search_index, index_meta
from rapidtriage.core.search_index.engine import Budget, QueryRequest, run_query
from rapidtriage.core.search_index.schema import INDEX_FILE_NAME
from tests.search_index_fixture import write_kind


class PartialValueTests(unittest.TestCase):
    def run_dir(self) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return Path(tmp.name)

    def query_rows(self, root, outputs):
        build_search_index(root, {"output_dir": str(root), "outputs": {k: str(p) for k, p in outputs.items()}})
        index = root / INDEX_FILE_NAME
        meta = index_meta(index)
        return lambda q: run_query(index, meta, QueryRequest(q=q), budget=Budget(15))["rows"]

    def test_zero_is_a_recorded_eventdata_value(self):
        root = self.run_dir()
        values = [1, 2, "3", "4", "five", 0, "0", None, ""]
        rows = [{"artifact_type": "eventlog-event", "path": f"/ev/{i}.evtx",
                 "details": {"event_id": 4689, "event_data": {"ExitCode": value}}} for i, value in enumerate(values)]
        query = self.query_rows(root, {"artifacts_eventlog": write_kind(root, "eventlog", rows)})
        for i, value in enumerate(values[:5]):
            with self.subTest(value=value):
                self.assertEqual([r["path"] for r in query(f"data.ExitCode:{value}")], [f"/ev/{i}.evtx"])
        self.assertCountEqual([r["path"] for r in query("data.ExitCode:0")], ["/ev/5.evtx", "/ev/6.evtx"])
