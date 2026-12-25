"""The smaller indexes of a run (columnar sidecar, media groups) against the rows they were built from."""

from __future__ import annotations

import tempfile
import unittest
from collections.abc import Iterator
from importlib.util import find_spec
from pathlib import Path

from rapidtriage.api.app.media_similar import MediaEntry, MediaIndex, media_groups
from rapidtriage.core.artifact_store import ARTIFACT_RECORD_SCHEMA
from rapidtriage.core.columnar_store import write_parquet_artifacts


@unittest.skipUnless(find_spec("pyarrow"), "needs the columnar extra")
class ColumnarSidecarTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = Path(temp.name) / "rows.parquet"

    def records(self, count: int) -> Iterator[dict[str, object]]:
        for index in range(count):
            yield {
                "schema": ARTIFACT_RECORD_SCHEMA, "artifact_id": f"C:S:eventlog:{index:012d}", "artifact_family": "windows-eventlog",
                "artifact_type": "eventlog-event", "parser": "test", "parser_version": "1",
                "source": {"case_id": "C", "source_id": "S", "source_path": "a.evtx", "offset": None if index < count // 2 else index, "length": 128, "hashes": {}},
                "confidence": 0.5, "validation_required": True, "commercial_grade_ready": False,
                "commercial_grade_blockers": ["b"], "legal_limitations": ["l"], "fields": {"record_id": index},
            }

    def test_offsets_that_start_in_a_later_row_group_are_kept(self) -> None:
        self.assertEqual(write_parquet_artifacts(self.records(6), output_path=self.store, row_group_size=3).record_count, 6)
        import pyarrow.parquet as pq

        rows = pq.read_table(self.store).to_pylist()
        self.assertEqual([row["offset"] for row in rows], [None, None, None, 3, 4, 5])


class MediaGroupTests(unittest.TestCase):
    def test_an_unknown_capture_time_is_no_day(self) -> None:
        times = ("2024:05:01 10:00:00", "2024-05-01T11:00:00+00:00", "0000:00:00 00:00:00", ":  :     :  :", "")
        entries = [MediaEntry(number, f"/{number}.jpg", "media-image", None, "", "", text) for number, text in enumerate(times)]
        groups = media_groups(MediaIndex(key=(), entries=entries), "date", None)["groups"]
        self.assertEqual([(group["key"], group["count"]) for group in groups], [("2024-05-01", 2), ("", 3)])


if __name__ == "__main__":
    unittest.main()
