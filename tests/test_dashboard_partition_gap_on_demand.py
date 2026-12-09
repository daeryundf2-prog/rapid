"""On-demand partition-gap lines for a run analysed before the feature landed (N21).

Reuses test_partition_gap_report.py's synthetic MBR image builder: a stored e01 payload with a
partition_table but no partition_gap_report computes the lines via
rapidtriage.core.e01_native.partition_gap_facts, caches them in-process per (run_id, output file
mtime), and never writes to the evidence.
"""

from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.api.app import dashboard
from rapidtriage.core import e01_native
from tests.test_partition_gap_report import _mbr_image


def _synthetic_image(tmp_dir: str) -> tuple[Path, list[dict[str, object]]]:
    total_sectors = 300
    data = _mbr_image(total_sectors, part_start=100, part_count=50)
    path = Path(tmp_dir) / "synthetic.dd"
    path.write_bytes(bytes(data))
    handle = e01_native.RawMediaHandle(path)
    try:
        partitions, _sector_size = e01_native.native_partition_table(handle)
    finally:
        handle.close()
    return path, partitions


class OnDemandPartitionGapLinesTests(unittest.TestCase):
    def setUp(self) -> None:
        dashboard._PARTITION_GAP_CACHE.clear()

    def test_computes_lines_when_no_stored_report_and_image_is_readable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            image, partitions = _synthetic_image(tmp_dir)
            output_path = Path(tmp_dir) / "rapidtriage-e01.json"
            output_path.write_text("{}", encoding="utf-8")
            payload = {"partition_table": partitions, "source_path": str(image)}

            lines = dashboard._partition_gap_lines(payload, run_id="run-1", output_path=output_path)

        self.assertTrue(lines)
        self.assertIn("파티션 밖 영역", lines[0])

    def test_stored_report_is_used_as_is_without_touching_the_image(self) -> None:
        payload = {
            "partition_table": [{"start_sector": 1}],
            "source_path": "/does/not/exist.dd",
            "partition_gap_report": {"lines": ["파티션 밖 영역 섹터 1–9 (4.5 KB): 빈 영역 — 데이터 없음"]},
        }
        lines = dashboard._partition_gap_lines(payload, run_id="run-1", output_path=None)
        self.assertEqual(lines, ["파티션 밖 영역 섹터 1–9 (4.5 KB): 빈 영역 — 데이터 없음"])

    def test_unreadable_image_yields_no_lines_and_no_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            output_path = Path(tmp_dir) / "rapidtriage-e01.json"
            output_path.write_text("{}", encoding="utf-8")
            payload = {"partition_table": [{"start_sector": 100, "sector_count": 50}], "source_path": str(Path(tmp_dir) / "missing.dd")}

            lines = dashboard._partition_gap_lines(payload, run_id="run-1", output_path=output_path)

        self.assertEqual(lines, [])

    def test_result_is_cached_per_run_id_and_output_mtime(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            image, partitions = _synthetic_image(tmp_dir)
            output_path = Path(tmp_dir) / "rapidtriage-e01.json"
            output_path.write_text("{}", encoding="utf-8")
            payload = {"partition_table": partitions, "source_path": str(image)}

            with patch.object(
                e01_native, "partition_gap_facts", wraps=e01_native.partition_gap_facts
            ) as spy:
                first = dashboard._partition_gap_lines(payload, run_id="run-cache", output_path=output_path)
                second = dashboard._partition_gap_lines(payload, run_id="run-cache", output_path=output_path)
                self.assertEqual(first, second)
                self.assertEqual(spy.call_count, 1, "the second call must hit the in-process cache")

                # WHY: a new output mtime (N21 evidence: the run's e01 metadata was rewritten) must invalidate the cache entry.
                time.sleep(0.01)
                output_path.write_text("{\"updated\": true}", encoding="utf-8")
                third = dashboard._partition_gap_lines(payload, run_id="run-cache", output_path=output_path)
                self.assertEqual(third, first)
                self.assertEqual(spy.call_count, 2)

    def test_never_writes_to_the_evidence_image(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            image, partitions = _synthetic_image(tmp_dir)
            before = image.read_bytes()
            output_path = Path(tmp_dir) / "rapidtriage-e01.json"
            output_path.write_text("{}", encoding="utf-8")
            payload = {"partition_table": partitions, "source_path": str(image)}

            dashboard._partition_gap_lines(payload, run_id="run-1", output_path=output_path)

            self.assertEqual(image.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
