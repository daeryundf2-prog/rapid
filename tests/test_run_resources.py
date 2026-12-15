"""``run_resources`` prop computation: pure buckets, and ``collect_run_resources`` never raises."""

from __future__ import annotations

import unittest
from pathlib import Path

from rapidtriage.core.run_resources import collect_run_resources, cpu_bucket, ram_bucket


class BucketTests(unittest.TestCase):
    def test_cpu_bucket_edges(self) -> None:
        self.assertEqual([cpu_bucket(n) for n in (None, 0, 1, 4, 5, 8, 9, 16, 17, 64)],
                          ["1-4", "1-4", "1-4", "1-4", "5-8", "5-8", "9-16", "9-16", "17+", "17+"])

    def test_ram_bucket_edges(self) -> None:
        gib = 1 << 30
        self.assertEqual(
            [ram_bucket(v) for v in (None, 0, 8 * gib, 16 * gib, 31 * gib, 32 * gib, 63 * gib, 64 * gib)],
            ["unknown", "unknown", "<16G", "16-32G", "16-32G", "32-64G", "32-64G", "64G+"],
        )


class CollectRunResourcesTests(unittest.TestCase):
    def test_every_probe_result_is_used_as_is(self) -> None:
        props = collect_run_resources(
            Path("C:/evidence"),
            Path("D:/out"),
            disk_kind_of=lambda path: "hdd" if "evidence" in str(path) else "ssd",
            cpu_count=lambda: 8,
            total_ram_bytes=lambda: 32 * (1 << 30),
            av_state_of=lambda path: "excluded",
        )
        self.assertEqual(props, {
            "cpu_bucket": "5-8",
            "ram_bucket": "32-64G",
            "source_disk": "hdd",
            "output_disk": "ssd",
            "av_realtime_on_output": "excluded",
        })

    def test_a_raising_probe_reports_unknown_instead_of_failing_the_run(self) -> None:
        def boom(_path: Path) -> str:
            raise OSError("no permission")

        props = collect_run_resources(
            Path("C:/evidence"), Path("D:/out"),
            disk_kind_of=boom,
            cpu_count=lambda: (_ for _ in ()).throw(RuntimeError("no cpu info")),
            total_ram_bytes=lambda: None,
            av_state_of=boom,
        )
        self.assertEqual(props["source_disk"], "unknown")
        self.assertEqual(props["output_disk"], "unknown")
        self.assertEqual(props["av_realtime_on_output"], "unknown")
        self.assertEqual(props["cpu_bucket"], "unknown")
        self.assertEqual(props["ram_bucket"], "unknown")


if __name__ == "__main__":
    unittest.main()
