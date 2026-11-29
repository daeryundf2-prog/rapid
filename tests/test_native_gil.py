"""Independent EVTX scans should overlap even on a machine with a single CPU."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from rapidtriage.core.native_engines import load_engine


class NativeGilTests(unittest.TestCase):
    def test_two_evtx_scans_overlap(self) -> None:
        engine, reason = load_engine("evtx")
        if engine is None:
            self.skipTest(reason)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "chunks.evtx"
            chunk = b"ElfChnk\0".ljust(65536, b"\0")
            with path.open("wb") as output:
                output.write(b"ElfFile\0".ljust(4096, b"\0"))
                for _ in range(512):
                    output.write(chunk)

            filename = str(path)
            expected = engine.scan_evtx(filename)
            self.assertEqual(len(json.loads(expected)["chunks"]), 512)

            def scan(barrier: threading.Barrier) -> tuple[float, float, str]:
                barrier.wait()
                start = time.perf_counter()
                result = engine.scan_evtx(filename)
                return start, time.perf_counter(), result

            # A Python timeslice between a timestamp and the native call could
            # otherwise look like overlap even if that call held the GIL.
            interval = sys.getswitchinterval()
            overlaps = []
            try:
                sys.setswitchinterval(60)
                with ThreadPoolExecutor(max_workers=2) as pool:
                    for _ in range(3):
                        barrier = threading.Barrier(2)
                        pair = [pool.submit(scan, barrier) for _ in range(2)]
                        (a, b, first), (c, d, second) = [future.result() for future in pair]
                        self.assertEqual(expected, first)
                        self.assertEqual(expected, second)
                        overlap = min(b, d) - max(a, c)
                        overlaps.append(overlap / min(b - a, d - c))
                        if overlaps[-1] >= 0.2:
                            return
            finally:
                sys.setswitchinterval(interval)
            self.fail(f"Native scan intervals did not overlap by 20% in any attempt: {overlaps}")
