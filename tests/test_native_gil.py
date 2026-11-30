"""File scans can overlap, while small native operations avoid a GIL handoff per call."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import time
import unittest
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from rapidtriage.core.native_engines import load_engine


class NativeGilTests(unittest.TestCase):
    def assert_no_small_call_convoy(self, work: Callable[[], None]) -> None:
        def timed() -> float:
            start = time.perf_counter()
            work()
            return time.perf_counter() - start

        alone = timed()
        ready = threading.Event()
        stop = threading.Event()

        def compete() -> None:
            ready.set()
            while not stop.is_set():
                pass

        spinner = threading.Thread(target=compete)
        interval = sys.getswitchinterval()
        try:
            # An unnecessary handoff can cost a full switch interval per native call.
            sys.setswitchinterval(0.01)
            spinner.start()
            ready.wait()
            limit = max(0.5, 12 * alone)
            elapsed = timed()
            if elapsed > limit:
                elapsed = min(elapsed, timed())  # tolerate a single scheduling stall
            self.assertLess(elapsed, limit, f"alone={alone:.4f}s, contended={elapsed:.4f}s")
        finally:
            stop.set()
            spinner.join()
            sys.setswitchinterval(interval)

    def test_registry_walk_with_busy_python_thread(self) -> None:
        from rapidtriage.artifacts.windows.registry import RustRegistryHive
        from tests.registry_hive_gen import generate_hive

        engine, reason = load_engine("registry")
        if engine is None:
            self.skipTest(reason)
        hive = RustRegistryHive(generate_hive(3, key_count=300, big_ratio=0), native=engine)

        def walk() -> None:
            for _, key in hive.iter_keys():
                for value in hive.values(key):
                    hive.value_data(value)

        try:
            self.assert_no_small_call_convoy(walk)
        finally:
            hive.close()

    def test_evtx_records_with_busy_python_thread(self) -> None:
        from rapidtriage.artifacts.windows.eventlog import iter_evtx_chunk_record_slots
        from tests.evtx_engine_corpus import iter_mixed_chunks

        engine, reason = load_engine("evtx")
        if engine is None:
            self.skipTest(reason)
        chunk = next(iter(iter_mixed_chunks(1, slack_per_chunk=0)))
        slot = next(iter(iter_evtx_chunk_record_slots(chunk, active=True)))
        decoder = engine.EvtxChunkDecoder(chunk)
        self.assertEqual(decoder.decode_record(slot.relative_offset, slot.declared_size)[0], 0)

        def decode() -> None:
            for _ in range(1600):
                decoder.decode_record(slot.relative_offset, slot.declared_size)

        self.assert_no_small_call_convoy(decode)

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
