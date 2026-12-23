"""The faster paths of a run give what the plain ones give: digests, output listing, worker process rules."""

from __future__ import annotations

import hashlib
import io
import os
import pickle
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core import audit, hash_cache
from rapidtriage.core.provider_progress import CountMessage
from rapidtriage.core.run import artifact_processes
from rapidtriage.core.run.receipt import audited_run_outputs
from rapidtriage.core.stream_digest import BUFFER_BYTES, update_digests

GIB = 1024**3


class StreamDigestTests(unittest.TestCase):
    def test_every_byte_from_the_position_to_the_end_is_hashed(self) -> None:
        for size in (0, 1, BUFFER_BYTES - 1, BUFFER_BYTES, 2 * BUFFER_BYTES + 7):
            data = os.urandom(size)
            with self.subTest(size=size):
                stream = io.BytesIO(b"skip" + data)
                stream.seek(4)
                md5, sha256 = hashlib.md5(usedforsecurity=False), hashlib.sha256()
                self.assertEqual(update_digests(stream, md5, sha256), size)
                self.assertEqual(sha256.hexdigest(), hashlib.sha256(data).hexdigest())
                self.assertEqual(md5.hexdigest(), hashlib.md5(data, usedforsecurity=False).hexdigest())


class AuditListingTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.output = Path(temp.name) / "Out"
        for name in ("b.json", "A.json", "live.json", "sub/Deep/x.bin", "sub/a.bin", "한글/메모.txt"):
            path = self.output / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(name, encoding="utf-8")

    def test_the_sweep_lists_every_other_file_once_in_path_order(self) -> None:
        listed = [("b", self.output / "sub" / ".." / "b.json")]
        rows = audited_run_outputs(self.output, listed, live_files=[self.output / "live.json"])
        expected = sorted(
            path for path in self.output.rglob("*") if path.is_file() and path.name not in {"b.json", "live.json"}
        )
        self.assertEqual(rows[0], listed[0])
        self.assertEqual([path for _label, path in rows[1:]], expected)
        self.assertEqual(
            [label for label, _path in rows[1:]],
            [f"output-file:{path.relative_to(self.output).as_posix()}" for path in expected],
        )

    def test_records_keep_their_order_without_repeats_folders_and_missing_files(self) -> None:
        first, second = self.output / "b.json", self.output / "A.json"
        rows = audit.describe_files(
            [("one", first), ("folder", self.output / "sub"), ("gone", self.output / "gone"), ("two", second), ("one", first)]
        )
        self.assertEqual([(row["label"], row["path"]) for row in rows], [("one", str(first.resolve())), ("two", str(second.resolve()))])
        self.assertEqual(rows[0]["sha256"], hashlib.sha256(b"b.json").hexdigest())
        self.assertEqual(rows[0]["size"], len(b"b.json"))


class WorkerHandOverTests(unittest.TestCase):
    def test_digests_of_a_worker_are_cache_hits_in_the_run(self) -> None:
        self.addCleanup(hash_cache.reset_hash_cache)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "evidence.bin"
            path.write_bytes(b"evidence")
            hash_cache.reset_hash_cache()
            sent: dict = {}
            hashes = hash_cache.compute_hashes_cached(path)
            records = pickle.loads(pickle.dumps(hash_cache.drain_hash_cache_records(sent)))
            self.assertEqual(hash_cache.drain_hash_cache_records(sent)["digests"], {})
            hash_cache.reset_hash_cache()
            hash_cache.absorb_hash_cache_records(records)
            with mock.patch.object(hash_cache, "compute_hashes_fresh", side_effect=AssertionError("read again")):
                self.assertEqual(hash_cache.compute_hashes_cached(path), hashes)

    def test_a_count_message_keeps_its_counts_between_processes(self) -> None:
        message = CountMessage("파일", 3, 10)
        restored = pickle.loads(pickle.dumps(message))
        self.assertEqual((str(restored), restored.label, restored.done, restored.total), (str(message), "파일", 3, 10))


class WorkerProcessCountTests(unittest.TestCase):
    def count(self, *, setting: str = "", free: int = 32 * GIB, queued: int = 40, large: bool = True) -> int:
        with mock.patch.dict(os.environ, {artifact_processes.ARTIFACT_PROCESSES_ENV: setting}), mock.patch.object(
            artifact_processes, "available_memory_bytes", return_value=free
        ), mock.patch.object(artifact_processes.sys, "version_info", (3, 12)):
            return artifact_processes.worker_process_count(queued, 8, large_evidence=large)

    def test_free_memory_limits_the_workers(self) -> None:
        self.assertEqual(self.count(), 8)
        self.assertEqual(self.count(free=4 * GIB), 4)
        self.assertEqual(self.count(free=2 * GIB), 0)
        self.assertEqual(self.count(free=0), 0)

    def test_small_evidence_and_the_setting(self) -> None:
        self.assertEqual(self.count(large=False), 0)
        self.assertEqual(self.count(setting="0"), 0)
        self.assertEqual(self.count(setting="1", large=False, free=0), 8)
        with mock.patch.object(artifact_processes.sys, "frozen", True, create=True):
            self.assertEqual(self.count(setting="1"), 0)


if __name__ == "__main__":
    unittest.main()
