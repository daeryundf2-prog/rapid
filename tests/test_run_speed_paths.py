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

from rapidtriage.core import artifact_store, audit, hash_cache
from rapidtriage.core.provider_progress import CountMessage
from rapidtriage.core.review_carryover.rows import _Rows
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
    def count(
        self, ram: int, *, free: int | None = None, cap: int = 0, setting: str = "", queued: int = 40, large: bool = True
    ) -> int:
        with mock.patch.dict(os.environ, {artifact_processes.ARTIFACT_PROCESSES_ENV: setting}), mock.patch.multiple(
            artifact_processes, physical_memory_bytes=lambda: ram, available_memory_bytes=lambda: ram if free is None else free
        ), mock.patch.object(artifact_processes.sys, "version_info", (3, 12)):
            return artifact_processes.worker_process_count(queued, 8, large_evidence=large, memory_cap_bytes=cap)

    def test_the_workers_follow_the_memory_of_the_pc(self) -> None:
        self.assertEqual([self.count(ram * GIB) for ram in (4, 8, 16, 32, 64)], [2, 2, 6, 8, 8])

    def test_little_free_memory_or_a_low_cap_leaves_fewer_workers(self) -> None:
        self.assertEqual(self.count(32 * GIB, free=3 * GIB), 4)
        self.assertEqual(self.count(32 * GIB, free=GIB), 0)
        self.assertEqual(self.count(32 * GIB, cap=2 * GIB), 2)
        self.assertEqual(self.count(0), 0)

    def test_small_evidence_and_the_setting(self) -> None:
        self.assertEqual(self.count(32 * GIB, large=False), 0)
        self.assertEqual(self.count(32 * GIB, setting="0"), 0)
        self.assertEqual(self.count(GIB, setting="1", large=False), 8)
        with mock.patch.object(artifact_processes.sys, "frozen", True, create=True):
            self.assertEqual(self.count(32 * GIB, setting="1"), 0)


class CopyTimeTests(unittest.TestCase):
    """Two runs of one image: only the access and creation time of the extracted copy differ."""

    def rows(self, stamp: str) -> list[dict[str, object]]:
        return [
            {
                "artifact_type": "webshell-candidate", "path": "C:/e/a.aspx",
                "details": {
                    "score": 3,
                    "webshell_timeline_correlation": {
                        "source_modified_at": "2015-03-22", "source_accessed_at": stamp, "source_metadata_changed_at": stamp,
                    },
                },
            },
            {
                "artifact_type": "memory-dump", "path": "C:/e/pagefile.sys",
                "details": {"file_times": {"modified_at": "2015-03-22", "accessed_at": stamp, "changed_at": stamp}},
            },
        ]

    def ids(self, rows: list[dict[str, object]]) -> list[str]:
        payload = artifact_store.attach_artifact_record_contracts({"artifacts": rows}, kind="windows-system", root="C:/e")
        return [row["artifact_record"]["artifact_id"] for row in payload["artifacts"]]

    def test_ids_do_not_depend_on_them_but_on_the_modification_time(self) -> None:
        self.assertEqual(self.ids(self.rows("2026-12-01")), self.ids(self.rows("2026-12-02")))
        changed = self.rows("2026-12-01")
        changed[0]["details"]["webshell_timeline_correlation"]["source_modified_at"] = "2015-03-23"  # type: ignore[index]
        self.assertNotEqual(self.ids(changed)[0], self.ids(self.rows("2026-12-01"))[0])

    def test_a_decision_of_an_earlier_run_finds_its_row(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            runs = [_Rows(Path(temp) / name, str(Path(temp) / name), "C:/e") for name in ("old", "new")]
            for old, new in zip(self.rows("2026-12-01"), self.rows("2026-12-02"), strict=True):
                old["artifact_record"] = {"artifact_id": "artifact-stored-by-content-sha256-v3"}
                new["artifact_record"] = {"artifact_id": "artifact-of-this-run"}
                with self.subTest(artifact_type=old["artifact_type"]):
                    self.assertEqual(runs[0].identity(old), runs[1].identity(new, like=old))
                    self.assertEqual(
                        *(run.comparison_digest(run.normalized(row)) for run, row in zip(runs, (old, new), strict=True))
                    )


if __name__ == "__main__":
    unittest.main()
