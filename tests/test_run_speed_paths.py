"""The faster paths of a run give what the plain ones give: digests, output listing, worker process rules."""

from __future__ import annotations

import hashlib
import io
import json
import os
import pickle
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core import artifact_store, audit, hash_cache
from rapidtriage.core.artifacts.collection import run_artifact_collection
from rapidtriage.core.input_root import InputRoot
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

    def test_a_manifest_names_what_a_worker_hashed_of_its_own_case_only(self) -> None:
        self.addCleanup(hash_cache.reset_hash_cache)
        with tempfile.TemporaryDirectory() as temp:
            cases = [Path(temp).resolve() / name for name in ("case-a", "case-b")]
            hash_cache.reset_hash_cache()
            for case in cases:
                case.mkdir()
                (case / f"{case.name}.bin").write_bytes(b"evidence")
                hash_cache.compute_hashes_cached(case / f"{case.name}.bin")
            records = pickle.loads(pickle.dumps(hash_cache.drain_hash_cache_records({})))
            hash_cache.reset_hash_cache()
            hash_cache.absorb_hash_cache_records(records)
            manifest = hash_cache.build_hash_cache_manifest(scope=cases[0])
        self.assertEqual((manifest["entry_count"], manifest["event_count"]), (1, 1))
        named = json.dumps(manifest)
        self.assertIn("case-a.bin", named)
        self.assertNotIn("case-b.bin", named)

    def test_a_count_message_keeps_its_counts_between_processes(self) -> None:
        message = CountMessage("파일", 3, 10)
        restored = pickle.loads(pickle.dumps(message))
        self.assertEqual((str(restored), restored.label, restored.done, restored.total), (str(message), "파일", 3, 10))


class WorkerProcessCountTests(unittest.TestCase):
    def count(
        self, ram: int, *, free: int | None = None, cap: int = 0, setting: str = "", queued: int = 40, entries: int = 98_000
    ) -> int:
        with mock.patch.dict(os.environ, {artifact_processes.ARTIFACT_PROCESSES_ENV: setting}), mock.patch.multiple(
            artifact_processes, physical_memory_bytes=lambda: ram, available_memory_bytes=lambda: ram if free is None else free
        ), mock.patch.object(artifact_processes.sys, "version_info", (3, 12)):
            return artifact_processes.worker_process_count(queued, 8, evidence_entries=entries, memory_cap_bytes=cap)

    def test_the_workers_follow_the_memory_of_the_pc(self) -> None:
        self.assertEqual([self.count(ram * GIB) for ram in (4, 8, 16, 32, 64)], [2, 2, 6, 8, 8])

    def test_more_evidence_leaves_fewer_workers(self) -> None:
        self.assertEqual([self.count(32 * GIB, entries=entries) for entries in (98_000, 181_000, 392_000, 2_000_000)], [8, 8, 6, 0])
        self.assertEqual([self.count(ram * GIB, entries=392_000) for ram in (8, 16)], [0, 2])

    def test_little_free_memory_or_a_low_cap_leaves_fewer_workers(self) -> None:
        self.assertEqual([self.count(32 * GIB, free=free * GIB) for free in (1, 2, 3, 5, 8, 12)], [0, 0, 2, 3, 6, 8])
        self.assertEqual(self.count(32 * GIB, cap=2 * GIB), 2)
        self.assertEqual(self.count(0), 0)

    def test_the_slowest_collectors_start_first_and_the_others_keep_their_order(self) -> None:
        kinds = ["browser", "windows-registry", "eventlog", "windows-filesystem", "email"]
        self.assertEqual(
            sorted(kinds, key=artifact_processes.slowest_first),
            ["windows-filesystem", "windows-registry", "browser", "eventlog", "email"],
        )

    def test_small_evidence_and_the_setting(self) -> None:
        self.assertEqual(self.count(32 * GIB, entries=0), 0)
        self.assertEqual(self.count(32 * GIB, setting="0"), 0)
        self.assertEqual(self.count(GIB, setting="1", entries=0), 8)
        with mock.patch.object(artifact_processes.sys, "frozen", True, create=True):
            self.assertEqual(self.count(32 * GIB, setting="1"), 0)


class CopyTimeTests(unittest.TestCase):
    """Two runs of one image: only the access and creation time of the extracted copy differ."""

    def row(self, stamp: str, *, modified: str = "2015-03-22") -> dict[str, object]:
        times = {"source_modified_at": modified, "source_accessed_at": stamp, "source_metadata_changed_at": stamp}
        return {
            "artifact_type": "webshell-candidate", "path": "C:/e/a.aspx",
            "details": {"score": 3, "webshell_timeline_correlation": times},
        }

    def artifact_id(self, row: dict[str, object]) -> str:
        payload = artifact_store.attach_artifact_record_contracts({"artifacts": [row]}, kind="windows-system", root="C:/e")
        return payload["artifacts"][0]["artifact_record"]["artifact_id"]

    def test_the_id_does_not_depend_on_them_but_on_the_modification_time(self) -> None:
        first = self.artifact_id(self.row("2026-12-01"))
        self.assertEqual(self.artifact_id(self.row("2026-12-02")), first)
        self.assertNotEqual(self.artifact_id(self.row("2026-12-01", modified="2015-03-23")), first)

    def test_a_decision_of_an_earlier_run_finds_its_row(self) -> None:
        old, new = self.row("2026-12-01"), self.row("2026-12-02")
        old["artifact_record"] = {"artifact_id": "artifact-stored-by-content-sha256-v3"}
        new["artifact_record"] = {"artifact_id": "artifact-of-this-run"}
        new["details"]["webshell_timeline_correlation"] = {"source_modified_at": "2015-03-22"}  # type: ignore[index]
        with tempfile.TemporaryDirectory() as temp:
            earlier, replay = (_Rows(Path(temp) / name, str(Path(temp) / name), "C:/e") for name in ("old", "new"))
            self.assertEqual(earlier.identity(old), replay.identity(new, like=old))
            self.assertEqual(
                earlier.comparison_digest(earlier.normalized(old)), replay.comparison_digest(replay.normalized(new))
            )

    def browser_row(self, copy: int) -> dict[str, object]:
        files = [{"path": "C:/e/History", "exists": True, "sha256": "ab" * 32, "st_size": 9, "st_mtime_ns": 5,
                  "st_dev": copy, "st_ino": copy, "st_ctime_ns": copy}]
        rows = [{"url": "https://example.com/", "sqlite_snapshot": {"profile_version": "v1", "files": files}}]
        return {"artifact_type": "browser-history-downloads", "path": "C:/e/History", "details": {"history": rows, "downloads": rows}}

    def account_row(self, stamp: str) -> dict[str, object]:
        return {
            "artifact_type": "windows-user-profile", "path": "C:/e/Users/kim",
            "details": {"user_name": "kim", "profile_modified_at": stamp},
        }

    def test_browser_and_account_rows_are_the_same_in_the_next_run(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = _Rows(Path(temp), temp, "C:/e")
            for old, new in ((self.browser_row(1), self.browser_row(2)), (self.account_row("2026-12-01"), self.account_row("2026-12-02"))):
                with self.subTest(artifact_type=old["artifact_type"]):
                    self.assertEqual(self.artifact_id(old), self.artifact_id(new))
                    self.assertEqual(run.identity(old), run.identity(new, like=old))
        changed = self.browser_row(1)
        changed["details"]["history"][0]["sqlite_snapshot"]["files"][0]["sha256"] = "cd" * 32  # type: ignore[index]
        self.assertNotEqual(self.artifact_id(changed), self.artifact_id(self.browser_row(1)))

    def test_a_profile_folder_time_is_shown_only_when_the_evidence_has_it(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / "Users" / "kim").mkdir(parents=True)
            for input_kind, shown in (("e01-derived", False), ("folder", True), ("mounted-image", True)):
                with self.subTest(input_kind=input_kind):
                    payload = run_artifact_collection(InputRoot(str(root), root, input_kind), kind="windows-os-account", use_cache=False)
                    (details,) = [row["details"] for row in payload["artifacts"] if row["artifact_type"] == "windows-user-profile"]
                    self.assertEqual(bool(details["profile_modified_at"]), shown)

    def test_only_files_extracted_from_an_image_lose_the_times_of_the_copy(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve() / "evidence"
            root.mkdir()
            (root / "page.aspx").write_text("<p>hello</p>", encoding="utf-8")
            records = root.parent / "rows.jsonl"
            for input_kind, shown in (("e01-derived", False), ("disk-image-derived", False), ("folder", True), ("mounted-image", True)):
                for records_path in (None, records):
                    with self.subTest(input_kind=input_kind, streamed=records_path is not None):
                        payload = run_artifact_collection(
                            InputRoot(str(root), root, input_kind), kind="windows-system", records_path=records_path, use_cache=False
                        )
                        (times,) = [
                            row["details"]["webshell_timeline_correlation"]
                            for row in payload["artifacts"] if "webshell_timeline_correlation" in row["details"]
                        ]
                        self.assertEqual(bool(times["source_accessed_at"]), shown)
                        self.assertEqual(bool(times["source_metadata_changed_at"]), shown)
                        self.assertIn("source_modified_at", times)


if __name__ == "__main__":
    unittest.main()
