from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import ClassVar
from unittest.mock import patch

from rapidtriage.artifacts.windows.filesystem import (
    build_native_mft_record,
    build_native_usn_record,
    collect_native_ntfs_artifacts,
)
from rapidtriage.artifacts.windows.filesystem.source_files import read_hashed_prefix
from rapidtriage.core import hash_cache
from rapidtriage.core.hash_cache import (
    compute_hashes_cached,
    compute_hashes_fresh,
    reset_hash_cache,
)


def _minimal_mft_blob(record_count: int) -> bytes:
    record = bytearray(1024)
    record[0:4] = b"FILE"
    record[0x14:0x16] = (0x38).to_bytes(2, "little")
    record[0x16:0x18] = (0x01).to_bytes(2, "little")
    record[0x18:0x1C] = (0x38).to_bytes(4, "little")
    record[0x1C:0x20] = (1024).to_bytes(4, "little")
    return bytes(record) * record_count


class _IterationCountingDict(dict):
    iterations = 0

    def __iter__(self):
        type(self).iterations += 1
        return super().__iter__()


class _ConcurrentInsertDigests(dict):
    """Digest map whose ``len`` inserts a cache entry the way another hashing thread can."""

    cache: ClassVar[dict] = {}

    def __len__(self) -> int:
        type(self).cache[(f"/concurrent-writer/{dict.__len__(type(self).cache)}", 1, 1, 1, 1)] = {"sha256": "0" * 64}
        return super().__len__()


class _IndexGrowingKey(tuple):
    """Cache key whose comparison adds a path-index key the way another hashing thread can."""

    index: ClassVar[set] = set()

    def __ne__(self, other: object) -> bool:
        type(self).index.add(("/concurrent-writer", 1, 1, 1, 1))
        return tuple.__ne__(self, other)

    __hash__ = tuple.__hash__


class Stage5SourceHashCallCountTests(unittest.TestCase):
    def test_mft_records_emit_constant_source_hash_calls(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "$MFT").write_bytes(_minimal_mft_blob(5))
            calls: list[str] = []

            def counting(path, *args, **kwargs):
                calls.append(str(path))
                return read_hashed_prefix(path, *args, **kwargs)

            with (
                patch("rapidtriage.artifacts.windows.filesystem.provider.read_hashed_prefix", side_effect=counting),
                patch("rapidtriage.artifacts.windows.filesystem.mft_rows.read_hashed_prefix", side_effect=counting),
                patch("rapidtriage.artifacts.windows.filesystem.mft_rows.file_hashes", side_effect=AssertionError("another read for the hash")),
            ):
                artifacts = list(collect_native_ntfs_artifacts(root))

        mft_rows = [a for a in artifacts if a.artifact_type == "mft-record"]
        self.assertEqual(len(mft_rows), 5)
        self.assertEqual(len(calls), 1, f"expected one hash call per source, got {len(calls)}")
        digest_values = {row.details["source_hashes"].get("sha256") for row in mft_rows}
        self.assertEqual(len(digest_values), 1)
        self.assertTrue(next(iter(digest_values)))

    def test_mft_builder_reuses_supplied_source_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "$MFT"
            path.write_bytes(b"data")
            with patch(
                "rapidtriage.artifacts.windows.filesystem.mft_rows.file_hashes",
                side_effect=AssertionError("file_hashes must not run when source_hashes supplied"),
            ):
                record = build_native_mft_record(
                    path,
                    {"record_number_candidate": 7},
                    0,
                    source_hashes={"sha256": "precomputed"},
                )
        self.assertEqual(record.details["source_hashes"], {"sha256": "precomputed"})

    def test_usn_builder_reuses_supplied_source_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "$UsnJrnl"
            path.write_bytes(b"data")
            with patch(
                "rapidtriage.artifacts.windows.filesystem.usn_rows.file_hashes",
                side_effect=AssertionError("file_hashes must not run when source_hashes supplied"),
            ):
                record = build_native_usn_record(
                    path,
                    {"file_reference_number": 3},
                    0,
                    source_hashes={"sha256": "precomputed-usn"},
                )
        self.assertEqual(record.details["source_hashes"], {"sha256": "precomputed-usn"})

    def test_mft_builder_still_hashes_when_no_source_hashes_given(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "$MFT"
            path.write_bytes(b"data")
            record = build_native_mft_record(path, {"record_number_candidate": 1}, 0)
        self.assertIn("sha256", record.details["source_hashes"])


class Stage5HashCacheIndexTests(unittest.TestCase):
    def setUp(self) -> None:
        reset_hash_cache()
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()
        reset_hash_cache()

    def test_warm_lookup_does_not_iterate_cache_entries(self) -> None:
        file_a = self.root / "a.bin"
        file_b = self.root / "b.bin"
        file_a.write_bytes(b"aaaa")
        file_b.write_bytes(b"bbbb")
        compute_hashes_cached(file_a)
        compute_hashes_cached(file_b)

        counting = _IterationCountingDict(hash_cache._HASH_CACHE)
        with patch.object(hash_cache, "_HASH_CACHE", counting):
            _IterationCountingDict.iterations = 0
            warm = compute_hashes_cached(file_a)
            self.assertEqual(_IterationCountingDict.iterations, 0)
        self.assertEqual(warm["sha256"], compute_hashes_fresh(file_a)["sha256"])

    def test_stale_invalidation_scoped_to_same_path(self) -> None:
        file_a = self.root / "a.bin"
        file_b = self.root / "b.bin"
        file_a.write_bytes(b"aaaa")
        file_b.write_bytes(b"bbbb")
        compute_hashes_cached(file_a)
        compute_hashes_cached(file_b)
        file_b.write_bytes(b"bbbb-changed")

        counting = _IterationCountingDict(hash_cache._HASH_CACHE)
        with patch.object(hash_cache, "_HASH_CACHE", counting):
            _IterationCountingDict.iterations = 0
            fresh = compute_hashes_cached(file_b)
            self.assertEqual(_IterationCountingDict.iterations, 0)
        self.assertEqual(fresh["sha256"], compute_hashes_fresh(file_b)["sha256"])
        manifest = hash_cache.build_hash_cache_manifest()
        self.assertGreaterEqual(manifest["stats"]["invalidations"], 1)

    def test_snapshot_import_registers_path_index(self) -> None:
        file_a = self.root / "a.bin"
        file_a.write_bytes(b"aaaa")
        compute_hashes_cached(file_a)
        snapshot = self.root / "snapshot.json"
        hash_cache.export_hash_cache_snapshot(snapshot)

        reset_hash_cache()
        hash_cache.import_hash_cache_snapshot(snapshot)
        file_a.write_bytes(b"aaaa-changed")
        compute_hashes_cached(file_a)
        manifest = hash_cache.build_hash_cache_manifest()
        self.assertGreaterEqual(manifest["stats"]["invalidations"], 1)

    def test_manifest_snapshots_entries_while_another_writer_inserts(self) -> None:
        file_a = self.root / "a.bin"
        file_b = self.root / "b.bin"
        file_a.write_bytes(b"aaaa")
        file_b.write_bytes(b"bbbb")
        compute_hashes_cached(file_a)
        compute_hashes_cached(file_b, algorithms=("md5", "sha256"))
        cache = hash_cache._HASH_CACHE
        _ConcurrentInsertDigests.cache = cache
        first_key = next(iter(cache))
        cache[first_key] = _ConcurrentInsertDigests(cache[first_key])

        manifest = hash_cache.build_hash_cache_manifest()

        self.assertEqual(manifest["algorithm_entry_counts"]["sha1"], 1)
        self.assertEqual(manifest["algorithm_entry_counts"]["md5"], 2)

    def test_cached_lookup_snapshots_path_index_while_another_writer_adds(self) -> None:
        file_a = self.root / "a.bin"
        file_a.write_bytes(b"aaaa")
        expected = compute_hashes_cached(file_a)
        index = hash_cache._HASH_CACHE_PATH_INDEX[str(file_a.resolve())]
        key = index.pop()
        index.add(_IndexGrowingKey(key))
        _IndexGrowingKey.index = index

        self.assertEqual(compute_hashes_cached(file_a), expected)


if __name__ == "__main__":
    unittest.main()
