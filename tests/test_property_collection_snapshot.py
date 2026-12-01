"""Collection consumers agree about the identity and version of indexed files (PR #130)."""

import hashlib
import importlib.util
import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from hypothesis import given, settings
from hypothesis import strategies as st

from rapidtriage.artifacts.windows.filesystem import file_hashes, read_prefix
from rapidtriage.core import files


class CollectionSnapshotProperties(unittest.TestCase):
    @settings(max_examples=20, derandomize=True, database=None)
    @given(
        locations=st.lists(st.sampled_from(["top", "top/sub", "other", "other/sub"]), min_size=1, max_size=7),
        parent_first=st.booleans(),
    )
    def test_cached_subtree_listings_agree_with_the_written_inventory(self, locations, parent_first):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            paths = []
            for index, folder in enumerate(locations):
                path = root / folder / f"file{index}.txt"
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"sample")
                paths.append(path)

            scopes = [root, root / "top", root / "other", root / "top" / "sub"]
            files.enable_evidence_path_cache()
            try:
                for scope in scopes if parent_first else reversed(scopes):
                    observed = list(files.iter_evidence_paths(scope, "*.txt"))
                    self.assertCountEqual(observed, [path for path in paths if scope in path.parents])
            finally:
                files.disable_evidence_path_cache()

    @unittest.skipUnless(importlib.util.find_spec("rapidtriage.core.collection_index"), "PR #130 adds the collection index")
    @settings(max_examples=18, derandomize=True, database=None)
    @given(
        data=st.binary(min_size=1, max_size=200),
        prefix=st.integers(min_value=1, max_value=220),
        prefetch=st.booleans(),
        change=st.sampled_from(["append", "replace", "remove"]),
    )
    def test_a_file_change_invalidates_its_prefix_and_digest_together(self, data, prefix, prefetch, change):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(
            os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": "1", "RAPIDTRIAGE_COLLECT_ENGINE": "python"}
        ):
            root = Path(tmp).resolve()
            changed, stable = root / "mutable.pdf", root / "stable.pdf"
            for path in (changed, stable):
                path.write_bytes(data)
            digest = {"sha256": hashlib.sha256(data).hexdigest()}
            files.enable_evidence_path_cache(root, prefetch_hashes=prefetch)
            try:
                self.assertEqual(file_hashes(changed), digest)
                self.assertEqual(read_prefix(changed, prefix), data[:prefix])
                if change == "remove":
                    changed.unlink()
                elif change == "append":
                    with changed.open("ab") as stream:
                        stream.write(b"changed")
                else:
                    replacement = root / "replacement"
                    replacement.write_bytes(data[::-1])
                    replacement.replace(changed)
                self.assertEqual(read_prefix(changed, prefix), b"")
                self.assertEqual(file_hashes(changed), {})
                self.assertEqual(file_hashes(stable), digest)
                self.assertEqual(read_prefix(stable, prefix), data[:prefix])
            finally:
                files.disable_evidence_path_cache(root)

    @unittest.skipUnless(importlib.util.find_spec("rapidtriage.core.collection_index"), "PR #130 scopes indexes to a run")
    @settings(max_examples=12, derandomize=True, database=None)
    @given(initial=st.sets(st.integers(0, 8), min_size=1, max_size=4),
           added=st.sets(st.integers(9, 17), min_size=1, max_size=4))
    def test_overlapping_runs_keep_the_inventory_from_their_own_start(self, initial, added):
        from rapidtriage.core import collection_index

        with tempfile.TemporaryDirectory() as tmp, patch.dict(
            os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": "1", "RAPIDTRIAGE_COLLECT_ENGINE": "python"}
        ):
            root = Path(tmp).resolve()

            def inventory():
                with collection_index.scandir(root) as entries:
                    return {Path(entry.path).name for entry in entries}

            def second_run():
                files.enable_evidence_path_cache(root)
                try:
                    return inventory()
                finally:
                    files.disable_evidence_path_cache(root)

            before = {f"file-{n}.txt" for n in initial}
            after = {f"file-{n}.txt" for n in added}
            for name in before:
                (root / name).touch()
            files.enable_evidence_path_cache(root)
            try:
                for name in after:
                    (root / name).touch()
                with ThreadPoolExecutor(max_workers=1) as pool:
                    self.assertEqual(pool.submit(second_run).result(timeout=5), before | after)
                self.assertEqual(inventory(), before)
            finally:
                files.disable_evidence_path_cache(root)
