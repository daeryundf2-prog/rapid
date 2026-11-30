from __future__ import annotations

import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import artifacts, collection_index, files


def observe(root):
    with collection_index.scandir(root) as directory:
        inventory = {Path(entry.path).name for entry in directory}
    paths = {path.name: path.stat().st_size for path in files.iter_evidence_paths(root)}
    return inventory, paths, collection_index.read_head(root / "source.txt", 5)


def provider_observation(root):
    class Collector:
        def collect(self, root):
            yield observe(root)

    pump = artifacts._ProviderPump(Collector(), root, kind="synthetic")
    pump.start()
    result, = pump.iterate(lambda: False)
    return result


@patch.dict(os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": "1"})
class ConcurrentCollectionTests(unittest.TestCase):
    def test_writable_run_and_its_provider_see_their_own_view(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            source = root / "source.txt"
            source.write_bytes(b"first")
            files.enable_evidence_path_cache(root)
            try:
                source.write_bytes(b"second version")
                (root / "added.txt").touch()
                expected_live = ({"source.txt", "added.txt"}, {"source.txt": 14, "added.txt": 0}, b"secon")

                def writable():
                    files.enable_evidence_path_cache()
                    try:
                        return observe(root), provider_observation(root)
                    finally:
                        files.disable_evidence_path_cache()

                with ThreadPoolExecutor(1) as pool:
                    owner, worker = pool.submit(writable).result(timeout=10)
                self.assertEqual(owner, expected_live)
                self.assertEqual(worker, expected_live)
                self.assertEqual(provider_observation(root), ({"source.txt"}, {"source.txt": 5}, b"first"))
            finally:
                files.disable_evidence_path_cache(root)

    def test_rootless_enable_shadows_an_index_in_the_same_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            files.enable_evidence_path_cache(root)
            try:
                (root / "late.txt").touch()
                files.enable_evidence_path_cache()
                try:
                    with collection_index.scandir(root) as directory:
                        self.assertEqual([Path(entry.path).name for entry in directory], ["late.txt"])
                finally:
                    files.disable_evidence_path_cache()
                with collection_index.scandir(root) as directory:
                    self.assertEqual(list(directory), [])
            finally:
                files.disable_evidence_path_cache(root)
