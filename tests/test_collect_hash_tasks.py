from __future__ import annotations

import hashlib
import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from rapidtriage.core import collection_index as collect
from rapidtriage.core import files, run


@patch.dict(os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": "1"})
class CollectionHashTaskTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name).resolve()
        self.root = self.work / "evidence"
        self.root.mkdir()

    def test_run_defers_full_file_reads_to_stages(self):
        for name in ("clip.mp4", "first.pdf", "second.pdf"):
            (self.root / name).write_bytes(b"synthetic" * 1000)

        def before_stages(*args, **kwargs):
            index = collect.index_for(self.root)
            self.assertIsNotNone(index)
            for path in self.root.iterdir():
                with self.subTest(name=path.name):
                    self.assertIsNone(collect.indexed_hashes(path, path.stat()))
            return {}

        with patch.dict(os.environ, {"RAPIDTRIAGE_COLLECT_ENGINE": "python"}), patch.object(
            run.pipeline, "_run_triage_stages", side_effect=before_stages
        ) as stages:
            run.run_triage_mode(self.root, mode="seizure", output_dir=self.work / "output", overwrite=True)
        stages.assert_called_once()

    def test_build_io_does_not_hold_the_global_path_cache_lock(self):
        entered, resume = threading.Event(), threading.Event()
        ready = self.work / "ready"
        ready.mkdir()
        data = ready / "file.txt"
        data.touch()
        files.enable_evidence_path_cache(ready)
        self.addCleanup(files.disable_evidence_path_cache, ready)
        original = collect.CollectionIndex.build

        def wait_for_reader(index, *args, **kwargs):
            entered.set()
            if not resume.wait(10):
                raise AssertionError("build did not resume")
            return original(index, *args, **kwargs)

        def build():
            files.enable_evidence_path_cache(self.root)
            files.disable_evidence_path_cache(self.root)

        with patch.object(collect.CollectionIndex, "build", wait_for_reader), ThreadPoolExecutor(2) as pool:
            builder = pool.submit(build)
            try:
                self.assertTrue(entered.wait(5))
                reader = pool.submit(copy_context().run, files.sorted_evidence_paths, ready)
                self.assertEqual(list(reader.result(timeout=2)), [data])
            finally:
                resume.set()
                builder.result(timeout=5)

    def test_auto_keeps_python_hashing_with_native_listing(self):
        path = self.root / "sample.mp4"
        data = b"synthetic recording" * 300
        path.write_bytes(data)
        listed = []

        def list_entries(batch, _workers):
            listed.extend(batch)
            return [collect._list_dir(directory) for directory in batch]

        def scan_files(jobs, _workers):
            self.assertFalse(any(full for _, full, _stat in jobs), "auto selected the native triple-hash loop")
            return [collect._scan_file(job) for job in jobs]

        native = SimpleNamespace(list_entries=list_entries, scan_files=scan_files)
        index = collect.CollectionIndex(self.root)
        self.addCleanup(index.close)
        with patch.dict(os.environ, {"RAPIDTRIAGE_COLLECT_ENGINE": "auto"}), patch.object(
            collect.index, "selected_module", return_value=native
        ):
            index.build(lambda _path: False, scan_root=self.root, known_good_limit=-1, media_hashes=True,
                        files_enabled=True, scratch_dir=self.work)
        self.assertEqual(listed, [self.root])
        self.assertEqual(index.content[str(path)].hashes[2], hashlib.sha256(data).hexdigest())
