"""Private snapshot copies of evidence go outside the run's evidence root, indexed run or not."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import rapidtriage.core.run as run_module
from rapidtriage.artifacts import _shared
from rapidtriage.core import files
from rapidtriage.core.run.artifact_processes import WorkerState, init_worker


class SnapshotScratchRootTests(unittest.TestCase):
    def test_run_without_collection_index_keeps_snapshot_copies_outside_the_evidence_root(self) -> None:
        # WHY: live triage of C:\Users finds TEMP inside the evidence root; a copy written there
        # changes the evidence tree that every collector walks.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root = base / "evidence"
            inside_temp = root / "AppData" / "Local" / "Temp"
            inside_temp.mkdir(parents=True)
            mailbox = root / "alice" / "Mail" / "inbox.mbox"
            mailbox.parent.mkdir(parents=True)
            body = b"x" * 1023 + b"\n"
            mailbox.write_bytes(
                b"From sender@example.test Mon Jan 01 00:00:00 2024\nSubject: synthetic\n\n"
                + body * (_shared.SNAPSHOT_MEMORY_LIMIT // len(body) + 1)
            )
            output = base / "out" / "run"
            made: list[Path] = []
            mkdtemp = tempfile.mkdtemp

            def recording_mkdtemp(*args: object, **kwargs: object) -> str:
                path = mkdtemp(*args, **kwargs)
                if Path(path).name.startswith("rapidtriage-snapshot-"):
                    made.append(Path(path))
                return path

            environment = {key: str(inside_temp) for key in ("TMPDIR", "TEMP", "TMP")}
            environment["RAPIDTRIAGE_COLLECTION_INDEX"] = "0"
            with (
                mock.patch.dict(os.environ, environment),
                mock.patch.object(tempfile, "tempdir", str(inside_temp)),
                mock.patch.object(_shared.tempfile, "mkdtemp", recording_mkdtemp),
            ):
                run_module.run_triage_mode(root, mode="fraud", output_dir=output, case_db=False)

        self.assertTrue(made, "the mailbox above the memory limit must spill to a private copy")
        for path in made:
            self.assertFalse(path.is_relative_to(root), path)

    def test_every_collection_scope_keeps_scratch_outside_its_evidence_root(self) -> None:
        # WHY: a worker process, an indexed run and a legacy rooted scope all copy evidence bytes too.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root = base / "evidence"
            inside_temp = root / "Temp"
            inside_temp.mkdir(parents=True)
            source = root / "alice" / "evidence.bin"
            source.parent.mkdir()
            source.write_bytes(b"synthetic")
            scratch_parent = base / "out"
            scratch_parent.mkdir()
            environment = {key: str(inside_temp) for key in ("TMPDIR", "TEMP", "TMP")}
            scopes = {
                "worker without index": ("0", lambda: init_worker(
                    WorkerState(scope_root=None, build_options={"scratch_root": root, "scratch_parent": scratch_parent})
                )),
                "indexed run": ("1", lambda: files.enable_evidence_path_cache(root, scratch_parent=scratch_parent)),
                "legacy rooted scope": ("0", lambda: files.enable_evidence_path_cache(root, scratch_parent=scratch_parent)),
            }
            for label, (indexed, enable) in scopes.items():
                with (
                    self.subTest(scope=label),
                    mock.patch.dict(os.environ, {**environment, "RAPIDTRIAGE_COLLECTION_INDEX": indexed}),
                    mock.patch.object(tempfile, "tempdir", str(inside_temp)),
                ):
                    enable()
                    try:
                        snapshot = _shared.HashedSnapshot(source, retain=None, memory_limit=0)
                        self.assertEqual(snapshot._scratch(), scratch_parent)
                    finally:
                        files.disable_evidence_path_cache()


if __name__ == "__main__":
    unittest.main()
