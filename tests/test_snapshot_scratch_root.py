"""Private snapshot copies of evidence go outside the run's evidence root, indexed run or not."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import rapidtriage.core.run as run_module
from rapidtriage.artifacts import _shared
from rapidtriage.cli import main as cli_main
from rapidtriage.core import collection_index, files
from rapidtriage.core.artifact_profiles import iter_payload_records
from rapidtriage.core.artifacts import run_artifact_collection
from rapidtriage.core.collection_index.lookup import PRIVATE_SCRATCH_PREFIX
from rapidtriage.core.run.artifact_processes import WorkerState, init_worker
from tests.windows_artifact_fixtures import ChromiumVisit, _write_chromium_history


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


class PrivateScratchTests(unittest.TestCase):
    """Live triage of ``C:\\`` with the output on ``C:``: no temporary directory lies outside the evidence."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "volume"
        self.inside_temp = self.root / "Windows" / "Temp"
        self.inside_temp.mkdir(parents=True)
        _write_chromium_history(
            self.root / "Users/sample/AppData/Local/Google/Chrome/User Data/Default/History",
            visits=[ChromiumVisit("https://example.test/page", "page", datetime(2025, 5, 1, tzinfo=timezone.utc))],
            downloads=[],
        )
        logs = self.root / "Windows/System32/winevt/Logs"
        logs.mkdir(parents=True)
        (logs / "Security.xml").write_text(
            '<Events><Event><System><Provider Name="Microsoft-Windows-Eventlog"/><EventID>1102</EventID>'
            '<TimeCreated SystemTime="2025-05-01T00:00:00Z"/><Channel>Security</Channel></System></Event></Events>',
            encoding="utf-8",
        )
        self.made: list[Path] = []

    @contextmanager
    def no_scratch_outside(self, **environment: str) -> Iterator[None]:
        """TEMP inside the evidence, and every private copy or spool recorded with its folder."""
        mkdtemp, temporary_file, access = tempfile.mkdtemp, tempfile.TemporaryFile, os.access
        posix_tmp = str(Path("/tmp").resolve())

        def access_except_tmp(path, *args, **kwargs):
            """Without it a POSIX host always offers /tmp, which this layout has to lack."""
            return str(path) != posix_tmp and access(path, *args, **kwargs)

        def recording_mkdtemp(suffix=None, prefix=None, dir=None):
            path = mkdtemp(suffix, prefix, dir)
            if (prefix or "").startswith("rapidtriage-"):
                self.made.append(Path(path))
            return path

        def recording_file(*args, **kwargs):
            self.made.append(Path(kwargs.get("dir") or tempfile.gettempdir()) / "spool")
            return temporary_file(*args, **kwargs)

        environment.update({key: str(self.inside_temp) for key in ("TMPDIR", "TEMP", "TMP")})
        with (
            mock.patch.dict(os.environ, environment),
            mock.patch.object(tempfile, "tempdir", str(self.inside_temp)),
            mock.patch.object(tempfile, "mkdtemp", recording_mkdtemp),
            mock.patch.object(tempfile, "TemporaryFile", recording_file),
            mock.patch.object(os, "access", access_except_tmp),
        ):
            yield

    def assert_private_and_removed(self, output: Path) -> None:
        folders = {path for path in self.made if path.name.startswith(PRIVATE_SCRATCH_PREFIX)}
        self.assertTrue(folders)
        self.assertEqual({folder.parent for folder in folders}, {output})
        copies = [path for path in self.made if path not in folders]
        self.assertTrue(any(path.name.startswith("rapidtriage-sqlite-") for path in copies), copies)
        for path in copies:
            self.assertTrue(any(path.is_relative_to(folder) for folder in folders), path)
        self.assertEqual([folder for folder in folders if folder.exists()], [])

    def test_run_keeps_its_rows_and_copies_only_into_its_own_output(self) -> None:
        for name, indexed in (("rapidtriage-run-live", "1"), ("rapidtriage-run-plain", "0"), ("chosen-folder", "1")):
            with self.subTest(output=name, indexed=indexed):
                self.made.clear()
                output = self.root / "Cases" / name
                with self.no_scratch_outside(
                    RAPIDTRIAGE_COLLECTION_INDEX=indexed, RAPIDTRIAGE_ARTIFACT_PROCESSES="0"
                ):
                    summary = run_module.run_triage_mode(
                        self.root, mode="fraud", output_dir=output, case_db=False, allow_output_in_evidence=True
                    )
                self.assert_private_and_removed(output)
                self.assertTrue(any(path.name == "spool" for path in self.made), "the detection spool was not recorded")
                rows = self.rows(summary, "browser")
                self.assertIn("browser-history-downloads", {row["artifact_type"] for row in rows})
                self.assertIn("eventlog-detection", {row["artifact_type"] for row in self.rows(summary, "eventlog")})

    @staticmethod
    def rows(summary: dict[str, object], kind: str) -> list[dict[str, object]]:
        path = Path(summary["outputs"][f"artifacts_{kind}"])
        return list(iter_payload_records(json.loads(path.read_text(encoding="utf-8"))))

    def test_artifacts_command_uses_its_output_folder(self) -> None:
        output = self.root / "Cases" / "browser.json"
        with self.no_scratch_outside(RAPIDTRIAGE_COLLECTION_INDEX="0"), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli_main(["artifacts", str(self.root), "--kind", "browser", "--output", str(output)]), 0)
        self.assert_private_and_removed(output.parent)
        payload = json.loads(output.read_text(encoding="utf-8"))
        self.assertIn("browser-history-downloads", {row["artifact_type"] for row in payload["artifacts"]})

    def test_worker_process_scope_uses_the_folder_of_its_run(self) -> None:
        folder = self.root / "Cases" / "private"
        folder.mkdir(parents=True)
        source = self.root / "Users" / "sample" / "store.db"
        for scope_root, options in ((None, {"scratch_root": self.root}), (str(self.root), {"prefetch_hashes": False})):
            with self.subTest(indexed=scope_root is not None), self.no_scratch_outside(RAPIDTRIAGE_COLLECTION_INDEX="1"):
                init_worker(WorkerState(scope_root=scope_root, build_options={**options, "private_scratch": folder}))
                try:
                    self.assertEqual(collection_index.snapshot_scratch_directory(source), folder)
                finally:
                    files.disable_evidence_path_cache()

    def test_collection_without_an_output_refuses_instead_of_writing_into_the_evidence(self) -> None:
        before = sorted(self.root.rglob("*"))
        with self.no_scratch_outside(RAPIDTRIAGE_COLLECTION_INDEX="0"):
            browser = run_artifact_collection(self.root, kind="browser", use_cache=False)
            events = run_artifact_collection(self.root, kind="eventlog", use_cache=False)
        self.assertEqual(self.made, [])
        self.assertEqual(sorted(self.root.rglob("*")), before)
        errors = [row["details"]["error_message"] for row in browser["artifacts"] if row["artifact_type"] == "browser-parse-error"]
        self.assertTrue(any("TEMP를 증거 폴더 밖으로" in message for message in errors), errors)
        self.assertIn("eventlog-detection", {row["artifact_type"] for row in events["artifacts"]})


if __name__ == "__main__":
    unittest.main()
