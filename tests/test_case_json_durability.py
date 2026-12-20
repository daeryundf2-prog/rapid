"""case.json and report exports are replaced atomically and durably; every case.json writer shares one cross-process lock."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from rapidtriage.cli import main
from rapidtriage.core.case import load_case_payload, save_case_payload
from rapidtriage.core.case_json_store import locked_case_json
from rapidtriage.core.case_report import write_case_report_exports
from rapidtriage.core.file_lock import FileLockTimeout

REPO = Path(__file__).resolve().parents[1]


class _Unserializable:
    """json_default refuses it, so a JSON write fails part-way through, after earlier keys were written."""


def _case_payload(title: str) -> dict[str, object]:
    return {"command": "case", "case_id": "case-1", "title": title, "bookmarks": []}


class AtomicCaseFilesTests(unittest.TestCase):
    def test_a_case_json_save_that_fails_mid_write_leaves_the_previous_file_whole(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            case_path = Path(temp) / "rapidtriage-case.json"
            save_case_payload(case_path, _case_payload("before"))
            before = case_path.read_bytes()
            broken = {**_case_payload("after"), "padding": "x" * 200_000, "zz": _Unserializable()}
            with self.assertRaises(TypeError):
                save_case_payload(case_path, broken)
            # WHY: an in-place write leaves a truncated case.json (half its JSON bytes); the temp+replace write leaves the old one.
            self.assertEqual(case_path.read_bytes(), before)
            self.assertEqual(load_case_payload(case_path)["title"], "before")
            self.assertEqual(sorted(path.name for path in Path(temp).iterdir()), ["rapidtriage-case.json"])

    def test_a_case_json_save_flushes_the_file_and_its_folder_to_disk(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            case_path = Path(temp) / "rapidtriage-case.json"
            with mock.patch("rapidtriage.core.atomic_files.os.fsync", wraps=os.fsync) as fsync:
                save_case_payload(case_path, _case_payload("durable"))
            # WHY: the file's bytes, then (POSIX) the folder entry of the rename.
            self.assertGreaterEqual(fsync.call_count, 1 if os.name == "nt" else 2)

    def test_a_report_export_that_fails_mid_write_keeps_the_previous_export(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            markdown_path = Path(temp) / "case-report.md"
            paths = write_case_report_exports("# 보고서\n\n첫 판\n", markdown_path)
            docx_before = Path(paths["docx"]).read_bytes()
            real_writestr = zipfile.ZipFile.writestr
            written: list[str] = []

            def fail_on_third_member(archive: zipfile.ZipFile, info: object, data: object, *args: object, **kwargs: object) -> None:
                written.append(str(getattr(info, "filename", info)))
                if len(written) == 3:
                    raise OSError(28, "No space left on device")
                real_writestr(archive, info, data, *args, **kwargs)

            with mock.patch.object(zipfile.ZipFile, "writestr", fail_on_third_member), self.assertRaises(OSError):
                write_case_report_exports("# 보고서\n\n둘째 판\n", markdown_path)
            self.assertEqual(Path(paths["docx"]).read_bytes(), docx_before)
            with zipfile.ZipFile(paths["docx"]) as archive:
                self.assertIsNone(archive.testzip())
            self.assertFalse([path.name for path in Path(temp).iterdir() if path.name.endswith(".tmp")])


_HOLDER = r"""
import sys, time
from pathlib import Path
from rapidtriage.core.case import load_case_payload, save_case_payload
from rapidtriage.core.case_json_store import locked_case_json
case_path = Path(sys.argv[1])
with locked_case_json(case_path):
    payload = load_case_payload(case_path)
    print("locked", flush=True)
    time.sleep(float(sys.argv[2]))
    payload["title"] = "written by the other process"
    save_case_payload(case_path, payload)
"""


def _files_payload() -> dict[str, object]:
    return {
        "command": "files",
        "generated_at": "2024-03-03T00:00:00+00:00",
        "root": "/cases/case-001",
        "filters": {
            "categories": [],
            "name_contains": [],
            "path_contains": [],
            "extensions": [],
            "modified_after": None,
            "modified_before": None,
            "limit": 0,
        },
        "summary": {
            "scanned_file_count": 1,
            "candidate_count": 1,
            "category_counts": {"documents": 1},
            "newest_modified_at": "2024-03-02T09:10:11+00:00",
            "oldest_modified_at": "2024-03-02T09:10:11+00:00",
        },
        "candidates": [
            {
                "modified_at": "2024-03-02T09:10:11+00:00",
                "path": "/cases/case-001/notes.txt",
                "name": "notes.txt",
                "extension": ".txt",
                "size": 128,
                "modified_epoch": 1709370611,
                "categories": ["documents"],
                "reasons": {"categories": ["documents"]},
            }
        ],
    }


class CrossProcessCaseLockTests(unittest.TestCase):
    def _hold(self, case_path: Path, seconds: float) -> subprocess.Popen[str]:
        holder = subprocess.Popen(
            [sys.executable, "-c", _HOLDER, str(case_path), str(seconds)],
            cwd=REPO,
            env={**os.environ, "PYTHONPATH": str(REPO)},
            stdout=subprocess.PIPE,
            text=True,
        )
        # WHY: cleanups run last-in first-out: wait for the holder, then close its pipe so no byte of its output is lost.
        self.addCleanup(holder.stdout.close)
        self.addCleanup(holder.wait, 30)
        self.assertEqual(holder.stdout.readline().strip(), "locked")
        return holder

    def test_a_cli_bookmark_write_waits_for_another_process_and_neither_change_is_lost(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            case_path = Path(temp) / "rapidtriage-case.json"
            save_case_payload(case_path, _case_payload("first"))
            files_json = Path(temp) / "files.json"
            files_json.write_text(json.dumps(_files_payload()), encoding="utf-8")
            holder = self._hold(case_path, 1.5)
            # WHY: the other process read case.json and is about to save it; a CLI bookmark verdict written now must survive.
            with redirect_stdout(io.StringIO()):
                exit_code = main(
                    ["case", str(case_path), "--source", str(files_json), "--pointer", "/candidates/0", "--bookmark-id", "bm-cli"]
                )
            self.assertEqual(exit_code, 0)
            self.assertEqual(holder.wait(30), 0)
            payload = load_case_payload(case_path)
            self.assertEqual(payload["title"], "written by the other process")
            self.assertEqual([bookmark["bookmark_id"] for bookmark in payload["bookmarks"]], ["bm-cli"])

    def test_a_writer_gives_up_after_its_timeout_while_another_process_holds_the_lock(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            case_path = Path(temp) / "rapidtriage-case.json"
            save_case_payload(case_path, _case_payload("first"))
            self._hold(case_path, 1.0)
            with self.assertRaises(FileLockTimeout), locked_case_json(case_path, timeout=0.2):
                self.fail("the lock was taken while another process held it")

    def test_two_threads_of_one_process_exclude_each_other(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            case_path = Path(temp) / "rapidtriage-case.json"
            held = threading.Event()
            release = threading.Event()

            def hold() -> None:
                with locked_case_json(case_path):
                    held.set()
                    release.wait(10)

            thread = threading.Thread(target=hold)
            thread.start()
            try:
                self.assertTrue(held.wait(10))
                with self.assertRaises(FileLockTimeout), locked_case_json(case_path, timeout=0.2):
                    self.fail("a second thread took the lock")
            finally:
                release.set()
                thread.join(10)
            # WHY: the same thread may take it again while it holds it (a writer that re-reads the verdicts under its own lock).
            with locked_case_json(case_path), locked_case_json(case_path):
                pass


if __name__ == "__main__":
    unittest.main()
