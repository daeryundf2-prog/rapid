"""A report, workbook or manifest is replaced as a whole, and only when there is something new to write."""

from __future__ import annotations

import errno
import hashlib
import io
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.api.app.runops import build_run_artifact_export
from rapidtriage.core import audit, case_report
from rapidtriage.core.artifact_export import (
    ARTIFACT_EXPORT_MANIFEST_NAME,
    artifact_export_is_whole,
)
from rapidtriage.core.audit import audit_path_for
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.run import run_triage_mode
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

TOKEN = "deliverable-replacement-test-token"


class Stopped(Exception):
    pass


class DeliverableCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()

    def files(self, folder: Path) -> dict[str, bytes]:
        return {path.name: path.read_bytes() for path in folder.iterdir() if path.is_file()}


class CaseReportFilesTests(DeliverableCase):
    def write(self, text: str) -> None:
        case_report.write_case_report_exports(f"# 보고서\n\n- {text}\n", self.base / "rapidtriage-case-report.md")

    def test_a_report_that_fails_midway_keeps_the_previous_one(self) -> None:
        self.write("첫 번째")
        before = self.files(self.base)
        self.assertEqual(len(before), 5)
        with mock.patch.object(case_report, "render_report_pdf", side_effect=Stopped), self.assertRaises(Stopped):
            self.write("두 번째")
        self.assertEqual(self.files(self.base), before)
        self.assertEqual(len(list(self.base.iterdir())), 5)

    def test_a_file_held_open_keeps_the_whole_previous_report(self) -> None:
        self.write("첫 번째")
        before = self.files(self.base)
        real = os.replace

        def test_with(held: str) -> None:
            def replace(source: object, target: object) -> None:
                if Path(str(target)).name == held:
                    raise PermissionError(errno.EACCES, "synthetic sharing violation")
                real(source, target)

            with mock.patch("os.replace", replace), mock.patch.object(audit, "REPLACE_RETRY_SECONDS", 0):
                with self.assertRaises(PermissionError):
                    self.write("두 번째")

        for held in before:
            with self.subTest(held):
                test_with(held)
                self.assertEqual(self.files(self.base), before)
                self.assertEqual(len(list(self.base.iterdir())), 5)
        with mock.patch("os.link", side_effect=OSError(errno.ENOTSUP, "synthetic")):
            test_with("rapidtriage-case-report.pdf")
        self.assertEqual(self.files(self.base), before)
        self.write("두 번째")
        self.assertTrue(all(before[name] != data for name, data in self.files(self.base).items()))

    def test_a_first_report_that_cannot_be_finished_leaves_nothing(self) -> None:
        real = os.replace

        def replace(source: object, target: object) -> None:
            if str(target).endswith(".pdf"):
                raise PermissionError(errno.EACCES, "synthetic sharing violation")
            real(source, target)

        with mock.patch("os.replace", replace), mock.patch.object(audit, "REPLACE_RETRY_SECONDS", 0):
            with self.assertRaises(PermissionError):
                self.write("첫 번째")
        self.assertEqual(list(self.base.iterdir()), [])

    def test_what_a_killed_server_left_is_removed_and_a_running_one_is_not(self) -> None:
        old = time.time() - 2 * audit.STALE_TEMP_SECONDS
        folders = {name: self.base / f".{name * 12}.part" for name in ("a", "b", "c")}
        for folder in (*folders.values(), self.base / ".evidence.part"):
            folder.mkdir()
            (folder / "rapidtriage-case-report.md").write_text("half", encoding="utf-8")
        lock = audit.try_lock_file(folders["b"] / ".lock")
        self.addCleanup(os.close, lock)
        for folder in (folders["a"], folders["b"], self.base / ".evidence.part"):
            os.utime(folder, (old, old))
        self.write("본문")
        left = {path.name for path in self.base.iterdir() if path.is_dir()}
        self.assertEqual(left, {folders["b"].name, folders["c"].name, ".evidence.part"})

    def test_the_text_formats_are_the_same_on_windows(self) -> None:
        real = io.open

        def windows_open(file, mode="r", buffering=-1, encoding=None, errors=None, newline=None, *args, **options):
            # WHY: evidence report text written on Windows without an explicit newline gets CRLF line ends (Python io documentation).
            if "b" not in mode and "r" not in mode and newline is None:
                newline = "\r\n"
            return real(file, mode, buffering, encoding, errors, newline, *args, **options)

        self.write("본문")
        here = self.files(self.base)
        with mock.patch("io.open", windows_open):
            self.write("본문")
        there = self.files(self.base)
        for name in ("rapidtriage-case-report.md", "rapidtriage-case-report.html"):
            self.assertEqual(there[name], here[name], name)
            self.assertNotIn(b"\r", here[name], name)


class RunDeliverableTests(DeliverableCase):
    def setUp(self) -> None:
        super().setUp()
        self.evidence = self.base / "evidence"
        self.evidence.mkdir()
        (self.evidence / "memo.txt").write_text("https://site.example/a", encoding="utf-8")
        (self.evidence / "mail.eml").write_text("From: a@x.example\nTo: b@y.example\nSubject: memo\n\nbody\n", encoding="utf-8")
        self.output = self.base / "out"
        run_triage_mode(self.evidence, mode="fraud", output_dir=self.output)
        self.store = RunJobStore()
        self.run_id = self.store.import_completed_run(self.output).run_id

    def test_an_export_cancelled_at_its_end_keeps_the_previous_workbook_and_hash_list(self) -> None:
        workbook = Path(str(build_run_artifact_export(self.store, self.run_id, generated_by=None)["output"]))
        before = self.files(self.output)

        def cancel_at_the_end(rows: int) -> None:
            if rows:
                raise Stopped

        with self.assertRaises(Stopped):
            build_run_artifact_export(self.store, self.run_id, generated_by=None, progress=cancel_at_the_end)
        self.assertEqual(self.files(self.output), before)
        self.assertTrue(artifact_export_is_whole(workbook, workbook.with_name(ARTIFACT_EXPORT_MANIFEST_NAME)))
        self.assertEqual(list(self.output.glob(".*.part")), [])

    def test_a_hash_list_that_cannot_be_written_is_not_published(self) -> None:
        def disk_full(path: Path, _files: object) -> None:
            path.write_text("파일명,크기(byte)\n", encoding="utf-8")
            raise OSError(errno.ENOSPC, "synthetic")

        before = self.files(self.output)
        with mock.patch("rapidtriage.core.artifact_export.write_artifact_export_manifest", disk_full), self.assertRaises(OSError):
            build_run_artifact_export(self.store, self.run_id, generated_by=None)
        self.assertEqual(self.files(self.output), before)

    def test_manifest_download_keeps_the_report_with_its_original_inputs(self) -> None:
        client = TestClient(create_app(self.store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN})
        self.addCleanup(client.close)
        url = f"/api/runs/{self.run_id}"
        mark = {"source": "files", "pointer": "/candidates/0", "include_in_report": True}
        self.assertEqual(client.post(f"{url}/bookmarks", json=mark).status_code, 200)
        report = Path(client.post(f"{url}/case-report", json={}).json()["report_path"])
        manifest = self.output / "rapidtriage-submission-manifest.json"
        expected = manifest.read_bytes()
        receipt = audit_path_for(manifest).read_bytes()
        client.post(f"{url}/bookmarks", json={**mark, "pointer": "/candidates/1"})
        self.assertEqual(client.get(f"{url}/submission-manifest").status_code, 200)
        self.assertNotEqual(manifest.read_bytes(), expected)
        history = self.output / "rapidtriage-case-report-history"
        history.mkdir(exist_ok=True)
        (history / "zz-note.txt").write_text("a loose file", encoding="utf-8")
        previous = Path(client.post(f"{url}/case-report", json={}).json()["previous_version"])
        self.assertEqual((previous / manifest.name).read_bytes(), expected)
        self.assertEqual((previous / audit_path_for(manifest).name).read_bytes(), receipt)
        self.assertTrue((previous / report.name).is_file())

    def test_a_submission_manifest_is_written_again_only_when_it_changed(self) -> None:
        client = TestClient(create_app(self.store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN})
        self.addCleanup(client.close)
        url = f"/api/runs/{self.run_id}"
        mark = {"source": "files", "pointer": "/candidates/0", "review_status": "relevant", "include_in_report": True}
        self.assertEqual(client.post(f"{url}/bookmarks", json=mark).status_code, 200)

        shown = client.get(f"{url}/submission-manifest").json()
        path = self.output / "rapidtriage-submission-manifest.json"
        recorded_before = audit_path_for(path).read_bytes()
        served = client.get(f"{url}/submission-manifest/file")
        self.assertEqual((served.json(), served.content), (shown, path.read_bytes()))
        self.assertEqual(audit_path_for(path).read_bytes(), recorded_before)

        source = Path(shown["items"][0]["evidence"]["path"])
        source.write_bytes(source.read_bytes()[::-1])
        changed = client.get(f"{url}/submission-manifest/file").json()
        self.assertEqual(changed["items"][0]["evidence"]["hashes"]["sha256"], hashlib.sha256(source.read_bytes()).hexdigest())
        recorded = json.loads(audit_path_for(path).read_text(encoding="utf-8"))["integrity"]["generated_outputs"]
        self.assertEqual([item["sha256"] for item in recorded], [hashlib.sha256(path.read_bytes()).hexdigest()])

        path.write_bytes(path.read_bytes().replace(b"relevant", b"rejected"))
        self.assertEqual(client.get(f"{url}/submission-manifest").json()["items"], changed["items"])


if __name__ == "__main__":
    unittest.main()
