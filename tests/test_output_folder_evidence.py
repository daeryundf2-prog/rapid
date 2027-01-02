"""One output folder holds the results of one evidence source, written by one run at a time."""

from __future__ import annotations

import errno
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from functools import partial
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.api.app.case_access import _snapshot_binds_run
from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.input_root import derive_child_input_root, resolve_input_root
from rapidtriage.core.jobs import RunJob, RunJobStore, RunRequest
from rapidtriage.core.run import RunModeError, run_triage_mode
from rapidtriage.core.run.output_check import check_run_output
from rapidtriage.core.run.output_claim import RUN_LOCK_NAME, claimed_output_dir
from tests import no_browser  # noqa: F401


class OutputFolderCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.output = self.base / "out"
        self.first = self.evidence("A", "계약서")
        self.second = self.evidence("B", "견적서")

    def evidence(self, name: str, text: str) -> Path:
        root = self.base / name
        root.mkdir()
        (root / f"{name}.txt").write_text(text, encoding="utf-8")
        return root


class SecondEvidenceTests(OutputFolderCase):
    def test_missing_serial_allows_a_large_legacy_file_but_checks_recorded_edges(self) -> None:
        from rapidtriage.core.run.incremental_indexing import (
            build_run_input_fingerprint,
        )

        path = self.first / "large.bin"
        with path.open("wb") as stream:
            stream.truncate(16 * 1024**2 + 1)
        stamp = path.stat().st_mtime_ns
        self.output.mkdir()
        record = self.output / "rapidtriage-run-fingerprint.json"
        listing = build_run_input_fingerprint(self.first, evidence_identity={"source_path": str(self.first)})
        listing.pop("volume_serial", None)
        large = next(row for row in listing["files"] if row["relative_path"] == path.name)
        self.assertIsNone(large["sha256"])
        edges = large.pop("edges_sha256")
        with mock.patch("rapidtriage.core.run.output_claim.volume_serial", return_value="BBBB0002"):
            record.write_text(json.dumps(listing), encoding="utf-8")
            self.assertTrue(check_run_output(self.first, self.output, measure_space=False).writable)
            os.utime(path, ns=(stamp, stamp + 5_000_000_000))
            self.assertEqual(check_run_output(self.first, self.output).level, "block")
            os.utime(path, ns=(stamp, stamp))
            large["edges_sha256"] = edges
            record.write_text(json.dumps(listing), encoding="utf-8")
            self.assertTrue(check_run_output(self.first, self.output).writable)
            for offset in (0, path.stat().st_size - 1):
                with path.open("r+b") as stream:
                    stream.seek(offset)
                    stream.write(b"x")
                os.utime(path, ns=(stamp, stamp))
                self.assertEqual(check_run_output(self.first, self.output).level, "block")
                with path.open("r+b") as stream:
                    stream.seek(offset)
                    stream.write(b"\0")
                os.utime(path, ns=(stamp, stamp))
            listing["volume_serial"] = "AAAA0001"
            record.write_text(json.dumps(listing), encoding="utf-8")
            self.assertFalse(check_run_output(self.first, self.output, measure_space=False).writable)

    def test_a_derived_input_can_resume_only_with_the_same_child_folder(self) -> None:
        parent = resolve_input_root(self.first)
        child = derive_child_input_root(parent, self.first / "one")
        other = derive_child_input_root(parent, self.first / "two")
        for folder in (child.root_path, other.root_path):
            folder.mkdir()
            (folder / "file.txt").write_bytes(b"content")
        run = partial(run_triage_mode, mode="fraud", output_dir=self.output, case_db=False)
        run(child)
        run(child, resume=True)
        with self.assertRaisesRegex(RunModeError, "원본 폴더"):
            run(other, resume=True)

    def test_one_missing_volume_number_does_not_bypass_content_comparison(self) -> None:
        run_triage_mode(self.first, mode="fraud", output_dir=self.output, case_db=False)
        record = self.output / "rapidtriage-run-fingerprint.json"
        listing = json.loads(record.read_bytes())
        listing.pop("volume_serial", None)
        record.write_text(json.dumps(listing), encoding="utf-8")
        source = self.first / "A.txt"
        stamp = source.stat().st_mtime_ns
        with mock.patch("rapidtriage.core.run.output_claim.volume_serial", return_value="BBBB0002"):
            self.assertEqual(check_run_output(self.first, self.output).level, "ok")
            source.write_bytes(source.read_bytes()[::-1])
            os.utime(source, ns=(stamp, stamp))
            self.assertEqual(check_run_output(self.first, self.output).level, "block")

    def test_damaged_records_do_not_allow_a_run_to_mix_results(self) -> None:
        run_triage_mode(self.first, mode="fraud", output_dir=self.output, case_db=False)
        summary = self.output / "rapidtriage-run-summary.json"
        fingerprint = self.output / "rapidtriage-run-fingerprint.json"
        listing = json.loads(fingerprint.read_bytes())
        listing["files"] = [{}]
        for damaged in (json.dumps(listing), "{"):
            fingerprint.write_text(damaged, encoding="utf-8")
            self.assertEqual(check_run_output(self.first, self.output).level, "block")
        summary.write_bytes(b"{")
        with self.assertRaises(RunModeError):
            run_triage_mode(self.second, mode="fraud", output_dir=self.output, resume=True, case_db=False)
        self.assertEqual(summary.read_bytes(), b"{")
        self.assertEqual(fingerprint.read_bytes(), b"{")

    def test_a_second_evidence_source_is_refused_and_the_first_results_stay(self) -> None:
        run_triage_mode(self.first, mode="fraud", output_dir=self.output)
        before = {path: path.read_bytes() for path in self.output.rglob("*") if path.is_file()}

        with self.assertRaisesRegex(RunModeError, "다른 증거의 처리 결과"):
            run_triage_mode(self.second, mode="fraud", output_dir=self.output)
        with self.assertRaisesRegex(RunModeError, "다른 증거의 처리 결과"):
            run_triage_mode(self.second, mode="fraud", output_dir=self.output, resume=True)

        self.assertEqual({path: path.read_bytes() for path in self.output.rglob("*") if path.is_file()}, before)
        self.assertEqual(check_run_output(self.second, self.output).level, "block")
        self.assertEqual(check_run_output(self.first, self.output).level, "ok")

    def test_the_folder_of_a_run_that_ended_before_its_summary_is_recognised(self) -> None:
        run_triage_mode(self.first, mode="fraud", output_dir=self.output, case_db=False)
        (self.output / "rapidtriage-run-summary.json").unlink()

        self.assertEqual(check_run_output(self.second, self.output).level, "block")

    def test_the_same_evidence_can_be_processed_again(self) -> None:
        run_triage_mode(self.first, mode="fraud", output_dir=self.output)
        link = self.base / "link"
        try:
            link.symlink_to(self.first, target_is_directory=True)
        except OSError:
            link = self.first

        run_triage_mode(link, mode="fraud", output_dir=self.output)

    def test_another_stick_at_the_same_path_is_refused(self) -> None:
        def files(**named: str) -> None:
            for path in self.first.iterdir():
                path.unlink()
            for name, text in named.items():
                (self.first / f"{name}.txt").write_text(text, encoding="utf-8")
                os.utime(self.first / f"{name}.txt", (1_700_000_000, 1_700_000_000))

        serial = "rapidtriage.core.run.output_claim.volume_serial"
        mounted = mock.patch("rapidtriage.core.run.output_claim.os.path.ismount", lambda path: Path(path) == self.first)
        for stick, now in (("AAAA0001", "BBBB0002"), (None, None)):
            files(contract="계약서", readme="같은 파일")
            run = partial(run_triage_mode, self.first, mode="fraud", output_dir=self.output / str(stick))
            with mock.patch("rapidtriage.core.run.incremental_indexing.fingerprint.volume_serial", return_value=stick):
                run()
                files(contract="고친 계약서", readme="같은 파일")
                with mock.patch(serial, return_value=stick):
                    run(resume=True)
            files(quote="견적서", **({"readme": "같은 파일"} if stick else {}))
            with mounted, mock.patch(serial, return_value=now), self.assertRaisesRegex(RunModeError, "같은 경로"):
                run(resume=True)

    def test_a_different_volume_with_matching_names_sizes_and_times_is_checked_by_hash(self) -> None:
        with mock.patch("rapidtriage.core.run.incremental_indexing.fingerprint.volume_serial", return_value="AAAA0001"):
            run_triage_mode(self.first, mode="fraud", output_dir=self.output, case_db=False)
        (path,) = self.first.iterdir()
        stamp = path.stat().st_mtime_ns
        with mock.patch("rapidtriage.core.run.output_claim.volume_serial", return_value="BBBB0002"):
            self.assertEqual(check_run_output(self.first, self.output).level, "ok")
            path.write_bytes("견적서".encode())
            os.utime(path, ns=(stamp, stamp))
            with mock.patch("rapidtriage.core.run.output_claim._HASHED_BYTES_MAX", 1), self.assertLogs(
                "rapidtriage.core.run.output_claim", "WARNING"
            ):
                self.assertEqual(check_run_output(self.first, self.output).level, "warn")
            self.assertEqual(check_run_output(self.first, self.output).level, "block")
            with self.assertRaisesRegex(RunModeError, "같은 경로"):
                run_triage_mode(self.first, mode="fraud", output_dir=self.output, case_db=False, resume=True)

    def test_a_copy_of_the_same_evidence_on_a_disk_with_other_file_times_is_accepted(self) -> None:
        serial = "rapidtriage.core.run.output_claim.volume_serial"
        with mock.patch("rapidtriage.core.run.incremental_indexing.fingerprint.volume_serial", return_value="AAAA0001"):
            run_triage_mode(self.first, mode="fraud", output_dir=self.output, case_db=False)
        (path,) = self.first.iterdir()
        written = path.stat().st_mtime_ns
        with mock.patch(serial, return_value="BBBB0002"):
            for shift in (1_500_000_000, 9 * 3_600_000_000_000):
                os.utime(path, ns=(written + shift, written + shift))
                self.assertEqual(check_run_output(self.first, self.output).level, "ok", shift)
            path.write_bytes(path.read_bytes()[::-1])
            os.utime(path, ns=(written + shift, written + shift))
            self.assertEqual(check_run_output(self.first, self.output).level, "block")

    def test_an_unverified_volume_change_cannot_overwrite_results(self) -> None:
        run = partial(run_triage_mode, self.first, mode="fraud", output_dir=self.output, case_db=False)
        with mock.patch("rapidtriage.core.run.incremental_indexing.fingerprint.volume_serial", return_value="AAAA0001"):
            run()
        fingerprint = self.output / "rapidtriage-run-fingerprint.json"
        summary = self.output / "rapidtriage-run-summary.json"
        before = summary.read_bytes()
        with mock.patch("rapidtriage.core.run.output_claim.volume_serial", return_value="BBBB0002"):
            with mock.patch("rapidtriage.core.run.output_claim._HASHED_BYTES_MAX", 1):
                preview = check_run_output(self.first, self.output)
                self.assertFalse(preview.writable)
                self.assertNotIn("저장합니다", preview.message)
                with self.assertRaisesRegex(RunModeError, "비교하지 못했습니다"):
                    run(resume=True)
            record = json.loads(fingerprint.read_bytes())
            record["summary"]["truncated"] = True
            fingerprint.write_text(json.dumps(record), encoding="utf-8")
            with self.assertRaisesRegex(RunModeError, "일부"):
                run()
        self.assertEqual(summary.read_bytes(), before)

    def test_files_with_another_time_are_compared_by_content(self) -> None:
        serial = "rapidtriage.core.run.output_claim.volume_serial"
        for number in range(8):
            (self.first / f"setting{number}.ini").write_text(f"option={number}", encoding="utf-8")
        database = self.first / "contacts.db"
        database.write_bytes(b"first owner" * 100)
        with mock.patch("rapidtriage.core.run.incremental_indexing.fingerprint.volume_serial", return_value="AAAA0001"):
            run_triage_mode(self.first, mode="fraud", output_dir=self.output, case_db=False)
        written = {path: path.stat().st_mtime_ns for path in self.first.iterdir()}

        def level(shift: int, *only: Path, budget: int = 256 * 1024**2) -> tuple[str, bool]:
            for path, time_ns in written.items():
                moved = time_ns + (shift if not only or path in only else 0)
                os.utime(path, ns=(moved, moved))
            with mock.patch(serial, return_value="BBBB0002"), mock.patch(
                "rapidtriage.core.run.output_claim._HASHED_BYTES_MAX", budget
            ):
                check = check_run_output(self.first, self.output)
            return check.level, "비교하지 못했습니다" in check.message

        self.assertEqual(level(3_600_000_000_000), ("ok", False))
        with self.assertLogs("rapidtriage.core.run.output_claim", "WARNING"):
            self.assertEqual(level(3_600_000_000_000, budget=1_110), ("warn", True))
        database.write_bytes(b"other owner" * 100)
        self.assertEqual(level(3_600_000_000_000), ("block", False))
        self.assertEqual(level(3_600_000_000_000, budget=1_110), ("block", False))
        # WHY: a time that differs by less than the coarsest file system timestamp is no proof of the same content.
        self.assertEqual(level(1_000_000_000, database), ("block", False))

    def test_the_web_check_names_the_other_evidence(self) -> None:
        run_triage_mode(self.first, mode="fraud", output_dir=self.output, case_db=False)
        with mock.patch.dict(os.environ, {"RAPIDTRIAGE_DISABLE_AUTH": "1"}):
            client = TestClient(create_app(RunJobStore()), base_url="http://127.0.0.1:8765")
        with client:
            answer = client.post(
                "/api/run-output-check", json={"root": str(self.second), "mode": "fraud", "output_dir": str(self.output)}
            ).json()
        self.assertEqual(answer["level"], "block")
        self.assertIn(str(self.first), answer["message"])


class OneRunAtATimeTests(OutputFolderCase):
    def test_a_share_without_locks_names_the_missing_support(self) -> None:
        from rapidtriage.cli.instance import ServerAlreadyRunning, _lock_run_list
        from rapidtriage.core.run.output_claim import OutputFolderBusy

        problem = OSError(errno.ENOTSUP, "unsupported")
        with mock.patch("rapidtriage.core.run.output_claim.try_lock_file", side_effect=problem):
            with self.assertRaisesRegex(OutputFolderBusy, "잠금 미지원"), claimed_output_dir(self.output):
                self.fail("shared folder was opened without a lock")
        with mock.patch("rapidtriage.cli.instance.try_lock_file", side_effect=problem):
            with self.assertRaisesRegex(ServerAlreadyRunning, "잠금 미지원"):
                _lock_run_list(self.output / "web.lock")

    def test_a_sharing_error_cannot_let_a_second_run_write_into_the_folder(self) -> None:
        busy = PermissionError(13, "공유 위반")
        busy.winerror = 32
        with claimed_output_dir(self.output), mock.patch("rapidtriage.core.run.output_claim.try_lock_file", side_effect=busy):
            with self.assertRaisesRegex(RunModeError, "출력 폴더를 잠글 수 없어"):
                run_triage_mode(self.first, mode="fraud", output_dir=self.output, case_db=False)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_a_failed_identity_check_releases_the_lock_for_a_retry(self) -> None:
        from rapidtriage.core.run.output_claim import OutputFolderBusy

        with mock.patch.object(os.path, "samestat", side_effect=PermissionError(13, "공유 위반")):
            with self.assertRaises(OutputFolderBusy), claimed_output_dir(self.output):
                self.fail("unverified lock")
        with claimed_output_dir(self.output):
            self.assertTrue((self.output / RUN_LOCK_NAME).is_file())

    def test_a_folder_another_run_writes_into_is_refused(self) -> None:
        self.output.mkdir()
        with claimed_output_dir(self.output), self.assertRaisesRegex(RunModeError, "다른 처리 작업"):
            run_triage_mode(self.first, mode="fraud", output_dir=self.output)

        run_triage_mode(self.first, mode="fraud", output_dir=self.output, case_db=False)
        self.assertFalse((self.output / RUN_LOCK_NAME).exists())


class AlreadyMixedTests(OutputFolderCase):
    """Folders that a version without the check filled with two evidence sources stay readable, and say so."""

    def test_a_search_of_a_mixed_run_database_says_so(self) -> None:
        with mock.patch("rapidtriage.core.run.output_check.other_evidence_problem", return_value=None):
            for root in (self.first, self.second):
                summary = run_triage_mode(root, mode="fraud", output_dir=self.output)
        database = CaseDatabase(Path(str(summary["outputs"]["case_db"])))

        found = database.search_case(case_id=str(summary["case_db"]["case_id"]), keywords=["계약서"])

        self.assertEqual(found["summary"]["match_count"], 1)
        self.assertTrue(any(str(self.first) in warning and str(self.second) in warning for warning in found["warnings"]))
        with closing(sqlite3.connect(database.path)) as connection:
            connection.execute("DELETE FROM evidence_source WHERE original_path = ?", (str(self.second),))
            connection.commit()
        self.assertEqual(database.search_case(case_id=str(summary["case_db"]["case_id"]), keywords=["계약서"])["warnings"], [])

    def test_a_case_grant_does_not_open_a_folder_another_evidence_source_wrote_into(self) -> None:
        store = RunJobStore()
        request = RunRequest(root=str(self.first), mode="fraud", output_dir=str(self.output))
        store._jobs["run-a"] = RunJob(run_id="run-a", request=request, status="completed")
        snapshot = {
            "run_id": "run-a",
            "snapshot": {"request": request.to_dict(), "evidence": {"path": str(self.first)}},
        }
        self.assertTrue(_snapshot_binds_run(snapshot, store))

        store._jobs["run-b"] = RunJob(
            run_id="run-b",
            request=RunRequest(root=str(self.second), mode="fraud", output_dir=str(self.output)),
            status="completed",
        )
        self.assertFalse(_snapshot_binds_run(snapshot, store))


if __name__ == "__main__":
    unittest.main()
