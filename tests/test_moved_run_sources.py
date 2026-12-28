"""A finished image run whose folder was moved opens the files it extracted at their new place, and only those."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from typing import ClassVar
from unittest import mock

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.core import e01_lazy, e01_native
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.moved_run import evidence_locator
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.run_summary_file import recorded_path_here
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir
from tests import ntfs_volume_gen as gen

TOKEN = "synthetic-token"
SKIPPED = ["messaging", "mobile", "media-docs", "cross-platform", "memory"]
STAGE = "_disk_image"
NOTE = "Users/alice/Documents/notes.txt"


@unittest.skipIf(e01_native.ntfs_engine_choice()[0] is None, "no NTFS engine in this environment")
class MovedImageRunTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.shared = Path(temporary.name).resolve()
        image = cls.shared / "disk.raw"
        gen.build_disk_image(image, bulk_files=16, bulk_dirs=2)
        cls.original = cls.shared / "case one"
        with mock.patch.dict(os.environ, {"PATH": ""}):
            run_triage_mode(image, mode="fraud", output_dir=cls.original, skip_groups=SKIPPED)
        # WHY: every test needs a folder whose recorded place is gone; the outputs name this evidence path from now on.
        cls.finished = cls.shared / "finished"
        cls.original.rename(cls.finished)

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.moved = self.base / "archive" / "renamed case"
        shutil.copytree(self.finished, self.moved)

    def open(self, folder: Path | None = None) -> None:
        store = RunJobStore(state_path=self.base / "state" / "runs.json")
        self.client = TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN})
        self.addCleanup(store._executor.shutdown)
        self.addCleanup(self.client.close)
        imported = self.client.post("/api/runs/import", json={"output_dir": str(folder or self.moved)})
        self.assertEqual(imported.status_code, 201, imported.text)
        self.run_id = imported.json()["run_id"]

    def recorded(self, relative: str) -> str:
        """The path the run's rows name: below the folder the run was written to."""
        return str(self.original / STAGE / "filesystem" / relative)

    def read(self, path: str) -> tuple[int, bytes]:
        answer = self.client.get(f"/api/runs/{self.run_id}/source-file", params={"path": path})
        return answer.status_code, answer.content

    def test_existing_and_deleted_files_open_from_the_moved_folder(self) -> None:
        self.open()
        page = self.client.get(f"/api/runs/{self.run_id}/files", params={"limit": 200}).json()
        rows = {Path(row["path"]).name.partition("-")[2]: row for row in page["candidates"] if row["is_deleted"]}
        self.assertTrue(rows["deleted-small.txt"]["path"].startswith(str(self.original)))
        self.assertEqual(self.read(rows["deleted-small.txt"]["path"]), (200, b"gone but resident"))
        self.assertEqual(self.read(self.recorded(NOTE)), (200, b"resident body " * 10))
        shown = self.client.get(f"/api/runs/{self.run_id}/source-preview", params={"path": self.recorded(NOTE)})
        self.assertIn("resident body", shown.text)

    def test_a_copy_reads_its_own_files_and_never_those_left_behind(self) -> None:
        left = self.original / STAGE / "filesystem" / NOTE
        left.parent.mkdir(parents=True)
        self.addCleanup(shutil.rmtree, self.original)
        left.write_bytes(b"changed after the copy")
        self.open()
        self.assertEqual(self.read(self.recorded(NOTE)), (200, b"resident body " * 10))
        (self.moved / STAGE / "filesystem" / NOTE).unlink()
        status, body = self.read(self.recorded(NOTE))
        self.assertEqual(status, 404)
        self.assertIn("옮긴 폴더에 이 파일의 추출 사본이 없습니다", json.loads(body)["detail"]["message"])

    def test_nothing_outside_the_moved_folder_is_reachable_through_a_recorded_path(self) -> None:
        secret = self.moved.parent / "secret.txt"
        secret.write_bytes(b"not evidence of this run")
        self.open()
        for path in (
            f"{self.original}\\..\\secret.txt",
            f"{self.original}\\{STAGE}\\..\\..\\secret.txt",
            f"{self.original}-other\\secret.txt",
            str(secret),
        ):
            with self.subTest(path):
                status, body = self.read(path)
                self.assertIn(status, (403, 404))
                self.assertNotIn(b"not evidence", body)

    @unittest.skipUnless(os.name == "nt", "junctions")
    def test_a_link_in_the_moved_folder_does_not_lead_out(self) -> None:
        import _winapi

        outside = self.base / "outside"
        (outside / "Users").mkdir(parents=True)
        (outside / "Users" / "plan.txt").write_bytes(b"not evidence of this run")
        tree = self.moved / STAGE / "filesystem"
        shutil.rmtree(tree)
        _winapi.CreateJunction(str(outside), str(tree))
        self.addCleanup(os.rmdir, tree)
        self.open()
        status, body = self.read(self.recorded("Users/plan.txt"))
        self.assertIn(status, (403, 404))
        self.assertNotIn(b"not evidence", body)

    def test_the_extraction_of_another_run_is_not_opened_as_this_ones(self) -> None:
        checkpoint = next((self.moved / STAGE).glob("*stage-status.json"))
        payload = json.loads(checkpoint.read_text(encoding="utf-8"))
        payload["recovered_root_manifest"]["root"] = str(self.base / "another run" / STAGE / "filesystem")
        checkpoint.write_text(json.dumps(payload), encoding="utf-8")
        self.open()
        status, body = self.read(self.recorded(NOTE))
        self.assertIn(status, (403, 404))
        self.assertNotIn(b"resident body", body)
        self.assertIn("이 처리 작업이 만든 것이 아닙니다", json.loads(body)["detail"]["message"])

    def test_the_report_of_a_moved_run_hashes_and_describes_its_files(self) -> None:
        self.open()
        rows = self.client.get(f"/api/runs/{self.run_id}/files", params={"limit": 200}).json()["candidates"]
        index = next(n for n, row in enumerate(rows) if row["path"].endswith("deleted-report.pdf"))
        case = self.client.post(f"/api/runs/{self.run_id}/case-db/ensure", json={}).json()
        self.client.post("/api/case-db/review-batch", json={
            "database": case["database"], "case_id": case["case_id"], "run_id": self.run_id, "status": "relevant",
            "include_in_report": True, "targets": [{"collection": "files", "locator": f"/candidates/{index}"}],
        }).raise_for_status()
        with contextlib.closing(sqlite3.connect(case["database"])) as connection:
            bodies = [body for (body,) in connection.execute("SELECT body FROM indexed_document WHERE title LIKE '%notes.txt'")]
        self.assertTrue(any("resident body" in body for body in bodies))
        manifest = self.client.get(f"/api/runs/{self.run_id}/submission-manifest").json()
        self.assertEqual((len(manifest["items"]), manifest["skipped"]), (1, []))
        evidence = manifest["items"][0]["evidence"]
        self.assertTrue(evidence["path"].startswith(str(self.moved)))
        self.assertEqual((evidence["size"], evidence["original_modified_at"]), (33_333, rows[index]["fs_modified_at"]))
        self.assertEqual(evidence["deleted_file"]["original_path"], "Users/alice/Documents/deleted-report.pdf")
        report = self.client.post(f"/api/runs/{self.run_id}/case-report", json={}).json()
        text = Path(report["report_path"]).read_text(encoding="utf-8")
        self.assertIn("삭제된 파일이며 복구한 사본을 분석했습니다", text)
        self.assertIn("\\Users\\alice\\Documents\\deleted-report.pdf", text)

    def test_rows_can_be_extracted_from_a_moved_run(self) -> None:
        self.open()
        answer = self.client.post(f"/api/runs/{self.run_id}/extract", json={"rows": [{"path": self.recorded(NOTE)}]})
        self.assertEqual(answer.status_code, 200, answer.text)
        self.assertEqual(answer.json()["summary"]["extracted_count"], 1)


class RecordedPathTests(unittest.TestCase):
    def test_case_only_move_uses_the_new_posix_folder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for old, new in (("a", "b"), ("old", "moved"), ("1", "2"), ("이전", "사본"), ("a b", "a-b"), ("Case", "case")):
                with self.subTest(old=old, new=new):
                    original, moved = base / old, base / new
                    moved.mkdir()
                    if original.exists():
                        continue  # WHY: these spellings name the same evidence folder on this volume.
                    (moved / "note").write_bytes(b"copy")
                    here = recorded_path_here({"recorded_output_dir": str(original), "output_dir": str(moved)}, str(original / "note"))
                    self.assertEqual(Path(here).read_bytes(), b"copy")

    def test_case_sensitive_move_even_on_a_case_insensitive_host(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(Path, "samefile", return_value=False):
            old, new = Path(tmp) / "Case", Path(tmp) / "case"
            summary = {"recorded_output_dir": str(old), "output_dir": str(new)}
            for number in range(10):
                name = f"item-{number}.zip::a.txt"
                self.assertEqual(recorded_path_here(summary, str(old / name)), str(new / name))
                self.assertEqual(recorded_path_here(summary, str(new / name)), str(new / name))

    SUMMARY: ClassVar = {"recorded_output_dir": "D:\\case\\run", "output_dir": str(Path("/new/run").absolute())}

    def test_only_paths_below_the_recorded_folder_move(self) -> None:
        here = Path(self.SUMMARY["output_dir"])
        self.assertEqual(recorded_path_here(self.SUMMARY, "d:/CASE/run/_e01/fs/a.txt"), str(here / "_e01" / "fs" / "a.txt"))
        self.assertEqual(recorded_path_here(self.SUMMARY, "D:\\case\\run\\a.zip::b/c:d.txt"), f"{here / 'a.zip'}::b/c:d.txt")
        for path in ("D:\\case\\run2\\a.txt", "D:\\case\\run\\..\\a.txt", "D:\\case\\run\\C:\\a.txt", str(here / "a.txt"), "a.txt"):
            with self.subTest(path):
                self.assertEqual(recorded_path_here(self.SUMMARY, path), path)

    def test_a_run_that_was_not_moved_keeps_every_path(self) -> None:
        locate = evidence_locator({"output_dir": "D:\\case\\run"})
        self.assertEqual(locate("D:\\case\\run\\_e01\\fs\\a.txt"), "D:\\case\\run\\_e01\\fs\\a.txt")


class OnDemandTreeTests(unittest.TestCase):
    """The plan of an on-demand tree, without the Windows feature that serves it."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.tree = self.base / "moved" / "_e01" / "fs"
        self.image = self.base / "disk.E01"
        self.image.write_bytes(b"image")
        self.tree.mkdir(parents=True)
        self.plan([self.image])

    def plan(self, segments: list[Path]) -> None:
        rows = e01_lazy.plan_rows([("docs/a.txt", False, 5, None, None)], {})
        meta = {"extract_dir": "D:\\recorded\\_e01\\fs", "segments": [str(item) for item in segments]}
        e01_lazy.write_plan(e01_lazy.plan_path_for(self.tree), rows, meta)

    def test_the_tree_of_a_moved_run_is_served_where_it_is_now(self) -> None:
        with mock.patch.object(e01_lazy, "ensure_lazy_tree", return_value=True) as serve:
            self.assertEqual(e01_lazy.ensure_lazy_trees_below(self.base / "moved"), 1)
        serve.assert_called_once_with(self.tree)

    def test_an_unreadable_file_says_which_image_is_missing(self) -> None:
        wanted = self.tree / "docs" / "a.txt"
        with mock.patch.object(e01_lazy, "projfs_available", return_value=True):
            self.assertEqual(e01_lazy.on_demand_problem(wanted), "")
            self.image.unlink()
            self.assertIn(str(self.image), e01_lazy.on_demand_problem(wanted))
            self.assertEqual(e01_lazy.on_demand_problem(self.tree / "docs" / "unlisted.txt"), "")
            wanted.parent.mkdir()
            wanted.write_bytes(b"already copied")
            self.assertEqual(e01_lazy.on_demand_problem(wanted), "")

    def test_a_pc_without_the_windows_feature_is_told_so(self) -> None:
        with mock.patch.object(e01_lazy, "projfs_available", return_value=False):
            self.assertIn("Projected File System", e01_lazy.on_demand_problem(self.tree / "docs" / "a.txt"))


if __name__ == "__main__":
    unittest.main()
