"""The files lists, the folder tree and the listing across kinds answer the same whatever was asked before."""

from __future__ import annotations

import json
import os
import struct
import tempfile
import time
import unittest
import zlib
from pathlib import Path
from unittest import mock

try:
    from fastapi.testclient import TestClient

    from rapidtriage.api.app import create_app, files_ntfs, fs_tree
    from rapidtriage.api.app.artifact_filter import filter_across_kinds
    from rapidtriage.core.jobs import RunJobStore

    HAS_FASTAPI = True
except ImportError:
    HAS_FASTAPI = False

from rapidtriage.core.files.deleted_rows import deleted_positions
from tests import ntfs_synthetic as synth
from tests.test_ntfs_spec_audit import ROOT_RECORD

ROOT = synth.reference(5, 5)
USERS = synth.MftSpec(64, sequence=2, directory=True, names=[("Users", synth.WIN32, ROOT)])


def user_file(number: int, name: str, **state: object) -> synth.MftSpec:
    return synth.MftSpec(number, names=[(name, synth.WIN32, synth.reference(64, 2))], **state)


def mft(*files: synth.MftSpec) -> bytes:
    return synth.build_mft([synth.MftSpec(0, names=[("$MFT", synth.WIN32, ROOT)]), ROOT_RECORD, USERS, *files])


def png() -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    header = struct.pack(">IIBBBBB", 8, 8, 8, 0, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(bytes(72))) + chunk(b"IEND", b"")


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required")
class FileListTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        fs_tree.clear_fs_index_cache()
        files_ntfs.clear_ntfs_index_cache()

    def run_with(self, name: str, candidates: list[object], inventory: list[object] = (), *, root: str = "evidence") -> str:
        """An imported run whose files output lists ``candidates`` and ``inventory`` (path, or path and extra fields)."""
        self.evidence = self.base / name / root
        self.evidence.mkdir(parents=True)
        output = self.base / name / "run"
        output.mkdir()

        def rows(items: list[object]) -> list[dict[str, object]]:
            pairs = [item if isinstance(item, tuple) else (item, {}) for item in items]
            return [{"path": str(self.evidence / path), "name": Path(path).name, "size": 1, "categories": ["documents"], **more} for path, more in pairs]

        payload = {
            "command": "files", "root": str(self.evidence), "scan_scope_root": str(self.evidence), "summary": {},
            "candidates": rows(candidates), "inventory": rows(inventory), "inventory_count": len(inventory),
        }
        (output / "rapidtriage-files.json").write_text(json.dumps(payload), encoding="utf-8")
        summary = output / "rapidtriage-run-summary.json"
        summary.write_text(json.dumps({
            "command": "run", "profile_version": "rapidtriage-run-summary-v1", "mode": "hacking", "root": str(self.evidence),
            "output_dir": str(output), "source": {"type": "directory", "analysis_root": str(self.evidence)},
            "outputs": {"files": str(output / "rapidtriage-files.json"), "summary": str(summary)}, "summary": {"counts": {}},
        }), encoding="utf-8")
        store = RunJobStore()
        run_id = store.import_completed_run(output).run_id
        self.client = TestClient(create_app(store, auth_token="t"), headers={"X-RapidTriage-Token": "t"})
        return f"/api/runs/{run_id}"

    def get(self, url: str, expect: int = 200, **params: object) -> dict[str, object]:
        response = self.client.get(url, params=params)
        self.assertEqual(response.status_code, expect, response.text)
        return response.json()

    def analyse(self, run: str, kind: str, **options: object) -> str:
        response = self.client.post(f"{run}/analyses", json={"kind": kind, "options": options})
        self.assertLess(response.status_code, 300, response.text)
        analysis_id = response.json()["analysis_id"]
        deadline = time.monotonic() + 60
        while (state := self.get(f"{run}/analyses/{analysis_id}"))["status"] in ("queued", "running"):
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.02)
        self.assertEqual(state["status"], "completed", state)
        return analysis_id

    def analyse_mft(self, run: str, content: bytes) -> Path:
        path = self.evidence / "export" / "MFT.bin"
        path.parent.mkdir()
        path.write_bytes(content)
        self.analyse(run, "ntfs-meta", image_path=str(path))
        return path

    def test_ntfs_times_do_not_depend_on_the_list_opened_first(self) -> None:
        for order in (("candidates", "inventory"), ("inventory", "candidates")):
            with self.subTest(order=order):
                run = self.run_with(order[0], ["Docs/a.txt"], ["Users/b.exe"])
                self.analyse_mft(run, mft(user_file(71, "b.exe")))
                pages = {scope: self.get(f"{run}/files", scope=scope) for scope in order}
                self.assertEqual({page["ntfs_join"]["status"] for page in pages.values()}, {"joined"})
                self.assertEqual(pages["inventory"]["inventory"][0]["ntfs"]["entry_number"], 71)

    def test_an_exported_mft_is_the_source_of_the_analysis_not_of_the_files(self) -> None:
        run = self.run_with("mft", ["Users/b.txt", "Docs/only.txt"])
        exported = self.analyse_mft(run, mft(user_file(71, "b.txt")))
        page = self.get(f"{run}/files")
        self.assertEqual([(row["ntfs"] is not None, row["source_image"]) for row in page["candidates"]], [(True, None), (False, None)])
        self.assertEqual((page["ntfs_join"]["analysis_source"], page["ntfs_join"]["analysis_source_kind"]), (str(exported), "mft"))

    def test_a_file_deleted_by_its_mft_record_is_in_the_list_of_deleted_files(self) -> None:
        unknown = {"is_deleted": None, "recovery": {"deletion_state": "unknown"}}
        run = self.run_with("deleted", [("Users/gone.txt", unknown), ("Users/kept.txt", unknown)], [("Users/old.bin", unknown)])
        self.assertEqual(self.get(f"{run}/files", scope="deleted")["matched"], 0)
        self.analyse_mft(run, mft(user_file(70, "gone.txt", in_use=False), user_file(71, "kept.txt"), user_file(72, "old.bin", in_use=False)))
        listed = [row["name"] for scope in ("candidates", "inventory") for row in self.get(f"{run}/files", scope=scope)[scope] if row["is_deleted"]]
        deleted = self.get(f"{run}/files", scope="deleted")
        self.assertEqual(listed, ["gone.txt", "old.bin"])
        self.assertEqual(([row["name"] for row in deleted["deleted"]], deleted["matched"]), (listed, 2))

    def test_the_recovered_copy_of_a_file_deleted_by_its_record_counts_once(self) -> None:
        rows = [
            {"relative_path": "Users/gone.txt", "is_deleted": None},
            {"relative_path": "_deleted_mft/70-gone.txt", "is_deleted": True, "recovery": {"mft_ref": 70}},
            {"relative_path": "Users/kept.txt", "is_deleted": None},
        ]
        found = deleted_positions({"candidates": rows}, lambda row: 70 if row["relative_path"].endswith("gone.txt") else None)
        self.assertEqual(list(found["candidates"]), [1])

    def test_a_folder_name_keeps_its_last_space(self) -> None:
        run = self.run_with("space", ["Lab/a.txt", "Lab /b.txt"])
        for folder, name in (("Lab", "a.txt"), ("Lab ", "b.txt"), (f"{self.evidence}/Lab ", "b.txt")):
            with self.subTest(folder=folder):
                self.assertEqual([row["name"] for row in self.get(f"{run}/files", path_prefix=folder)["candidates"]], [name])

    def test_an_absolute_path_below_a_root_that_folds_longer(self) -> None:
        run = self.run_with("fold", ["AB/a.txt", "B/b.txt"], root="straße")
        self.assertEqual(self.get(f"{run}/fs-tree", path=str(self.evidence / "AB"))["node"]["path"], "AB")
        self.assertEqual(self.get(f"{run}/fs-tree", path=str(self.evidence))["node"]["path"], "")

    def test_folders_that_differ_in_case_stay_apart_where_the_medium_keeps_them_apart(self) -> None:
        with mock.patch.object(fs_tree, "_separate_folders", return_value=True):
            run = self.run_with("case", ["Case/a.txt", "case/b.txt", "case/c.txt", "Other/d.txt"])
            tree = self.get(f"{run}/fs-tree")
        self.assertEqual([(child["path"], child["file_count"]) for child in tree["children"]], [("Case", 1), ("case", 2), ("Other", 1)])
        for folder, names in (("Case", ["a.txt"]), ("case", ["b.txt", "c.txt"]), ("OTHER", ["d.txt"])):
            with self.subTest(folder=folder):
                self.assertEqual([row["name"] for row in self.get(f"{run}/files", path_prefix=folder)["candidates"]], names)
        self.get(f"{run}/files", 404, path_prefix="CASE")

    def test_the_medium_is_asked_whether_two_spellings_are_two_folders(self) -> None:
        for name in ("Case", "case"):
            (self.base / name).mkdir(exist_ok=True)
        sensitive = len([entry for entry in os.listdir(self.base) if entry.casefold() == "case"]) == 2
        self.assertEqual(fs_tree._separate_folders([str(self.base)], "", "Case", "case"), sensitive)
        self.assertFalse(fs_tree._separate_folders([str(self.base)], "", "Gone", "gone"))

    def test_only_matches_in_free_space_are_under_unallocated(self) -> None:
        run = self.run_with("carve", ["Users/report.doc", "c-blkls.bin"])
        (self.evidence / "Users").mkdir()
        for name in ("Users/report.doc", "c-blkls.bin"):
            (self.evidence / name).write_bytes(b"report text " * 20 + png() + b" more text")
        analysis = self.analyse(run, "carve", kinds=["png"])
        node, = [node for node in self.get(f"{run}/fs-tree")["special_nodes"] if node["id"] == "unallocated"]
        self.assertEqual((node["count"], node["analysis"]["analysis_id"]), (1, analysis))
        rows = self.get(f"{run}/analyses/{analysis}/rows", **node["rows_query"])["rows"]
        self.assertEqual([Path(row["path"]).name for row in rows], ["c-blkls.bin"])
        self.assertEqual(len(self.get(f"{run}/analyses/{analysis}/rows")["rows"]), 2)
        self.assertIn("deletion_state", self.get(f"{run}/analyses/{analysis}/rows", 422, deletion_state="free")["detail"])

    def test_a_carve_without_the_state_of_its_matches_is_not_called_unallocated(self) -> None:
        shown, hidden = fs_tree.special_nodes({}, None, {"analysis_id": "a", "row_count": 3, "summary": {"candidate_count": 3}})
        self.assertEqual(shown, [])
        self.assertIn("기록이 없습니다", next(node["reason"] for node in hidden if node["id"] == "unallocated"))

    def test_an_extraction_with_the_longest_name_can_be_downloaded(self) -> None:
        run = self.run_with("extract", ["a.txt"])
        path = self.evidence / "a.txt"
        path.write_text("x", encoding="utf-8")
        for _ in range(2):
            made = self.client.post(f"{run}/extract", json={"rows": [{"path": str(path)}], "output_name": "n" * 64})
            self.assertEqual(made.status_code, 200, made.text)
            self.assertEqual(self.client.get(made.json()["download_url"]).status_code, 200)
        self.assertEqual(self.client.post(f"{run}/extract", json={"rows": [{"path": str(path)}], "output_name": "n" * 65}).status_code, 422)
        listed = [entry["download_url"] for entry in self.get(f"{run}/dashboard")["exports"] if entry["type"] == "extract"]
        self.assertIn(made.json()["download_url"], listed)


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required")
class AcrossKindsTests(unittest.TestCase):
    def pages(self, kinds: dict[str, tuple[list[str], int]], **request: object) -> list[dict[str, object]]:
        """Every page of the rows named ``hit``; a kind is its readable rows and the number it recorded."""
        sources = [(kind, {"record_count": count, "artifacts": [{"path": path} for path in rows]}, Path("x")) for kind, (rows, count) in kinds.items()]
        pages, after = [], None
        while len(pages) < 20:
            page = filter_across_kinds(sources, path_contains="hit", artifact_types=None, after=after,
                                       rows_for=lambda _kind, payload, _path, start: list(enumerate(payload["artifacts"]))[start:], **request)
            pages.append(page["cross_kind"])
            after = page["cross_kind"]["next_after"]
            if after is None:
                return pages
        self.fail("the pages never end")

    def test_unreadable_rows_of_a_kind_between_two_pages_count_once(self) -> None:
        for middle in ({"b": ([], 1)}, {"b": ([], 1), "c": (["miss"], 3)}):
            with self.subTest(middle=middle):
                lost = sum(count - len(rows) for rows, count in middle.values())
                pages = self.pages({"a": (["hit"], 1), **middle, "z": (["hit", "hit"], 2)}, offset=0, limit=1)
                self.assertEqual([kind for page in pages for kind, _index in page["order"]], ["a", "z", "z"])
                self.assertEqual(pages[-1]["unreadable_rows"], lost)

    def test_a_page_cut_inside_the_offset_goes_on_skipping(self) -> None:
        pages = self.pages({"a": (["hit"] * 6, 6)}, offset=3, limit=1, scan_cap=2)
        self.assertEqual([index for page in pages for _kind, index in page["order"]], [3, 4, 5])


if __name__ == "__main__":
    unittest.main()
