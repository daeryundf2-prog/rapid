"""On-demand E01 trees: the same files as a full copy, read from the image when they are opened."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import random
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
import zlib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from rapidtriage.core import collection_index as collect
from rapidtriage.core import (
    e01_extract_engine,
    e01_lazy,
    e01_native,
    on_demand_open,
    placeholder_files,
    read_log,
)
from rapidtriage.core.e01_lazy import (
    CatalogRow,
    OnDemandTree,
    lazy_materialization_choice,
    lazy_tree_stats,
    plan_entries,
    stop_lazy_tree,
    write_plan,
)
from rapidtriage.core.e01_native.ntfs_streams import EXTEND_RECORD
from rapidtriage.core.ewf_chunks import structure_digest
from rapidtriage.core.files.candidates import build_file_candidate
from rapidtriage.core.image_io import imread_unicode_safe
from rapidtriage.core.jobs.execution import execute_run_request
from rapidtriage.core.jobs.records import RunRequest
from rapidtriage.core.kakaotalk_residue_memory import (
    ResidueSourceStatus,
    iter_native_segments,
)
from rapidtriage.core.memscan import resolve_memscan_engine
from rapidtriage.core.native_engines import E01_MATERIALIZE_ENV
from rapidtriage.core.run.source import unread_evidence_note
from rapidtriage.core.run.stage_reuse import NON_REUSABLE_COLLECTION_STATUSES
from rapidtriage.core.unread_evidence import watching
from tests.ewf_writer import CHUNK, ewf_segments, write_e01
from tests.ntfs_volume_gen import VolumeBuilder, build_disk_image

_TICKS_2020 = 132_223_104_000_000_000
_NS_2020 = 1_577_836_800 * 10**9
WINDOWS = unittest.skipUnless(sys.platform == "win32", "placeholders need Windows")


def _row(path: str, content: bytes, **fields: object) -> CatalogRow:
    digests = {name: hashlib.new(name, content).hexdigest() for name in ("md5", "sha1", "sha256")}
    return CatalogRow({"path": path, "record": 0, "size": len(content), "error": None, **digests, **fields})


class PlanEntryTests(unittest.TestCase):
    def test_an_older_plan_remains_readable_but_unreported_omissions_block_resume(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(e01_lazy, "_cannot_serve", return_value=""):
            tree = Path(tmp) / "fs"
            plan = e01_lazy.plan_path_for(tree)
            meta = {"version": "e01-lazy-tree-v4", "extract_dir": str(tree)}
            write_plan(plan, plan_entries([], [_row("ok.txt", b"data")]), meta)
            catalog = tree.parent / e01_lazy.E01_CATALOG_FILE_NAME
            catalog.write_text('{"path":"ok.txt"}\n{"path":"bad.txt","error":"failed"}\n', encoding="utf-8")
            with mock.patch.object(e01_lazy, "missing_segment", return_value="image.E01"):
                self.assertIn("image.E01", e01_lazy.tree_resume_problem(tree, 1))
            with catalog.open("a", encoding="utf-8") as stream:
                stream.write('{"path":"long.txt"}\n')
            self.assertIn("다시 처리", e01_lazy.tree_resume_problem(tree, 1))
            self.assertEqual(e01_lazy.read_plan_meta(plan), meta)

    def test_a_skipped_parent_does_not_hide_an_absent_file_in_a_shorter_folder(self) -> None:
        from rapidtriage.artifacts.windows.evidence_presence import EvidenceTree
        from rapidtriage.core.e01.contract import E01_STAGE_CHECKPOINT_NAME

        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp) / "fs"
            tree.mkdir()
            prefix = e01_lazy.windows_path_length(str(tree)) + 1
            parent = "docs/" + "a" * (248 - prefix - len("docs/"))
            skipped = parent + "/x"
            absent = "docs/" + "a" * (240 - prefix - len("docs/")) + "/missing.txt"
            stats = Counter()
            with mock.patch.object(e01_lazy, "_long_paths_blocked", return_value=True):
                catalog = [_row(skipped, b"data")]
                self.assertEqual(list(plan_entries([], catalog, extract_dir=tree, counts=stats)), [])
            manifest = {"native_extraction_stats": stats}
            (tree.parent / E01_STAGE_CHECKPOINT_NAME).write_text(json.dumps({"recovered_root_manifest": manifest}), encoding="utf-8")
            volume = EvidenceTree(tree, system_volume=False)
            self.assertIsNone(volume.recorded_path("C:\\" + skipped.replace("/", "\\")).state)
            self.assertIs(volume.presence("C:\\" + absent.replace("/", "\\"), folder=False).state, False)

    def test_folders_come_before_their_files_and_unreadable_files_are_left_out(self) -> None:
        catalog = [
            _row("Windows/System32/config/SYSTEM", bytes(64), modified_ticks=_TICKS_2020, accessed_ticks=_TICKS_2020),
            _row("Users/u1/notes.txt", b"hello"),
            _row("Users/u1/broken.bin", bytes(10), error="read failed"),
        ]
        entries = list(plan_entries(["Windows", "Empty"], catalog))
        self.assertEqual(
            [(entry.relpath, entry.is_dir) for entry in entries],
            [("Windows", True), ("Empty", True), ("Windows/System32", True), ("Windows/System32/config", True),
             ("Windows/System32/config/SYSTEM", False), ("Users", True), ("Users/u1", True), ("Users/u1/notes.txt", False)],
        )
        system = entries[4]
        self.assertEqual((system.size, system.atime_ns, system.mtime_ns, system.digest_length), (64, _NS_2020, _NS_2020, 64))

    def test_a_file_that_states_more_than_its_volume_holds_is_known_by_its_head(self) -> None:
        head = base64.b64encode(zlib.compress(b"head")).decode()
        row = _row("big.bin", b"", size=1 << 30, head_len=4, head_z=head, hash_skipped=True)
        (entry,) = plan_entries([], [row])
        self.assertEqual((entry.digest, entry.digest_length), (hashlib.sha256(b"head").digest(), 4))

    def test_paths_a_full_extraction_cannot_create_are_left_out(self) -> None:
        folder = "d" * 100
        catalog = [_row(f"{folder}/{folder}/ok.txt", b"x"), _row(f"{folder}/{folder}/{'f' * 100}", b"x"), _row(f"{folder}/{folder}/{folder}/a", b"x")]
        root = Path(tempfile.gettempdir()).anchor + "e"
        with mock.patch.object(e01_lazy, "_long_paths_blocked", return_value=True):
            files = [entry.relpath for entry in plan_entries([], catalog, extract_dir=Path(root)) if not entry.is_dir]
        self.assertEqual(files, [f"{folder}/{folder}/ok.txt"])

    def test_long_paths_are_reported_as_missing_from_the_copy_only(self) -> None:
        from rapidtriage.artifacts.windows.evidence_presence import EvidenceTree
        from rapidtriage.core.e01.contract import E01_STAGE_CHECKPOINT_NAME
        from rapidtriage.core.e01.native_extraction import native_coverage_notes
        from rapidtriage.core.run.source import extraction_left_out, files_left_out

        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp) / "fs"
            (tree / "자료/하위/기록").mkdir(parents=True)
            path = "자료/하위/기록/" + "긴경로/" * 62 + "계약서.hwp"
            names = ["ok.txt", path, "_deleted_mft/42-" + "📁" * 120 + ".log"]
            catalog = tree.parent / "catalog.jsonl"
            catalog.write_text("".join(json.dumps(_row(name, b"x").fields) + "\n" for name in names), encoding="utf-8")
            report = {"stats": {"errors": 0, "deleted_read_errors": 0, "short_files": 0}}
            with mock.patch.object(e01_lazy, "_long_paths_blocked", return_value=True), mock.patch.object(e01_lazy, "create_placeholders"):
                placed = e01_lazy._lay_out(tree, {}, catalog, {"folders": [], "report": report, "mft_bytes": None})
            stats = placed["report"]["stats"]
            self.assertEqual((stats["files"], stats["errors"], stats["deleted_read_errors"]), (1, 2, 1))
            self.assertIn("파일 2개", native_coverage_notes(stats)[0][0])
            result = SimpleNamespace(recovered_root_manifest={"native_extraction_stats": stats})
            self.assertEqual(files_left_out(result), 2)
            self.assertIn("경로", extraction_left_out(result))
            (tree.parent / E01_STAGE_CHECKPOINT_NAME).write_text(json.dumps(vars(result)), encoding="utf-8")
            evidence = EvidenceTree(tree, system_volume=False)
            self.assertIsNone(evidence.recorded_path("C:\\" + path.replace("/", "\\")).state)
            self.assertIs(evidence.recorded_path(r"C:\자료\하위\기록\없음.txt").state, False)


class SameNameTests(unittest.TestCase):
    """Two evidence files never become one place in the tree."""

    def lay_out(self, tree: Path, *paths: str) -> None:
        catalog = tree.parent / "catalog.jsonl"
        catalog.write_text("".join(json.dumps(_row(path, b"x").fields) + "\n" for path in paths), encoding="utf-8")
        report = {"stats": {"errors": 0, "deleted_read_errors": 0, "short_files": 0}}
        e01_lazy._lay_out(tree, {}, catalog, {"folders": [], "report": report, "mft_bytes": None})

    def test_names_that_differ_as_windows_compares_them_stay_two_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plan = Path(tmp) / "plan.sqlite"
            names = ["stra\u00dfe.txt", "strasse.txt", "보고서.txt"]
            if sys.platform == "win32":
                names += ["\u03b1\u03c2.txt", "\u03b1\u03c3.txt"]
            write_plan(plan, plan_entries([], [_row(name, b"x") for name in names]), {})
            with contextlib.closing(e01_lazy._open_plan(plan)) as con:
                found = [e01_lazy._planned_entry(con, name) for name in names]
                spelled = e01_lazy._planned_entry(con, "STRA\u00dfE.TXT")
        self.assertEqual([entry and entry.relpath for entry in found], names)
        self.assertEqual(spelled and spelled.relpath, names[0])

    @WINDOWS
    def test_a_name_that_is_taken_stops_the_tree_and_leaves_nothing_of_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp) / "_e01" / "fs"
            tree.mkdir(parents=True)
            with self.assertRaises(e01_lazy.SameNameError):
                self.lay_out(tree, "docs/a.txt", "docs/A.TXT")
            self.assertEqual(list(tree.parent.iterdir()), [])

    @WINDOWS
    def test_a_name_that_the_drive_has_already_stops_the_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp) / "_e01" / "fs"
            tree.mkdir(parents=True)
            (tree / "a.txt").write_bytes(b"first")
            with self.assertRaises(e01_lazy.SameNameError):
                self.lay_out(tree, "b.txt", "A.txt")
            self.assertEqual(list(tree.parent.iterdir()), [])


class RecoveredManifestTests(unittest.TestCase):
    def test_an_on_demand_tree_takes_its_manifest_digests_from_its_plan(self) -> None:
        from rapidtriage.core import e01

        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp) / "_e01" / "fs"
            tree.mkdir(parents=True)
            (tree / "a.txt").write_bytes(b"abc")
            (tree / "b.txt").write_bytes(b"hello")

            def digests() -> dict[str, str]:
                return {row["relative_path"]: row["sha256"] for row in e01.build_recovered_root_manifest(tree)["files"]}

            full = digests()
            write_plan(e01_lazy.plan_path_for(tree), plan_entries([], [_row("a.txt", b"xyz"), _row("b.txt", b"another size")]), {})
            self.assertEqual(digests(), full)
            with mock.patch("rapidtriage.core.e01.recovered_root.is_tree", return_value=True):
                planned = digests()
        self.assertEqual(planned, {"a.txt": hashlib.sha256(b"xyz").hexdigest(), "b.txt": full["b.txt"]})


class ImportedRunServingTests(unittest.TestCase):
    def test_importing_a_finished_run_serves_its_on_demand_trees(self) -> None:
        from tests.test_d26_submission import HAS_FASTAPI, run_cli

        if not HAS_FASTAPI:
            self.skipTest("fastapi is required for RapidTriage API tests")
        from rapidtriage.api.app import routes_runs
        from rapidtriage.core.jobs import RunJobStore
        from tests.test_rapidtriage_api import api_test_client

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            selection = base / "selection"
            selection.mkdir()
            (selection / "sample.txt").write_text("synthetic", encoding="utf-8")
            output = base / "run"
            self.assertEqual(
                run_cli(str(selection), "--output-dir", str(output), "--mode", "fraud",
                        "--skip-group", "messaging", "--skip-group", "mobile"),
                0,
            )
            client = api_test_client(RunJobStore(), case_db_roots=[str(base)])
            self.addCleanup(client.close)
            with mock.patch.object(routes_runs.lifecycle, "ensure_lazy_trees_below") as serve:
                client.post("/api/runs/import", json={"output_dir": str(output)}).raise_for_status()
            serve.assert_called_once_with(output)


class AuditInventoryTests(unittest.TestCase):
    def test_an_on_demand_tree_is_left_out_of_the_output_inventory_but_its_catalog_stays(self) -> None:
        from rapidtriage.core import run

        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "out"
            stage = output / "_e01"
            tree = stage / "fs"
            (tree / "Windows").mkdir(parents=True)
            (tree / "Windows" / "a.dll").write_bytes(b"MZ")
            (stage / "catalog.jsonl").write_text("{}\n", encoding="utf-8")
            (output / "report.json").write_text("{}", encoding="utf-8")
            full = {label for label, _path in run.receipt.audited_run_outputs(output, [], live_files=[])}
            self.assertIn("output-file:_e01/fs/Windows/a.dll", full)
            write_plan(e01_lazy.plan_path_for(tree), [], {"extract_dir": str(tree)})
            lazy = {label for label, _path in run.receipt.audited_run_outputs(output, [], live_files=[])}
        self.assertNotIn("output-file:_e01/fs/Windows/a.dll", lazy)
        self.assertTrue(
            {"output-file:_e01/catalog.jsonl", "output-file:report.json", "output-file:_e01/rapidtriage-lazy-tree.sqlite"}
            <= lazy
        )


class ImagePlaceTests(unittest.TestCase):
    """An image that moved is read again only when it looks like the one the run read."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.image = Path(temp.name).resolve() / "disk.E01"
        write_e01(self.image, bytes(range(256)) * 512)
        self.meta = {
            "segments": [str(self.image)], "segment_sizes": [self.image.stat().st_size],
            "image_structure": structure_digest([self.image])["sha256"], "byte_offset": 0, "partition_size": 512, "mft_copy": None,
        }

    def opened(self) -> str:
        """What opening the image says; the synthetic one holds no volume."""
        reader = mock.Mock(CatalogImage=mock.Mock(side_effect=OSError("no volume")))
        try:
            with mock.patch.object(e01_lazy, "load_extract_extension", return_value=(reader, "")):
                e01_lazy.open_catalog_image(self.image.parent / "fs", self.meta)
        except Exception as exc:
            return str(exc)
        return ""

    @unittest.skipUnless(sys.platform == "win32", "drive letters")
    def test_a_drive_that_got_another_letter_is_found(self) -> None:
        there = {**self.meta, "segments": ["B" + str(self.image)[1:]]}
        self.assertEqual(e01_lazy.image_segments(there), [str(self.image)])
        for other in ({"segment_sizes": [1]}, {"image_structure": "0" * 64}, {"image_structure": None}):
            self.assertEqual(e01_lazy.image_segments({**there, **other}), there["segments"], other)

    def test_another_image_in_the_place_is_not_read(self) -> None:
        self.assertNotIn("다른 이미지", self.opened())
        size = self.image.stat().st_size
        write_e01(self.image, bytes(reversed(range(256))) * 512)
        self.assertEqual(self.image.stat().st_size, size)
        self.assertIn("처리할 때와 다른 이미지가 그 위치에 있어", self.opened())


class LazyChoiceTests(unittest.TestCase):
    def test_every_file_is_copied_unless_the_examiner_asks_for_the_other_way(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {E01_MATERIALIZE_ENV: ""}), mock.patch.object(
            e01_lazy, "load_extract_extension", return_value=(mock.Mock(CatalogImage=object), "")
        ), mock.patch.object(placeholder_files, "unsupported_reason", return_value=""):
            self.assertEqual(lazy_materialization_choice(Path(tmp) / "fs"), (False, "이미지에서 바로 읽기를 고르지 않음"))
            with e01_lazy.reading_images_on_demand(True):
                self.assertTrue(lazy_materialization_choice(Path(tmp) / "fs")[0])
                with mock.patch.dict(os.environ, {E01_MATERIALIZE_ENV: "full"}):
                    self.assertFalse(lazy_materialization_choice(Path(tmp) / "fs")[0])

    def test_full_when_the_output_drive_keeps_no_placeholders(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {E01_MATERIALIZE_ENV: "lazy"}), mock.patch.object(
            e01_lazy, "load_extract_extension", return_value=(mock.Mock(CatalogImage=object), "")
        ), mock.patch.object(placeholder_files, "unsupported_reason", return_value="FAT32"):
            self.assertEqual(lazy_materialization_choice(Path(tmp) / "fs"), (False, "FAT32"))

    def test_full_when_the_extension_cannot_serve_a_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {E01_MATERIALIZE_ENV: "lazy"}), mock.patch.object(
            e01_lazy, "load_extract_extension", return_value=(None, "missing")
        ):
            lazy, reason = lazy_materialization_choice(Path(tmp) / "fs")
        self.assertFalse(lazy)
        self.assertIn("missing", reason)

    def test_full_when_the_output_folder_already_holds_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {E01_MATERIALIZE_ENV: "lazy"}), mock.patch.object(
            e01_lazy, "load_extract_extension", return_value=(mock.Mock(CatalogImage=object), "")
        ):
            out = Path(tmp) / "fs"
            out.mkdir()
            (out / "left.txt").write_bytes(b"x")
            self.assertEqual(lazy_materialization_choice(out), (False, "꺼낸 파일의 폴더가 비어 있지 않음"))


class _Image:
    def __init__(self, files: dict[str, bytes]) -> None:
        self.files = files

    def read(self, record: int, offset: int, length: int) -> bytes:
        return list(self.files.values())[record][offset : offset + length]


@WINDOWS
class OnDemandTreeTests(unittest.TestCase):
    """What a file holds in every state: its whole content, or nothing that can be opened."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tree = Path(temp.name) / "_e01" / "fs"
        self.tree.parent.mkdir()
        self.files = {"docs/a.txt": b"first file", "docs/b.txt": bytes(range(256)) * 400, "empty": b""}
        write_plan(
            e01_lazy.plan_path_for(self.tree),
            plan_entries([], [
                _row(path, data, record=record, modified_ticks=_TICKS_2020)
                for record, (path, data) in enumerate(self.files.items())
            ]),
            {"segments": [], "image_structure": None},
        )
        e01_lazy.create_placeholders(e01_lazy.plan_path_for(self.tree), self.tree)
        self.image = _Image(dict(self.files))

    def serve(self, **options: int) -> OnDemandTree:
        return OnDemandTree(self.tree, lambda: self.image, **options)

    def is_empty(self, name: str) -> bool:
        path = self.tree / name
        self.assertEqual((path.stat().st_size, path.stat().st_mtime_ns), (len(self.files[name]), _NS_2020))
        try:
            path.read_bytes()
        except OSError:
            return True
        return False

    def test_a_file_can_be_opened_only_while_its_content_is_there(self) -> None:
        tree = self.serve()
        for name, content in self.files.items():
            with self.subTest(name):
                self.assertTrue(self.is_empty(name))
                self.assertEqual(tree.take(name.upper()), "")
                self.assertEqual((self.tree / name).read_bytes(), content)
                self.assertEqual((self.tree / name).stat().st_mtime_ns, _NS_2020)
                tree.release(name)
        tree.close()
        self.assertTrue(all(self.is_empty(name) for name in self.files))

    def test_another_content_than_the_recorded_one_is_not_shown(self) -> None:
        tree = self.serve()
        self.addCleanup(tree.close)
        for change in (b"other data", b"short", b""):
            with self.subTest(change):
                self.image.files["docs/a.txt"] = change
                self.assertIn("해시와 다릅니다", tree.take("docs/a.txt"))
                self.assertTrue(self.is_empty("docs/a.txt"))
        self.assertEqual(tree.stats["read_errors"], 3)
        self.image.files["docs/a.txt"] = self.files["docs/a.txt"]
        self.assertEqual(tree.take("docs/a.txt"), "")

    def test_files_left_by_a_server_that_was_cut_off_are_emptied(self) -> None:
        tree = self.serve()
        tree.take("docs/a.txt")
        # WHY: provenance: the process ended without giving the file back; its data may never have reached the disk.
        tree._claim.close()
        tree._plan.close()
        self.serve().close()
        self.assertTrue(self.is_empty("docs/a.txt"))

    def test_a_file_that_another_program_holds_is_filled(self) -> None:
        tree = self.serve()
        self.addCleanup(tree.close)
        with placeholder_files.open_shared(self.tree / "docs/a.txt"):
            self.assertEqual(tree.take("docs/a.txt"), "")
            self.assertEqual((self.tree / "docs/a.txt").read_bytes(), self.files["docs/a.txt"])

    def test_a_file_that_another_program_does_not_share_is_reported(self) -> None:
        tree = self.serve()
        self.addCleanup(tree.close)
        path = self.tree / "docs/a.txt"
        with placeholder_files.Handle(path, placeholder_files.READ_WRITE, placeholder_files.SHARE_NONE), mock.patch.object(
            e01_lazy, "_BUSY_SECONDS", 0
        ):
            self.assertEqual(tree.take("docs/a.txt"), e01_lazy._HELD_ELSEWHERE)
        self.assertTrue(self.is_empty("docs/a.txt"))
        self.assertEqual(tree.stats["read_errors"], 1)
        self.assertEqual(list(e01_lazy.unread_files(self.tree)), ["docs/a.txt"])
        note = unread_evidence_note(SimpleNamespace(extract_dir=self.tree))
        self.assertIn("읽지 못한 파일이 1개", note)
        self.assertIn(f"docs/a.txt ({e01_lazy._HELD_ELSEWHERE})", note)
        e01_lazy.forget_unread_files(self.tree)
        self.assertEqual(unread_evidence_note(SimpleNamespace(extract_dir=self.tree)), "")
        self.assertEqual(tree.take("docs/a.txt"), "")
        self.assertEqual(path.read_bytes(), self.files["docs/a.txt"])

    def test_a_reader_does_not_wait_for_the_file_of_another_reader(self) -> None:
        tree = self.serve()
        self.addCleanup(tree.close)
        filling, go_on = threading.Event(), threading.Event()
        content = self.image.read

        def read(record: int, offset: int, length: int) -> bytes:
            if record == 1:
                filling.set()
                go_on.wait(30)
            return content(record, offset, length)

        self.image.read = read
        with ThreadPoolExecutor(2) as pool:
            large = [pool.submit(tree.take, "docs/b.txt") for _reader in range(2)]
            self.assertTrue(filling.wait(30))
            self.assertEqual(tree.take("docs/a.txt"), "")
            self.assertFalse(any(reader.done() for reader in large))
            go_on.set()
            self.assertEqual([reader.result() for reader in large], ["", ""])
        self.assertEqual((self.tree / "docs/b.txt").read_bytes(), self.files["docs/b.txt"])
        self.assertEqual(tree.stats["files_read"], 2)

    def test_files_filled_ahead_stay_until_their_turn(self) -> None:
        tree = self.serve(limit_bytes=1)
        self.addCleanup(tree.close)
        ended, filled = threading.Event(), threading.Event()
        content = self.image.read
        read: list[int] = []

        def noted(record: int, offset: int, length: int) -> bytes:
            read.append(record)
            if set(read) == {0, 1}:
                filled.set()
            return content(record, offset, length)

        self.image.read = noted
        with ThreadPoolExecutor(1) as pool:
            ahead = pool.submit(tree.fill_ahead, ["docs/b.txt", "missing", "docs/a.txt"], ended.is_set)
            self.assertTrue(filled.wait(30))
            tree.give_back_idle(-1)
            for name in ("docs/b.txt", "docs/a.txt"):
                self.assertEqual(tree.take(name), "")
                self.assertEqual((self.tree / name).read_bytes(), self.files[name])
            ahead.result(30)
        self.assertEqual(sorted(read), [0, 1])

    def test_a_large_file_is_not_filled_ahead(self) -> None:
        tree = self.serve()
        self.addCleanup(tree.close)
        with mock.patch.object(e01_lazy, "AHEAD_FILE_BYTES", len(self.files["docs/a.txt"])):
            self.assertEqual([[entry.relpath for entry in group] for group in tree._groups(list(self.files))], [["docs/a.txt", "empty"]])

    def test_size_and_times_never_change_while_a_file_is_filled_and_emptied(self) -> None:
        tree = self.serve()
        self.addCleanup(tree.close)
        path = self.tree / "docs/b.txt"
        slow = threading.Event()
        content = self.image.read

        def read(record: int, offset: int, length: int) -> bytes:
            slow.wait(0.002)
            return content(record, offset, min(length, 4096))

        self.image.read = read
        seen: set[tuple[int, int]] = set()
        done = threading.Event()

        def watch() -> None:
            while not done.is_set():
                info = os.lstat(path)
                seen.add((info.st_size, info.st_mtime_ns))

        watcher = threading.Thread(target=watch)
        watcher.start()
        try:
            for _turn in range(10):
                self.assertEqual(tree.take("docs/b.txt"), "")
                self.assertEqual(path.read_bytes(), self.files["docs/b.txt"])
                tree.release("docs/b.txt")
                tree.give_back_idle(-1)
        finally:
            done.set()
            watcher.join()
        self.assertEqual(seen, {(len(self.files["docs/b.txt"]), _NS_2020)})

    def test_two_servers_never_share_a_tree(self) -> None:
        tree = self.serve()
        self.addCleanup(tree.close)
        with self.assertRaisesRegex(OSError, "다른 Rapid"):
            self.serve()

    def test_the_longest_unused_files_are_given_back_first_and_an_open_one_is_kept(self) -> None:
        tree = self.serve(limit_bytes=len(self.files["docs/b.txt"]))
        self.addCleanup(tree.close)
        tree.take("docs/a.txt")
        with (self.tree / "docs/a.txt").open("rb") as reading:
            tree.release("docs/a.txt")
            tree.take("docs/b.txt")
            self.assertEqual(reading.read(), self.files["docs/a.txt"])
        tree.release("docs/b.txt")
        tree.take("empty")
        tree._make_room(1)
        self.assertTrue(self.is_empty("docs/a.txt"))

    def test_a_filled_file_that_another_program_took_away_is_listed_again(self) -> None:
        tree = self.serve()
        tree.take("docs/a.txt")
        tree.release("docs/a.txt")
        (self.tree / "docs/a.txt").unlink()
        tree.close()
        self.assertTrue(self.is_empty("docs/a.txt"))


def _listing(root: Path) -> dict[str, tuple[int, int]]:
    found: dict[str, tuple[int, int]] = {}
    pending = [root]
    while pending:
        current = pending.pop()
        for name in os.listdir(current):
            path = current / name
            if path.is_dir():
                pending.append(path)
            else:
                status = path.stat()
                found[path.relative_to(root).as_posix()] = (status.st_size, status.st_mtime_ns)
    return found


def _digests(root: Path, listed: dict[str, tuple[int, int]]) -> dict[str, str]:
    return {relpath: hashlib.sha256((root / relpath).read_bytes()).hexdigest() for relpath in listed}


def _serving_missing() -> str:
    if sys.platform != "win32":
        return "placeholders need Windows"
    module, problem = e01_extract_engine.load_extract_extension()
    if module is None or not hasattr(module, "CatalogImage"):
        return f"rapid_extract_native cannot serve a tree: {problem}"
    return ""


class OnDemandExtractionTests(unittest.TestCase):
    COPIED = "Windows/System32/config/SYSTEM"
    temp: tempfile.TemporaryDirectory
    full_root: Path
    lazy_root: Path

    @classmethod
    def setUpClass(cls) -> None:
        missing = _serving_missing()
        if missing:
            raise unittest.SkipTest(missing)
        cls.temp = tempfile.TemporaryDirectory()
        base = Path(cls.temp.name)
        image = base / "disk.raw"
        build_disk_image(image, bulk_files=30, bulk_dirs=2, seed=4, collisions=True, case_twins=True)
        cls.full_root = base / "full" / "fs"
        cls.lazy_root = base / "lazy" / "fs"
        rust = {e01_extract_engine.E01_EXTRACT_ENGINE_ENV: "rust"}
        with mock.patch.object(e01_native.extraction, "open_ewf_segments", lambda segs: e01_native.RawMediaHandle(segs[0])):
            with mock.patch.dict(os.environ, {**rust, E01_MATERIALIZE_ENV: "full"}):
                cls.full = e01_native.extract_e01_native(image, [image], cls.full_root, include_deleted=True)
            with mock.patch.dict(os.environ, {**rust, E01_MATERIALIZE_ENV: "lazy"}):
                cls.lazy = e01_native.extract_e01_native(image, [image], cls.lazy_root, include_deleted=True)
        # WHY: provenance: copied while nothing else has had the evidence file filled.
        cls.copied = base / "copied"
        with contextlib.suppress(OSError):
            shutil.copy2(cls.lazy_root / cls.COPIED, cls.copied)

    @classmethod
    def tearDownClass(cls) -> None:
        stop_lazy_tree(cls.lazy_root)
        cls.temp.cleanup()

    def test_the_tree_is_served_on_demand(self) -> None:
        self.assertEqual(self.lazy["materialization"]["mode"], "lazy", self.lazy["materialization"])
        self.assertTrue(self.lazy["materialization"]["catalog"]["written"])

    def test_listing_matches_a_full_copy(self) -> None:
        full = _listing(self.full_root)
        self.assertTrue(any(path.startswith(e01_native.DELETED_SWEEP_DIR + "/") for path in full))
        self.assertEqual(_listing(self.lazy_root), full)
        self.assertEqual(self.lazy["stats"]["files"], self.full["stats"]["files"])

    def test_every_file_reads_the_bytes_a_full_copy_wrote(self) -> None:
        full = _listing(self.full_root)
        self.assertEqual(_digests(self.lazy_root, full), _digests(self.full_root, full))

    def test_sqlite_and_child_processes_are_given_whole_files(self) -> None:
        name = "Windows/System32/config/SYSTEM"
        wanted = (self.full_root / name).read_bytes()
        for command in ([sys.executable, "-c", "import rapidtriage, sys; sys.stdout.buffer.write(open(sys.argv[1], 'rb').read())"], ["cmd", "/c", "type"]):
            with self.subTest(command[0]):
                shown = subprocess.run([*command, str(self.lazy_root / name)], capture_output=True, cwd=Path(__file__).parents[1], timeout=60)
                self.assertEqual(shown.stdout, wanted, shown.stderr)
        with contextlib.closing(sqlite3.connect(f"{(self.lazy_root / name).as_uri()}?mode=ro", uri=True)) as connection:
            # WHY: format: a registry hive is no database; SQLite says so only after it read the content.
            with self.assertRaisesRegex(sqlite3.DatabaseError, "not a database"):
                connection.execute("SELECT * FROM sqlite_master")

    def test_a_file_is_copied_as_from_a_full_copy(self) -> None:
        full = self.full_root / self.COPIED
        self.assertEqual(self.copied.read_bytes(), full.read_bytes())
        self.assertEqual(self.copied.stat().st_mtime_ns, full.stat().st_mtime_ns)

    def test_programs_that_open_a_path_without_python_are_given_whole_files(self) -> None:
        with mock.patch.dict(os.environ, {"RAPIDTRIAGE_MEMSCAN_ENGINE": "rust"}):
            engine = resolve_memscan_engine()
        if engine.active != "rust":
            self.skipTest("rapid_memscan_native is not built")

        class KnownByItsHead(type(Path())):  # type: ignore[misc]
            """WHY: provenance: the index answers ``open`` with the stored head, so Python opens nothing that would fill the evidence file."""

            def open(self, *_args: object, **_options: object) -> io.BytesIO:
                return io.BytesIO()

        names = ["Windows/System32/config/SOFTWARE", "Windows/System32/config/SAM"]
        sizes = [(self.full_root / name).stat().st_size for name in names]
        status = ResidueSourceStatus(self.lazy_root / names[0], "pagefile", sizes[0])
        segments = iter_native_segments(engine, KnownByItsHead(self.lazy_root / names[0]), status, 1 << 24)
        pages = sizes[0] // 4096 * 4096
        self.assertEqual(b"".join(data[start:end] for data, _pages, start, end in segments)[:pages], (self.full_root / names[0]).read_bytes()[:pages])

        def native(path: str) -> bytes:
            return next(engine.module.ResidueReader.raw(path, sizes[1], 1 << 24))[0]

        read = imread_unicode_safe(SimpleNamespace(imread=native), self.lazy_root / names[1])
        pages = sizes[1] // 4096 * 4096
        self.assertEqual(read[:pages], (self.full_root / names[1]).read_bytes()[:pages])

    def test_a_name_that_is_not_there_stays_missing(self) -> None:
        with self.assertRaises(FileNotFoundError):
            (self.lazy_root / "nothing.txt").read_bytes()

    def test_threads_read_at_once(self) -> None:
        names = [path for path in _listing(self.full_root)][:60]
        wrong: list[str] = []

        def read(part: list[str]) -> None:
            wrong.extend(name for name in part if (self.lazy_root / name).read_bytes() != (self.full_root / name).read_bytes())

        threads = [threading.Thread(target=read, args=(names,)) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        self.assertEqual(wrong, [])
        self.assertTrue(on_demand_open._trees)

    def test_the_log_of_the_files_read_now_has_their_size_and_type_but_no_name(self) -> None:
        log = self.lazy_root.parent / read_log.READ_LOG_NAME
        first, second = sorted(path for path in self.lazy_root.rglob("*") if path.is_file() and path.stat().st_size)[:2]
        now = [1_000.0]
        with mock.patch.object(read_log.time, "monotonic", lambda: now[0]), watching(self.lazy_root, kind="email"):
            first.read_bytes()
            now[0] += 60
            read_log.write_reading()
            now[0] += read_log.LONG_SECONDS
            second.read_bytes()
            now[0] += 5
        read_log.write_reading()
        rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([(row["kind"], row["state"], row["size"], row["seconds"]) for row in rows],
                         [("email", "reading", first.stat().st_size, 60), ("email", "ended", first.stat().st_size, 660)])
        self.assertEqual({key for row in rows for key in row}, {"at", "kind", "state", "extension", "size", "seconds"})
        self.assertNotIn(first.stem, log.read_text(encoding="utf-8"))

    def test_indexing_the_tree_hydrates_no_file(self) -> None:
        stage = self.lazy_root.parent
        before = (lazy_tree_stats(self.lazy_root) or {}).get("files_read", 0)
        index = collect.CollectionIndex(stage)
        self.addCleanup(index.close)
        env = {"RAPIDTRIAGE_COLLECT_ENGINE": "python"}
        reads: list[str] = []
        real_scan_file = collect._scan_file

        def counting(job, native_reader=None):
            reads.append(str(job[0]))
            return real_scan_file(job, native_reader)

        with mock.patch.dict(os.environ, env), mock.patch.object(collect.index, "_scan_file", counting):
            index.build(
                lambda _path: False, scan_root=stage, known_good_limit=-1, media_hashes=True,
                files_enabled=True, scratch_dir=Path(self.temp.name),
            )
        self.assertEqual([path for path in reads if path.startswith(str(self.lazy_root))], [])
        self.assertGreater(len([path for path in _listing(self.lazy_root) if str(self.lazy_root / path) in index.content]), 0)
        self.assertEqual((lazy_tree_stats(self.lazy_root) or {}).get("files_read", 0), before)


class DamagedImageTests(unittest.TestCase):
    def setUp(self) -> None:
        module, problem = e01_extract_engine.load_extract_extension()
        if module is None:
            self.skipTest(problem)

    def test_an_image_with_an_unreadable_part_is_copied_out_with_what_can_be_read(self) -> None:
        large = random.Random(4).randbytes((16 << 20) + 65_536)
        small = random.Random(5).randbytes(40_000)
        builder = VolumeBuilder(4)
        builder.add_file(5, "large.bin", large)
        builder.add_file(5, "small.bin", small)
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            build_disk_image(base / "disk.raw", bulk_files=10, bulk_dirs=1, seed=4, builder=builder)
            media = (base / "disk.raw").read_bytes()
            for name, content, before in (("small.bin", small, 0), ("large.bin", large, 40_000)):
                with self.subTest(name):
                    image = base / f"{name}.E01"
                    damaged = (media.index(content[-before - 512 :][:512]) if before else media.index(content[:512])) // CHUNK
                    image.write_bytes(ewf_segments(media, damaged_chunk=damaged)[0])
                    found = {}
                    for way in ("full", "lazy"):
                        environment = {e01_extract_engine.E01_EXTRACT_ENGINE_ENV: "rust", E01_MATERIALIZE_ENV: "full"}
                        on_demand = mock.patch.object(e01_native.extraction, "lazy_materialization_choice", return_value=(way == "lazy", "test"))
                        root = base / f"{name}-{way}" / "fs"
                        with mock.patch.dict(os.environ, environment), on_demand:
                            result = e01_native.extract_e01_native(image, [image], root, include_deleted=True)
                        listed = _listing(root)
                        counted = {**result["stats"], "free_bytes_at_start": None}
                        found[way] = (listed, _digests(root, listed), result["container_damage"], counted)
                    self.assertEqual(found["lazy"], found["full"])
                    self.assertIn(name, json.dumps(found["lazy"][2]))
                    self.assertEqual((root / name).stat().st_size, len(content))
                    self.assertNotEqual((root / name).read_bytes(), content)
                    self.assertEqual(result["materialization"]["mode"], "full")
                    self.assertIn("읽지 못하는 부분", result["materialization"]["reason"])
                    self.assertFalse((root.parent / "catalog.jsonl").exists())


class SameRecordTests(unittest.TestCase):
    """What a result says of a file or of the image does not depend on the way the files were read."""

    def test_the_marks_of_a_placeholder_are_no_attributes_of_the_evidence(self) -> None:
        archive, sparse, marked = 0x20, 0x200, 0x400
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.docx"
            path.write_bytes(b"x")
            for attributes, on_demand, expected in (
                (archive | sparse | marked, True, ["archive"]),
                (archive | sparse, True, ["archive"]),
                (archive | marked, True, ["archive"]),
                (archive | sparse, False, ["archive", "sparse"]),
            ):
                info = SimpleNamespace(st_size=1, st_mtime=0.0, st_atime=0.0, st_ctime=0.0, st_dev=0, st_file_attributes=attributes)
                with self.subTest(attributes=attributes, on_demand=on_demand), mock.patch.object(on_demand_open, "serves", return_value=on_demand):
                    candidate = build_file_candidate(path, info, ["documents"])
                    self.assertEqual(getattr(candidate, "attributes", None), expected)

    def test_a_copy_of_the_file_list_that_ends_early_counts_as_an_error_in_both_ways(self) -> None:
        for written, errors in ((None, 1), (512, 1), (1024, 0)):
            volume = mock.Mock(mft_size=1024)
            volume.dump_mft.return_value = False
            stats = {"errors": 0, "time_restore_skips": 0}
            with self.subTest(written=written):
                self.assertTrue(e01_native.extraction._dump_mft(volume, Path("MFT.bin"), stats, mock.Mock(), written_bytes=written))
                self.assertEqual(stats["errors"], errors)


@WINDOWS
class ExaminerChoiceTests(unittest.TestCase):
    def test_a_run_leaves_the_files_in_the_image_only_when_the_examiner_asked(self) -> None:
        missing = _serving_missing()
        if missing:
            self.skipTest(missing)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, {E01_MATERIALIZE_ENV: "", e01_extract_engine.E01_EXTRACT_ENGINE_ENV: "rust"}
        ):
            base = Path(tmp).resolve()  # WHY: the run serves the evidence tree under its long name
            raw = base / "disk.raw"
            build_disk_image(raw, bulk_files=3, bulk_dirs=1, seed=4)
            image = base / "disk.E01"
            write_e01(image, raw.read_bytes())
            for asked, mode in ((False, "full"), (True, "lazy")):
                output = base / mode
                saved = RunRequest(root=str(image), mode="fraud", output_dir=str(output), case_db=False, read_image_on_demand=asked).to_dict()
                try:
                    summary = execute_run_request(RunRequest.from_dict(saved))
                    self.assertEqual(summary["source"]["recovered_root_manifest"]["e01_materialization"]["mode"], mode)
                    self.assertIs(summary["safety"]["read_image_on_demand"], asked)
                finally:
                    stop_lazy_tree(output / "_e01" / "fs")



# WHY: evidence: the run ends inside the artifact stage, after three collectors have finished and while another has written some of its rows.
_CUT_OFF_RUN = """
import os, sys, threading
from rapidtriage import artifacts
from rapidtriage.core.jobs.execution import execute_run_request
from rapidtriage.core.jobs.records import RunRequest
from rapidtriage.core.run import artifact_collection

finished, enough, lock = [], threading.Event(), threading.Lock()
stamp = artifact_collection._ArtifactStage._stamp_and_write

def counted(self, kind, payload, path):
    stamp(self, kind, payload, path)
    with lock:
        finished.append(kind)
        if len(finished) >= 3:
            enough.set()

artifact_collection._ArtifactStage._stamp_and_write = counted
collector = type(artifacts.artifact_collectors()["windows-filesystem"])
collect = collector.collect

def cut_off(self, *args, **options):
    for number, row in enumerate(collect(self, *args, **options)):
        yield row
        if number >= 1:
            break
    enough.wait(120)
    os._exit(9)

collector.collect = cut_off
execute_run_request(RunRequest(root=sys.argv[1], mode="fraud", output_dir=sys.argv[2], case_db=False))
"""


def _rows_by_kind(output: Path) -> dict[str, list[str]]:
    return {path.name: path.read_text(encoding="utf-8").splitlines() for path in sorted((output / "artifacts").glob("*.jsonl"))}


class ResumedRunTests(unittest.TestCase):
    temp: tempfile.TemporaryDirectory

    @classmethod
    def setUpClass(cls) -> None:
        missing = _serving_missing()
        if missing:
            raise unittest.SkipTest(missing)
        cls.temp = tempfile.TemporaryDirectory()
        cls.base = Path(cls.temp.name).resolve()
        raw = cls.base / "disk.raw"
        builder = VolumeBuilder(4)
        # WHY: provenance: the change journal is a named stream, which the extraction puts into the tree as a file beside the plan.
        builder.add_file(EXTEND_RECORD, "$UsnJrnl", b"", layout="streams-only", ads={"$J": bytes(range(256)) * 64})
        build_disk_image(raw, bulk_files=30, bulk_dirs=2, seed=4, builder=builder)
        cls.image = cls.base / "disk.E01"
        write_e01(cls.image, raw.read_bytes())
        cls.images = {"_e01": cls.image, "_disk_image": raw}
        cls.env = {E01_MATERIALIZE_ENV: "lazy", e01_extract_engine.E01_EXTRACT_ENGINE_ENV: "rust"}

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()

    def _run(self, output: Path, **options: object) -> dict:
        # WHY: provenance: a resumed run goes on the way its evidence was prepared, whether it is asked for that again or not.
        way = {E01_MATERIALIZE_ENV: ""} if options.get("resume") and self.env[E01_MATERIALIZE_ENV] == "lazy" else {}
        with mock.patch.dict(os.environ, {**self.env, **way}):
            try:
                return execute_run_request(RunRequest(root=str(self.image), mode="fraud", output_dir=str(output), case_db=False, **options))
            finally:
                for tree in (output / "_e01" / "fs", output / "_disk_image" / "filesystem"):
                    stop_lazy_tree(tree)

    def _cut_off(self, output: Path) -> None:
        package = os.fspath(Path(__file__).resolve().parents[1])
        ended = subprocess.run(
            [sys.executable, "-c", _CUT_OFF_RUN, str(self.image), str(output)], capture_output=True, timeout=240,
            env={**os.environ, **self.env, "PYTHONPATH": package, "PYTHONIOENCODING": "utf-8"}, cwd=package,
        )
        self.assertEqual(ended.returncode, 9, ended.stderr.decode("utf-8", "replace")[-2_000:])

    def test_a_resumed_run_ends_with_the_rows_of_a_run_that_was_never_cut_off(self) -> None:
        for stage, image in self.images.items():
            with self.subTest(image.name), mock.patch.object(self, "image", image):
                self._resumed_as_never_cut_off(self.base / f"run{stage}", stage)

    def _resumed_as_never_cut_off(self, output: Path, stage: str) -> None:
        once = self._run(output)
        kept = output.with_name(f"once{stage}")
        output.rename(kept)
        self._cut_off(output)
        # WHY: evidence: a collector that could not read a file, or that was cut off before its summary, is asked again by a resumed run.
        finished = {
            path.with_suffix(".jsonl").name: path.with_suffix(".jsonl").stat().st_mtime_ns
            for path in (output / "artifacts").glob("*.json")
            if json.loads(path.read_text(encoding="utf-8"))["summary"].get("collection_status") not in NON_REUSABLE_COLLECTION_STATUSES
        }
        self.assertTrue(finished)
        self.assertTrue(list((output / "artifacts").glob("*windows-filesystem*.tmp")))
        plan = output / stage / e01_lazy.PLAN_FILE_NAME
        made = plan.stat().st_mtime_ns

        resumed = self._run(output, resume=True)
        self.assertEqual(plan.stat().st_mtime_ns, made)
        self.assertEqual({name: (output / "artifacts" / name).stat().st_mtime_ns for name in finished}, finished)
        self.assertEqual(_rows_by_kind(output), _rows_by_kind(kept))
        self.assertEqual(list((output / "artifacts").glob("*.tmp")), [])
        counted = [{step["name"]: step.get("count") for step in run["steps"]} for run in (once, resumed)]
        self.assertEqual(counted[0], counted[1])

    def test_what_does_not_fit_stops_the_resumed_run_and_nothing_is_copied_out(self) -> None:
        output = self.base / "stopped"
        self._cut_off(output)
        stage = output / "_e01"
        catalog, plan, checkpoint = (stage / name for name in ("catalog.jsonl", "rapidtriage-lazy-tree.sqlite", "rapidtriage-e01-stage-status.json"))
        kept = {path: path.read_bytes() for path in (catalog, plan, checkpoint)}
        placed = next(path for path in (stage / "fs").rglob("*") if path.is_file())

        def refused(expected: str, **environment: str) -> None:
            with mock.patch.dict(self.env, environment), self.assertRaisesRegex(Exception, "이어서 처리할 수 없습니다.*" + expected):
                self._run(output, resume=True)
            for path, content in kept.items():
                path.write_bytes(content)

        refused("꺼내지 않고 이미지에서", **{E01_MATERIALIZE_ENV: "full"})
        catalog.write_bytes(kept[catalog][: len(kept[catalog]) // 2])
        refused("끝까지 적히지 않았")
        plan.write_bytes(kept[plan][:4_096] + b"\0" * (len(kept[plan]) - 4_096))
        refused("파일 목록")
        checkpoint.write_text(kept[checkpoint].decode("utf-8").replace('"completed": true', '"completed": false', 1), encoding="utf-8")
        refused("마치기 전에")
        journal = stage / "fs" / "$Extend" / "$UsnJrnl" / "$J"
        recorded = journal.read_bytes()
        journal.write_bytes(recorded[:-1] + b"?")
        refused("변경 기록")
        journal.unlink()
        refused("자리 파일")
        journal.write_bytes(recorded)
        placed.unlink()
        refused("자리 파일")
        times = self.image.stat()
        os.utime(self.image, ns=(times.st_atime_ns, times.st_mtime_ns + 10**9))
        refused("원본 이미지가")


if __name__ == "__main__":
    unittest.main()
