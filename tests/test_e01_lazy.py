from __future__ import annotations

import hashlib
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core import collection_index as collect
from rapidtriage.core import e01_extract_engine, e01_lazy, e01_native, native_engines
from rapidtriage.core.e01_extract_engine import E01_MATERIALIZE_ENV
from rapidtriage.core.e01_lazy import (
    PlanTree,
    lazy_materialization_choice,
    lazy_tree_stats,
    plan_rows,
    stop_lazy_tree,
    write_plan,
)
from rapidtriage.core.projfs import (
    ProjectedTree,
    mark_root,
    new_instance_id,
    projfs_available,
)
from tests.ntfs_volume_gen import build_disk_image

_TICKS_2020 = 132_223_104_000_000_000
_NS_2020 = 1_577_836_800 * 10**9


def _entries() -> list[tuple[str, bool, int, int | None, int | None]]:
    return [
        ("Windows", True, 0, None, None),
        ("Windows/System32/config/SYSTEM", False, 64, _TICKS_2020, _TICKS_2020),
        ("Users/u1/notes.txt", False, 5, None, None),
        ("Users/u1/broken.bin", False, 10, None, None),
        ("a.bin", False, 16384, _TICKS_2020, None),
    ]


def _relpaths(rows: list) -> dict[str, tuple[int, int]]:
    return {row[5]: (row[4], row[6]) for row in rows[1:]}


class PlanRowsTests(unittest.TestCase):
    def test_parents_are_created_and_unreadable_files_left_out(self) -> None:
        rows = plan_rows(_entries(), {"Users/u1/broken.bin": None})
        listed = _relpaths(rows)
        self.assertNotIn("Users/u1/broken.bin", listed)
        for directory in ("Windows", "Windows/System32", "Windows/System32/config", "Users", "Users/u1"):
            self.assertEqual(listed[directory], (1, 0))
        self.assertEqual(listed["Users/u1/notes.txt"], (0, 5))
        by_id = {row[0]: row for row in rows}
        system = next(row for row in rows if row[5] == "Windows/System32/config/SYSTEM")
        self.assertEqual(by_id[system[1]][5], "Windows/System32/config")

    def test_catalog_size_replaces_the_declared_size_of_a_short_record(self) -> None:
        listed = _relpaths(plan_rows(_entries(), {"a.bin": 0}))
        self.assertEqual(listed["a.bin"], (0, 0))

    def test_paths_a_full_extraction_cannot_create_are_left_out(self) -> None:
        # WHY: plan_rows only measures the NTFS path lengths, so the root need not exist; a fixed one
        # below the drive root keeps every floor reachable whatever the temp folder's own length.
        root = Path(os.path.abspath(os.sep)) / ("r" * 100)
        used = len(os.path.abspath(root)) + 1
        short_dir, long_dir = "d" * 10, "e" * (248 - used)
        entries = [
            (f"{short_dir}/ok.txt", False, 1, None, None),
            (f"{short_dir}/{'f' * (260 - used - len(short_dir) - 1)}", False, 1, None, None),
            (long_dir, True, 0, None, None),
            (f"{long_dir}/x", False, 1, None, None),
        ]
        with mock.patch.object(e01_lazy, "_long_paths_blocked", return_value=True):
            listed = _relpaths(plan_rows(entries, {}, extract_dir=root))
        self.assertEqual(sorted(listed), [short_dir, f"{short_dir}/ok.txt"])
        with mock.patch.object(e01_lazy, "_long_paths_blocked", return_value=False):
            self.assertEqual(len(_relpaths(plan_rows(entries, {}, extract_dir=root))), 5)

    def test_filetime_ticks_become_unix_nanoseconds(self) -> None:
        system = next(row for row in plan_rows(_entries(), {}) if row[5] == "Windows/System32/config/SYSTEM")
        self.assertEqual((system[7], system[8]), (_NS_2020, _NS_2020))


class StatsCarryTests(unittest.TestCase):
    def test_a_restarted_provider_adds_to_the_recorded_totals(self) -> None:
        from types import SimpleNamespace

        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp) / "_e01" / "fs"
            tree.mkdir(parents=True)
            fields = ("placeholders", "files_read", "bytes_read", "read_errors", "short_reads")
            provider = SimpleNamespace(stats=SimpleNamespace(**dict.fromkeys(fields, 1)))
            e01_lazy._write_stats(tree, provider)
            recorded = e01_lazy.lazy_tree_stats(tree)
            self.assertEqual(recorded, dict.fromkeys(fields, 1))
            restarted = SimpleNamespace(stats=SimpleNamespace(**dict.fromkeys(fields, 0)))
            e01_lazy._write_stats(tree, restarted, recorded)
            self.assertEqual(e01_lazy.lazy_tree_stats(tree), dict.fromkeys(fields, 1))
            e01_lazy._write_stats(tree, provider, recorded)
            self.assertEqual(e01_lazy.lazy_tree_stats(tree), dict.fromkeys(fields, 2))


class PreparedTreeTests(unittest.TestCase):
    def test_an_abandoned_tree_stops_its_waiting_provider_and_plans_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp) / "_e01" / "fs"
            prepared = e01_lazy.prepare_catalog_tree(
                tree, segments=[Path(tmp) / "missing.E01"], byte_offset=0, partition_size=0, include_deleted=False
            )
            prepared.abandon()
            self.assertEqual(prepared.server.returncode, 0)
            self.assertFalse(e01_lazy.plan_path_for(tree).exists())
            self.assertFalse(tree.exists())


class RecoveredManifestTests(unittest.TestCase):
    def test_an_on_demand_tree_takes_its_manifest_digests_from_the_catalog(self) -> None:
        import json

        from rapidtriage.core import e01

        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp) / "_e01" / "fs"
            tree.mkdir(parents=True)
            (tree / "a.txt").write_bytes(b"abc")
            (tree / "b.txt").write_bytes(b"hello")
            marker = "f" * 64
            rows = [
                {"path": "a.txt", "size": 3, "sha256": marker, "error": None},
                {"path": "b.txt", "size": 99, "sha256": marker, "error": None},
            ]
            (tree.parent / "catalog.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
            with mock.patch.dict(os.environ, {E01_MATERIALIZE_ENV: "lazy"}):
                lazy = {row["relative_path"]: row["sha256"] for row in e01.build_recovered_root_manifest(tree)["files"]}
            with mock.patch.dict(os.environ, {E01_MATERIALIZE_ENV: ""}):
                full = {row["relative_path"]: row["sha256"] for row in e01.build_recovered_root_manifest(tree)["files"]}
        self.assertEqual(lazy["a.txt"], marker)
        self.assertEqual(lazy["b.txt"], full["b.txt"])
        self.assertNotEqual(full["a.txt"], marker)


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


class PlanOwnerTests(unittest.TestCase):
    def test_a_plan_that_names_another_folder_is_never_opened(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp).resolve()
            plan = output / "_e01" / e01_lazy.PLAN_FILE_NAME
            plan.parent.mkdir()
            plan.write_bytes(b"")
            own = output / "_e01" / "fs"
            for named, served in (
                (own, True),
                (output / "_e01" / "x" / ".." / "fs", True),
                (Path("//attacker/share/fs"), False),
                (output / "other" / "fs", False),
                (output / "_e01" / ".." / "fs", False),
            ):
                with (
                    self.subTest(named=str(named)),
                    mock.patch.object(e01_lazy, "read_plan_meta", return_value={"extract_dir": str(named)}),
                    mock.patch.object(e01_lazy, "ensure_lazy_tree", return_value=True) as serve,
                ):
                    self.assertEqual(e01_lazy.ensure_lazy_trees_below(output), int(served))
                    self.assertEqual(serve.called, served)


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
            full = {label for label, _path in run.audited_run_outputs(output, [], live_files=[])}
            self.assertIn("output-file:_e01/fs/Windows/a.dll", full)
            write_plan(e01_lazy.plan_path_for(tree), plan_rows([], {}), {"extract_dir": str(tree)})
            lazy = {label for label, _path in run.audited_run_outputs(output, [], live_files=[])}
        self.assertNotIn("output-file:_e01/fs/Windows/a.dll", lazy)
        self.assertTrue(
            {"output-file:_e01/catalog.jsonl", "output-file:report.json", "output-file:_e01/rapidtriage-lazy-tree.sqlite"}
            <= lazy
        )


class LazyChoiceTests(unittest.TestCase):
    def test_an_on_demand_tree_turns_the_collection_index_on(self) -> None:
        with mock.patch.dict(os.environ, {E01_MATERIALIZE_ENV: "lazy", "RAPIDTRIAGE_COLLECTION_INDEX": "0"}):
            self.assertTrue(native_engines.collection_index_enabled())
        with mock.patch.dict(os.environ, {E01_MATERIALIZE_ENV: "", "RAPIDTRIAGE_COLLECTION_INDEX": "0"}):
            self.assertFalse(native_engines.collection_index_enabled())

    def test_full_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {E01_MATERIALIZE_ENV: ""}):
            lazy, reason = lazy_materialization_choice(Path(tmp) / "fs")
        self.assertFalse(lazy)
        self.assertIn("not lazy", reason)

    def test_full_when_projfs_is_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {E01_MATERIALIZE_ENV: "lazy"}), mock.patch.object(
            e01_lazy, "projfs_available", return_value=False
        ):
            lazy, reason = lazy_materialization_choice(Path(tmp) / "fs")
        self.assertFalse(lazy)
        self.assertIn("ProjFS", reason)

    def test_full_when_the_extension_cannot_serve_a_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {E01_MATERIALIZE_ENV: "lazy"}), mock.patch.object(
            e01_lazy, "projfs_available", return_value=True
        ), mock.patch.object(e01_lazy, "load_extract_extension", return_value=(None, "missing")):
            lazy, reason = lazy_materialization_choice(Path(tmp) / "fs")
        self.assertFalse(lazy)
        self.assertIn("missing", reason)

    def test_full_when_the_output_folder_already_holds_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {E01_MATERIALIZE_ENV: "lazy"}), mock.patch.object(
            e01_lazy, "projfs_available", return_value=True
        ), mock.patch.object(e01_lazy, "load_extract_extension", return_value=(mock.Mock(CatalogImage=object), "")):
            out = Path(tmp) / "fs"
            out.mkdir()
            (out / "left.txt").write_bytes(b"x")
            self.assertEqual(lazy_materialization_choice(out), (False, "the output folder is not empty"))


class _FakeImage:
    def __init__(self, files: dict[str, bytes]) -> None:
        self.files = files
        self.reads: list[str] = []

    def read(self, relpath: str, offset: int, length: int) -> bytes:
        self.reads.append(relpath)
        return self.files[relpath][offset : offset + length]


@unittest.skipUnless(projfs_available(), "Windows Projected File System (Client-ProjFS) is not enabled")
class ProjectedTreeTests(unittest.TestCase):
    def test_files_appear_with_their_sizes_and_only_opened_ones_are_read(self) -> None:
        contents = {
            "Windows/System32/config/SYSTEM": b"regf" + bytes(60),
            "Users/u1/notes.txt": b"hello",
            "a.bin": bytes(range(256)) * 64,
        }
        image = _FakeImage(contents)
        rows = plan_rows([(path, False, len(data), None, None) for path, data in contents.items()], {})
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "fs"
            out.mkdir()
            plan = Path(tmp) / "plan.sqlite"
            write_plan(plan, rows, {"version": "test"})
            self.assertEqual(mark_root(os.fspath(out), new_instance_id()), 0)
            tree = PlanTree(plan, lambda: image)
            provider = ProjectedTree(os.fspath(out), tree, created_ns=1_600_000_000 * 10**9)
            self.assertEqual(provider.start(), 0)
            try:
                listed = {p.relative_to(out).as_posix(): p.stat().st_size for p in out.rglob("*") if p.is_file()}
                self.assertEqual(listed, {path: len(data) for path, data in contents.items()})
                self.assertEqual(image.reads, [])
                self.assertEqual((out / "Users" / "u1" / "notes.txt").read_bytes(), b"hello")
                self.assertEqual((out / "a.bin").read_bytes(), contents["a.bin"])
                self.assertEqual(sorted(set(image.reads)), ["Users/u1/notes.txt", "a.bin"])
                self.assertEqual(provider.stats.files_read, 2)
            finally:
                provider.stop()
                tree.close()


class PlanTreeImageTests(unittest.TestCase):
    def _tree(self, opener) -> PlanTree:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        plan = Path(tmp.name) / "plan.sqlite"
        write_plan(plan, plan_rows([("d/a.txt", False, 5, None, None)], {}), {"version": "test"})
        return PlanTree(plan, opener)

    def test_listing_does_not_wait_for_the_image_and_a_read_does(self) -> None:
        release = threading.Event()
        image = _FakeImage({"d/a.txt": b"hello"})

        def slow_open():
            release.wait(10)
            return image

        tree = self._tree(slow_open)
        entry = tree.lookup(["D", "A.TXT"])
        self.assertIsNotNone(entry)
        self.assertEqual([child.name for child in tree.children(tree.lookup(["d"]))], ["a.txt"])
        result: list[bytes] = []
        reader = threading.Thread(target=lambda: result.append(tree.read(entry, 0, 5)))
        reader.start()
        reader.join(0.2)
        self.assertTrue(reader.is_alive())
        release.set()
        reader.join(10)
        self.assertEqual(result, [b"hello"])

    def test_an_image_that_fails_to_open_fails_each_read(self) -> None:
        def broken():
            raise RuntimeError("no segments")

        tree = self._tree(broken)
        with self.assertRaises(OSError):
            tree.read(tree.lookup(["d", "a.txt"]), 0, 5)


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
    if not projfs_available():
        return "Windows Projected File System (Client-ProjFS) is not enabled"
    module, problem = e01_extract_engine.load_extract_extension()
    if module is None or not hasattr(module, "CatalogImage"):
        return f"rapid_extract_native cannot serve a tree: {problem}"
    return ""


class OnDemandExtractionTests(unittest.TestCase):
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
        build_disk_image(image, bulk_files=30, bulk_dirs=2, seed=4)
        cls.full_root = base / "full" / "fs"
        cls.lazy_root = base / "lazy" / "fs"
        rust = {e01_extract_engine.E01_EXTRACT_ENGINE_ENV: "rust"}
        with mock.patch.object(e01_native.extraction, "open_ewf_segments", lambda segs: e01_native.RawMediaHandle(segs[0])):
            with mock.patch.dict(os.environ, {**rust, E01_MATERIALIZE_ENV: "full"}):
                cls.full = e01_native.extract_e01_native(image, [image], cls.full_root, include_deleted=True)
            with mock.patch.dict(os.environ, {**rust, E01_MATERIALIZE_ENV: "lazy"}):
                cls.lazy = e01_native.extract_e01_native(image, [image], cls.lazy_root, include_deleted=True)

    @classmethod
    def tearDownClass(cls) -> None:
        stop_lazy_tree(cls.lazy_root)
        cls.temp.cleanup()

    def test_the_tree_is_served_on_demand(self) -> None:
        self.assertEqual(self.lazy["materialization"]["mode"], "lazy", self.lazy["materialization"])
        self.assertTrue(self.lazy["materialization"]["catalog"]["written"])

    def test_listing_matches_a_full_copy_without_blocking_the_reader(self) -> None:
        results: dict[str, dict[str, tuple[int, int]]] = {}
        # WHY: listing evidence folders with os.listdir ends in FindClose under the interpreter lock; an in-process provider deadlocked there.
        worker = threading.Thread(target=lambda: results.update(tree=_listing(self.lazy_root)), daemon=True)
        worker.start()
        worker.join(timeout=60)
        self.assertFalse(worker.is_alive(), "listing the on-demand evidence tree blocked")
        full = _listing(self.full_root)
        self.assertTrue(any(path.startswith(e01_native.DELETED_SWEEP_DIR + "/") for path in full))
        self.assertEqual(results["tree"], full)
        self.assertEqual(self.lazy["stats"]["files"], self.full["stats"]["files"])

    def test_every_file_reads_the_bytes_a_full_copy_wrote(self) -> None:
        full = _listing(self.full_root)
        self.assertEqual(_digests(self.lazy_root, full), _digests(self.full_root, full))

    def test_indexing_the_tree_hydrates_no_file(self) -> None:
        stage = self.lazy_root.parent
        before = (lazy_tree_stats(self.lazy_root) or {}).get("files_read", 0)
        index = collect.CollectionIndex(stage)
        self.addCleanup(index.close)
        env = {E01_MATERIALIZE_ENV: "lazy", "RAPIDTRIAGE_COLLECT_ENGINE": "python"}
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
        self.assertGreater(len([path for path in index.content if path.startswith(str(self.lazy_root))]), 0)
        self.assertEqual((lazy_tree_stats(self.lazy_root) or {}).get("files_read", 0), before)


if __name__ == "__main__":
    unittest.main()
