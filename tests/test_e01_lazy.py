from __future__ import annotations

import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core import e01_lazy, e01_native
from rapidtriage.core.e01_lazy import (
    MATERIALIZE_ENV,
    PlanNames,
    PlanTree,
    lazy_materialization_choice,
    lazy_tree_stats,
    plan_ntfs_record,
    stop_lazy_tree,
    write_plan,
)
from rapidtriage.core.e01_native import (
    _OutputNames,
    _recover_priority_paths,
    _sweep_deleted_mft_records,
    _walk_ntfs_dir,
)
from rapidtriage.core.projfs import (
    ProjectedTree,
    mark_root,
    new_instance_id,
    projfs_available,
)
from tests.ntfs_volume_gen import build_disk_image
from tests.test_rapidtriage_e01 import _FakeNtfsRecord


def _stats() -> dict[str, int]:
    return {
        "files": 0,
        "bytes": 0,
        "errors": 0,
        "depth_skips": 0,
        "truncated": 0,
        "alias_skips": 0,
        "deleted_files": 0,
        "deleted_read_errors": 0,
        "file_limit": 1000,
    }


def _tree() -> _FakeNtfsRecord:
    hive = _FakeNtfsRecord(40, b"regf" + b"\x00" * 60)
    return _FakeNtfsRecord(5, children={
        "Windows": _FakeNtfsRecord(31, children={
            "System32": _FakeNtfsRecord(32, children={"config": _FakeNtfsRecord(33, children={"SYSTEM": hive})}),
        }),
        "Users": _FakeNtfsRecord(34, children={
            "u1": _FakeNtfsRecord(35, children={"NTUSER.DAT": _FakeNtfsRecord(36, b"regf-user"), "notes.txt": _FakeNtfsRecord(37, b"hello")}),
        }),
        "a.bin": _FakeNtfsRecord(38, bytes(range(256)) * 64),
        "empty.txt": _FakeNtfsRecord(39, b""),
    })


class _FakeMft:
    def __init__(self, records: dict[int, _FakeNtfsRecord]) -> None:
        self._records = records

    def get(self, index: int) -> _FakeNtfsRecord:
        if index not in self._records:
            raise KeyError(index)
        return self._records[index]

    class fh:
        size = 0


class _FakeFs:
    def __init__(self, records: dict[int, _FakeNtfsRecord]) -> None:
        self.mft = _FakeMft(records)


def _records(root: _FakeNtfsRecord) -> dict[int, _FakeNtfsRecord]:
    found = {root.segment: root}
    for entry in root.iterdir():
        child = entry.dereference()
        found.update(_records(child) if child.is_dir() else {child.segment: child})
    return found


def _full_extraction(root: _FakeNtfsRecord, out: Path) -> dict[str, int]:
    stats = _stats()
    names = _OutputNames(out, stats, reserve_deleted_dir=True)
    done: set[int] = set()
    _recover_priority_paths(root, names.root, stats, done=done)
    _walk_ntfs_dir(root, names.root, stats, limit=stats["file_limit"], done=done)
    return {p.relative_to(out).as_posix(): p.stat().st_size for p in out.rglob("*") if p.is_file()}


def _planned(root: _FakeNtfsRecord) -> tuple[PlanNames, dict[str, int]]:
    stats = _stats()
    names = PlanNames(stats, reserve_deleted_dir=True)
    done: set[int] = set()
    _recover_priority_paths(root, names.root, stats, done=done, dump=plan_ntfs_record)
    _walk_ntfs_dir(root, names.root, stats, limit=stats["file_limit"], done=done, dump=plan_ntfs_record)
    by_id = {row[0]: row for row in names.rows}

    def relpath(row: tuple) -> str:
        parts = []
        while row[1] is not None:
            parts.append(row[2])
            row = by_id[row[1]]
        return "/".join(reversed(parts))

    return names, {relpath(row): row[6] for row in names.rows if row[4] == 0}


class LazyPlanParityTests(unittest.TestCase):
    def test_plan_lists_the_same_paths_and_sizes_as_a_full_extraction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            full = _full_extraction(_tree(), Path(tmp) / "fs")
        _names, planned = _planned(_tree())
        self.assertEqual(planned, full)
        self.assertIn("Windows/System32/config/SYSTEM", planned)

    def test_plan_counts_files_and_bytes_like_the_full_walk(self) -> None:
        names, planned = _planned(_tree())
        self.assertEqual(names.stats["files"], len(planned))
        self.assertEqual(names.stats["bytes"], sum(planned.values()))
        self.assertEqual(names.stats["errors"], 0)

    def test_names_that_differ_only_in_case_get_the_tagged_name(self) -> None:
        root = _FakeNtfsRecord(5, children={"Report.txt": _FakeNtfsRecord(50, b"a"), "report.TXT": _FakeNtfsRecord(51, b"bb")})
        names, planned = _planned(root)
        self.assertEqual(sorted(planned), ["Report.txt", "report~mft51.TXT"])
        self.assertEqual(names.stats["name_collision_renames"], 1)
        self.assertEqual(names.report[0]["status"], "renamed")

    def test_deleted_sweep_is_planned_under_the_deleted_folder(self) -> None:
        deleted = _FakeNtfsRecord(70, b"gone")
        deleted.header = mock.Mock(Flags=0)
        deleted.filename = "old.doc"
        stats = _stats()
        names = PlanNames(stats, reserve_deleted_dir=True)
        fs = _FakeFs({70: deleted})
        with mock.patch("rapidtriage.core.e01_native._mft_record_count", return_value=71):
            _sweep_deleted_mft_records(fs, names.deleted_dir, stats, limit=10, dump=plan_ntfs_record)
        files = [row for row in names.rows if row[4] == 0]
        self.assertEqual([(row[2], row[5], row[6]) for row in files], [("70-old.doc", 70, 4)])
        self.assertEqual(stats["deleted_files"], 1)


class LazyChoiceTests(unittest.TestCase):
    def test_full_when_requested(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {MATERIALIZE_ENV: "full"}):
            self.assertEqual(lazy_materialization_choice(Path(tmp) / "fs"), (False, f"{MATERIALIZE_ENV}=full"))

    def test_full_when_projfs_is_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {MATERIALIZE_ENV: "auto"}), mock.patch.object(
            e01_lazy, "projfs_available", return_value=False
        ):
            lazy, reason = lazy_materialization_choice(Path(tmp) / "fs")
        self.assertFalse(lazy)
        self.assertIn("ProjFS", reason)

    def test_full_when_the_output_folder_already_holds_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {MATERIALIZE_ENV: "auto"}), mock.patch.object(
            e01_lazy, "projfs_available", return_value=True
        ):
            out = Path(tmp) / "fs"
            out.mkdir()
            (out / "left.txt").write_bytes(b"x")
            self.assertEqual(lazy_materialization_choice(out), (False, "the output folder is not empty"))


class _RecordReader:
    def __init__(self, records: dict[int, _FakeNtfsRecord]) -> None:
        self.records = records
        self.reads: list[int] = []

    def read(self, segment: int, offset: int, length: int) -> bytes:
        self.reads.append(segment)
        stream = self.records[segment].open()
        stream.seek(offset)
        return stream.read(length)


@unittest.skipUnless(projfs_available(), "Windows Projected File System (Client-ProjFS) is not enabled")
class ProjectedTreeTests(unittest.TestCase):
    def test_files_appear_with_their_sizes_and_only_opened_ones_are_read(self) -> None:
        root_record = _tree()
        names, planned = _planned(root_record)
        reader = _RecordReader(_records(root_record))
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "fs"
            out.mkdir()
            plan = Path(tmp) / "plan.sqlite"
            write_plan(plan, names.rows, {"version": "test"})
            self.assertEqual(mark_root(os.fspath(out), new_instance_id()), 0)
            tree = PlanTree(plan, reader)  # type: ignore[arg-type]
            provider = ProjectedTree(os.fspath(out), tree, created_ns=1_600_000_000 * 10**9)
            self.assertEqual(provider.start(), 0)
            try:
                listed = {p.relative_to(out).as_posix(): p.stat().st_size for p in out.rglob("*") if p.is_file()}
                self.assertEqual(listed, planned)
                self.assertEqual(reader.reads, [])
                self.assertEqual((out / "Users" / "u1" / "notes.txt").read_bytes(), b"hello")
                self.assertEqual((out / "a.bin").read_bytes(), bytes(range(256)) * 64)
                self.assertEqual(sorted(set(reader.reads)), [37, 38])
                self.assertEqual(provider.stats.files_read, 2)
            finally:
                provider.stop()
                tree.close()


def _listing_and_contents(root: Path) -> dict[str, tuple[int, int, str]]:
    import hashlib

    found: dict[str, tuple[int, int, str]] = {}
    pending = [root]
    while pending:
        current = pending.pop()
        for name in os.listdir(current):
            path = current / name
            if path.is_dir():
                pending.append(path)
            else:
                status = path.stat()
                found[path.relative_to(root).as_posix()] = (status.st_size, status.st_mtime_ns, hashlib.sha256(path.read_bytes()).hexdigest())
    return found


@unittest.skipUnless(projfs_available(), "Windows Projected File System (Client-ProjFS) is not enabled")
class OnDemandExtractionTests(unittest.TestCase):
    def test_on_demand_tree_matches_a_full_copy_and_lists_without_blocking_the_reader(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "disk.raw"
            build_disk_image(image, bulk_files=30, bulk_dirs=2, seed=4)
            with mock.patch.object(e01_native, "open_ewf_segments", lambda segs: e01_native.RawMediaHandle(segs[0])):
                with mock.patch.dict(os.environ, {MATERIALIZE_ENV: "full"}):
                    full = e01_native.extract_e01_native(image, [image], Path(tmp) / "full" / "fs")
                with mock.patch.dict(os.environ, {MATERIALIZE_ENV: "auto"}):
                    lazy = e01_native.extract_e01_native(image, [image], Path(tmp) / "lazy" / "fs")
            lazy_root = Path(tmp) / "lazy" / "fs"
            try:
                self.assertEqual(lazy["materialization"]["mode"], "lazy")
                self.assertEqual(lazy["stats"]["files"], full["stats"]["files"])
                results: dict[str, dict[str, tuple[int, int, str]]] = {}
                # WHY: listing evidence folders with os.listdir ends in FindClose under the interpreter lock; an in-process provider deadlocked there.
                worker = threading.Thread(target=lambda: results.update(tree=_listing_and_contents(lazy_root)), daemon=True)
                worker.start()
                worker.join(timeout=60)
                self.assertFalse(worker.is_alive(), "listing the on-demand evidence tree blocked")
                listed = dict(results["tree"])
                copied = _listing_and_contents(Path(tmp) / "full" / "fs")
                truncated = "Users/alice/Documents/truncated.bin"
                self.assertEqual(copied[truncated][0], 0)
                self.assertEqual(listed.pop(truncated)[0], 12288)
                copied.pop(truncated)
                self.assertEqual(listed, copied)
            finally:
                stop_lazy_tree(lazy_root)
            stats = lazy_tree_stats(lazy_root)
            assert stats is not None
            self.assertEqual(stats["read_errors"], 0)
            self.assertGreater(stats["files_read"], 0)
            self.assertEqual(stats["short_reads"], 1)


if __name__ == "__main__":
    unittest.main()
