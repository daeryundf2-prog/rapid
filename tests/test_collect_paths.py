from __future__ import annotations

import hashlib
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from rapidtriage.core import collection_index as collect


class CollectPathTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.tree = self.work / "tree"
        self.tree.mkdir()

    def build(self, path=None, *, module=None):
        root = path or self.tree
        index = collect.CollectionIndex(root)
        with patch.object(collect.index, "selected_module", return_value=module):
            index.build(lambda p: p.name.startswith("rapidtriage-run"), scan_root=root,
                        known_good_limit=-1, media_hashes=True, files_enabled=True,
                        scratch_dir=self.work)
        collect.publish(index)
        self.addCleanup(index.close)
        self.addCleanup(collect.remove, root)
        return index

    def test_provider_order_matches_pathlib_on_branching_tree(self):
        for name in ("a/b/c", "z/k", "z/t/x", "p", "a/d", "p/q/r/s"):
            directory = self.tree / name
            directory.mkdir(parents=True, exist_ok=True)
            (directory / "data").write_bytes(name.encode())
        expected = list(map(str, self.tree.rglob("*")))
        self.assertEqual([e.path for e in self.build().glob_entries()], expected)

    def test_case_distinct_physical_entries_and_legacy_windows_glob(self):
        # Inject the listing of a case-sensitive NTFS directory, including both
        # siblings, even when the host temporary volume cannot create both.
        file = self.work / "file"
        file.write_bytes(b"X")
        dir_info, file_info = self.tree.stat(), file.stat()

        def list_entries(dirs, _workers):
            return [
                ([(name, dir_info, None) for name in ("X", "x")], None) if p == self.tree
                else ([("data", file_info, None)], None)
                for p in dirs
            ]

        def scan_files(jobs, _workers):
            return [(p.parent.name.encode(), None, None, None) for p, _full, _stat in jobs]

        index = self.build(module=SimpleNamespace(list_entries=list_entries, scan_files=scan_files))
        # The injected directory rows also supply the consumer-time lstat on
        # hosts that cannot create these two distinct physical paths.
        filesystem_stat = os.lstat
        synthetic_names = {str(self.tree / name / "data") for name in ("X", "x")}
        def virtual_stat(path, *args, **kwargs):
            if os.fspath(path) in synthetic_names:
                return file_info
            return filesystem_stat(path, *args, **kwargs)

        with patch.object(os, "lstat", virtual_stat):
            self.assertEqual(collect.read_head(self.tree / "X" / "data", 4), b"X")
            self.assertEqual(collect.read_head(self.tree / "x" / "data", 4), b"x")
        expected = [str(self.tree / "X"), str(self.tree / "X" / "data")]
        with patch.object(collect.sys, "version_info", (3, 11)), patch.object(collect.os, "name", "nt"):
            self.assertEqual([e.path for e in index.glob_entries()], expected)

    def test_link_aliases_share_reads_and_root_spellings(self):
        real = self.tree.resolve()
        root = self.work / "root-link"
        target = real / "original"
        target.write_bytes(b"head" * 2000)
        link = real / "media.jpg"
        excluded = real / "rapidtriage-run-old"
        excluded.mkdir()
        hidden = excluded / "source"
        hidden.write_bytes(b"alias only")
        try:
            root.symlink_to(real, target_is_directory=True)
            link.symlink_to(target)
            (real / "visible").symlink_to(hidden)
            (real / "outside").symlink_to(self.work, target_is_directory=True)
            (real / "cycle").symlink_to(real, target_is_directory=True)
        except OSError as exc:
            if sys.platform == "win32" and getattr(exc, "winerror", None) == 1314:
                self.skipTest("Windows file symlinks require the create-symlink privilege")
            raise

        with patch.object(collect.index, "FINGERPRINT_FILE_LIMIT", 0), patch.object(
            collect.index, "_scan_file", wraps=collect._scan_file
        ) as scanned:
            index = self.build(root)
        self.assertEqual(scanned.call_count, 2)
        self.assertEqual([e.path for e in index.glob_entries()],
                         [str(p) for p in root.rglob("*") if p.name not in {"outside", "source", excluded.name}])
        expected = hashlib.sha256(target.read_bytes()).hexdigest()
        with patch.object(Path, "open", side_effect=AssertionError("reopened indexed evidence")):
            for spelling in (root / "original", root / "media.jpg", real / "original", link):
                self.assertEqual(collect.read_head(spelling, 4), b"head")
                self.assertEqual(collect.indexed_hashes(spelling, spelling.stat())["sha256"], expected)
            self.assertEqual(collect.read_head(root / "visible", 10), b"alias only")
        for spelling in (root, real):
            with collect.scandir(spelling) as entries:
                self.assertTrue(all(Path(e.path).parent == spelling for e in entries))
            for name in ("outside", "cycle"):
                with collect.scandir(spelling / name) as entries:
                    self.assertEqual(list(entries), [])

    def test_nofollow_files_walk_does_not_enter_junction(self):
        junction = SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0x400, st_reparse_tag=0xA0000003)
        entry = collect.Entry("junction", junction, None, True)
        self.assertFalse(entry.is_dir(follow_symlinks=False))
        self.assertFalse(entry.is_file(follow_symlinks=False))

    def test_junction_replay_confines_targets_preserves_order_and_shares_content(self):
        outside = self.work / "outside"
        outside.mkdir()
        real = self.tree / "source"
        real.mkdir()
        nested = real / "nested"
        nested.mkdir()
        payload = nested / "data"
        payload.write_bytes(b"payload")
        alias = self.tree / "mirror"
        blocked = nested / "blocked"
        cycle = nested / "cycle"
        # Model Win32 mount-point metadata against a real local source listing.
        junctions = {alias: real, blocked: outside, cycle: self.tree}
        for junction in junctions:
            junction.mkdir()
        marker = SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0x400, st_reparse_tag=0xA0000003)
        original_realpath = os.path.realpath
        listed, opened = [], []

        def list_entries(directories, _workers):
            results = []
            for directory in directories:
                listed.append(directory)
                names, error = collect._list_dir(directory)
                results.append(([(name, marker if directory / name in junctions else info, err)
                                 for name, info, err in names], error))
            return results

        def scan_files(jobs, _workers):
            opened.extend(path for path, _, _stat in jobs)
            return [collect._scan_file(job) for job in jobs]

        def target(path, **kwargs):
            return original_realpath(junctions.get(Path(path), path), **kwargs)

        # Supply the junction's filesystem behavior for later lstat/realpath
        # checks too. Only the simulated alias lives in an empty host directory.
        disk_lstat = os.lstat
        def physical(path):
            path = Path(path)
            return real / path.relative_to(alias) if path.is_relative_to(alias) else path

        lstat = patch.object(os, "lstat", lambda path, *a, **kw: disk_lstat(physical(path), *a, **kw))
        realpath = patch.object(os.path, "realpath", lambda path, **kw: target(physical(path), **kw))
        lstat.start()
        self.addCleanup(lstat.stop)
        realpath.start()
        self.addCleanup(realpath.stop)
        with patch.object(os.path, "realpath", side_effect=target):
            index = self.build(module=SimpleNamespace(list_entries=list_entries, scan_files=scan_files))
        self.assertCountEqual(listed, [self.tree, real, nested])
        self.assertEqual(opened, [payload])
        paths = [Path(entry.path) for entry in index.glob_entries()]
        self.assertIn(alias / "nested" / "data", paths)
        self.assertIn(alias / "nested" / "cycle", paths)
        self.assertNotIn(alias / "nested" / "blocked", paths)
        self.assertFalse(any(cycle in path.parents for path in paths))
        for root in (real, alias):
            with collect.scandir(root) as entries:
                self.assertEqual([Path(entry.path) for entry in entries], [root / "nested"])
            with collect.scandir(root / "nested") as entries:
                self.assertEqual([Path(entry.path).name for entry in entries],
                                 [name for name, _, _ in collect._list_dir(nested)[0]])
            with collect.scandir(root / "nested" / "cycle") as entries:
                self.assertEqual(list(entries), [])
        with collect.scandir(self.tree) as entries:
            self.assertTrue(next(e for e in entries if e.path == str(alias)).is_dir(follow_symlinks=False))
        self.assertEqual([p for p, _, _ in collect.document_walk(alias)], [alias, alias / "nested"])
        with patch.object(Path, "open", side_effect=AssertionError("reopened junction content")):
            logical = alias / "nested" / "data"
            self.assertEqual(collect.read_head(logical, 7), b"payload")
            self.assertEqual(collect.indexed_hashes(logical, payload.stat())["sha256"],
                             hashlib.sha256(b"payload").hexdigest())

    @unittest.skipUnless(sys.platform == "win32", "requires an NTFS junction")
    def test_windows_junction_matches_pathlib_scandir_and_document_walk(self):
        import subprocess

        real = self.tree / "source"
        (real / "nested").mkdir(parents=True)
        payload = real / "nested" / "data"
        payload.write_bytes(b"payload")
        junction = self.tree / "mirror"
        # mklink is a cmd builtin. Expand values inside quotes, with delayed expansion disabled.
        subprocess.run(
            'cmd.exe /d /v:off /c mklink /J "%COLLECT_LINK%" "%COLLECT_TARGET%"',
            executable=os.environ["COMSPEC"],
            env={**os.environ, "COLLECT_LINK": str(junction), "COLLECT_TARGET": str(real)},
            check=True,
        )
        self.addCleanup(junction.rmdir)
        glob = [str(path) for path in self.tree.rglob("*")]
        walk = [(Path(path), dirs, files) for path, dirs, files in os.walk(self.tree)]
        with os.scandir(junction / "nested") as disk:
            entries = [e.path for e in disk]
        index = self.build()
        self.assertEqual([e.path for e in index.glob_entries()], glob)
        self.assertEqual(list(collect.document_walk(self.tree)), walk)
        with collect.scandir(junction / "nested") as cached:
            self.assertEqual([e.path for e in cached], entries)
        with patch.object(Path, "open", side_effect=AssertionError("reopened junction content")):
            self.assertEqual(collect.read_head(junction / "nested" / "data", 7), b"payload")
