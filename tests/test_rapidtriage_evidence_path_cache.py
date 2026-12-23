from __future__ import annotations

import errno
import json
import os
import sys
import tempfile
import threading
import unittest
import zipfile
from contextvars import copy_context
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.generic import collect_archive_inventory
from rapidtriage.core import files as files_module
from rapidtriage.core.files import (
    disable_evidence_path_cache,
    enable_evidence_path_cache,
    iter_evidence_paths,
    sorted_evidence_files,
)
from rapidtriage.core.run.incremental_indexing import (
    build_run_evidence_identity,
    build_run_input_fingerprint,
    incremental_fingerprints_equivalent,
)

if os.name == "nt":
    import _winapi

PATTERNS = (
    "*",
    "$I*",
    "*.reg",
    "Report.wer",
    "*Zone.Identifier",
    "SRUDB.dat",
    "*.apk",
    "$Recycle.Bin",
    "applicationHost.config",
)


def build_evidence_tree(root: Path) -> None:
    layout = [
        "Windows/System32/config/SYSTEM",
        "Windows/System32/config/SOFTWARE",
        "Windows/System32/sru/SRUDB.dat",
        "Windows/System32/inetsrv/config/applicationHost.config",
        "Windows/System32/winevt/Logs/Security.evtx",
        "Windows/System32/Tasks/Microsoft/Updater",
        "exports/system.reg",
        "exports/UPPER.REG",
        "exports/.hidden.reg",
        "$Recycle.Bin/S-1-5-21-1/$IABC123.txt",
        "$Recycle.Bin/S-1-5-21-1/$RABC123.txt",
        "$Recycle.Bin/S-1-5-21-1/$iLower.docx",
        "ProgramData/Microsoft/Windows/WER/ReportArchive/AppCrash_1/Report.wer",
        "Users/alice/AppData/Local/Microsoft/Windows/WER/ReportQueue/AppCrash_2/report.WER",
        "Users/alice/Downloads/setup.exe_Zone.Identifier",
        "Users/alice/Downloads/app.apk",
        "Users/alice/Downloads/nested/archive/Game.APK",
        "Users/alice/NTUSER.DAT",
        "Users/bob/Documents/srudb.dat",
        "Users/bob/rapidtriage-run-old/leftover.reg",
        "rapidtriage-run-hacking/rapidtriage-docs.json",
        "rapidtriage-run-progress.json",
    ]
    for relative in layout:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(relative, encoding="utf-8")
    (root / "Users" / "carol" / "Empty").mkdir(parents=True)


def collect(root: Path, pattern: str) -> list[str]:
    return [str(path) for path in iter_evidence_paths(root, pattern)]


class EvidencePathCacheTests(unittest.TestCase):
    def tearDown(self) -> None:
        # Never leak an enabled cache into other test modules.
        while files_module._EVIDENCE_PATH_CACHE_USERS:
            disable_evidence_path_cache()

    def test_cache_is_disabled_by_default(self) -> None:
        self.assertFalse(files_module._EVIDENCE_PATH_CACHE_ENABLED)
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            build_evidence_tree(root)
            collect(root, "*")
        self.assertEqual(files_module._EVIDENCE_PATH_CACHE, {})

    def test_cached_results_match_uncached_walk_for_roots_and_patterns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "evidence"
            build_evidence_tree(root)
            roots = [
                root,
                root / "Users",
                root / "Users" / "alice",
                root / "Windows" / "System32",
                root / "ProgramData",
                root / "$Recycle.Bin",
                root / "Users" / "bob" / "rapidtriage-run-old",
                root / "Users" / "carol" / "Empty",
                root / "missing",
                root / "Windows" / "System32" / "sru" / "SRUDB.dat",
            ]
            if os.name == "nt":
                roots.append(Path(str(root / "users" / "ALICE")))
            expected = {(str(item), pattern): collect(item, pattern) for item in roots for pattern in PATTERNS}

            enable_evidence_path_cache()
            try:
                # Warm the cache from the top-level root first, then answer
                # every sub-root and pattern from that single snapshot.
                collect(root, "*")
                actual = {(str(item), pattern): collect(item, pattern) for item in roots for pattern in PATTERNS}
            finally:
                disable_evidence_path_cache()

        for key, paths in expected.items():
            self.assertEqual(sorted(actual[key]), sorted(paths), key)
            self.assertEqual(len(actual[key]), len(paths), key)
        # Sanity: the fixture actually exercises pruning and case-folding.
        top = expected[(str(root), "*")]
        self.assertFalse(any("rapidtriage-run" in item for item in top))
        reg_names = sorted(Path(item).name for item in expected[(str(root), "*.reg")])
        if os.name == "nt":
            self.assertEqual(reg_names, [".hidden.reg", "UPPER.REG", "system.reg"])
            self.assertEqual(len(expected[(str(root), "$I*")]), 2)
        else:
            self.assertEqual(reg_names, [".hidden.reg", "system.reg"])

    def test_sub_root_queried_before_parent_matches_uncached_walk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "evidence"
            build_evidence_tree(root)
            users = root / "Users"
            expected_users = collect(users, "*")
            expected_root = collect(root, "*.apk")

            enable_evidence_path_cache()
            try:
                self.assertEqual(sorted(collect(users, "*")), sorted(expected_users))
                self.assertEqual(sorted(collect(root, "*.apk")), sorted(expected_root))
                # The parent snapshot replaces the narrower sub-root snapshot.
                self.assertEqual(len(files_module._EVIDENCE_PATH_CACHE), 1)
            finally:
                disable_evidence_path_cache()

    def test_cache_walks_each_tree_once_and_clears_on_disable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            build_evidence_tree(root)
            walk = files_module._walk_evidence_paths
            with mock.patch.object(files_module.evidence_paths, "_walk_evidence_paths", side_effect=walk) as walked:
                enable_evidence_path_cache()
                try:
                    first = collect(root, "*")
                    self.assertEqual(walked.call_count, 1)
                    second = collect(root, "*")
                    collect(root / "Users", "*")
                    collect(root, "*.reg")
                    collect(root / "Windows", "SRUDB.dat")
                    self.assertEqual(walked.call_count, 1)
                    self.assertEqual(first, second)
                    # Patterns with separators bypass the cache and walk normally.
                    list(iter_evidence_paths(root, "Users/*"))
                    self.assertEqual(walked.call_count, 2)
                    self.assertTrue(files_module._EVIDENCE_PATH_CACHE)
                finally:
                    disable_evidence_path_cache()
                self.assertEqual(files_module._EVIDENCE_PATH_CACHE, {})
                self.assertFalse(files_module._EVIDENCE_PATH_CACHE_ENABLED)
                collect(root, "*")
                self.assertEqual(walked.call_count, 3)
                self.assertEqual(files_module._EVIDENCE_PATH_CACHE, {})

    @unittest.skipUnless(files_module.evidence_paths._RGLOB_ORDER_KNOWN, "the order of another Python version")
    def test_single_listing_gives_the_rglob_paths_in_rglob_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "evidence"
            build_evidence_tree(root)
            outside = Path(tmp_dir) / "outside"
            (outside / "secret").mkdir(parents=True)
            (outside / "secret" / "file.txt").touch()
            (root / "missing").mkdir()
            for name, target in (("in", root / "Windows"), ("out", outside), ("loose", root / "missing")):
                if os.name == "nt":
                    _winapi.CreateJunction(str(target), str(root / "Users" / name))
                else:
                    (root / "Users" / name).symlink_to(target)
                    (root / "Windows" / f"{name}.txt").symlink_to(target / "secret" / "file.txt")

            (root / "missing").rmdir()

            def walk(start: Path) -> tuple[list[tuple[str, str]], dict[str, int]]:
                modes: dict[str, int] = {}
                rows = files_module._walk_evidence_paths(
                    start, "*", on_lstat=lambda path, info: modes.__setitem__(path, info.st_mode)
                )
                paths = [(str(path), str(relative)) for path, relative in rows]
                return paths, {path: modes[path] for path, _relative in paths}

            for start in (root, files_module.guarded_evidence_root(root), root / "Users" / "carol"):
                listed = walk(start)
                with mock.patch.object(files_module.evidence_paths, "_RGLOB_ORDER_KNOWN", False):
                    self.assertEqual(listed, walk(start))
                self.assertFalse([path for path, _relative in listed[0] if "file.txt" in path])
            if os.name == "nt":
                self.assertTrue([path for path, _relative in walk(root)[0] if "Users\\in\\System32" in path])

    def test_lazy_snapshot_walk_runs_outside_scope_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            path = root / "sample"
            path.touch()
            enable_evidence_path_cache()
            original = files_module._walk_evidence_paths

            def check_walk(*args, **kwargs):
                self.assertFalse(files_module.current_scope().lock.locked())
                yield from original(*args, **kwargs)

            with mock.patch.object(files_module.evidence_paths, "_walk_evidence_paths", side_effect=check_walk):
                self.assertEqual(list(iter_evidence_paths(root)), [path])

    def test_cached_stat_error_retains_windows_sharing_violation(self) -> None:
        from rapidtriage.core.collector_errors import classify_collector_error

        enable_evidence_path_cache()
        path = files_module._SnapshotPath("synthetic-source")
        locked = PermissionError(errno.EACCES, "synthetic read failure", str(path))
        locked.winerror = 32
        with mock.patch.object(Path, "stat", side_effect=locked) as stat:
            for _ in range(2):
                with self.assertRaises(PermissionError) as raised:
                    path.stat()
                self.assertEqual(classify_collector_error(raised.exception), "locked")
            stat.assert_called_once()

    def test_literal_pattern_casing_follows_selected_pathlib_behavior(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            build_evidence_tree(root)
            users = root / "Users"
            enable_evidence_path_cache()
            try:
                collect(root, "*")
                # Python <3.12 (_PreciseSelector): literal names take the
                # pattern's casing, wildcard patterns keep on-disk names.
                with mock.patch.object(files_module.evidence_paths, "_literal_pattern_uses_pattern_casing", return_value=True):
                    legacy_literal = collect(users, "Report.wer")
                    legacy_wildcard = collect(users, "*.WER")
                    legacy_dir = collect(root, "$Recycle.Bin")
                # Python 3.12+: every match keeps its on-disk name.
                with mock.patch.object(files_module.evidence_paths, "_literal_pattern_uses_pattern_casing", return_value=False):
                    modern_literal = collect(users, "Report.wer")
            finally:
                disable_evidence_path_cache()
            # Probe while the fixture still exists: case-insensitive filesystems
            # (Windows, default macOS APFS) resolve the pattern's casing.
            wer_probe = users / "alice" / "AppData" / "Local" / "Microsoft" / "Windows" / "WER" / "ReportQueue" / "AppCrash_2"
            fs_case_insensitive = (wer_probe / "Report.wer").exists()

        wer_dir = users / "alice" / "AppData" / "Local" / "Microsoft" / "Windows" / "WER" / "ReportQueue" / "AppCrash_2"
        # 3.12+ matches on-disk names: case-insensitive only where pathlib
        # normalises case (Windows). <3.12 probes ``dir / pattern`` for
        # existence, so any case-insensitive filesystem (Windows, default
        # macOS APFS) yields the pattern's casing.
        self.assertEqual(modern_literal, [str(wer_dir / "report.WER")] if os.name == "nt" else [])
        self.assertEqual(legacy_literal, [str(wer_dir / "Report.wer")] if fs_case_insensitive else [])
        self.assertEqual(legacy_wildcard, [str(wer_dir / "report.WER")])
        self.assertEqual(legacy_dir, [str(root / "$Recycle.Bin")])
        self.assertEqual(
            files_module._literal_pattern_uses_pattern_casing(),
            sys.version_info < (3, 12),
        )

    def test_cached_literal_pattern_drops_an_out_of_root_link(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            base = Path(tmp_dir)
            root = base / "evidence"
            (root / "Users/a").mkdir(parents=True)
            (root / "Users/a/profile.dat").write_bytes(b"x" * 32)
            outside = base / "outside"
            outside.mkdir()
            (outside / "profile.dat").write_bytes(b"o" * 32)
            (root / "Users/c").mkdir(parents=True)
            # WHY: a cached rglob literal probes only the directories the snapshot lists;
            # without an ordinary in-root entry here the snapshot has no ``Users/c`` and base
            # drops the link by accident, leaving the regression no evidence to fail on
            # (re-review P3-2).
            (root / "Users/c/notes.txt").write_bytes(b"n")
            try:
                os.symlink(outside / "profile.dat", root / "Users/c/profile.dat")
            except (OSError, NotImplementedError):
                self.skipTest("this platform cannot create a file symlink")
            # WHY: a Python <3.12 rglob literal match probes each directory for the
            # pattern's own bytes, so the mock forces that branch on 3.12.
            with mock.patch.object(files_module.evidence_paths, "_literal_pattern_uses_pattern_casing", return_value=True):
                uncached = collect(root, "profile.dat")
                enable_evidence_path_cache()
                try:
                    list(iter_evidence_paths(root, "*"))
                    cached = collect(root, "profile.dat")
                finally:
                    disable_evidence_path_cache()
        # WHY: the uncached walk drops a path whose link target leaves the evidence root, so
        # the cached literal answer must drop that same row (review P3-2); the fixture keeps
        # the outside target alive so only the guard can exclude the link.
        self.assertEqual(uncached, [str(root / "Users" / "a" / "profile.dat")])
        self.assertEqual(cached, uncached)

    def test_nested_enable_keeps_cache_until_last_disable(self) -> None:
        enable_evidence_path_cache()
        enable_evidence_path_cache()
        disable_evidence_path_cache()
        self.assertTrue(files_module._EVIDENCE_PATH_CACHE_ENABLED)
        disable_evidence_path_cache()
        self.assertFalse(files_module._EVIDENCE_PATH_CACHE_ENABLED)


class ConcurrentWalkPublicationTests(unittest.TestCase):
    """D30 #10: collectors that ask for one root at once share one walk; an older walk never replaces a newer one."""

    def setUp(self) -> None:
        enable_evidence_path_cache()
        self.addCleanup(disable_evidence_path_cache)

    def test_a_request_during_a_walk_waits_for_its_list(self) -> None:
        for name, walked, listing in (
            ("sorted files", "iter_evidence_files", sorted_evidence_files),
            ("snapshot", "_walk_evidence_paths", iter_evidence_paths),
        ):
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp_dir:
                root = Path(tmp_dir)
                (root / "first").touch()
                ready, release = threading.Event(), threading.Event()
                walk = getattr(files_module, walked)
                walks: list[Path] = []
                lists: list[list[str]] = []

                def paused(path, *args, walk=walk, walks=walks, ready=ready, release=release, **kwargs):
                    walks.append(path)
                    rows = list(walk(path, *args, **kwargs))
                    ready.set()
                    self.assertTrue(release.wait(20))
                    yield from rows

                def collect(listing=listing, root=root, lists=lists):
                    lists.append([path.name for path in listing(root)])

                with mock.patch.object(files_module.evidence_paths, walked, paused):
                    workers = [threading.Thread(target=copy_context().run, args=(collect,)) for _ in range(2)]
                    workers[0].start()
                    self.assertTrue(ready.wait(20))
                    workers[1].start()
                    workers[1].join(0.2)
                    self.assertEqual(lists, [])
                    release.set()
                    for worker in workers:
                        worker.join(20)
                self.assertEqual((walks, lists), ([root], [["first"], ["first"]]))

    def test_attributes_come_from_the_published_walk_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            folder = root / "folder"
            folder.mkdir()
            sample = folder / "sample"
            sample.write_bytes(b"x")
            walk = files_module._walk_evidence_paths
            seen: list[tuple[int, int, int]] = []

            def interleaved(*args, **kwargs):
                older = list(walk(*args, **kwargs))
                sample.write_bytes(b"xyz")
                with mock.patch.object(files_module.evidence_paths, "_walk_evidence_paths", walk):
                    current = list(iter_evidence_paths(root, "sample*"))[0]
                    seen.append((current.stat().st_size, current.lstat().st_size, len(current.read_bytes())))
                yield from older

            with mock.patch.object(files_module.evidence_paths, "_walk_evidence_paths", interleaved):
                later = next(iter(iter_evidence_paths(folder)))
            seen.append((later.stat().st_size, later.lstat().st_size, len(later.read_bytes())))
            self.assertEqual(seen, [(3, 3, 3), (3, 3, 3)])


@unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
class InRootFileAliasTests(unittest.TestCase):
    """D30 #11: a file link whose target stays inside the root is listed and fingerprinted; outside links are not."""

    def build(self, root: Path) -> None:
        with zipfile.ZipFile(root / "bytes.bin", "w") as archive:
            archive.writestr("sample.txt", "synthetic")
        (root / "other.bin").write_bytes(b"other synthetic bytes")

    def fingerprint(self, root: Path) -> dict:
        identity = build_run_evidence_identity(str(root), input_kind="folder", scan_root=root)
        return build_run_input_fingerprint(root, evidence_identity=identity)

    def test_an_in_root_alias_is_listed_and_collected_and_an_outside_link_is_not(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir, tempfile.TemporaryDirectory() as outside_dir:
            root = Path(tmp_dir)
            self.build(root)
            outside = Path(outside_dir) / "server.zip"
            with zipfile.ZipFile(outside, "w") as archive:
                archive.writestr("server.txt", "not evidence")
            (root / "sample.zip").symlink_to("bytes.bin")
            (root / "escape.zip").symlink_to(outside)
            (root / "dangling.zip").symlink_to("missing.bin")
            (root / "folder").mkdir()
            (root / "folder-link.zip").symlink_to("folder")
            self.assertEqual([p.name for p in sorted_evidence_files(root)], ["bytes.bin", "other.bin", "sample.zip"])
            rows = list(collect_archive_inventory(root))
            # The archive reached through the alias, recorded at its real path.
            self.assertEqual([Path(row.path).name for row in rows], ["bytes.bin"])
            self.assertEqual(rows[0].details["entry_count"], 1)
            self.assertTrue(all("server" not in json.dumps(row.to_dict()) for row in rows))

    def test_indexed_fingerprint_retains_alias_target_and_collection_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir, mock.patch.dict(
            os.environ, RAPIDTRIAGE_COLLECTION_INDEX="1", RAPIDTRIAGE_COLLECT_ENGINE="python"
        ):
            root = Path(tmp_dir)
            self.build(root)
            (root / "sample.zip").symlink_to("bytes.bin")
            enable_evidence_path_cache(root)
            try:
                before = self.fingerprint(root)
                rows = {row["relative_path"]: row for row in before["files"]}
                self.assertEqual(rows["sample.zip"]["sha256"], rows["bytes.bin"]["sha256"])
                self.assertEqual(rows["sample.zip"]["hash_status"], "hashed")
                (root / "bytes.bin").write_bytes(b"changed during the run")
                after = self.fingerprint(root)
                alias = next(row for row in after["files"] if row["relative_path"] == "sample.zip")
                self.assertEqual(alias["relative_path_exact"], "sample.zip")
                self.assertEqual(alias["link_target"], "bytes.bin")
                self.assertEqual(alias["collection_error"], "changed during collection")
                self.assertEqual(alias["hash_status"], "error")
                self.assertIsNone(alias["sha256"])
                self.assertFalse(incremental_fingerprints_equivalent(before, after))
            finally:
                disable_evidence_path_cache(root)

    def test_adding_removing_or_retargeting_an_alias_changes_the_resume_fingerprint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            self.build(root)
            before = self.fingerprint(root)
            alias = root / "sample.zip"
            alias.symlink_to("bytes.bin")
            added = self.fingerprint(root)
            self.assertFalse(incremental_fingerprints_equivalent(before, added))
            alias.unlink()
            alias.symlink_to("other.bin")
            retargeted = self.fingerprint(root)
            self.assertFalse(incremental_fingerprints_equivalent(added, retargeted))
            record = {item["relative_path"]: item for item in retargeted["files"]}["sample.zip"]
            self.assertEqual(record["link_target"], "other.bin")
            alias.unlink()
            self.assertTrue(incremental_fingerprints_equivalent(before, self.fingerprint(root)))


if __name__ == "__main__":
    unittest.main()
