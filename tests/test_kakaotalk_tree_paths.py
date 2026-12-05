"""The KakaoTalk rglob finders answer from the run's shared evidence walk (speed round 2).

``find_kakaotalk_key_store_files``, ``find_chatlog_databases``,
``find_kakaotalk_edb_databases`` and the ``profile.dat`` lookups used to walk the
whole evidence tree once per pattern (six walks for one provider run). They now go
through ``iter_evidence_paths``, which the run-scoped evidence cache answers from
one snapshot walk. The tests pin the equivalence with the ``rglob`` they replaced,
the shared snapshot, and the cases round 1's review called out: an unreadable
directory, and a match the finder itself must skip.
"""

from __future__ import annotations

import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core import files as files_module
from rapidtriage.core.files import (
    disable_evidence_path_cache,
    enable_evidence_path_cache,
    iter_evidence_paths,
)
from rapidtriage.core.kakaotalk import (
    CHATLOG_PATTERN,
    find_chatlog_databases,
    find_kakaotalk_edb_databases,
    find_kakaotalk_key_store_files,
)

PATTERNS = ("appstate.dat*", "profile.dat", "*.edb", "chatLogs_*.edb", "*.dat")


def build_tree(root: Path) -> None:
    files = [
        "Users/alice/AppData/Local/KakaoTalk/appstate.dat",
        "Users/alice/AppData/Local/KakaoTalk/appstate.dat.backup",
        # WHY: this name matches the rglob component but not the finder's accepted
        # name set, so it must stay out of the finder's evidence row identity.
        "Users/alice/AppData/Local/KakaoTalk/appstate.dat.bak",
        "Users/alice/Documents/chatLogs_2024.edb",
        "Users/alice/Documents/chatLogs_2024.EDB",
        "Users/alice/Documents/other.edb",
        "Users/bob/kakaotalk/profile.dat",
        "Users/bob/kakaotalk/nested/profile.dat",
    ]
    for relative in files:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"x" * 32)
    # WHY: a directory can match the rglob component, and the finder's ``is_file()``
    # must drop it so no evidence row points at a folder.
    (root / "Users/bob/AppData/Roaming/KakaoTalk/appstate.dat").mkdir(parents=True)
    (root / "Users/carol/empty").mkdir(parents=True)


def reference_key_store(root: Path) -> list[Path]:
    candidates: list[Path] = []
    for path in sorted(root.rglob("appstate.dat*"), key=lambda item: str(item).lower()):
        if path.is_file() and path.name.lower() in {"appstate.dat", "appstate.dat.backup"}:
            candidates.append(path)
    return candidates


def reference_chatlog(root: Path) -> list[Path]:
    return [
        path
        for path in sorted(root.rglob("chatLogs_*.edb"), key=lambda item: str(item).lower())
        if path.is_file() and CHATLOG_PATTERN.match(path.name)
    ]


def reference_edb(root: Path) -> list[Path]:
    return sorted(
        (path for path in root.rglob("*.edb") if path.is_file()),
        key=lambda item: str(item).lower(),
    )


class KakaoTalkTreePathsTests(unittest.TestCase):
    def tearDown(self) -> None:
        # WHY: a leaked enabled cache would answer another module's walks from this
        # fixture's evidence tree, and the failure would look like a parser bug.
        while files_module._EVIDENCE_PATH_CACHE_USERS:
            disable_evidence_path_cache()

    def test_finders_keep_the_rglob_result_with_and_without_the_run_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "evidence"
            build_tree(root)
            expected = (reference_key_store(root), reference_chatlog(root), reference_edb(root))
            uncached = (
                find_kakaotalk_key_store_files(root),
                find_chatlog_databases(root),
                find_kakaotalk_edb_databases(root),
            )
            enable_evidence_path_cache()
            try:
                cached = (
                    find_kakaotalk_key_store_files(root),
                    find_chatlog_databases(root),
                    find_kakaotalk_edb_databases(root),
                )
            finally:
                disable_evidence_path_cache()
        self.assertEqual(uncached, expected)
        self.assertEqual(cached, expected)
        self.assertEqual(len(expected[0]), 2)
        self.assertEqual(len(expected[1]), 1)
        self.assertEqual(len(expected[2]), 2)

    def test_paths_match_the_uncached_rglob_for_every_finder_pattern(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "evidence"
            build_tree(root)
            uncached = {pattern: list(iter_evidence_paths(root, pattern)) for pattern in PATTERNS}
            enable_evidence_path_cache()
            try:
                cached = {pattern: list(iter_evidence_paths(root, pattern)) for pattern in PATTERNS}
            finally:
                disable_evidence_path_cache()
            for pattern in PATTERNS:
                expected = sorted(root.rglob(pattern), key=lambda item: str(item).lower())
                self.assertEqual(sorted(uncached[pattern], key=lambda item: str(item).lower()), expected, pattern)
                self.assertEqual(sorted(cached[pattern], key=lambda item: str(item).lower()), expected, pattern)
            if os.name != "nt":
                # WHY: a single rglob component carries the path flavour's case rule,
                # so on this flavour the upper-case name is a different row identity.
                self.assertNotIn(root / "Users/alice/Documents/chatLogs_2024.EDB", cached["chatLogs_*.edb"])
            # WHY: the fixture must exercise nesting, so both profile.dat copies are
            # evidence rows the finder returns.
            self.assertEqual(len(cached["profile.dat"]), 2)

    def test_the_finders_reuse_one_shared_walk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "evidence"
            build_tree(root)
            expected_key_store = reference_key_store(root)
            expected_chatlog = reference_chatlog(root)
            expected_edb = reference_edb(root)
            enable_evidence_path_cache()
            try:
                list(iter_evidence_paths(root, "*"))
                with mock.patch.object(os, "scandir", side_effect=AssertionError("re-listed the tree")):
                    self.assertEqual(find_kakaotalk_key_store_files(root), expected_key_store)
                    self.assertEqual(find_chatlog_databases(root), expected_chatlog)
                    self.assertEqual(find_kakaotalk_edb_databases(root), expected_edb)
            finally:
                disable_evidence_path_cache()

    def test_directory_matching_a_file_pattern_is_skipped_by_the_finders(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "evidence"
            build_tree(root)
            directory_match = root / "Users/bob/AppData/Roaming/KakaoTalk/appstate.dat"
            self.assertTrue(directory_match.is_dir())
            enable_evidence_path_cache()
            try:
                matched = list(iter_evidence_paths(root, "appstate.dat*"))
                found = find_kakaotalk_key_store_files(root)
            finally:
                disable_evidence_path_cache()
        self.assertIn(directory_match, matched)
        self.assertNotIn(directory_match, found)

    def test_run_output_directory_is_not_searched(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "evidence"
            build_tree(root)
            stale = root / "rapidtriage-run-old" / "Users" / "alice" / "appstate.dat"
            stale.parent.mkdir(parents=True)
            stale.write_bytes(b"x" * 32)
            found = find_kakaotalk_key_store_files(root)
        self.assertNotIn(stale, found)
        self.assertEqual(len(found), 2)

    def test_unreadable_directory_is_skipped_like_the_rglob_walk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "evidence"
            build_tree(root)
            locked = root / "Users/alice/Documents/locked"
            locked.mkdir()
            (locked / "appstate.dat").write_bytes(b"z" * 32)
            locked.chmod(0)
            try:
                try:
                    os.listdir(locked)
                except PermissionError:
                    denied = True
                else:
                    denied = False
                if not denied:
                    self.skipTest("this user can still list a 0o000 directory")
                # WHY: rglob drops an unlistable directory from the evidence walk,
                # and the cached snapshot answers the finders the same way.
                expected = reference_key_store(root)
                self.assertEqual(len(expected), 2)
                enable_evidence_path_cache()
                try:
                    self.assertEqual(find_kakaotalk_key_store_files(root), expected)
                finally:
                    disable_evidence_path_cache()
            finally:
                locked.chmod(stat.S_IRWXU)

    def test_cache_is_per_run_and_does_not_outlive_disable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "evidence"
            build_tree(root)
            enable_evidence_path_cache()
            try:
                self.assertEqual(len(find_kakaotalk_key_store_files(root)), 2)
                added = root / "Users/carol/AppData/Local/KakaoTalk/appstate.dat"
                added.parent.mkdir(parents=True, exist_ok=True)
                added.write_bytes(b"y" * 32)
                # WHY: a snapshot answers the rest of the run with the walked evidence
                # view, so the new file becomes a row only after the cache is released.
                self.assertEqual(len(find_kakaotalk_key_store_files(root)), 2)
            finally:
                disable_evidence_path_cache()
            self.assertEqual(len(find_kakaotalk_key_store_files(root)), 3)


if __name__ == "__main__":
    unittest.main()
