"""The KakaoTalk finders must return the ``rglob`` path set on every tree (PR #257 review P2-1, P3-1).

An earlier revision answered ``find_kakaotalk_key_store_files``, ``find_chatlog_databases``,
``find_kakaotalk_edb_databases`` and the ``profile.dat`` lookups from the run's shared
evidence walk. That walk prunes ``rapidtriage-run*`` output folders and drops links that
leave the evidence root, and it answers the rest of the run from the walk-time snapshot,
so those finders returned a different row set than the ``rglob`` they replaced: a file
link out of the evidence root, an evidence file inside a copied output folder, and a file
created after the snapshot's walk were all missing. These tests pin the base behaviour
(each finder equals the ``rglob`` result, with and without the run cache) on a synthetic
tree; they fail on the revision that answered them from the shared snapshot.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core import files as files_module
from rapidtriage.core import kakaotalk
from rapidtriage.core.files import (
    disable_evidence_path_cache,
    enable_evidence_path_cache,
    iter_evidence_paths,
)
from rapidtriage.core.kakaotalk import (
    CHATLOG_PATTERN,
    collect_postpatch_v2_hmac_chain_materials,
    extract_kakaotalk_postpatch_ikm_candidates,
    find_chatlog_databases,
    find_kakaotalk_edb_databases,
    find_kakaotalk_key_store_files,
)

FILES = (
    "Users/a/AppData/Local/Kakao/KakaoTalk/appstate.dat",
    "Users/a/AppData/Local/Kakao/KakaoTalk/appstate.dat.backup",
    "Users/a/AppData/Local/Kakao/KakaoTalk/users/chatLogs_1.edb",
    "Users/a/AppData/Local/Kakao/KakaoTalk/users/profile.dat",
    # WHY: this copied run output folder sits inside the evidence root, and the ``rglob``
    # these finders use lists its files (review P2-1).
    "rapidtriage-run-20250101/Users/b/appstate.dat",
    "rapidtriage-run-20250101/Users/b/chatLogs_9.edb",
)
OUTSIDE_FILES = ("appstate.dat", "chatLogs_5.edb", "profile.dat")


def build_tree(base: Path) -> Path:
    """Evidence root with an out-of-root file link, a copied output folder, an inner link."""
    root = base / "evidence"
    for relative in FILES:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"k" * 32)
    outside = base / "outside"
    for name in OUTSIDE_FILES:
        path = outside / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"o" * 32)
    links = root / "Users/c/KakaoTalk"
    links.mkdir(parents=True)
    for name in OUTSIDE_FILES:
        # WHY: an absolute link whose target is outside the root is the row the guarded
        # snapshot dropped and the ``rglob`` it replaced kept (review P2-1); the fixture
        # needs the outside bytes to exist so ``exists()`` is true.
        os.symlink(outside / name, links / name)
    os.symlink(root / "Users/a/AppData/Local/Kakao/KakaoTalk/users/chatLogs_1.edb", links / "chatLogs_8.edb")
    return root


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


def reference_profile_dat(root: Path) -> list[Path]:
    return [
        path
        for path in sorted(root.rglob("profile.dat"), key=lambda item: str(item).lower())
        if path.is_file() and path.stat().st_size >= 24 and path.stat().st_size % 8 == 0
    ]


def finders(root: Path) -> tuple[list[Path], ...]:
    return (
        find_kakaotalk_key_store_files(root),
        find_chatlog_databases(root),
        find_kakaotalk_edb_databases(root),
    )


class KakaoTalkRglobFinderTests(unittest.TestCase):
    def tearDown(self) -> None:
        # WHY: a leaked enabled cache would answer another module's walks from this
        # fixture's evidence tree, and the failure would look like a parser bug.
        while files_module._EVIDENCE_PATH_CACHE_USERS:
            disable_evidence_path_cache()

    def test_finders_return_the_rglob_rows_with_and_without_the_run_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = build_tree(Path(tmp_dir))
            expected = (
                reference_key_store(root),
                reference_chatlog(root),
                reference_edb(root),
            )
            profile_rows = reference_profile_dat(root)
            uncached = finders(root)
            enable_evidence_path_cache()
            try:
                list(iter_evidence_paths(root, "*"))
                cached = finders(root)
            finally:
                disable_evidence_path_cache()
        self.assertEqual(uncached, expected)
        self.assertEqual(cached, expected)
        # WHY: the fixture must contain the rows the snapshot dropped (the out-of-root link,
        # the copied output folder), or the equality above would pass on a tree the walks
        # always agree on: 4 key-store, 4 chat-log and 4 ``.edb`` evidence rows, and 2
        # ``profile.dat`` rows the post-patch lookup would select.
        self.assertEqual(len(expected[0]), 4)
        self.assertEqual(len(expected[1]), 4)
        self.assertEqual(len(expected[2]), 4)
        self.assertEqual(len(profile_rows), 2)

    def test_finders_see_a_file_created_after_a_shared_walk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = build_tree(Path(tmp_dir))
            enable_evidence_path_cache()
            try:
                list(iter_evidence_paths(root, "*"))
                first = find_kakaotalk_key_store_files(root)
                added = root / "Users/d/AppData/Local/Kakao/KakaoTalk/appstate.dat"
                added.parent.mkdir(parents=True, exist_ok=True)
                added.write_bytes(b"l" * 32)
                # WHY: the walk-time snapshot must not answer a later call with the rows
                # it walked (review P3-1); the file is evidence the ``rglob`` sees.
                second = find_kakaotalk_key_store_files(root)
            finally:
                disable_evidence_path_cache()
        self.assertIn(added, second)
        self.assertEqual(len(second), len(first) + 1)

    def test_the_profile_dat_lookups_do_not_use_the_run_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = build_tree(Path(tmp_dir))
            enable_evidence_path_cache()
            try:
                list(iter_evidence_paths(root, "*"))
                # WHY: both post-patch lookups select their rows with
                # ``root.rglob("profile.dat")``; with the run cache on, the snapshot dropped
                # the out-of-root link, so these two call sites must not answer evidence rows
                # through it at all (review P2-1/P3-2).
                with mock.patch.object(
                    kakaotalk,
                    "iter_evidence_paths",
                    side_effect=AssertionError("profile.dat answered from the snapshot"),
                    create=True,
                ) as snapshot_lookup:
                    self.assertEqual(extract_kakaotalk_postpatch_ikm_candidates(root=root, memory_sources=[]), [])
                    self.assertEqual(collect_postpatch_v2_hmac_chain_materials(root, [], aes_module=object()), [])
                    self.assertFalse(snapshot_lookup.called)
            finally:
                disable_evidence_path_cache()
