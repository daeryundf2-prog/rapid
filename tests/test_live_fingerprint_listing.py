"""Metadata-only fingerprint selection, traversal parity and run audit."""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from rapidtriage.cli import main
from rapidtriage.core.e01_extract_engine import load_extract_extension
from rapidtriage.core.files import register_tool_output_dir, unregister_tool_output_dir
from rapidtriage.core.run.incremental_indexing import (
    build_run_input_fingerprint,
    fingerprint_reuse_blockers,
)


def directory_rows(directory):
    rows = []
    with os.scandir(directory) as entries:
        for entry in entries:
            stat = entry.stat(follow_symlinks=False)
            rows.append((entry.name, entry.is_dir(follow_symlinks=False), entry.is_symlink(), stat.st_size, stat.st_mtime_ns))
    return rows


def fields(payload):
    return [(row["relative_path"], row["size_bytes"], row["mtime_ns"]) for row in payload["files"]]


class LiveFingerprintListingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "tree"
        for name in (
            "root.txt", "b/file-Ω", "b/deep/item", "c/b/item", "d/empty", "c/other",
            "rapidtriage-run-old/hidden", "b/mobile-inner/scratch", "d/mobile-inner/keep",
        ):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(name.encode())
            os.utime(path, ns=(1_600_000_000_123_456_700,) * 2)
        os.link(self.root / "root.txt", self.root / "b" / "second.txt")
        own = self.root / "b/mobile-inner"
        register_tool_output_dir(own)
        self.addCleanup(unregister_tool_output_dir, own)

    def test_listing_order_and_bounds_match_walk_without_opening_contents(self):
        engine = Mock(list_windows_directory=directory_rows)
        for limit in (0, 1, 4, 8, 9):
            with self.subTest(limit=limit):
                default = build_run_input_fingerprint(self.root, max_files=limit)
                with patch("rapidtriage.core.run.fingerprint_listing.sys.platform", "win32"), patch(
                    "rapidtriage.core.run.fingerprint_listing.load_extract_extension", return_value=(engine, "")
                ), patch.object(Path, "open", side_effect=AssertionError("fingerprint opened file contents")):
                    live = build_run_input_fingerprint(self.root, live_listing=True, max_files=limit)
                self.assertEqual(fields(live), fields(default))
                for key in ("truncated", "latest_mtime_epoch", "total_size_bytes"):
                    self.assertEqual(live["summary"][key], default["summary"][key])
                self.assertEqual(live["listing"]["backend"], "FindFirstFileExW")
                self.assertFalse(live["content_hash_policy"]["hash_contents"])
                self.assertTrue(all(row["sha256"] is None and row["hash_status"] == "disabled" for row in live["files"]))
                self.assertIn("current fingerprint has no content hashes", fingerprint_reuse_blockers(default, live))

    def test_unreadable_root_leaves_a_truncated_fingerprint(self):
        for live in (False, True):
            with self.subTest(live=live), patch("rapidtriage.core.run.fingerprint_listing.sys.platform", "win32"), patch.object(
                Path, "is_dir", side_effect=PermissionError("unreadable fixture")
            ):
                payload = build_run_input_fingerprint(self.root, live_listing=live)
            self.assertTrue(payload["summary"]["truncated"])
            self.assertEqual(payload["files"], [])
            self.assertEqual(payload["listing"]["backend"], "walk")
            if live:
                self.assertIn("unreadable fixture", payload["listing"]["reason"])

    def test_native_access_denial_uses_the_walks_permissions(self):
        expected = fields(build_run_input_fingerprint(self.root))
        reader = Mock(side_effect=PermissionError("native query denied"))
        with patch("rapidtriage.core.run.fingerprint_listing.sys.platform", "win32"), patch(
            "rapidtriage.core.run.fingerprint_listing.load_extract_extension",
            return_value=(Mock(list_windows_directory=reader), ""),
        ):
            payload = build_run_input_fingerprint(self.root, live_listing=True)
        self.assertEqual(fields(payload), expected)
        self.assertEqual(payload["listing"]["backend"], "walk")
        self.assertIn("native query denied", payload["listing"]["reason"])

    def test_native_listing_keeps_readable_files_when_child_directories_are_unreadable(self):
        denied = self.root / "System Volume Information"
        denied.mkdir()
        (denied / "hidden").write_bytes(b"synthetic")
        missing = self.root / "b/deep"
        scandir = os.scandir

        def restricted_scandir(directory):
            if directory == denied:
                raise PermissionError(13, "Access is denied", str(directory))
            if directory == missing:
                raise FileNotFoundError(2, "Directory disappeared", str(directory))
            return scandir(directory)

        with patch.object(os, "scandir", restricted_scandir):
            expected = fields(build_run_input_fingerprint(self.root))
            with patch("rapidtriage.core.run.fingerprint_listing.sys.platform", "win32"), patch(
                "rapidtriage.core.run.fingerprint_listing.load_extract_extension",
                return_value=(Mock(list_windows_directory=directory_rows), ""),
            ), patch.object(Path, "stat", autospec=True, side_effect=Path.stat) as path_stat:
                payload = build_run_input_fingerprint(self.root, live_listing=True)

        self.assertEqual(payload["listing"]["backend"], "FindFirstFileExW")
        self.assertEqual(payload["listing"]["unreadable_dirs"], 2)
        self.assertEqual(fields(payload), expected)
        file_paths = {self.root / name for name, _, _ in expected}
        self.assertTrue(file_paths)
        self.assertFalse(any(call.args[0] in file_paths for call in path_stat.call_args_list))

    def test_restart_after_a_partial_native_listing(self):
        expected = fields(build_run_input_fingerprint(self.root))
        reader = Mock(side_effect=[directory_rows(self.root), OSError("directory query unavailable")])
        with patch("rapidtriage.core.run.fingerprint_listing.sys.platform", "win32"), patch(
            "rapidtriage.core.run.fingerprint_listing.load_extract_extension",
            return_value=(Mock(list_windows_directory=reader), ""),
        ), patch.object(Path, "open", side_effect=AssertionError("fallback opened file contents")):
            payload = build_run_input_fingerprint(self.root, live_listing=True)
        self.assertEqual(fields(payload), expected)
        self.assertEqual(payload["listing"]["backend"], "walk")
        self.assertIn("directory query unavailable", payload["listing"]["reason"])

    @unittest.skipIf(os.name == "nt", "portable link fixture requires unprivileged symlinks")
    def test_reparse_files_follow_the_walks_in_root_alias_policy(self):
        # WHY: This in-root alias sorts first and must count toward the same evidence cutoff on
        # both backends, with its target's metadata; the out-of-root alias must not count at all.
        outside = self.root.parent / "outside"
        outside.write_bytes(b"fixture")
        (self.root / "external").symlink_to(outside)
        (self.root / "internal").symlink_to(self.root / "root.txt")
        complete = build_run_input_fingerprint(self.root, max_files=0)
        names = [row["relative_path"] for row in complete["files"]]
        self.assertIn("internal", names)
        self.assertNotIn("external", names)
        engine = Mock(list_windows_directory=directory_rows)
        for limit in (0, 1, 2, 3):
            with self.subTest(limit=limit):
                default = build_run_input_fingerprint(self.root, max_files=limit)
                with patch("rapidtriage.core.run.fingerprint_listing.sys.platform", "win32"), patch(
                    "rapidtriage.core.run.fingerprint_listing.load_extract_extension", return_value=(engine, "")
                ):
                    live = build_run_input_fingerprint(self.root, live_listing=True, max_files=limit)
                self.assertEqual(live["listing"]["backend"], "FindFirstFileExW")
                self.assertEqual(fields(live), fields(default))
                self.assertEqual(
                    [row.get("link_target") for row in live["files"]],
                    [row.get("link_target") for row in default["files"]],
                )
                self.assertEqual(live["summary"]["truncated"], default["summary"]["truncated"])
        alias = next(row for row in complete["files"] if row["relative_path"] == "internal")
        self.assertEqual(alias["link_target"], "root.txt")
        self.assertEqual(alias["size_bytes"], (self.root / "root.txt").stat().st_size)

    @unittest.skipIf(os.name == "nt", "portable link fixture requires unprivileged symlinks")
    def test_vanished_alias_keeps_the_truncation_marker(self):
        # WHY: The alias row sorts first and its target lookup fails after enumeration, so the
        # walk still reaches the evidence file beyond the cap; the buffered native rows must reach it too.
        root = self.root.parent / "vanishing"
        root.mkdir()
        for name in ("b.txt", "c.txt", "d.txt"):
            (root / name).write_bytes(name.encode())
        alias = root / "a-alias"
        alias.symlink_to(root / "b.txt")
        real_stat = Path.stat

        def stat_without_alias_target(path, *args, **kwargs):
            if path == alias and kwargs.get("follow_symlinks", True):
                raise FileNotFoundError(2, "alias target removed", str(path))
            return real_stat(path, *args, **kwargs)

        engine = Mock(list_windows_directory=directory_rows)
        with patch.object(Path, "stat", stat_without_alias_target):
            walk = build_run_input_fingerprint(root, max_files=2)
            with patch("rapidtriage.core.run.fingerprint_listing.sys.platform", "win32"), patch(
                "rapidtriage.core.run.fingerprint_listing.load_extract_extension", return_value=(engine, "")
            ):
                live = build_run_input_fingerprint(root, live_listing=True, max_files=2)
        self.assertEqual(live["listing"]["backend"], "FindFirstFileExW")
        self.assertEqual([row["relative_path"] for row in walk["files"]], ["b.txt", "c.txt"])
        self.assertEqual(fields(live), fields(walk))
        self.assertTrue(walk["summary"]["truncated"])
        self.assertTrue(live["summary"]["truncated"])

    @unittest.skipIf(os.name == "nt", "portable link fixture requires unprivileged symlinks")
    def test_native_rows_beyond_the_cap_are_read_only_for_vanished_aliases(self):
        # WHY: Many in-root aliases ahead of the evidence cap must not all be enumerated and
        # buffered; only an alias whose target stat fails needs one more native row.
        from rapidtriage.core.run import fingerprint_listing

        root = self.root.parent / "aliases"
        (root / "sub").mkdir(parents=True)
        for name in ("a.txt", "sub/x.txt", "sub/y.txt"):
            (root / name).write_bytes(name.encode())
        aliases = [root / f"link-{number:03}" for number in range(50)]
        for alias in aliases:
            alias.symlink_to(root / "a.txt")
        real_rows = fingerprint_listing._directory_metadata
        real_stat = Path.stat
        engine = Mock(list_windows_directory=directory_rows)
        pulled: list = []
        vanished: set[Path] = set()

        def counted_rows(*args, **kwargs):
            for row in real_rows(*args, **kwargs):
                pulled.append(row)
                yield row

        def stat_without_targets(path, *args, **kwargs):
            if path in vanished and kwargs.get("follow_symlinks", True):
                raise FileNotFoundError(2, "alias target removed", str(path))
            return real_stat(path, *args, **kwargs)

        for removed in ([], aliases[:2]):
            with self.subTest(vanished=len(removed)):
                pulled.clear()
                vanished.clear()
                vanished.update(removed)
                with patch.object(Path, "stat", stat_without_targets):
                    walk = build_run_input_fingerprint(root, max_files=2)
                    with patch("rapidtriage.core.run.fingerprint_listing.sys.platform", "win32"), patch(
                        "rapidtriage.core.run.fingerprint_listing.load_extract_extension", return_value=(engine, "")
                    ), patch.object(fingerprint_listing, "_directory_metadata", counted_rows):
                        live = build_run_input_fingerprint(root, live_listing=True, max_files=2)
                self.assertEqual(live["listing"]["backend"], "FindFirstFileExW")
                self.assertEqual(fields(live), fields(walk))
                self.assertTrue(walk["summary"]["truncated"])
                self.assertTrue(live["summary"]["truncated"])
                self.assertLessEqual(len(pulled), 2 + 1 + len(removed))

    @unittest.skipIf(os.name == "nt", "portable link fixture requires unprivileged symlinks")
    def test_native_error_after_the_buffered_rows_is_disclosed(self):
        # WHY: A vanished alias makes the fingerprint read past the buffered rows; a directory
        # read error there leaves the evidence scan incomplete, and the listing must say why.
        root = self.root.parent / "late-error"
        (root / "z").mkdir(parents=True)
        (root / "y" / "sub").mkdir(parents=True)
        for name in ("b.txt", "c.txt", "z/d.txt"):
            (root / name).write_bytes(name.encode())
        alias = root / "a-alias"
        alias.symlink_to(root / "b.txt")
        real_stat = Path.stat

        def stat_without_alias_target(path, *args, **kwargs):
            if path == alias and kwargs.get("follow_symlinks", True):
                raise FileNotFoundError(2, "alias target removed", str(path))
            return real_stat(path, *args, **kwargs)

        def reader(directory):
            if Path(directory).name == "y":
                raise OSError(5, "I/O error", str(directory))
            return directory_rows(directory)

        with patch.object(Path, "stat", stat_without_alias_target), patch(
            "rapidtriage.core.run.fingerprint_listing.sys.platform", "win32"
        ), patch(
            "rapidtriage.core.run.fingerprint_listing.load_extract_extension",
            return_value=(Mock(list_windows_directory=reader), ""),
        ):
            live = build_run_input_fingerprint(root, live_listing=True, max_files=3)
        self.assertEqual([row["relative_path"] for row in live["files"]], ["b.txt", "c.txt", "z/d.txt"])
        self.assertTrue(live["summary"]["truncated"])
        self.assertEqual(live["listing"]["backend"], "FindFirstFileExW")
        self.assertIn("directory enumeration failed", live["listing"]["reason"])
        self.assertIn("I/O error", live["listing"]["reason"])

    def test_run_audit_records_selection_and_disables_resume(self):
        output = self.root.parent / "output"
        with contextlib.redirect_stdout(io.StringIO()):
            status = main([
                "run", str(self.root), "--mode", "fraud", "--output-dir", str(output),
                "--live-fingerprint-listing", "--resume",
            ])
        self.assertEqual(status, 0)
        audit = json.loads((output / "rapidtriage-run-audit.json").read_text(encoding="utf-8"))
        payload = json.loads((output / "rapidtriage-run-fingerprint.json").read_text(encoding="utf-8"))
        options = audit["provenance"]["options"]
        self.assertEqual(options["fingerprint_listing"], payload["listing"])
        self.assertEqual(options["fingerprint_listing"]["requested"], "live")
        self.assertTrue(options["fingerprint_listing"]["reason"])
        self.assertFalse(options["resume_effective"])

    @unittest.skipUnless(sys.platform == "win32", "requires Windows directory enumeration")
    def test_windows_native_listing_matches_actual_fingerprint(self):
        engine, reason = load_extract_extension()
        if engine is None:
            if os.environ.get("RAPIDTRIAGE_REQUIRE_RUST_E01_EXTRACT") == "1" or os.environ.get("RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES") == "1":
                self.fail(reason)
            self.skipTest(reason)
        for limit in (0, 4):
            with self.subTest(limit=limit):
                default = build_run_input_fingerprint(self.root, max_files=limit)
                with patch.object(Path, "open", side_effect=AssertionError("fingerprint opened file contents")):
                    live = build_run_input_fingerprint(self.root, live_listing=True, max_files=limit)
                self.assertEqual(live["listing"]["backend"], "FindFirstFileExW", live["listing"])
                self.assertEqual(fields(live), fields(default))
                self.assertEqual(live["summary"]["truncated"], default["summary"]["truncated"])
