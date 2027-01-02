from __future__ import annotations

import contextlib
import errno
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.cli import main
from rapidtriage.core.extract import ExtractError, run_extract


class RapidTriageExtractContractTests(unittest.TestCase):
    def test_a_share_without_locks_can_copy_but_cannot_reclaim_the_active_file(self) -> None:
        from rapidtriage.core.extract_stage import copy_stage

        def unsupported(path):
            path.touch()
            raise OSError(errno.ENOSYS, "no file locks")

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            with patch("rapidtriage.core.extract_stage.try_lock_file", side_effect=unsupported), copy_stage(out) as active:
                active.write_bytes(b"busy")
                with copy_stage(out) as second:
                    second.write_bytes(b"new")
                    self.assertEqual(active.read_bytes(), b"busy")
            self.assertEqual(list(out.iterdir()), [])
            with patch("rapidtriage.core.extract_stage.try_lock_file", side_effect=OSError(errno.EIO, "offline")):
                with self.assertRaises(OSError), copy_stage(out):
                    self.fail("a disk error is not an unsupported lock")

    def test_overwrite_skips_a_stale_listed_path_below_a_former_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "out"
            out.mkdir()
            (root / "note").write_bytes(b"new")
            (out / "note").write_bytes(b"old")
            payload = {"command": "files", "root": tmp, "candidates": [{"path": "note"}, {"path": "note/gone"}]}
            result = run_extract(root / "list", out, payload=payload, overwrite=True)
            self.assertEqual(result["summary"]["extracted_count"], 1)
            self.assertEqual(result["skipped"][0]["reason"], "missing")
            self.assertEqual((out / "note").read_bytes(), b"new")

    def test_refreshing_the_cli_manifest_with_a_stale_child_still_lists_the_copy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            listing, out = root / "files.json", root / "copies"
            (root / "note").write_bytes(b"current")
            listing.write_text(json.dumps({"command": "files", "root": tmp, "candidates": [{"path": "note"}, {"path": "note/gone"}]}), encoding="utf-8")
            for _ in range(2):
                self.assertEqual(main(["extract", str(listing), str(out), "--overwrite"]), 0)
                saved = json.loads((out / "rapidtriage-extract-manifest.json").read_bytes())
                self.assertEqual(saved["summary"]["extracted_count"], 1)
                self.assertEqual(saved["skipped"][0]["reason"], "missing")

    def test_retry_removes_only_an_interrupted_exports_temporary_copy(self) -> None:
        from rapidtriage.core.extract_stage import copy_stage

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "out"
            out.mkdir()
            unrelated = out / ".rt12345678"
            unrelated.write_bytes(b"keep")
            source = root / "기록.txt"
            source.write_bytes(b"complete")
            payload = {"command": "files", "root": str(root), "candidates": [{"path": source.name}]}
            killed = """
import os, sys
from pathlib import Path
from rapidtriage.core.extract_stage import copy_stage
with copy_stage(Path(sys.argv[1])) as staged:
    staged.write_bytes(b"partial")
    os._exit(17)
"""
            with copy_stage(out) as active:
                active.write_bytes(b"busy")
                result = subprocess.run([sys.executable, "-c", killed, str(out)])
                self.assertEqual(result.returncode, 17)
                self.assertEqual(len(list(out.iterdir())), 3)
                run_extract(root / "files.json", out, payload=payload)
                self.assertEqual(active.read_bytes(), b"busy")
            self.assertEqual(set(out.iterdir()), {unrelated, out / source.name})
            self.assertEqual(unrelated.read_bytes(), b"keep")
            self.assertEqual((out / source.name).read_bytes(), b"complete")

    def test_a_short_copy_cannot_replace_an_export_even_without_an_io_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "기록.txt"
            source.write_bytes(b"a" * 8192)
            out = root / "out"
            out.mkdir()
            target = out / source.name
            target.write_bytes(b"previous")
            payload = {"command": "files", "root": str(root), "candidates": [{"path": source.name}]}
            with patch("rapidtriage.core.extract.shutil.copy2", lambda src, dst: dst.write_bytes(src.read_bytes()[:4096])):
                with self.assertRaisesRegex(ExtractError, "크기"):
                    run_extract(root / "files.json", out, payload=payload, overwrite=True)
            self.assertEqual(target.read_bytes(), b"previous")
            self.assertEqual(list(out.iterdir()), [target])

    def test_staging_a_short_name_in_the_last_legal_windows_folder(self) -> None:
        from rapidtriage.core.extraction_failures.stage_files import windows_path_length

        copy = shutil.copy2

        def limited(source, target):
            self.assertLess(windows_path_length(str(target)), 260)
            return copy(source, target)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "ok").write_bytes(b"ok")
            out = root / ("a" * (246 - windows_path_length(str(root))))
            payload = {"command": "files", "root": str(root), "candidates": [{"path": "ok"}]}
            with patch("rapidtriage.core.extract.shutil.copy2", limited):
                run_extract(root / "files.json", out, payload=payload)
            self.assertEqual((out / "ok").read_bytes(), b"ok")

    def test_extract_preserves_relative_paths_for_duplicate_basenames(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "alpha").mkdir()
            (root / "beta").mkdir()
            alpha = root / "alpha" / "evidence.txt"
            beta = root / "beta" / "evidence.txt"
            alpha.write_text("alpha", encoding="utf-8")
            beta.write_text("beta", encoding="utf-8")

            files_json = root / "files.json"
            out_dir = root / "extract-out"

            self.assertEqual(main(["files", str(root), "--output", str(files_json)]), 0)
            self.assertEqual(main(["extract", str(files_json), str(out_dir), "--ext", "txt"]), 0)

            manifest = json.loads((out_dir / "rapidtriage-extract-manifest.json").read_text(encoding="utf-8"))
            relative_paths = {entry["relative_path"] for entry in manifest["entries"]}
            self.assertEqual(relative_paths, {"alpha/evidence.txt", "beta/evidence.txt"})
            self.assertEqual((out_dir / "alpha" / "evidence.txt").read_text(encoding="utf-8"), "alpha")
            self.assertEqual((out_dir / "beta" / "evidence.txt").read_text(encoding="utf-8"), "beta")

    def test_extract_manifest_and_audit_preserve_exported_files_even_on_retry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            folder = Path(tmp_dir)
            root = folder / "원본"
            root.mkdir()
            listing = folder / "files.json"
            for name in ("result.json", "result.audit.json"):
                with self.subTest(name=name):
                    source = root / name
                    source.write_bytes(b'{"value":1}')
                    listing.write_text(json.dumps({"command": "files", "root": str(root), "candidates": [{"path": name}]}), encoding="utf-8")
                    out = folder / name
                    for _ in range(2):
                        with contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit) as error:
                            main(["extract", str(listing), str(out), "--manifest", str(out / "result.json")])
                        self.assertEqual(error.exception.code, 2)
                        self.assertIn("추출한 파일", stderr.getvalue())
                        self.assertEqual((out / name).read_bytes(), source.read_bytes())
                        self.assertEqual(list(out.iterdir()), [out / name])

    def test_skipping_a_copy_does_not_let_the_manifest_replace_it_or_its_archive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            root, out = folder / "original", folder / "copies"
            root.mkdir()
            out.mkdir()
            listing = folder / "files.json"
            (root / "result.json").write_bytes(b"source")
            for options in (["--dry-run"], ["--read-only"], ["--max-extract-size-bytes", "1"], []):
                with self.subTest(options=options):
                    name = "result.json" if options else "docs.zip::note.txt"
                    target = out / name if options else root / "docs.zip"
                    target.write_bytes(b"keep")
                    listing.write_text(json.dumps({"command": "files", "root": str(root), "candidates": [{"path": name}]}), encoding="utf-8")
                    with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                        main(["extract", str(listing), str(out), "--manifest", str(target), *options])
                    self.assertEqual(error.exception.code, 2)
                    self.assertEqual(target.read_bytes(), b"keep")

    def test_overwrite_cannot_publish_a_copy_over_the_input_listing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            root = out / "original"
            root.mkdir()
            listing = out / "files.json"
            (root / listing.name).write_bytes(b"other")
            saved = json.dumps({"command": "files", "root": str(root), "candidates": [{"path": listing.name}]})
            listing.write_text(saved, encoding="utf-8")
            with self.assertRaises(ExtractError):
                run_extract(listing, out, overwrite=True)
            self.assertEqual(listing.read_text(encoding="utf-8"), saved)

    def test_a_limit_cannot_let_a_copy_or_report_replace_another_original(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "기존" / "내역.csv"
            target.parent.mkdir()
            target.write_bytes(b"1200")
            (root / target.name).write_bytes(b"7200")
            listing = root / "files.json"
            listing.write_text(json.dumps({
                "command": "files", "root": str(root),
                "candidates": [{"path": target.name}, {"path": "기존/내역.csv"}],
            }), encoding="utf-8")
            for output in ([str(target.parent), "--overwrite"], [str(root / "out"), "--manifest", str(target)]):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                    main(["extract", str(listing), *output, "--limit", "1"])
                self.assertEqual(error.exception.code, 2)
                self.assertEqual(target.read_bytes(), b"1200")

    def test_delayed_write_error_cannot_publish_a_new_copy_or_replace_a_previous_one(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "copies"
            out.mkdir()
            source = root / "note.txt"
            source.write_bytes(b"complete in cache")
            target = out / source.name
            payload = {"command": "files", "root": tmp, "candidates": [{"path": source.name}]}
            for overwrite in (False, True):
                if overwrite:
                    target.write_bytes(b"previous")
                with patch("rapidtriage.core.extract.os.fsync", side_effect=OSError(errno.EIO, "write failed")):
                    with self.assertRaisesRegex(OSError, "write failed"):
                        run_extract(root / "files.json", out, payload=payload, overwrite=overwrite)
                self.assertEqual(list(out.iterdir()), [target] if overwrite else [])
                if overwrite:
                    self.assertEqual(target.read_bytes(), b"previous")

    def test_interrupted_copy_leaves_the_previous_export_or_a_clean_retry(self) -> None:
        def interrupted(source: Path, target: Path) -> None:
            target.write_bytes(source.read_bytes()[:4096])
            error = PermissionError(13, "sharing violation")
            error.winerror = 32
            raise error

        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            source = root / "기록.txt"
            source.write_bytes(b"content" * 1024)
            payload = {"command": "files", "root": str(root), "candidates": [{"path": source.name}]}
            for overwrite in (False, True):
                with self.subTest(overwrite=overwrite):
                    out = root / str(overwrite)
                    out.mkdir()
                    target = out / source.name
                    if overwrite:
                        target.write_bytes(b"previous")
                    with patch("rapidtriage.core.extract.shutil.copy2", interrupted), self.assertRaises(PermissionError):
                        run_extract(root / "files.json", out, payload=payload, overwrite=overwrite)
                    self.assertEqual(list(out.iterdir()), [target] if overwrite else [])
                    if overwrite:
                        self.assertEqual(target.read_bytes(), b"previous")
                    result = run_extract(root / "files.json", out, payload=payload, overwrite=overwrite)
                    self.assertEqual(result["summary"]["extracted_count"], 1)
                    self.assertEqual(target.read_bytes(), source.read_bytes())

    def test_overwrite_replaces_only_the_export_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            source = root / "내역.TXT"
            source.write_bytes(b"new export")
            other = root / "other.txt"
            other.write_bytes(b"original")
            payload = {"command": "files", "root": str(root), "candidates": [{"path": source.name}]}
            out = root / "out"
            out.mkdir()
            target = out / source.name
            target.hardlink_to(other)
            run_extract(root / "files.json", out, payload=payload, overwrite=True)
            self.assertEqual(other.read_bytes(), b"original")
            self.assertEqual(target.read_bytes(), source.read_bytes())
            target.unlink()
            target.mkdir()
            nested = target / source.name
            nested.write_bytes(b"untouched")
            with self.assertRaises((OSError, ExtractError)):
                run_extract(root / "files.json", out, payload=payload, overwrite=True)
            self.assertEqual(nested.read_bytes(), b"untouched")

    def test_extract_rejects_absolute_source_outside_declared_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            workspace = Path(tmp_dir)
            evidence_root = workspace / "evidence"
            evidence_root.mkdir()
            outside = workspace / "outside-secret.txt"
            outside.write_text("do not copy", encoding="utf-8")
            files_json = workspace / "files.json"
            files_json.write_text(
                json.dumps(
                    {
                        "command": "files",
                        "root": str(evidence_root),
                        "candidates": [
                            {
                                "path": str(outside),
                                "name": outside.name,
                                "extension": ".txt",
                                "categories": ["documents"],
                                "reasons": [],
                                "size": outside.stat().st_size,
                                "modified_at": "",
                                "modified_epoch": 0,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            with self.assertRaises(ExtractError):
                run_extract(files_json, workspace / "extract-out", extensions=["txt"])
            self.assertFalse((workspace / "extract-out" / "_external").exists())


if __name__ == "__main__":
    unittest.main()
