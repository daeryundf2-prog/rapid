from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.cli import main
from rapidtriage.core.source_paths import (
    candidate_source_paths,
    resolve_source_path_in_roots,
    source_path_resolution_diagnostics,
)


class RapidTriageSourcePathTests(unittest.TestCase):
    def test_a_sidecar_name_beyond_max_path_does_not_block_refreshing_a_preview(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            source = root / "note.txt"
            source.write_text("hello", encoding="utf-8")
            (root / "rapidtriage-run-summary.json").write_text(json.dumps({"source": {"analysis_root": str(root)}}), encoding="utf-8")
            output = root / "preview.json"
            output.write_bytes(b"old")
            stat = Path.stat

            def limited(path, *args, **kwargs):
                if path.name == "note.txt-journal":
                    error = OSError(22, "filename too long")
                    error.winerror = 206
                    raise error
                return stat(path, *args, **kwargs)

            with patch.object(Path, "stat", limited):
                self.assertEqual(main(["source-read", str(root), "--path", str(source), "--output", str(output)]), 0)
            self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["preview"]["text"], "hello")

    def test_source_outputs_and_audits_cannot_replace_an_input_under_another_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp).resolve()
            root = folder / "증거"
            root.mkdir()
            summary = folder / "rapidtriage-run-summary.json"
            summary.write_text(json.dumps({"source": {"analysis_root": str(root)}}), encoding="utf-8")
            for command, options in (("source-read", ["--hash"]), ("source-search", ["-k", "자료"])):
                for name, output in (("자료.JSON", "자료.json"), ("자료.AUDIT.JSON", "자료.json")):
                    with self.subTest(command=command, name=name), tempfile.TemporaryDirectory(dir=root) as sub:
                        source = Path(sub) / name
                        original = '{"내용":"한글 자료"}'.encode()
                        source.write_bytes(original)
                        alias = source.with_name(name.lower())
                        if not alias.exists():
                            alias.hardlink_to(source)
                        target = source.with_name(output)
                        before = set(root.rglob("*"))
                        with contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit) as error:
                            main([command, str(folder), "--path", str(source), "--output", str(target), *options])
                        self.assertEqual(error.exception.code, 2)
                        self.assertIn("원본 파일", stderr.getvalue())
                        self.assertEqual(source.read_bytes(), original)
                        self.assertEqual(set(root.rglob("*")), before)

    def test_output_and_generated_audit_are_checked_before_writing_either_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            control = root / "control.txt"
            control.write_bytes(b"control")
            for command, name, out in (
                (["evidence"], "원본.RAW", "원본.raw"),
                (["compare", str(control)], "비교.AUDIT.JSON", "비교.json"),
                (["files"], "목록.JSON", "목록.json"),
            ):
                with self.subTest(command=command):
                    original = b"{}" if name.endswith(".JSON") else bytes(510) + b"\x55\xaa"
                    source = root / name
                    source.write_bytes(original)
                    alias = root / name.lower()
                    if not alias.exists():
                        alias.hardlink_to(source)
                    before = set(root.iterdir())
                    with contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit) as error:
                        main([*command, str(source), "--output", str(root / out)])
                    self.assertEqual(error.exception.code, 2)
                    self.assertIn("원본 파일", stderr.getvalue())
                    self.assertEqual(source.read_bytes(), original)
                    self.assertEqual(set(root.iterdir()), before)

    def test_existing_evidence_in_a_scanned_folder_cannot_be_the_report_or_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "result.audit.json"
            source.write_bytes(b"original")
            output = root / "result.json"
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                main(["files", str(root), "--output", str(output)])
            self.assertEqual(error.exception.code, 2)
            self.assertFalse(output.exists())
            self.assertEqual(source.read_bytes(), b"original")

    def test_timeline_report_cannot_replace_its_own_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "note.txt").write_bytes(b"note")
            output = root / "result.json"
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                main(["timeline", str(root), "--output", str(output), "--report", str(output)])
            self.assertEqual(error.exception.code, 2)
            self.assertFalse(output.exists())

    def test_refreshing_a_scan_inside_its_root_preserves_a_changed_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "list.json"
            args = ["files", str(root), "--output", str(output)]
            self.assertEqual(main(args), 0)
            self.assertEqual(main(args), 0)
            output.write_bytes(b"other content")
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                main(args)
            self.assertEqual(error.exception.code, 2)
            self.assertEqual(output.read_bytes(), b"other content")

    def test_relative_source_path_resolves_inside_allowed_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "analysis"
            source = root / "Users" / "alice" / "NTUSER.DAT"
            source.parent.mkdir(parents=True)
            source.write_bytes(b"registry")

            resolved = resolve_source_path_in_roots("Users/alice/NTUSER.DAT", [root])

            self.assertEqual(resolved, source.resolve())

    def test_windows_absolute_path_can_map_to_extracted_e01_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "e01-extract"
            source = root / "Users" / "alice" / "AppData" / "Local" / "Microsoft" / "Windows" / "UsrClass.dat"
            source.parent.mkdir(parents=True)
            source.write_bytes(b"hive")

            candidates = candidate_source_paths(
                r"C:\Users\alice\AppData\Local\Microsoft\Windows\UsrClass.dat",
                [root],
            )
            resolved = resolve_source_path_in_roots(
                r"C:\Users\alice\AppData\Local\Microsoft\Windows\UsrClass.dat",
                [root],
            )

            self.assertIn(source.resolve(), candidates)
            self.assertEqual(resolved, source.resolve())

    def test_resolution_diagnostics_lists_tried_allowed_root_candidates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "e01-extract"
            root.mkdir()

            diagnostics = source_path_resolution_diagnostics(
                r"C:\Users\alice\Missing\chatLogs.edb",
                [root],
            )

            self.assertEqual(diagnostics["profile_version"], "source-path-resolution-diagnostics-v1")
            self.assertEqual(diagnostics["status"], "unresolved")
            self.assertGreaterEqual(diagnostics["candidate_count"], 1)
            self.assertGreaterEqual(diagnostics["inside_allowed_root_count"], 1)
            self.assertTrue(
                any("Users/alice/Missing/chatLogs.edb" in Path(row["path"]).as_posix() for row in diagnostics["candidates"])
            )
            self.assertFalse(any(row["is_file"] for row in diagnostics["candidates"]))

    def test_file_name_is_not_display_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            for name in ("note", "note.txt", "신고.txt", ".private", "a b", "note.txt ", " note.txt", "n #1", "기록 2", "a.b.c", "a  b"):
                with self.subTest(name=name):
                    self.assertEqual(resolve_source_path_in_roots(str(root / name), [root]), root / name)


if __name__ == "__main__":
    unittest.main()
