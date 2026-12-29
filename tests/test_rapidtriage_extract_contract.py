from __future__ import annotations

import errno
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.cli import main
from rapidtriage.core import extract_zip
from rapidtriage.core.extract import ExtractError, run_extract
from rapidtriage.core.schema_validation import load_schema, validate


class RapidTriageExtractContractTests(unittest.TestCase):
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

    def test_source_read_error_preserves_other_files_and_existing_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            out = root / "export"
            out.mkdir()
            paths = [root / name for name in ("a.bin", "b.bin", "c.bin")]
            for path in paths:
                path.write_bytes(path.name.encode())
            (out / "b.bin").write_bytes(b"previous copy")
            payload = {"command": "files", "root": str(root), "candidates": [{"path": str(p)} for p in paths]}

            class BrokenReader:
                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    pass

                def read(self, size=-1):
                    if size != -1 and not hasattr(self, "started"):
                        self.started = True
                        return b"partial"
                    raise OSError("source read failed")

            original_open = Path.open
            with patch.object(Path, "open", lambda p, *a, **kw: BrokenReader() if p == paths[1] else original_open(p, *a, **kw)):
                manifest = run_extract(root / "files.json", out, payload=payload, overwrite=True)
            self.assertEqual([e["relative_path"] for e in manifest["entries"]], ["a.bin", "c.bin"])
            self.assertEqual(manifest["skipped"], [{"original_path": str(paths[1]), "reason": "source-unreadable", "error": "source read failed"}])
            self.assertEqual({p.name: p.read_bytes() for p in out.iterdir()},
                             {"a.bin": b"a.bin", "b.bin": b"previous copy", "c.bin": b"c.bin"})
            with patch.object(Path, "replace", side_effect=OSError("output failed")):
                with self.assertRaisesRegex(OSError, "output failed"):
                    run_extract(root / "files.json", out, payload=payload, overwrite=True)
            self.assertEqual(sorted(p.name for p in out.iterdir()), ["a.bin", "b.bin", "c.bin"])

    def test_source_metadata_error_does_not_publish_a_partial_copy_or_stop_the_batch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            out = root / "out"
            paths = [root / "live.txt", root / "stable.txt"]
            for path in paths:
                path.write_bytes(path.name.encode())
            payload = {"command": "files", "root": str(root), "candidates": [{"path": str(p)} for p in paths]}
            source_error = PermissionError(errno.EACCES, "metadata denied", str(paths[0]))
            with patch("rapidtriage.core.extract.shutil.copystat", side_effect=[source_error, None]):
                result = run_extract(root / "files.json", out, payload=payload)
            self.assertEqual([row["reason"] for row in result["skipped"]], ["source-unreadable"])
            self.assertEqual([path.name for path in out.iterdir()], ["stable.txt"])
            with patch("rapidtriage.core.extract.shutil.copystat", side_effect=PermissionError("output denied")):
                with self.assertRaisesRegex(PermissionError, "output denied"):
                    run_extract(root / "files.json", root / "another", payload=payload)

    def test_copy_whose_output_path_is_too_long_is_skipped_and_the_rest_copied(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            (root / "deep").mkdir()
            paths = [root / "a.txt", root / "deep" / "far.txt", root / "deep" / "near.txt"]
            for path in paths:
                path.write_text(path.name, encoding="utf-8")
            payload = {"command": "files", "root": str(root), "candidates": [{"path": str(p)} for p in paths]}
            out = root / "export"
            far, near = out / "deep" / "far.txt", out / "deep" / "near.txt"
            original_is_symlink, original_replace = Path.is_symlink, Path.replace

            def is_symlink(path):
                if path == far:
                    raise OSError(errno.ENAMETOOLONG, "File name too long", str(path))
                return original_is_symlink(path)

            def replace(path, target):
                if Path(target) == near:
                    raise OSError(errno.ENAMETOOLONG, "File name too long", str(target))
                return original_replace(path, target)

            with patch.object(Path, "is_symlink", is_symlink), patch.object(Path, "replace", replace):
                manifest = run_extract(root / "files.json", out, payload=payload)
            self.assertEqual([entry["relative_path"] for entry in manifest["entries"]], ["a.txt"])
            self.assertEqual(
                [(entry["original_path"], entry["reason"], entry["destination_path_length"]) for entry in manifest["skipped"]],
                [(str(paths[1]), "destination-path-too-long", len(str(far))),
                 (str(paths[2]), "destination-path-too-long", len(str(near)))],
            )
            self.assertEqual(sorted(p.name for p in (out / "deep").iterdir()), [])
            validate(json.loads(json.dumps(manifest)), load_schema("extract.schema.json"))
            with patch.object(Path, "replace", side_effect=OSError(errno.ENOSPC, "No space left on device")):
                with self.assertRaisesRegex(OSError, "No space left"):
                    run_extract(root / "files.json", root / "export-full", payload=payload)

    def test_zip_member_names_of_two_undecodable_names_differ(self) -> None:
        # WHY: two Linux names with undecodable bytes that read the same as plain text, and a file really called that.
        names = [os.fsdecode(b"\x80%udc81.txt"), os.fsdecode(b"%udc80\x81.txt"), "%udc80%udc81.txt", "%udc80%udc81.txt_"]
        written: dict[str, str] = {}
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(extract_zip, "_read_manifest", return_value=(b"{}", dict.fromkeys(names, (1, "0" * 64)))),
            patch.object(extract_zip, "_write_verified_member", lambda _zip, _folder, name, _size, _sha, member: written.update({name: member})),
        ):
            extract_zip.verified_extract_zip(Path(tmp).resolve() / "x", max_bytes=10**6)
        self.assertEqual(len(set(written.values())), 4)
        self.assertEqual([written[name] for name in names[2:]], names[2:])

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
