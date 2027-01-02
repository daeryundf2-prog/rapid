"""A nested carving destination may be addressed using a filesystem alias."""

import tempfile
import unittest
from pathlib import Path

from rapidtriage.core import carving


class CarveNestedAliasTests(unittest.TestCase):
    def test_linked_temporary_output_does_not_change_the_source(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "input"
            output = Path(temp) / "out"
            root.mkdir()
            output.mkdir()
            original = b"%PDF-1.4\nA\n%%EOF"
            source = root / "memo.bin"
            source.write_bytes(original)
            try:
                (output / "rapidtriage-carve.json.tmp").hardlink_to(source)
            except OSError:
                self.skipTest("hard links unavailable")
            with self.assertRaises(carving.CarvingError):
                carving.run_bounded_carving(root, output)
            self.assertEqual(source.read_bytes(), original)

    def test_output_names_do_not_replace_input_files(self):
        for name in ("rapidtriage-carve.json", "rapidtriage-carve.audit.json", carving.CARVE_CHECKPOINT_NAME,
                     "rapidtriage-carve.checkpoint.jsonl", "rapidtriage-carve.json.tmp", "rapidtriage-carve.checkpoint.json.tmp"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temp:
                folder = Path(temp)
                source = folder / name
                original = b"%PDF-1.4\nA\n%%EOF"
                source.write_bytes(original)
                for root in (source, folder):
                    for resume in (False, True):
                        with self.assertRaises(carving.CarvingError):
                            carving.run_bounded_carving(root, folder, resume=resume)
                        self.assertEqual(list(folder.iterdir()), [source])
                        self.assertEqual(source.read_bytes(), original)

    def test_a_checkpoint_does_not_make_new_files_in_the_input_safe_to_replace(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "memo.bin").write_bytes(b"%PDF-1.4\nA\n%%EOF")
            out = root / "out"
            carving.run_bounded_carving(root, out)
            for name in ("rapidtriage-carve.json.tmp", "rapidtriage-carve.checkpoint.json.tmp",
                         "rapidtriage-carve.checkpoint.jsonl", "rapidtriage-carve.json",
                         "rapidtriage-carve.audit.json", "rapidtriage-carve.resume-audit.jsonl"):
                with self.subTest(name=name):
                    path = out / name
                    path.write_bytes(b"original")
                    before = {p.name: p.read_bytes() for p in out.iterdir()}
                    with self.assertRaises(carving.CarvingError):
                        carving.run_bounded_carving(root, out, resume=True)
                    self.assertEqual({p.name: p.read_bytes() for p in out.iterdir()}, before)
                    path.unlink()

    def test_nested_output_alias_excludes_only_generated_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "Sources"
            output = root / "Outer" / "Out"
            output.mkdir(parents=True)
            other = output.with_name("Elsewhere")
            other.mkdir()
            pdf = b"%PDF-1.4\nA\n%%EOF"
            (output / "unrelated.bin").write_bytes(pdf)
            (other / "rapidtriage-carve.json").write_bytes(pdf)
            alias = root / "outer" / "out"
            if not alias.exists():
                (root / "outer").symlink_to(output.parent, target_is_directory=True)
                (output.parent / "out").symlink_to(output, target_is_directory=True)
            root_alias = root.with_name("sources")
            if root_alias.exists():
                alias = root_alias / "outer" / "out"
            first = carving.run_bounded_carving(root, alias, extract=True)
            self.assertEqual(first["summary"]["scanned_file_count"], 2)
            resumed = carving.run_bounded_carving(root, alias, extract=True, resume=True)
            self.assertEqual(resumed["entries"], first["entries"])
            self.assertEqual(resumed["summary"], first["summary"])
