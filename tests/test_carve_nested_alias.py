"""A nested carving destination may be addressed using a filesystem alias."""

import tempfile
import unittest
from pathlib import Path

from rapidtriage.core import carving


class CarveNestedAliasTests(unittest.TestCase):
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
                # Use real directory aliases on case-sensitive volumes.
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
