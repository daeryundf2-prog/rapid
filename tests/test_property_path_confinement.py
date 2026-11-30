"""Confinement follows allowed folder identity across local path spellings (PR #163)."""

import tempfile
import unicodedata
import unittest
from pathlib import Path

from fastapi import HTTPException
from hypothesis import given, settings
from hypothesis import strategies as st

from rapidtriage.api.app import analyses
from tests.test_rapidtriage_remote_path_confinement import symlink_or_skip


def checked(path, roots):
    return analyses.confine_path(str(path), roots, label="fixture", scope="fixture")


class PathConfinementProperties(unittest.TestCase):
    @settings(max_examples=24, derandomize=True, database=None)
    @given(
        parts=st.lists(st.sampled_from(["자료", "Café", "Nested", "a.b"]), min_size=1, max_size=4),
        parent_step=st.booleans(),
        second_root=st.booleans(),
    )
    def test_only_paths_under_one_of_the_allowed_roots_are_returned(self, parts, parent_step, second_root):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            roots = [base / "allowed", base / "other-allowed"]
            for directory in [*roots, base / "allowed-copy"]:
                leaf = directory.joinpath(*parts)
                (leaf / "extra").mkdir(parents=True)
                (leaf / "record.txt").touch()

            for directory in [roots[int(second_root)], base / "allowed-copy"]:
                parent = directory.joinpath(*parts)
                if parent_step:
                    parent = parent / "extra" / ".."
                candidate = parent / "record.txt"
                if directory in roots:
                    result = checked(candidate, roots)
                    self.assertEqual(result, candidate.resolve(strict=True))
                    self.assertTrue(any(result.is_relative_to(root) for root in roots))
                else:
                    with self.assertRaises(HTTPException) as denied:
                        checked(candidate, roots)
                    self.assertEqual(denied.exception.status_code, 403)

    @settings(max_examples=12, derandomize=True, database=None)
    @given(chain_length=st.integers(1, 3), name=st.sampled_from(["source", "자료", "Étage"]))
    def test_links_within_the_root_resolve_to_the_original_file(self, chain_length, name):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            original = root / name
            original.mkdir()
            file = original / "record.txt"
            file.touch()
            target = original
            for i in range(chain_length):
                alias = root / f"alias-{i}"
                symlink_or_skip(self, alias, target)
                target = alias
            self.assertEqual(checked(target / file.name, [root]), file)

    @unittest.skipUnless(hasattr(analyses, "same_folder_spelling"), "PR #163 adds folder identity matching")
    @settings(max_examples=12, derandomize=True, database=None)
    @given(name=st.sampled_from(["Données", "Résumé", "기록-A"]), lower=st.booleans(), nfd=st.booleans())
    def test_volume_identity_decides_whether_a_root_spelling_matches(self, name, lower, nfd):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root = base / name
            root.mkdir()
            (root / "record.txt").touch()
            variant = base / unicodedata.normalize("NFD" if nfd else "NFC", name.lower() if lower else name)
            variant.mkdir(exist_ok=True)
            candidate = variant / "record.txt"
            if root.samefile(variant):
                self.assertEqual(checked(candidate, [root]), root / candidate.name)
            else:
                candidate.touch()
                with self.assertRaises(HTTPException) as denied:
                    checked(candidate, [root])
                self.assertEqual(denied.exception.status_code, 403)
