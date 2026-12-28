"""Names of the scanned evidence folder that a recorded path is looked up by."""

from __future__ import annotations

import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from rapidtriage.artifacts.windows import evidence_presence
from rapidtriage.artifacts.windows.evidence_presence import SYSTEM_FILES, EvidenceTree


class NameLookupTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve() / "fs"
        for parts in (*SYSTEM_FILES, ("Users", "kim", "Desktop", "plan.docx")):
            path = self.root.joinpath(*parts)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"x")

    def states(self, listing, *names: str) -> list[bool | None]:
        desktop = self.root / "Users" / "kim" / "Desktop"
        real = evidence_presence.scandir
        with mock.patch.object(evidence_presence, "scandir", lambda path: nullcontext(listing()) if path == desktop else real(path)):
            tree = EvidenceTree(self.root, system_volume=True, verified_drive="C:")
            return [tree.presence(f"C:\\Users\\kim\\Desktop\\{name}", folder=False).state for name in names]

    def entry(self, name: str) -> SimpleNamespace:
        # WHY: the host of the tests may fold case itself, so two evidence names that differ in case are made up here.
        return SimpleNamespace(name=name, path=str(self.root / name), is_dir=lambda follow_symlinks: False)

    def test_names_that_differ_in_case_are_told_apart(self) -> None:
        entries = [self.entry(name) for name in ("One.txt", "one.txt", "Two.txt")]
        self.assertEqual(self.states(lambda: entries, "One.txt", "one.txt", "ONE.TXT", "TWO.TXT", "three.txt"), [True, True, None, True, False])

    def test_names_read_before_a_damaged_listing_ends_are_there(self) -> None:
        def cut():
            yield self.entry("plan.docx")
            raise OSError("directory damaged after this entry")

        self.assertEqual(self.states(cut, "plan.docx", "other.docx"), [True, None])


if __name__ == "__main__":
    unittest.main()
