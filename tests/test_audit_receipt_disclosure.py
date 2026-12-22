"""What an audit receipt says about an input folder its inventory did not cover."""

from __future__ import annotations

from pathlib import Path

import pytest

from rapidtriage.core import audit


def _tree(root: Path) -> Path:
    for name in ("a", "b", "c"):
        (root / name).mkdir(parents=True)
        (root / name / "file.txt").write_text(name, encoding="utf-8")
    return root


def test_inventory_cut_by_the_folder_limit_says_so(tmp_path: Path) -> None:
    root = _tree(tmp_path / "evidence")

    cut = audit.build_input_root_record(root, max_dirs=2)
    whole = audit.build_input_root_record(root, max_dirs=4)

    assert (cut["file_count"], cut["inventory_truncated"]) == (1, True)
    assert (whole["file_count"], whole["inventory_truncated"]) == (3, False)


def test_inventory_counts_what_it_could_not_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _tree(tmp_path / "evidence")
    listing = Path.iterdir

    def refuse_b(self: Path):
        if self.name == "b":
            raise PermissionError(13, "denied", str(self))
        return listing(self)

    monkeypatch.setattr(Path, "iterdir", refuse_b)

    record = audit.build_input_root_record(root)

    assert record["file_count"] == 2
    assert record["inventory_unreadable_count"] == 1
