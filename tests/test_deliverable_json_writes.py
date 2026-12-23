"""Submission manifests and validation packages are replaced whole, whatever name they hold."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("fastapi")

from rapidtriage.api.app.previews import write_json_file


def test_manifest_with_a_name_that_is_not_valid_unicode_does_not_empty_the_file(tmp_path: Path) -> None:
    path = tmp_path / "rapidtriage-submission-manifest.json"
    write_json_file(path, {"items": ["a.txt"]})

    write_json_file(path, {"items": ["a.txt", "doc\ud800.txt"]})

    assert json.loads(path.read_text(encoding="utf-8")) == {"items": ["a.txt", "doc\ud800.txt"]}
    assert [entry.name for entry in tmp_path.iterdir()] == [path.name]
