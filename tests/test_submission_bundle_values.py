"""Submission bundle: one archive per bundle folder."""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

from rapidtriage.core.bundle import build_submission_bundle, render_reviewer_html


def _case(tmp_path: Path) -> Path:
    evidence = tmp_path / "evidence" / "a.txt"
    evidence.parent.mkdir(exist_ok=True)
    evidence.write_text("evidence", encoding="utf-8")
    bookmark = {
        "bookmark_id": "B-1", "summary": "s", "tags": [], "note": "", "reference": {}, "snapshot": {"path": str(evidence)},
        "review": {"status": "excluded", "include_in_report": True},
    }
    path = tmp_path / "case.json"
    path.write_text(json.dumps({"command": "case", "case_id": "C-1", "title": "t", "bookmarks": [bookmark]}), encoding="utf-8")
    return path


def test_reviewer_page_lists_every_item() -> None:
    items = [{"bookmark_id": f"B-{index}", "evidence": {"name": f"n-{index}.txt", "path": f"/e/n-{index}.txt"}} for index in range(1, 31)]
    page = render_reviewer_html({"items": items}, {})

    assert all(f">4.{index}</td>" in page and f"n-{index}.txt" in page for index in range(1, 31))


def test_bundle_folders_that_differ_after_a_dot_keep_their_own_archive(tmp_path: Path) -> None:
    case_json = _case(tmp_path)

    bundles = [
        build_submission_bundle(case_json=case_json, output_dir=tmp_path / name, allowed_roots=[tmp_path / "evidence"], title=name)
        for name in ("review-1.0", "review-1.1")
    ]

    assert [Path(str(bundle["archive"])).name for bundle in bundles] == ["review-1.0.zip", "review-1.1.zip"]
    for bundle in bundles:
        archive = Path(str(bundle["archive"]))
        assert bundle["archive_hashes"]["sha256"] == hashlib.sha256(archive.read_bytes()).hexdigest()
        with zipfile.ZipFile(archive) as members:
            assert archive.stem in members.read("rapidtriage-case-report.md").decode("utf-8")
