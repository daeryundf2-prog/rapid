"""Submission bundle: numbers on the reviewer page and one archive per bundle folder."""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

import pytest

from rapidtriage.core.bundle import build_submission_bundle
from rapidtriage.core.bundle.reviewer_html import render_reviewer_html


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


@pytest.mark.parametrize("count", [0, 3])
def test_reviewer_page_prints_zero_counts(count: int) -> None:
    page = render_reviewer_html({"case_id": "C-1", "summary": {"hashed_item_count": count, "skipped_count": count}}, {"items": []}, "")

    assert f">해시한 증거: {count}</span>" in page
    assert f">제외: {count}</span>" in page
    assert ">관련 있음: 0</span>" in page


@pytest.mark.parametrize(("count", "notice"), [(6, False), (7, True)])
def test_reviewer_page_says_how_many_previews_it_left_out(count: int, notice: bool) -> None:
    items = [{"bookmark_id": f"B-{index}", "summary": f"s-{index}"} for index in range(count)]
    page = render_reviewer_html({"summary": {}}, {"items": items}, "")

    assert page.count('<article class="card">') == 6
    assert (f"전체 {count}건 중 처음 6건" in page) is notice
    assert all(f"<td>B-{index}</td>" in page for index in range(count))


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
