"""Submission bundle: one archive per bundle folder."""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

import pytest

from rapidtriage.core.bundle import (
    BundleError,
    build_submission_bundle,
    render_reviewer_html,
)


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


@pytest.mark.parametrize("collision", ["archive", "hardlink", "history", "output-file"])
def test_bundle_keeps_original_evidence_in_place(tmp_path: Path, collision: str) -> None:
    case_json = _case(tmp_path)
    folder = tmp_path / "제출"
    evidence = folder.with_suffix(".zip") if collision == "archive" else tmp_path / "원본.zip"
    history = None
    if collision == "output-file":
        folder = evidence
        history = tmp_path / "history"
    elif collision != "archive":
        folder.mkdir()
    if collision == "history":
        history = tmp_path / "history"
        evidence = folder / evidence.name
    with zipfile.ZipFile(evidence, "w") as archive:
        archive.writestr("원본.txt", "변경 전")
    if collision == "hardlink":
        (folder / "rapidtriage-case-report.csv").hardlink_to(evidence)
    original = evidence.read_bytes()
    payload = json.loads(case_json.read_text(encoding="utf-8"))
    payload["bookmarks"][0]["snapshot"]["path"] = str(evidence)

    with pytest.raises(BundleError, match="출력 폴더"):
        build_submission_bundle(
            case_json=case_json, case_payload=payload, output_dir=folder, allowed_roots=[tmp_path], history_dir=history
        )

    assert evidence.read_bytes() == original
    assert not (folder / "rapidtriage-submission-manifest.json").exists()


@pytest.mark.parametrize("collision", ["archive-folder", "sidecar-folder", "linked-csv"])
def test_bundle_does_not_move_or_write_into_a_selected_folder(tmp_path: Path, collision: str) -> None:
    case_json = _case(tmp_path)
    output = tmp_path / "bundle"
    evidence = tmp_path / "evidence"
    history = None
    if collision == "linked-csv":
        output.mkdir()
        (output / "rapidtriage-case-report.csv").hardlink_to(evidence / "a.txt")
    else:
        history = tmp_path / "history"
        parent = tmp_path / ("bundle.zip" if collision == "archive-folder" else "bundle.zip.sha256")
        parent.mkdir()
        evidence = evidence.rename(parent / "evidence")
    payload = json.loads(case_json.read_text(encoding="utf-8"))
    payload["bookmarks"][0]["snapshot"]["path"] = str(evidence)
    with pytest.raises(BundleError, match="출력 폴더"):
        build_submission_bundle(
            case_json=case_json, case_payload=payload, output_dir=output, allowed_roots=[tmp_path], history_dir=history
        )
    assert (evidence / "a.txt").read_bytes() == b"evidence"
    assert not (tmp_path / "history").exists()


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


def test_a_deleted_file_without_content_does_not_count_as_hashed(tmp_path: Path) -> None:
    from rapidtriage.core.case import source_row_sha256

    case = _case(tmp_path)
    payload = json.loads(case.read_bytes())
    path = str(tmp_path / "evidence" / "lost.txt")
    row = {"path": path, "name": "lost.txt", "is_deleted": True, "recovery": {"original_size": 6442450955, "recovered_size": 0}}
    listing = tmp_path / "rapidtriage-files.json"
    listing.write_text(json.dumps({"command": "files", "candidates": [row]}), encoding="utf-8")
    payload["bookmarks"].append({
        "bookmark_id": "B-2", "snapshot": {"path": path}, "review": {"include_in_report": True},
        "reference": {"file": str(listing), "command": "files", "pointer": "/candidates/0", "row_sha256": source_row_sha256(row)},
    })
    bundle = build_submission_bundle(case_json=case, case_payload=payload, output_dir=tmp_path / "bundle", allowed_roots=[tmp_path / "evidence"])
    matrix = bundle["submission_readiness_matrix"]
    assert matrix["usable_count"] == sum(row["usable"] for row in matrix["rows"]) == 4
    index = json.loads(Path(bundle["outputs"]["court_exhibit_index"]).read_bytes())
    assert [bool(item["sha256"]) for item in index["exhibits"]] == [True, False]
    checks = index["core_accuracy_gates"][0]["satisfied_checks"]
    assert "selected evidence hashes preserved" not in checks
    assert "source references preserved" not in checks


def test_output_records_hash_the_current_bytes_after_a_same_size_edit(tmp_path: Path) -> None:
    import os

    from rapidtriage.core.bundle.court_exhibit import build_court_exhibit_index
    from rapidtriage.core.bundle.readiness import (
        build_submission_report_reproducibility_profile,
    )
    from rapidtriage.core.bundle.tamper_evident import build_tamper_evident_audit_bundle

    report = tmp_path / "report.md"
    paths = [("md", report)]
    for content in (b"first", b"later"):
        report.write_bytes(content)
        os.utime(report, (1700000000, 1700000000))
        exhibit = build_court_exhibit_index(manifest={}, selected={}, output_paths=paths)
        audit = build_tamper_evident_audit_bundle(output_paths=paths)
        replay = build_submission_report_reproducibility_profile(
            manifest={}, selected={}, report_exports={"md": str(report)}, bundle_manifest_path=tmp_path / "manifest.json"
        )
        for row in (exhibit["output_hashes"][0], audit["entries"][0], replay["output_hashes"][0]):
            assert row["hashes"]["sha256"] == hashlib.sha256(content).hexdigest()
            assert row["size_bytes"] == len(content)
    with pytest.raises(FileNotFoundError):
        build_tamper_evident_audit_bundle(output_paths=[*paths, ("pdf", report.with_suffix(".pdf"))])
