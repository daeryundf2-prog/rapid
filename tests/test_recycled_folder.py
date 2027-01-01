"""The files of a deleted folder open from its Recycle Bin record, whether the bin still has them or they were recovered."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.core.extraction_failures import normalize_relative_key
from rapidtriage.core.extraction_failures.deleted_listing import write_deleted_log
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.recycled_folder import (
    RecycledFolderUnclear,
    content_state,
    recycled_folder,
)
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir
from tests.test_rapidtriage_recovery_kinds import OTHER_USER, USER, index_file, logged

if os.name == "nt":
    import _winapi

TOKEN = "rapidtriage-test-token"


def _live(root: Path) -> Path:
    user = root / "$Recycle.Bin" / USER
    (user / "$RAAAAAA" / "2024").mkdir(parents=True)
    (user / "$IAAAAAA").write_bytes(index_file("C:\\plans", 0))
    (user / "$RAAAAAA" / "plan.docx").write_bytes(b"plan")
    (user / "$RAAAAAA" / "2024" / "cost.xlsx").write_bytes(b"cost!")
    (user / "$RBBBBBB").mkdir()
    (user / "$RBBBBBB" / "other.txt").write_bytes(b"x")
    return user / "$IAAAAAA"


def _swept(tmp_path: Path, rows: list[dict[str, object]]) -> Path:
    root = tmp_path / "fs"
    (root / "_deleted_mft").mkdir(parents=True)
    for row in rows:
        (root / str(row["output_path"])).write_bytes(b"data")
    write_deleted_log(tmp_path, "mft", rows)
    return root / "_deleted_mft"


def _names(index: Path) -> list[tuple[str, str]]:
    return [(name, content_state(path)) for name, path in recycled_folder(index).files]


def test_a_folder_that_is_still_in_the_bin(tmp_path: Path) -> None:
    assert _names(_live(tmp_path)) == [("2024/cost.xlsx", ""), ("plan.docx", "")]


def test_a_folder_that_was_emptied_from_the_bin(tmp_path: Path) -> None:
    folder = f"$Recycle.Bin/{USER}/$RAAAAAA"
    swept = _swept(tmp_path, [
        logged("10-$IAAAAAA"), logged("12-plan.docx", folder=folder, content="reused"), logged("13-cost.xlsx", folder=f"{folder}/2024"),
        logged("14-theirs.txt", folder=f"$Recycle.Bin/{OTHER_USER}/$RAAAAAA"), logged("15-other.txt", folder=f"$Recycle.Bin/{USER}/$RBBBBBB"),
    ])

    assert _names(swept / "10-$IAAAAAA") == [("2024/cost.xlsx", "resident"), ("plan.docx", "reused")]


def test_a_record_outside_a_user_folder_of_the_bin(tmp_path: Path) -> None:
    swept = _swept(tmp_path, [logged("12-a.txt", folder="$RECYCLE.BIN/$RAAAAAA"), logged("13-b.txt", folder="$RECYCLE.BIN/$RAAAAAA/s")])
    index = swept.parent / "$RECYCLE.BIN" / "$IAAAAAA"
    index.parent.mkdir()
    index.write_bytes(index_file("E:\\plans", 0))

    assert _names(index) == [("a.txt", "resident"), ("s/b.txt", "resident")]
    assert recycled_folder(index).recovered


def test_deleted_copies_beside_a_live_file_are_one_folder(tmp_path: Path) -> None:
    """Sleuth Kit writes deleted files to their old place; alone they are what was recovered, not a folder in the bin."""
    index = _live(tmp_path / "fs")
    inside = f"$Recycle.Bin/{USER}/$RAAAAAA"
    rows = [{**logged(f"{at}-x", content="reused"), "output_path": f"{inside}/{name}", "source_path": f"{inside}/{name}"} for at, name in ((12, "plan.docx"), (13, "2024/cost.xlsx"))]
    write_deleted_log(tmp_path, "mft", rows[:1])
    assert _names(index) == [("2024/cost.xlsx", ""), ("plan.docx", "reused")]
    assert not recycled_folder(index).recovered


def test_a_copy_that_was_cut_is_named(tmp_path: Path) -> None:
    index = _live(tmp_path / "fs")
    failure = {"relative_path": f"$Recycle.Bin/{USER}/$RAAAAAA/plan.docx", "reason": "write-failed", "copy_state": "partial", "listing_size": 12, "extracted_size": 4}
    with patch("rapidtriage.core.recycled_folder.load_incomplete_copy_index", return_value={normalize_relative_key(failure["relative_path"]): failure}):
        assert dict(_names(index))["plan.docx"] == "incomplete-copy"


def test_a_cut_copy_below_a_folder_called_like_an_extraction_is_named(tmp_path: Path) -> None:
    index = _live(tmp_path / "fs")
    inside = index.with_name("$RAAAAAA") / "fs"
    inside.mkdir()
    (inside / "x.png").write_bytes(b"x")
    cut = {normalize_relative_key(f"$Recycle.Bin/{USER}/$RAAAAAA/fs/x.png"): {}}
    with patch("rapidtriage.core.recycled_folder.load_incomplete_copy_index", side_effect=lambda volume: cut if volume == tmp_path / "fs" else {}):
        assert dict(_names(index))["fs/x.png"] == "incomplete-copy"


def test_another_extraction_into_the_same_folder_is_read_again(tmp_path: Path) -> None:
    index = _live(tmp_path / "fs")
    inside = f"$Recycle.Bin/{USER}/$RAAAAAA"
    assert not recycled_folder(index).recovered

    write_deleted_log(tmp_path, "mft", [{**logged(f"{at}-x"), "output_path": f"{inside}/{name}", "source_path": f"{inside}/{name}"} for at, name in ((12, "plan.docx"), (13, "2024/cost.xlsx"))])
    assert recycled_folder(index).recovered


@pytest.mark.skipif(os.name != "nt", reason="junctions are of Windows")
def test_a_linked_folder_is_not_followed(tmp_path: Path) -> None:
    index = _live(tmp_path / "ev")
    linked = index.with_name("$ICCCCCC")
    linked.write_bytes(index_file("C:\\linked", 0))
    _winapi.CreateJunction(str(index.with_name("$RAAAAAA")), str(index.with_name("$RCCCCCC")))

    found = recycled_folder(linked)
    assert (found.files, found.skipped) == ((), 1)


def test_two_owners_of_one_name_are_not_mixed(tmp_path: Path) -> None:
    swept = _swept(tmp_path, [
        logged("10-$IAAAAAA", folder="(상위 폴더 12번 기록 없음)"),
        *(logged(f"{at}-a.txt", folder=f"$Recycle.Bin/{sid}/$RAAAAAA") for at, sid in ((12, USER), (13, OTHER_USER))),
    ])

    with pytest.raises(RecycledFolderUnclear):
        recycled_folder(swept / "10-$IAAAAAA")


@pytest.fixture
def run(tmp_path: Path) -> Iterator[tuple[TestClient, str, Path]]:
    root, output = tmp_path / "evidence", tmp_path / "run"
    index = _live(root)
    output.mkdir()
    summary = output / "rapidtriage-run-summary.json"
    summary.write_text(json.dumps({
        "profile_version": "rapidtriage-run-summary-v1", "mode": "fraud", "root": str(root), "output_dir": str(output),
        "source": {"type": "folder", "source_path": str(root), "analysis_root": str(root)}, "outputs": {"summary": str(summary)},
    }), encoding="utf-8")
    store = RunJobStore()
    with TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN}) as client:
        yield client, store.import_completed_run(output).run_id, index
    store._executor.shutdown()


def test_the_list_is_paged_and_each_file_opens(run: tuple[TestClient, str, Path]) -> None:
    client, run_id, index = run
    listed = client.get(f"/api/runs/{run_id}/source-recycled-folder", params={"path": str(index), "limit": 1, "offset": 1})

    assert listed.status_code == 200, listed.text
    page = listed.json()
    [file] = page["files"]
    assert (page["total"], page["recovered"], page["skipped"], file["name"], file["size"]) == (2, False, 0, "plan.docx", 4)
    opened = client.get(f"/api/runs/{run_id}/source-file", params={"path": file["path"]})
    assert opened.content == b"plan"


def test_a_record_outside_the_evidence_is_refused(run: tuple[TestClient, str, Path], tmp_path: Path) -> None:
    client, run_id, _index = run
    outside = _live(tmp_path / "elsewhere")

    refused = client.get(f"/api/runs/{run_id}/source-recycled-folder", params={"path": str(outside)})
    assert refused.status_code in (403, 404)
    assert "files" not in refused.json()
