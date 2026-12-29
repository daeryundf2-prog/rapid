"""What the console shows a first user: FAT times unmoved, one refused picture, a word at the end of a long document."""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from rapidtriage.api.app import create_app
from rapidtriage.api.app.image.gallery import build_image_gallery_page
from rapidtriage.core.case_db.helpers import normalize_path_for_db
from rapidtriage.core.case_db.run_locator import canonical_run_case
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.report_number_check import check_report_numbers
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.search_index.build import build_search_index
from rapidtriage.core.search_index.engine import Budget, QueryRequest, run_query
from rapidtriage.core.search_index.schema import INDEX_FILE_NAME
from rapidtriage.core.search_index.staleness import read_index_meta
from tests.test_console_api_review import TOKEN, ReviewRun


@pytest.mark.parametrize(
    ("recorded", "zone"), [("2026-12-02T15:31:10", "local-unknown"), ("2026-12-02T06:31:10+00:00", None)], ids=["FAT", "NTFS"]
)
def test_the_metadata_of_a_copy_says_when_its_times_have_no_zone(recorded: str, zone: str | None, tmp_path: Path) -> None:
    run = ReviewRun(tmp_path.resolve(), timeline=b"{}", files=b"{}")
    stage = run.dir / "_e01"
    copy = stage / "photo1.jpg"
    copy.parent.mkdir()
    copy.write_bytes(b"jpg")
    summary_path = run.dir / "rapidtriage-run-summary.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    summary["source"]["stage_dir"] = str(stage)
    summary_path.write_text(json.dumps(summary), encoding="utf-8")
    store = RunJobStore()
    run_id = store.import_completed_run(run.dir).run_id
    database, case_id = canonical_run_case(store.get(run_id).summary, run_id)
    database.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute("CREATE TABLE IF NOT EXISTS file_record (id INTEGER PRIMARY KEY, case_id, normalized_path, created_at, modified_at)")
        connection.execute(
            "INSERT INTO file_record (case_id, normalized_path, created_at, modified_at) VALUES (?, ?, ?, ?)",
            (case_id, normalize_path_for_db(str(copy)), recorded, recorded),
        )
    client = TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN})
    answer = client.get(f"/api/runs/{run_id}/source-metadata", params={"path": str(copy)}).json()
    assert answer["modified_at"] == recorded
    assert answer.get("fs_timezone") == zone


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="needs a file system permission this user cannot pass")
def test_one_refused_picture_does_not_close_the_gallery(tmp_path: Path) -> None:
    for name in ("a.png", "b.png"):
        Image.new("RGB", (8, 8)).save(tmp_path / name)
    (tmp_path / "b.png").chmod(0)
    try:
        page = build_image_gallery_page(run_id="r", anchor_path=tmp_path / "a.png", offset=0, limit=10, similarity_bucket=None)
    finally:
        (tmp_path / "b.png").chmod(0o600)
    assert {item["name"]: item["decoded"] for item in page["items"]} == {"a.png": True, "b.png": False}


def test_the_console_search_reads_a_long_document_to_its_end(tmp_path: Path) -> None:
    evidence, output = tmp_path / "evidence", tmp_path / "out"
    evidence.mkdir()
    lines = [f"[김민수] [오전 9:{number % 60:02d}] 평범한 말 {number}" for number in range(6000)]
    lines[5000] = "[박지훈] [오전 9:01] 비밀접선 Q7731"
    (evidence / "chat.txt").write_text("\n".join(lines), encoding="utf-8")
    assert len("\n".join(lines[:5000])) > 65_536
    summary = run_triage_mode(evidence, mode="fraud", output_dir=output)
    build_search_index(output, summary)
    index = output / INDEX_FILE_NAME
    meta, problem = read_index_meta(index)
    assert meta is not None, problem
    for query in ("비밀접선", r"re:/Q\d{4}/", "비밀"):
        result = run_query(index, meta, QueryRequest(q=query), budget=Budget(20))
        assert [row["title"] for row in result["rows"]] == ["chat.txt"], query
        assert result["truncated"] is False
        assert not any("잘린" in note or "확인하지 못했습니다" in note for note in result["query"]["parsed"]["warnings"])


@pytest.mark.parametrize("label", ["표시한 항목 수(북마크·판정·보고서 포함)", "북마크한 항목 수", "검토 항목 수"])
def test_the_count_of_marked_rows_is_checked_under_its_old_and_new_name(label: str) -> None:
    records = {"case": {"summary": {"bookmark_count": 19}}}
    assert check_report_numbers(f"| {label} | 19건 |\n", records)["verdict"] == "passed"
    assert check_report_numbers(f"| {label} | 9건 |\n", records)["verdict"] == "failed"
