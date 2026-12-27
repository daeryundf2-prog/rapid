"""The console's lists and the 특이사항 rules use the file times of the evidence, never the time of the working copy."""

from __future__ import annotations

import os
import sqlite3
import time
import zipfile
from contextlib import closing
from pathlib import Path

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.core.case_db.helpers import normalize_path_for_db
from rapidtriage.core.case_db.run_locator import canonical_run_case
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.triage_rules.stage import limit_messages
from tests.test_audit_rule_conclusions import run_rows
from tests.test_console_api_review import TOKEN
from tests.triage_cases.archives import archive
from tests.triage_cases.media import camera

COPIED = "2026-12-01T00:00:00+00:00"
KEY = "details.source_file_mtime"


def test_a_list_shows_and_sorts_by_the_time_of_the_evidence_and_marks_the_rest(tmp_path: Path) -> None:
    evidence, output = tmp_path.resolve() / "evidence", tmp_path / "out"
    evidence.mkdir()
    # The copies were written in the order a, b, c, d; the evidence says b is newer than a, keeps no zone for c and nothing for d.
    for number, name in enumerate("abcd"):
        with zipfile.ZipFile(evidence / f"{name}.zip", "w") as handle:
            handle.writestr("note.txt", name)
        os.utime(evidence / f"{name}.zip", (1_700_000_000 + number, 1_700_000_000 + number))
    run_triage_mode(evidence, mode="fraud", output_dir=output)
    store = RunJobStore()
    run_id = store.import_completed_run(output).run_id
    database, case_id = canonical_run_case(store.get(run_id).summary, run_id)
    recorded = {"a.zip": "2021-05-01T00:00:00+00:00", "b.zip": "2022-05-01T00:00:00+00:00", "c.zip": "2020-05-01T09:00:00"}
    client = TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN})

    def rows(**params: object) -> list[dict]:
        for _ in range(100):
            answer = client.get(
                f"/api/runs/{run_id}/artifacts",
                params={"kind": "generic-documents", "artifact_type": "archive-file-inventory", "limit": 50, "view": "list", **params},
            ).json()
            page = answer["artifacts"]["generic-documents"]
            if page.get("sort", {}).get("status") != "building":
                return page["artifacts"]
            time.sleep(0.05)
        raise AssertionError("the sort never finished")

    def names(found: list[dict]) -> list[str]:
        return [Path(row["path"]).name for row in found]

    assert names(rows(sort=KEY, order="asc")) == ["a.zip", "b.zip", "c.zip", "d.zip"]
    with closing(sqlite3.connect(database)) as connection, connection:
        for name, modified in recorded.items():
            changed = connection.execute(
                "UPDATE file_record SET id = id + 1000, modified_at = ? WHERE case_id = ? AND normalized_path = ?",
                (modified, case_id, normalize_path_for_db(str(evidence / name))),
            )
            assert changed.rowcount == 1
    shown = {Path(row["path"]).name: row["details"] for row in rows()}
    for name, modified in recorded.items():
        assert shown[name]["source_file_mtime"] == modified
        assert shown[name]["source_file_mtime_origin"] == "evidence"
        assert shown[name]["source_file_copy_mtime"].startswith("2023-11-14")
    assert shown["c.zip"]["source_file_mtime_timezone"] == "local-unknown"
    assert "source_file_mtime_timezone" not in shown["a.zip"]
    assert "source_file_mtime_origin" not in shown["d.zip"]
    assert names(rows(sort=KEY, order="asc")) == ["c.zip", "a.zip", "b.zip", "d.zip"]
    assert names(rows(sort=KEY, order="desc")) == ["d.zip", "b.zip", "a.zip", "c.zip"]


def test_rules_that_compare_file_times_say_what_they_could_not_compare() -> None:
    old = {"name": "a.txt", "last_modified": "2030-03-10T12:00:00"}
    document = {
        "artifact_type": "document-metadata", "path": r"C:\Users\u\a.docx",
        "details": {"source_file_mtime": COPIED, "document_metadata": {"modified_at": "2020-01-01T00:00:00Z"}, "modified_at": "2020-01-01T00:00:00Z"},
    }
    kinds = {
        "generic-documents": [archive("copy.zip", mtime=COPIED, sample_entries=[old])["row"], document],
        "media-image": [camera(source_file_mtime=COPIED)["row"]],
    }
    flags, summary = run_rows(kinds)
    compared = {"archives.entry_time_later_than_container", "media.exif_vs_fs_time", "media.exif_future_or_pre_device"}
    assert not compared & set(flags)
    for rule in compared:
        assert summary["rule_limits"][rule] == {"without_evidence_file_time": 1}
    assert "documents.modified_vs_fs" not in flags
    assert any("증거에 기록된 파일 수정 시각이 없어" in message for message in limit_messages(summary))
