"""'관련 있음 N건 보고서에 포함' as one server write, and the review map paged by row id."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HAS_FASTAPI = True
try:
    from fastapi.testclient import TestClient  # noqa: F401
except ModuleNotFoundError:  # pragma: no cover - optional dependency
    HAS_FASTAPI = False

if HAS_FASTAPI:
    from rapidtriage.core.audit import audit_path_for
    from rapidtriage.core.case import load_case_payload
    from rapidtriage.core.case_db import CaseDatabase
    from rapidtriage.core.case_json_store import (
        locked_case_json,
        pending_case_json_write_path,
    )
    from rapidtriage.core.jobs import RunJobStore
    from tests.test_rapidtriage_api import api_test_client

REPO = Path(__file__).resolve().parents[1]

# WHY: (artifact id, verdict, in the report): two 관련 있음 marks are left out, one is in, one is another verdict.
MARKS = [
    ("1", "relevant", True),
    ("2", "relevant", False),
    ("3", "relevant", False),
    ("4", "needs-review", False),
]


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for RapidTriage API tests")
class IncludeRelevantTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.client = api_test_client(RunJobStore())
        sample = self.client.post(
            "/api/sample-case/run", json={"output_dir": str(Path(self.temp.name) / "sample"), "read_only": True}
        )
        self.assertEqual(sample.status_code, 201, sample.text)
        self.run_id = sample.json()["run"]["run_id"]
        ensured = self.client.post(f"/api/runs/{self.run_id}/case-db/ensure", json={})
        self.assertEqual(ensured.status_code, 200, ensured.text)
        self.handle = {"database": ensured.json()["database"], "case_id": ensured.json()["case_id"]}
        for target_id, status, included in MARKS:
            self.mark(target_id, status=status, include_in_report=included, reviewer="kim")
        # WHY: a case.json bookmark with a 관련 있음 verdict left out of the report counts in the same checklist row.
        bookmark = self.client.post(
            f"/api/runs/{self.run_id}/bookmarks",
            json={"source": "files", "pointer": "/candidates/0", "review_status": "relevant", "note": "합성 북마크"},
        )
        self.assertEqual(bookmark.status_code, 200, bookmark.text)
        self.case_json = Path(bookmark.json()["case_path"])

    def tearDown(self) -> None:
        self.client.close()
        self.temp.cleanup()

    def mark(self, target_id: str, **fields: object) -> None:
        response = self.client.post(
            "/api/case-db/review-batch",
            json={**self.handle, "targets": [{"target_type": "artifact", "target_id": target_id}], **fields},
        )
        self.assertEqual(response.status_code, 200, response.text)

    def left_out(self) -> int:
        return self.client.get(f"/api/runs/{self.run_id}/report-summary").json()["relevant_left_out"]

    def versions(self) -> dict[str, tuple[int, bool]]:
        marks = self.client.get(f"/api/runs/{self.run_id}/review-map", params={"limit": 50000}).json()["marks"]
        return {mark["target_id"]: (mark["version"], mark["include_in_report"]) for mark in marks}

    def include(self, expected: int):
        return self.client.post(
            f"/api/runs/{self.run_id}/report-include-relevant", json={"expected_count": expected, "reviewer": "lee"}
        )

    def test_one_request_includes_every_left_out_mark_and_bookmark(self) -> None:
        self.assertEqual(self.left_out(), 3)
        before = self.versions()
        response = self.include(3)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(
            {key: response.json()[key] for key in ("updated_count", "marks", "bookmarks")},
            {"updated_count": 3, "marks": 2, "bookmarks": 1},
        )
        summary = self.client.get(f"/api/runs/{self.run_id}/report-summary").json()
        self.assertEqual((summary["relevant_left_out"], summary["included"]), (0, 4))
        after = self.versions()
        # WHY: each written verdict mark gets one history version like a console write; the others keep theirs.
        self.assertEqual(after["2"], (before["2"][0] + 1, True))
        self.assertEqual(after["3"], (before["3"][0] + 1, True))
        self.assertEqual(after["1"], before["1"])
        self.assertEqual(after["4"], before["4"])
        with sqlite3.connect(self.handle["database"]) as connection:
            status_by, actor, fields = connection.execute(
                "SELECT m.status_by, h.actor, h.changed_fields_json FROM review_mark m JOIN review_mark_history h "
                "ON h.case_id = m.case_id AND h.target_type = m.target_type AND h.target_id = m.target_id "
                "WHERE m.target_id = '2' ORDER BY h.version DESC LIMIT 1"
            ).fetchone()
        # WHY: the verdict and who set it stay; only report inclusion changed, written by this request's reviewer.
        self.assertEqual((status_by, actor), ("kim", "lee"))
        self.assertIn("include_in_report", json.loads(fields))
        bookmark = json.loads(self.case_json.read_text(encoding="utf-8"))["bookmarks"][0]
        self.assertEqual((bookmark["review"]["status"], bookmark["review"]["include_in_report"]), ("relevant", True))
        self.assertEqual(bookmark["review_history"][-1]["changed_fields"], ["review.include_in_report"])
        self.assertEqual(self.include(0).json()["updated_count"], 0)

    def test_a_count_other_than_the_one_shown_writes_nothing(self) -> None:
        before = self.versions()
        response = self.include(2)
        self.assertEqual(response.status_code, 409, response.text)
        self.assertEqual(
            {key: response.json()["detail"][key] for key in ("code", "expected", "current")},
            {"code": "relevant-count-changed", "expected": 2, "current": 3},
        )
        self.assertEqual((self.left_out(), self.versions()), (3, before))

    def test_a_failed_case_json_save_rolls_the_marks_back(self) -> None:
        before = self.versions()
        with mock.patch(
            "rapidtriage.api.app.routes_case_db.save_case_json_pending_commit", side_effect=OSError(28, "No space")
        ):
            response = self.include(3)
        self.assertEqual(response.status_code, 503, response.text)
        self.assertIn("아무것도 바꾸지 않았습니다", response.json()["detail"])
        self.assertEqual((self.left_out(), self.versions()), (3, before))

    def bookmark_included(self) -> bool:
        return bool(json.loads(self.case_json.read_text(encoding="utf-8"))["bookmarks"][0]["review"]["include_in_report"])

    def fail_after_case_json_saved(self, failure: BaseException, *, commit: bool = False):
        """Patch the bulk include so case.json and its audit receipt are saved, then the DB step fails.

        ``commit=False``: the DB transaction raises after the files were written (it rolls back).
        ``commit=True``: the DB transaction commits, then the call raises.
        """
        real = CaseDatabase.include_relevant_in_report

        def include(database, case_id, **kwargs):
            save = kwargs["before_commit"]

            def save_then_fail() -> None:
                save()
                if not commit:
                    raise failure

            kwargs["before_commit"] = save_then_fail
            real(database, case_id, **kwargs)
            raise failure

        return mock.patch.object(CaseDatabase, "include_relevant_in_report", include)

    def test_a_db_commit_that_fails_after_case_json_was_saved_puts_case_json_and_its_audit_back(self) -> None:
        before = self.versions()
        case_before = self.case_json.read_bytes()
        audit = audit_path_for(self.case_json)
        audit_before = audit.read_bytes()
        with self.fail_after_case_json_saved(sqlite3.OperationalError("disk I/O error")):
            response = self.include(3)
        # WHY: "nothing changed" is now true: the DB rolled back and case.json and its receipt were restored.
        self.assertEqual(response.status_code, 503, response.text)
        self.assertIn("아무것도 바꾸지 않았습니다", response.json()["detail"])
        # WHY: the examiner reads Korean and a crash report id; the raw SQLite text stays in that local crash report.
        self.assertRegex(response.json()["detail"], r"\(오류 기록 crash-[0-9TZ]+-[0-9a-f]{8}\)$")
        self.assertNotIn("disk I/O error", response.json()["detail"])
        self.assertEqual(self.case_json.read_bytes(), case_before)
        self.assertEqual(audit.read_bytes(), audit_before)
        self.assertFalse(pending_case_json_write_path(self.case_json).exists())
        self.assertEqual((self.left_out(), self.versions()), (3, before))

    def test_a_case_json_that_cannot_be_put_back_at_once_reads_as_committed_and_is_settled_by_the_next_write(self) -> None:
        before = self.versions()
        with (
            self.fail_after_case_json_saved(sqlite3.OperationalError("disk I/O error")),
            mock.patch("rapidtriage.core.case_json_store._restore", side_effect=OSError(28, "No space")),
        ):
            response = self.include(3)
        self.assertEqual(response.status_code, 503, response.text)
        detail = response.json()["detail"]
        self.assertEqual(detail["code"], "case-json-recovery-pending")
        self.assertRegex(detail["action_id"], r"^[0-9a-f]{32}$")
        self.assertNotIn("No space", detail["message"])
        # WHY: until then case.json on disk still says "included" while the SQLite DB does not; the pending record says so.
        pending = pending_case_json_write_path(self.case_json)
        self.assertTrue(pending.exists())
        self.assertTrue(self.bookmark_included())
        # WHY: a read answers what the SQLite DB committed, and writes nothing.
        self.assertEqual((self.left_out(), self.versions()), (3, before))
        self.assertFalse(load_case_payload(self.case_json)["bookmarks"][0]["review"]["include_in_report"])
        self.assertTrue(pending.exists())
        # WHY: the next write to case.json settles the pending verdict record first.
        written = self.client.post(
            f"/api/runs/{self.run_id}/bookmarks",
            json={"source": "files", "pointer": "/candidates/0", "note": "다음 쓰기"},
        )
        self.assertEqual(written.status_code, 200, written.text)
        self.assertFalse(pending.exists())
        self.assertFalse(self.bookmark_included())
        self.assertEqual(self.left_out(), 3)

    def test_a_write_that_committed_before_failing_says_so_and_keeps_its_undo(self) -> None:
        with self.fail_after_case_json_saved(RuntimeError("late failure"), commit=True):
            response = self.include(3)
        self.assertEqual(response.status_code, 500, response.text)
        detail = response.json()["detail"]
        self.assertEqual(detail["code"], "bulk-write-committed")
        # WHY: the write stands (SQLite DB and case.json agree), and the answer names it so it can still be undone.
        self.assertEqual(self.left_out(), 0)
        self.assertTrue(self.bookmark_included())
        last = self.client.get(f"/api/runs/{self.run_id}/report-include-relevant/last").json()["action"]
        self.assertEqual((last["action_id"], last["count"]), (detail["action_id"], 3))

    def test_the_last_undoable_include_is_named_by_the_server_until_undone_or_changed(self) -> None:
        url = f"/api/runs/{self.run_id}/report-include-relevant/last"
        self.assertIsNone(self.client.get(url).json()["action"])
        first = self.include(3).json()
        # WHY: a reload is a new page with no memory of the write; the server's SQLite log still names it.
        last = self.client.get(url).json()["action"]
        self.assertEqual(
            {key: last[key] for key in ("action_id", "count", "marks", "bookmarks")},
            {"action_id": first["action_id"], "count": 3, "marks": 2, "bookmarks": 1},
        )
        undo = f"/api/runs/{self.run_id}/report-include-relevant/undo"
        self.assertEqual(self.client.post(undo, json={"action_id": last["action_id"]}).status_code, 200)
        self.assertIsNone(self.client.get(url).json()["action"])
        self.include(3)
        self.mark("2", note="그 뒤 메모", reviewer="park")
        # WHY: once an item's verdict changed, the undo would be refused, so none is offered.
        self.assertIsNone(self.client.get(url).json()["action"])

    def test_an_unreadable_case_json_is_503_and_writes_nothing(self) -> None:
        before = self.versions()
        with mock.patch("rapidtriage.api.app.routes_case_db.load_case_payload_or_empty", side_effect=PermissionError(13, "denied")):
            response = self.include(3)
        self.assertEqual(response.status_code, 503, response.text)
        self.assertIn("case.json을 읽지 못해", response.json()["detail"])
        self.assertEqual((self.left_out(), self.versions()), (3, before))

    def test_one_click_undo_takes_back_exactly_that_write_once(self) -> None:
        before = self.versions()
        included = self.include(3).json()
        self.assertRegex(included["action_id"], r"^[0-9a-f]{32}$")
        undo = f"/api/runs/{self.run_id}/report-include-relevant/undo"
        response = self.client.post(undo, json={"action_id": included["action_id"], "reviewer": "lee"})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual((response.json()["marks"], response.json()["bookmarks"]), (2, 1))
        self.assertEqual(self.left_out(), 3)
        after = self.versions()
        # WHY: the undo is a new write (history kept, verdict untouched); the mark included before the
        # bulk write stays in.
        self.assertEqual(after["2"], (before["2"][0] + 2, False))
        self.assertEqual(after["1"], before["1"])
        bookmark = json.loads(self.case_json.read_text(encoding="utf-8"))["bookmarks"][0]
        self.assertFalse(bookmark["review"]["include_in_report"])
        self.assertEqual(bookmark["review_history"][-1]["undo_of_bulk_action"], included["action_id"])
        # WHY: a second undo of the same write finds every item changed since and writes nothing, so no
        # verdict or report flag moves.
        again = self.client.post(undo, json={"action_id": included["action_id"]})
        self.assertEqual((again.status_code, again.json()["detail"]["code"]), (409, "bulk-action-changed"))
        self.assertEqual(self.versions(), after)
        unknown = self.client.post(undo, json={"action_id": "0" * 32})
        self.assertEqual(unknown.status_code, 404, unknown.text)

    def test_an_undo_after_another_write_to_one_item_writes_nothing(self) -> None:
        included = self.include(3).json()
        self.mark("2", note="그 뒤 메모", reviewer="park")
        changed = self.versions()
        response = self.client.post(
            f"/api/runs/{self.run_id}/report-include-relevant/undo", json={"action_id": included["action_id"]}
        )
        self.assertEqual((response.status_code, response.json()["detail"]["changed"]), (409, 1))
        self.assertEqual((self.left_out(), self.versions()), (0, changed))

    def test_history_versions_keep_only_the_review_fields(self) -> None:
        self.include(3)
        with sqlite3.connect(self.handle["database"]) as connection:
            previous, current = connection.execute(
                "SELECT previous_json, current_json FROM review_mark_history WHERE target_id = '2' "
                "ORDER BY version DESC LIMIT 1"
            ).fetchone()
        # WHY: no derived QC contracts (~16 KB each) in every version; undo and the history view read only
        # these verdict fields.
        self.assertNotIn("review_reporting_qc_contract", json.loads(previous))
        self.assertEqual((json.loads(previous)["include_in_report"], json.loads(current)["include_in_report"]), (False, True))

    def test_an_unreadable_review_map_is_503_with_a_crash_id_not_an_empty_200(self) -> None:
        failure = sqlite3.DatabaseError("database disk image is malformed")
        with mock.patch("rapidtriage.api.app.routes_case_db.review_map_entries", side_effect=failure):
            response = self.client.get(f"/api/runs/{self.run_id}/review-map", params={"limit": 100, "after": 0})
        # WHY: a 200 with no verdict marks and an "error" field read as "nothing reviewed yet" to any client not checking it.
        self.assertEqual(response.status_code, 503, response.text)
        self.assertRegex(response.json()["detail"], r"^판정 목록을 읽지 못했습니다\. \(오류 기록 crash-[0-9TZ]+-[0-9a-f]{8}\)$")
        self.assertNotIn("malformed", response.text)

    def test_review_map_pages_list_every_mark_once_without_a_total_cap(self) -> None:
        # WHY: a cleared verdict mark is hidden; it must come back in a page's hidden half, not be lost.
        self.mark("5", status="relevant")
        self.mark("5", status="unreviewed")
        url = f"/api/runs/{self.run_id}/review-map"

        def paged(write_between: bool) -> tuple[list[dict[str, object]], list[dict[str, object]], int]:
            marks: list[dict[str, object]] = []
            hidden: list[dict[str, object]] = []
            after: int | None = 0
            pages = 0
            while after is not None:
                page = self.client.get(url, params={"limit": 2, "after": after}).json()
                self.assertFalse(page["truncated"] or page["hidden_truncated"])
                if write_between and pages == 0:
                    # WHY: rewriting a verdict between two page requests must not move its row identity across the cut.
                    self.mark("4", status="excluded")
                marks += page["marks"]
                hidden += page["hidden"]
                after = page["next_after"]
                pages += 1
            return marks, hidden, pages

        marks, hidden, pages = paged(write_between=True)
        self.assertEqual(pages, 3)
        self.assertEqual(sorted(mark["target_id"] for mark in marks), ["1", "2", "3", "4"])
        self.assertEqual([entry["target_id"] for entry in hidden], ["5"])
        whole = self.client.get(url, params={"limit": 50000}).json()
        marks, hidden, _ = paged(write_between=False)
        # WHY: (updated_at, row_id) newest first merges the pages into the unpaged board order of verdict rows.
        merged = sorted(marks, key=lambda mark: (str(mark["updated_at"]), int(mark["row_id"])), reverse=True)
        self.assertEqual([m["target_id"] for m in merged], [m["target_id"] for m in whole["marks"]])
        self.assertEqual([entry["target_id"] for entry in whole["hidden"]], ["5"])
        self.assertNotIn("row_id", whole["marks"][0])


# WHY: the server process dies (no cleanup code runs) between saving case.json and committing the SQLite case DB,
# or after the commit but before the pending record is removed.
_CRASH = r"""
import json, os, sys
from pathlib import Path
from unittest import mock
from rapidtriage.api.app import routes_case_db
from rapidtriage.core.audit import audit_path_for
from rapidtriage.core.jobs import RunJobStore
from tests.test_rapidtriage_api import api_test_client
out, when = Path(sys.argv[1]), sys.argv[2]
client = api_test_client(RunJobStore())
run_id = client.post("/api/sample-case/run", json={"output_dir": str(out), "read_only": True}).json()["run"]["run_id"]
ensured = client.post(f"/api/runs/{run_id}/case-db/ensure", json={}).json()
handle = {"database": ensured["database"], "case_id": ensured["case_id"]}
for target_id in ("2", "3"):
    client.post(
        "/api/case-db/review-batch",
        json={**handle, "targets": [{"target_type": "artifact", "target_id": target_id}], "status": "relevant"},
    )
bookmark = client.post(
    f"/api/runs/{run_id}/bookmarks", json={"source": "files", "pointer": "/candidates/0", "review_status": "relevant"}
).json()
case_path = Path(bookmark["case_path"])
print(json.dumps({
    "database": handle["database"],
    "case_path": str(case_path),
    "case": case_path.read_text(encoding="utf-8"),
    "audit": audit_path_for(case_path).read_text(encoding="utf-8"),
}), flush=True)
if when == "before-commit":
    real = routes_case_db.write_audit_record

    def audit_then_die(*args, **kwargs):
        real(*args, **kwargs)
        os._exit(9)

    patcher = mock.patch.object(routes_case_db, "write_audit_record", audit_then_die)
else:
    patcher = mock.patch.object(routes_case_db, "end_case_json_write", lambda *args, **kwargs: os._exit(9))
with patcher:
    client.post(f"/api/runs/{run_id}/report-include-relevant", json={"expected_count": 3})
os._exit(0)
"""


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for RapidTriage API tests")
class CrashBetweenCaseJsonAndDbTests(unittest.TestCase):
    def crash(self, when: str) -> dict[str, str]:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        process = subprocess.run(
            [sys.executable, "-c", _CRASH, str(Path(temp.name) / "sample"), when],
            cwd=REPO,
            env={**os.environ, "PYTHONPATH": str(REPO)},
            capture_output=True,
            text=True,
            timeout=600,
        )
        self.assertEqual(process.returncode, 9, process.stderr[-2000:])
        return json.loads(process.stdout.splitlines()[0])

    @staticmethod
    def included_marks(database: str) -> int:
        with sqlite3.connect(database) as connection:
            return connection.execute(
                "SELECT COUNT(*) FROM review_mark WHERE target_id IN ('2', '3') AND include_in_report = 1"
            ).fetchone()[0]

    @staticmethod
    def bookmark_included(case_path: Path) -> bool:
        return bool(json.loads(case_path.read_text(encoding="utf-8"))["bookmarks"][0]["review"]["include_in_report"])

    def test_a_crash_after_saving_case_json_but_before_the_db_commit_is_rolled_back_on_restart(self) -> None:
        state = self.crash("before-commit")
        case_path = Path(state["case_path"])
        # WHY: what the dead process left: case.json says "included", the SQLite DB never committed.
        self.assertTrue(pending_case_json_write_path(case_path).exists())
        self.assertTrue(self.bookmark_included(case_path))
        self.assertEqual(self.included_marks(state["database"]), 0)
        # WHY: the next process to read case.json gets what the SQLite DB holds, without writing anything.
        self.assertFalse(load_case_payload(case_path)["bookmarks"][0]["review"]["include_in_report"])
        self.assertTrue(self.bookmark_included(case_path))
        # WHY: the next writer settles it first: case.json and its receipt are back to what the SQLite DB holds.
        with locked_case_json(case_path):
            pass
        self.assertEqual(case_path.read_text(encoding="utf-8"), state["case"])
        self.assertEqual(audit_path_for(case_path).read_text(encoding="utf-8"), state["audit"])
        self.assertFalse(pending_case_json_write_path(case_path).exists())

    def test_a_crash_after_the_db_commit_keeps_the_write_on_restart(self) -> None:
        state = self.crash("after-commit")
        case_path = Path(state["case_path"])
        self.assertTrue(pending_case_json_write_path(case_path).exists())
        self.assertEqual(self.included_marks(state["database"]), 2)
        self.assertTrue(load_case_payload(case_path)["bookmarks"][0]["review"]["include_in_report"])
        with locked_case_json(case_path):
            pass
        self.assertTrue(self.bookmark_included(case_path))
        self.assertFalse(pending_case_json_write_path(case_path).exists())


if __name__ == "__main__":
    unittest.main()
