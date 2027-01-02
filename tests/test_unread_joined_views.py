"""설치 프로그램 and 사용자 행위 join several outputs: one that cannot be read is named, never counted as 0 rows."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.core.jobs import RunJobStore
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

TOKEN = "joined-views-test-token-012345678"
KIND = "windows-registry"
ROWS = [
    {"artifact_type": "registry-user-activity", "details": {
        "user_activity_category": "recent-document", "activity_value": "장부.xlsx", "timestamp": "2024-01-01T00:00:00+00:00",
    }},
    {"artifact_type": "windows-installed-program", "details": {"display_name": "Synthetic Tool", "publisher": "Example"}},
    {"artifact_type": "windows-installed-program", "details": {"display_name": "Synthetic Viewer", "publisher": "Example"}},
]


class JoinedViewTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        run_dir = base / "run"
        run_dir.mkdir()
        self.output, self.records = run_dir / "registry.json", run_dir / "registry.jsonl"
        self.write()
        summary = run_dir / "rapidtriage-run-summary.json"
        summary.write_text(json.dumps({
            "mode": "fraud", "root": str(base), "output_dir": str(run_dir),
            "outputs": {f"artifacts_{KIND}": str(self.output), "summary": str(summary)},
        }), encoding="utf-8")
        store = RunJobStore()
        self.url = f"/api/runs/{store.import_completed_run(run_dir).run_id}"
        app = create_app(store, auth_token=TOKEN, cases_db_path=base / "ws" / "cases.db")
        self.client = TestClient(app, headers={"X-RapidTriage-Token": TOKEN})

    def write(self) -> None:
        self.records.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in ROWS), encoding="utf-8")
        self.output.write_text(json.dumps({
            "kind": KIND, "record_count": len(ROWS), "records_file": self.records.name, "artifacts": [],
        }), encoding="utf-8")

    def get(self, path: str) -> dict:
        answer = self.client.get(f"{self.url}{path}")
        self.assertEqual(answer.status_code, 200, answer.text)
        return answer.json()

    def check(self, programs: int, activities: int, reason: str | None) -> None:
        for path, total in (("/installed-programs", programs), ("/installed-programs/rows", programs), ("/user-activity/rows", activities)):
            answer = self.get(path)
            self.assertEqual(answer["total"], total, path)
            self.assertEqual([(item["kind"], reason in item["reason"]) for item in answer["unreadable_outputs"]] if reason
                             else answer["unreadable_outputs"], [(KIND, True)] if reason else [], path)
        self.assertEqual(bool(self.get("/user-activity")["unreadable_outputs"]), reason is not None)
        nodes = {node["id"]: node for node in self.get("/tree")["nodes"]}
        for name, total in (("installed-programs", programs), ("user-activity", activities)):
            if reason is None:
                self.assertEqual((nodes[name]["count"], nodes[name].get("reason")), (total, None))
            else:
                # WHY: a count of 0 says there is no such evidence; an unread output leaves the count open.
                self.assertEqual(nodes[name].get("count"), total or None)
                self.assertIn(reason, nodes[name]["reason"])
        counts = [child.get("count") for child in nodes["user-activity"]["children"]]
        self.assertEqual(0 in counts, reason is None)

    def test_each_way_to_lose_rows_is_named_and_a_restored_output_counts_again(self) -> None:
        self.check(2, 1, None)
        lines = self.records.read_bytes().splitlines(keepends=True)
        for name, damage, programs, activities, reason in (
            ("output cut off", lambda: self.output.write_bytes(self.output.read_bytes()[:40]), 0, 0, "내용이 잘렸거나 깨졌습니다"),
            ("output missing", self.output.unlink, 0, 0, "파일이 없습니다"),
            ("last row cut", lambda: self.records.write_bytes(b"".join(lines)[:-9]), 1, 1, "3행 중 1행을 읽지 못했습니다"),
            ("middle row damaged", lambda: self.records.write_bytes(lines[0] + b"{broken\n" + lines[2]), 1, 1, "3행 중 1행"),
        ):
            with self.subTest(name):
                damage()
                # WHY: the output's own stamp is what the cache looks at, so it changes here as evidence written anew would.
                if self.output.exists():
                    self.output.write_bytes(self.output.read_bytes() + b" ")
                self.check(programs, activities, reason)
                self.write()
                self.check(2, 1, None)

    def test_cached_views_notice_when_only_the_rows_file_changes(self) -> None:
        self.check(2, 1, None)
        self.assertEqual(self.get("/pc-info")["unreadable_outputs"], [])
        whole = self.records.read_bytes()
        stamp = self.records.stat().st_mtime_ns
        replacement = self.records.with_suffix(".new")
        replacement.write_bytes(whole.replace(b"Synthetic", b"Different"))
        os.utime(replacement, ns=(stamp, stamp))
        replacement.replace(self.records)
        self.assertIn("Different", str(self.get("/installed-programs/rows")["rows"]))
        self.records.unlink()
        self.check(0, 0, "행 파일이 없습니다")
        self.assertEqual([item["kind"] for item in self.get("/pc-info")["unreadable_outputs"]], [KIND])
        self.records.write_bytes(whole)
        self.check(2, 1, None)
        self.assertEqual(self.get("/pc-info")["unreadable_outputs"], [])

    def test_a_rows_file_that_comes_back_is_read_again(self) -> None:
        whole = self.records.read_bytes()
        self.records.unlink()
        self.check(0, 0, "행 파일이 없습니다")
        self.records.write_bytes(whole)
        self.check(2, 1, None)

    def test_large_inline_rows_need_no_header_pass_but_escaped_rows_keys_still_count(self) -> None:
        from rapidtriage.api.app import unread_outputs

        padding = "x" * unread_outputs.PARSED_MAX_BYTES
        self.output.write_text(json.dumps({"artifacts": [*ROWS, {"text": padding}]}, ensure_ascii=False), encoding="utf-8")
        with patch.object(unread_outputs, "open_json", side_effect=AssertionError("extra JSON pass")):
            self.assertEqual(self.get("/installed-programs")["total"], 2)
        header = json.dumps({"artifacts": [{"text": padding}], "records_file": self.records.name, "record_count": len(ROWS)})
        self.output.write_text(header.replace("records_file", r"reco\u0072ds_file"), encoding="utf-8")
        self.assertEqual(self.get("/installed-programs")["total"], 2)
        self.records.unlink()
        self.assertEqual(self.get("/installed-programs")["unreadable_outputs"][0]["kind"], KIND)

    def test_large_inline_windows_paths_and_korean_text_do_not_require_another_json_pass(self) -> None:
        from rapidtriage.api.app import unread_outputs

        row = {"path": r"C:\users\문서", "text": "x" * unread_outputs.PARSED_MAX_BYTES}
        self.output.write_text(json.dumps({"artifacts": [*ROWS, row]}), encoding="utf-8")
        with patch.object(unread_outputs, "open_json", side_effect=AssertionError("extra JSON pass")):
            self.assertEqual(self.get("/installed-programs")["total"], 2)

    def test_the_registry_explorer_does_not_call_an_unread_output_empty(self) -> None:
        self.assertIn("없습니다", self.get("/registry-tree")["reason"])
        self.output.write_bytes(self.output.read_bytes()[:40])
        self.assertIn("확인할 수 없습니다: 내용이 잘렸거나", self.get("/registry-tree")["reason"])

    def test_a_kind_the_run_did_not_collect_is_no_problem(self) -> None:
        self.assertNotIn("windows-execution", [item["kind"] for item in self.get("/installed-programs")["unreadable_outputs"]])


if __name__ == "__main__":
    unittest.main()
