"""An output that was lost or cut off after the run is a named problem, never a kind with 0 rows."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.api.app.run_problems import build_run_problems
from rapidtriage.core.jobs import RunJobStore
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

TOKEN = "unread-outputs-test-token-012345"
# WHY: the 설치 프로그램 and 사용자 행위 nodes of the tree read this artifact kind too.
KIND = "windows-registry"


class UnreadRunOutputTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        self.run_dir = base / "run"
        self.run_dir.mkdir()
        self.output = self.run_dir / "registry.json"
        self.records = self.run_dir / "registry.jsonl"
        self.outside = base / "elsewhere.json"
        self.write_output(self.output)
        self.outside.write_bytes(self.output.read_bytes())
        self.summary_path = self.run_dir / "rapidtriage-run-summary.json"
        self.base = base

    def write_output(self, path: Path) -> None:
        row = {"artifact_type": "windows-registry-value", "path": "SOFTWARE", "details": {}}
        self.records.write_text(json.dumps(row) + "\n", encoding="utf-8")
        payload = {
            "kind": KIND, "record_count": 1, "records_file": self.records.name, "artifacts": [], "parser_errors": [],
            "summary": {"artifact_count": 1, "artifact_type_counts": {"windows-registry-value": 1}},
        }
        path.write_text(json.dumps(payload), encoding="utf-8")

    def answers(self, output: Path) -> tuple[dict, dict, list[str]]:
        """The kind's tree node, the problem groups by reason and the briefing lines."""
        self.summary_path.write_text(json.dumps({
            "mode": "fraud", "root": str(self.base), "output_dir": str(self.run_dir),
            "outputs": {f"artifacts_{KIND}": str(output), "summary": str(self.summary_path)},
            "steps": [{"name": f"artifacts-{KIND}", "status": "completed", "parser_error_count": 0}],
        }), encoding="utf-8")
        store = RunJobStore()
        run_id = store.import_completed_run(self.run_dir).run_id
        app = create_app(store, auth_token=TOKEN, cases_db_path=self.base / "ws" / "cases.db")
        client = TestClient(app, headers={"X-RapidTriage-Token": TOKEN})
        tree = client.get(f"/api/runs/{run_id}/tree")
        self.assertEqual(tree.status_code, 200, tree.text)
        (artifacts,) = [node for node in tree.json()["nodes"] if node["id"] == "artifacts"]
        self.questions = {question["id"]: question for question in tree.json()["questions"]}
        (kind,) = [node for group in artifacts["children"] for node in group["children"] if node["kind"] == KIND]
        problems = client.get(f"/api/runs/{run_id}/problems").json()
        briefing = client.get(f"/api/runs/{run_id}/briefing").json()
        return kind, {group["reason_id"]: group for group in problems["groups"]}, [line["text"] for line in briefing["lines"]]

    def test_a_readable_output_has_no_problem(self) -> None:
        kind, problems, briefing = self.answers(self.output)
        self.assertEqual((kind["count"], kind.get("disabled")), (1, None))
        self.assertEqual((self.questions["usb"]["count"], self.questions["usb"].get("remark")), (0, None))
        self.assertNotIn("output-unreadable", problems)
        self.assertNotIn("처리 오류 1건", briefing)

    def test_each_way_to_lose_an_output_is_named(self) -> None:
        whole = self.output.read_bytes()

        def cut_rows() -> None:
            self.records.write_bytes(self.records.read_bytes()[:-9])

        for name, damage, reason in (
            ("missing", self.output.unlink, "파일이 없습니다"),
            ("cut off", lambda: self.output.write_bytes(whole[:40]), "내용이 잘렸거나 깨졌습니다"),
            ("empty", lambda: self.output.write_bytes(b""), "내용이 잘렸거나 깨졌습니다"),
            ("rows missing", self.records.unlink, "행 파일이 없습니다"),
            ("rows cut off", cut_rows, "행 파일이 잘렸거나 깨졌습니다"),
        ):
            with self.subTest(name):
                self.write_output(self.output)
                damage()
                self.check(self.output, reason)
        with self.subTest("outside the run folder"):
            self.write_output(self.output)
            self.check(self.outside, "처리 작업 결과 폴더 밖을 가리킵니다")

    def test_errors_of_an_unreadable_output_stay_counted(self) -> None:
        self.output.unlink()
        self.summary_path.write_text(json.dumps({
            "mode": "fraud", "root": str(self.base), "output_dir": str(self.run_dir), "outputs": {f"artifacts_{KIND}": str(self.output)},
            "steps": [{"name": f"artifacts-{KIND}", "status": "failed_isolated", "parser_error_count": 3}],
        }), encoding="utf-8")
        store = RunJobStore()
        problems = build_run_problems(store, store.import_completed_run(self.run_dir).run_id)
        counts = {group["reason_id"]: group["count"] for group in problems["groups"]}
        self.assertEqual((counts["output-unreadable"], counts["parser-error"]), (1, 3))

    def test_a_moved_run_still_names_app_data_without_a_parser(self) -> None:
        # WHY: the evidence root of an image run is its extraction folder, which the summary records at the old place.
        extracted = Path("_e01") / "fs"
        store_file = self.run_dir / extracted / "Users/kim/AppData/Roaming/SomeApp/data.sqlite"
        store_file.parent.mkdir(parents=True)
        store_file.write_bytes(b"x")
        old = self.base / "old-place"
        self.summary_path.write_text(json.dumps({
            "mode": "fraud", "root": str(old / extracted), "output_dir": str(old), "outputs": {}, "steps": [],
            "source": {"type": "e01", "analysis_root": str(old / extracted), "stage_dir": str(old / "_e01")},
        }), encoding="utf-8")
        store = RunJobStore()
        problems = build_run_problems(store, store.import_completed_run(self.run_dir).run_id)
        groups = {group["reason_id"]: group for group in problems["unanalyzed"]["groups"]}
        self.assertEqual(groups["app-data-no-parser"]["detail_ko"], ["SomeApp (1개)"])

    def test_a_large_output_names_its_lost_rows_too(self) -> None:
        # WHY: the 200 preview rows of browser evidence make the output larger than what is parsed for this check.
        bait = 'x\n  "records_file": "elsewhere.jsonl"'
        preview = [{"artifact_type": "windows-registry-value", "path": "값" * 2500, "details": {"text": bait}}] * 200

        def write(**options: object) -> None:
            self.write_output(self.output)
            payload = json.loads(self.output.read_text(encoding="utf-8"))
            payload = {**payload, "artifacts": preview, "records_file": self.records.name}
            self.output.write_text(json.dumps(payload, ensure_ascii=False, **options), encoding="utf-8")
            self.assertGreater(self.output.stat().st_size, 1024 * 1024)

        for name, options in (("as a run writes it", {"indent": 2}), ("on one line", {})):
            with self.subTest(name):
                write(**options)
                self.assertNotIn("output-unreadable", self.answers(self.output)[1])
                self.records.write_bytes(self.records.read_bytes()[:-9])
                self.check(self.output, "행 파일이 잘렸거나 깨졌습니다")
                self.records.unlink()
                self.check(self.output, "행 파일이 없습니다")

    def check(self, output: Path, reason: str) -> None:
        kind, problems, briefing = self.answers(output)
        self.assertIsNone(self.questions["usb"]["count"])
        self.assertIn(reason, self.questions["usb"]["remark"])
        self.assertEqual((self.questions["mail"]["count"], self.questions["mail"].get("remark")), (0, None))
        self.assertTrue(kind["disabled"])
        self.assertIn(reason, kind["reason"])
        group = problems["output-unreadable"]
        self.assertEqual((group["count"], group["steps"], group["level"]), (1, [f"artifacts-{KIND}"], "error"))
        self.assertIn(reason, group["items"][0]["message"])
        self.assertIn("처리 오류 1건", briefing)


if __name__ == "__main__":
    unittest.main()
