"""A merge into main skips the checks only when the same files passed all of them as a pull request."""

from __future__ import annotations

import contextlib
import copy
import importlib.util
import io
import json
import os
import re
import tempfile
import unittest
from collections.abc import Callable, Mapping
from itertools import product
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "rapidtriage-ci.yml"
SCRIPT = ROOT / ".github" / "scripts" / "already-checked.py"
spec = importlib.util.spec_from_file_location("ci_already_checked", SCRIPT)
assert spec is not None and spec.loader is not None
script = importlib.util.module_from_spec(spec)
spec.loader.exec_module(script)

REPOSITORY = "owner/rapid"
RUNS = "actions/workflows/rapidtriage-ci.yml/runs?head_sha=head&event=pull_request"
JOBS = "actions/runs/7/jobs?filter=latest"
KEPT = "actions/runs/7/artifacts"
EVENT = {"ref": "refs/heads/main", "forced": False, "before": "before", "after": "merged"}


def answers() -> dict[str, Any]:
    ours = {"full_name": REPOSITORY}
    return {
        "commits/merged": {"parents": [{"sha": "before"}, {"sha": "head"}], "commit": {"tree": {"sha": "files"}}},
        "commits/head": {"commit": {"tree": {"sha": "files"}}},
        "git/trees/before": {"tree": [{"path": ".github", "sha": "same"}, {"path": "a", "sha": "1"}]},
        "git/trees/merged": {"tree": [{"path": ".github", "sha": "same"}, {"path": "a", "sha": "2"}]},
        RUNS: {"workflow_runs": [
            {"id": 7, "run_number": 70, "head_sha": "head", "head_repository": ours, "status": "completed", "conclusion": "success", "html_url": "run-7"},
        ]},
        JOBS: {"jobs": [*({"name": f"job {n}", "conclusion": "success"} for n in range(script.CHECKS)), {"name": script.OWN_JOB, "conclusion": "skipped"}]},
        KEPT: {"artifacts": [{"name": "rapidtriage-wheel-ubuntu-latest-py3.12"}, {"name": "checked-tree-files"}]},
    }


def reading(data: Mapping[str, Any]) -> Callable[[str], Any]:
    return lambda path: data[re.sub(r"[?&]per_page=100&page=1$", "", path)]


class AlreadyCheckedTests(unittest.TestCase):
    def main(self, data: Mapping[str, Any], event: Mapping[str, Any]) -> tuple[str, str]:
        with tempfile.TemporaryDirectory() as folder:
            told, output = Path(folder) / "event.json", Path(folder) / "output"
            told.write_text(json.dumps(event), encoding="utf-8")
            output.touch()
            names = {"GITHUB_REPOSITORY": REPOSITORY, "GITHUB_EVENT_PATH": str(told), "GITHUB_OUTPUT": str(output), "GITHUB_TOKEN": "t"}
            with (
                mock.patch.dict(os.environ, names), mock.patch.object(script, "reader", return_value=reading(data)),
                contextlib.redirect_stdout(io.StringIO()) as printed,
            ):
                self.assertEqual(script.main(), 0)
            return output.read_text(encoding="utf-8"), printed.getvalue()

    def test_the_same_files_that_passed_are_not_checked_again(self) -> None:
        self.assertEqual(self.main(answers(), EVENT)[0], "result=passed\n")

    def test_anything_else_is_checked_again(self) -> None:
        def at(*place: object, value: object) -> Callable[[dict[str, Any]], None]:
            def change(data: dict[str, Any]) -> None:
                target: Any = data
                for key in place[:-1]:
                    target = target[key]
                target[place[-1]] = value

            return change

        fork = {"full_name": "stranger/rapid"}
        run = (RUNS, "workflow_runs", 0)
        changes = {
            "other files": at("commits/merged", "commit", "tree", "sha", value="other"),
            "other files than the pull request": at("commits/head", "commit", "tree", "sha", value="other"),
            "files not named": at(KEPT, "artifacts", value=[]),
            "two trees": lambda data: data[KEPT]["artifacts"].append({"name": "checked-tree-other"}),
            "one parent": at("commits/merged", "parents", value=[{"sha": "before"}]),
            "three parents": at("commits/merged", "parents", value=[{"sha": "before"}, {"sha": "head"}, {"sha": "y"}]),
            "main moved": at("commits/merged", "parents", 0, "sha", value="later"),
            "workflow changed": at("git/trees/merged", "tree", 0, "sha", value="changed"),
            "no workflow": at("git/trees/before", "tree", value=[]),
            "no run": at(RUNS, "workflow_runs", value=[]),
            "run of a fork": at(*run, "head_repository", value=fork),
            "run of a deleted fork": at(*run, "head_repository", value=None),
            "run of another commit": at(*run, "head_sha", value="x"),
            "running": at(*run, "status", value="in_progress"),
            **{f"run {end}": at(*run, "conclusion", value=end) for end in ("failure", "cancelled", "timed_out", "skipped", "neutral", None)},
            **{f"job {end}": at(JOBS, "jobs", 3, "conclusion", value=end) for end in ("failure", "cancelled", "skipped", None)},
            "a job less": lambda data: data[JOBS]["jobs"].pop(0),
            "a job more": lambda data: data[JOBS]["jobs"].append({"name": "new", "conclusion": "success"}),
            "comparison ran": at(JOBS, "jobs", -1, "conclusion", value="success"),
            "a second run that failed": lambda data: data[RUNS]["workflow_runs"].append(
                {**data[RUNS]["workflow_runs"][0], "id": 6, "run_number": 60, "conclusion": "failure"}
            ),
            **{f"unreadable {path}": (lambda data, path=path: data.pop(path)) for path in answers()},
        }
        for name, change in changes.items():
            with self.subTest(name):
                data = copy.deepcopy(answers())
                change(data)
                written, printed = self.main(data, EVENT)
                self.assertEqual(written, "")
                self.assertIn("All checks run: ", printed)
        for name, event in {"forced": {"forced": True}, "other branch": {"ref": "refs/heads/x"}, "several commits": {"before": "older"}, "new branch": {"before": "0" * 40}}.items():
            with self.subTest(name):
                self.assertEqual(self.main(answers(), {**EVENT, **event})[0], "")

    def test_every_page_of_an_answer_is_read(self) -> None:
        asked: list[str] = []

        def get(path: str) -> dict[str, list[dict[str, int]]]:
            asked.append(path)
            return {"rows": [{"n": 1}] * (100 if path.endswith("page=1") else 3)}

        self.assertEqual(len(list(script.pages(get, "x?a=b", "rows"))), 103)
        self.assertEqual(asked, ["x?a=b&per_page=100&page=1", "x?a=b&per_page=100&page=2"])

    def test_the_workflow_runs_everything_unless_told_otherwise(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        jobs = dict(re.findall(r"(?ms)^  ([a-z0-9-]+):\n(.*?)(?=^  [a-z0-9-]+:\n|\Z)", text.split("\njobs:\n", 1)[1]))
        gate = jobs.pop("already-checked")
        self.assertIn(f"name: {script.OWN_JOB}\n    if: github.event_name == 'push'\n", gate)
        self.assertNotRegex(gate, r":\s*write")
        self.assertIn(f"name: {script.TREE_MARK}${{{{ steps.files.outputs.tree }}}}", jobs["contract-drift"])
        self.assertNotIn("write", text.split("\njobs:\n", 1)[0].split("permissions:")[1])
        always = [jobs.pop("native-wheels"), jobs.pop("frontend")]
        for job in always:
            self.assertNotIn("already-checked", job)
        for name, job in jobs.items():
            with self.subTest(name):
                self.assertNotRegex(job, r"GARDEN_BASE|github\.event\.(before|pull_request)", "a check against another commit cannot be left out")
                self.assertIn("    needs: already-checked\n    if: ${{ !cancelled() && needs.already-checked.outputs.result != 'passed' }}\n", job)
        count = 0
        for job in (*jobs.values(), *always):
            systems = [json.loads(found) for found in re.findall(r"\|\| '(\[.*?\])'\)", job)]
            versions = re.findall(r'(?m)^          - "(3\.\d+)"$', job.split("steps:")[0])
            listed = re.findall(r"(?m)^          - ((?:ubuntu|windows)-latest)$", job.split("steps:")[0])
            count += len(list(product(systems[0] if systems else listed or [""], versions or [""])))
        self.assertEqual(count, script.CHECKS)


if __name__ == "__main__":
    unittest.main()
