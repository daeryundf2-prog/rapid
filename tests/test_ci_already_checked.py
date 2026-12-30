"""What the CI runs when, and that a merge skips the checks only when the same files passed them as a pull request."""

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

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
SCRIPT = ROOT / ".github" / "scripts" / "already-checked.py"
spec = importlib.util.spec_from_file_location("ci_already_checked", SCRIPT)
assert spec is not None and spec.loader is not None
script = importlib.util.module_from_spec(spec)
spec.loader.exec_module(script)

REPOSITORY = "owner/rapid"
RUNS = "actions/workflows/rapidtriage-ci.yml/runs?head_sha=head&event=pull_request"
MERGE_RUNS = "actions/workflows/before-merge.yml/runs?head_sha=head&event=pull_request"
JOBS, MERGE_JOBS = "actions/runs/7/jobs?filter=latest", "actions/runs/8/jobs?filter=latest"
KEPT, MERGE_KEPT = "actions/runs/7/artifacts", "actions/runs/8/artifacts"
EVENT = {"ref": "refs/heads/main", "forced": False, "before": "before", "after": "merged"}
FULL = [{"os": system, "python-version": version} for system in ("ubuntu-latest", "windows-latest") for version in ("3.11", "3.12")]


def a_run(number: int, **changes: object) -> dict[str, Any]:
    return {
        "id": number, "run_number": number * 10, "head_sha": "head", "head_repository": {"full_name": REPOSITORY}, "status": "completed",
        "conclusion": "success", "html_url": f"run-{number}", **changes,
    }


def jobs(names: frozenset[str]) -> dict[str, Any]:
    return {"jobs": [*({"name": name, "conclusion": "success"} for name in sorted(names)), {"name": "Rust engines", "conclusion": "skipped"}]}


def answers() -> dict[str, Any]:
    return {
        "commits/merged": {"parents": [{"sha": "before"}, {"sha": "head"}], "commit": {"tree": {"sha": "files"}}},
        "git/trees/before": {"tree": [{"path": ".github", "sha": "same"}, {"path": "engines", "sha": "same"}, {"path": "a", "sha": "1"}]},
        "git/trees/merged": {"tree": [{"path": ".github", "sha": "same"}, {"path": "engines", "sha": "same"}, {"path": "a", "sha": "2"}]},
        RUNS: {"workflow_runs": [a_run(7)]},
        MERGE_RUNS: {"workflow_runs": [a_run(8), a_run(9, conclusion="skipped")]},
        JOBS: jobs(script.BASIC_JOBS),
        MERGE_JOBS: jobs(script.WINDOWS_JOBS),
        KEPT: {"artifacts": [{"name": "rapidtriage-wheel-ubuntu-latest-py3.12"}, {"name": "checked-tree-files"}]},
        MERGE_KEPT: {"artifacts": [{"name": "checked-tree-files"}]},
    }


def reading(data: Mapping[str, Any]) -> Callable[[str], Any]:
    return lambda path: data[re.sub(r"[?&]per_page=100&page=1$", "", path)]


def workflow(name: str) -> dict[Any, Any]:
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def listed(name: str, outputs: Mapping[str, Any], inputs: Mapping[str, Any]) -> list[str]:
    """The names under which GitHub lists the jobs that ``name`` runs with the ``outputs`` of the plan."""
    found = []
    for key, job in workflow(name)["jobs"].items():
        condition = str(job.get("if", ""))
        needed = re.search(r"needs\.plan\.outputs\.(\w+) (!= '\[\]'|== 'true')", condition)
        if needed and not outputs[needed[1]]:
            continue

        def value(text: object) -> Any:
            source = re.fullmatch(r"\$\{\{ (?:fromJSON\()?(needs\.plan\.outputs|inputs)\.(\w+)\)? \}\}", str(text))
            return (outputs if source[1].startswith("needs") else inputs)[source[2]] if source else text

        if called := job.get("uses"):
            given = {name: json.loads(item) if isinstance(item := value(raw), str) else item for name, raw in job["with"].items()}
            found += [f"{job['name']} / {inner}" for inner in listed(Path(called).name, outputs, given)]
            continue
        matrix = {name: value(raw) for name, raw in job.get("strategy", {}).get("matrix", {}).items()}
        rows = matrix.pop("include", None) or [dict(zip(matrix, row, strict=True)) for row in product(*matrix.values())]
        found += [re.sub(r"\$\{\{ matrix\.([\w-]+) \}\}", lambda place, row=row: row[place[1]], job.get("name", key)) for row in rows]
    return found


class StageTests(unittest.TestCase):
    def plan(self, kind: str, event: Mapping[str, Any], *, rust: bool = False, head: str = "head") -> tuple[dict[str, Any], str]:
        with mock.patch.object(script, "rust_changed", return_value=rust), mock.patch.object(script, "_git", return_value=head):
            return script.plan(kind, event, REPOSITORY, reading({}))

    def names(self, kind: str, event: Mapping[str, Any], *, rust: bool = False, head: str = "head") -> list[str]:
        return sorted(listed("rapidtriage-ci.yml", self.plan(kind, event, rust=rust, head=head)[0], {}))

    def test_a_pull_request_runs_linux_and_the_rust_engines_only_when_they_changed(self) -> None:
        self.assertEqual(self.names("pull_request", {}), sorted(script.BASIC_JOBS))
        self.assertEqual(self.names("pull_request", {}, rust=True), sorted(script.BASIC_JOBS | script.RUST_JOBS))
        self.assertIn(f"add the label `{script.LABEL}`", self.plan("pull_request", {})[1])

    def test_a_release_runs_all_23_checks_and_macos_when_asked(self) -> None:
        names = self.names("workflow_dispatch", {"inputs": {"commit": "HEAD ", "macos": "false"}})
        self.assertEqual(names, sorted(script.ALL_JOBS | {"Which checks run"}))
        self.assertEqual(len(names) - 1, 23)
        more = self.names("workflow_dispatch", {"inputs": {"commit": "head", "macos": "true"}})
        self.assertEqual((set(names) - set(more), len(more) - len(names)), (set(), 8))
        self.assertTrue(all("macos-latest" in name for name in set(more) - set(names)))

    def test_a_release_runs_only_on_the_commit_that_was_named(self) -> None:
        with self.assertRaises(SystemExit):
            self.plan("workflow_dispatch", {"inputs": {"commit": "other"}})

    def test_a_push_that_was_not_checked_runs_both_stages(self) -> None:
        for before, changed, rust in (("head", False, False), ("head", True, True), ("older", False, True)):
            with self.subTest(before=before, changed=changed):
                names = self.names("push", {**EVENT, "before": before}, rust=changed)
                windows = {"Python tests / windows-latest, 3.12"}
                self.assertEqual(set(names), script.BASIC_JOBS | windows | (script.RUST_JOBS if rust else set()))

    def test_the_label_runs_windows(self) -> None:
        self.assertEqual(listed("before-merge.yml", {}, {}), sorted(script.WINDOWS_JOBS))
        job = workflow("before-merge.yml")["jobs"]["windows"]
        self.assertEqual(job["if"], f"github.event.action == 'labeled' && github.event.label.name == '{script.LABEL}' && !github.event.pull_request.draft")
        self.assertNotEqual(job["name"], *script.WINDOWS_JOBS, "a job left out has another name than one that ran")
        group = workflow("before-merge.yml")["concurrency"]["group"]
        self.assertIn(f"github.event.label.name != '{script.LABEL}' && github.run_id || github.event.pull_request.number", group)

    def test_no_check_is_left_out_without_a_reason(self) -> None:
        main = workflow("rapidtriage-ci.yml")
        self.assertEqual(main["jobs"]["plan"]["if"], "github.event_name != 'pull_request' || !github.event.pull_request.draft")
        self.assertNotIn("if", main["jobs"]["frontend"])
        for name in ("rapidtriage-ci.yml", "before-merge.yml", "python-tests.yml", "rust-engines.yml"):
            with self.subTest(name):
                text = (WORKFLOWS / name).read_text(encoding="utf-8")
                self.assertNotRegex(text, r":\s*write|secrets|self-hosted|pull_request_target|continue-on-error")
                self.assertEqual(workflow(name)["permissions"], {"contents": "read"})
        for name in ("python-tests.yml", "rust-engines.yml"):
            for key, job in workflow(name)["jobs"].items():
                with self.subTest(job=key):
                    self.assertNotIn("if", job)
                    self.assertGreater(job["timeout-minutes"], 0)
        self.assertNotRegex((WORKFLOWS / "python-tests.yml").read_text(encoding="utf-8"), r"github\.event\.(before|pull_request)", "a check against another commit cannot be left out")
        self.assertIn(f"name: {script.TREE_MARK}${{{{ steps.files.outputs.tree }}}}", (WORKFLOWS / "python-tests.yml").read_text(encoding="utf-8"))


class AlreadyCheckedTests(unittest.TestCase):
    def main(self, data: Mapping[str, Any], event: Mapping[str, Any]) -> tuple[bool, str]:
        """Whether only the frontend checks run, and what the run says."""
        with tempfile.TemporaryDirectory() as folder:
            told, output, summary = (Path(folder) / name for name in ("event.json", "output", "summary"))
            told.write_text(json.dumps(event), encoding="utf-8")
            names = {
                "GITHUB_REPOSITORY": REPOSITORY, "GITHUB_EVENT_NAME": "push", "GITHUB_EVENT_PATH": str(told), "GITHUB_OUTPUT": str(output),
                "GITHUB_STEP_SUMMARY": str(summary), "GITHUB_TOKEN": "t",
            }
            with (
                mock.patch.dict(os.environ, names), mock.patch.object(script, "reader", return_value=reading(data)),
                mock.patch.object(script, "_git", return_value="before"), contextlib.redirect_stdout(io.StringIO()) as printed,
            ):
                self.assertEqual(script.main([]), 0)
            self.assertEqual(summary.read_text(encoding="utf-8"), printed.getvalue())
            chosen = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
            left_out = chosen == {"python": "[]", "rust": "[]", "contract": "false", "wheels": "[]"}
            if not left_out:
                self.assertEqual((json.loads(chosen["python"]), chosen["contract"]), (FULL[1::2], "true"))
            return left_out, printed.getvalue()

    def test_the_same_files_that_passed_are_not_checked_again(self) -> None:
        left_out, printed = self.main(answers(), EVENT)
        self.assertTrue(left_out)
        self.assertIn("run-7 run-8", printed)

    def test_a_branch_behind_main_counts_by_the_files_that_were_checked(self) -> None:
        data = {**answers(), "commits/head": {"commit": {"tree": {"sha": "the branch alone"}}}}
        self.assertTrue(self.main(data, EVENT)[0])
        # WHY: provenance: another merge came first, so the files of the merge are not those that either run had.
        data["commits/merged"]["commit"]["tree"]["sha"] = "with the other merge"
        left_out, printed = self.main(data, EVENT)
        self.assertFalse(left_out)
        self.assertIn("other files than the merge has: run-7", printed)
        # WHY: provenance: only the pull request ran again after it.
        data[KEPT]["artifacts"][-1]["name"] = "checked-tree-with the other merge"
        left_out, printed = self.main(data, EVENT)
        self.assertFalse(left_out)
        self.assertIn("other files than the merge has: run-8", printed)
        data[MERGE_KEPT]["artifacts"][-1]["name"] = "checked-tree-with the other merge"
        self.assertTrue(self.main(data, EVENT)[0])

    def test_changed_rust_sources_need_the_checks_of_the_rust_engines(self) -> None:
        data = answers()
        data["git/trees/merged"]["tree"][1]["sha"] = "changed"
        self.assertFalse(self.main(data, EVENT)[0])
        data[JOBS] = jobs(script.BASIC_JOBS | script.RUST_JOBS)
        self.assertTrue(self.main(data, EVENT)[0])

    def test_the_last_run_in_which_something_ran_counts(self) -> None:
        data = answers()
        data[MERGE_RUNS]["workflow_runs"].insert(0, a_run(6, conclusion="failure"))
        self.assertTrue(self.main(data, EVENT)[0])
        data[MERGE_RUNS]["workflow_runs"].append(a_run(10, conclusion="failure"))
        self.assertFalse(self.main(data, EVENT)[0])

    def test_anything_else_is_checked_again(self) -> None:
        def at(*place: object, value: object) -> Callable[[dict[str, Any]], None]:
            def change(data: dict[str, Any]) -> None:
                target: Any = data
                for key in place[:-1]:
                    target = target[key]
                target[place[-1]] = value

            return change

        fork = {"full_name": "stranger/rapid"}
        changes = {
            "other files": at("commits/merged", "commit", "tree", "sha", value="other"),
            "one parent": at("commits/merged", "parents", value=[{"sha": "before"}]),
            "three parents": at("commits/merged", "parents", value=[{"sha": "before"}, {"sha": "head"}, {"sha": "y"}]),
            "main moved": at("commits/merged", "parents", 0, "sha", value="later"),
            "workflow changed": at("git/trees/merged", "tree", 0, "sha", value="changed"),
            "no workflow": at("git/trees/before", "tree", value=[]),
            "Windows left out": at(MERGE_RUNS, "workflow_runs", value=[a_run(9, conclusion="skipped")]),
            **{f"unreadable {path}": (lambda data, path=path: data.pop(path)) for path in answers()},
        }
        for stage, runs, ended, kept in (("pull request", RUNS, JOBS, KEPT), ("before the merge", MERGE_RUNS, MERGE_JOBS, MERGE_KEPT)):
            run = (runs, "workflow_runs", 0)
            changes |= {f"{stage}: {name}": change for name, change in {
                "files not named": at(kept, "artifacts", value=[]),
                "files of an older main": at(kept, "artifacts", value=[{"name": "checked-tree-older"}]),
                "two trees": lambda data, kept=kept: data[kept]["artifacts"].append({"name": "checked-tree-other"}),
                "no run": at(runs, "workflow_runs", value=[]),
                "run of a fork": at(*run, "head_repository", value=fork),
                "run of a deleted fork": at(*run, "head_repository", value=None),
                "run of another commit": at(*run, "head_sha", value="x"),
                "running": at(*run, "status", value="in_progress"),
                **{f"run {end}": at(*run, "conclusion", value=end) for end in ("failure", "cancelled", "timed_out", "skipped", "neutral", None)},
                **{f"job {end}": at(ended, "jobs", 0, "conclusion", value=end) for end in ("failure", "cancelled", "skipped", None)},
                "a job less": lambda data, ended=ended: data[ended]["jobs"].pop(0),
                "a job more that failed": lambda data, ended=ended: data[ended]["jobs"].append({"name": "new", "conclusion": "failure"}),
            }.items()}
        for name, change in changes.items():
            with self.subTest(name):
                data = copy.deepcopy(answers())
                change(data)
                left_out, printed = self.main(data, EVENT)
                self.assertFalse(left_out)
                self.assertIn("The checks run again: ", printed)
        for name, event in {"forced": {"forced": True}, "other branch": {"ref": "refs/heads/x"}, "several commits": {"before": "older"}, "new branch": {"before": "0" * 40}}.items():
            with self.subTest(name):
                self.assertFalse(self.main(answers(), {**EVENT, **event})[0])

    def test_the_report_of_a_commit_tells_a_stage_that_did_not_run(self) -> None:
        release = "actions/workflows/rapidtriage-ci.yml/runs?head_sha=head&event=workflow_dispatch"
        data = {**answers(), release: {"workflow_runs": []}}

        def told() -> tuple[int, list[str]]:
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                status = script.report("head", REPOSITORY, reading(data))
            return status, [line.split(": ", 1)[1] for line in printed.getvalue().splitlines()]

        self.assertEqual(told(), (0, ["passed: run-7", "passed: run-8", "NOT RUN"]))
        data[MERGE_RUNS] = {"workflow_runs": [a_run(9, conclusion="skipped")]}
        self.assertEqual(told(), (1, ["passed: run-7", "NOT RUN", "NOT RUN"]))
        data[MERGE_RUNS] = {"workflow_runs": [a_run(8, conclusion=None, status="in_progress")]}
        data[JOBS]["jobs"].pop(0)
        status, lines = told()
        self.assertEqual((status, [line[:10] for line in lines]), (1, ["NOT PASSED", "NOT PASSED", "NOT RUN"]))

    def test_every_page_of_an_answer_is_read(self) -> None:
        asked: list[str] = []

        def get(path: str) -> dict[str, list[dict[str, int]]]:
            asked.append(path)
            return {"rows": [{"n": 1}] * (100 if path.endswith("page=1") else 3)}

        self.assertEqual(len(list(script.pages(get, "x?a=b", "rows"))), 103)
        self.assertEqual(asked, ["x?a=b&per_page=100&page=1", "x?a=b&per_page=100&page=2"])


if __name__ == "__main__":
    unittest.main()
