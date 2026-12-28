"""Whether a merge into main has exactly the files that the checks of its pull request passed on.

Prints why the checks have to run again, or that they need not. ``result=passed`` is written to ``GITHUB_OUTPUT`` only when every
point below was read and holds; anything else, an error included, leaves the output empty and all checks run.

WHY: provenance: a pull request from outside brings its own workflow file, so the names and results of its checks prove nothing.
A fork is therefore always checked again, and the run is looked up by the workflow file that made it, not by the names of its checks.
A change below ``.github`` is checked again so that its first run on main shows whether it works; it is no guard against the one who
merges it, as main runs the workflow and the script that were merged.
"""

from __future__ import annotations

import json
import os
import urllib.request
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

WORKFLOW = "rapidtriage-ci.yml"
CHECKS = 23
"""Jobs of the workflow for a pull request, without the one that runs this script; a test counts them."""
OWN_JOB = "Checked before the merge"
TREE_MARK = "checked-tree-"
"""Start of the name of the artifact with which a run says what files it checked."""
Get = Callable[[str], Any]


class CheckAgainError(Exception):
    """Why the checks run again."""


def require(holds: object, why: str) -> None:
    if not holds:
        raise CheckAgainError(why)


def pages(get: Get, path: str, key: str) -> Iterator[Mapping[str, Any]]:
    joint = "&" if "?" in path else "?"
    for page in range(1, 100):
        rows = get(f"{path}{joint}per_page=100&page={page}")[key]
        yield from rows
        if len(rows) < 100:
            return
    raise CheckAgainError(f"{path} has too many entries")


def passed_run(event: Mapping[str, Any], repository: str, get: Get) -> str:
    """The address of the pull request's run that passed on the files of the push ``event``."""
    merged, before = event["after"], event["before"]
    require(event["ref"] == "refs/heads/main" and not event["forced"], "this is no ordinary push to main")
    commit = get(f"commits/{merged}")
    parents = [parent["sha"] for parent in commit["parents"]]
    require(len(parents) == 2 and parents[0] == before, "the push is not one merge onto the former main")
    head, tree = parents[1], commit["commit"]["tree"]["sha"]
    require(get(f"commits/{head}")["commit"]["tree"]["sha"] == tree, "the merge has other files than the pull request")
    settings = {sha: _settings(get, sha) for sha in (before, merged)}
    require(settings[before] and settings[before] == settings[merged], "the merge changed .github")

    runs = list(pages(get, f"actions/workflows/{WORKFLOW}/runs?head_sha={head}&event=pull_request", "workflow_runs"))
    require(runs, "the checks of the pull request are not known")
    for run in runs:
        require(run["head_sha"] == head and _name(run["head_repository"]) == repository, "a run belongs to another commit or repository")
        require((run["status"], run["conclusion"]) == ("completed", "success"), f"a run did not pass: {run['html_url']}")
    newest = max(runs, key=lambda run: run["run_number"])
    ended = {job["name"]: job["conclusion"] for job in pages(get, f"actions/runs/{newest['id']}/jobs?filter=latest", "jobs")}
    require(ended.pop(OWN_JOB, "skipped") == "skipped", "the pull request ran this comparison itself")
    require(len(ended) == CHECKS and set(ended.values()) == {"success"}, f"not all {CHECKS} checks passed: {newest['html_url']}")
    # WHY: provenance: a pull request is checked as merged into the main of that time, so its last commit does not tell what was
    # checked; the run itself names the tree it had.
    kept = [entry["name"] for entry in pages(get, f"actions/runs/{newest['id']}/artifacts", "artifacts") if entry["name"].startswith(TREE_MARK)]
    require(kept == [TREE_MARK + tree], "the checks ran on other files")
    return str(newest["html_url"])


def _settings(get: Get, sha: str) -> str:
    return next((entry["sha"] for entry in get(f"git/trees/{sha}")["tree"] if entry["path"] == ".github"), "")


def _name(repository: Mapping[str, Any] | None) -> str:
    return str(repository["full_name"]) if repository else ""


def reader(repository: str, token: str) -> Get:
    def get(path: str) -> Any:
        request = urllib.request.Request(
            f"https://api.github.com/repos/{repository}/{path}",
            headers={"Accept": "application/vnd.github+json", "Authorization": f"Bearer {token}", "X-GitHub-Api-Version": "2022-11-28"},
        )
        with urllib.request.urlopen(request, timeout=30) as answer:
            return json.load(answer)

    return get


def main() -> int:
    repository = os.environ["GITHUB_REPOSITORY"]
    try:
        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
        run = passed_run(event, repository, reader(repository, os.environ["GITHUB_TOKEN"]))
    except Exception as exc:
        # WHY: provenance: what cannot be read is not known to have passed, so everything runs.
        print(f"All checks run: {exc if isinstance(exc, CheckAgainError) else type(exc).__name__ + ': ' + str(exc)}")
        return 0
    print(f"The same files passed all {CHECKS} checks: {run}")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        output.write("result=passed\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
