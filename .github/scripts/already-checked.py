"""Which checks a run of rapidtriage-ci.yml starts, and which ones passed on a commit.

In GitHub Actions it writes the jobs of the event to ``GITHUB_OUTPUT``. A merge into main whose files are exactly those that passed as a
pull request, before the merge included, runs the frontend checks only. When any point of that was not read or does not hold, an error
included, the checks of the pull request and those before the merge run again.

``python .github/scripts/already-checked.py <full SHA>`` prints what passed, failed or did not run on a commit. Exit status 1 unless the
checks of the pull request and those before the merge passed. It reads ``GITHUB_TOKEN`` or the login of ``gh``.

WHY: provenance: a pull request from outside brings its own workflow files, so the names and results of its checks prove nothing.
A fork is therefore always checked again, and a run is looked up by the workflow file that made it, not by the names of its checks.
A change below ``.github`` is checked again so that its first run on main shows whether it works; it is no guard against the one who
merges it, as main runs the workflow and the script that were merged.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

REPOSITORY = "daeryundf2-prog/rapid"
CHECKS, BEFORE_MERGE = "rapidtriage-ci.yml", "before-merge.yml"
LABEL = "windows-check"
LINUX, WINDOWS, MACOS = "ubuntu-latest", "windows-latest", "macos-latest"
SYSTEMS = (LINUX, WINDOWS)
RUST_SOURCES = ("engines",)
"""Entries of the top folder whose change starts the jobs of the Rust engines."""
TREE_MARK = "checked-tree-"
"""Start of the name of the artifact with which a run for a pull request says what files it checked."""

BASIC_JOBS = frozenset({"Which checks run", f"Python tests / {LINUX}, 3.12", "Frontend checks", "Vendored contract drift check"})
RUST_JOBS = frozenset({
    "Rust engines / Rust worker checks",
    *(
        f"Rust engines / {name} ({system})"
        for name in (
            "Rust EVTX engine", "Rust indicator differential", "Rust registry engine", "Rust E01 extract engine", "Rust memory residue scan",
            "Rust near-duplicate text",
        )
        for system in SYSTEMS
    ),
})
WINDOWS_JOBS = frozenset({f"Windows tests before the merge / {WINDOWS}, 3.12"})
ALL_JOBS = BASIC_JOBS | RUST_JOBS | {
    text.format(system, version) for text in ("Python tests / {}, {}", "Native wheel ({}, Python {})") for system in SYSTEMS for version in ("3.11", "3.12")
}
"""Names of the jobs as GitHub lists them; a test compares them with the workflow files."""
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


def newest_run(get: Get, workflow: str, head: str, event: str) -> Mapping[str, Any] | None:
    """The last run of ``workflow`` for the commit ``head`` in which something ran; one for a draft or another label skips every job."""
    runs = [run for run in pages(get, f"actions/workflows/{workflow}/runs?head_sha={head}&event={event}", "workflow_runs") if run["conclusion"] != "skipped"]
    return max(runs, key=lambda run: run["run_number"], default=None)


def require_passed(get: Get, run: Mapping[str, Any], head: str, repository: str, jobs: frozenset[str]) -> None:
    where = run["html_url"]
    require(run["head_sha"] == head and _name(run["head_repository"]) == repository, f"it belongs to another commit or repository: {where}")
    require(run["status"] == "completed", f"it has not ended: {where}")
    require(run["conclusion"] == "success", f"it ended with {run['conclusion']}: {where}")
    ended = {job["name"]: job["conclusion"] for job in pages(get, f"actions/runs/{run['id']}/jobs?filter=latest", "jobs")}
    missing = sorted(name for name in jobs if ended.get(name) != "success")
    require(not missing, f"it did not run {', '.join(missing)}: {where}")
    require(set(ended.values()) <= {"success", "skipped"}, f"a job did not pass: {where}")


def passed_runs(event: Mapping[str, Any], repository: str, get: Get) -> list[str]:
    """The addresses of the pull request's runs that passed on the files of the push ``event``."""
    merged, before = event["after"], event["before"]
    require(event["ref"] == "refs/heads/main" and not event["forced"], "this is no ordinary push to main")
    commit = get(f"commits/{merged}")
    parents = [parent["sha"] for parent in commit["parents"]]
    require(len(parents) == 2 and parents[0] == before, "the push is not one merge onto the former main")
    head, tree = parents[1], commit["commit"]["tree"]["sha"]
    require(get(f"commits/{head}")["commit"]["tree"]["sha"] == tree, "the merge has other files than the pull request")
    old, new = ({entry["path"]: entry["sha"] for entry in get(f"git/trees/{sha}")["tree"]} for sha in (before, merged))
    require(old.get(".github") and old[".github"] == new.get(".github"), "the merge changed .github")
    rust = any(old.get(name) != new.get(name) for name in RUST_SOURCES)

    found = []
    for workflow, jobs in ((CHECKS, BASIC_JOBS | RUST_JOBS if rust else BASIC_JOBS), (BEFORE_MERGE, WINDOWS_JOBS)):
        run = newest_run(get, workflow, head, "pull_request")
        if run is None:
            raise CheckAgainError(f"{workflow} did not run for {head}")
        try:
            require_passed(get, run, head, repository, jobs)
        except CheckAgainError as exc:
            raise CheckAgainError(f"the last run of {workflow} does not count, {exc}") from exc
        # WHY: provenance: a pull request is checked as merged into the main of that time, so its last commit does not tell what was
        # checked; the run itself names the tree it had.
        kept = [entry["name"] for entry in pages(get, f"actions/runs/{run['id']}/artifacts", "artifacts") if entry["name"].startswith(TREE_MARK)]
        require(kept == [TREE_MARK + tree], f"the checks ran on other files: {run['html_url']}")
        found.append(str(run["html_url"]))
    return found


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


def _git(*arguments: str) -> str:
    return subprocess.run(["git", *arguments], capture_output=True, encoding="utf-8", check=True).stdout.strip()


def rust_changed() -> bool:
    """Whether the commit checked out has other Rust sources than its first parent, which is the main that a pull request is merged into."""
    return _git("rev-parse", *(f"HEAD:{name}" for name in RUST_SOURCES)) != _git("rev-parse", *(f"HEAD^1:{name}" for name in RUST_SOURCES))


def _python(systems: tuple[str, ...], versions: tuple[str, ...]) -> list[dict[str, str]]:
    return [{"os": system, "python-version": version} for system in systems for version in versions]


def plan(kind: str, event: Mapping[str, Any], repository: str, get: Get) -> tuple[dict[str, object], str]:
    """The outputs of the job for the event, and what a reader of the run has to know."""
    if kind == "workflow_dispatch":
        wanted, head = str(event["inputs"]["commit"]).strip().lower(), _git("rev-parse", "HEAD")
        if wanted != head:
            raise SystemExit(f"The branch or tag of this run is at {head}, not at {wanted}. Point a branch or tag at the commit and start the run there.")
        systems = (*SYSTEMS, MACOS) if str(event["inputs"].get("macos")).lower() == "true" else SYSTEMS
        chosen = {"python": _python(systems, ("3.11", "3.12")), "rust": systems, "contract": True, "wheels": systems}
        return chosen, f"Everything, for {head}."
    if kind == "pull_request":
        rust = SYSTEMS if rust_changed() else ()
        return {"python": _python((LINUX,), ("3.12",)), "rust": rust, "contract": True, "wheels": ()}, (
            f"The checks of a pull request{' with the Rust engines' if rust else '; the Rust engines did not change'}.\n\n"
            f"**Not run here:** Windows. Before the merge, add the label `{LABEL}`; when it is there already, take it off first. "
            "It counts for the last commit only."
        )
    try:
        runs = passed_runs(event, repository, get)
    except Exception as exc:
        # WHY: provenance: what cannot be read is not known to have passed, so it runs.
        why = str(exc) if isinstance(exc, CheckAgainError) else f"{type(exc).__name__}: {exc}"
    else:
        return {"python": [], "rust": (), "contract": False, "wheels": ()}, f"The same files passed as a pull request: {' '.join(runs)}\n\nOnly the frontend checks run."
    try:
        rust = SYSTEMS if event["before"] != _git("rev-parse", "HEAD^1") or rust_changed() else ()
    except (KeyError, subprocess.CalledProcessError):
        rust = SYSTEMS
    return {"python": _python(SYSTEMS, ("3.12",)), "rust": rust, "contract": True, "wheels": ()}, f"The checks run again: {why}"


def report(commit: str, repository: str, get: Get) -> int:
    """Prints a line for each of the three stages."""
    ready = True
    for title, workflow, event, jobs in (
        ("1. pull request", CHECKS, "pull_request", BASIC_JOBS),
        ("2. before the merge (Windows)", BEFORE_MERGE, "pull_request", WINDOWS_JOBS),
        ("3. everything (release)", CHECKS, "workflow_dispatch", ALL_JOBS),
    ):
        try:
            run = newest_run(get, workflow, commit, event)
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise
            run = None  # WHY: format: GitHub knows no workflow file before its first run.
        state = "NOT RUN"
        if run is not None:
            try:
                require_passed(get, run, commit, repository, jobs)
                state = f"passed: {run['html_url']}"
            except CheckAgainError as exc:
                state = f"NOT PASSED, {exc}"
        ready = ready and (state.startswith("passed") or event == "workflow_dispatch")
        print(f"{title}: {state}")
    return 0 if ready else 1


def main(arguments: list[str]) -> int:
    repository = os.environ.get("GITHUB_REPOSITORY", REPOSITORY)
    if arguments:
        token = os.environ.get("GITHUB_TOKEN") or subprocess.run(["gh", "auth", "token"], capture_output=True, encoding="utf-8", check=True).stdout.strip()
        return report(arguments[0], repository, reader(repository, token))
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    outputs, told = plan(os.environ["GITHUB_EVENT_NAME"], event, repository, reader(repository, os.environ["GITHUB_TOKEN"]))
    print(told)
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
        summary.write(f"{told}\n")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        output.writelines(f"{name}={json.dumps(value)}\n" for name, value in outputs.items())
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
