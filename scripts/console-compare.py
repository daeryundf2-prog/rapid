#!/usr/bin/env python3
"""Run one synthetic console scenario against the shipped UI and API of two Git commits."""

import argparse
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import quote, urlsplit


def commit(repo, ref):
    return subprocess.check_output(
        ["git", "rev-parse", "--verify", "--end-of-options", ref + "^{commit}"],
        cwd=repo,
        text=True,
    ).strip()


def drive(repo, tree, scenario, output, scratch):
    command = [
        "node",
        repo / "frontend/e2e/console-drive.mjs",
        "--repo-root",
        tree,
        # WHY: The imported run ID includes a digest of the absolute summary path.
        # Reusing the scratch path gives both revisions the same ID in the UI.
        "--scratch-dir",
        scratch,
        "--fixed-sample-times",
        "--script",
        scenario,
        "--output",
        output,
    ]
    env = {**os.environ, "RAPIDTRIAGE_NO_BROWSER": "1"}
    interpreter = env.get("RAPIDTRIAGE_PYTHON")
    if interpreter and os.path.dirname(interpreter):
        # WHY: Resolving the venv symlink could change which interpreter collects the sample evidence.
        env["RAPIDTRIAGE_PYTHON"] = os.path.abspath(interpreter)
    with subprocess.Popen(command, cwd=repo, env=env) as proc:
        try:
            return proc.wait()
        except (KeyboardInterrupt, SystemExit):
            proc.terminate()
            proc.wait()
            raise


def run_side(repo, revision, scenario, output, scratch):
    with tempfile.TemporaryDirectory(prefix=".revision-", dir=output.parent) as temp:
        tree = Path(temp) / "tree"
        tree.mkdir()
        # WHY: Screenshot provenance depends on the pinned commit. A private index
        # lets us extract that tree without replacing the caller's staged changes.
        subprocess.run(
            [
                "git",
                "-c",
                "core.sparseCheckout=false",
                f"--work-tree={tree}",
                "read-tree",
                "--reset",
                "-u",
                revision,
            ],
            cwd=repo,
            env={**os.environ, "GIT_INDEX_FILE": str(Path(temp) / "index")},
            check=True,
        )
        status = drive(repo, tree, scenario, output, scratch)
    manifest = output / "result.json"
    if not manifest.is_file():
        return {
            "ok": False,
            "diagnostics": f"Exit {status}; missing result.json",
            "images": {},
        }
    result = json.loads(manifest.read_text(encoding="utf-8"))
    checkpoints = {}
    for point in result["checkpoints"]:
        name = point["name"]
        image = Path(point["screenshot"])
        if (
            image.name != str(image)
            or not (output / image).is_file()
            or name in checkpoints
        ):
            raise ValueError(
                "Invalid screenshot or duplicate checkpoint in result.json"
            )
        checkpoints[name] = image.name
    return {
        "ok": status == 0 and result["ok"] is True and bool(checkpoints),
        "diagnostics": f"{result['consoleErrors']} console errors, {result['networkRequests']} requests",
        "images": checkpoints,
    }


def artifact_url(value):
    url = urlsplit(value)
    if (
        url.scheme != "https"
        or not url.hostname
        or url.username is not None
        or url.password is not None
        or url.query
        or url.fragment
        or re.search(r"[\s<>|()]", value)
    ):
        raise argparse.ArgumentTypeError(
            "expected an HTTPS directory URL without credentials, query or fragment"
        )
    return value.rstrip("/") + "/"


def summary(output, revisions, results, scenario, prefix):
    digest = hashlib.sha256(scenario.read_bytes()).hexdigest()
    lines = [
        "## Console verification",
        "",
        f"Synthetic [scenario]({prefix}scenario.json) · SHA-256 `{digest}`",
        "",
        "| Revision | Commit | Driver | Diagnostics |",
        "| --- | --- | --- | --- |",
    ]
    for side, result in results.items():
        status = "passed" if result["ok"] else "**failed**"
        diagnostic = result["diagnostics"]
        if (output / side / "result.json").is_file():
            diagnostic += f" · [result]({prefix}{side}/result.json)"
        lines.append(f"| {side} | `{revisions[side][:12]}` | {status} | {diagnostic} |")
    before, after = results["before"]["images"], results["after"]["images"]
    if before or after:
        lines.extend(
            [
                "",
                "| Checkpoint | Before | After | PNG bytes |",
                "| --- | --- | --- | --- |",
            ]
        )
        for name in dict.fromkeys([*before, *after]):
            cells = []
            images = []
            for side, names in [("before", before), ("after", after)]:
                if name not in names:
                    cells.append("—")
                    continue
                path = Path(side) / names[name]
                cells.append(f"![{side}]({prefix}{quote(path.as_posix())})")
                images.append(output / path)
            change = "—"
            if len(images) == 2:
                change = (
                    "identical"
                    if images[0].read_bytes() == images[1].read_bytes()
                    else "differ"
                )
            # WHY: A pipe in a checkpoint name would shift its artifact links into the wrong columns.
            label = re.sub(r"([^\w -])", r"\\\1", name.replace("\n", " "))
            lines.append(f"| {label} | {cells[0]} | {cells[1]} | {change} |")
    return "\n".join(lines) + "\n"


def main(argv=None, repo=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--base", default="origin/main", help="local base ref (default: origin/main)"
    )
    parser.add_argument(
        "--head", default="HEAD", help="local candidate ref (default: HEAD)"
    )
    parser.add_argument(
        "--script",
        required=True,
        type=Path,
        help="JSON scenario used for both revisions",
    )
    parser.add_argument(
        "--output", required=True, type=Path, help="new artifact directory"
    )
    parser.add_argument(
        "--artifact-url",
        type=artifact_url,
        help="HTTPS directory where these artifacts will be available to PR readers",
    )
    args = parser.parse_args(argv)
    repo = repo or Path(__file__).resolve().parents[1]
    output = args.output.resolve()
    revisions = {"before": commit(repo, args.base), "after": commit(repo, args.head)}
    contents = args.script.read_bytes()
    output.mkdir(parents=True, exist_ok=False)
    scenario = output / "scenario.json"
    scenario.write_bytes(contents)
    results = {}
    # WHY: Screenshots show the evidence root, so nesting it under the output
    # directory would publish the caller's local report path.
    with tempfile.TemporaryDirectory(prefix="rapid-console-") as workspace:
        scratch = Path(workspace) / "case"
        for side, revision in revisions.items():
            try:
                results[side] = run_side(repo, revision, scenario, output / side, scratch)
            except (
                OSError,
                ValueError,
                KeyError,
                TypeError,
                subprocess.CalledProcessError,
            ) as exc:
                print(f"{side}: {exc}", file=sys.stderr)
                results[side] = {
                    "ok": False,
                    "diagnostics": "See command output",
                    "images": {},
                }
    report = output / "summary.md"
    report.write_text(
        summary(output, revisions, results, scenario, args.artifact_url or ""),
        encoding="utf-8",
    )
    print(report)
    return 0 if all(result["ok"] for result in results.values()) else 1


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda signum, _frame: sys.exit(128 + signum))
    try:
        sys.exit(main())
    except (OSError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
