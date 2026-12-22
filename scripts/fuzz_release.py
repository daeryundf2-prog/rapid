"""Exercise a release with bounded synthetic known-answer cases.

Run .venv/bin/python scripts/fuzz_release.py --minutes 30 after building.
The worker checks its budget between cases. A supervisor gives the last case
five seconds to finish. To exercise a wheel, put its installation directory on
PYTHONPATH ahead of the editable checkout.

Every run writes to a fresh directory under .venv/fuzz-findings/. Exit 0
means all selected checks passed, 1 means there are reviewable regressions,
and 2 means the campaign could not complete. The input domain consists of
well-formed records generated from 16-bit field values. Parser process errors
and timeouts are recorded in the worker log and incomplete.md.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import re
import runpy
import signal
import subprocess
import sys
import time
import traceback
import unittest
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from tempfile import TemporaryDirectory, mkdtemp

ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(ROOT))

GARDEN = (
    "src/commands/verdict.property.test.ts",
    "src/features/grid/visibleSelection.property.test.tsx",
    "src/features/views/timelineDrilldown.property.test.tsx",
)


def mismatch(check: Callable[[int], None], value: int) -> tuple[int, str] | None:
    """Recognize assertions at the fixture oracle, keeping separate checks distinct."""
    try:
        check(value)
    except AssertionError as exc:
        frames = traceback.extract_tb(exc.__traceback__)
        for frame in reversed(frames):
            if (
                frame.filename == check.__code__.co_filename
                and frame.name == check.__name__
            ):
                return frame.lineno, str(exc)
            if "unittest" not in Path(frame.filename).parts:
                raise
        raise
    return None


def reduce_value(check, value: int, line: int, deadline: float) -> int:
    # WHY: A different assertion can fail on smaller input bytes and describe a different parser defect.
    for candidate in range(min(value, 16)):
        if time.monotonic() >= deadline:
            return value
        failure = mismatch(check, candidate)
        if failure and failure[0] == line:
            return candidate
    while time.monotonic() < deadline:
        previous = value
        for bit in reversed(range(value.bit_length())):
            candidate = value & ~(1 << bit)
            if candidate == value or time.monotonic() >= deadline:
                continue
            failure = mismatch(check, candidate)
            if failure and failure[0] == line:
                value = candidate
        if value == previous:
            break
    return value


def package_sha256(package: Path) -> str:
    """Hash package-relative names and contents, including runtime data and native modules."""
    digest = hashlib.sha256()
    for path in sorted(package.rglob("*")):
        relative = path.relative_to(package)
        if "__pycache__" in relative.parts or not path.is_file():
            continue
        file_hash = hashlib.sha256()
        with path.open("rb") as source:
            for block in iter(lambda: source.read(1024 * 1024), b""):
                file_hash.update(block)
        digest.update(relative.as_posix().encode("utf-8") + b"\0" + file_hash.digest())
    return digest.hexdigest()


def package_receipt() -> dict[str, str]:
    import rapidtriage

    path = Path(rapidtriage.__file__).resolve()
    return {"package_file": str(path), "package_sha256": package_sha256(path.parent)}


def save_case(
    folder: Path, name: str, check, value: int, line: int, deadline: float,
    *, receipt: dict[str, str] | None = None,
) -> None:
    reduced = reduce_value(check, value, line, deadline)
    failure = mismatch(check, reduced)
    if failure is None or failure[0] != line:
        raise RuntimeError(f"{name} assertion at line {line} did not repeat")
    stem = f"{name}_{line}"
    test = f"test_release_{stem}.py"
    (folder / test).write_text(
        f"import unittest\n\nfrom tests.release_properties import {name}\n\n\n"
        f"class ReleaseRegression(unittest.TestCase):\n"
        f"    def test_{stem}(self):\n        {name}({reduced})\n",
        encoding="utf-8",
    )
    # WHY: The local receipt identifies the campaign installation even after the unittest is copied.
    (folder / "release-package.json").write_text(
        json.dumps(receipt if receipt is not None else package_receipt()) + "\n", encoding="utf-8"
    )
    test_path = folder / test
    replay_path = test_path.relative_to(ROOT) if test_path.is_relative_to(ROOT) else test_path
    (folder / f"{stem}.md").write_text(
        f"# {name} decoded-value mismatch\n\n"
        f"The synthetic input with field value {value} failed the known-answer check "
        f"at `tests/release_properties.py` line {line}. The reduced value is {reduced}.\n\n"
        f"```text\n{failure[1]}\n```\n\nFrom the checkout root, replay the recorded package with "
        f'`.venv/bin/python scripts/fuzz_release.py --replay "{replay_path.as_posix()}"`.\n',
        encoding="utf-8",
    )


def replay_case(test: Path) -> int:
    receipt = json.loads(test.with_name("release-package.json").read_text(encoding="utf-8"))
    expected = Path(receipt["package_file"]).resolve(strict=True)
    if not receipt.get("package_sha256"):
        raise ValueError("The campaign receipt has no package content digest")
    if package_sha256(expected.parent) != receipt["package_sha256"]:
        raise ValueError("The campaign package contents changed")
    sys.path.insert(0, str(expected.parent.parent))
    import rapidtriage

    actual = Path(rapidtriage.__file__).resolve()
    if actual != expected:
        raise RuntimeError(f"Replay loaded {actual}, expected the campaign package {expected}")
    sys.path.insert(0, str(ROOT))
    regression = runpy.run_path(str(test))["ReleaseRegression"]
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(regression)
    result = unittest.TextTestRunner().run(suite)
    return int(not result.wasSuccessful())


def check_console(folder: Path, deadline: float) -> tuple[list[str], int]:
    frontend = ROOT / "frontend"
    checked = []
    findings = 0
    for name in GARDEN:
        source = frontend / name
        if not source.is_file():
            continue
        runner = frontend / "node_modules" / "vitest" / "vitest.mjs"
        if not runner.is_file():
            raise RuntimeError(
                "LT-GARDEN properties are present. Install frontend dev dependencies."
            )
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Budget expired before all console targets ran")
        cmd = [
            "node",
            str(runner),
            "run",
            name,
            "--no-file-parallelism",
            "--maxWorkers=1",
            "--reporter=json",
            "--outputFile",
            str(folder / "console-result.json"),
        ]
        proc = subprocess.run(cmd, cwd=frontend, timeout=remaining, check=False)
        report = folder / "console-result.json"
        if not report.is_file():
            raise RuntimeError(
                f"Console target {name} exited {proc.returncode} without a report"
            )
        data = json.loads(report.read_text(encoding="utf-8"))
        report.unlink()
        if (
            data["numTotalTests"] == 0
            or data["numPassedTests"] + data["numFailedTests"] != data["numTotalTests"]
        ):
            raise RuntimeError(f"Console target {name} did not run all tests")
        checked.append(name)
        if proc.returncode == 0 and data["numFailedTests"] == 0:
            continue
        messages = [
            msg
            for suite in data["testResults"]
            for test in suite["assertionResults"]
            for msg in test.get("failureMessages", [])
        ]
        replay = re.search(
            r'seed:\s*(-?\d+),\s*path:\s*"([\d:]*)"', "\n".join(messages)
        )
        if not replay:
            raise RuntimeError(
                f"Console target {name} failed without a fast-check replay path"
            )
        seed, path = replay.groups()
        original = source.read_text(encoding="utf-8")
        case, count = re.subn(
            r"\bseed:\s*-?\d+,",
            f'seed: {seed}, path: "{path}", endOnFailure: true,',
            original,
        )
        if count != 1:
            raise RuntimeError(f"Could not insert a deterministic replay in {name}")
        regression = source.name.replace(".property.", ".regression.")
        (folder / regression).write_text(case, encoding="utf-8")
        (folder / (regression + ".md")).write_text(
            f"# Console property failure\n\nFast-check shrank the failure in `{name}`. "
            f"Seed {seed}, path `{path}`. Copy `{regression}` beside that test and run "
            f"`npm test -- {regression}` from `frontend/`.\n",
            encoding="utf-8",
        )
        findings += 1
    return checked, findings


def campaign(minutes: float, seed: int, folder: Path) -> int:
    import rapidtriage

    receipt = package_receipt()
    # WHY: The checkout supplies the known-answer bytes even when the installed package ships its own tests.
    sys.path.insert(0, str(ROOT))
    from tests.release_properties import TARGETS

    started = time.monotonic()
    deadline = started + minutes * 60
    checked, console_findings = check_console(folder, deadline)
    counts: Counter[str] = Counter()
    seen = set()
    rng = random.Random(seed)
    rounds = 0
    print(f"Testing {rapidtriage.__file__} with seed {seed}", flush=True)
    while time.monotonic() < deadline:
        for name, check in TARGETS.items():
            if time.monotonic() >= deadline:
                break
            value = (0, 65535)[rounds] if rounds < 2 else rng.randrange(65536)
            failure = mismatch(check, value)
            counts[name] += 1
            if failure and (name, failure[0]) not in seen:
                save_case(folder, name, check, value, failure[0], deadline, receipt=receipt)
                seen.add((name, failure[0]))
        rounds += 1
    if set(counts) != set(TARGETS):
        raise TimeoutError("Budget expired before every parser ran")
    summary = dict(
        seed=seed,
        elapsed_seconds=round(time.monotonic() - started, 3),
        cases=dict(counts),
        console=checked,
        findings=len(seen) + console_findings,
    )
    (folder / "summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(summary), flush=True)
    return int(summary["findings"] > 0)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--minutes", type=float, default=30.0)
    parser.add_argument("--seed", type=int, default=3301)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        # WHY: lets a test isolate its campaign's run-* folder from a shared .venv/fuzz-findings path (N22 evidence).
        help="Where campaign directories (run-*) are written; defaults to .venv/fuzz-findings under the checkout",
    )
    parser.add_argument("--replay", type=Path, metavar="TEST", help="Replay a generated regression against its recorded package")
    args = parser.parse_args()
    if args.replay:
        try:
            return replay_case(args.replay)
        except (OSError, ValueError, ImportError, KeyError, RuntimeError) as exc:
            parser.exit(2, f"Cannot replay campaign finding: {exc}\n")
    if not math.isfinite(args.minutes * 60) or args.minutes <= 0:
        parser.error("--minutes must be finite and positive")
    output = args.output_dir.resolve() if args.output_dir is not None else ROOT / ".venv" / "fuzz-findings"
    if args.worker:
        folder = Path.cwd()
        if folder.parent != output or not folder.name.startswith("run-"):
            parser.error("worker requires a campaign directory")
        return campaign(args.minutes, args.seed, folder)
    output.mkdir(parents=True, exist_ok=True)
    folder = Path(mkdtemp(prefix="run-", dir=output))
    label = folder.relative_to(ROOT) if folder.is_relative_to(ROOT) else folder
    print(f"Campaign directory {label}", flush=True)
    try:
        cmd = [
            sys.executable,
            str(Path(__file__).resolve()),
            "--worker",
            "--output-dir",
            str(output),
            "--minutes",
            str(args.minutes),
            "--seed",
            str(args.seed),
        ]
        with (
            (folder / "worker.log").open("w", encoding="utf-8") as log,
            TemporaryDirectory(dir=folder) as scratch,
        ):
            proc = subprocess.Popen(
                cmd,
                cwd=folder,
                env={**os.environ, "TMPDIR": scratch, "TEMP": scratch, "TMP": scratch},
                stdout=log,
                stderr=subprocess.STDOUT,
                start_new_session=os.name == "posix",
            )
            try:
                # WHY: the worker hashes every package byte before its campaign time starts; a busy machine needs seconds for that.
                status = proc.wait(timeout=args.minutes * 60 + 30)
            finally:
                # WHY: A surviving helper could keep writing campaign artifacts after the supervisor exits.
                if os.name == "posix":
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                elif proc.poll() is None:
                    subprocess.run(
                        ["taskkill", "/PID", str(proc.pid), "/T", "/F"], check=False
                    )
                proc.wait()
        summary = folder / "summary.json"
        if status in (0, 1) and summary.is_file():
            print(summary.read_text(encoding="utf-8"))
            return status
        diagnostic = (
            f"Worker exited with status {status}. See worker.log for the diagnostic."
        )
    except (OSError, subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
        diagnostic = f"{type(exc).__name__}: {exc}"
    (folder / "incomplete.md").write_text(
        f"# Incomplete campaign\n\n{diagnostic}\n", encoding="utf-8"
    )
    print(diagnostic, file=sys.stderr)
    return 2


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    raise SystemExit(main())
