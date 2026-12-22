#!/usr/bin/env python3
"""Fail when an installed dependency has a known vulnerability (CI gate over pip-audit).

An advisory passes only when ``EXCEPTIONS`` names it for that package, no fixed release exists yet
and the vulnerable function is not used here. The exception ends by itself: once the advisory lists
a fixed version the gate fails again and names the version to install.

Usage:
    python scripts/audit-dependencies.py
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SHIPPED_PACKAGES = ("rapidtriage", "dashcam_tools")


@dataclass(frozen=True)
class AdvisoryException:
    """Accepts one advisory while the shipped code never mentions ``unused_symbol``."""

    package: str
    unused_symbol: str
    reason: str


EXCEPTIONS: Mapping[str, AdvisoryException] = {
    "CVE-2026-137940": AdvisoryException(
        package="pillow",
        unused_symbol="ImageMath",
        reason="integer divide/modulo in Pillow's ImageMath; decoding an image never reaches it",
    ),
}


def symbol_uses(symbol: str, root: Path = REPO_ROOT) -> list[str]:
    """``path:line`` of every mention of ``symbol`` in the shipped Python packages."""
    pattern = re.compile(rf"\b{re.escape(symbol)}\b")
    return [
        f"{path.relative_to(root).as_posix()}:{number}"
        for package in SHIPPED_PACKAGES
        for path in sorted((root / package).rglob("*.py"))
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if pattern.search(line)
    ]


def review_findings(dependencies: Iterable[Mapping[str, object]], root: Path = REPO_ROOT) -> tuple[list[str], list[str]]:
    """``(failures, accepted)``, one line per advisory of a pip-audit JSON ``dependencies`` list."""
    failures: list[str] = []
    accepted: list[str] = []
    for dependency in dependencies:
        for vuln in dependency.get("vulns") or ():
            names = [str(vuln["id"]), *map(str, vuln.get("aliases") or ())]
            label = f"{dependency['name']} {dependency['version']}: {names[0]}"
            fixes = ", ".join(map(str, vuln.get("fix_versions") or ()))
            if fixes:
                failures.append(f"{label} is fixed in {fixes}")
                continue
            exception = next((EXCEPTIONS[name] for name in names if name in EXCEPTIONS), None)
            if exception is None or exception.package != str(dependency["name"]).lower():
                failures.append(f"{label} has no fixed release and no reviewed exception")
                continue
            uses = symbol_uses(exception.unused_symbol, root)
            if uses:
                failures.append(f"{label} is reachable: {exception.unused_symbol} used at {', '.join(uses)}")
            else:
                accepted.append(f"{label} accepted: {exception.reason}")
    return failures, accepted


def main() -> int:
    result = subprocess.run(
        [sys.executable, "-m", "pip_audit", "--format=json", "--progress-spinner=off"],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    try:
        dependencies = json.loads(result.stdout)["dependencies"]
    except (json.JSONDecodeError, KeyError):
        print(f"pip-audit gave no report (exit {result.returncode}):\n{result.stderr}", file=sys.stderr)
        return 2
    failures, accepted = review_findings(dependencies)
    for line in accepted:
        print(line)
    for line in failures:
        print(f"FAIL {line}", file=sys.stderr)
    print(f"{len(dependencies)} dependencies, {len(failures)} blocking, {len(accepted)} accepted")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
