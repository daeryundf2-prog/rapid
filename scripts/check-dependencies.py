#!/usr/bin/env python3
from __future__ import annotations

# Force UTF-8 stdio so JSON output with non-ASCII evidence text (e.g.
# Korean filenames) survives Windows consoles whose default codec is cp1252.
import sys as _sys

if hasattr(_sys.stdout, "reconfigure"):
    _sys.stdout.reconfigure(encoding="utf-8")
if hasattr(_sys.stderr, "reconfigure"):
    _sys.stderr.reconfigure(encoding="utf-8")

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


def run_pip_module(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", *args], text=True, encoding="utf-8", errors="replace", capture_output=True, check=False
    )


def parse_pip_audit_rows(stdout: str) -> list[dict[str, object]] | None:
    """Dependency rows of a pip-audit JSON report; ``None`` when the scan produced no report."""
    try:
        report = json.loads(stdout)
    except ValueError:
        return None
    rows = report.get("dependencies") if isinstance(report, dict) else None
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Record the installed packages and their known vulnerabilities")
    parser.add_argument("--output", default="dependency-monitoring.json", help="JSON output path")
    args = parser.parse_args(argv)

    output = Path(args.output).expanduser().resolve()
    pip_list = run_pip_module("pip", "list", "--format=json")
    pip_audit = run_pip_module("pip_audit", "--format=json")
    audited = parse_pip_audit_rows(pip_audit.stdout)
    payload = {
        "command": "dependency-monitoring",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "python": sys.executable,
        "pip_list": {
            "return_code": pip_list.returncode,
            "packages": json.loads(pip_list.stdout) if pip_list.returncode == 0 and pip_list.stdout.strip() else [],
            "error": pip_list.stderr.strip(),
        },
        "vulnerability_scan": {
            "tool": "pip-audit",
            "available": audited is not None,
            "vulnerability_count": None if audited is None else sum(len(row.get("vulns") or ()) for row in audited),
            "return_code": pip_audit.returncode,
            "raw_output": pip_audit.stdout[:20000],
            "error": pip_audit.stderr[:4000],
            "release_policy": "Block release on known exploitable high/critical dependency issues unless a documented exception is approved.",
        },
        "commercial_claim_allowed": False,
    }
    output.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote dependency monitoring baseline: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
