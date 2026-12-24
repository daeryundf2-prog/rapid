"""release-manifest.json: what was built, from which commit, with which claims."""

from __future__ import annotations

import hashlib
import json
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from .hashing import NOT_IN_SHA256SUMS


def write_release_manifest(output_dir: Path, repo: Path) -> None:
    artifacts = [
        {
            "name": path.name,
            "size_bytes": path.stat().st_size,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }
        for path in sorted(output_dir.iterdir())
        if path.is_file() and path.name not in {*NOT_IN_SHA256SUMS, "release-manifest.json"}
    ]
    manifest = {
        "name": "rapidtriage-release",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "git_commit": git_value(repo, ["rev-parse", "HEAD"]),
        "git_branch": git_value(repo, ["rev-parse", "--abbrev-ref", "HEAD"]),
        "python": {
            "executable": sys.executable,
            "version": platform.python_version(),
            "platform": platform.platform(),
        },
        "artifacts": artifacts,
        "commercial_claim_allowed": False,
        "limitations_document": "docs/rapidtriage-known-limitations.md",
        "required_followup_evidence": [
            "Windows smoke output folder",
            "macOS/Linux smoke output folder",
            "Windows Authenticode signature verification when distributing signed binaries",
            "macOS codesign/notarization/Gatekeeper verification when distributing app packages",
        ],
    }
    (output_dir / "release-manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def git_value(repo: Path, args: list[str]) -> str | None:
    result = subprocess.run(
        ["git", *args], cwd=repo, text=True, encoding="utf-8", errors="replace", capture_output=True, check=False
    )
    if result.returncode != 0:
        return None
    return result.stdout.strip()
