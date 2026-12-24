"""SHA256SUMS of a release directory."""

from __future__ import annotations

import fnmatch
import hashlib
import sys
from pathlib import Path

WINDOWS_BUNDLE_NAME = "rapidtriage-<version>-windows-x64.zip"
# WHY: sign-release.py writes its manifest over SHA256SUMS afterwards, so the two formats cannot hold each other's digest.
NOT_IN_SHA256SUMS = frozenset({"SHA256SUMS", "release-signature-manifest.json"})


def is_windows_bundle(name: object) -> bool:
    """Whether a release file is the ZIP of ``scripts/build-windows-bundle.py``."""
    return fnmatch.fnmatch(str(name or ""), WINDOWS_BUNDLE_NAME.replace("<version>", "*"))


def write_sha256s(output_dir: Path) -> None:
    checksum_path = output_dir / "SHA256SUMS"
    rows: list[str] = []
    for path in sorted(output_dir.iterdir()):
        if not path.is_file() or path.name in NOT_IN_SHA256SUMS:
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        rows.append(f"{digest}  {path.name}")
    checksum_path.write_text("\n".join(rows) + ("\n" if rows else ""), encoding="utf-8")


def verify_sha256s(output_dir: Path) -> int:
    checksum_path = output_dir / "SHA256SUMS"
    if not checksum_path.is_file():
        print(f"Missing checksum file: {checksum_path}", file=sys.stderr)
        return 1

    failures: list[str] = []
    listed: set[str] = set()
    for raw_line in checksum_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            expected, name = line.split(None, 1)
        except ValueError:
            failures.append(f"Malformed checksum row: {raw_line}")
            continue
        name = name.strip()
        listed.add(name)
        path = output_dir / name
        if not path.is_file():
            failures.append(f"Missing artifact: {name}")
            continue
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual.lower() != expected.lower():
            failures.append(f"Checksum mismatch: {name}")
    failures.extend(f"Artifact not listed in SHA256SUMS: {name}" for name in unlisted_artifacts(output_dir, listed))
    if not listed:
        failures.append("SHA256SUMS lists no artifacts")

    if failures:
        for failure in failures:
            print(failure, file=sys.stderr)
        return 1
    print(f"Verified {len(listed)} SHA256 checksums in {checksum_path}")
    return 0


def unlisted_artifacts(output_dir: Path, listed: set[str]) -> list[str]:
    """Files of a release directory that its ``SHA256SUMS`` does not name."""
    return sorted({path.name for path in output_dir.iterdir() if path.is_file()} - listed - NOT_IN_SHA256SUMS)
