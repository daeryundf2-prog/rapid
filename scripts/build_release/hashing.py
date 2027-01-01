"""SHA256SUMS of a release directory."""

from __future__ import annotations

import fnmatch
import hashlib
import sys
from pathlib import Path

WINDOWS_BUNDLE_NAME = "rapidtriage-<version>-windows-x64.zip"


def is_windows_bundle(name: object) -> bool:
    """Whether a release file is the ZIP of ``scripts/build-windows-bundle.py``."""
    return fnmatch.fnmatch(str(name or ""), WINDOWS_BUNDLE_NAME.replace("<version>", "*"))


def write_sha256s(output_dir: Path) -> None:
    checksum_path = output_dir / "SHA256SUMS"
    rows: list[str] = []
    for path in sorted(output_dir.iterdir()):
        if not path.is_file() or path.name == checksum_path.name:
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
    checked = 0
    for raw_line in checksum_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            expected, name = line.split(None, 1)
        except ValueError:
            failures.append(f"Malformed checksum row: {raw_line}")
            continue
        path = output_dir / name.strip()
        if not path.is_file():
            failures.append(f"Missing artifact: {name.strip()}")
            continue
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        checked += 1
        if actual.lower() != expected.lower():
            failures.append(f"Checksum mismatch: {name.strip()}")

    if not checked and not failures:
        failures.append(f"No artifact is listed in {checksum_path}")
    if failures:
        for failure in failures:
            print(failure, file=sys.stderr)
        return 1
    print(f"Verified {checked} SHA256 checksums in {checksum_path}")
    return 0
