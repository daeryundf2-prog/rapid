"""Content hashes, evidence slot matrix and SHA256SUMS of a release directory."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import sys
from collections.abc import Mapping
from pathlib import Path

WINDOWS_BUNDLE_NAME = "rapidtriage-<version>-windows-x64.zip"


def is_windows_bundle(name: object) -> bool:
    """Whether a release file is the ZIP of ``scripts/build-windows-bundle.py``."""
    return fnmatch.fnmatch(str(name or ""), WINDOWS_BUNDLE_NAME.replace("<version>", "*"))


def is_python_distribution(name: object) -> bool:
    return str(name or "").endswith((".whl", ".tar.gz"))


def write_sha256s(output_dir: Path) -> None:
    checksum_path = output_dir / "SHA256SUMS"
    rows: list[str] = []
    for path in sorted(output_dir.iterdir()):
        if not path.is_file() or path.name == checksum_path.name:
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        rows.append(f"{digest}  {path.name}")
    checksum_path.write_text("\n".join(rows) + ("\n" if rows else ""), encoding="utf-8")


def stable_release_sha256(payload: object) -> str:
    return hashlib.sha256(json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def release_file_hash_entry(path: Path) -> dict[str, object]:
    if not path.is_file():
        return {"name": path.name, "present": False, "size_bytes": 0, "sha256": ""}
    return {
        "name": path.name,
        "present": True,
        "size_bytes": path.stat().st_size,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }


def release_artifact_hash_entry(path: Path) -> dict[str, object]:
    entry = release_file_hash_entry(path)
    return {
        "name": entry["name"],
        "size_bytes": entry["size_bytes"],
        "sha256": entry["sha256"],
    }


def sorted_unique_strings(values: list[object]) -> list[str]:
    return sorted({str(value) for value in values if str(value)})


def blocker_list(payload: object) -> list[str]:
    if not isinstance(payload, Mapping):
        return []
    blockers = payload.get("blockers")
    if isinstance(blockers, list):
        return sorted_unique_strings(blockers)
    return []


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

    if failures:
        for failure in failures:
            print(failure, file=sys.stderr)
        return 1
    print(f"Verified {checked} SHA256 checksums in {checksum_path}")
    return 0
