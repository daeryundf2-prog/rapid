"""Contents of the portable ZIP in a release directory."""

from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path

PORTABLE_ZIP_NAME = "rapidtriage-portable.zip"
REQUIRED_ZIP_ENTRIES = (
    "README.md",
    "docs/rapidtriage-windows-quickstart.md",
    "docs/rapidtriage-known-limitations.md",
    "scripts/windows/start-rapidtriage.ps1",
    "scripts/windows/smoke-test-rapidtriage.ps1",
)


def build_windows_portable_mode_manifest(output_dir: Path) -> dict[str, object]:
    portable_zip = output_dir / PORTABLE_ZIP_NAME
    present = portable_zip.is_file()
    names: set[str] = set()
    if present:
        with zipfile.ZipFile(portable_zip) as archive:
            names = set(archive.namelist())
    return {
        "target_output": PORTABLE_ZIP_NAME,
        "portable_zip_present": present,
        "portable_zip_sha256": hashlib.sha256(portable_zip.read_bytes()).hexdigest() if present else "",
        "missing_zip_entries": [entry for entry in REQUIRED_ZIP_ENTRIES if entry not in names],
    }
