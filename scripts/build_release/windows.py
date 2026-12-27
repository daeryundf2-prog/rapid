"""Contents of the Windows bundle in a release directory."""

from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path

from .hashing import WINDOWS_BUNDLE_NAME, is_windows_bundle

REQUIRED_ZIP_ENTRIES = (
    "start-rapidtriage.bat",
    "check-rapidtriage.bat",
    "rapidtriage.bat",
    "app/launcher.py",
    "app/python/python.exe",
    "app/site-packages/rapidtriage/__init__.py",
    "docs/rapidtriage-windows-quickstart.md",
    "THIRD-PARTY-NOTICES.txt",
    "처음 쓰는 분께.txt",
    "SHA256SUMS",
)


def build_windows_portable_mode_manifest(output_dir: Path) -> dict[str, object]:
    """What the Windows bundle in ``output_dir`` contains; every value is empty when none was built."""
    bundle = next((path for path in sorted(output_dir.glob("*.zip")) if is_windows_bundle(path.name)), None)
    names: set[str] = set()
    if bundle:
        with zipfile.ZipFile(bundle) as archive:
            names = {name.partition("/")[2] for name in archive.namelist()}
    return {
        "target_output": WINDOWS_BUNDLE_NAME,
        "portable_zip": bundle.name if bundle else "",
        "portable_zip_present": bundle is not None,
        "portable_zip_sha256": hashlib.sha256(bundle.read_bytes()).hexdigest() if bundle else "",
        "missing_zip_entries": [entry for entry in REQUIRED_ZIP_ENTRIES if entry not in names],
    }
