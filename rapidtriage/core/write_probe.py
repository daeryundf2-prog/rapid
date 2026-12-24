"""Whether a folder can be written, answered at once."""

from __future__ import annotations

import shutil
import uuid
from pathlib import Path

RESULT_PATH_LENGTH = 130
"""Characters of the folders and files a case run makes below its folder: without long paths Windows stops at 260."""


def probe_write(folder: Path) -> None:
    """Create and remove a folder with one small file in ``folder``; ``OSError`` says why it cannot be written."""
    # WHY: on Windows ``tempfile`` tries other names without end in an evidence folder that denies writing (WinError 5).
    probe = folder / f".rapidtriage-write-test-{uuid.uuid4().hex}".ljust(RESULT_PATH_LENGTH, "-")
    probe.mkdir()
    try:
        (probe / "probe").write_bytes(b"rapidtriage")
    finally:
        shutil.rmtree(probe, ignore_errors=True)
