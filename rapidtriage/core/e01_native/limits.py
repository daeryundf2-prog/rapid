"""File caps and the free-space reserve of native extraction."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

# File cap policy (allocated tree and deleted-record sweep each get the cap):
# the default is sized from the volume's $MFT record count, so a normal volume
# is recovered completely. A fixed 200k cap left most entries of a full Windows
# volume unrecovered, in directory-walk order (whatever came late in the walk
# was simply missing). MAX_NATIVE_EXTRACT_FILES is the floor
# (and the cap when the $MFT size cannot be read); NATIVE_EXTRACT_FILES_CEILING
# bounds a corrupt or absurd $MFT size. The real resource bound is disk space:
# extraction stops writing once the output drive would drop below
# RAPIDTRIAGE_NATIVE_MIN_FREE_GB (default 20 GB, left for the later stages).
# RAPIDTRIAGE_NATIVE_MAX_EXTRACT_FILES still sets a fixed cap (quick triage).
MAX_NATIVE_EXTRACT_FILES = 200_000
NATIVE_EXTRACT_FILES_CEILING = 4_000_000
NATIVE_MAX_EXTRACT_FILES_ENV = "RAPIDTRIAGE_NATIVE_MAX_EXTRACT_FILES"
NATIVE_MIN_FREE_GB_ENV = "RAPIDTRIAGE_NATIVE_MIN_FREE_GB"
DEFAULT_NATIVE_MIN_FREE_BYTES = 20 << 30
# Free space is re-read after this many files or bytes (and before any file the estimate cannot fit).
SPACE_CHECK_EVERY_FILES = 256
SPACE_CHECK_EVERY_BYTES = 1 << 30


def native_extract_file_limit_override() -> int | None:
    """The fixed cap set through ``RAPIDTRIAGE_NATIVE_MAX_EXTRACT_FILES`` (``None`` when unset/invalid)."""
    raw = os.environ.get(NATIVE_MAX_EXTRACT_FILES_ENV, "").strip()
    if raw:
        try:
            value = int(raw)
            if value > 0:
                return value
        except ValueError:
            pass
    return None


def native_extract_file_limit(mft_records: int = 0) -> int:
    """Active per-image extraction cap: the env override, else sized from the $MFT record count."""
    override = native_extract_file_limit_override()
    if override is not None:
        return override
    return min(NATIVE_EXTRACT_FILES_CEILING, max(MAX_NATIVE_EXTRACT_FILES, int(mft_records)))


def native_min_free_bytes() -> int:
    """Free space extraction leaves on the output drive (``RAPIDTRIAGE_NATIVE_MIN_FREE_GB``)."""
    raw = os.environ.get(NATIVE_MIN_FREE_GB_ENV, "").strip()
    if raw:
        try:
            value = float(raw)
            if value >= 0:
                return int(value * (1 << 30))
        except ValueError:
            pass
    return DEFAULT_NATIVE_MIN_FREE_BYTES


class ExtractSpaceGuard:
    """Stops native extraction from filling the output drive.

    ``allows(size)`` keeps a running free-space estimate (re-read every
    ``SPACE_CHECK_EVERY_FILES`` files / ``SPACE_CHECK_EVERY_BYTES`` bytes and
    before a file the estimate cannot fit). Once a file would leave less than
    ``reserve`` bytes free, nothing more is written (``tripped``).
    """

    def __init__(self, directory: Path, reserve: int) -> None:
        self.directory = directory
        self.reserve = reserve
        self.free = self._probe()
        self.free_at_start = self.free
        self.tripped = False
        self._files = 0
        self._bytes = 0

    def _probe(self) -> int:
        probe = self.directory
        while not probe.exists() and probe.parent != probe:
            probe = probe.parent
        try:
            return int(shutil.disk_usage(probe).free)
        except OSError:
            return -1  # unknown: the guard does not block

    def has_room(self, size: int, *, replacing: Path) -> bool:
        """Whether ``size`` bytes written over ``replacing`` fit on the drive at all, the reserve included; also when it does not say how much is
        free."""
        held = replacing.stat().st_size if replacing.is_file() else 0
        return not 0 <= self._probe() < size - held

    def allows(self, size: int) -> bool:
        if self.tripped:
            return False
        if self.free < 0:
            return True  # free space unreadable at start: not guarded
        if self._files >= SPACE_CHECK_EVERY_FILES or self._bytes >= SPACE_CHECK_EVERY_BYTES or self.free - size < self.reserve:
            probed = self._probe()
            if probed >= 0:
                self.free = probed
            self._files = self._bytes = 0
        if self.free - size < self.reserve:
            self.tripped = True
            return False
        self._files += 1
        self._bytes += size
        self.free -= size
        return True
