from __future__ import annotations

import datetime as dt
from collections.abc import Iterator
from pathlib import Path

from ...core.evidence_volumes import windows_volumes
from ...core.sqlite_snapshot import (
    open_sqlite_snapshot,  # noqa: F401 - re-exported for artifact modules.
)
from ..review import (
    build_forensic_review,  # noqa: F401 - re-exported for Windows artifact modules.
)

WINDOWS_USERS_DIRNAME = "Users"
# WHY: an evidence timestamp outside 1980-01-01 .. 2100-01-01 comes from a wrong unit or damaged bytes.
PLAUSIBLE_UNIX_SECONDS = (315_532_800, 4_102_444_800)
WINDOWS_PROFILE_PARENTS = frozenset({"users", "documents and settings"})
WINDOWS_PROFILE_APPDATA = frozenset({"appdata", "application data", "local settings"})


def iter_windows_user_homes(root: Path) -> Iterator[Path]:
    """Profile folders of every Windows volume in ``root``, or ``root`` itself when it is a profile."""
    found = False
    for volume in windows_volumes(root):
        users_dir = volume.path / WINDOWS_USERS_DIRNAME
        if not users_dir.is_dir():
            users_dir = volume.path / "Documents and Settings"
        if not users_dir.is_dir():
            continue
        found = True
        for candidate in sorted(users_dir.iterdir(), key=lambda item: item.name.lower()):
            if candidate.is_dir():
                yield candidate
    if found:
        return

    if (root / "AppData").is_dir() or (root / "Application Data").is_dir():
        yield root


def evidence_profile_folder(path: Path, root: Path) -> Path | None:
    r"""Profile folder (``Users\<name>``) that holds ``path``, counted from the evidence ``root``; None when unknown.

    The place of an evidence copy (``C:\Users\<examiner>\case``) names the examiner, not the evidence user. The
    path above the root counts only when the root itself is a ``Users`` folder, a profile, or part of a
    profile's ``AppData`` other than ``Temp`` and RapidTriage's own folder, where evidence copies are unpacked.
    """
    try:
        below = path.relative_to(root).parts
    except ValueError:
        return None
    for index, part in enumerate(below[:-2]):
        if part.lower() in WINDOWS_PROFILE_PARENTS:
            return root.joinpath(*below[: index + 2])
    above = [part.lower() for part in root.parts]
    for index in range(len(above) - 1, -1, -1):
        if above[index] in WINDOWS_PROFILE_PARENTS:
            inner = above[index + 2 :]
            if inner and (inner[0] not in WINDOWS_PROFILE_APPDATA or not {"temp", "rapidtriage"}.isdisjoint(inner)):
                return None
            parts = (*root.parts, *below)
            return Path(*parts[: index + 2]) if index + 2 < len(parts) else None
    return None


def isoformat_from_timestamp(timestamp: float | None) -> str | None:
    if timestamp in (None, 0, ""):
        return None
    try:
        return dt.datetime.fromtimestamp(float(timestamp), dt.timezone.utc).isoformat()
    except (OverflowError, OSError, TypeError, ValueError):
        return None


def isoformat_from_unix_micros(value: int | None) -> str | None:
    if value in (None, 0):
        return None
    try:
        timestamp = float(value) / 1_000_000
    except (TypeError, ValueError):
        return None
    return isoformat_from_timestamp(timestamp)


def isoformat_from_webkit_micros(value: int | None) -> str | None:
    if value in (None, 0):
        return None
    try:
        base = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
        moment = base + dt.timedelta(microseconds=int(value))
    except (OverflowError, TypeError, ValueError):
        return None
    return moment.isoformat()
