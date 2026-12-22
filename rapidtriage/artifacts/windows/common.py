from __future__ import annotations

import datetime as dt
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

from ...core.models import ArtifactRecord
from ...core.sqlite_snapshot import (
    open_sqlite_snapshot,  # noqa: F401 - re-exported for artifact modules.
)
from .._coverage import collect_homes
from ..review import (
    build_forensic_review,  # noqa: F401 - re-exported for Windows artifact modules.
)

WINDOWS_USERS_DIRNAME = "Users"


def _user_home_candidates(root: Path) -> list[Path]:
    """Entries of the profile folder (or ``root`` itself when it is one profile), not checked to be folders."""
    users_dir = root / WINDOWS_USERS_DIRNAME
    if not users_dir.is_dir():
        users_dir = root / "Documents and Settings"
    if users_dir.is_dir():
        return sorted(users_dir.iterdir(), key=lambda item: item.name.lower())
    if (root / "AppData").is_dir() or (root / "Application Data").is_dir():
        return [root]
    return []


def iter_windows_user_homes(root: Path) -> Iterator[Path]:
    """User profile folders of ``root``; one that cannot be checked is left out.

    A collector that yields rows uses :func:`collect_user_homes`, which reports it instead.
    """
    for candidate in _user_home_candidates(root):
        try:
            is_home = candidate.is_dir()
        except OSError:
            continue
        if is_home:
            yield candidate


def collect_user_homes(
    provider: str, root: Path, collect_home: Callable[[Path], Iterable[ArtifactRecord]]
) -> Iterator[ArtifactRecord]:
    """``collect_home`` rows of every Windows profile; an unreadable profile gives one row and the next user follows."""
    return collect_homes(provider, root / WINDOWS_USERS_DIRNAME, lambda: _user_home_candidates(root), collect_home)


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
