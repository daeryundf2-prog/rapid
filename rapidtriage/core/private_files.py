"""Files only the account running Rapid may read: the run list, the workspace case DB and their logs.

They name evidence paths, cases and people. On POSIX they are created with mode 0600, and an
existing one that other accounts can read loses that access when it is opened. Windows keeps the
access list the file inherits from its folder.
"""

from __future__ import annotations

import logging
import os
import stat
from pathlib import Path

LOGGER = logging.getLogger(__name__)
OWNER_ONLY = 0o600


def restrict_to_owner(path: Path) -> None:
    """Take the access of other accounts to an existing ``path`` away; a refusal is logged, never raised."""
    if os.name == "nt":
        return
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            os.chmod(path, mode & 0o700)
    except FileNotFoundError:
        return
    except OSError as exc:
        LOGGER.warning("%s could not be made owner-only: %s", path, exc)


def ensure_owner_only(path: Path) -> None:
    """Create ``path`` empty and owner-only, or restrict the file that is already there."""
    if os.name == "nt":
        return
    try:
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, OWNER_ONLY))
    except FileExistsError:
        restrict_to_owner(path)
