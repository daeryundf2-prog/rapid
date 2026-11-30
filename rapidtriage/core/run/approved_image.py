"""Keep the image readers' filename-based opens bound to approved input bytes."""

from __future__ import annotations

import os
import re
import shutil
import stat
import tempfile
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path

from ..approved_inputs import (
    FileIdentity,
    approve_path,
    approved_parent_fd,
    open_approved,
)
from ..disk_image import is_raw_image_path
from ..e01 import is_e01_path


def _segment_pattern(path: Path) -> str | None:
    if is_e01_path(path):
        return re.escape(path.stem) + re.escape(path.suffix[:-2]) + r"\d{2}"
    if is_raw_image_path(path) and path.suffix[1:].isdigit():
        return re.escape(path.stem) + r"\.\d+"
    # Split WIM images use install.swm, install2.swm, ... in the same directory.
    if path.suffix.lower() == ".swm":
        return re.escape(path.stem) + r"\d*\.swm"
    return None


def image_input_paths(path: Path) -> list[Path]:
    """The selected name and sibling image segments, without resolving a link."""
    pattern = _segment_pattern(path)
    if pattern is None:
        return [path]
    with approved_parent_fd(path) as directory:
        entries = os.listdir(directory if directory is not None else path.parent)
        # The requested case can differ from the directory entry on APFS or
        # NTFS. Use its actual name so segment discovery sees the same stem
        # and the private copy never creates the selected segment twice.
        if path.name not in entries:
            selected = approve_path(path)
            for name in entries:
                candidate = path.with_name(name)
                if name.casefold() == path.name.casefold() and approve_path(candidate) == selected:
                    path = candidate
                    break
    siblings = [
        path.with_name(name) for name in entries
        if name != path.name and name.startswith(path.stem) and re.fullmatch(pattern, name, re.IGNORECASE)
    ]
    return [path, *sorted(siblings)]


def check_approved_root(path: Path, expected: FileIdentity) -> None:
    current = approve_path(path)
    # A run may add its outputs below a folder. That changes the folder's
    # size and timestamp while it remains the exact same directory.
    if stat.S_ISDIR(expected[4]) and current[:2] == expected[:2] and current[4] == expected[4]:
        return
    if current != expected:
        raise OSError(f"Approved input changed: {path}")


@contextmanager
def approved_image(path: Path, identities: Mapping[str, FileIdentity], *, scratch: Path | None = None) -> Iterator[Path]:
    """Materialize only approved segments for readers that repeatedly open by filename."""
    members = image_input_paths(path)
    pattern = _segment_pattern(path)
    approved_members = {
        member for name in identities
        if (member := Path(name)) == path or (
            pattern and member.parent == path.parent and member.name.startswith(path.stem)
            and re.fullmatch(pattern, member.name, re.IGNORECASE)
        )
    }
    if set(members) != approved_members:
        raise OSError(f"Approved image segment set changed: {path}")
    with tempfile.TemporaryDirectory(prefix="rapidtriage-image-", dir=scratch) as folder:
        dest = Path(folder)
        if sum(identities[str(member)][2] for member in members) > shutil.disk_usage(dest).free:
            raise OSError(f"Insufficient space for verified image copy: {path}")
        for member in members:
            expected = identities[str(member)]
            with open_approved(member, expected) as source, (dest / member.name).open("xb") as target:
                shutil.copyfileobj(source, target, length=1024 * 1024)
            os.utime(dest / member.name, ns=(expected[3], expected[3]))
        yield dest / path.name
        if set(image_input_paths(path)) != approved_members:
            raise OSError(f"Approved image segment set changed: {path}")
        for member in members:
            check_approved_root(member, identities[str(member)])
