"""Keep the image readers bound to the approved evidence segments.

The readers (libewf, ewfmount, Sleuth Kit, 7-Zip, qemu-img) open the image by
file name, so they cannot be handed a pinned descriptor. They read the
original segments in place; every segment's identity (device, inode, size,
mtime, type) is checked against the approval right before and right after the
reader runs, so a replaced or appended segment fails the run instead of being
reported as the approved evidence. Nothing is copied: an evidence image can be
larger than any scratch disk, a copy survives a killed process, and checkpoints
stay bound to the evidence's own segment paths.
"""

from __future__ import annotations

import functools
import os
import re
import stat
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path

from ..approved_inputs import (
    FileIdentity,
    approve_path,
    approved_parent_fd,
)
from ..disk_image import is_raw_image_path
from ..e01 import is_e01_path

_EWF_LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def ewf_segment_suffixes(selected_suffix: str) -> Iterator[str]:
    """EnCase segment extensions after ``.E01`` / ``.Ex01``, in order.

    ``E01``-``E99``, then ``EAA``-``EZZ``, ``FAA``-``FZZ``, ... ``ZZZ`` (``Ex01``-``Ex99``,
    ``ExAA``-``ExZZ``, ``FxAA``, ... for the Ex family), as libewf names them.
    """
    infix = "x" if selected_suffix.lower() == ".ex01" else ""
    for number in range(1, 100):
        yield f".E{infix}{number:02d}"
    for first in _EWF_LETTERS[_EWF_LETTERS.index("E"):]:
        for second in _EWF_LETTERS:
            for third in _EWF_LETTERS:
                yield f".{first}{infix}{second}{third}"


def _ewf_segments(path: Path, entries: list[str]) -> list[Path]:
    """The selected ``.E01``/``.Ex01`` and its contiguous segments (a gap ends the set)."""
    by_name = {name.casefold(): name for name in entries}
    segments: list[Path] = []
    for suffix in ewf_segment_suffixes(path.suffix):
        name = by_name.get(f"{path.stem}{suffix}".casefold())
        if name is None:
            break
        segments.append(path.with_name(name))
    return segments or [path]


def _segment_pattern(path: Path) -> str | None:
    if is_raw_image_path(path) and path.suffix[1:].isdigit():
        return re.escape(path.stem) + r"\.\d+"
    # Split WIM images use install.swm, install2.swm, ... in the same directory.
    if path.suffix.lower() == ".swm":
        return re.escape(path.stem) + r"\d*\.swm"
    return None


def image_input_paths(path: Path) -> list[Path]:
    """The selected name and sibling image segments, without resolving a link."""
    pattern = _segment_pattern(path)
    if pattern is None and not is_e01_path(path):
        return [path]
    with approved_parent_fd(path) as directory:
        entries = os.listdir(directory if directory is not None else path.parent)
        # The requested case can differ from the directory entry on APFS or
        # NTFS. Use its actual name so segment discovery sees the same stem.
        if path.name not in entries:
            selected = approve_path(path)
            for name in entries:
                candidate = path.with_name(name)
                if name.casefold() == path.name.casefold() and approve_path(candidate) == selected:
                    path = candidate
                    break
    if is_e01_path(path):
        segments = _ewf_segments(path, entries)
        return [path, *(segment for segment in segments if segment != path)]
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


@functools.cache
def _ewf_suffix_set(selected_suffix: str) -> frozenset[str]:
    return frozenset(suffix.casefold() for suffix in ewf_segment_suffixes(selected_suffix))


def _is_segment_of(selected: Path, candidate: Path) -> bool:
    """Whether ``candidate`` is named as a segment of the image ``selected`` (same folder)."""
    if candidate.parent != selected.parent:
        return False
    if is_e01_path(selected):
        return candidate.stem.casefold() == selected.stem.casefold() and candidate.suffix.casefold() in (
            _ewf_suffix_set(selected.suffix.casefold())
        )
    pattern = _segment_pattern(selected)
    return candidate == selected or bool(pattern and re.fullmatch(pattern, candidate.name, re.IGNORECASE))


def _check_segments(path: Path, identities: Mapping[str, FileIdentity]) -> list[Path]:
    members = image_input_paths(path)
    approved_members = {Path(name) for name in identities if _is_segment_of(members[0], Path(name))}
    if set(members) != approved_members:
        raise OSError(f"Approved image segment set changed: {path}")
    for member in members:
        check_approved_root(member, identities[str(member)])
    return members


@contextmanager
def approved_image(path: Path, identities: Mapping[str, FileIdentity]) -> Iterator[Path]:
    """Yield the approved image path after checking every segment, and check them again after use."""
    members = _check_segments(path, identities)
    yield members[0]
    _check_segments(members[0], identities)
