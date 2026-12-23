"""Volume folders of an evidence root: the root itself and the drive folders of a triage collection.

Collectors that read fixed paths (``Windows\\Prefetch``, ``Users\\<name>``) take the folders to look in
from here. Next to a mounted volume, where the evidence root is the volume, these layouts are known:

* KAPE: one folder per drive letter (``<root>/C/Windows``);
* Velociraptor: ``uploads/<accessor>/<original path>`` with ``:`` and ``\\`` percent-encoded
  (``uploads/auto/C%3A/Windows``, ``uploads/ntfs/%5C%5C.%5CC%3A/Windows``; ``reporting/container.go``
  and ``utils/sanitize.go``), for Linux and macOS clients ``uploads/<accessor>/etc``;
* UAC: ``[root]/etc``.

A folder that holds one or more such collections is looked into one level deep when it is no volume itself.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote

from .files.output_dirs import is_tool_output_dir
from .link_safe_walk import RootLinkGuard

__all__ = [
    "NO_WINDOWS_VOLUME_NOTE",
    "EvidenceVolume",
    "containing_volume",
    "folder_present",
    "unix_volume_roots",
    "windows_root_notes",
    "windows_volumes",
]

WINDOWS_VOLUME_FOLDERS = ("Windows", "Users", "Documents and Settings", "ProgramData")
WINDOWS_PROFILE_FOLDERS = ("AppData", "Application Data")
UNIX_VOLUME_FOLDERS = ("etc", "var", "home", "root", "run", "private", "Library", "System", "Users")
DRIVE_FOLDER_RE = re.compile(r"(?:\\\\[.?]\\)?(?P<letter>[A-Za-z]):?")
VELOCIRAPTOR_UPLOADS = "uploads"
UAC_ROOT = "[root]"
NO_WINDOWS_VOLUME_NOTE = (
    "증거 폴더에서 윈도우 볼륨(Windows·Users·ProgramData 폴더)을 찾지 못해 고정 경로의 산출물을 확인하지 못했습니다. "
    "선택한 폴더 바로 아래, 드라이브 폴더(C, C%3A), Velociraptor uploads 폴더를 찾았습니다."
)


@dataclass(frozen=True)
class EvidenceVolume:
    """A volume folder; ``drive`` is its upper-case letter, empty for the evidence root itself."""

    path: Path
    drive: str = ""


def windows_volumes(root: Path) -> list[EvidenceVolume]:
    """``root`` first, then the drive folders of the collections in it; each real folder once."""
    guard = RootLinkGuard(root)
    volumes = [EvidenceVolume(root)]
    for base in _collection_bases(root, guard):
        volumes.extend(_drive_folders(base, guard))
    if len(volumes) == 1 and not _is_windows_volume(root):
        for child in _folders(root, guard):
            for base in _collection_bases(child, guard):
                volumes.extend(_drive_folders(base, guard))
    return _distinct(volumes)


def windows_root_notes(root: Path) -> list[str]:
    """Collection note of a collector that reads fixed paths when ``root`` holds no Windows volume."""
    return [] if _is_windows_volume(root) or len(windows_volumes(root)) > 1 else [NO_WINDOWS_VOLUME_NOTE]


def containing_volume(path: Path, volumes: list[EvidenceVolume]) -> EvidenceVolume:
    """The innermost volume that holds ``path``; the evidence root when no drive folder does."""
    return next((volume for volume in volumes[1:] if path.is_relative_to(volume.path)), volumes[0])


def unix_volume_roots(root: Path) -> list[Path]:
    """``root`` first, then the Linux and macOS file system roots of the collections in it."""
    guard = RootLinkGuard(root)
    found = _unix_roots(root, guard)
    if not found and not _has_folder(root, UNIX_VOLUME_FOLDERS):
        for child in _folders(root, guard):
            found.extend(_unix_roots(child, guard))
    return [volume.path for volume in _distinct([EvidenceVolume(root), *map(EvidenceVolume, found)])]


def _unix_roots(folder: Path, guard: RootLinkGuard) -> list[Path]:
    candidates = [folder / UAC_ROOT, *_folders(folder / VELOCIRAPTOR_UPLOADS, guard)]
    return [path for path in candidates if guard.allows(path) and _has_folder(path, UNIX_VOLUME_FOLDERS)]


def _collection_bases(folder: Path, guard: RootLinkGuard) -> Iterator[Path]:
    yield folder
    yield from _folders(folder / VELOCIRAPTOR_UPLOADS, guard)


def _drive_folders(base: Path, guard: RootLinkGuard) -> list[EvidenceVolume]:
    drives = [
        EvidenceVolume(path, match["letter"].upper())
        for path in _folders(base, guard)
        if (match := DRIVE_FOLDER_RE.fullmatch(unquote(path.name)))
    ]
    # WHY: evidence folders named with one letter exist outside collections; one drive must look like Windows.
    return drives if any(_has_folder(drive.path, WINDOWS_VOLUME_FOLDERS) for drive in drives) else []


def _folders(folder: Path, guard: RootLinkGuard) -> list[Path]:
    """Subfolders by name; run outputs and links that leave the evidence root are no evidence."""
    if not guard.allows(folder):
        return []
    try:
        with os.scandir(folder) as entries:
            names = sorted((entry.name for entry in entries if entry.is_dir()), key=lambda name: (name.casefold(), name))
    except OSError:
        return []
    paths = (folder / name for name in names)
    return [path for path in paths if guard.allows(path) and not is_tool_output_dir(path)]


def _is_windows_volume(folder: Path) -> bool:
    return _has_folder(folder, (*WINDOWS_VOLUME_FOLDERS, *WINDOWS_PROFILE_FOLDERS))


def _has_folder(folder: Path, names: tuple[str, ...]) -> bool:
    return any(folder_present(folder / name) for name in names)


def folder_present(path: Path) -> bool:
    """Whether ``path`` is a folder. One that cannot be checked counts as present: its collector reports the refusal."""
    try:
        return path.is_dir()
    except OSError:
        return True


def _distinct(volumes: list[EvidenceVolume]) -> list[EvidenceVolume]:
    # WHY: a drive folder may be a link to another evidence folder; its artifacts are listed once.
    distinct: dict[str, EvidenceVolume] = {}
    for volume in volumes:
        distinct.setdefault(os.path.normcase(os.path.realpath(volume.path)), volume)
    return list(distinct.values())
