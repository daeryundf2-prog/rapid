"""Whether a file named by the search index or the Recycle Bin is still in the scanned evidence.

Only a tree that holds the whole volume of the record can answer. Triage collections, other volumes and
extractions that left files out give ``None`` (unknown) with the reason in Korean.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple

from ...core.collection_index import scandir
from ...core.collection_index.listing import _data_reparse_directory
from ...core.deleted_storage import deleted_record_of, holds_only_deleted_files
from ...core.e01.contract import E01_STAGE_CHECKPOINT_NAME
from ...core.e01_native.output_names import _safe_component
from ...core.extraction_failures.existing_listing import folder_exists, renamed_outputs
from ...core.extraction_failures.stage_files import RAW_IMAGE_STAGE_STATUS_NAME
from ...core.link_safe_walk import info_is_link

# WHY: Windows cannot run without these, and artifact collectors (KAPE, CyLR and the like) do not copy them.
SYSTEM_FILES = (("Windows", "explorer.exe"), ("Windows", "System32", "kernel32.dll"), ("Windows", "System32", "ntoskrnl.exe"))
UNCONFIRMED_KO = "전체 볼륨과 원래 드라이브 문자가 확인되지 않아 대조하지 않음"
CACHED_FOLDERS = 1024
# WHY: evidence copied from a live volume misses whole profiles (C:\Users\kim) and top folders its user could not open.
PROFILE_DEPTH = 2
ABSENT_KO = "지금 증거의 폴더에 이 경로가 없습니다. 지웠거나 옮겼거나 이름을 바꾼 파일일 수 있습니다."
NO_VOLUME_KO = "색인이 원래 위치에 있지 않아 볼륨을 알 수 없음"
OLD_WINDOWS_KO = "이전 Windows(Windows.old)의 색인이라 파일이 새 위치로 옮겨졌을 수 있음"
PARTIAL_KO = "볼륨 전체가 아니라 일부 파일만 모은 증거"
CUT_EXTRACTION_KO = "이미지 추출이 파일 수 상한이나 디스크 공간에 걸려 끝까지 되지 않음"
INCOMPLETE_IMAGE_KO = "이미지 조각이 빠지거나 잘려 볼륨 전체를 읽지 못함"
UNCOUNTED_EXTRACTION_KO = "이미지 추출 기록에 빠진 파일 수가 없어 알 수 없음"
NO_EMPTY_FOLDERS_KO = "추출한 증거에는 빈 폴더가 남지 않음"
NO_PROFILE_KO = "사용자 폴더나 최상위 폴더 전체가 복사되지 않은 증거"
BAD_PATH_KO = "기록된 경로가 Windows 경로 형식이 아니라 확인하지 않음"
DELETED_COPY_KO = "이 경로에 있는 것은 지워진 파일을 복구한 사본뿐입니다."
DELETED_FILES_KO = "이 폴더는 볼륨에 없고, 폴더에 있던 지워진 파일을 복구한 사본만 있습니다."
DELETED_FOLDER_KO = "이 폴더에는 지워진 파일을 복구한 사본만 있어 폴더가 지금 있는지 알 수 없습니다."
LINK_KO = "상위 폴더가 다른 위치를 가리키는 링크"
UNREADABLE_KO = "상위 폴더의 목록을 읽지 못함"
SAME_NAME_KO = "대소문자만 다른 이름이 둘 이상이라 어느 것인지 알 수 없음"
RENAMED_KO = "추출할 때 바꾼 이름의 기록이 없어 알 수 없음"


class Presence(NamedTuple):
    state: bool | None
    note_ko: str = ""
    is_folder: bool = False


class _Folder(NamedTuple):
    """The entries read of a folder: by name, and by casefolded name (``None`` for a name several entries share)."""

    exact: dict[str, os.DirEntry]
    folded: dict[str, os.DirEntry | None]
    complete: bool


class EvidenceTree:
    """The scanned volume folder ``root``; ``system_volume``: its records count only when Windows runs from it."""

    def __init__(self, root: Path | None, *, system_volume: bool, verified_drive: str = "") -> None:
        self._entries = lru_cache(maxsize=CACHED_FOLDERS)(_folder_entries)
        self.root = root
        self._drive = verified_drive.upper()
        # WHY: A mounted volume or full extraction establishes coverage. A folder copy needs separate evidence of completeness.
        whole = root is not None and (os.path.ismount(root) or _extraction_manifest(root) is not None)
        if system_volume and not self._drive and whole:
            self._drive = _windows_drive(root)
        self.unknown_ko = ""
        self.caveat_ko = ""
        self._lists_empty_folders = False
        self._profile_required = False
        self._extracted = False
        if root is None:
            self.unknown_ko = NO_VOLUME_KO
            return
        extraction = _extraction_manifest(root)
        self._extracted = extraction is not None
        if root.name.casefold().startswith("windows.old"):
            self.unknown_ko = OLD_WINDOWS_KO
        elif (system_volume or extraction is None) and not all(self._find(parts, folder=False).state for parts in SYSTEM_FILES):
            self.unknown_ko = PARTIAL_KO
        elif system_volume and (len(self._drive) != 2 or self._drive[0] not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ" or self._drive[1] != ":"):
            self.unknown_ko = UNCONFIRMED_KO
        else:
            self._describe_volume(root, extraction)

    def _describe_volume(self, root: Path, extraction: Mapping[str, object] | None) -> None:
        if extraction is not None:
            stats = extraction.get("native_extraction_stats")
            if extraction.get("image_parts_problem"):
                self.unknown_ko = INCOMPLETE_IMAGE_KO
            elif not isinstance(stats, Mapping):
                self.unknown_ko = UNCOUNTED_EXTRACTION_KO
            elif any(stats.get(key) for key in ("truncated", "disk_space_skips", "depth_skips", "refused_reads")):
                self.unknown_ko = CUT_EXTRACTION_KO
            elif (failed := int(stats.get("errors") or 0) - int(stats.get("deleted_read_errors") or 0)) > 0:
                self.caveat_ko = f" 다만 이미지에서 추출하지 못한 항목이 {failed:,}개 있으니 원본 이미지에서 확인하십시오."
        elif os.path.ismount(root):
            self._lists_empty_folders = True
        else:
            self._profile_required = True

    def presence(self, path: str, *, folder: bool) -> Presence:
        """Whether ``path`` (``C:\\Users\\...``) is in the tree; ``None`` when the tree cannot tell."""
        drive, separator, rest = path.partition("\\")
        if self.unknown_ko:
            return Presence(None, self.unknown_ko)
        if not self._drive or drive.upper() != self._drive:
            return Presence(None, f"색인이 있는 볼륨({self._drive})이 아닌 위치({drive})의 파일" if drive else "네트워크 위치의 파일")
        parts = tuple(part for part in rest.split("\\") if part)
        if not parts:
            return Presence(True, is_folder=True) if separator and not rest else Presence(None, BAD_PATH_KO)
        return self._find(parts, folder=folder)

    def recorded_path(self, path: str) -> Presence:
        """Whether ``path``, which a record of this very volume names, is in the tree, whatever its drive letter was."""
        drive, _colon, rest = path.partition(":\\")
        parts = tuple(rest.split("\\"))
        # WHY: the evidence chooses this text; "..", a drive or a share in it must not name a place outside the volume folder.
        if len(drive) != 1 or any(not part.strip(" .") or "/" in part or ":" in part for part in parts):
            return Presence(None, BAD_PATH_KO)
        found = self._find(parts, folder=False)
        return found if found.state or not self.unknown_ko else Presence(None, self.unknown_ko)

    def _find(self, parts: tuple[str, ...], *, folder: bool) -> Presence:
        assert self.root is not None
        directory = str(self.root)
        for depth, part in enumerate(parts, start=1):
            listed = self._entries(directory)
            if listed is None:
                return Presence(None, UNREADABLE_KO)
            # WHY: a case-sensitive evidence copy can hold ``A`` and ``a``; Windows itself finds a name in any case.
            entry = listed.exact.get(part) or listed.folded.get(part.casefold())
            if entry is None:
                if part.casefold() in listed.folded:
                    return Presence(None, SAME_NAME_KO)
                if not listed.complete:
                    return Presence(None, UNREADABLE_KO)
                if self._extracted and any(_safe_component(name) != name for name in parts):
                    outputs = renamed_outputs(self.root)
                    if outputs is None:
                        return Presence(None, RENAMED_KO)
                    if written := outputs.get("/".join(parts).casefold()):
                        return self._find(tuple(written.split("/")), folder=folder)
                if folder and not self._lists_empty_folders:
                    return Presence(None, NO_EMPTY_FOLDERS_KO)
                if depth <= PROFILE_DEPTH and depth < len(parts) and self._profile_required:
                    return Presence(None, NO_PROFILE_KO)
                if self.caveat_ko:
                    return Presence(None, self.caveat_ko.strip())
                return Presence(False, ABSENT_KO)
            if depth < len(parts):
                info = entry.stat(follow_symlinks=False)
                # WHY: OneDrive folders and those of an on-demand evidence tree carry reparse tags but hold their own files.
                if info_is_link(info) and not _data_reparse_directory(info):
                    return Presence(None, LINK_KO)
                directory = entry.path
        return self._existing(Path(directory, entry.name), entry)

    def _existing(self, path: Path, entry: os.DirEntry) -> Presence:
        """The answer for a path that is in the tree, where the extraction also writes deleted files."""
        assert self.root is not None
        is_folder = entry.is_dir(follow_symlinks=False)
        if not is_folder:
            return Presence(True) if deleted_record_of(path) is None else Presence(False, DELETED_COPY_KO)
        if holds_only_deleted_files(path):
            exists = folder_exists(self.root, path)
            if not exists:
                return Presence(exists, DELETED_FOLDER_KO if exists is None else DELETED_FILES_KO, is_folder=True)
        return Presence(True, is_folder=True)


def _folder_entries(directory: str) -> _Folder | None:
    """What could be read of the folder; ``None`` when that is nothing."""
    exact: dict[str, os.DirEntry] = {}
    complete = True
    try:
        with scandir(Path(directory)) as entries:
            for entry in entries:
                exact[entry.name] = entry
    except OSError:
        if not exact:
            return None
        complete = False
    folded: dict[str, os.DirEntry | None] = {}
    for name, entry in exact.items():
        key = name.casefold()
        folded[key] = None if key in folded else entry
    return _Folder(exact, folded, complete)


def _windows_drive(root: Path) -> str:
    """The letter Windows of this volume ran under, from its own SOFTWARE hive (``SystemRoot`` = ``C:\\Windows``)."""
    from .registry.hive import NativeRegistryHive
    from .registry.mounts import find_child_case_insensitive
    from .registry.values import registry_text

    software = find_child_case_insensitive(root, "Windows", "System32", "config", "SOFTWARE")
    hive = NativeRegistryHive.open(software) if software is not None else None
    if hive is None:
        return ""
    try:
        key = hive.open_key(r"Microsoft\Windows NT\CurrentVersion")
        found = registry_text(hive.values_dict(key).get("SystemRoot")) if key is not None else ""
    finally:
        hive.close()
    return found[:2].upper() if found[1:3] == ":\\" else ""


def _extraction_manifest(root: Path) -> Mapping[str, object] | None:
    """What the image extraction beside ``root`` recorded; ``None`` when the tree is not an extracted image."""
    for name in (E01_STAGE_CHECKPOINT_NAME, RAW_IMAGE_STAGE_STATUS_NAME):
        checkpoint = root.parent / name
        if checkpoint.is_file():
            try:
                recorded = json.loads(checkpoint.read_bytes()).get("recovered_root_manifest")
            except (OSError, ValueError):
                recorded = None
            return recorded if isinstance(recorded, Mapping) else {}
    return None
