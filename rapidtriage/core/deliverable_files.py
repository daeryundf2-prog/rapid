"""Read-only access to the files of a received deliverable: a ZIP archive or a folder.

The deliverable comes from someone else, so nothing in it is trusted. ZIP members are only read as
streams (never written to disk), their names are never used as paths, and count and size limits are
checked before reading. In a folder, links are reported and never followed.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
import struct
import zipfile
from collections.abc import Iterator, Sequence
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import BinaryIO, Protocol

from .e01_lazy import PLAN_FILE_NAME as LAZY_PLAN_FILE_NAME
from .sqlite_files import sqlite_file_uri

MAX_ARCHIVE_BYTES = 2 * 1024**3
MAX_MEMBERS = 10_000
MAX_DIRECTORY_BYTES = 16 * 1024**2
MAX_UNPACKED_BYTES = 2 * 1024**3
CHUNK_BYTES = 1024 * 1024
_EOCD = struct.Struct("<4s4H2LH")


class DeliverableError(ValueError):
    """The deliverable cannot be read at all; the message is the Korean reason and next step."""


class DeliverableFiles(Protocol):
    """Files by relative ``/`` name. ``problems`` lists ``(name, status, reason)`` of entries not read."""

    problems: list[tuple[str, str, str]]
    notes: list[str]

    def names(self) -> Sequence[str]: ...

    def size(self, name: str) -> int | None: ...

    def open(self, name: str) -> BinaryIO: ...


class ZipFiles:
    """The members of the ZIP in the open ``handle``; ``close`` leaves the handle to its owner."""

    def __init__(self, handle: BinaryIO) -> None:
        _check_zip_directory(handle)
        try:
            self._archive = zipfile.ZipFile(handle)
        except (zipfile.BadZipFile, NotImplementedError, UnicodeDecodeError, ValueError, OSError) as exc:
            raise DeliverableError(f"ZIP 구조가 손상되어 읽을 수 없습니다({exc}). 파일을 다시 받으십시오") from exc
        self.problems: list[tuple[str, str, str]] = []
        self.notes: list[str] = []
        self._members: dict[str, zipfile.ZipInfo] = {}
        infos = self._archive.infolist()
        if sum(info.file_size for info in infos) > MAX_UNPACKED_BYTES:
            raise DeliverableError(
                f"압축을 풀면 {MAX_UNPACKED_BYTES // 1024**3}GiB를 넘는 ZIP이라 읽지 않았습니다. 정상 번들이 아닐 수 있으니 전달자에게 확인하십시오"
            )
        folded: dict[str, int] = {}
        for info in infos:
            folded[info.filename.casefold()] = folded.get(info.filename.casefold(), 0) + 1
        for info in infos:
            reason = _member_problem(info)
            if reason is None and folded[info.filename.casefold()] > 1:
                reason = "같은 이름의 항목이 여러 개 있어 어느 내용이 진짜인지 정할 수 없음"
            if reason:
                self.problems.append((info.orig_filename, "unsafe", reason))
            else:
                self._members[info.filename] = info

    def names(self) -> Sequence[str]:
        return list(self._members)

    def size(self, name: str) -> int | None:
        info = self._members.get(name)
        return info.file_size if info else None

    def open(self, name: str) -> BinaryIO:
        return self._archive.open(self._members[name])  # type: ignore[return-value]

    def close(self) -> None:
        self._archive.close()


def _check_zip_directory(handle: BinaryIO) -> None:
    """Refuse an archive whose own directory is too large to list, before anything parses it."""
    size = handle.seek(0, os.SEEK_END)
    if size > MAX_ARCHIVE_BYTES:
        raise DeliverableError(f"ZIP 파일이 {MAX_ARCHIVE_BYTES // 1024**3}GiB를 넘어 읽지 않았습니다. 번들 ZIP이 맞는지 확인하십시오")
    handle.seek(max(0, size - 65_535 - _EOCD.size))
    tail = handle.read()
    start = tail.rfind(b"PK\x05\x06")
    if start < 0 or len(tail) - start < _EOCD.size:
        raise DeliverableError("ZIP 파일이 아니거나 끝부분이 잘렸습니다. 파일을 다시 받으십시오")
    _sig, _disk, _start_disk, _disk_entries, entries, directory_size, _offset, _comment = _EOCD.unpack_from(tail, start)
    zip64 = tail[max(0, start - 20) : start].startswith(b"PK\x06\x07")
    if zip64 or entries > MAX_MEMBERS or directory_size > MAX_DIRECTORY_BYTES:
        raise DeliverableError(f"ZIP 항목이 {MAX_MEMBERS:,}개를 넘거나 목록이 너무 커서 읽지 않았습니다. 정상 번들이 아닐 수 있습니다")
    handle.seek(0)


def _member_problem(info: zipfile.ZipInfo) -> str | None:
    if info.orig_filename != info.filename or not safe_relative(info.filename):
        return "폴더 밖을 가리키거나 사용할 수 없는 이름"
    if info.is_dir():
        return "번들에는 폴더 항목이 없어야 함"
    if stat.S_ISLNK(info.external_attr >> 16):
        return "링크 항목"
    if info.flag_bits & 0x1:
        return "암호가 걸린 항목이라 내용을 확인할 수 없음"
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        return "번들이 쓰지 않는 압축 방식"
    return None


def safe_relative(name: str) -> bool:
    """Whether ``name`` is a plain relative ``/`` path on every system."""
    if not name or "\\" in name or ":" in name or any(ord(char) < 0x20 for char in name):
        return False
    return not name.startswith("/") and all(part not in ("", ".", "..") for part in name.rstrip("/").split("/"))


class FolderFiles:
    """The regular files under ``root``; with ``listed=False`` only names asked for are looked up."""

    def __init__(self, root: Path, *, listed: bool = True) -> None:
        self.root = root
        self.problems: list[tuple[str, str, str]] = []
        self.notes: list[str] = []
        self._sizes: dict[str, int] | None = None
        if listed:
            self._sizes = {}
            for name, size in self._walk():
                self._sizes[name] = size

    def names(self) -> Sequence[str]:
        return list(self._sizes or ())

    def size(self, name: str) -> int | None:
        if self._sizes is not None:
            return self._sizes.get(name)
        if not safe_relative(name):
            return None
        path = self.root
        for part in name.split("/"):
            path = path / part
            try:
                found = path.lstat()
            except (OSError, ValueError):
                return None
            if _is_link(found):
                return None
        return found.st_size if stat.S_ISREG(found.st_mode) else None

    def open(self, name: str) -> BinaryIO:
        return (self.root / name).open("rb")

    def _walk(self) -> Iterator[tuple[str, int]]:
        skipped = self._on_demand_roots()
        pending = [""]
        while pending:
            current = pending.pop()
            try:
                with os.scandir(self.root / current) as listing:
                    entries = sorted(listing, key=lambda entry: entry.name)
            except OSError as exc:
                self.problems.append((current or ".", "unreadable", f"폴더를 열 수 없음: {exc.strerror or exc}"))
                continue
            for entry in entries:
                name = f"{current}/{entry.name}" if current else entry.name
                if name.casefold() in skipped:
                    self.notes.append(
                        f"{name}: 이미지에서 필요할 때 읽어 보여 주는 폴더라 감사 기록에 해시가 없어 확인하지 않았습니다"
                    )
                    continue
                try:
                    found = entry.stat(follow_symlinks=False)
                except OSError as exc:
                    self.problems.append((name, "unreadable", f"파일 정보를 읽을 수 없음: {exc.strerror or exc}"))
                    continue
                if _is_link(found):
                    self.problems.append((name, "unsafe", "링크라서 따라가지 않음"))
                elif stat.S_ISDIR(found.st_mode):
                    pending.append(name)
                elif stat.S_ISREG(found.st_mode):
                    yield name, found.st_size
                else:
                    self.problems.append((name, "unsafe", "일반 파일이 아님"))

    def _on_demand_roots(self) -> set[str]:
        """Extraction folders served on demand from their image: the run audit lists none of their files."""
        roots: set[str] = set()
        for plan in (*self.root.glob(LAZY_PLAN_FILE_NAME), *self.root.glob(f"*/{LAZY_PLAN_FILE_NAME}")):
            extract_dir = _on_demand_folder_name(plan)
            if extract_dir:
                roots.add((plan.parent / extract_dir).relative_to(self.root).as_posix().casefold())
        return roots


def _on_demand_folder_name(plan: Path) -> str | None:
    """Name of the extraction folder beside ``plan`` (``immutable``: SQLite writes nothing there)."""
    try:
        connection = sqlite3.connect(sqlite_file_uri(plan.absolute(), "mode=ro&immutable=1"), uri=True)
        try:
            row = connection.execute("SELECT value FROM meta WHERE key = 'extract_dir'").fetchone()
        finally:
            connection.close()
        recorded = json.loads(row[0]) if row else None
    except (sqlite3.Error, ValueError, TypeError):
        return None
    name = recorded_path(recorded).name if isinstance(recorded, str) else ""
    return name if name and safe_relative(name) else None


def _is_link(found: os.stat_result) -> bool:
    # WHY: a Windows junction is a directory that lstat does not report as a link; followed, it leaves the evidence deliverable.
    return stat.S_ISLNK(found.st_mode) or getattr(found, "st_reparse_tag", 0) == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1)


def recorded_path(value: str) -> PureWindowsPath | PurePosixPath:
    """A path written on the analysis PC, read by that PC's rules whichever system verifies it."""
    windows = re.match(r"[A-Za-z]:[\\/]|\\\\", value)
    return PureWindowsPath(value) if windows else PurePosixPath(value)
