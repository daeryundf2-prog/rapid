"""Files that hold only a size and times until their content is asked for.

A placeholder is a sparse file of the full size with a reparse tag of this program. Listings, ``stat`` and ``exists``
answer as for a whole file, and no storage beyond the directory entry is used. No Windows component knows the tag, so
opening the file fails in every program: a content that was not filled in is an error, never an empty or zeroed file.
"""

from __future__ import annotations

import ctypes
import os
import struct
import sys
import uuid
from collections.abc import Iterable
from pathlib import Path
from typing import Any

# WHY: format: bit 31 clear marks a tag not owned by Microsoft (its buffer then carries a GUID), bit 29 clear says the
# file is no link to another name, which is what the evidence walks (link_safe_walk) go by.
PLACEHOLDER_TAG = 0x00005250
_TAG_GUID = uuid.UUID("5b0f5d0e-3a5a-4a52-9e55-9a0d3b1f7c11").bytes_le
_FILETIME_UNIX_EPOCH_TICKS = 116_444_736_000_000_000
_FSCTL_SET_SPARSE, _FSCTL_SET_ZERO_DATA = 0x900C4, 0x980C8
_FSCTL_SET_REPARSE_POINT, _FSCTL_DELETE_REPARSE_POINT = 0x900A4, 0x900AC
_GENERIC_READ, _GENERIC_WRITE, _WRITE_ATTRIBUTES = 0x80000000, 0x40000000, 0x100
READ_WRITE = _GENERIC_READ | _GENERIC_WRITE
_CREATE_NEW, _OPEN_EXISTING = 1, 3
_OPEN_REPARSE_POINT, _BACKUP_SEMANTICS = 0x00200000, 0x02000000
_ATTRIBUTE_TAG_INFO = 9
_INVALID_HANDLE = ctypes.c_void_p(-1).value
SHARE_NONE, SHARE_ALL = 0, 7


def _kernel32() -> Any:
    from ctypes import wintypes

    library = ctypes.WinDLL("kernel32", use_last_error=True)
    handle, number, pointer = wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID
    for name, result, arguments in (
        ("CreateFileW", handle, [wintypes.LPCWSTR, number, number, pointer, number, number, handle]),
        ("DeviceIoControl", wintypes.BOOL, [handle, number, pointer, number, pointer, number, pointer, pointer]),
        ("SetFilePointerEx", wintypes.BOOL, [handle, ctypes.c_longlong, pointer, number]),
        ("SetEndOfFile", wintypes.BOOL, [handle]),
        ("SetFileTime", wintypes.BOOL, [handle, pointer, pointer, pointer]),
        ("WriteFile", wintypes.BOOL, [handle, ctypes.c_char_p, number, pointer, pointer]),
        ("GetFileInformationByHandleEx", wintypes.BOOL, [handle, ctypes.c_int, pointer, number]),
        ("CloseHandle", wintypes.BOOL, [handle]),
    ):
        function = getattr(library, name)
        function.restype, function.argtypes = result, arguments
    return library


_API: Any = _kernel32() if sys.platform == "win32" else None


def _check(done: int) -> None:
    if not done:
        raise ctypes.WinError(ctypes.get_last_error())


def extended_path(path: str | os.PathLike[str]) -> str:
    """The spelling that Windows accepts at any length."""
    text = os.path.abspath(path)
    if text.startswith("\\\\?\\"):
        return text
    return "\\\\?\\UNC" + text[1:] if text.startswith("\\\\") else "\\\\?\\" + text


class Handle:
    """An open file or folder, itself and not what a reparse tag stands for."""

    def __init__(self, path: str | os.PathLike[str], access: int, share: int, *, create: bool = False) -> None:
        self.value = _API.CreateFileW(
            extended_path(path), access, share, None, _CREATE_NEW if create else _OPEN_EXISTING,
            _OPEN_REPARSE_POINT | _BACKUP_SEMANTICS, None,
        )
        if self.value in (None, _INVALID_HANDLE):
            self.value = None
            error = ctypes.WinError(ctypes.get_last_error())
            error.filename = os.fspath(path)
            raise error

    def __enter__(self) -> Handle:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        if self.value is not None:
            _API.CloseHandle(self.value)
            self.value = None

    def is_placeholder(self) -> bool:
        info = (ctypes.c_uint32 * 2)()
        _check(_API.GetFileInformationByHandleEx(self.value, _ATTRIBUTE_TAG_INFO, info, ctypes.sizeof(info)))
        return info[1] == PLACEHOLDER_TAG

    def control(self, code: int, data: bytes | None = None) -> None:
        returned = ctypes.c_uint32()
        _check(_API.DeviceIoControl(self.value, code, data, len(data or b""), None, 0, ctypes.byref(returned), None))

    def seek(self, position: int) -> None:
        _check(_API.SetFilePointerEx(self.value, position, None, 0))

    def set_length(self, size: int) -> None:
        self.seek(size)
        _check(_API.SetEndOfFile(self.value))

    def write(self, data: bytes) -> None:
        written = ctypes.c_uint32()
        _check(_API.WriteFile(self.value, data, len(data), ctypes.byref(written), None))
        if written.value != len(data):
            raise OSError(f"{written.value} of {len(data)} bytes written")

    def set_times(self, atime_ns: int | None, mtime_ns: int | None) -> None:
        def ticks(value: int | None) -> Any:
            return None if value is None else ctypes.byref(ctypes.c_uint64(max(1, value // 100 + _FILETIME_UNIX_EPOCH_TICKS)))

        if atime_ns is not None or mtime_ns is not None:
            _check(_API.SetFileTime(self.value, None, ticks(atime_ns), ticks(mtime_ns)))

    def keep_times(self) -> None:
        """What is written through this handle from now on changes no time of the file."""
        unchanged = ctypes.byref(ctypes.c_uint64(0xFFFFFFFFFFFFFFFF))
        _check(_API.SetFileTime(self.value, None, unchanged, unchanged))


def _make_empty(handle: Handle, size: int, atime_ns: int | None, mtime_ns: int | None) -> None:
    if size:
        handle.control(_FSCTL_SET_SPARSE)
        handle.set_length(size)
    handle.control(_FSCTL_SET_REPARSE_POINT, struct.pack("<IHH", PLACEHOLDER_TAG, 0, 0) + _TAG_GUID)
    handle.set_times(atime_ns, mtime_ns)


def create(path: str | os.PathLike[str], size: int, atime_ns: int | None, mtime_ns: int | None) -> None:
    with Handle(path, _GENERIC_WRITE | _WRITE_ATTRIBUTES, SHARE_NONE, create=True) as handle:
        _make_empty(handle, size, atime_ns, mtime_ns)


def set_folder_times(path: str | os.PathLike[str], atime_ns: int | None, mtime_ns: int | None) -> None:
    with Handle(path, _WRITE_ATTRIBUTES, SHARE_ALL) as handle:
        handle.set_times(atime_ns, mtime_ns)


def open_shared(path: str | os.PathLike[str]) -> Handle:
    """A read handle that keeps :func:`open_alone` from taking the file, so its content stays as it is."""
    return Handle(path, _GENERIC_READ, SHARE_ALL)


def open_alone(path: str | os.PathLike[str]) -> Handle:
    """The file for writing while no program has it open; ``OSError`` otherwise."""
    return Handle(path, READ_WRITE | _WRITE_ATTRIBUTES, SHARE_NONE)


def open_for_filling(path: str | os.PathLike[str]) -> Handle:
    """A placeholder for writing; other programs may keep it open."""
    return Handle(path, READ_WRITE | _WRITE_ATTRIBUTES, SHARE_ALL)


def fill(handle: Handle, content: Iterable[bytes]) -> None:
    """Write the whole content, then take the tag away: until the last byte is there the file cannot be opened."""
    # WHY: provenance: a collector compares size and times of the evidence file with its listing at any moment, also from
    # another thread or process, and leaves out a file whose values changed in between. Neither may show a filling.
    handle.keep_times()
    handle.seek(0)
    for chunk in content:
        handle.write(chunk)
    handle.control(_FSCTL_DELETE_REPARSE_POINT, struct.pack("<IHH", PLACEHOLDER_TAG, 0, 0) + _TAG_GUID)


def empty(handle: Handle, size: int, atime_ns: int | None) -> None:
    """Give back the storage of a filled file, or of one whose filling was cut off."""
    handle.keep_times()
    if not handle.is_placeholder():
        # WHY: format: the tag goes on first, so a stop in between leaves a file that cannot be opened, not a short one.
        handle.control(_FSCTL_SET_REPARSE_POINT, struct.pack("<IHH", PLACEHOLDER_TAG, 0, 0) + _TAG_GUID)
    if size:
        handle.control(_FSCTL_SET_ZERO_DATA, struct.pack("<qq", 0, size))
    handle.set_times(atime_ns, None)


def unsupported_reason(folder: Path) -> str:
    """Why placeholders cannot be kept in ``folder``; empty when they can."""
    if _API is None:
        return "Windows에서만 이미지에서 바로 읽음"
    probe = folder / f"rapidtriage-placeholder-{uuid.uuid4().hex}"
    try:
        create(probe, 1 << 20, None, None)
        try:
            with open(probe, "rb"):
                return f"결과 폴더의 드라이브({folder.anchor})가 내용 없는 파일을 막지 못함"
        except OSError:
            pass
        with open_alone(probe) as handle:
            fill(handle, [bytes(1 << 20)])
        probe.read_bytes()
        return ""
    except OSError as exc:
        return f"결과 폴더의 드라이브({folder.anchor})가 NTFS가 아니거나 재분석 지점을 지원하지 않음: {exc.strerror}"
    finally:
        probe.unlink(missing_ok=True)
