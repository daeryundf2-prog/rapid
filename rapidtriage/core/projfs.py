from __future__ import annotations

import ctypes
import functools
import os
import threading
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

S_OK = 0
_E_FAIL = 0x80004005 - (1 << 32)
_E_FILE_NOT_FOUND = 0x80070002 - (1 << 32)
_E_INVALIDARG = 0x80070057 - (1 << 32)
_FLAG_RESTART_SCAN = 0x1
_FILETIME_EPOCH_OFFSET = 116_444_736_000_000_000
_ATTR_DIRECTORY = 0x10
_ATTR_ARCHIVE = 0x20
_WRITE_CHUNK = 8 << 20


@dataclass(frozen=True)
class TreeEntry:
    entry_id: int
    name: str
    is_dir: bool
    size: int
    atime_ns: int | None
    mtime_ns: int | None


class TreeSource(Protocol):
    def lookup(self, parts: Sequence[str]) -> TreeEntry | None: ...

    def children(self, entry: TreeEntry) -> list[TreeEntry]: ...

    def read(self, entry: TreeEntry, offset: int, length: int) -> bytes: ...


def to_filetime(ns: int | None, fallback_ns: int) -> int:
    return (fallback_ns if ns is None else ns) // 100 + _FILETIME_EPOCH_OFFSET


class _GUID(ctypes.Structure):
    _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16), ("Data3", ctypes.c_uint16), ("Data4", ctypes.c_ubyte * 8)]


class _VersionInfo(ctypes.Structure):
    _fields_ = [("ProviderID", ctypes.c_ubyte * 128), ("ContentID", ctypes.c_ubyte * 128)]


class _CallbackData(ctypes.Structure):
    _fields_ = [
        ("Size", ctypes.c_uint32),
        ("Flags", ctypes.c_uint32),
        ("NamespaceVirtualizationContext", ctypes.c_void_p),
        ("CommandId", ctypes.c_int32),
        ("FileId", _GUID),
        ("DataStreamId", _GUID),
        ("FilePathName", ctypes.c_wchar_p),
        ("VersionInfo", ctypes.POINTER(_VersionInfo)),
        ("TriggeringProcessId", ctypes.c_uint32),
        ("TriggeringProcessImageFileName", ctypes.c_wchar_p),
        ("InstanceContext", ctypes.c_void_p),
    ]


class _BasicInfo(ctypes.Structure):
    _fields_ = [
        ("IsDirectory", ctypes.c_ubyte),
        ("FileSize", ctypes.c_int64),
        ("CreationTime", ctypes.c_int64),
        ("LastAccessTime", ctypes.c_int64),
        ("LastWriteTime", ctypes.c_int64),
        ("ChangeTime", ctypes.c_int64),
        ("FileAttributes", ctypes.c_uint32),
    ]


class _Pair(ctypes.Structure):
    _fields_ = [("a", ctypes.c_uint32), ("b", ctypes.c_uint32)]


class _PlaceholderInfo(ctypes.Structure):
    _fields_ = [
        ("FileBasicInfo", _BasicInfo),
        ("EaInformation", _Pair),
        ("SecurityInformation", _Pair),
        ("StreamsInformation", _Pair),
        ("VersionInfo", _VersionInfo),
        ("VariableData", ctypes.c_ubyte * 1),
    ]


_P = ctypes.POINTER(_CallbackData)
_FUNC = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)
_CB_ENUM = _FUNC(ctypes.c_long, _P, ctypes.POINTER(_GUID))
_CB_GETDIR = _FUNC(ctypes.c_long, _P, ctypes.POINTER(_GUID), ctypes.c_wchar_p, ctypes.c_void_p)
_CB_PLACEHOLDER = _FUNC(ctypes.c_long, _P)
_CB_DATA = _FUNC(ctypes.c_long, _P, ctypes.c_uint64, ctypes.c_uint32)


class _Callbacks(ctypes.Structure):
    _fields_ = [
        ("Start", _CB_ENUM),
        ("End", _CB_ENUM),
        ("GetDir", _CB_GETDIR),
        ("Placeholder", _CB_PLACEHOLDER),
        ("Data", _CB_DATA),
        ("Query", ctypes.c_void_p),
        ("Notify", ctypes.c_void_p),
        ("Cancel", ctypes.c_void_p),
    ]


@functools.cache
def _library() -> Any | None:
    if os.name != "nt":
        return None
    try:
        lib = ctypes.WinDLL("ProjectedFSLib.dll")
    except OSError:
        return None
    lib.PrjMarkDirectoryAsPlaceholder.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_void_p, ctypes.POINTER(_GUID)]
    lib.PrjMarkDirectoryAsPlaceholder.restype = ctypes.c_long
    lib.PrjStartVirtualizing.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(_Callbacks), ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    lib.PrjStartVirtualizing.restype = ctypes.c_long
    lib.PrjStopVirtualizing.argtypes = [ctypes.c_void_p]
    lib.PrjStopVirtualizing.restype = None
    lib.PrjFillDirEntryBuffer.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(_BasicInfo), ctypes.c_void_p]
    lib.PrjFillDirEntryBuffer.restype = ctypes.c_long
    lib.PrjWritePlaceholderInfo.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.POINTER(_PlaceholderInfo), ctypes.c_uint32]
    lib.PrjWritePlaceholderInfo.restype = ctypes.c_long
    lib.PrjAllocateAlignedBuffer.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    lib.PrjAllocateAlignedBuffer.restype = ctypes.c_void_p
    lib.PrjFreeAlignedBuffer.argtypes = [ctypes.c_void_p]
    lib.PrjFreeAlignedBuffer.restype = None
    lib.PrjWriteFileData.argtypes = [ctypes.c_void_p, ctypes.POINTER(_GUID), ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint32]
    lib.PrjWriteFileData.restype = ctypes.c_long
    lib.PrjFileNameMatch.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p]
    lib.PrjFileNameMatch.restype = ctypes.c_ubyte
    lib.PrjFileNameCompare.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p]
    lib.PrjFileNameCompare.restype = ctypes.c_int
    return lib


def projfs_available() -> bool:
    return _library() is not None


def new_instance_id() -> bytes:
    return uuid.uuid4().bytes_le


def mark_root(root: str, instance_id: bytes) -> int:
    lib = _library()
    if lib is None:
        raise OSError("ProjectedFSLib.dll is not available")
    guid = _GUID()
    ctypes.memmove(ctypes.byref(guid), instance_id, 16)
    return int(lib.PrjMarkDirectoryAsPlaceholder(root, None, None, ctypes.byref(guid)))


@dataclass
class ProviderStats:
    placeholders: int = 0
    files_read: int = 0
    bytes_read: int = 0
    read_errors: int = 0
    short_reads: int = 0


class ProjectedTree:
    def __init__(self, root: str, source: TreeSource, *, created_ns: int, on_read: Callable[[TreeEntry, int], None] | None = None) -> None:
        self.root = root
        self.source = source
        self.created_ns = created_ns
        self.stats = ProviderStats()
        self._on_read = on_read
        self._lock = threading.Lock()
        self._enums: dict[bytes, dict[str, Any]] = {}
        self._sorted: dict[int, list[TreeEntry]] = {}
        self._first_read: set[int] = set()
        self._ctx = ctypes.c_void_p()
        self._callbacks = _Callbacks(
            _CB_ENUM(self._on_start),
            _CB_ENUM(self._on_end),
            _CB_GETDIR(self._on_get_dir),
            _CB_PLACEHOLDER(self._on_placeholder),
            _CB_DATA(self._on_data),
            None,
            None,
            None,
        )

    def start(self) -> int:
        lib = _library()
        if lib is None:
            raise OSError("ProjectedFSLib.dll is not available")
        return int(lib.PrjStartVirtualizing(self.root, ctypes.byref(self._callbacks), None, None, ctypes.byref(self._ctx)))

    def stop(self) -> None:
        lib = _library()
        if lib is not None and self._ctx.value:
            lib.PrjStopVirtualizing(self._ctx)
            self._ctx = ctypes.c_void_p()

    def _basic(self, entry: TreeEntry) -> _BasicInfo:
        info = _BasicInfo()
        info.IsDirectory = 1 if entry.is_dir else 0
        info.FileSize = 0 if entry.is_dir else entry.size
        info.CreationTime = to_filetime(None, self.created_ns)
        info.LastAccessTime = to_filetime(entry.atime_ns, self.created_ns)
        info.LastWriteTime = to_filetime(entry.mtime_ns, self.created_ns)
        info.ChangeTime = to_filetime(None, self.created_ns)
        info.FileAttributes = _ATTR_DIRECTORY if entry.is_dir else _ATTR_ARCHIVE
        return info

    @staticmethod
    def _parts(path: str | None) -> list[str]:
        return [part for part in (path or "").split("\\") if part]

    def _sorted_children(self, entry: TreeEntry) -> list[TreeEntry]:
        with self._lock:
            cached = self._sorted.get(entry.entry_id)
        if cached is not None:
            return cached
        lib = _library()
        assert lib is not None
        items = sorted(self.source.children(entry), key=functools.cmp_to_key(lambda a, b: lib.PrjFileNameCompare(a.name, b.name)))
        with self._lock:
            self._sorted[entry.entry_id] = items
        return items

    @staticmethod
    def _key(guid: Any) -> bytes:
        return ctypes.string_at(ctypes.addressof(guid.contents), 16)

    def _on_start(self, _cb: Any, enum_id: Any) -> int:
        with self._lock:
            self._enums[self._key(enum_id)] = {"items": None, "pos": 0}
        return S_OK

    def _on_end(self, _cb: Any, enum_id: Any) -> int:
        with self._lock:
            self._enums.pop(self._key(enum_id), None)
        return S_OK

    def _on_get_dir(self, cb: Any, enum_id: Any, expression: str | None, handle: int) -> int:
        try:
            with self._lock:
                state = self._enums.get(self._key(enum_id))
            if state is None:
                return _E_INVALIDARG
            data = cb.contents
            lib = _library()
            assert lib is not None
            if state["items"] is None or data.Flags & _FLAG_RESTART_SCAN:
                parent = self.source.lookup(self._parts(data.FilePathName))
                items = self._sorted_children(parent) if parent is not None and parent.is_dir else []
                if expression:
                    items = [item for item in items if lib.PrjFileNameMatch(item.name, expression)]
                state["items"], state["pos"] = items, 0
            items = state["items"]
            while state["pos"] < len(items):
                item = items[state["pos"]]
                if lib.PrjFillDirEntryBuffer(item.name, ctypes.byref(self._basic(item)), handle) != S_OK:
                    break
                state["pos"] += 1
            return S_OK
        except Exception:
            return _E_FAIL

    def _on_placeholder(self, cb: Any) -> int:
        try:
            data = cb.contents
            parts = self._parts(data.FilePathName)
            entry = self.source.lookup(parts)
            if entry is None:
                return _E_FILE_NOT_FOUND
            info = _PlaceholderInfo()
            info.FileBasicInfo = self._basic(entry)
            name = "\\".join([*parts[:-1], entry.name])
            lib = _library()
            assert lib is not None
            result = int(lib.PrjWritePlaceholderInfo(data.NamespaceVirtualizationContext, name, ctypes.byref(info), ctypes.sizeof(info)))
            with self._lock:
                self.stats.placeholders += 1
            return result
        except Exception:
            return _E_FAIL

    def _on_data(self, cb: Any, offset: int, length: int) -> int:
        data = cb.contents
        entry = None
        try:
            entry = self.source.lookup(self._parts(data.FilePathName))
            if entry is None or entry.is_dir:
                return _E_FILE_NOT_FOUND
            lib = _library()
            assert lib is not None
            position, end = int(offset), int(offset) + int(length)
            while position < end:
                want = min(_WRITE_CHUNK, end - position)
                chunk = self.source.read(entry, position, want)
                if len(chunk) < want:
                    # WHY: a record's runs can end before its recorded size (past the volume); the unreadable evidence
                    # tail reads as zeros and is counted, where a full copy stops short.
                    chunk += bytes(want - len(chunk))
                    with self._lock:
                        self.stats.short_reads += 1
                buffer = lib.PrjAllocateAlignedBuffer(data.NamespaceVirtualizationContext, want)
                if not buffer:
                    raise MemoryError("PrjAllocateAlignedBuffer")
                try:
                    ctypes.memmove(buffer, chunk, want)
                    result = int(lib.PrjWriteFileData(data.NamespaceVirtualizationContext, ctypes.byref(data.DataStreamId), buffer, position, want))
                finally:
                    lib.PrjFreeAlignedBuffer(buffer)
                if result != S_OK:
                    return result
                position += want
            with self._lock:
                first = entry.entry_id not in self._first_read
                self._first_read.add(entry.entry_id)
                if first:
                    self.stats.files_read += 1
                self.stats.bytes_read += int(length)
            if self._on_read is not None:
                self._on_read(entry, int(length))
            return S_OK
        except Exception:
            with self._lock:
                self.stats.read_errors += 1
            return _E_FAIL
