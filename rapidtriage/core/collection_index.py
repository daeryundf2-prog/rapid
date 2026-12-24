"""Run-scoped directory listings and one-open signature/hash reads."""

from __future__ import annotations

import errno
import hashlib
import io
import json
import os
import stat
import sys
import tempfile
import threading
import weakref
from collections import Counter, deque
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from itertools import islice
from pathlib import Path
from typing import BinaryIO, NamedTuple

from .collect_engine import ENGINE_ENV, selected_module
from .collection_scope import current_scope
from .e01_extract_engine import (
    E01_CATALOG_FILE_NAME,
    e01_catalog_enabled,
    e01_selective_enabled,
)
from .e01_lazy import lazy_requested
from .extraction_failures import E01_EXTRACT_DIR_NAME
from .link_safe_walk import REPARSE_TAG_NAME_SURROGATE, info_is_link

HEAD_BYTES = 4096
# WHY: FILETIME ticks (100 ns units since 1601-01-01) are the catalog row's modified/accessed
# timestamp encoding; engines/rust/crates/rapid-extract/src/image.rs's list_metadata uses the
# same epoch conversion.
_FILETIME_EPOCH_DELTA_TICKS = 116_444_736_000_000_000

# WHY: a catalog-only file's bytes are read from the E01 image, not a real path under root, so
# the run must record which image/partition offset to read: {realpath(CollectionIndex root):
# (segments, partition_offset, partition_size)}, registered once per run by e01.py.
_E01_IMAGE_SOURCES: dict[str, tuple[list[str], int, int]] = {}


def e01_image_sources() -> dict[str, tuple[list[str], int, int]]:
    """Every registered E01 image source, for a collection worker process."""
    return dict(_E01_IMAGE_SOURCES)


def restore_e01_image_sources(sources: dict[str, tuple[list[str], int, int]]) -> None:
    _E01_IMAGE_SOURCES.update(sources)


def register_e01_image_source(root: Path, *, segments: list, partition_offset: int, partition_size: int) -> None:
    """Record where a catalog-only file under ``root`` (a run's stage directory, the parent of
    ``fs/``) reads its full bytes from on demand. A no-op to call when selective extraction never
    ran: nothing looks this registry up unless a catalog row has no real backing file."""
    _E01_IMAGE_SOURCES[os.path.realpath(root)] = (
        [str(path) for path in segments], int(partition_offset), int(partition_size),
    )


def _ticks_to_epoch(ticks: object) -> float:
    if ticks is None:
        return 0.0
    return (int(ticks) - _FILETIME_EPOCH_DELTA_TICKS) / 10_000_000.0


def _load_extract_module():
    from .e01_extract_engine import load_extract_extension

    return load_extract_extension()


BATCH_SIZE = 256
MEMORY_HEAD_LIMIT = 8 * 1024 * 1024
_CATALOG_LINE = "_catalog_line"
SCRATCH_HEAD_LIMIT = 64 * 1024 * 1024
DUPLICATE_HASH_LIMIT = 50 * 1024 * 1024
FINGERPRINT_FILE_LIMIT = 5000
FINGERPRINT_HASH_LIMIT = 16 * 1024 * 1024


def scratch_directory(root: Path, scratch_parent: Path | None) -> Path | None:
    """Choose an existing temporary directory outside the evidence, without a write probe."""
    # tempfile.gettempdir() creates a test file when first called. In particular,
    # do not let it probe TMPDIR on a mounted evidence volume.
    real_root = root.resolve()
    candidates = [tempfile.tempdir, *(os.environ.get(key) for key in ("TMPDIR", "TEMP", "TMP")), scratch_parent]
    if os.name != "nt":
        candidates.append("/tmp")
    for candidate in candidates:
        if candidate is None:
            continue
        path = Path(os.fsdecode(candidate)).resolve()
        if not path.is_relative_to(real_root) and path.is_dir() and os.access(path, os.W_OK):
            return path
    return None


def snapshot_scratch_directory(path: Path, root: Path | None = None) -> Path | None:
    """Scratch for a private copy of evidence ``path``, outside the run's evidence root.

    The root is ``root`` when given, else the indexed or declared root of the current
    collection that holds ``path``, else the file's own folder. The run's
    ``scratch_parent`` is a candidate too.
    """
    scope = current_scope()
    options = scope.build_options if scope is not None else {}
    if root is None:
        index = index_for(path)
        declared = options.get("scratch_root") or (scope.root if scope is not None else None)
        if index is not None:
            root = index.root
        # WHY: live triage of C:\Users finds TEMP inside the evidence root, and a copy there joins the evidence tree.
        elif declared is not None and path.resolve().is_relative_to(Path(declared).resolve()):
            root = Path(declared)
        else:
            root = path.parent
    return scratch_directory(root, options.get("scratch_parent"))


def _worker_count() -> int:
    try:
        count = int(os.environ.get("RAPIDTRIAGE_COLLECT_THREADS", "8"))
    except ValueError:
        count = 8
    return min(64, max(1, count))


def _os_error(code: int, path: str) -> OSError:
    # Both listing backends encode Windows CRT errno as a negative number,
    # keeping it distinct from Win32 error codes.
    if os.name == "nt" and code >= 0:
        # Windows converts the native code to the corresponding errno/subclass.
        from ctypes import FormatError

        return OSError(0, FormatError(code).strip(), path, code)
    number = -code if os.name == "nt" else code
    return OSError(number, os.strerror(number), path)


def _code(exc: OSError) -> int:
    winerror = getattr(exc, "winerror", None)
    if winerror is not None:
        return winerror
    number = exc.errno or errno.EIO
    return -number if os.name == "nt" else number


class _DirectoryListing(list):
    def __init__(self):
        super().__init__()
        self.inventory: dict[str, os.DirEntry[str]] = {}


def _list_dir(directory: Path):
    entries = _DirectoryListing()
    try:
        with os.scandir(directory) as iterator:
            for item in iterator:
                try:
                    # Windows DirEntry.stat may omit inode and device; providers
                    # expect the complete result that the old snapshot's lstat supplied.
                    info = os.lstat(item.path) if os.name == "nt" else item.stat(follow_symlinks=False)
                    entries.append((item.name, info, None))
                    if os.name == "nt":
                        entries.inventory[item.name] = item
                except OSError as exc:
                    entries.append((item.name, None, _code(exc)))
                    entries.inventory[item.name] = item
        return entries, None
    except OSError as exc:
        return entries, _code(exc)


def _inventory_dirents(directory: Path, names):
    # The providers need full lstat results, but the files stage used FindFirstFile
    # metadata on Windows, and d_type on Unix even when lstat failed. Python
    # already has those DirEntries; native listing rows carry only lstat.
    if isinstance(names, _DirectoryListing):
        return names.inventory
    needed = {name for name, info, _ in names if info is None or os.name == "nt"}
    entries = {}
    if needed:
        try:
            with os.scandir(directory) as listing:
                for item in listing:
                    if item.name in needed:
                        entries[item.name] = item
        except OSError:
            pass  # Retain any entries returned before the listing failed.
    return entries


# Distinct from positive system error codes and negative Windows CRT errno.
CHANGED_DURING_COLLECTION = -(1 << 30)


class ChangedDuringCollectionError(OSError):
    def __init__(self, path):
        super().__init__(errno.EIO, "file changed during collection", os.fspath(path))


def check_version(path: Path, current: os.stat_result, expected: os.stat_result) -> None:
    if (
        not stat.S_ISREG(current.st_mode)
        or info_is_link(current)
        or not os.path.samestat(current, expected)
        or current.st_size != expected.st_size
        or current.st_mtime_ns != expected.st_mtime_ns
    ):
        raise ChangedDuringCollectionError(path)


def _open_nofollow(path, flags):
    return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))


def _check_descriptor(path, descriptor, expected):
    try:
        current = os.fstat(descriptor)
    except OSError as exc:
        raise ChangedDuringCollectionError(path) from exc
    check_version(path, current, expected)


def checked_open(path, expected, mode="rb", buffering=-1, encoding=None, errors=None, newline=None,
                 *, source_path=None, on_changed=None):
    # Keep the logical name on the stream even when an admitted link opens
    # through its physical path. io.open handles all mode/buffering validation.
    def opener(_name, flags):
        if not hasattr(os, "O_NOFOLLOW"):
            check_version(path, os.lstat(path), expected)
        try:
            descriptor = _open_nofollow(path, flags)
        except OSError as exc:
            if exc.errno is not None and exc.errno == getattr(errno, "ELOOP", None):
                raise ChangedDuringCollectionError(path) from exc
            check_version(path, os.lstat(path), expected)
            raise
        try:
            _check_descriptor(path, descriptor, expected)
        except BaseException:
            os.close(descriptor)
            raise
        return descriptor

    name = path if source_path is None else source_path
    try:
        stream = open(name, mode, buffering, encoding, errors, newline, opener=opener)
    except ChangedDuringCollectionError:
        if on_changed is not None:
            on_changed(name)
        raise

    # BufferedReader and TextIOWrapper both close their raw FileIO, including
    # after detach(). Keep native IO types and avoid retaining a bound method
    # or the stream in its own callback, so refcount-based close still works.
    buffer = stream.buffer if isinstance(stream, io.TextIOWrapper) else stream
    raw = buffer.raw if isinstance(buffer, io.BufferedReader) else buffer
    raw_ref = weakref.ref(raw)
    close = type(raw).close

    def checked_close():
        handle = raw_ref()
        if handle is None or handle.closed:
            return
        try:
            _check_descriptor(path, handle.fileno(), expected)
        except ChangedDuringCollectionError:
            if on_changed is not None:
                on_changed(name)
            raise
        finally:
            close(handle)

    raw.close = checked_close
    return stream


class _HeadFirstReader(io.RawIOBase):
    """An unbuffered binary stream over one indexed file that answers reads inside the indexed head
    from the index and opens the file itself only for a read past it (or for ``fileno``)."""

    def __init__(self, name: str, head: bytes, size: int, open_file: Callable[[], BinaryIO]) -> None:
        super().__init__()
        self.name = name
        self._head = head
        self._size = size
        self._open_file = open_file
        self._file: BinaryIO | None = None
        self._position = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def _opened(self) -> BinaryIO:
        if self._file is None:
            self._file = self._open_file()
        return self._file

    def fileno(self) -> int:
        return self._opened().fileno()

    def tell(self) -> int:
        return self._position

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self._position, io.SEEK_END: self._size}[whence]
        if base + offset < 0:
            raise ValueError("negative seek position")
        self._position = base + offset
        return self._position

    def readinto(self, buffer) -> int:
        view = memoryview(buffer).cast("B")
        end = min(self._position + len(view), self._size)
        if end <= self._position:
            return 0
        if end <= len(self._head):
            count = end - self._position
            view[:count] = self._head[self._position:end]
        else:
            handle = self._opened()
            handle.seek(self._position)
            count = handle.readinto(view) or 0
        self._position += count
        return count

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None
        super().close()


def head_first_stream(path: Path, open_file: Callable[[], BinaryIO]) -> BinaryIO | None:
    """A binary stream for ``path`` that reads its indexed head without opening the file, or None
    when the index holds no usable head for it."""
    index, record = _content(path)
    if record is None or record.head_error is not None:
        return None
    validate_content(path)
    head = index.prefix(record, record.length)
    if head is None:
        return None
    return _HeadFirstReader(str(path), head, record.info.st_size, open_file)  # type: ignore[return-value]


def native_file_handle(stream: BinaryIO) -> int:
    descriptor = stream.fileno()
    if os.name == "nt":
        import msvcrt

        return msvcrt.get_osfhandle(descriptor)
    return descriptor


def _scan_file(job, native_reader=None):
    path, hash_full, *stats = job
    head = b""
    head_complete = False
    try:
        # Direct users of the native batch API can also submit (path, hash)
        # pairs. The index always supplies its original enumeration stat.
        expected = stats[0] if stats else os.lstat(path)
        with checked_open(path, expected) as handle:
            if native_reader is not None:
                return native_reader(native_file_handle(handle), hash_full)
            head = handle.read(HEAD_BYTES)
            if head.startswith(b"MZ"):
                end = int.from_bytes(head[60:64], "little") + 4
                if len(head) == HEAD_BYTES and HEAD_BYTES < end <= 65540:
                    head += handle.read(end - len(head))
            head_complete = True
            if not hash_full:
                return head, None, None, None
            hashers = (
                hashlib.md5(usedforsecurity=False),
                hashlib.sha1(usedforsecurity=False),
                hashlib.sha256(),
            )
            for hasher in hashers:
                hasher.update(head)
            for chunk in iter(lambda: handle.read(256 * 1024), b""):
                for hasher in hashers:
                    hasher.update(chunk)
            return head, tuple(hasher.hexdigest() for hasher in hashers), None, None
    except ChangedDuringCollectionError:
        return b"", None, CHANGED_DURING_COLLECTION, CHANGED_DURING_COLLECTION
    except OSError as exc:
        code = _code(exc)
        return head, None, None if head_complete else code, code if hash_full else None


class Entry(NamedTuple):
    """Provider lstat and, where it differs, the files walk's directory entry."""

    path: str
    info: os.stat_result | None
    error: int | None
    visible: bool
    dirent: os.DirEntry[str] | None = None

    @property
    def name(self) -> str:
        return os.path.basename(self.path)

    def is_symlink(self) -> bool:
        if self.dirent is not None:
            return self.dirent.is_symlink()
        return stat.S_ISLNK(self.stat().st_mode)

    def stat(self, *, follow_symlinks: bool = False) -> os.stat_result:
        if self.dirent is not None and (not follow_symlinks or self.info is None):
            return self.dirent.stat(follow_symlinks=follow_symlinks)
        if self.info is None:
            if self.error is None:
                raise OSError(errno.EIO, os.strerror(errno.EIO), self.path)
            raise _os_error(self.error, self.path)
        if follow_symlinks and info_is_link(self.info):
            return os.stat(self.path)
        return self.info

    def _dirent_is_link(self) -> bool:
        if self.info is not None:
            return info_is_link(self.info)
        # On Unix the no-follow d_type check already excludes symlinks.
        return os.name == "nt" and info_is_link(self.dirent.stat(follow_symlinks=False))

    def is_dir(self, *, follow_symlinks: bool = False) -> bool:
        if self.dirent is not None:
            return self.dirent.is_dir(follow_symlinks=follow_symlinks) and (
                follow_symlinks or not self._dirent_is_link()
            )
        info = self.stat(follow_symlinks=follow_symlinks)
        return stat.S_ISDIR(info.st_mode) and (follow_symlinks or not info_is_link(info))

    def is_file(self, *, follow_symlinks: bool = False) -> bool:
        if self.dirent is not None:
            return self.dirent.is_file(follow_symlinks=follow_symlinks) and (
                follow_symlinks or not self._dirent_is_link()
            )
        info = self.stat(follow_symlinks=follow_symlinks)
        return stat.S_ISREG(info.st_mode) and (follow_symlinks or not info_is_link(info))


class _DirectoryEntries:
    """Keep the directory path once, and the usual child as just name -> lstat."""

    __slots__ = ("children", "directory")

    def __init__(self, directory: str):
        self.directory = directory
        self.children: dict[str, os.stat_result | Entry] = {}

    def add(self, name: str, entry: Entry) -> None:
        # The uncommon cases carry a listing error, a pruning decision or a
        # Windows DirEntry. Keep all of that information for their consumers.
        name = sys.intern(name)
        if entry.visible and entry.info is not None and entry.dirent is None:
            self.children[name] = entry.info
        else:
            self.children[name] = entry

    def _entry(self, name: str, child: os.stat_result | Entry) -> Entry:
        if isinstance(child, Entry):
            return child
        return Entry(os.path.join(self.directory, name), child, None, True)

    def get(self, name: str) -> Entry | None:
        child = self.children.get(name)
        return None if child is None else self._entry(name, child)

    def __iter__(self) -> Iterator[Entry]:
        for name, child in self.children.items():
            yield self._entry(name, child)

    def __len__(self) -> int:
        return len(self.children)


class _JunctionDirectory(Entry):
    """An internal mount-point entry with an admitted, cycle-free target listing."""

    def is_dir(self, *, follow_symlinks: bool = False) -> bool:
        return True


class _JunctionEntries:
    def __init__(self, directory: str, originals: _DirectoryEntries):
        self.directory = directory
        self.originals = originals

    def get(self, name: str) -> Entry | None:
        entry = self.originals.get(name)
        return entry._replace(path=os.path.join(self.directory, name)) if entry else None

    def __iter__(self):
        for original in self.originals:
            yield original._replace(path=os.path.join(self.directory, os.path.basename(original.path)))


class CatalogHead(NamedTuple):
    """A head kept in the E01 catalog JSONL itself: the row starts at ``offset`` of ``path``."""

    path: str
    offset: int


class Content(NamedTuple):
    head: bytes | int | CatalogHead | None  # WHY: head bytes live in memory, at a scratch-file offset, or in a catalog JSONL row
    length: int
    hashes: tuple[str, str, str] | None
    head_error: int | None
    hash_error: int | None
    info: os.stat_result


def _absolute(path: Path) -> str:
    # Lexically collapsing ".." across a symlink can identify the wrong file.
    if ".." in path.parts:
        return os.path.realpath(path)
    return str(path) if path.is_absolute() else os.path.abspath(path)


def _below(path: str, root: str) -> bool:
    # Path equality on Windows folds case even inside a case-sensitive NTFS directory.
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def _synthetic_stat_result(*, is_dir: bool, size: int, modified_ticks: object, accessed_ticks: object) -> os.stat_result:
    """A fabricated ``os.stat_result`` for a path that exists only in a catalog row: not backed
    by any real inode, so its device/inode are 0 (never aliased to a real file's identity)."""
    mode = (stat.S_IFDIR | 0o755) if is_dir else (stat.S_IFREG | 0o644)
    mtime = _ticks_to_epoch(modified_ticks)
    atime = _ticks_to_epoch(accessed_ticks) if accessed_ticks is not None else mtime
    base = (mode, 0, 0, 1, 0, 0, size, int(atime), int(mtime), int(mtime))
    extra = {
        "st_atime": atime, "st_mtime": mtime, "st_ctime": mtime,
        "st_atime_ns": int(atime * 1e9), "st_mtime_ns": int(mtime * 1e9), "st_ctime_ns": int(mtime * 1e9),
    }
    return os.stat_result(base, extra)


def _data_reparse_directory(info: os.stat_result) -> bool:
    tag = getattr(info, "st_reparse_tag", 0)
    return stat.S_ISDIR(info.st_mode) and bool(tag) and not tag & REPARSE_TAG_NAME_SURROGATE


class CollectionIndex:
    def __init__(self, root: Path):
        self.root = root.absolute()
        self.root_text = str(self.root)
        self.real_root = os.path.realpath(self.root)
        self.directories: dict[str, tuple[_DirectoryEntries | _JunctionEntries, int | None]] = {}
        self.content: dict[str, Content] = {}
        self.link_paths: set[str] = set()
        self.alias_targets: dict[str, str] = {}
        self.changed_paths: set[str] = set()
        self.has_junctions = False
        self.scratch = None
        self.spill_failed = False
        self.lock = threading.Lock()
        self.head_bytes = 0
        # WHY: {key: (relative_path, size)} of every catalog JSONL row with no real file under
        # ``root`` to back it (RAPIDTRIAGE_E01_SELECTIVE); its listing/content all come from the
        # row, and a full read uses register_e01_image_source's image.
        self.catalog_only: dict[str, tuple[str, int]] = {}

    def key(self, path: str) -> str:
        # Providers use both the spelling supplied by the operator and resolved paths.
        if self.root_text == self.real_root or _below(path, self.root_text):
            return path
        if _below(path, self.real_root):
            suffix = path[len(self.real_root):].lstrip(os.sep)
            return os.path.join(self.root_text, suffix) if suffix else self.root_text
        return path

    def entry_for(self, key: str) -> Entry | None:
        directory, name = os.path.split(self.key(key))
        listing = self.directories.get(directory)
        return listing[0].get(name) if listing else None

    def read_path(self, path: Path) -> Path:
        target = self.alias_targets.get(self.key(_absolute(path)))
        if target is None:
            return path
        if self.key(os.path.realpath(path)) != target:
            raise ChangedDuringCollectionError(path)
        return Path(target)

    def directory_key(self, directory: Path) -> str:
        key = self.key(_absolute(directory))
        if key not in self.directories and key not in self.link_paths and os.name == "nt":
            if self.has_junctions and any(str(parent) in self.link_paths for parent in Path(key).parents):
                return key
            # A caller may use another capitalization on a case-insensitive volume.
            # Never resolve a directory link into a walkable target.
            try:
                info = os.lstat(directory)
            except OSError:
                return key
            if not info_is_link(info):
                key = self.key(os.path.realpath(directory))
        return key

    def close(self):
        with self.lock:
            if self.scratch is not None:
                self.scratch.close()
                self.scratch = None

    def build(
        self,
        prune: Callable[[Path], bool],
        *,
        scan_root: Path,
        known_good_limit: int,
        media_hashes: bool,
        files_enabled: bool,
        scratch_dir: Path | None,
        hash_candidate: Callable[[Path], bool] | None = None,
        signature_candidate: Callable[[Path], bool] | None = None,
        prefetch_hashes: bool = True,
    ) -> None:
        from ..artifacts.media import (
            AUDIO_EXTENSIONS,
            IMAGE_EXTENSIONS,
            PSD_EXTENSIONS,
            VIDEO_EXTENSIONS,
        )

        media = (
            IMAGE_EXTENSIONS | PSD_EXTENSIONS | AUDIO_EXTENSIONS | VIDEO_EXTENSIONS
            if prefetch_hashes and media_hashes
            else set()
        )
        module = selected_module()
        workers = _worker_count()
        # Auto can use the native walker, but OpenSSL's triple hash is faster
        # than the native implementation on arm64. Explicit Rust stays available.
        auto_hashing = prefetch_hashes and os.environ.get(ENGINE_ENV, "").strip().lower() == "auto"
        native_scan = module if not auto_hashing else None
        pool = nullcontext() if native_scan else ThreadPoolExecutor(max_workers=workers)
        sizes: Counter[int] = Counter()
        junctions: dict[str, str] = {}
        link_files: dict[str, os.stat_result] = {}
        link_names: dict[tuple[int, int] | str, list[str]] = {}

        def identity(path: str, info: os.stat_result):
            return (info.st_dev, info.st_ino) if info.st_ino else self.key(os.path.realpath(path))

        scan_root_key = os.path.normcase(os.fspath(scan_root))

        def in_scan_root(path: Path | str) -> bool:
            # WHY: Path.is_relative_to per file was a third of a whole-volume NTFS index build; this
            # string form folds case and separators the same way on Windows and is exact elsewhere.
            return _below(os.path.normcase(os.fspath(path)), scan_root_key)

        with pool as executor:
            pending = deque([self.root])
            while pending:
                batch = [
                    pending.popleft() for _ in range(min(len(pending), BATCH_SIZE))
                ]
                results = (
                    module.list_entries(batch, workers)
                    if module
                    else executor.map(_list_dir, batch)
                )
                for directory, (names, directory_error) in zip(batch, results):
                    entries = _DirectoryEntries(str(directory))
                    dirents = _inventory_dirents(directory, names)
                    self.directories[str(directory)] = entries, directory_error
                    for name, info, error in names:
                        path = directory / name
                        visible = not prune(path)
                        if info is None:
                            entry = Entry(str(path), None, error, visible, dirents.get(name))
                            entries.add(name, entry)
                            try:
                                if visible and entry.dirent is not None and entry.is_dir():
                                    pending.append(path)
                            except OSError:
                                pass
                            continue
                        if visible and info_is_link(info):
                            # Preserve internal file links for providers; external targets and
                            # directory loops are never opened by the scanner.
                            self.link_paths.add(str(path))
                            target = os.path.realpath(path)
                            visible = _below(target, self.real_root)
                            if visible:
                                try:
                                    followed = os.stat(path)
                                except OSError:
                                    pass  # dangling links remain visible in the snapshot
                                else:
                                    if stat.S_ISREG(followed.st_mode):
                                        self.alias_targets[str(path)] = self.key(target)
                                        link_files[str(path)] = followed
                                        link_names.setdefault(identity(str(path), followed), []).append(self.key(target))
                                    elif stat.S_ISDIR(followed.st_mode):
                                        tag = getattr(info, "st_reparse_tag", 0)
                                        if tag == 0xA0000003:
                                            junctions[str(path)] = self.key(target)
                                        elif _data_reparse_directory(info):
                                            # A data-carrying reparse directory can have ordinary
                                            # children. Redirected targets still use cycle-safe replay.
                                            physical = os.path.join(self.real_root, path.relative_to(self.root))
                                            if target == physical:
                                                pending.append(path)
                                                self.has_junctions = True
                                            else:
                                                junctions[str(path)] = self.key(target)
                        entries.add(name, Entry(str(path), info, None, visible, dirents.get(name)))
                        if visible and not info_is_link(info):
                            if stat.S_ISDIR(info.st_mode):
                                pending.append(path)
                            elif (
                                prefetch_hashes and files_enabled
                                and stat.S_ISREG(info.st_mode)
                                and in_scan_root(path)
                            ):
                                if hash_candidate is None or hash_candidate(path):
                                    sizes[info.st_size] += 1

            if junctions:
                self.has_junctions = True
                for alias, original in self._junction_entries(junctions):
                    info = link_files.get(original.path, original.info)
                    if info is None or not original.visible or not stat.S_ISREG(info.st_mode):
                        continue
                    link_names.setdefault(identity(original.path, info), []).append(original.path)
                    if prefetch_hashes and files_enabled and original.path not in link_files and in_scan_root(alias):
                        if hash_candidate is None or hash_candidate(Path(alias)):
                            sizes[info.st_size] += 1
                    # Prefer the physical path for the one-open job for this file.
                    link_files[alias] = info
                    self.alias_targets[alias] = self.alias_targets.get(original.path, original.path)

            def jobs():
                number = 0
                # Finalize linked targets after their aliases have contributed any hash requests.
                deferred = {}
                for entry, glob_match in self._ordered_entries():
                    if not entry.visible:
                        continue
                    info = link_files.get(entry.path, entry.info)
                    if info is None:
                        continue
                    if info_is_link(info) or not stat.S_ISREG(info.st_mode):
                        continue
                    if glob_match:
                        number += 1
                    path = Path(entry.path)
                    size = info.st_size
                    in_scope = files_enabled and in_scan_root(path)
                    full = prefetch_hashes and (
                        glob_match and number <= FINGERPRINT_FILE_LIMIT
                        and size <= FINGERPRINT_HASH_LIMIT
                        or path.suffix.lower() in media
                        or in_scope
                        and (
                            size <= known_good_limit
                            or 0 < size <= DUPLICATE_HASH_LIMIT
                            and sizes[size] > 1
                        )
                        and (hash_candidate is None or hash_candidate(path))
                    )
                    if not full and not in_scope and signature_candidate is not None and not signature_candidate(path):
                        if not link_names or identity(entry.path, info) not in link_names:
                            continue
                    if link_names:
                        key = identity(entry.path, info)
                        if key in link_names:
                            if key in deferred:
                                first, requested, _ = deferred[key]
                                full |= requested
                                # Prefer the target's name if it was enumerated.
                                if entry.path in link_files:
                                    path = first
                            deferred[key] = path, full, info
                            link_names[key].append(entry.path)
                            continue
                    yield path, full, info
                yield from deferred.values()

            catalog_rows = self._catalog_rows_for_run()
            if catalog_rows and e01_selective_enabled():
                # WHY: only selective extraction leaves cataloged files out of fs/ on purpose; any
                # other catalog row without a file is one the extraction could not write either
                # (an NTFS long path, for example), and must stay absent as it is without a catalog.
                self._register_catalog_only_files(catalog_rows, scratch_dir)
            stream = jobs()
            while batch := list(islice(stream, BATCH_SIZE)):
                # WHY: a file a catalog JSONL row covers (same size, no error) skips the open/read
                # pass below: its hashes and head come from that row's bytes instead
                # (`_catalog_content`), for exactly the jobs the scan would otherwise make, so
                # memory stays bounded the same.
                pending = []
                for path, full, info in batch:
                    record = self._catalog_content(catalog_rows, path, info, scratch_dir)
                    if record is None:
                        pending.append((path, full, info))
                        continue
                    self._publish_content(path, info, record, link_names, identity)
                if not pending:
                    continue
                requests = [
                    (Path(self.alias_targets.get(str(path), path)), full, info)
                    for path, full, info in pending
                ]
                rows = (
                    native_scan.scan_files(requests, workers)
                    if native_scan
                    else executor.map(_scan_file, requests)
                )
                for (path, _, info), (head, hashes, head_error, hash_error) in zip(
                    pending, rows
                ):
                    location = self._store_head(head, scratch_dir)
                    record = Content(location, len(head), hashes, head_error, hash_error, info)
                    if head_error == CHANGED_DURING_COLLECTION:
                        self.changed_paths.add(str(path))
                    self._publish_content(path, info, record, link_names, identity)

    def _catalog_rows_for_run(self) -> dict[str, dict]:
        """``{absolute file path: catalog row}`` from every ``catalog.jsonl`` written next to an
        extraction root (``E01_EXTRACT_DIR_NAME``) found under this index, when
        ``e01_catalog_enabled()`` (the catalog, selective or on-demand flag). Empty by default: a
        build that never looks for a catalog file behaves exactly as before the flags existed.
        """
        if not e01_catalog_enabled():
            return {}
        rows: dict[str, dict] = {}
        seen: set[str] = set()
        for directory in list(self.directories):
            if os.path.basename(directory) != E01_EXTRACT_DIR_NAME:
                continue
            catalog_path = os.path.join(os.path.dirname(directory), E01_CATALOG_FILE_NAME)
            if catalog_path in seen:
                continue
            seen.add(catalog_path)
            try:
                with open(catalog_path, "rb") as handle:
                    offset = 0
                    for line in handle:
                        start, offset = offset, offset + len(line)
                        line = line.strip()
                        if not line:
                            continue
                        row = json.loads(line)
                        relative = row.get("path")
                        if relative:
                            row[_CATALOG_LINE] = CatalogHead(catalog_path, start)
                            rows[os.path.join(directory, *relative.split("/"))] = row
            except OSError:
                continue  # WHY: no catalog JSONL exists for this extraction root; its files keep the read path.
            except ValueError:
                continue  # WHY: a malformed catalog JSONL row must fall back to reading, never break the build.
        return rows

    def _catalog_content(self, catalog_rows: dict[str, dict], path: Path, info: os.stat_result,
                          scratch_dir: Path | None) -> Content | None:
        """The file's ``Content`` from its catalog row, or None to keep the read path: a missing
        row, a reported error, a size mismatch (the row is stale), or an ``MZ`` head without
        ``pe_head: true`` all fall through. ``pe_head`` marks a row written by a catalog pass that
        applies the same PE extended-head rule as the read path (`_scan_file`: an MZ head is
        extended past HEAD_BYTES to `e_lfanew + 4` when that end is in (HEAD_BYTES, 65540]); a row
        from an older catalog JSONL has no such field and its MZ head is never trusted, so it keeps
        falling through to the read path instead of serving a truncated head."""
        row = catalog_rows.get(str(path))
        if row is None or row.get("error") is not None or int(row.get("size", -1)) != info.st_size:
            return None
        try:
            head = bytes.fromhex(row.get("head_hex") or "")
        except ValueError:
            return None
        if head.startswith(b"MZ") and row.get("pe_head") is not True:
            return None
        # WHY: the catalog pass already hashed every byte extraction writes; keeping its digests even
        # where this build asked for none lets later readers (indexed_hashes) skip a full re-read.
        hashes = None if row.get("hash_skipped") else (row["md5"], row["sha1"], row["sha256"])
        location = self._store_head(head, scratch_dir)
        if location is None:
            # WHY: the head store is bounded (MEMORY_HEAD_LIMIT, SCRATCH_HEAD_LIMIT) and a volume's
            # heads outgrow it; the catalog JSONL already holds every head byte on disk, and a
            # head left unstored makes its reader open the file (on an on-demand tree, hydrate it).
            location = row.get(_CATALOG_LINE)
        return Content(location, len(head), hashes, None, None, info)

    def _publish_content(self, path: Path, info: os.stat_result, record: Content,
                          link_names: dict[tuple[int, int] | str, list[str]], identity: Callable) -> None:
        self.content[str(path)] = record
        if link_names:
            for alias in link_names.get(identity(str(path), info), ()):
                self.content[alias] = record

    def _register_catalog_only_files(self, catalog_rows: dict[str, dict], scratch_dir: Path | None) -> None:
        """Give every catalog row with no real file under this index (selective extraction never
        wrote it to ``fs/``) a synthetic directory entry and ``Content`` record, so listings,
        hashes and heads see it exactly as a real file the walk found -- built from the row alone,
        touching no filesystem path that does not exist."""
        for absolute, row in catalog_rows.items():
            if row.get("error") is not None or self.entry_for(absolute) is not None:
                continue  # WHY: an error catalog JSONL row has nothing to synthesize; an existing entry was extracted
            relative = row.get("path")
            if not relative:
                continue
            size = int(row.get("size") or 0)
            info = _synthetic_stat_result(
                is_dir=False, size=size,
                modified_ticks=row.get("modified_ticks"), accessed_ticks=row.get("accessed_ticks"),
            )
            parent_entries = self._ensure_synthetic_directory(os.path.dirname(absolute))
            name = os.path.basename(absolute)
            if parent_entries.get(name) is not None:
                continue
            parent_entries.add(name, Entry(absolute, info, None, True))
            key = self.key(absolute)
            self.catalog_only[key] = (relative, size)
            record = self._catalog_content({absolute: row}, Path(absolute), info, scratch_dir)
            if record is not None:
                self.content[absolute] = record

    def _ensure_synthetic_directory(self, path: str) -> _DirectoryEntries:
        """The ``_DirectoryEntries`` at ``path``, creating it (and any missing ancestor, up to a
        directory this index already has) as a synthetic, never-written directory."""
        key = self.key(path)
        existing = self.directories.get(key)
        if existing is not None:
            return existing[0]
        entries = _DirectoryEntries(key)
        self.directories[key] = (entries, None)
        parent = os.path.dirname(key)
        if parent and parent != key:
            parent_entries = self._ensure_synthetic_directory(parent)
            name = os.path.basename(key)
            if parent_entries.get(name) is None:
                parent_info = _synthetic_stat_result(is_dir=True, size=0, modified_ticks=None, accessed_ticks=None)
                parent_entries.add(name, Entry(key, parent_info, None, True))
        return entries

    def read_catalog_only(self, key: str) -> bytes:
        """Full bytes of the catalog-only file ``key``, read on demand from the E01 image
        ``register_e01_image_source`` recorded for the stage folder its extraction root is in."""
        relative, size = self.catalog_only[key]
        extraction_root = key[: -len(relative)].rstrip(os.sep)
        source = _E01_IMAGE_SOURCES.get(os.path.realpath(os.path.dirname(extraction_root)))
        if source is None:
            raise OSError(errno.EIO, "no E01 image source registered for a catalog-only read", key)
        segments, partition_offset, partition_size = source
        module, problem = _load_extract_module()
        if module is None:
            raise OSError(errno.EIO, f"E01 extraction extension unavailable for a catalog-only read: {problem}", key)
        return bytes(
            module.read_cataloged(
                segments=segments, partition_offset=partition_offset, partition_size=partition_size,
                relative_path=relative, offset=0, length=size,
            )
        )

    def _junction_entries(self, targets: dict[str, str]):
        """Share physical directory listings under each acyclic, in-scope junction spelling."""
        physical = self.directories.copy()
        pending = []
        for junction, target in targets.items():
            ancestors = frozenset(str(parent) for parent in Path(junction).parents)
            if target in physical and target not in ancestors:
                pending.append((junction, target, ancestors))
        while pending:
            display, source, ancestors = pending.pop()
            entries, error = physical[source]
            ancestors = ancestors | {source}
            self.directories[display] = _JunctionEntries(display, entries), error
            for entry in entries:
                name = os.path.join(display, os.path.basename(entry.path))
                if entry.path in self.link_paths:
                    self.link_paths.add(name)
                yield name, entry
                child = targets.get(entry.path, entry.path)
                if child in physical and child not in ancestors:
                    pending.append((name, child, ancestors))

    def glob_entries(self) -> Iterator[Entry]:
        """Replay Path.rglob('*') order and the interpreter's duplicate suppression."""
        for entry, glob_match in self._ordered_entries():
            if glob_match and entry.visible:
                yield entry

    def _ordered_entries(self):
        # 3.10/3.11's recursive selector yields each Path only once. Windows Path
        # equality folds case; keep the first spelling for glob consumers while the
        # files stage retains every physical entry and its individual bytes.
        modern = sys.version_info >= (3, 12)
        seen: set[str] | None = set() if not modern and os.name == "nt" else None

        def emit(directory):
            entries, error = self.directories[directory]
            if error is not None:
                return
            for entry in entries:
                if seen is None:
                    yield entry, True
                else:
                    folded = entry.path.lower()
                    yield entry, folded not in seen
                    seen.add(folded)

        pending = [self.root_text]
        if modern:
            yield from emit(self.root_text)
        while pending:
            directory = pending.pop()
            entries, error = self.directories[directory]
            if error is not None:
                continue
            subdirs = [entry.path for entry in entries if entry.path in self.directories]
            if modern:
                for child in subdirs:
                    yield from emit(child)
            else:
                yield from emit(directory)
            pending.extend(subdirs if sys.version_info >= (3, 13) else reversed(subdirs))

    def _store_head(self, head: bytes, scratch_dir: Path | None):
        if self.head_bytes + len(head) <= MEMORY_HEAD_LIMIT:
            self.head_bytes += len(head)
            return head
        if scratch_dir is None or self.spill_failed:
            # The evidence may cover the only available temp volume. Keep RAM bounded
            # and let a consumer read that prefix on demand.
            return None
        try:
            if self.scratch is None:
                # Publish only complete writes. A later disk-full error must leave
                # all previously recorded offsets readable.
                self.scratch = tempfile.TemporaryFile(dir=scratch_dir, buffering=0)
            offset = self.scratch.tell()
            if offset + len(head) > SCRATCH_HEAD_LIMIT:
                return None
            if self.scratch.write(head) == len(head):
                return offset
        except OSError:
            pass
        self.spill_failed = True
        return None

    def prefix(self, record: Content, length: int):
        if isinstance(record.head, bytes):
            return record.head[:length]
        if isinstance(record.head, CatalogHead):
            with open(record.head.path, "rb") as handle:
                handle.seek(record.head.offset)
                row = json.loads(handle.readline())
            return bytes.fromhex(row.get("head_hex") or "")[: min(record.length, length)]
        if record.head is not None:
            with self.lock:
                if self.scratch is None:
                    return None
                self.scratch.seek(record.head)
                return self.scratch.read(min(record.length, length))
        return None


# Low-level callers can publish independent indexes without starting a run.
# Replace the mapping on each change so copies of a context stay independent.
_standalone: ContextVar[dict[str, CollectionIndex]] = ContextVar("standalone_indexes")


def publish(index: CollectionIndex):
    key = index.real_root if os.name == "nt" else index.root_text
    _standalone.set({**_standalone.get({}), key: index})


def remove(root: Path) -> CollectionIndex | None:
    key = os.path.realpath(root) if os.name == "nt" else str(root.absolute())
    indexes = _standalone.get({}).copy()
    index = indexes.pop(key, None)
    _standalone.set(indexes)
    return index


def clear():
    for index in _standalone.get({}).values():
        index.close()
    _standalone.set({})


def _active_indexes():
    scope = current_scope()
    if scope is not None:
        return (scope.index,) if scope.index is not None else ()
    return tuple(reversed(_standalone.get({}).values()))


def index_for(path: Path) -> CollectionIndex | None:
    indexes = _active_indexes()
    if not indexes:
        return None
    key = _absolute(path)
    for index in indexes:
        if _below(key, index.root_text) or _below(key, index.real_root):
            return index
        if os.name == "nt":
            # Check the physical root as well: folding alone can confuse two
            # distinct case-sensitive directories on the same NTFS volume.
            for spelling in (index.root, Path(index.real_root)):
                absolute = Path(key)
                if absolute.is_relative_to(spelling):
                    rel = absolute.relative_to(spelling)
                    ancestor = absolute.parents[len(rel.parts) - 1] if rel.parts else absolute
                    if os.path.realpath(ancestor) == index.real_root:
                        return index
    return None


def _content(path: Path):
    indexes = _active_indexes()
    if not indexes:
        return None, None
    key = _absolute(path)
    for index in indexes:
        record = index.content.get(index.key(key))
        if record is not None:
            return index, record
        if os.name == "nt" and _below(os.path.normcase(key), os.path.normcase(index.root_text)):
            # Resolve actual names through the filesystem for a caller using a
            # different spelling. Case-sensitive directories can contain BOTH names.
            record = index.content.get(index.key(os.path.realpath(key)))
            if record is not None:
                return index, record
    return None, None


def note_changed(path: Path) -> None:
    index = index_for(path)
    if index is not None:
        with index.lock:
            index.changed_paths.add(index.key(_absolute(path)))


def collection_errors() -> list[dict[str, str]]:
    paths = set()
    for index in _active_indexes():
        with index.lock:
            paths.update(index.changed_paths)
    return [{"path": path, "reason": "changed during collection"} for path in sorted(paths)]


def read_expectation(path: Path) -> tuple[Path, os.stat_result | None]:
    """Retain the lexical entry's identity before resolving an admitted alias."""
    index, record = _content(path)
    index = index or index_for(path)
    if index is None:
        return path, None
    key = index.key(_absolute(path))
    try:
        if key in index.changed_paths or (record is not None and record.head_error == CHANGED_DURING_COLLECTION):
            raise ChangedDuringCollectionError(path)
        physical = index.read_path(path)
        if record is not None:
            return physical, record.info
        entry = index.entry_for(_absolute(physical))
        if entry is not None:
            # A listed object without a successful lstat has no trusted identity.
            # Keep any ordinary OS error (including Windows long-path failures).
            if entry.info is None:
                os.lstat(physical)
                raise ChangedDuringCollectionError(path)
            if not stat.S_ISREG(entry.info.st_mode) or info_is_link(entry.info):
                raise ChangedDuringCollectionError(path)
            return physical, entry.info
        return path, None
    except ChangedDuringCollectionError:
        note_changed(path)
        raise


def indexed_stat(path: Path) -> os.stat_result:
    """``path.stat()`` that also answers for a catalog-only file (``RAPIDTRIAGE_E01_SELECTIVE``):
    it has no real NTFS path to stat, so ``validate_content``'s catalog-row stat is the only
    answer a bare ``path.stat()`` cannot give. Falls through to a real stat for every other path,
    indexed or not, so a collector can call this unconditionally instead of guarding every stat
    with its own catalog-only check (the mistake that let a catalog-only file's unguarded
    ``path.stat()`` abort ``collect_signature_mismatch_artifacts`` partway through a scan)."""
    try:
        expected = validate_content(path)
    except ChangedDuringCollectionError:
        expected = None
    if expected is not None:
        return expected
    return os.stat(path)


def validate_content(path: Path) -> os.stat_result | None:
    physical, expected = read_expectation(path)
    if expected is not None:
        index = index_for(path)
        if index is not None and index.key(_absolute(path)) in index.catalog_only:
            return expected  # WHY: catalog-only (no real NTFS file to lstat against); the catalog JSONL row is final.
        try:
            check_version(path, os.lstat(physical), expected)
        except ChangedDuringCollectionError:
            note_changed(path)
            raise
    return expected


@contextmanager
def open_content(path: Path):
    data = catalog_only_bytes(path)
    if data is not None:
        with io.BytesIO(data) as stream:
            yield stream
        return
    physical, expected = read_expectation(path)
    if expected is None:
        with Path(physical).open("rb") as stream:
            yield stream
        return
    try:
        with checked_open(physical, expected) as stream:
            yield stream
    except ChangedDuringCollectionError:
        note_changed(path)
        raise


def collection_error_for(path: Path) -> str | None:
    index = index_for(path)
    if index is None:
        return None
    key = index.key(_absolute(path))
    if key in index.changed_paths:
        return "changed during collection"
    if key not in index.content:
        entry = index.entry_for(key)
        if entry is None or entry.info is None or not stat.S_ISREG(entry.info.st_mode):
            return None
    try:
        validate_content(path)
    except ChangedDuringCollectionError:
        return "changed during collection"
    except OSError:
        pass  # Ordinary missing/unreadable inputs retain the consumer's error.
    return None


def present(path: Path) -> bool:
    index = index_for(path)
    if index is not None and index.key(_absolute(path)) in index.catalog_only:
        return True  # WHY: catalog-only (no NTFS file ever written); an lstat below would wrongly report it absent.
    if index is not None and lazy_requested() and index.entry_for(_absolute(path)) is not None:
        # WHY: an on-demand EWF tree is read-only evidence that cannot change during the run,
        # and each lstat there is a Projected File System round trip to the provider process.
        return True
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        pass  # Retain inaccessible entries and their original error semantics.
    return True


def catalog_only_bytes(path: Path) -> bytes | None:
    """Full bytes of ``path`` read on demand from its E01 image, or None when ``path`` is not a
    catalog-only file (the ordinary read path serves it instead)."""
    index = index_for(path)
    if index is None:
        return None
    key = index.key(_absolute(path))
    if key not in index.catalog_only:
        return None
    return index.read_catalog_only(key)


def read_head(path: Path, size: int) -> bytes:
    """Read from a verified, fully prefetched snapshot when one is available."""
    try:
        return read_current_head(path, size)
    except ChangedDuringCollectionError:
        index, record = _content(path)
        # A standalone prefetch may own a complete verified copy. Its provider
        # snapshot can still serve those bytes after an in-place rewrite. The
        # inventory reports the change and no live digest can be paired with it.
        if (record is None or record.hashes is None or record.head_error is not None
                or record.length != record.info.st_size
                or not os.path.samestat(os.lstat(index.read_path(path)), record.info)):
            raise
        head = index.prefix(record, record.length)
        if head is None:
            raise
        return head if size < 0 else head[:size]


def read_current_head(path: Path, size: int) -> bytes:
    """Read a prefix for a current evidence row, including checked cache misses."""
    validate_content(path)
    index, record = _content(path)
    if record is not None and record.head_error is None and 0 <= size <= HEAD_BYTES:
        head = index.prefix(record, size)
        if head is not None:
            return head
    with open_content(path) as handle:
        return handle.read(size)


def magic_head(path: Path) -> bytes | None:
    index, record = _content(path)
    validate_content(path)
    if record is None or record.head_error is not None:
        return None
    return index.prefix(record, record.length)


def indexed_hashes(path: Path, stat_result: os.stat_result) -> dict[str, str] | None:
    index, record = _content(path)
    validate_content(path)
    if record is None or record.hash_error is not None:
        return None
    old = record.info
    try:
        check_version(path, stat_result, old)
    except ChangedDuringCollectionError:
        note_changed(path)
        raise
    if record.hashes is None and record.length == old.st_size:
        # A provider can select a short sidecar from parsing the parent. Its
        # captured head already contains every byte required for the digest.
        head = index.prefix(record, record.length)
        if head is not None and record.head_error is None:
            return {
                "md5": hashlib.md5(head, usedforsecurity=False).hexdigest(),
                "sha1": hashlib.sha1(head, usedforsecurity=False).hexdigest(),
                "sha256": hashlib.sha256(head).hexdigest(),
            }
    return (
        dict(zip(("md5", "sha1", "sha256"), record.hashes))
        if record.hashes is not None
        else None
    )


def _can_list_live(index: CollectionIndex, directory: Path) -> bool:
    # A directory present at build time may itself have been replaced by a
    # link. Check the whole route before opening an omitted directory live.
    key = Path(index.key(_absolute(directory)))
    root = next((p for p in (index.root, Path(index.real_root)) if key.is_relative_to(p)), None)
    if root is None or os.path.realpath(root) != index.real_root:
        return False
    current = root
    physical = index.real_root
    visited = {physical}
    for part in key.relative_to(root).parts:
        current /= part
        path_key = index.key(str(current))
        if path_key in index.link_paths and path_key not in index.directories:
            return False
        physical = os.path.join(physical, part)
        try:
            info = os.lstat(current)
        except OSError:
            continue  # scandir reports a missing or unreadable directory to its caller
        if info_is_link(info):
            target = os.path.realpath(current)
            plain_data_dir = _data_reparse_directory(info) and target == physical
            admitted_junction = path_key in index.link_paths and path_key in index.directories
            if not (plain_data_dir or admitted_junction) or not _below(target, index.real_root) or target in visited:
                return False
            physical = target
        visited.add(physical)
    return _below(os.path.realpath(directory), index.real_root)


def scandir(directory: Path):
    index = index_for(directory)
    if index is None:
        return os.scandir(directory)
    key = index.directory_key(directory)
    if key not in index.directories:
        return os.scandir(directory) if _can_list_live(index, directory) else nullcontext(())
    entries, error = index.directories[key]
    if error is not None and not entries:
        raise _os_error(error, str(directory))
    entries = (entry for entry in entries if entry.info is None or present(Path(entry.path)))
    if index.has_junctions:
        entries = (
            _JunctionDirectory(*entry) if entry.path in index.link_paths and entry.path in index.directories else entry
            for entry in entries
        )
    if key != str(directory):
        entries = (entry._replace(path=os.path.join(directory, os.path.basename(entry.path))) for entry in entries)
    if error is not None:
        def interrupted():
            yield from entries
            raise _os_error(error, str(directory))

        return nullcontext(interrupted())
    return nullcontext(entries)


def document_walk(root: Path):
    index = index_for(root)
    if index is None:
        yield from os.walk(root)
        return
    if index.directory_key(root) not in index.directories:
        if _can_list_live(index, root):
            for directory, dirs, names in os.walk(root):
                # os.walk can follow Windows junctions even with followlinks=False.
                yield directory, dirs, names
                dirs[:] = [name for name in dirs if _can_list_live(index, Path(directory) / name)]
        return
    pending = [root]
    while pending:
        directory = pending.pop()
        entries, error = index.directories[index.directory_key(directory)]
        if error is not None:
            continue
        dirs, files = [], []
        for entry in entries:
            path = Path(entry.path)
            if entry.info is not None and not present(path):
                continue
            # os.walk classifies links to directories as directories but does
            # not descend into them. File links are vetted by the caller.
            try:
                is_dir = entry.is_dir(follow_symlinks=True)
            except OSError:
                is_dir = False
            (dirs if is_dir else files).append(path.name)
        yield directory, dirs, files
        pending.extend(
            directory / name for name in reversed(dirs)
            if index.directory_key(directory / name) in index.directories
        )
