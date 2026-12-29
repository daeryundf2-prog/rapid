"""Path lookups and content reads answered from the active index."""

from __future__ import annotations

import errno
import hashlib
import io
import os
import shutil
import stat
import tempfile
import warnings
from collections.abc import Callable, Iterator
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from pathlib import Path
from typing import BinaryIO

from ..collection_scope import current_scope, evidence_scratch
from ..e01_lazy import lazy_requested
from ..link_safe_walk import info_is_link, note_unopened_folder
from ..memory_file import MemoryFile
from ..unread_evidence import note_opened, note_unread
from .checked_read import (
    CHANGED_DURING_COLLECTION,
    HEAD_BYTES,
    ChangedDuringCollectionError,
    check_version,
    checked_open,
)
from .index import CollectionIndex
from .listing import (
    _absolute,
    _below,
    _data_reparse_directory,
    _JunctionDirectory,
    _os_error,
)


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


def _declared_root() -> tuple[Path | None, Path | None]:
    """The evidence root the current run scope or :func:`scratch_outside` declared, and its private scratch folder."""
    scope = current_scope()
    if scope is not None:
        declared = scope.build_options.get("scratch_root") or scope.root
        if declared is not None:
            return Path(declared), scope.build_options.get("private_scratch")
    return evidence_scratch.get() or (None, None)


def evidence_root_declared() -> bool:
    return _declared_root()[0] is not None


def snapshot_scratch_directory(path: Path, root: Path | None = None) -> Path | None:
    """Scratch for a private copy of evidence ``path``, outside the run's evidence root.

    The root is ``root`` when given, else the indexed or declared root of the current
    collection, else the file's own folder. The run's
    ``scratch_parent`` is a candidate too. When nothing lies outside the root, the collection's
    :func:`private_scratch` folder in its own output is used, if it made one.
    """
    scope = current_scope()
    options = scope.build_options if scope is not None else {}
    declared, private = _declared_root()
    if root is None:
        # WHY: live triage of C:\Users finds TEMP inside the evidence root, and a copy there joins the evidence tree.
        root = declared if declared is not None else path.parent
    return scratch_directory(root, options.get("scratch_parent")) or private


# WHY: evidence walks prune folders named like a run's output (``files.RUN_OUTPUT_DIR_PREFIX``), so private
# copies kept in an output folder on the evidence volume are never collected as evidence.
PRIVATE_SCRATCH_PREFIX = "rapidtriage-run-scratch-"


@contextmanager
def private_scratch(root: Path, scratch_parent: Path | None, output_dir: Path) -> Iterator[Path | None]:
    """A temporary folder in ``output_dir`` for private copies when no temporary directory lies outside ``root``.

    Live triage of ``C:\\`` with the output on ``C:`` has no other place: the output folder is written
    there anyway. Yields ``None`` when a directory outside ``root`` exists, or when ``output_dir`` cannot be
    written (each copy that is then needed reports its own failure). Removed at the end.
    """
    folder = None
    if scratch_directory(root, scratch_parent) is None:
        try:
            output_dir.mkdir(parents=True, exist_ok=True)
            folder = Path(tempfile.mkdtemp(prefix=PRIVATE_SCRATCH_PREFIX, dir=output_dir))
        except OSError:
            folder = None
    if folder is None:
        yield None
        return
    try:
        yield folder
    finally:
        try:
            shutil.rmtree(folder)
        except OSError as exc:
            warnings.warn(f"임시 사본 폴더를 지우지 못했습니다. 직접 지우십시오: {folder}: {exc}", RuntimeWarning, stacklevel=3)


@contextmanager
def scratch_outside(root: Path, output_dir: Path | None = None) -> Iterator[None]:
    """Keep the block's private evidence copies off ``root``, as a run scope does.

    A caller that writes to ``output_dir`` gets a :func:`private_scratch` folder there when it needs one.
    A run scope or an enclosing call that already declared the root keeps its own choice.
    """
    if evidence_root_declared():
        yield
        return
    with nullcontext() if output_dir is None else private_scratch(root, None, output_dir) as folder:
        token = evidence_scratch.set((root, folder))
        try:
            yield
        finally:
            evidence_scratch.reset(token)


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
        note_opened(path)
        return None
    validate_content(path)
    head = index.prefix(record, record.length)
    if head is None:
        return None
    return _HeadFirstReader(str(path), head, record.info.st_size, open_file)  # type: ignore[return-value]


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
    if isinstance(path, MemoryFile):
        return None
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
    if isinstance(path, MemoryFile):
        with path.open("rb") as stream:
            yield stream
        return
    data = catalog_only_bytes(path)
    if data is not None:
        with io.BytesIO(data) as stream:
            yield stream
        return
    physical, expected = read_expectation(path)
    if expected is None:
        refuse_special_file(Path(physical))
    try:
        if expected is None:
            with Path(physical).open("rb") as stream:
                yield stream
            return
        with checked_open(physical, expected) as stream:
            yield stream
    except ChangedDuringCollectionError:
        note_changed(path)
        raise
    except OSError as exc:
        if exc.filename in (None, os.fspath(physical)):
            note_unread(path, exc)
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


def refuse_special_file(path: Path) -> None:
    """Raise for a pipe, socket or device before it is opened.

    WHY: evidence: a folder of a Linux or Mac system holds them; opening a pipe waits for a writer that never comes, and
    reading a device can change it."""
    if os.name == "nt":
        return
    try:
        mode = os.stat(path).st_mode
    except (OSError, ValueError):
        return
    if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
        raise OSError(errno.EINVAL, "not a regular file", os.fspath(path))


def is_regular_file(path: Path) -> bool:
    """Whether ``path``, or the target of its link, is a file with content of its own."""
    index = index_for(path)
    entry = index.entry_for(_absolute(path)) if index is not None else None
    if entry is not None and entry.info is not None and not info_is_link(entry.info):
        return stat.S_ISREG(entry.info.st_mode)
    try:
        return stat.S_ISREG(os.stat(path).st_mode)
    except (OSError, ValueError):
        return False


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


def head_unread(path: Path) -> bool:
    """Whether the start of an evidence file could not be read when the evidence was listed; ``True`` also when it was not listed."""
    _index, record = _content(path)
    return record is None or (record.head_error is not None and record.head_error != CHANGED_DURING_COLLECTION)


def magic_head(path: Path) -> bytes | None:
    index, record = _content(path)
    validate_content(path)
    if record is None or record.head_error is not None:
        note_opened(path)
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


def _note_unopened(exc: OSError) -> None:
    note_unopened_folder(exc.filename, exc)


def document_walk(root: Path):
    index = index_for(root)
    if index is None:
        yield from os.walk(root, onerror=_note_unopened)
        return
    if index.directory_key(root) not in index.directories:
        if _can_list_live(index, root):
            for directory, dirs, names in os.walk(root, onerror=_note_unopened):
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
