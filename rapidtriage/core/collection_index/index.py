"""The index of one evidence root: listings, heads, hashes and catalog rows."""

from __future__ import annotations

import logging
import os
import stat
import sys
import tempfile
import threading
from collections import Counter, OrderedDict, deque
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from itertools import islice
from pathlib import Path
from typing import NamedTuple

from ..collect_engine import ENGINE_ENV, selected_module
from ..e01_lazy import StoredHead, TreePlan, plan_path_for
from ..extraction_failures import E01_EXTRACT_DIR_NAME
from ..link_safe_walk import info_is_link
from .checked_read import (
    CHANGED_DURING_COLLECTION,
    ChangedDuringCollectionError,
    _scan_file,
)
from .listing import (
    Entry,
    _absolute,
    _below,
    _data_reparse_directory,
    _DirectoryEntries,
    _DirectoryListing,
    _inventory_dirents,
    _JunctionEntries,
    _list_dir,
    forget_opened,
)

LOGGER = logging.getLogger(__name__)

BATCH_SIZE = 256
_RECENT_CONTENTS = 4096
MEMORY_HEAD_LIMIT = 8 * 1024 * 1024
SCRATCH_HEAD_LIMIT = 64 * 1024 * 1024
DUPLICATE_HASH_LIMIT = 50 * 1024 * 1024
FINGERPRINT_FILE_LIMIT = 5000
FINGERPRINT_HASH_LIMIT = 16 * 1024 * 1024


def _worker_count() -> int:
    try:
        count = int(os.environ.get("RAPIDTRIAGE_COLLECT_THREADS", "8"))
    except ValueError:
        count = 8
    return min(64, max(1, count))


class Content(NamedTuple):
    head: bytes | int | StoredHead | None  # WHY: head bytes live in memory, at a scratch-file offset, or in the catalog of an E01 tree
    length: int
    hashes: tuple[str, str, str] | None
    head_error: int | None
    hash_error: int | None
    info: os.stat_result


class _Contents(dict[str, Content]):
    """The content by path; of a file that the plan of an on-demand tree describes, asked for when it is needed."""

    def __init__(self, index: CollectionIndex) -> None:
        super().__init__()
        self._index = index
        self._recent: OrderedDict[str, Content] = OrderedDict()

    def get(self, key: str, default: Content | None = None) -> Content | None:  # type: ignore[override]
        found = super().get(key)
        if found is not None or not self._index.on_demand:
            return found or default
        with self._index.lock:
            if key in self._recent:
                return self._recent[key]
        entry = self._index.entry_for(key)
        if entry is None or not entry.visible or entry.info is None or not stat.S_ISREG(entry.info.st_mode):
            return default
        planned = self._index._planned_content(Path(key), entry.info)
        if planned is None:
            return default
        with self._index.lock:
            self._recent[key] = planned
            while len(self._recent) > _RECENT_CONTENTS:
                self._recent.popitem(last=False)
        return planned

    def __contains__(self, key: object) -> bool:
        return isinstance(key, str) and self.get(key) is not None


class CollectionIndex:
    def __init__(self, root: Path):
        self.root = root.absolute()
        self.root_text = str(self.root)
        self.real_root = os.path.realpath(self.root)
        self.directories: dict[str, tuple[_DirectoryEntries | _JunctionEntries, int | None]] = {}
        self.content = _Contents(self)
        self.link_paths: set[str] = set()
        self.alias_targets: dict[str, str] = {}
        self.changed_paths: set[str] = set()
        self.has_junctions = False
        self.scratch = None
        self.spill_failed = False
        self.lock = threading.Lock()
        self.head_bytes = 0
        self._plans: list[TreePlan] = []
        self.on_demand = False
        """The evidence is an on-demand E01 tree: opening a file reads all of it from the image."""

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
            for plan in self._plans:
                plan.close()
            self._plans = []
        forget_opened()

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
        from ...artifacts.media import (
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
        selection = _FileSelection(
            self,
            prune,
            scan_root=scan_root,
            known_good_limit=known_good_limit,
            media_extensions=media,
            files_enabled=files_enabled,
            hash_candidate=hash_candidate,
            signature_candidate=signature_candidate,
            prefetch_hashes=prefetch_hashes,
        )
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
                    pending.extend(selection.add_directory(directory, names, directory_error))
            selection.add_junction_files()

            self._plans = [
                TreePlan(Path(directory))
                for directory in self.directories
                if os.path.basename(directory) == E01_EXTRACT_DIR_NAME and plan_path_for(Path(directory)).is_file()
            ]
            self.on_demand = bool(self._plans)
            stream = selection.jobs()
            while batch := list(islice(stream, BATCH_SIZE)):
                # WHY: provenance: a file of an on-demand E01 tree skips the open/read pass below: the catalog pass over the
                # image already kept its hashes and head.
                pending = []
                for path, full, info in batch:
                    record = self._planned_content(path, info)
                    if record is None:
                        pending.append((path, full, info))
                        continue
                    if selection.link_names:
                        selection.publish(path, info, record)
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
                    selection.publish(path, info, record)

    def _planned_content(self, path: Path, info: os.stat_result) -> Content | None:
        """The ``Content`` of a file from the plan of its on-demand tree; None to read the file itself."""
        for plan in self._plans:
            found = plan.content(path)
            if found is not None and found.size == info.st_size:
                return Content(found.head, found.head_length, found.hashes, None, None, info)
        return None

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
        if isinstance(record.head, StoredHead):
            return record.head.read()[: min(record.length, length)]
        if record.head is not None:
            with self.lock:
                if self.scratch is None:
                    return None
                self.scratch.seek(record.head)
                return self.scratch.read(min(record.length, length))
        return None


class _FileSelection:
    """The listing of one index build, and which of its files the read pass opens and hashes."""

    def __init__(
        self,
        index: CollectionIndex,
        prune: Callable[[Path], bool],
        *,
        scan_root: Path,
        known_good_limit: int,
        media_extensions: set[str] | frozenset[str],
        files_enabled: bool,
        hash_candidate: Callable[[Path], bool] | None,
        signature_candidate: Callable[[Path], bool] | None,
        prefetch_hashes: bool,
    ) -> None:
        self.index = index
        self.prune = prune
        self.scan_root_key = os.path.normcase(os.fspath(scan_root))
        self.known_good_limit = known_good_limit
        self.media_extensions = media_extensions
        self.files_enabled = files_enabled
        self.hash_candidate = hash_candidate
        self.signature_candidate = signature_candidate
        self.prefetch_hashes = prefetch_hashes
        self.sizes: Counter[int] = Counter()
        self.junctions: dict[str, str] = {}
        self.link_files: dict[str, os.stat_result] = {}
        self.link_names: dict[tuple[int, int] | str, list[str]] = {}

    def add_directory(self, directory: Path, names, directory_error: int | None) -> list[Path]:
        """Index one listed directory and return the directories below it still to list."""
        subdirectories: list[Path] = []
        listed = names.entries if isinstance(names, _DirectoryListing) else self._listed_by_the_engine(directory, names)
        hidden = {entry.name for entry in listed if not self._add_entry(directory / entry.name, entry, subdirectories)}
        if hidden:
            entries = _DirectoryEntries(str(directory))
            for entry in listed:
                entries.add(entry.name, entry._replace(visible=entry.name not in hidden))
            listed = entries.finished()
        self.index.directories[str(directory)] = listed, directory_error
        return subdirectories

    @staticmethod
    def _listed_by_the_engine(directory: Path, names) -> _DirectoryEntries:
        entries = _DirectoryEntries(str(directory))
        dirents = _inventory_dirents(directory, names)
        for name, info, error in names:
            entries.add(name, Entry(str(directory / name), info, error if info is None else None, True, dirents.get(name)))
        return entries.finished()

    def _add_entry(self, path: Path, entry: Entry, subdirectories: list[Path]) -> bool:
        """Note what the index build needs of one listed entry; whether consumers see it."""
        visible = not self.prune(path)
        info = entry.info
        if info is None:
            try:
                if visible and entry.dirent is not None and entry.is_dir():
                    subdirectories.append(path)
            except OSError:
                pass
            return visible
        is_link = info_is_link(info)
        if visible and is_link:
            visible = self._admit_link(path, info, subdirectories)
        if visible and not is_link:
            if stat.S_ISDIR(info.st_mode):
                subdirectories.append(path)
            elif (
                self.prefetch_hashes and self.files_enabled
                and stat.S_ISREG(info.st_mode)
                and self._in_scan_root(path)
                and self._may_hash(path)
            ):
                self.sizes[info.st_size] += 1
        return visible

    def _admit_link(self, path: Path, info: os.stat_result, subdirectories: list[Path]) -> bool:
        """Record where a link leads; whether its target lies inside the evidence root."""
        # Preserve internal file links for providers; external targets and
        # directory loops are never opened by the scanner.
        index = self.index
        index.link_paths.add(str(path))
        target = os.path.realpath(path)
        if not _below(target, index.real_root):
            return False
        try:
            followed = os.stat(path)
        except OSError:
            return True  # dangling links remain visible in the snapshot
        if stat.S_ISREG(followed.st_mode):
            index.alias_targets[str(path)] = index.key(target)
            self.link_files[str(path)] = followed
            self.link_names.setdefault(self._identity(str(path), followed), []).append(index.key(target))
        elif stat.S_ISDIR(followed.st_mode):
            tag = getattr(info, "st_reparse_tag", 0)
            if tag == 0xA0000003:
                self.junctions[str(path)] = index.key(target)
            elif _data_reparse_directory(info):
                # A data-carrying reparse directory can have ordinary
                # children. Redirected targets still use cycle-safe replay.
                physical = os.path.join(index.real_root, path.relative_to(index.root))
                if target == physical:
                    subdirectories.append(path)
                    index.has_junctions = True
                else:
                    self.junctions[str(path)] = index.key(target)
        return True

    def add_junction_files(self) -> None:
        """Give every file reached through a junction its own name for the same content."""
        if not self.junctions:
            return
        index, link_files = self.index, self.link_files
        index.has_junctions = True
        for alias, original in index._junction_entries(self.junctions):
            info = link_files.get(original.path, original.info)
            if info is None or not original.visible or not stat.S_ISREG(info.st_mode):
                continue
            self.link_names.setdefault(self._identity(original.path, info), []).append(original.path)
            if (
                self.prefetch_hashes and self.files_enabled and original.path not in link_files
                and self._in_scan_root(alias) and self._may_hash(Path(alias))
            ):
                self.sizes[info.st_size] += 1
            # Prefer the physical path for the one-open job for this file.
            link_files[alias] = info
            index.alias_targets[alias] = index.alias_targets.get(original.path, original.path)

    def jobs(self) -> Iterator[tuple[Path, bool, os.stat_result]]:
        """``(path, hash the whole file, stat)`` of every file to open, each physical file once."""
        link_files, link_names = self.link_files, self.link_names
        number = 0
        # Finalize linked targets after their aliases have contributed any hash requests.
        deferred = {}
        for entry, glob_match in self.index._ordered_entries():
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
            in_scope = self.files_enabled and self._in_scan_root(path)
            full = self.prefetch_hashes and self._hashes_whole_file(
                path, info.st_size, fingerprinted=glob_match and number <= FINGERPRINT_FILE_LIMIT, in_scope=in_scope
            )
            if not full and not in_scope and self.signature_candidate is not None and not self.signature_candidate(path):
                if not link_names or self._identity(entry.path, info) not in link_names:
                    continue
            if link_names:
                key = self._identity(entry.path, info)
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

    def _hashes_whole_file(self, path: Path, size: int, *, fingerprinted: bool, in_scope: bool) -> bool:
        if fingerprinted and size <= FINGERPRINT_HASH_LIMIT or path.suffix.lower() in self.media_extensions:
            return True
        return (
            in_scope
            and (size <= self.known_good_limit or 0 < size <= DUPLICATE_HASH_LIMIT and self.sizes[size] > 1)
            and self._may_hash(path)
        )

    def publish(self, path: Path, info: os.stat_result, record: Content) -> None:
        """Store the content of ``path`` under every name the listing found for that file."""
        content = self.index.content
        content[str(path)] = record
        if self.link_names:
            for alias in self.link_names.get(self._identity(str(path), info), ()):
                content[alias] = record

    def _may_hash(self, path: Path) -> bool:
        return self.hash_candidate is None or self.hash_candidate(path)

    def _identity(self, path: str, info: os.stat_result) -> tuple[int, int] | str:
        return (info.st_dev, info.st_ino) if info.st_ino else self.index.key(os.path.realpath(path))

    def _in_scan_root(self, path: Path | str) -> bool:
        # WHY: Path.is_relative_to per file was a third of a whole-volume NTFS index build; this
        # string form folds case and separators the same way on Windows and is exact elsewhere.
        return _below(os.path.normcase(os.fspath(path)), self.scan_root_key)
