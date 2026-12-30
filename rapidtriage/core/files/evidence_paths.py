"""Evidence tree walks and the run-scoped path snapshot that answers repeated ones."""

from __future__ import annotations

import errno
import fnmatch
import glob
import io
import os
import re
import stat as stat_module
import sys
import threading
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import NamedTuple

from .. import collection_index
from ..collection_scope import CollectionScope, current_scope, scopes
from ..e01_lazy import lazy_requested
from ..link_safe_walk import (
    RootLinkGuard,
    entry_is_directory_link,
    info_is_link,
    iter_files_no_links,
    note_unopened_folder,
)
from ..native_engines import collection_index_enabled
from ..read_ahead import read_ahead
from .categories import (
    _KNOWN_CATEGORY_EXTENSIONS,
    CATEGORY_RULES,
    MAGIC_PROBE_EXTENSIONS,
    classify_file_categories,
)
from .output_dirs import _relative_has_tool_output_dir, is_tool_output_dir
from .packed_paths import PackedPaths
from .packed_stat import PackedStat, packed_stat
from .scan_filters import normalize_text_filters, normalized_path_mismatch
from .signatures import _signature_skip_reason


def iter_evidence_paths(root: Path, pattern: str = "*") -> Iterable[Path]:
    """Yield ``root.rglob(pattern)`` while pruning run-output directories.

    Run output directories (``rapidtriage-run*``) created inside an evidence
    root must never be re-ingested as evidence: scanning them makes every
    subsequent run slower and pollutes results with the tool's own outputs.

    While the run-scoped evidence path cache is enabled (only inside
    ``run_triage_mode``), each evidence tree is walked once and later calls
    for the same root, a sub-root, or a simple name pattern are answered from
    that snapshot with results identical to the uncached walk.
    """
    scope = current_scope()
    if scope is not None and _evidence_pattern_is_cacheable(pattern):
        cached = _cached_evidence_paths(root, pattern)
        if cached is not None:
            if scope.index is None or lazy_requested():
                # WHY: an on-demand EWF tree is read-only evidence: a file listed once stays present
                # for the whole run, so the per-path presence re-check (millions of calls) is skipped.
                yield from cached
            else:
                yield from (path for path in cached if collection_index.present(path))
            return
    for path, _relative in _walk_evidence_paths(root, pattern):
        yield path


def evidence_file_link_filter(root: Path) -> Callable[[Path], bool]:
    """The in-root file-alias policy of :func:`iter_evidence_files`, for any listing of ``root``.

    True for a file link (``sample.zip`` -> ``bytes.bin``) whose target is a regular file inside
    ``root`` and outside the pruned run-output folders, as the ``rglob`` + :class:`RootLinkGuard`
    walk did; false for links that lead out of ``root``, to a directory, or nowhere. The run
    fingerprint's native Windows listing applies the same rule, so both backends list the same
    aliases (with their target's metadata).
    """
    root_path = Path(root)
    guard = RootLinkGuard(root_path)
    real_root = Path(os.path.realpath(root_path))

    def keep_file_link(path: Path) -> bool:
        if not guard.allows(path):
            return False
        try:
            target = Path(os.path.realpath(path))
            if not stat_module.S_ISREG(target.stat().st_mode):
                return False
            return not _relative_has_tool_output_dir(real_root, target.relative_to(real_root).parts)
        except (OSError, ValueError):
            return False

    return keep_file_link


def iter_evidence_files(root: Path) -> Iterable[Path]:
    """Files below ``root`` (run-output folders pruned) **without a stat per path**.

    ``iter_evidence_paths(root, "*")`` yields every path and callers then ask each one
    ``is_file()``. On a mounted volume that is one stat per entry: over WSL's drvfs the same
    subtree took 2.56 s that way and 0.16 s through a directory walk (16x), and a C: drive has
    millions of entries. ``iter_files_no_links`` already knows which names are files.

    A file link is listed under its own name when :func:`evidence_file_link_filter` keeps it
    (target a regular file inside ``root``, outside the pruned run-output folders).
    """
    root_path = Path(root)

    def prune(path: Path) -> bool:
        try:
            relative_parts = path.relative_to(root_path).parts
        except ValueError:
            relative_parts = path.parts
        return _relative_has_tool_output_dir(root_path, relative_parts)

    indexed = collection_index.index_for(root_path) is not None
    paths = iter_files_no_links(
        root_path,
        prune_dir=prune,
        keep_file_link=evidence_file_link_filter(root_path),
        scandir=collection_index.scandir if indexed else None,
    )
    if indexed:
        # Indexed paths verify the enumerated identity when opened for reading.
        yield from map(_SnapshotPath, paths)
    else:
        yield from paths


def sorted_evidence_files(root: Path) -> Sequence[Path]:
    """``iter_evidence_files`` in the case-insensitive path order collectors scan in.

    Inside a run (the evidence path cache is on) the list is built once per root: a dozen
    collectors ask for the same files and a mounted volume is slow to walk even once.
    """
    scope = current_scope()
    if scope is None:
        return sorted(iter_evidence_files(root), key=lambda item: str(item).lower())
    return _sorted_once("files", root, scope, iter_evidence_files(root), _SnapshotPath if scope.index is not None else type(Path()))


def sorted_evidence_paths(root: Path) -> Sequence[Path]:
    """``iter_evidence_paths(root, "*")``, the folders too, in the same order as :func:`sorted_evidence_files` and also listed once."""
    scope = current_scope()
    listed = None if scope is None else _cached_evidence_paths(root, "*")
    if scope is None or listed is None:
        return sorted(iter_evidence_paths(root, "*"), key=lambda item: str(item).lower())
    return _sorted_once("paths", root, scope, listed, _SnapshotPath)


KEPT_AS_PATHS = 250_000
"""WHY: evidence: some forty walks of the collectors ask for these lists. For as many files the paths take 0.2 GB and are gone through in a
tenth of the time that packed ones need; a PC with millions of files has the time but not the memory."""


def _sorted_once(listing: str, root: Path, scope: CollectionScope, paths: Iterable[Path], made: type[Path]) -> Sequence[Path]:
    key = listing, str(root) if scope.index is not None else _evidence_cache_key(root)
    with scope.lock:
        kept = scope.sorted_files.get(key)
    if kept is None:
        with _walk_lock(scope, f"sorted {listing}", key[1]):
            with scope.lock:
                kept = scope.sorted_files.get(key)
            if kept is None:
                texts = list(map(str, paths))
                texts.sort(key=str.lower)
                kept = tuple(map(made, texts)) if len(texts) <= KEPT_AS_PATHS else PackedPaths(texts, made)
                with scope.lock:
                    if scope.active:
                        scope.sorted_files[key] = kept
    # WHY: evidence: a folder can lose files while a run reads it; an image on demand cannot, and asking for each of its files takes long.
    if scope.index is None or lazy_requested():
        return kept
    return kept.kept(collection_index.present) if isinstance(kept, PackedPaths) else tuple(filter(collection_index.present, kept))


def _walk_evidence_paths(
    root: Path, pattern: str, *, on_lstat: Callable[[str, os.stat_result], None] | None = None
) -> Iterable[tuple[Path, Path | str]]:
    if pattern == "*" and _RGLOB_ORDER_KNOWN:
        yield from _walk_every_path(root, on_lstat=on_lstat)
        return
    # rglob yields file links (and descends junctions on Windows): skip any path
    # that leaves ``root`` through one, so the run never reads the analysis
    # server's own files through a link in the evidence.
    folders = [str(root)]

    def seen(text: str, info: os.stat_result) -> None:
        if stat_module.S_ISDIR(info.st_mode):
            folders.append(text)
        if on_lstat is not None:
            on_lstat(text, info)

    guard = RootLinkGuard(root, on_lstat=seen)
    for path in root.rglob(pattern):
        try:
            relative = path.relative_to(root)
        except ValueError:
            relative = path
        if _relative_has_tool_output_dir(root, relative.parts):
            continue
        allowed = guard.allows(path)
        while folders:
            # WHY: rglob passes over a folder of the evidence that it cannot open without a word.
            folder = folders.pop()
            try:
                os.scandir(folder).close()
            except OSError as exc:
                note_unopened_folder(folder, exc)
        if allowed:
            yield path, relative


# WHY: the order in which rglob lists a tree changed in Python 3.10-3.13 and evidence rows keep that order;
# the walk below reproduces 3.12, the version of the Windows bundle.
_RGLOB_ORDER_KNOWN = sys.version_info[:2] == (3, 12)


def _walk_every_path(
    root: Path, *, on_lstat: Callable[[str, os.stat_result], None] | None = None
) -> Iterator[tuple[Path, str]]:
    """The paths of ``_walk_evidence_paths(root, "*")`` in the same order, each folder listed once.

    ``rglob`` lists every folder twice and the link guard then waits for one ``lstat`` per path;
    here eight threads ask for them ahead of the loop.
    """
    guard = RootLinkGuard(root)

    def attributes(listed: tuple[str, str]) -> os.stat_result | None:
        try:
            return os.lstat(listed[0])
        except (OSError, ValueError):
            return None

    for (text, relative), info in read_ahead(_list_tree(root, guard), attributes):
        if info is not None:
            if on_lstat is not None:
                on_lstat(text, info)
            if info_is_link(info) and not guard.allows(text):
                continue
        yield root.with_segments(text), relative


def _list_tree(root: Path, guard: RootLinkGuard) -> Iterator[tuple[str, str]]:
    """``(path, path below root)`` of the entries of every folder a walk of ``root`` enters, without the
    tool's own output folders; a link to a folder is entered when ``guard`` allows it, as ``rglob`` does."""

    def entries_of(folder: str, relative: str) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
        listed: list[tuple[str, str]] = []
        folders: list[tuple[str, str]] = []
        try:
            with os.scandir(folder or ".") as scan:
                entries = list(scan)
        except OSError as exc:
            note_unopened_folder(folder, exc)
            return listed, folders
        base = root / relative
        for entry in entries:
            name = entry.name
            item = os.path.join(folder, name), os.path.join(relative, name)
            if _relative_has_tool_output_dir(base, (name,)):
                continue
            listed.append(item)
            try:
                if entry.is_dir(follow_symlinks=False) and (
                    not entry_is_directory_link(entry) or guard.allows(item[0])
                ):
                    folders.append(item)
            except OSError:
                pass  # WHY: an evidence entry that cannot be classified is listed but not entered, as pathlib does.
        return listed, folders

    text = str(root)
    listed, folders = entries_of("" if text == "." else text, "")
    yield from listed
    pending = [folders]
    while pending:
        below: list[list[tuple[str, str]]] = []
        for folder in pending.pop():
            listed, folders = entries_of(*folder)
            yield from listed
            below.append(folders)
        pending.extend(reversed(below))


def _seed_stat_memo_locked(scope: CollectionScope, lstats: Mapping[str, object]) -> None:
    """Seed the run's stat memo with the adopted walk's ``lstat`` results. Paths the memo already
    answers keep their answer, so ``stat``/``lstat`` of one path never mix two walks. Call with ``scope.lock`` held."""
    for path, info in lstats.items():
        if (path, False) in scope.stats or (path, True) in scope.stats:
            continue
        scope.stats[(path, False)] = info


class _WalkedEntries:
    """The paths of a finished walk with the part below ``root``. The text alone is kept: a ``Path`` with its parts takes
    four times as much, for each file of the evidence until the last collector ended."""

    __slots__ = ("prefix_length", "texts")

    def __init__(self, root: Path, texts: list[str]) -> None:
        self.texts = texts
        # WHY: format: pathlib writes the paths below "." without the dot.
        self.prefix_length = 0 if str(root) == "." else len(str(root).rstrip(os.sep)) + 1

    def __iter__(self) -> Iterator[tuple[str, str]]:
        for text in self.texts:
            yield text, text[self.prefix_length :]


class _IndexedSnapshotEntries:
    """Replay the index in walk order, constructing Paths only as requested."""

    __slots__ = ("index", "prefix_length")

    def __init__(self, index: collection_index.CollectionIndex):
        self.index = index
        self.prefix_length = len(index.root_text.rstrip(os.sep)) + 1

    def __iter__(self):
        for entry in self.index.glob_entries():
            yield entry.path, entry.path[self.prefix_length:]


class _EvidencePathSnapshot:
    __slots__ = ("entries", "root_text")

    def __init__(self, root_text: str, entries: Iterable[tuple[str, str]]) -> None:
        self.root_text = root_text
        # (path as yielded by the walk, path relative to the snapshot root)
        self.entries = entries


# Compatibility for callers inspecting the current run's cache diagnostics.
def __getattr__(name: str):
    scope = current_scope()
    if name == "_EVIDENCE_PATH_CACHE_ENABLED":
        return scope is not None
    if name == "_EVIDENCE_PATH_CACHE_USERS":
        return len(scopes.get())
    if name == "_EVIDENCE_PATH_CACHE":
        return scope.snapshots if scope else {}
    if name == "_EVIDENCE_STAT_MEMO":
        return scope.stats if scope else {}
    if name == "_EVIDENCE_RESOLVE_MEMO":
        return scope.resolves if scope else {}
    raise AttributeError(name)


# pathlib matches glob patterns case-insensitively exactly when the path
# flavour normalizes case (Windows); mirror that decision for cache filters.
_EVIDENCE_PATH_CASE_SENSITIVE = os.path.normcase("Aa") == "Aa"


def enable_evidence_path_cache(
    root: Path | None = None,
    *,
    scan_root: Path | None = None,
    known_good_limit: int = -1,
    media_hashes: bool = True,
    files_enabled: bool = True,
    scratch_parent: Path | None = None,
    scratch_root: Path | None = None,
    private_scratch: Path | None = None,
    categories: Sequence[str] = (),
    path_contains: Sequence[str] = (),
    signature_scan: bool = True,
    prefetch_hashes: bool = True,
) -> None:
    """Start a collection for a run root. Rootless callers retain the lazy path-only cache.

    ``scratch_root`` is the evidence root private copies must stay outside of when the run
    builds no index (``root`` is used when given); ``scratch_parent`` is the run's own scratch.
    ``private_scratch`` is the folder in the run's output for a run with no directory outside its evidence.
    """
    root = root.absolute() if root is not None and root.is_dir() else None
    scope = CollectionScope(root, legacy=not collection_index_enabled())
    scope.build_options = {
        "scan_root": scan_root, "known_good_limit": known_good_limit, "media_hashes": media_hashes,
        "files_enabled": files_enabled, "scratch_parent": scratch_parent, "scratch_root": scratch_root,
        "private_scratch": private_scratch,
        "categories": tuple(categories), "path_contains": tuple(path_contains),
        "signature_scan": signature_scan, "prefetch_hashes": prefetch_hashes,
    }
    scopes.set((*scopes.get(), scope))
    if root is None or scope.legacy:
        return
    index = None
    try:
        index = collection_index.CollectionIndex(root)
        scratch = collection_index.scratch_directory(root, scratch_parent) or private_scratch
        path_filters = normalize_text_filters(path_contains)
        selected = set(categories)
        selected_extensions = {ext for cat in selected for ext in CATEGORY_RULES[cat]["extensions"]}

        def hash_candidate(path: Path) -> bool:
            if path_filters and normalized_path_mismatch(str(path), path_filters):
                return False
            extension = path.suffix.lower()
            # An ambiguous extension can qualify by its header after opening.
            if (not selected or extension in selected_extensions or extension in MAGIC_PROBE_EXTENSIONS
                    or extension not in _KNOWN_CATEGORY_EXTENSIONS):
                return True
            matched, _, _ = classify_file_categories(path, root=scan_root or root)
            return not selected.isdisjoint(matched)

        def signature_candidate(path: Path) -> bool:
            return signature_scan and not _signature_skip_reason(path.name, path.suffix.lower())

        index.build(
            is_tool_output_dir, scan_root=scan_root or root, known_good_limit=known_good_limit,
            media_hashes=media_hashes, files_enabled=files_enabled, scratch_dir=scratch,
            hash_candidate=hash_candidate if categories or path_filters else None,
            signature_candidate=signature_candidate, prefetch_hashes=prefetch_hashes,
        )
        for folder, (_entries, error) in index.directories.items():
            if error is not None:
                note_unopened_folder(folder, collection_index._os_error(error, folder))
        scope.snapshots[_evidence_cache_key(root)] = _EvidencePathSnapshot(str(root), _IndexedSnapshotEntries(index))
        scope.index = index
    except BaseException:
        if index is not None:
            index.close()
        disable_evidence_path_cache(root)
        raise


def release_evidence_listings() -> None:
    """Let go of the walk of a run without an index; whoever asks for the evidence again walks it again.

    The collectors are the last to ask. The lists and attributes of every file would stay for the stages after them,
    whose rows need the memory."""
    scope = current_scope()
    if scope is None or scope.index is not None:
        return
    with scope.lock:
        for kept in (scope.snapshots, scope.sorted_files, scope.stats, scope.resolves):
            kept.clear()  # type: ignore[attr-defined]


def disable_evidence_path_cache(root: Path | None = None) -> None:
    """Release a run's caches, including any references its workers inherited."""
    stack = scopes.get()
    if not stack:
        return
    scope = stack[-1]
    if root is not None and scope.root != root.absolute():
        scope = next((item for item in reversed(stack) if item.root == root.absolute()), scope)
    scopes.set(tuple(item for item in stack if item is not scope))
    scope.active = False
    if scope.index is not None:
        scope.index.close()
        scope.index = None
    scope.snapshots.clear()
    scope.sorted_files.clear()
    scope.shared.clear()
    scope.stats.clear()
    scope.resolves.clear()


class _StatError(NamedTuple):
    errno: int | None
    strerror: str | None
    filename: object
    winerror: int | None


def _unlinked(kept: object) -> object:
    """An ``lstat`` answer of the memo when it is one of a file that is no link."""
    info = kept.unpacked() if isinstance(kept, PackedStat) else kept
    return info if isinstance(info, os.stat_result) and not info_is_link(info) else None


class _SnapshotPath(type(Path())):  # type: ignore[misc]
    """Path yielded from the run-scoped evidence snapshot.

    While the cache is enabled, ``stat``/``is_file``/``is_dir``/``exists``/
    ``resolve`` answers are memoized per path string for the run; otherwise
    it behaves exactly like ``Path``. Paths derived from it (``parent``,
    ``/``) share the memo, which is keyed by the full path.
    """

    __slots__ = ()

    def open(self, mode="r", buffering=-1, encoding=None, errors=None, newline=None):
        if mode in ("rb", "br") and lazy_requested():
            # WHY: on an on-demand E01 tree opening a file reads all of it from the image, while most
            # collectors only sniff a few signature bytes the index already holds.
            stream = collection_index.head_first_stream(
                self, lambda: self._open_checked(mode, buffering, encoding, errors, newline)
            )
            if stream is not None:
                return stream
        return self._open_checked(mode, buffering, encoding, errors, newline)

    def _open_checked(self, mode, buffering, encoding, errors, newline):
        if mode in ("r", "rb", "br", "rt", "tr"):
            # WHY: a catalog-only file (RAPIDTRIAGE_E01_SELECTIVE) has no real path to open; its
            # bytes come from the E01 image on demand instead.
            data = collection_index.catalog_only_bytes(self)
            if data is not None:
                stream = io.BytesIO(data)
                if mode in ("rb", "br"):
                    return stream
                return io.TextIOWrapper(stream, encoding=encoding, errors=errors, newline=newline)
            actual, expected = collection_index.read_expectation(self)
            if expected is not None:
                return collection_index.checked_open(
                    actual, expected, mode, buffering, encoding, errors, newline,
                    source_path=self, on_changed=collection_index.note_changed,
                )
        collection_index.refuse_special_file(self)
        return super().open(mode, buffering, encoding, errors, newline)

    def stat(self, *, follow_symlinks: bool = True):  # type: ignore[override]
        scope = current_scope()
        if scope is None:
            return super().stat(follow_symlinks=follow_symlinks)
        path = str(self)
        if scope.index is not None:
            entry = scope.index.entry_for(path)
            if entry is not None and entry.visible and entry.info is not None:
                if not follow_symlinks or not info_is_link(entry.info):
                    # WHY: a path retained by a provider before unlink must report ENOENT even
                    # if its original directory entry is cached. A catalog-only file
                    # (RAPIDTRIAGE_E01_SELECTIVE) has no real NTFS path to lstat against; its
                    # catalog JSONL row is the final answer.
                    if stat_module.S_ISREG(entry.info.st_mode) and scope.index.key(path) not in scope.index.catalog_only:
                        live = os.lstat(self)
                        try:
                            collection_index.check_version(self, live, entry.info)
                        except collection_index.ChangedDuringCollectionError:
                            collection_index.note_changed(self)
                    return entry.info
        key = (path, follow_symlinks)
        cached = scope.stats.get(key)
        if cached is None and follow_symlinks:
            # WHY: evidence: a file that is no link has the same attributes either way, so they are kept once.
            cached = _unlinked(scope.stats.get((path, False)))
        if cached is None:
            try:
                cached = packed_stat(super().stat(follow_symlinks=follow_symlinks))
            except OSError as exc:
                # Keep only the error fields: caching the exception itself
                # would pin its traceback (and every caller frame's locals,
                # e.g. decoded images) for the rest of the run.
                cached = _StatError(exc.errno, exc.strerror, exc.filename, getattr(exc, "winerror", None))
            scope.stats[key] = cached
        if isinstance(cached, _StatError):
            # A fresh instance per raise (OSError(errno, ...) maps to the
            # matching subclass, e.g. FileNotFoundError).
            error = OSError(cached.errno, cached.strerror, cached.filename)
            if cached.winerror is not None:
                error.winerror = cached.winerror
            raise error
        return cached.unpacked() if isinstance(cached, PackedStat) else cached

    def _memo_mode(self) -> int | None:
        try:
            return self.stat().st_mode
        except (OSError, ValueError):
            return None

    def is_file(self, *args: object, **kwargs: object) -> bool:  # type: ignore[override]
        if args or kwargs or current_scope() is None:
            return super().is_file(*args, **kwargs)
        mode = self._memo_mode()
        return mode is not None and stat_module.S_ISREG(mode)

    def is_dir(self, *args: object, **kwargs: object) -> bool:  # type: ignore[override]
        if args or kwargs or current_scope() is None:
            return super().is_dir(*args, **kwargs)
        mode = self._memo_mode()
        return mode is not None and stat_module.S_ISDIR(mode)

    def exists(self, *args: object, **kwargs: object) -> bool:  # type: ignore[override]
        if args or kwargs or current_scope() is None:
            return super().exists(*args, **kwargs)
        return self._memo_mode() is not None

    def resolve(self, strict: bool = False):  # type: ignore[override]
        scope = current_scope()
        if scope is None:
            return super().resolve(strict=strict)
        key = (str(self), strict)
        cached = scope.resolves.get(key)
        if cached is None:
            cached = _on_demand_tree_path(self) or str(super().resolve(strict=strict))
            scope.resolves[key] = cached
        return type(self)(cached)


def guarded_evidence_root(root: Path) -> Path:
    """``root`` for a collector, with the link rule of the evidence walks (``RootLinkGuard``) on every path made from it.

    A path behind a link that leaves ``root`` counts as missing. ``/``, ``joinpath``, ``iterdir`` and ``glob`` keep the
    type, so the rule holds below ``root``.
    """
    guard = RootLinkGuard(root)

    class _GuardedPath(type(Path())):  # type: ignore[misc]
        __slots__ = ()

        def _inside(self) -> bool:
            return guard.allows(self)

        def stat(self, *, follow_symlinks: bool = True):  # type: ignore[override]
            if follow_symlinks and not self._inside():
                raise FileNotFoundError(errno.ENOENT, "link leaves the evidence root", str(self))
            return super().stat(follow_symlinks=follow_symlinks)

        def open(self, *args: object, **kwargs: object):  # type: ignore[override]
            if not self._inside():
                raise FileNotFoundError(errno.ENOENT, "link leaves the evidence root", str(self))
            collection_index.refuse_special_file(self)
            return super().open(*args, **kwargs)

        def exists(self, *args: object, **kwargs: object) -> bool:  # type: ignore[override]
            return self._inside() and super().exists(*args, **kwargs)

        def is_file(self, *args: object, **kwargs: object) -> bool:  # type: ignore[override]
            return self._inside() and super().is_file(*args, **kwargs)

        def is_dir(self, *args: object, **kwargs: object) -> bool:  # type: ignore[override]
            return self._inside() and super().is_dir(*args, **kwargs)

        def iterdir(self) -> Iterator[Path]:  # type: ignore[override]
            if not self._inside():
                raise FileNotFoundError(errno.ENOENT, "link leaves the evidence root", str(self))
            return super().iterdir()

        def glob(self, *args: object, **kwargs: object) -> Iterator[Path]:  # type: ignore[override]
            return (path for path in super().glob(*args, **kwargs) if guard.allows(path))

        def rglob(self, *args: object, **kwargs: object) -> Iterator[Path]:  # type: ignore[override]
            return (path for path in super().rglob(*args, **kwargs) if guard.allows(path))

    return _GuardedPath(root)


def _on_demand_tree_path(path: Path) -> str | None:
    """The resolved spelling of an indexed path on an on-demand E01 tree, without asking the file
    system: the image tree holds no links, so it is the index's real root joined to the path."""
    if not lazy_requested():
        return None
    index = collection_index.index_for(path)
    if index is None:
        return None
    absolute = os.path.abspath(path)
    if index.entry_for(absolute) is None:
        return None
    return os.path.normpath(os.path.join(index.real_root, os.path.relpath(absolute, index.root_text)))


def _evidence_pattern_is_cacheable(pattern: str) -> bool:
    # Only single-component name patterns can be answered by filtering the
    # cached ``rglob("*")`` walk; anything with a separator or ``**`` keeps
    # the original rglob semantics.
    if not pattern or pattern in {".", ".."} or "**" in pattern:
        return False
    return "/" not in pattern and os.sep not in pattern and (os.altsep is None or os.altsep not in pattern)


def _evidence_cache_key(path: Path) -> str:
    # GetFinalPathNameByHandle retains distinct names in a case-sensitive NTFS
    # directory and canonicalizes aliases on an ordinary case-insensitive volume.
    scope = current_scope()
    if scope is not None and scope.legacy:
        return os.path.normcase(os.path.abspath(path))
    return os.path.realpath(path) if os.name == "nt" else os.path.abspath(path)


def _walk_lock(scope: CollectionScope, listing: str, root_key: str) -> threading.Lock:
    with scope.lock:
        return scope.walks[listing, root_key]


def _walk_snapshot(root: Path, root_key: str, scope: CollectionScope) -> tuple[_EvidencePathSnapshot, str] | None:
    """List ``root`` for the rest of the run; ``None`` when the run ended meanwhile.

    The walk's ``lstat`` results join the memo only with its snapshot: a walk of a parent
    folder published meanwhile must not end up with this walk's attributes.
    """
    lstats: dict[str, object] = {}
    texts: list[str] = []
    last = ""

    def keep(text: str, info: os.stat_result) -> None:
        nonlocal last
        lstats[text] = packed_stat(info)
        last = text

    for path, _relative in _walk_evidence_paths(root, "*", on_lstat=keep):
        text = str(path)
        # WHY: evidence: the text that is the key of the attributes, not a second copy of it for each file.
        texts.append(last if last == text else text)
    entries = _WalkedEntries(root, texts)
    with scope.lock:
        if not scope.active:
            return None
        located = _locate_evidence_snapshot(root, root_key, scope)
        if located is None:
            snapshot = _EvidencePathSnapshot(str(root), entries)
            prefix = root_key.rstrip(os.sep) + os.sep
            for key in [key for key in scope.snapshots if key.startswith(prefix)]:
                del scope.snapshots[key]
            scope.snapshots[root_key] = snapshot
            _seed_stat_memo_locked(scope, lstats)
            located = (snapshot, "")
    return located


def _cached_evidence_paths(root: Path, pattern: str) -> Iterable[Path] | None:
    """Answer ``iter_evidence_paths(root, pattern)`` from the run cache.

    Returns ``None`` when the cache cannot answer (cache disabled meanwhile,
    or ``root`` is not an existing directory) so the caller walks normally.
    """
    root_key = _evidence_cache_key(root)
    scope = current_scope()
    if scope is None:
        return None
    with scope.lock:
        located = _locate_evidence_snapshot(root, root_key, scope)
    if located is None:
        if not root.is_dir():
            return None
        # WHY: eight collectors start on the same evidence root at once; a walk per thread took their memory
        # eight times over. The scope lock stays free: collectors that need no listing do not wait.
        with _walk_lock(scope, "snapshot", root_key):
            with scope.lock:
                located = _locate_evidence_snapshot(root, root_key, scope)
            if located is None:
                located = _walk_snapshot(root, root_key, scope)
        if located is None:
            return None
    snapshot, sub_relative = located
    matcher = None if pattern == "*" else _evidence_name_matcher(pattern)
    by_name = matcher if matcher is None or glob.has_magic(pattern) or not _literal_pattern_uses_pattern_casing() else None
    # WHY: evidence: the name is compared before a Path is made, because most patterns fit few of the files.
    entries = (
        entry for entry in snapshot.entries if by_name is None or by_name(entry[0].rpartition(os.sep)[2])
    )
    if not sub_relative:
        if str(root) == snapshot.root_text:
            candidates: Iterable[Path] = (_SnapshotPath(text) for text, _relative in entries)
        else:
            candidates = (_SnapshotPath(root, relative) for _text, relative in entries)
    else:
        prefix = (os.path.normcase(sub_relative) if scope.legacy else sub_relative) + os.sep
        candidates = (
            _SnapshotPath(root, relative[len(prefix):])
            for _text, relative in entries
            if (os.path.normcase(relative) if scope.legacy else relative).startswith(prefix)
        )
    if matcher is None:
        return candidates
    if not glob.has_magic(pattern) and _literal_pattern_uses_pattern_casing():
        # Python <3.12 pathlib answers a literal (non-wildcard) name with
        # _PreciseSelector: for every directory of the walk (pre-order, the
        # root first) it yields ``directory / pattern`` when that path exists.
        # Mirror that with an existence probe per directory instead of name
        # matching, so a case-insensitive filesystem (macOS, Windows) gives
        # the same hits as the uncached walk.
        return _literal_matches_like_pathlib(root, candidates, pattern)
    return candidates


def _literal_matches_like_pathlib(root: Path, candidates: Iterable[Path], pattern: str) -> list[Path]:
    directories: dict[str, Path] = {str(root): root}
    for path in candidates:
        parent = path.parent
        directories.setdefault(str(parent), parent)
    guard = RootLinkGuard(root)
    matches: list[Path] = []
    for directory in directories.values():
        match = directory / pattern
        if not match.exists():
            continue
        # WHY: the uncached rglob walk drops a path that leaves the evidence root through
        # a link and any path under a run-output folder; the cached literal answer must
        # drop the same rows or the two agree only on link-free trees (review P3-2).
        try:
            relative_parts = match.relative_to(root).parts
        except ValueError:
            relative_parts = match.parts
        if _relative_has_tool_output_dir(root, relative_parts) or not guard.allows(match):
            continue
        matches.append(match)
    return matches


def _literal_pattern_uses_pattern_casing() -> bool:
    """Whether ``Path.rglob(<literal name>)`` yields the pattern's casing."""
    return sys.version_info < (3, 12)


def _locate_evidence_snapshot(root: Path, root_key: str, scope: CollectionScope) -> tuple[_EvidencePathSnapshot, str] | None:
    """Find the cached snapshot covering ``root`` and ``root``'s path below it."""
    snapshot = scope.snapshots.get(root_key)
    if snapshot is not None:
        return snapshot, ""
    absolute = root.absolute() if scope.legacy else Path(root_key)
    for ancestor in absolute.parents:
        snapshot = scope.snapshots.get(os.path.normcase(str(ancestor)) if scope.legacy else str(ancestor))
        if snapshot is None:
            continue
        relative = absolute.relative_to(ancestor)
        # The ancestor walk pruned run-output directories; a sub-root that
        # lives inside one cannot be answered from it.
        if _relative_has_tool_output_dir(ancestor, relative.parts):
            return None
        return snapshot, str(relative)
    return None


def _evidence_name_matcher(pattern: str):
    flags = 0 if _EVIDENCE_PATH_CASE_SENSITIVE else re.IGNORECASE
    return re.compile(fnmatch.translate(pattern), flags).match
