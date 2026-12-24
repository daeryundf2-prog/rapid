from __future__ import annotations

import contextlib
import csv
import datetime as dt
import difflib
import fnmatch
import glob
import hashlib
import io
import json
import lzma
import os
import re
import stat as stat_module
import sys
import threading
import zipfile
import zlib
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from functools import cache, lru_cache, partial
from itertools import chain
from pathlib import Path, PurePosixPath
from typing import BinaryIO, NamedTuple

from . import collection_index, hash_cache, textdup_engine
from .approved_inputs import approve_path, approved_parent_fd, open_in_directory
from .collection_scope import CollectionScope, current_scope, scopes
from .e01_lazy import lazy_requested
from .extraction_failures import (
    ADS_SOURCE_ID,
    FLS_LISTING_NAME,
    LONG_PATH_SOURCE_ID,
    ZERO_BYTE_SOURCE_ID,
    SidecarFile,
    extraction_stage_for_root,
    iso_to_epoch,
    iter_extraction_sidecar_files,
    iter_fls_listing,
    load_extraction_inode_index,
    normalize_relative_key,
)
from .filetime import unix_ns_to_iso
from .forensic_accuracy import build_accuracy_gate
from .hash_cache import (
    HASH_ALGORITHMS,
    HASH_CACHE_GAP_ID,
    build_hash_cache_manifest,
    compute_hashes_cached,
    hash_cache_assessment,
    store_hashes,
)
from .input_root import InputRoot, resolve_input_root
from .link_safe_walk import RootLinkGuard, info_is_link, iter_files_no_links
from .models import FileCandidate
from .native_engines import PYTHON as PYTHON_ENGINE
from .native_engines import RUST as RUST_ENGINE
from .native_engines import collection_index_enabled, loaded_build_sha256
from .recovery import (
    CANDIDATE_KIND_EXISTING,
    build_recovery_record,
    count_candidate_kinds,
)
from .rules import RuleSet, annotate_files_payload
from .textnorm import normalize_search_text

DEFAULT_FILE_CATEGORIES: tuple[str, ...] = (
    "documents",
    "archives",
    "databases",
    "executables",
    "emails",
    "disk-images",
    "mobile-images",
    "memory-dumps",
    "vehicle-images",
    "images",
    "videos",
    "other",
)
DEDUPLICATE_CONTENT_GAP_ID = "#77"
DENISTING_GAP_ID = "visible-denisting"
SIGNATURE_MISMATCH_GAP_ID = "visible-file-signature-mismatch"
FUNCTIONAL_SCALE_BATCH_ID = "commercial-uplift-031-035"
DUPLICATE_CONTENT_TRUSTED_DIFF_BLOCKER_77 = "trusted-duplicate-file-manifest-diff-missing"
DUPLICATE_CONTENT_TRUSTED_TOOLS = {"duplicate-file-manifest", "known-answer-duplicate-group-export", "content-hash-oracle"}
DUPLICATE_CONTENT_REPORT_GRADE_VALIDATION_PLAN_VERSION = "duplicate-content-report-grade-validation-plan-v1"
DUPLICATE_CONTENT_REPORT_GRADE_BLOCKERS = [
    DUPLICATE_CONTENT_TRUSTED_DIFF_BLOCKER_77,
    "perceptual-media-similarity-required",
    "analyst-suppression-workflow-validation-required",
    "large-case-dedupe-performance-validation-required",
    "near-duplicate-text-known-answer-corpus-required",
    "cross-run-suppression-version-history-required",
]
EXECUTABLE_BITS = stat_module.S_IXUSR | stat_module.S_IXGRP | stat_module.S_IXOTH
DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES = 64 * 1024 * 1024
KNOWN_GOOD_HASH_ALGORITHMS = ("md5", "sha1", "sha256")
HASH_TOKEN_RE = re.compile(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b")
KNOWN_GOOD_FEED_TEXT_SUFFIXES = {".txt", ".hash", ".hashes", ".md5", ".sha1", ".sha256", ".csv", ".json"}
KNOWN_GOOD_FEED_FILE_SUFFIXES = {*KNOWN_GOOD_FEED_TEXT_SUFFIXES, ".zip"}
KNOWN_GOOD_ZIP_MAX_MEMBERS = 128
KNOWN_GOOD_ZIP_MAX_MEMBER_BYTES = DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES
KNOWN_GOOD_ZIP_MAX_TOTAL_BYTES = DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES * 4
KNOWN_GOOD_ZIP_MAX_COMPRESSION_RATIO = 200
KNOWN_GOOD_CSV_HASH_FIELDS = {
    "md5": "md5",
    "sha1": "sha1",
    "sha": "sha1",
    "sha256": "sha256",
    "hash": "",
    "digest": "",
    "value": "",
}
NSRL_RDS_HEADER_FIELDS = {"sha1", "md5", "crc32", "filename", "filesize", "productcode", "opsystemcode", "specialcode"}
KNOWN_GOOD_SOURCE_FIELD_LIMIT = 160
MAX_SIGNATURE_HEADER_BYTES = 64
SIGNATURE_RULES: tuple[dict[str, object], ...] = (
    {"id": "windows-pe", "extensions": (".exe", ".dll", ".sys", ".scr", ".com"), "magics": (b"MZ",)},
    {"id": "pdf", "extensions": (".pdf",), "magics": (b"%PDF-",)},
    {"id": "zip-container", "extensions": (".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk"), "magics": (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")},
    {"id": "sqlite", "extensions": (".db", ".sqlite", ".sqlite3"), "magics": (b"SQLite format 3\x00",)},
    {"id": "png", "extensions": (".png",), "magics": (b"\x89PNG\r\n\x1a\n",)},
    {"id": "jpeg", "extensions": (".jpg", ".jpeg"), "magics": (b"\xff\xd8\xff",)},
    {"id": "gif", "extensions": (".gif",), "magics": (b"GIF87a", b"GIF89a")},
    {"id": "ole-cfb", "extensions": (".doc", ".xls", ".ppt", ".msg"), "magics": (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",)},
    {"id": "7z", "extensions": (".7z",), "magics": (b"7z\xbc\xaf\x27\x1c",)},
    {"id": "rar", "extensions": (".rar",), "magics": (b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")},
    {"id": "gzip", "extensions": (".gz", ".gzip", ".tgz"), "magics": (b"\x1f\x8b",)},
)
EXPECTED_SIGNATURES_BY_EXTENSION: dict[str, set[str]] = {
    extension: {str(rule["id"])}
    for rule in SIGNATURE_RULES
    for extension in rule["extensions"]  # type: ignore[union-attr]
}
RUN_OUTPUT_DIR_PREFIX = "rapidtriage-run"
# R6 S2: adb backup inner databases are unpacked into ``<run output>/mobile-inner/`` (copies,
# not evidence). The folder carries this marker file for humans, but the marker alone never
# prunes anything (a planted marker must not hide evidence): a ``mobile-inner`` folder is pruned
# only when it is a registered copy folder of a run in this process (``register_tool_output_dir``,
# compared by ``normcase(realpath)``) or the caller passes it as its own copy folder.
MOBILE_INNER_DIR_NAME = "mobile-inner"
MOBILE_INNER_MARKER_NAME = "RAPIDTRIAGE-INNER-COPIES.txt"
MOBILE_INNER_INDEX_NAME = "rapidtriage-mobile-inner.json"
# Exclusion reason (directory count, like ``directory-unreadable``) of a pruned tool output folder.
EXCLUSION_TOOL_OUTPUT_DIR = "tool-output-dir"
_REGISTERED_OUTPUT_DIRS: dict[str, int] = {}
_REGISTERED_OUTPUT_DIRS_LOCK = threading.Lock()


def tool_output_dir_identity(path: Path | str) -> str:
    """``normcase(realpath)`` identity used to compare copy folders."""
    return os.path.normcase(os.path.realpath(str(path)))


def register_tool_output_dir(path: Path | str) -> str:
    """Register a run's own copy folder (e.g. ``<output>/mobile-inner``); ref-counted."""
    identity = tool_output_dir_identity(path)
    with _REGISTERED_OUTPUT_DIRS_LOCK:
        _REGISTERED_OUTPUT_DIRS[identity] = _REGISTERED_OUTPUT_DIRS.get(identity, 0) + 1
    return identity


def unregister_tool_output_dir(path: Path | str) -> None:
    """Release one :func:`register_tool_output_dir` for ``path``."""
    identity = tool_output_dir_identity(path)
    with _REGISTERED_OUTPUT_DIRS_LOCK:
        remaining = _REGISTERED_OUTPUT_DIRS.get(identity, 0) - 1
        if remaining > 0:
            _REGISTERED_OUTPUT_DIRS[identity] = remaining
        else:
            _REGISTERED_OUTPUT_DIRS.pop(identity, None)


# Output folders of the runs active in this process (``run_triage_mode``): consumers that read
# a run's own derived outputs (e.g. ``ntfs-meta`` analyses) accept only these, never a
# ``rapidtriage-run*`` folder found in the evidence by name alone.
_ACTIVE_RUN_OUTPUT_DIRS: dict[str, int] = {}


def register_run_output_dir(path: Path | str) -> None:
    """Mark ``path`` as the output folder of a run active in this process (ref-counted)."""
    identity = tool_output_dir_identity(path)
    with _REGISTERED_OUTPUT_DIRS_LOCK:
        _ACTIVE_RUN_OUTPUT_DIRS[identity] = _ACTIVE_RUN_OUTPUT_DIRS.get(identity, 0) + 1


def unregister_run_output_dir(path: Path | str) -> None:
    identity = tool_output_dir_identity(path)
    with _REGISTERED_OUTPUT_DIRS_LOCK:
        remaining = _ACTIVE_RUN_OUTPUT_DIRS.get(identity, 0) - 1
        if remaining > 0:
            _ACTIVE_RUN_OUTPUT_DIRS[identity] = remaining
        else:
            _ACTIVE_RUN_OUTPUT_DIRS.pop(identity, None)


def output_dir_registrations() -> tuple[dict[str, int], dict[str, int]]:
    """This process's registered tool and run output folders, for a collection worker process."""
    with _REGISTERED_OUTPUT_DIRS_LOCK:
        return dict(_REGISTERED_OUTPUT_DIRS), dict(_ACTIVE_RUN_OUTPUT_DIRS)


def restore_output_dir_registrations(tool_dirs: Mapping[str, int], run_dirs: Mapping[str, int]) -> None:
    with _REGISTERED_OUTPUT_DIRS_LOCK:
        _REGISTERED_OUTPUT_DIRS.update(tool_dirs)
        _ACTIVE_RUN_OUTPUT_DIRS.update(run_dirs)


def is_active_run_output_dir(path: Path | str) -> bool:
    try:
        return tool_output_dir_identity(path) in _ACTIVE_RUN_OUTPUT_DIRS
    except (OSError, ValueError):
        return False


def is_tool_output_dir(path: Path, *, own_dirs: Iterable[Path | str] = ()) -> bool:
    """True for a run-output folder (``rapidtriage-run*``) or a run's own ``mobile-inner`` copy folder.

    A ``mobile-inner`` folder counts only when it is registered (:func:`register_tool_output_dir`)
    or listed in ``own_dirs`` -- never because of its marker file.
    """
    name = path.name
    if name.startswith(RUN_OUTPUT_DIR_PREFIX):
        return True
    if os.path.normcase(name) != os.path.normcase(MOBILE_INNER_DIR_NAME):
        return False
    try:
        identity = tool_output_dir_identity(path)
    except (OSError, ValueError):
        return False
    if identity in _REGISTERED_OUTPUT_DIRS:
        return True
    return any(identity == tool_output_dir_identity(own) for own in own_dirs)


def path_is_within(candidate: Path | str, root: Path | str) -> bool:
    """Whether ``candidate`` is ``root`` or below it (``normcase(realpath)``; links resolved)."""
    try:
        base = tool_output_dir_identity(root)
        target = tool_output_dir_identity(candidate)
        return os.path.commonpath([base, target]) == base
    except (OSError, ValueError):
        return False


def inner_dir_pruned_below(root: Path, inner_dir: Path) -> bool:
    """Whether ``inner_dir`` (below ``root``) sits inside a folder evidence walks of ``root`` prune."""
    try:
        relative = Path(os.path.realpath(inner_dir)).relative_to(os.path.realpath(root))
    except (OSError, ValueError):
        return False
    return _relative_has_tool_output_dir(Path(os.path.realpath(root)), relative.parts)


def _relative_has_tool_output_dir(base: Path, parts: Sequence[str]) -> bool:
    """Whether a directory component of ``base / *parts`` is a tool output folder."""
    for index, part in enumerate(parts):
        if part.startswith(RUN_OUTPUT_DIR_PREFIX):
            return True
        if os.path.normcase(part) == os.path.normcase(MOBILE_INNER_DIR_NAME) and is_tool_output_dir(
            base.joinpath(*parts[: index + 1])
        ):
            return True
    return False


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


def sorted_evidence_files(root: Path) -> list[Path]:
    """``iter_evidence_files`` in the case-insensitive path order collectors scan in.

    Inside a run (the evidence path cache is on) the list is built once per root: a dozen
    collectors ask for the same files and a mounted volume is slow to walk even once.
    """
    scope = current_scope()
    if scope is None:
        return sorted(iter_evidence_files(root), key=lambda item: str(item).lower())
    root_key = str(root) if scope.index is not None else _evidence_cache_key(root)
    with scope.lock:
        cached = scope.sorted_files.get(root_key)
    if cached is None:
        files = sorted(iter_evidence_files(root), key=lambda item: str(item).lower())
        with scope.lock:
            cached = scope.sorted_files.setdefault(root_key, files) if scope.active else files
    elif scope.index is not None and not lazy_requested():
        return [path for path in cached if collection_index.present(path)]
    return list(cached)


def _walk_evidence_paths(
    root: Path, pattern: str, *, on_lstat: Callable[[str, os.stat_result], None] | None = None
) -> Iterable[tuple[Path, Path]]:
    # rglob yields file links (and descends junctions on Windows): skip any path
    # that leaves ``root`` through one, so the run never reads the analysis
    # server's own files through a link in the evidence.
    guard = RootLinkGuard(root, on_lstat=on_lstat)
    for path in root.rglob(pattern):
        try:
            relative = path.relative_to(root)
        except ValueError:
            relative = path
        if _relative_has_tool_output_dir(root, relative.parts):
            continue
        if not guard.allows(path):
            continue
        yield path, relative


def _seed_stat_memo_locked(scope: CollectionScope, lstats: Mapping[str, os.stat_result]) -> None:
    """Seed the run's stat memo with the adopted walk's ``lstat`` results (a non-link stats the
    same followed). Paths the memo already answers keep their answer, so ``stat``/``lstat`` of one
    path never mix two walks. Call with ``scope.lock`` held."""
    for path, info in lstats.items():
        if (path, False) in scope.stats or (path, True) in scope.stats:
            continue
        scope.stats[(path, False)] = info
        if not info_is_link(info):
            scope.stats[(path, True)] = info


class _IndexedSnapshotEntries:
    """Replay the index in walk order, constructing Paths only as requested."""

    __slots__ = ("index", "prefix_length")

    def __init__(self, index: collection_index.CollectionIndex):
        self.index = index
        self.prefix_length = len(index.root_text.rstrip(os.sep)) + 1

    def __iter__(self):
        for entry in self.index.glob_entries():
            yield _SnapshotPath(entry.path), entry.path[self.prefix_length:]


class _EvidencePathSnapshot:
    __slots__ = ("entries", "root_text", "sorted_all", "sorted_files")

    def __init__(self, root_text: str, entries: Iterable[tuple[Path, str]]) -> None:
        self.root_text = root_text
        # (path as yielded by the walk, path relative to the snapshot root)
        self.entries = entries
        self.sorted_all: tuple[Path, ...] | None = None
        self.sorted_files: tuple[Path, ...] | None = None


def _listed_paths(paths: tuple[Path, ...], scope: CollectionScope) -> Sequence[Path]:
    if scope.index is None:
        return paths
    return [path for path in paths if collection_index.present(path)]


def sorted_evidence_paths(root: Path, *, files_only: bool = False) -> Sequence[Path]:
    """Paths in stable, case-insensitive order, shared by passes over the same run root."""
    scope = current_scope()
    if scope is not None and not scope.legacy:
        with scope.lock:
            snapshot = scope.snapshots.get(_evidence_cache_key(root))
            # Aliases and subroots retain the path spelling of the caller.
            if snapshot is not None and snapshot.root_text == str(root):
                if snapshot.sorted_all is None:
                    paths = (path for path, _ in snapshot.entries)
                    snapshot.sorted_all = tuple(sorted(paths, key=lambda path: str(path).lower()))
                if not files_only:
                    return _listed_paths(snapshot.sorted_all, scope)
                if snapshot.sorted_files is None:
                    snapshot.sorted_files = tuple(path for path in snapshot.sorted_all if path.is_file())
                return _listed_paths(snapshot.sorted_files, scope)
    entries = iter_evidence_paths(root, "*")
    if files_only:
        entries = (path for path in entries if path.is_file())
    return sorted(entries, key=lambda path: str(path).lower())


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
    categories: Sequence[str] = (),
    path_contains: Sequence[str] = (),
    signature_scan: bool = True,
    prefetch_hashes: bool = True,
) -> None:
    """Start a collection for a run root. Rootless callers retain the lazy path-only cache.

    ``scratch_root`` is the evidence root private copies must stay outside of when the run
    builds no index (``root`` is used when given); ``scratch_parent`` is the run's own scratch.
    """
    root = root.absolute() if root is not None and root.is_dir() else None
    scope = CollectionScope(root, legacy=not collection_index_enabled())
    scope.build_options = {
        "scan_root": scan_root, "known_good_limit": known_good_limit, "media_hashes": media_hashes,
        "files_enabled": files_enabled, "scratch_parent": scratch_parent, "scratch_root": scratch_root,
        "categories": tuple(categories), "path_contains": tuple(path_contains),
        "signature_scan": signature_scan, "prefetch_hashes": prefetch_hashes,
    }
    scopes.set((*scopes.get(), scope))
    if root is None or scope.legacy:
        return
    index = None
    try:
        index = collection_index.CollectionIndex(root)
        scratch = collection_index.scratch_directory(root, scratch_parent)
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
        scope.snapshots[_evidence_cache_key(root)] = _EvidencePathSnapshot(str(root), _IndexedSnapshotEntries(index))
        scope.index = index
    except BaseException:
        if index is not None:
            index.close()
        disable_evidence_path_cache(root)
        raise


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
    scope.stats.clear()
    scope.resolves.clear()


class _StatError(NamedTuple):
    errno: int | None
    strerror: str | None
    filename: object
    winerror: int | None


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
        if cached is None:
            try:
                cached = super().stat(follow_symlinks=follow_symlinks)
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
        return cached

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
        # Walked outside the lock: on a mounted volume this takes minutes, and holding the lock
        # here left the other scheduler workers waiting on one thread instead of collecting.
        # The walk's lstat results stay with it until it is adopted: a concurrent walk of the
        # same root that publishes first must not end up with this walk's attributes.
        lstats: dict[str, os.stat_result] = {}
        entries = [
            (_SnapshotPath(path), str(relative))
            for path, relative in _walk_evidence_paths(root, "*", on_lstat=lstats.__setitem__)
        ]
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
    snapshot, sub_relative = located
    matcher = None if pattern == "*" else _evidence_name_matcher(pattern)
    if not sub_relative:
        if str(root) == snapshot.root_text:
            candidates: Iterable[Path] = (path for path, _relative in snapshot.entries)
        else:
            candidates = (_SnapshotPath(root, relative) for _path, relative in snapshot.entries)
    else:
        prefix = (os.path.normcase(sub_relative) if scope.legacy else sub_relative) + os.sep
        candidates = (
            _SnapshotPath(root, relative[len(prefix):])
            for _path, relative in snapshot.entries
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
    return (path for path in candidates if matcher(path.name))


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

FUZZY_TEXT_MAX_BYTES = 256 * 1024
FUZZY_TEXT_EXTENSIONS = {
    ".txt",
    ".md",
    ".csv",
    ".tsv",
    ".json",
    ".jsonl",
    ".xml",
    ".html",
    ".htm",
    ".yaml",
    ".yml",
    ".ini",
    ".cfg",
    ".conf",
    ".log",
}

# WHY: The 200-log benchmark in docs/architecture/textdup-rust-engine.md used 1,016.1M
# characters at 32 KiB per file. Repeated matching-block searches also need a separate work limit.
FUZZY_TEXT_RATIO_CHAR_BUDGET = 2**30
FUZZY_TEXT_RATIO_PAIR_WORK_LIMIT = 2**19
FUZZY_TEXT_RATIO_WORK_BUDGET = 2**26

# Category tables (parser-quality r1, finding Major 4). Membership is decided
# by extension tables, a few exact file names, and content magic for
# ambiguous or extension-less files. Path keywords never qualify a file on
# their own: they were substring matches on the absolute path ("ReportArchive"
# made archives, "Documents" made documents), so a path segment is recorded
# as a supporting reason only. ``qualifying_path_segments`` (exact segments of
# the path relative to the evidence root) qualify only for export-shaped
# categories whose contents are folder trees (mobile/vehicle exports).
CATEGORY_RULES: dict[str, dict[str, tuple[str, ...]]] = {
    "documents": {
        "extensions": (
            ".txt", ".pdf", ".doc", ".dot", ".docx", ".docm", ".dotx", ".rtf",
            ".odt", ".ods", ".odp", ".xls", ".xlt", ".xlsx", ".xlsm", ".xlsb",
            ".ppt", ".pps", ".pptx", ".pptm", ".ppsx",
            ".hwp", ".hwpx", ".hwt", ".cell", ".show", ".nxl",
            ".csv", ".tsv", ".md", ".json", ".jsonl", ".xml", ".html", ".htm",
            ".yaml", ".yml", ".ini", ".cfg", ".conf", ".log",
        ),
        "names": (),
        "magics": (),
        "path_segments": ("documents", "desktop", "downloads", "문서", "바탕 화면", "다운로드"),
        "qualifying_path_segments": (),
    },
    "archives": {
        "extensions": (
            ".zip", ".7z", ".rar", ".tar", ".gz", ".gzip", ".tgz", ".bz2", ".tbz2",
            ".xz", ".txz", ".zst", ".lz", ".lzma", ".cpio", ".cab", ".alz", ".egg",
            ".z00", ".z01", ".7z001", ".zipx", ".wim", ".swm",
        ),
        "names": (),
        "magics": ("zip-archive", "7z", "rar", "gzip", "bzip2", "xz", "cab", "zstd", "egg", "alz"),
        "path_segments": ("archive", "archives", "backup", "backups"),
        "qualifying_path_segments": (),
    },
    "databases": {
        "extensions": (
            ".db", ".db3", ".sqlite", ".sqlite3", ".sqlitedb", ".mdb", ".accdb", ".edb",
            ".sdf", ".wal", ".sqlite-wal", ".sqlite-shm", ".db-wal", ".db-shm", ".plist",
        ),
        "names": (),
        "magics": ("sqlite", "ese-database"),
        "path_segments": ("database", "databases"),
        "qualifying_path_segments": (),
    },
    "executables": {
        "extensions": (
            ".exe", ".dll", ".sys", ".msi", ".msp", ".bat", ".cmd", ".ps1", ".psm1",
            ".sh", ".com", ".scr", ".cpl", ".ocx", ".jar", ".apk", ".appimage",
            ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".py", ".pl", ".rb",
            ".elf", ".so", ".dylib", ".msix", ".appx",
        ),
        "names": (),
        "magics": ("windows-pe", "elf", "mach-o"),
        "path_segments": ("bin", "sbin", "program files", "program files (x86)", "startup"),
        "qualifying_path_segments": (),
    },
    "emails": {
        "extensions": (".eml", ".msg", ".pst", ".ost", ".mbox"),
        "names": (),
        "magics": (),
        "path_segments": ("mail", "outlook", "thunderbird"),
        "qualifying_path_segments": (),
    },
    "disk-images": {
        "extensions": (
            ".e01", ".ex01", ".s01", ".aff", ".aff4", ".ad1", ".l01", ".lx01", ".dd",
            ".raw", ".img", ".001", ".iso", ".dmg", ".vdi", ".vhd", ".vhdx", ".vmdk",
            ".xva", ".qcow", ".qcow2", ".vfd", ".ima",
        ),
        "names": (),
        "magics": ("ewf", "vhdx", "vmdk-sparse", "qcow"),
        "path_segments": ("forensic-images", "disk-images"),
        "qualifying_path_segments": (),
    },
    "mobile-images": {
        "extensions": (".ab", ".ufd", ".ufdr", ".ufdx"),
        "names": (),
        "magics": (),
        "path_segments": ("mobile-images", "ios-backups", "android-backups", "cellebrite", "graykey"),
        "qualifying_path_segments": ("mobile-images", "ios-backups", "android-backups", "cellebrite", "graykey"),
    },
    "memory-dumps": {
        "extensions": (".dmp", ".mdmp", ".hdmp", ".vmem", ".vmsn", ".vmss", ".mem", ".lime"),
        "names": ("hiberfil.sys", "pagefile.sys", "swapfile.sys", "memory.dmp"),
        "magics": ("minidump", "windows-crash-dump", "hibernation-file"),
        "path_segments": ("memory-dumps", "memdump"),
        "qualifying_path_segments": (),
    },
    "vehicle-images": {
        "extensions": (".ivo",),
        "names": (),
        "magics": (),
        "path_segments": ("vehicle", "vehicles", "trackpoints", "waypoints"),
        "qualifying_path_segments": ("vehicle", "vehicles"),
    },
    "images": {
        "extensions": (
            ".jpg", ".jpeg", ".jfif", ".jpe", ".png", ".gif", ".bmp", ".tif", ".tiff",
            ".heic", ".heif", ".avif", ".webp", ".ico", ".dng", ".cr2", ".nef", ".arw",
        ),
        "names": (),
        "magics": ("jpeg", "png", "gif"),
        "path_segments": ("pictures", "photos", "dcim", "camera", "screenshots"),
        "qualifying_path_segments": (),
    },
    # Video is a first-class category: a seizure case without it cannot show the
    # recordings an analyst is asked about most often. Extension-driven because
    # the common containers share or shift their magic bytes (ISO-BMFF ``ftyp``
    # sits at offset 4, RIFF also fronts WAV), which a prefix match cannot see.
    "videos": {
        "extensions": (
            ".mp4", ".m4v", ".mov", ".qt", ".avi", ".mkv", ".wmv", ".asf", ".webm",
            ".mpg", ".mpeg", ".m2ts", ".mts", ".3gp", ".3g2", ".flv", ".ogv", ".rm",
            ".rmvb", ".vob", ".ts",
        ),
        "names": (),
        "magics": (),
        "path_segments": ("videos", "movies", "recordings", "dcim", "camera", "capture"),
        "qualifying_path_segments": (),
    },
    # Every allocated file that no other table claims. Selecting it makes the
    # inventory complete; leaving it out is disclosed as an exclusion reason.
    "other": {
        "extensions": (),
        "names": (),
        "magics": (),
        "path_segments": (),
        "qualifying_path_segments": (),
    },
}
ALL_FILE_CATEGORIES: tuple[str, ...] = tuple(CATEGORY_RULES)
OTHER_CATEGORY = "other"
# Magic signatures used for category membership (id, offset, bytes). Office
# Open XML / ODF / HWPX / JAR / APK are ZIP containers: the zip magic only
# qualifies "archives" when the extension is not a known container format.
CATEGORY_MAGICS: tuple[tuple[str, int, bytes], ...] = (
    ("zip-archive", 0, b"PK\x03\x04"),
    ("7z", 0, b"7z\xbc\xaf\x27\x1c"),
    ("rar", 0, b"Rar!\x1a\x07"),
    ("gzip", 0, b"\x1f\x8b\x08"),
    ("bzip2", 0, b"BZh"),
    ("xz", 0, b"\xfd7zXZ\x00"),
    ("cab", 0, b"MSCF\x00\x00\x00\x00"),
    ("zstd", 0, b"\x28\xb5\x2f\xfd"),
    # R5 L3: ALZip EGG / ALZ (archive inventory lists their entries, artifacts/generic.py).
    ("egg", 0, b"EGGA"),
    ("alz", 0, b"ALZ\x01"),
    ("sqlite", 0, b"SQLite format 3\x00"),
    ("ese-database", 4, b"\xef\xcd\xab\x89"),
    ("windows-pe", 0, b"MZ"),
    ("elf", 0, b"\x7fELF"),
    ("mach-o", 0, b"\xcf\xfa\xed\xfe"),
    ("mach-o", 0, b"\xce\xfa\xed\xfe"),
    ("minidump", 0, b"MDMP"),
    ("windows-crash-dump", 0, b"PAGEDU64"),
    ("windows-crash-dump", 0, b"PAGEDUMP"),
    ("hibernation-file", 0, b"HIBR"),
    ("hibernation-file", 0, b"hibr"),
    ("hibernation-file", 0, b"WAKE"),
    ("hibernation-file", 0, b"RSTR"),
    ("ewf", 0, b"EVF\x09\x0d\x0a\xff\x00"),
    ("ewf", 0, b"EVF2\r\n\x81\x00"),
    ("vhdx", 0, b"vhdxfile"),
    ("vmdk-sparse", 0, b"KDMV"),
    ("qcow", 0, b"QFI\xfb"),
    ("jpeg", 0, b"\xff\xd8\xff"),
    ("png", 0, b"\x89PNG\r\n\x1a\n"),
    ("gif", 0, b"GIF8"),
)
ZIP_CONTAINER_EXTENSIONS = frozenset(
    {
        ".docx", ".docm", ".dotx", ".xlsx", ".xlsm", ".xlsb", ".pptx", ".pptm", ".ppsx", ".odt", ".ods",
        ".odp", ".hwpx", ".jar", ".apk", ".msix", ".appx", ".epub", ".kmz", ".xpi", ".crx", ".nupkg",
        ".whl", ".ipa", ".aab", ".vsix", ".3mf",
    }
)
# Extensions whose header is probed for category membership because the
# extension alone is ambiguous (or there is none). Known extensions are never
# re-categorized by magic (signature mismatches are reported separately).
MAGIC_PROBE_EXTENSIONS = frozenset({"", ".bin", ".dat", ".tmp", ".raw", ".img", ".001", ".dd", ".bak", ".old"})
CATEGORY_MAGIC_HEADER_BYTES = 16
WINDOWS_FILE_ATTRIBUTE_NAMES: tuple[tuple[int, str], ...] = (
    (0x1, "readonly"),
    (0x2, "hidden"),
    (0x4, "system"),
    (0x20, "archive"),
    (0x100, "temporary"),
    (0x200, "sparse"),
    (0x400, "reparse-point"),
    (0x800, "compressed"),
    (0x1000, "offline"),
    (0x2000, "not-content-indexed"),
    (0x4000, "encrypted"),
)
# Where file times in files.json come from (``time_origin``):
#   filesystem        - stat of the original filesystem (live system, mounted image)
#   acquisition-copy  - stat of an extracted copy: host times are the copy/extraction
#                       times, kept as ``source_file_*`` and never used as events
#   listing           - filesystem times read from an image listing (fls/MFT)
TIME_ORIGIN_FILESYSTEM = "filesystem"
TIME_ORIGIN_ACQUISITION_COPY = "acquisition-copy"
TIME_ORIGIN_LISTING = "listing"
FILESYSTEM_TIME_INPUT_KINDS = frozenset({"live", "mounted-image"})
EXCLUSION_CATEGORY_NOT_SELECTED = "category-not-selected"
DELETION_STATE_UNKNOWN = "unknown"
INVENTORY_NOTE = (
    "선택되지 않은 범주(기타 포함)의 파일도 경로·크기·시각·범주·속성만 inventory에 기록합니다 "
    "(해시·내용 스캔은 선택 범주만). 케이스 DB file_record와 이벤트·아티팩트 연결에 쓰입니다."
)


def deletion_state_for(is_deleted: bool | None) -> str:
    """``recovery.deletion_state`` that agrees with ``is_deleted`` (None = unknown)."""
    if is_deleted is True:
        return "deleted"
    if is_deleted is False:
        return "allocated"
    return DELETION_STATE_UNKNOWN


def sync_deletion_state(candidate: FileCandidate) -> None:
    if isinstance(candidate.recovery, dict):
        candidate.recovery["deletion_state"] = deletion_state_for(candidate.is_deleted)


class FileScanError(ValueError):
    """Raised when invalid file scan options are provided."""


def run_files_scan(
    root: InputRoot | Path,
    *,
    input_kind: str | None = None,
    categories: Sequence[str] | None = None,
    name_contains: Sequence[str] | None = None,
    path_contains: Sequence[str] | None = None,
    extensions: Sequence[str] | None = None,
    modified_after: str | None = None,
    modified_before: str | None = None,
    limit: int = 0,
    rule_set: RuleSet | None = None,
    known_good_hash_feeds: Sequence[str | Path] | None = None,
    known_good_feed_records: Sequence[Mapping[str, object]] | None = None,
    hide_known_good: bool = False,
    known_good_max_hash_bytes: int = DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES,
    inventory_all_files: bool = False,
    duplicate_report_root: Path | None = None,
) -> dict[str, object]:
    """Scan files; ``inventory_all_files`` also records every non-candidate
    file in ``inventory`` (lightweight rows for the case DB file_record)."""
    input_root = resolve_input_root(root, kind=input_kind)
    selected_categories = normalize_categories(categories)
    normalized_name_filters = normalize_text_filters(name_contains)
    normalized_path_filters = normalize_text_filters(path_contains)
    normalized_extensions = normalize_extensions(extensions)
    modified_after_dt = parse_modified_bound(modified_after)
    modified_before_dt = parse_modified_bound(modified_before)

    time_origin = file_time_origin_for_input_kind(input_root.kind)
    exclusions: dict[str, object] = {}
    inventory: list[dict[str, object]] | None = [] if inventory_all_files else None
    # WHY: one open per file: with no collection index and no known-good feed (which
    # hashes every candidate through the ordinary cached path), the head bytes the
    # category magic probe reads also settle the signature check for the ambiguous or
    # unknown extensions that reach the probe; a known extension keeps base's
    # signature-only read (review P2-2). A feed argument alone keeps the read-per-file
    # code, so a configured feed never sees a changed pass.
    single_open_scan = (
        collection_index.index_for(input_root.root_path) is None
        and not known_good_hash_feeds
        and not known_good_feed_records
    )
    signature_sink: dict[str, SignatureScan] | None = {} if single_open_scan else None
    candidates, scanned_files = scan_file_candidates(
        input_root.root_path,
        categories=selected_categories,
        name_contains=normalized_name_filters,
        path_contains=normalized_path_filters,
        extensions=normalized_extensions,
        modified_after=modified_after_dt,
        modified_before=modified_before_dt,
        limit=limit,
        time_origin=time_origin,
        exclusions=exclusions,
        inventory=inventory,
        signature_sink=signature_sink,
    )

    known_good_index = load_known_good_hash_feeds(known_good_hash_feeds or [], archived=known_good_feed_records)
    known_good_result = apply_known_good_hash_profile(
        candidates,
        known_good_index=known_good_index,
        hide_known_good=hide_known_good,
        max_hash_bytes=known_good_max_hash_bytes,
    )
    visible_candidates = known_good_result["visible_candidates"]
    candidate_payloads = known_good_result["candidate_payloads"]
    known_good_profile = known_good_result["profile"]
    # WHY: one open per file: with no collection index and no known-good feed already
    # hashing every candidate, the signature pass reads each byte of the files duplicate
    # detection would hash and records those digests, so the second open disappears.
    combined_hashes = (
        collection_index.index_for(input_root.root_path) is None
        and not known_good_profile.get("configured")
    )
    computed_hashes: dict[str, dict[str, str]] = {}
    computed_stats: dict[str, os.stat_result] = {}
    signature_result = apply_file_signature_profile(
        visible_candidates,
        candidate_payloads,
        inventory=inventory or (),
        hash_targets=duplicate_hash_targets(visible_candidates) if combined_hashes else None,
        hashes_out=computed_hashes if combined_hashes else None,
        hash_stats_out=computed_stats if combined_hashes else None,
        precomputed=signature_sink,
    )
    signature_profile = signature_result["profile"]

    category_counts = {category: 0 for category in selected_categories}
    for candidate in visible_candidates:
        for category in candidate.categories:
            category_counts[category] = category_counts.get(category, 0) + 1

    # Only filesystem times describe the evidence; acquisition-copy host
    # times are summarized separately (source_file_mtime range).
    modified_values = [candidate.fs_modified_at for candidate in visible_candidates if candidate.fs_modified_at]
    copy_mtime_values = [candidate.source_file_mtime for candidate in visible_candidates if candidate.source_file_mtime]
    duplicate_stats: dict[str, object] = {}
    fuzzy_stats: dict[str, object] = {}
    hashes_by_path: dict[str, dict[str, str]] = {}
    duplicate_groups = build_duplicate_content_groups(
        visible_candidates, stats=duplicate_stats, hashes_by_path=hashes_by_path, report_root=duplicate_report_root,
        precomputed_hashes=computed_hashes if combined_hashes else None,
        precomputed_stats=computed_stats if combined_hashes else None,
    )
    # Hashes computed for duplicate detection are recorded on the candidate
    # (case DB file_record/hash_record use them; nothing is hashed twice).
    for candidate, candidate_payload in zip(visible_candidates, candidate_payloads):
        hashes = hashes_by_path.get(candidate.path)
        if hashes and not candidate_payload.get("hashes"):
            candidate_payload["hashes"] = dict(hashes)
            candidate_payload["hash_scope"] = "file-content"
    # WHY: On resume, a reused row whose bytes were unread or skipped at the cap could still match new text.
    text_status: dict[str, str] = {}
    fuzzy_text_groups = build_fuzzy_text_duplicate_groups(
        visible_candidates, stats=fuzzy_stats, text_status=text_status, report_root=duplicate_report_root,
    )
    for row in candidate_payloads:
        row["fuzzy_text_eligibility"] = text_status.get(row["path"], "ineligible")
    fuzzy_stats["collection_limit_excluded_file_count"] = exclusions["reasons"].get("limit", 0)
    fuzzy_stats["collection_limit_unexamined_text_file_count"] = exclusions["limit_text_file_count"]
    if exclusions["limit_text_file_count"]:
        fuzzy_stats["truncated"] = True
        fuzzy_stats["truncation_reasons"].append("collection_limit")
    if collection_index.index_for(input_root.root_path) is not None:
        for row in chain(candidate_payloads, inventory or ()):
            path = Path(row["path"])
            reason = collection_index.collection_error_for(path)
            if reason:
                row["collection_error"] = reason
                row["file_signature"] = {"status": "read-error", "error": "changed during collection"}
                row.pop("hashes", None)
                row.pop("hash_scope", None)
    time_provenance = build_file_time_provenance(visible_candidates, time_origin=time_origin, input_kind=input_root.kind)
    duplicate_content_manifest = build_duplicate_content_manifest(
        duplicate_groups,
        fuzzy_text_groups=fuzzy_text_groups,
        fuzzy_profile=fuzzy_stats,
    )
    hash_cache_manifest = build_hash_cache_manifest(scope=input_root.root_path.resolve())
    hash_cache_profile = hash_cache_assessment(cache_manifest=hash_cache_manifest)
    payload = {
        "command": "files",
        "root": str(input_root.root_path),
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "filters": {
            "categories": list(selected_categories),
            "name_contains": normalized_name_filters,
            "path_contains": normalized_path_filters,
            "extensions": normalized_extensions,
            "modified_after": modified_after_dt.isoformat() if modified_after_dt else None,
            "modified_before": modified_before_dt.isoformat() if modified_before_dt else None,
            "limit": limit,
            "known_good_hash_feeds": [str(path) for path in known_good_index["feed_paths"]],
            "hide_known_good": hide_known_good,
            "known_good_max_hash_bytes": known_good_max_hash_bytes,
        },
        "summary": {
            "scanned_file_count": scanned_files,
            "candidate_count": len(visible_candidates),
            "raw_candidate_count": len(candidates),
            "category_counts": category_counts,
            "newest_modified_at": max(modified_values) if modified_values else None,
            "oldest_modified_at": min(modified_values) if modified_values else None,
            "time_origin": time_origin,
            "source_file_mtime_range": {
                "oldest": min(copy_mtime_values) if copy_mtime_values else None,
                "newest": max(copy_mtime_values) if copy_mtime_values else None,
            },
            "excluded_file_count": int(exclusions.get("total") or 0),
            "exclusion_reason_counts": dict(exclusions.get("reasons") or {}),
            "excluded_category_counts": dict(exclusions.get("category_not_selected") or {}),
            "limit_reached": bool(exclusions.get("limit_reached")),
            "attribute_counts": dict(Counter(name for candidate in visible_candidates for name in candidate.attributes)),
            "deleted_flag_counts": {
                "deleted": sum(1 for candidate in visible_candidates if candidate.is_deleted is True),
                "allocated": sum(1 for candidate in visible_candidates if candidate.is_deleted is False),
                "unknown": sum(1 for candidate in visible_candidates if candidate.is_deleted is None),
            },
            "duplicate_hash_profile": duplicate_stats,
            "duplicate_groups_truncated": bool(duplicate_stats.get("truncated")),
            "fuzzy_text_duplicate_profile": fuzzy_stats,
            "fuzzy_text_duplicates_truncated": bool(fuzzy_stats.get("truncated")),
            "mismatch_candidates_truncated": bool(signature_profile.get("mismatch_candidates_truncated")),
            "duplicate_group_count": len(duplicate_groups),
            "duplicate_file_count": sum(int(group["file_count"]) for group in duplicate_groups),
            "fuzzy_text_duplicate_group_count": len(fuzzy_text_groups),
            "fuzzy_text_duplicate_file_count": sum(int(group["file_count"]) for group in fuzzy_text_groups),
            "known_good_feed_count": len(known_good_index["feed_paths"]),
            "known_good_hash_count": known_good_profile["known_good_hash_count"],
            "known_good_match_count": known_good_profile["match_count"],
            "known_good_suppressed_count": known_good_profile["suppressed_count"],
            "known_good_hash_skipped_large_count": known_good_profile["skipped_large_count"],
            "known_good_nsrl_rds_feed_count": known_good_profile["nsrl_rds_feed_count"],
            "known_good_nsrl_rds_row_count": known_good_profile["nsrl_rds_row_count"],
            "candidate_kind_counts": count_candidate_kinds(candidate_payloads),
            "signature_checked_count": signature_profile["checked_count"],
            "signature_mismatch_count": signature_profile["mismatch_count"],
            "signature_unrecognized_known_extension_count": signature_profile["unrecognized_known_extension_count"],
            "signature_population": signature_profile.get("population"),
            "hashed_candidate_count": sum(1 for item in candidate_payloads if item.get("hashes")),
            "inventory_count": len(inventory) if inventory is not None else None,
            "inventory_category_counts": (
                dict(Counter(category for record in inventory for category in record.get("categories") or [OTHER_CATEGORY]))
                if inventory is not None
                else None
            ),
            "inventory_note": INVENTORY_NOTE if inventory is not None else None,
            "commercial_gap_ids": [
                HASH_CACHE_GAP_ID,
                DEDUPLICATE_CONTENT_GAP_ID,
                DENISTING_GAP_ID,
                SIGNATURE_MISMATCH_GAP_ID,
            ],
        },
        "time_provenance": time_provenance,
        "file_exclusions": exclusions,
        "known_good_suppression_profile": known_good_profile,
        "known_good_suppressed_candidates": known_good_result["suppressed_candidates"],
        "file_signature_profile": signature_profile,
        "signature_mismatch_candidates": signature_result["mismatch_candidates"],
        "hash_cache_manifest": hash_cache_manifest,
        "hash_cache_assessment": hash_cache_profile,
        "duplicate_content_manifest": duplicate_content_manifest,
        "duplicate_detection_assessment": duplicate_detection_assessment(
            duplicate_groups,
            duplicate_manifest=duplicate_content_manifest,
            fuzzy_text_groups=fuzzy_text_groups,
        ),
        "core_accuracy_gates": [
            *hash_cache_profile["core_accuracy_gates"],
            *duplicate_content_core_accuracy_gates(
                duplicate_groups,
                fuzzy_text_groups=fuzzy_text_groups,
                duplicate_manifest=duplicate_content_manifest,
            ),
        ],
        "duplicate_content_groups": duplicate_groups,
        "fuzzy_text_duplicate_groups": fuzzy_text_groups,
        "candidates": candidate_payloads,
    }
    if inventory is not None:
        payload["inventory"] = inventory
    if rule_set is not None:
        annotate_files_payload(payload, rule_set)
    return payload


def build_file_time_provenance(
    candidates: Sequence[FileCandidate],
    *,
    time_origin: str,
    input_kind: str,
) -> dict[str, object]:
    """Disclosure block: where ``modified_at`` / ``fs_*`` / ``source_file_*`` come from."""
    origin_counts = Counter(candidate.modified_at_origin or "unknown" for candidate in candidates)
    with_fs = sum(1 for candidate in candidates if candidate.fs_modified_at)
    if time_origin == TIME_ORIGIN_ACQUISITION_COPY:
        note = (
            "증거가 추출 사본(폴더 입력)이므로 호스트 파일 시각은 취득·복사 시각입니다. "
            "source_file_mtime/ctime/atime에만 기록하고 타임라인 이벤트로 쓰지 않습니다. "
            "원본 파일시스템 시각은 fs_* 필드(이미지 목록·NTFS 메타 분석이 제공할 때)에만 있습니다."
        )
    else:
        note = "라이브/마운트 파일시스템의 stat 시각을 fs_* 필드로 기록합니다."
    return {
        "input_kind": input_kind,
        "time_origin": time_origin,
        "modified_at_origin_counts": dict(sorted(origin_counts.items())),
        "fs_time_candidate_count": with_fs,
        "timeline_uses": "fs_* only",
        "timezone": "UTC",
        "note": note,
    }


def scan_file_candidates(
    root: Path,
    *,
    categories: Sequence[str],
    name_contains: Sequence[str],
    path_contains: Sequence[str],
    extensions: Sequence[str],
    modified_after: dt.datetime | None,
    modified_before: dt.datetime | None,
    limit: int,
    time_origin: str = TIME_ORIGIN_ACQUISITION_COPY,
    exclusions: dict[str, object] | None = None,
    inventory: list[dict[str, object]] | None = None,
    signature_sink: dict[str, SignatureScan] | None = None,
) -> tuple[list[FileCandidate], int]:
    """Walk ``root`` and return profile-matched candidates plus the scanned count.

    ``exclusions`` (optional, filled in place) receives the disclosure of
    every scanned file that did not become a candidate:
    ``{"total": n, "reasons": {reason: n}, "category_not_selected": {category: n}}``.
    ``inventory`` (optional list, filled in place) receives a lightweight
    record (path, size, times, all categories incl. ``other``, attributes,
    deletion state) for every scanned file that is not a candidate.
    ``signature_sink`` (optional dict, filled in place) receives the
    :class:`SignatureScan` :func:`scan_file_head` settled for every candidate and
    inventory row whose extension needs the category probe, so the signature pass
    does not read that head again.
    """
    candidates: list[FileCandidate] = []
    scanned_files = 0
    pending = [root]
    # E01 extraction roots carry sidecars (inode map, long-path/zero-byte/ADS
    # recoveries) written by the extraction gap stage; plain folders do not.
    extraction_stage = extraction_stage_for_root(root)
    inode_index = load_extraction_inode_index(root) if extraction_stage is not None else {}
    listing_times = load_listing_time_index(root) if extraction_stage is not None else {}
    on_disk_keys: set[str] | None = set() if extraction_stage is not None else None
    root_text = str(root)
    reason_counts: Counter[str] = Counter()
    not_selected_counts: Counter[str] = Counter()
    selected = set(categories)

    def filter_reason(candidate: FileCandidate) -> str | None:
        if normalized_path_mismatch(candidate.path, path_contains):
            return "path-filter"
        if normalized_name_mismatch(candidate.name, name_contains):
            return "name-filter"
        if extensions and candidate.extension not in extensions:
            return "extension-filter"
        # Date filters use the filesystem time when one is known; an
        # acquisition copy's host time is the copy time.
        epoch = iso_to_epoch(candidate.fs_modified_at) if candidate.fs_modified_at else candidate.modified_epoch
        modified_dt = _naive_local_datetime(epoch)
        if modified_after and modified_dt < modified_after:
            return "modified-filter"
        if modified_before and modified_dt > modified_before:
            return "modified-filter"
        return None

    def add_inventory(
        path: Path, entry_stat: os.stat_result, classification, reason: str, relative_key: str,
        scan: SignatureScan | None = None,
    ) -> None:
        if inventory is None:
            return
        record = build_file_candidate(
            path,
            entry_stat,
            list(classification[0]) or [OTHER_CATEGORY],
            root=root,
            time_origin=time_origin,
            classification=classification,
        )
        if record is None:
            return
        if inode_index:
            inode = inode_index.get(relative_key)
            listing = listing_times.get(inode) if inode is not None else None
            if listing:
                apply_listing_times(record, listing)
        if signature_sink is not None and scan is not None:
            signature_sink[record.path] = scan
        inventory.append(file_inventory_record(record, reason=reason))

    def classify_and_build(path: Path, entry_stat: os.stat_result, relative_key: str = "") -> FileCandidate | None:
        magic_id: str | None = None
        scan: SignatureScan | None = None
        extension = path.suffix.lower()
        probe_needed = extension in MAGIC_PROBE_EXTENSIONS or extension not in _KNOWN_CATEGORY_EXTENSIONS
        # WHY: the walk reads a head only where the category probe needs one. A known
        # extension keeps base's opens -- the signature pass reads it as before -- so an
        # inventory-off run never opens a file base left closed, and a duplicate hash
        # target is not opened once in the walk and once for its digests (review P2-2).
        if signature_sink is not None and probe_needed:
            magic_id, scan = scan_file_head(path, path.name, extension)
        classification = classify_file_categories(
            path,
            root=root,
            magic_probe=(
                (lambda _path, _extension: magic_id) if signature_sink is not None and probe_needed else None
            ),
        )
        candidate = build_file_candidate(
            path,
            entry_stat,
            categories,
            root=root,
            time_origin=time_origin,
            classification=classification,
        )
        if candidate is None:
            reason_counts[EXCLUSION_CATEGORY_NOT_SELECTED] += 1
            for category in classification[0]:
                if category not in selected:
                    not_selected_counts[category] += 1
            add_inventory(path, entry_stat, classification, EXCLUSION_CATEGORY_NOT_SELECTED, relative_key, scan)
        else:
            candidate_classification[candidate.path] = classification
            if signature_sink is not None and scan is not None:
                signature_sink[candidate.path] = scan
        return candidate

    candidate_classification: dict[str, object] = {}
    limit_reached = False
    limit_text_file_count = 0

    def count_limit_exclusion(path: Path, size: int, build: Callable[[], FileCandidate | None]) -> None:
        nonlocal limit_text_file_count
        reason_counts["limit"] += 1
        if fuzzy_text_size_and_extension_match(path.suffix.lower(), size):
            candidate = build()
            if candidate is not None and filter_reason(candidate) is None:
                limit_text_file_count += 1

    while pending:
        current = pending.pop()
        try:
            with collection_index.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if is_tool_output_dir(Path(entry.path)):
                                reason_counts[EXCLUSION_TOOL_OUTPUT_DIR] += 1
                                continue
                            pending.append(Path(entry.path))
                            continue
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        entry_stat = entry.stat(follow_symlinks=False)
                    except (FileNotFoundError, PermissionError, OSError):
                        reason_counts["stat-error"] += 1
                        continue
                    scanned_files += 1
                    relative_key = ""
                    if on_disk_keys is not None:
                        relative_key = normalize_relative_key(entry.path[len(root_text) :])
                        on_disk_keys.add(relative_key)
                    if limit_reached:
                        path = Path(entry.path)
                        count_limit_exclusion(
                            path, entry_stat.st_size,
                            partial(build_file_candidate, path, entry_stat, categories, root=root, time_origin=time_origin),
                        )
                        continue
                    candidate = classify_and_build(Path(entry.path), entry_stat, relative_key)
                    if candidate is None:
                        continue
                    reason = filter_reason(candidate)
                    if reason is not None:
                        reason_counts[reason] += 1
                        classification = candidate_classification.pop(candidate.path, None)
                        if classification is not None:
                            scan = signature_sink.get(candidate.path) if signature_sink is not None else None
                            add_inventory(Path(entry.path), entry_stat, classification, reason, relative_key, scan)
                        continue
                    candidate_classification.pop(candidate.path, None)
                    if inode_index:
                        inode = inode_index.get(relative_key)
                        if inode is not None:
                            candidate.recovery["mft_ref"] = inode
                            listing = listing_times.get(inode)
                            if listing:
                                apply_listing_times(candidate, listing)
                    candidates.append(candidate)
                    if limit and len(candidates) >= limit:
                        limit_reached = True
        except (FileNotFoundError, NotADirectoryError, PermissionError):
            reason_counts["directory-unreadable"] += 1
            continue

    if extraction_stage is not None:
        on_disk_inodes = {inode_index[key] for key in on_disk_keys or () if key in inode_index}
        for sidecar in iter_extraction_sidecar_files(root):
            if sidecar.source_id == ZERO_BYTE_SOURCE_ID:
                # Prefer inode identity; fall back to case-insensitive relative path
                # because listing names are code-page decoded and may be lossy.
                if sidecar.inode is not None and sidecar.inode in on_disk_inodes:
                    continue
                if normalize_relative_key(sidecar.relative_path) in (on_disk_keys or ()):
                    continue
            if limit_reached:
                count_limit_exclusion(
                    Path(sidecar.relative_path), sidecar.size, partial(build_sidecar_file_candidate, root, sidecar, categories),
                )
                continue
            candidate = build_sidecar_file_candidate(root, sidecar, categories)
            reason = EXCLUSION_CATEGORY_NOT_SELECTED if candidate is None else filter_reason(candidate)
            if reason is not None:
                reason_counts[reason] += 1
                if inventory is None:
                    continue
                candidate = build_sidecar_file_candidate(root, sidecar, ALL_FILE_CATEGORIES)
            if candidate is None:
                continue
            if candidate.is_deleted is None and sidecar.inode is not None:
                listing = listing_times.get(sidecar.inode)
                if listing and isinstance(listing.get("deleted"), bool):
                    candidate.is_deleted = bool(listing["deleted"])
                    sync_deletion_state(candidate)
            if reason is not None and inventory is not None:
                inventory.append(file_inventory_record(candidate, reason=reason))
                if reason == EXCLUSION_CATEGORY_NOT_SELECTED:
                    not_selected_counts.update(candidate.categories)
                continue
            candidates.append(candidate)
            if limit and len(candidates) >= limit:
                limit_reached = True

    candidates.sort(key=lambda item: (-item.modified_epoch, item.path))
    if exclusions is not None:
        exclusions.clear()
        exclusions.update(
            {
                "total": sum(count for reason, count in reason_counts.items() if reason not in {"stat-error", "directory-unreadable", EXCLUSION_TOOL_OUTPUT_DIR}),
                "reasons": dict(sorted(reason_counts.items())),
                "category_not_selected": dict(sorted(not_selected_counts.items())),
                "selected_categories": list(categories),
                "limit_reached": limit_reached,
                "limit_text_file_count": limit_text_file_count,
            }
        )
    return candidates, scanned_files


INVENTORY_RECORD_KEYS: tuple[str, ...] = (
    "path",
    "name",
    "extension",
    "size",
    "relative_path",
    "categories",
    "time_origin",
    "modified_at_origin",
    "source_file_mtime",
    "source_file_ctime",
    "source_file_atime",
    "fs_modified_at",
    "fs_created_at",
    "fs_accessed_at",
    "fs_changed_at",
    "attributes",
    "attributes_origin",
    "is_deleted",
)


def file_inventory_record(candidate: FileCandidate, *, reason: str) -> dict[str, object]:
    """Lightweight inventory row for a scanned file that is not a candidate."""
    data = candidate.to_dict()
    record = {key: data.get(key) for key in INVENTORY_RECORD_KEYS}
    record["inventory_only"] = True
    record["inventory_reason"] = reason
    record["deletion_state"] = deletion_state_for(candidate.is_deleted)
    mft_ref = candidate.recovery.get("mft_ref") if isinstance(candidate.recovery, Mapping) else None
    if mft_ref is not None:
        record["mft_ref"] = mft_ref
    return record


def _naive_local_datetime(epoch: float) -> dt.datetime:
    # --modified-after/--modified-before bounds are the analyst's local wall
    # clock (parse_modified_bound); this comparison value is never written out.
    try:
        return dt.datetime.fromtimestamp(epoch)  # noqa: DTZ006
    except (OverflowError, OSError, ValueError):
        return dt.datetime.fromtimestamp(0)  # noqa: DTZ006


_SIDECAR_LIMITATIONS = {
    LONG_PATH_SOURCE_ID: (
        "tsk_recover could not create this file (Windows MAX_PATH); content was recovered by inode with "
        "icat into recovery.content_path. Path is the original NTFS path decoded from the fls listing."
    ),
    ZERO_BYTE_SOURCE_ID: (
        "Zero-byte $DATA file listed by fls -rpl; tsk_recover writes no file for it. Existence and "
        "timestamps come from the listing; the name is code-page decoded and '?' marks lost characters."
    ),
    ADS_SOURCE_ID: (
        "Alternate data stream recovered by inode-attribute id with icat into recovery.content_path "
        "(size cap 1 MB). Path is host path + ':' + stream name."
    ),
}


def build_sidecar_file_candidate(root: Path, sidecar: SidecarFile, categories: Sequence[str]) -> FileCandidate | None:
    """FileCandidate for a file recovered or listed outside the extraction tree."""
    relative = sidecar.relative_path.strip("/")
    if not relative:
        return None
    path = root.joinpath(*relative.split("/"))
    modified_epoch = max(0.0, iso_to_epoch(sidecar.modified_at))
    pseudo_stat = os.stat_result((stat_module.S_IFREG | 0o644, 0, 0, 1, 0, 0, sidecar.size, modified_epoch, modified_epoch, modified_epoch))
    candidate = build_file_candidate(path, pseudo_stat, categories, root=root, time_origin=TIME_ORIGIN_LISTING)
    if candidate is None:
        return None
    # Listing rows carry the filesystem's own MAC times (no host copy exists
    # for zero-byte rows; recovered content files have copy times only).
    candidate.source_file_mtime = candidate.source_file_atime = candidate.source_file_ctime = None
    apply_listing_times(candidate, dict(sidecar.timestamps))
    confidence = "medium" if sidecar.name_lossy or sidecar.source_id == ZERO_BYTE_SOURCE_ID else "high"
    extra: dict[str, object] = {
        "mft_ref": sidecar.inode,
        "content_path": sidecar.content_path,
        "original_relative_path": relative,
        "listing_timestamps": dict(sidecar.timestamps),
        "name_lossy": sidecar.name_lossy,
    }
    if sidecar.sha256:
        extra["sha256"] = sidecar.sha256
    if sidecar.stream_name:
        extra["stream_name"] = sidecar.stream_name
    candidate.recovery = build_recovery_record(
        CANDIDATE_KIND_EXISTING,
        confidence=confidence,
        deletion_state=deletion_state_for(candidate.is_deleted),
        source_id=sidecar.source_id,
        source_path=sidecar.content_path or str(path),
        source_record_id=sidecar.inode,
        limitation=_SIDECAR_LIMITATIONS.get(sidecar.source_id),
        extra=extra,
    )
    return candidate


def _parsed_feeds(
    paths: Sequence[str | Path], archived: Sequence[Mapping[str, object]] | None
) -> Iterator[tuple[Path, dict[str, object]]]:
    if archived is not None:
        # The archive folder is pinned once; each copy is opened relative to it.
        with contextlib.ExitStack() as pinned:
            folders: dict[Path, int | None] = {}
            for record in archived:
                source = Path(str(record["path"]))
                archive = Path(str(record["archived_copy"]))
                if archive.parent not in folders:
                    folders[archive.parent] = pinned.enter_context(approved_parent_fd(archive))
                folder_fd = folders[archive.parent]
                # Parse the same private bytes that were hashed: hash the pinned copy, then
                # rewind that descriptor for the parser (no second copy in memory or TMPDIR).
                expected = approve_path(archive, dir_fd=folder_fd)
                with open_in_directory(archive, folder_fd, expected) as stream:
                    digest = hashlib.sha256()
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        digest.update(chunk)
                    if digest.hexdigest() != record["sha256"]:
                        raise FileScanError(f"archived known-good feed digest changed: {source}")
                    stream.seek(0)
                    parsed = _parse_known_good_stream(source, stream)
                yield source, parsed
        return
    for path in expand_known_good_hash_feed_paths(paths):
        if not path.exists():
            raise FileScanError(f"known-good hash feed not found: {path}")
        if not path.is_file():
            raise FileScanError(f"known-good hash feed is not a file: {path}")
        yield path, parse_known_good_hash_feed(path)


def load_known_good_hash_feeds(
    paths: Sequence[str | Path], *, archived: Sequence[Mapping[str, object]] | None = None
) -> dict[str, object]:
    """Load analyst-provided known-good hash feeds without requiring a full NSRL install."""

    index: dict[str, set[str]] = {algorithm: set() for algorithm in KNOWN_GOOD_HASH_ALGORITHMS}
    source_index: dict[str, dict[str, dict[str, object]]] = {algorithm: {} for algorithm in KNOWN_GOOD_HASH_ALGORITHMS}
    feed_paths: list[Path] = []
    feed_summaries: list[dict[str, object]] = []
    duplicate_count = 0
    rejected_token_count = 0
    malicious_tokens: set[str] = set()

    for feed_path, parsed_feed in _parsed_feeds(paths, archived):
        feed_paths.append(feed_path)
        before_count = sum(len(values) for values in index.values())
        raw_records = parsed_feed["records"]
        accepted_for_feed = 0
        rejected_for_feed = 0
        duplicates_for_feed = 0
        for record in raw_records:
            if not isinstance(record, Mapping):
                rejected_for_feed += 1
                continue
            normalized = normalize_known_good_hash(str(record.get("token") or ""))
            if normalized is None:
                rejected_for_feed += 1
                continue
            algorithm, value = normalized
            if value in index[algorithm]:
                duplicates_for_feed += 1
                continue
            index[algorithm].add(value)
            source = record.get("source")
            if isinstance(source, Mapping):
                source_index[algorithm][value] = dict(source)
            accepted_for_feed += 1
        after_count = sum(len(values) for values in index.values())
        duplicate_count += duplicates_for_feed
        rejected_token_count += rejected_for_feed
        feed_summary = {
            "path": str(feed_path),
            "format": parsed_feed["format"],
            "header_fields": parsed_feed["header_fields"],
            "hash_column_fields": parsed_feed["hash_column_fields"],
            "row_count": parsed_feed["row_count"],
            "nsrl_rds_header_detected": parsed_feed["nsrl_rds_header_detected"],
            "accepted_hash_count": accepted_for_feed,
            "duplicate_hash_count": duplicates_for_feed,
            "rejected_token_count": rejected_for_feed,
            "cumulative_hash_count_before": before_count,
            "cumulative_hash_count_after": after_count,
        }
        for extra_key in (
            "archive_member_count",
            "parsed_archive_member_count",
            "skipped_archive_member_count",
            "archive_members",
            "skipped_archive_members",
        ):
            if extra_key in parsed_feed:
                feed_summary[extra_key] = parsed_feed[extra_key]
        if parsed_feed.get("malicious_tokens"):
            malicious_tokens.update(str(token) for token in parsed_feed["malicious_tokens"])
            feed_summary["malicious_hash_count"] = len(parsed_feed["malicious_tokens"])
        feed_summaries.append(feed_summary)
    for token in malicious_tokens:
        algorithm, value = normalize_known_good_hash(token) or ("", "")
        if value in index.get(algorithm, ()):
            index[algorithm].remove(value)
            source_index[algorithm].pop(value, None)

    return {
        "hashes": index,
        "hash_sources": source_index,
        "feed_paths": feed_paths,
        "feed_summaries": feed_summaries,
        "duplicate_count": duplicate_count,
        "rejected_token_count": rejected_token_count,
    }


def expand_known_good_hash_feed_paths(paths: Sequence[str | Path]) -> list[Path]:
    expanded: list[Path] = []
    for raw_path in paths:
        feed_path = Path(raw_path).expanduser().resolve()
        if feed_path.is_dir():
            for child in sorted(feed_path.rglob("*")):
                if child.is_file() and child.suffix.lower() in KNOWN_GOOD_FEED_FILE_SUFFIXES:
                    expanded.append(child)
        else:
            expanded.append(feed_path)
    return expanded


def build_known_good_index_payload(paths: Sequence[str | Path]) -> dict[str, object]:
    known_good_index = load_known_good_hash_feeds(paths)
    records: list[dict[str, object]] = []
    raw_hashes = known_good_index.get("hashes", {})
    raw_sources = known_good_index.get("hash_sources", {})
    hashes = raw_hashes if isinstance(raw_hashes, Mapping) else {}
    sources = raw_sources if isinstance(raw_sources, Mapping) else {}
    hash_counts: dict[str, int] = {}
    for algorithm in KNOWN_GOOD_HASH_ALGORITHMS:
        values = sorted(str(value) for value in hashes.get(algorithm, set()))
        hash_counts[algorithm] = len(values)
        source_for_algorithm = sources.get(algorithm, {}) if isinstance(sources.get(algorithm, {}), Mapping) else {}
        for value in values:
            source_detail = source_for_algorithm.get(value, {}) if isinstance(source_for_algorithm, Mapping) else {}
            record: dict[str, object] = {
                "algorithm": algorithm,
                "token": value,
                "hash": value,
            }
            if isinstance(source_detail, Mapping) and source_detail:
                record["source_detail"] = dict(source_detail)
            records.append(record)
    summary = {
        "feed_count": len(known_good_index.get("feed_paths", [])),
        "record_count": len(records),
        "known_good_hash_counts_by_algorithm": hash_counts,
        "duplicate_feed_hash_count": int(known_good_index.get("duplicate_count", 0)),
        "rejected_feed_token_count": int(known_good_index.get("rejected_token_count", 0)),
        "nsrl_rds_feed_count": sum(
            1
            for item in known_good_index.get("feed_summaries", [])
            if isinstance(item, Mapping)
            and (item.get("format") == "nsrl-rds-csv" or (item.get("format") == "zip" and item.get("nsrl_rds_header_detected")))
        ),
        "nsrl_rds_row_count": sum(
            int(item.get("row_count") or 0)
            for item in known_good_index.get("feed_summaries", [])
            if isinstance(item, Mapping)
            and (item.get("format") == "nsrl-rds-csv" or (item.get("format") == "zip" and item.get("nsrl_rds_header_detected")))
        ),
        "zip_feed_count": sum(
            1 for item in known_good_index.get("feed_summaries", []) if isinstance(item, Mapping) and item.get("format") == "zip"
        ),
        "zip_parsed_member_count": sum(
            int(item.get("parsed_archive_member_count") or 0)
            for item in known_good_index.get("feed_summaries", [])
            if isinstance(item, Mapping) and item.get("format") == "zip"
        ),
        "zip_skipped_member_count": sum(
            int(item.get("skipped_archive_member_count") or 0)
            for item in known_good_index.get("feed_summaries", [])
            if isinstance(item, Mapping) and item.get("format") == "zip"
        ),
    }
    core = {
        "command": "known-good-index",
        "profile_version": "known-good-index-v1",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "summary": summary,
        "feed_paths": [str(path) for path in known_good_index.get("feed_paths", [])],
        "feed_summaries": known_good_index.get("feed_summaries", []),
        "records": records,
        "usage": {
            "files": "rapidtriage files <case-root> --known-good-hash-feed <known-good-index.json>",
            "run": "rapidtriage run <case-root> --known-good-hash-feed <known-good-index.json>",
            "search": "rapidtriage search <run-output> -k <keyword> --hide-known-good",
        },
        "limitations": [
            "This is a local normalized index builder; it does not download or update the full NSRL database.",
            "Use organization-approved NSRL/RDS source files and preserve this index with the case validation bundle.",
            "Large public NSRL releases should be benchmarked on release hardware before claiming commercial-scale performance.",
        ],
    }
    return {**core, "manifest_hash": hashlib.sha256(json.dumps(core, sort_keys=True).encode("utf-8")).hexdigest()}


def parse_known_good_hash_feed(path: Path) -> dict[str, object]:
    with path.open("rb") as stream:
        return _parse_known_good_stream(path, stream)


def _feed_text(data: bytes) -> str:
    # WHY: PowerShell's ">" and Export-Csv -Encoding Unicode write UTF-16 with a byte order mark; read as UTF-8 no hash in it is found.
    return data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", errors="replace")


def _parse_known_good_stream(path: Path, stream: BinaryIO) -> dict[str, object]:
    """Parse the open feed while retaining its supplied name and source metadata."""
    suffix = path.suffix.lower()
    if suffix == ".zip":
        return parse_known_good_zip_feed(path, stream)
    if suffix == ".json":
        data = json.loads(_feed_text(stream.read()))
        records: list[dict[str, object]] = []
        if isinstance(data, Mapping) and data.get("profile_version") == "known-good-index-v1" and isinstance(data.get("records"), list):
            for item in data.get("records", []):
                if not isinstance(item, Mapping):
                    continue
                token = str(item.get("token") or item.get("hash") or item.get("value") or "")
                source_detail = item.get("source_detail")
                source = dict(source_detail) if isinstance(source_detail, Mapping) else known_good_feed_source(path, feed_format="json-index")
                records.append({"token": token, "source": source})
        else:
            collect_hash_records_from_json(
                data,
                records,
                source=known_good_feed_source(path, feed_format="json"),
            )
        return {
            "records": records,
            "format": "json-index" if isinstance(data, Mapping) and data.get("profile_version") == "known-good-index-v1" else "json",
            "header_fields": [],
            "hash_column_fields": [],
            "row_count": len(records) if isinstance(data, Mapping) and data.get("profile_version") == "known-good-index-v1" else 0,
            "nsrl_rds_header_detected": False,
        }
    text = _feed_text(stream.read())
    if suffix == ".csv":
        return parse_known_good_csv_text(path, text)
    header = next(csv.reader(text.splitlines()), [])
    if is_nsrl_rds_csv_headers(header):
        return parse_known_good_csv_text(path, text)
    records = [
        {"token": token, "source": known_good_feed_source(path, feed_format="text")}
        for token in HASH_TOKEN_RE.findall(text)
    ]
    return {
        "records": records,
        "format": "text",
        "header_fields": [],
        "hash_column_fields": [],
        "row_count": 0,
        "nsrl_rds_header_detected": False,
    }


def parse_known_good_zip_feed(path: Path, stream: BinaryIO | None = None) -> dict[str, object]:
    records: list[dict[str, object]] = []
    header_fields: list[str] = []
    hash_column_fields: list[str] = []
    row_count = 0
    nsrl_detected = False
    archive_members: list[dict[str, object]] = []
    skipped_members: list[dict[str, object]] = []
    total_uncompressed = 0
    parsed_count = 0
    malicious_tokens: list[str] = []

    try:
        with zipfile.ZipFile(stream if stream is not None else path) as archive:
            for index, info in enumerate(archive.infolist()):
                if index >= KNOWN_GOOD_ZIP_MAX_MEMBERS:
                    skipped_members.append(
                        {
                            "member": info.filename,
                            "reason": "member-count-limit",
                            "max_members": KNOWN_GOOD_ZIP_MAX_MEMBERS,
                        }
                    )
                    continue
                if info.is_dir():
                    continue
                member_name = info.filename
                member_path = PurePosixPath(member_name)
                suffix = member_path.suffix.lower()
                if suffix not in KNOWN_GOOD_FEED_TEXT_SUFFIXES:
                    skipped_members.append({"member": member_name, "reason": "unsupported-member-suffix"})
                    continue
                if member_path.is_absolute() or ".." in member_path.parts or "\\" in member_name:
                    skipped_members.append({"member": member_name, "reason": "unsafe-member-path"})
                    continue
                if info.file_size > KNOWN_GOOD_ZIP_MAX_MEMBER_BYTES:
                    skipped_members.append(
                        {
                            "member": member_name,
                            "reason": "member-size-limit",
                            "size": info.file_size,
                            "max_member_bytes": KNOWN_GOOD_ZIP_MAX_MEMBER_BYTES,
                        }
                    )
                    continue
                if total_uncompressed + info.file_size > KNOWN_GOOD_ZIP_MAX_TOTAL_BYTES:
                    skipped_members.append(
                        {
                            "member": member_name,
                            "reason": "archive-total-size-limit",
                            "size": info.file_size,
                            "max_total_bytes": KNOWN_GOOD_ZIP_MAX_TOTAL_BYTES,
                        }
                    )
                    continue
                compression_ratio = info.file_size / max(info.compress_size, 1)
                if compression_ratio > KNOWN_GOOD_ZIP_MAX_COMPRESSION_RATIO:
                    skipped_members.append(
                        {
                            "member": member_name,
                            "reason": "compression-ratio-limit",
                            "compression_ratio": round(compression_ratio, 2),
                            "max_compression_ratio": KNOWN_GOOD_ZIP_MAX_COMPRESSION_RATIO,
                        }
                    )
                    continue
                try:
                    text = _feed_text(archive.read(info))
                    parsed = parse_known_good_member_text(path, member_name, suffix, text)
                except (OSError, ValueError, RuntimeError, EOFError, zlib.error, lzma.LZMAError, zipfile.BadZipFile) as exc:
                    # WHY: an encrypted, damaged or non-JSON ZIP member has no hashes to compare; it is listed, not counted as read.
                    skipped_members.append({"member": member_name, "reason": "unreadable-member", "error": type(exc).__name__})
                    continue
                total_uncompressed += info.file_size
                records.extend(parsed["records"])
                malicious_tokens.extend(parsed.get("malicious_tokens", []))
                row_count += int(parsed.get("row_count") or 0)
                nsrl_detected = nsrl_detected or bool(parsed.get("nsrl_rds_header_detected"))
                for field in parsed.get("header_fields", []):
                    if str(field) not in header_fields:
                        header_fields.append(str(field))
                for field in parsed.get("hash_column_fields", []):
                    if str(field) not in hash_column_fields:
                        hash_column_fields.append(str(field))
                parsed_count += 1
                archive_members.append(
                    {
                        "member": member_name,
                        "format": parsed["format"],
                        "size": info.file_size,
                        "row_count": parsed.get("row_count", 0),
                        "record_count": len(parsed["records"]),
                        "nsrl_rds_header_detected": parsed.get("nsrl_rds_header_detected", False),
                    }
                )
    except zipfile.BadZipFile as exc:
        raise FileScanError(f"known-good ZIP feed is not readable: {path}: {exc}") from exc

    return {
        "records": records,
        "format": "zip",
        "header_fields": header_fields,
        "hash_column_fields": hash_column_fields,
        "row_count": row_count,
        "nsrl_rds_header_detected": nsrl_detected,
        "archive_member_count": len(archive_members) + len(skipped_members),
        "parsed_archive_member_count": parsed_count,
        "skipped_archive_member_count": len(skipped_members),
        "archive_members": archive_members[:20],
        "skipped_archive_members": skipped_members[:20],
        "malicious_tokens": malicious_tokens,
    }


def parse_known_good_member_text(path: Path, archive_member: str, suffix: str, text: str) -> dict[str, object]:
    if suffix == ".json":
        data = json.loads(text)
        records: list[dict[str, object]] = []
        collect_hash_records_from_json(
            data,
            records,
            source=known_good_feed_source(path, feed_format="json", archive_member=archive_member),
        )
        return {
            "records": records,
            "format": "json",
            "header_fields": [],
            "hash_column_fields": [],
            "row_count": 0,
            "nsrl_rds_header_detected": False,
        }
    header = next(csv.reader(text.splitlines()), [])
    if suffix == ".csv" or is_nsrl_rds_csv_headers(header):
        return parse_known_good_csv_text(path, text, archive_member=archive_member)
    records = [
        {"token": token, "source": known_good_feed_source(path, feed_format="text", archive_member=archive_member)}
        for token in HASH_TOKEN_RE.findall(text)
    ]
    return {
        "records": records,
        "format": "text",
        "header_fields": [],
        "hash_column_fields": [],
        "row_count": 0,
        "nsrl_rds_header_detected": False,
    }


def parse_known_good_csv_text(path: Path, text: str, *, archive_member: str | None = None) -> dict[str, object]:
    records = []
    reader = csv.DictReader(text.splitlines())
    header_fields = [str(field or "") for field in (reader.fieldnames or [])]
    hash_column_fields: list[str] = []
    row_count = 0
    feed_format = "nsrl-rds-csv" if is_nsrl_rds_csv_headers(header_fields) else "csv"
    malicious: list[str] = []
    special_field = next((field for field in reader.fieldnames or [] if normalize_known_good_csv_header(field) == "specialcode"), None)
    for row_number, row in enumerate(reader, start=2):
        row_count += 1
        for key, value in row.items():
            algorithm_hint = known_good_csv_hash_algorithm(key)
            if algorithm_hint is None:
                continue
            field_name = str(key or "")
            if field_name and field_name not in hash_column_fields:
                hash_column_fields.append(field_name)
            tokens = HASH_TOKEN_RE.findall(value or "")
            if special_field and str(row.get(special_field) or "").strip().upper() == "M":
                # WHY: the NSRL RDS format marks a known malicious file with SpecialCode "M"; its hash must never hide evidence.
                malicious.extend(tokens)
                continue
            for token in tokens:
                records.append(
                    {
                        "token": token,
                        "source": known_good_feed_source(
                            path,
                            feed_format=feed_format,
                            row=row,
                            row_number=row_number,
                            hash_column=field_name,
                            archive_member=archive_member,
                        ),
                    }
                )
    if not records and not malicious:
        for token in HASH_TOKEN_RE.findall(text):
            records.append(
                {
                    "token": token,
                    "source": known_good_feed_source(path, feed_format="csv", archive_member=archive_member),
                }
            )
    return {
        "records": records,
        "format": feed_format,
        "header_fields": header_fields,
        "hash_column_fields": hash_column_fields,
        "row_count": row_count,
        "nsrl_rds_header_detected": feed_format == "nsrl-rds-csv",
        "malicious_tokens": malicious,
    }


def collect_hash_records_from_json(value: object, records: list[dict[str, object]], *, source: Mapping[str, object]) -> None:
    if isinstance(value, str):
        for token in HASH_TOKEN_RE.findall(value):
            records.append({"token": token, "source": dict(source)})
        return
    if isinstance(value, Mapping):
        for item in value.values():
            collect_hash_records_from_json(item, records, source=source)
        return
    if isinstance(value, list):
        for item in value:
            collect_hash_records_from_json(item, records, source=source)


def normalize_known_good_csv_header(value: object) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


def known_good_csv_hash_algorithm(header: object) -> str | None:
    normalized = normalize_known_good_csv_header(header)
    if normalized in KNOWN_GOOD_CSV_HASH_FIELDS:
        return KNOWN_GOOD_CSV_HASH_FIELDS[normalized]
    return None


def is_nsrl_rds_csv_headers(header_fields: Sequence[object]) -> bool:
    normalized = {normalize_known_good_csv_header(field) for field in header_fields}
    return {"sha1", "md5", "filename", "productcode"}.issubset(normalized) or len(normalized & NSRL_RDS_HEADER_FIELDS) >= 6


def known_good_feed_source(
    path: Path,
    *,
    feed_format: str,
    row: Mapping[str, str] | None = None,
    row_number: int | None = None,
    hash_column: str | None = None,
    archive_member: str | None = None,
) -> dict[str, object]:
    source: dict[str, object] = {
        "source": "analyst-known-good-feed",
        "feed_name": path.name,
        "feed_path": str(path),
        "feed_format": feed_format,
    }
    if archive_member:
        source["archive_member"] = archive_member
        source["feed_container_format"] = "zip"
    if row_number is not None:
        source["row_number"] = row_number
    if hash_column:
        source["hash_column"] = hash_column
    if row and feed_format == "nsrl-rds-csv":
        nsrl_fields = {
            "nsrl_file_name": csv_row_value(row, "FileName"),
            "nsrl_file_size": csv_row_value(row, "FileSize"),
            "nsrl_product_code": csv_row_value(row, "ProductCode"),
            "nsrl_os_code": csv_row_value(row, "OpSystemCode"),
            "nsrl_special_code": csv_row_value(row, "SpecialCode"),
        }
        for key, value in nsrl_fields.items():
            if value:
                source[key] = bounded_source_value(value)
    return source


def csv_row_value(row: Mapping[str, str], wanted_header: str) -> str:
    wanted = normalize_known_good_csv_header(wanted_header)
    for key, value in row.items():
        if normalize_known_good_csv_header(key) == wanted:
            return value or ""
    return ""


def bounded_source_value(value: object) -> str:
    text = str(value or "").strip()
    if len(text) <= KNOWN_GOOD_SOURCE_FIELD_LIMIT:
        return text
    return text[:KNOWN_GOOD_SOURCE_FIELD_LIMIT] + "...[truncated]"


def normalize_known_good_hash(value: str) -> tuple[str, str] | None:
    token = value.strip().lower()
    if len(token) == 32 and all(char in "0123456789abcdef" for char in token):
        return "md5", token
    if len(token) == 40 and all(char in "0123456789abcdef" for char in token):
        return "sha1", token
    if len(token) == 64 and all(char in "0123456789abcdef" for char in token):
        return "sha256", token
    return None


def apply_known_good_hash_profile(
    candidates: Sequence[FileCandidate],
    *,
    known_good_index: Mapping[str, object],
    hide_known_good: bool,
    max_hash_bytes: int,
) -> dict[str, object]:
    if max_hash_bytes < 0:
        raise FileScanError("known-good max hash bytes must be >= 0")

    raw_hash_index = known_good_index.get("hashes", {})
    if not isinstance(raw_hash_index, Mapping):
        raw_hash_index = {}
    raw_source_index = known_good_index.get("hash_sources", {})
    if not isinstance(raw_source_index, Mapping):
        raw_source_index = {}
    known_good_hashes = {algorithm: set(raw_hash_index.get(algorithm, set())) for algorithm in KNOWN_GOOD_HASH_ALGORITHMS}
    known_good_sources = {
        algorithm: dict(raw_source_index.get(algorithm, {})) if isinstance(raw_source_index.get(algorithm, {}), Mapping) else {}
        for algorithm in KNOWN_GOOD_HASH_ALGORITHMS
    }
    configured = any(known_good_hashes.values())
    visible_candidates: list[FileCandidate] = []
    candidate_payloads: list[dict[str, object]] = []
    suppressed_candidates: list[dict[str, object]] = []
    match_count = 0
    skipped_large_count = 0
    hashed_candidate_count = 0

    for candidate in candidates:
        candidate_payload = candidate.to_dict()
        known_good_match: dict[str, object] | None = None
        if configured:
            if int(candidate.size) > max_hash_bytes:
                skipped_large_count += 1
                candidate_payload["known_good_status"] = "not-checked-size-limit"
            else:
                try:
                    hashes = compute_hashes_cached(Path(candidate.path))
                except OSError as exc:
                    candidate_payload["known_good_status"] = "hash-error"
                    candidate_payload["known_good_error"] = exc.__class__.__name__
                else:
                    hashed_candidate_count += 1
                    known_good_match = first_known_good_hash_match(
                        hashes,
                        known_good_hashes,
                        known_good_sources=known_good_sources,
                    )
                    if known_good_match:
                        match_count += 1
                        candidate_payload["known_good_status"] = "known-good-feed-match"
                        candidate_payload["known_good_match"] = known_good_match
                        candidate_payload["report_suppression_status"] = (
                            "suppressed-known-good" if hide_known_good else "candidate-known-good-reviewable"
                        )
                        candidate_payload["analyst_review_required"] = not hide_known_good
                    else:
                        candidate_payload["known_good_status"] = "not-known-good"
        else:
            candidate_payload["known_good_status"] = "not-configured"

        if known_good_match and hide_known_good:
            suppressed_candidates.append(
                {
                    "path": candidate.path,
                    "name": candidate.name,
                    "size": candidate.size,
                    "modified_at": candidate.modified_at,
                    "known_good_match": known_good_match,
                    "suppression_reason": "analyst-enabled-known-good-feed-match",
                    "source_viewer_locator": {
                        "source": "files",
                        "path": candidate.path,
                        "viewer": "file-metadata",
                    },
                }
            )
            continue
        visible_candidates.append(candidate)
        candidate_payloads.append(candidate_payload)

    suppressed_candidates_truncated = len(suppressed_candidates) > 200
    suppressed_head = suppressed_candidates[:200]
    feed_summaries = list(known_good_index.get("feed_summaries", []))
    feed_format_counts: dict[str, int] = {}
    nsrl_rds_feed_count = 0
    nsrl_rds_row_count = 0
    for summary in feed_summaries:
        if not isinstance(summary, Mapping):
            continue
        feed_format = str(summary.get("format") or "unknown")
        feed_format_counts[feed_format] = feed_format_counts.get(feed_format, 0) + 1
        if feed_format == "nsrl-rds-csv":
            nsrl_rds_feed_count += 1
            nsrl_rds_row_count += int(summary.get("row_count") or 0)
    profile_core = {
        "profile": "known-good-hash-suppression-v1",
        "profile_version": "known-good-hash-suppression-v1",
        "capability_id": "denisting-nsrl-whitelist",
        "commercial_gap_ids": [DENISTING_GAP_ID],
        "configured": configured,
        "hide_known_good": hide_known_good,
        "max_hash_bytes": max_hash_bytes,
        "candidate_count": len(candidates),
        "visible_candidate_count": len(visible_candidates),
        "hashed_candidate_count": hashed_candidate_count,
        "known_good_hash_count": sum(len(values) for values in known_good_hashes.values()),
        "known_good_hash_counts_by_algorithm": {
            algorithm: len(known_good_hashes[algorithm]) for algorithm in KNOWN_GOOD_HASH_ALGORITHMS
        },
        "feed_count": len(known_good_index.get("feed_paths", [])),
        "feed_format_counts": feed_format_counts,
        "nsrl_rds_feed_count": nsrl_rds_feed_count,
        "nsrl_rds_row_count": nsrl_rds_row_count,
        "feed_summaries": feed_summaries,
        "duplicate_feed_hash_count": int(known_good_index.get("duplicate_count", 0)),
        "rejected_feed_token_count": int(known_good_index.get("rejected_token_count", 0)),
        "match_count": match_count,
        "suppressed_count": len(suppressed_candidates) if hide_known_good else 0,
        "skipped_large_count": skipped_large_count,
        "suppressed_candidates_truncated": suppressed_candidates_truncated,
        "policy": {
            "default_behavior": "mark-known-good-without-hiding",
            "hide_behavior": "hide only when --hide-known-good is explicitly provided",
            "scope": "analyst-supplied TXT/CSV/JSON MD5/SHA1/SHA256 feeds plus NSRL RDS CSV hash columns",
            "legal_review_note": "Known-good suppression reduces triage noise but does not prove irrelevance by itself.",
        },
        "limitations": [
            "Bundled NSRL database download/update workflow is not implemented; analysts must supply a trusted local feed.",
            "Files larger than max_hash_bytes are skipped to avoid surprise long-running scans.",
            "Hash-based known-good checks cannot identify modified-but-benign files without a trusted feed match.",
        ],
        "source_viewer_contract": {
            "candidate_field": "known_good_match",
            "suppressed_list": "known_good_suppressed_candidates",
            "review_action": "toggle --hide-known-good off when the analyst needs to inspect suppressed rows",
            "source_traceability": "known_good_match.source_detail records feed, row, hash column, and NSRL metadata when available",
        },
        "commercial_claim_allowed": False,
    }
    profile_hash = hashlib.sha256(json.dumps(profile_core, sort_keys=True).encode("utf-8")).hexdigest()
    return {
        "visible_candidates": visible_candidates,
        "candidate_payloads": candidate_payloads,
        "suppressed_candidates": suppressed_head,
        "profile": {**profile_core, "profile_hash": profile_hash},
    }


def first_known_good_hash_match(
    hashes: Mapping[str, str],
    known_good_hashes: Mapping[str, set[str]],
    *,
    known_good_sources: Mapping[str, Mapping[str, Mapping[str, object]]] | None = None,
) -> dict[str, object] | None:
    source_index = known_good_sources or {}
    for algorithm in KNOWN_GOOD_HASH_ALGORITHMS:
        value = hashes.get(algorithm, "").lower()
        if value and value in known_good_hashes.get(algorithm, set()):
            source_detail = source_index.get(algorithm, {}).get(value, {})
            match: dict[str, object] = {
                "algorithm": algorithm,
                "value": value,
                "source": "analyst-known-good-feed",
                "classification": "known-good",
                "confidence": "hash-exact",
            }
            if source_detail:
                match["source_detail"] = dict(source_detail)
                match["feed_name"] = str(source_detail.get("feed_name") or "")
                match["feed_format"] = str(source_detail.get("feed_format") or "")
            return match
    return None


class SignatureScan(NamedTuple):
    """One file's signature check: its payload dict plus what the profile tallies."""

    signature: dict[str, object]
    checked: bool = False
    skipped: str = ""
    empty: bool = False
    read_error: bool = False
    mismatch_direction: str = ""
    unrecognized: bool = False


def signature_scan_from_head(name: str, extension: str, header: bytes, *, read_error: str = "") -> SignatureScan:
    """The signature outcome for one file from header bytes already read.

    Same rules, same skip list and same branch order as the check inside
    :func:`apply_file_signature_profile`, so a scan taken while the file inventory
    reads its head is the scan that pass would have made for the same bytes.
    ``read_error`` names the error class when the header could not be read at all.
    """
    rules = _shared_signature_rules_full()
    expected = sorted(rules["expected"].get(extension, set()))
    signature: dict[str, object] = {
        "status": "not-applicable",
        "detected": None,
        "expected": expected,
        "mismatch": False,
        "risk_flags": [],
    }
    skipped = _signature_skip_reason(name, extension)
    if skipped:
        return SignatureScan(signature, skipped=skipped)
    if not expected and rules["sniff"] is None:
        return SignatureScan(signature)
    if read_error:
        return SignatureScan({**signature, "status": "read-error", "error": read_error}, read_error=True)
    if not header:
        return SignatureScan(signature, empty=True)
    detected, basis = _sniff_signature_with_basis(header, rules["sniff"])
    direction = ""
    checked = False
    if expected:
        checked = True
        if detected not in expected:
            direction = "magic-not-expected-for-extension" if basis == "magic" else "extension-expected-signature-missing"
    elif basis == "magic" and detected in rules["strict"]:
        checked = True
        if extension not in rules["tolerated"].get(detected, frozenset()):
            direction = "magic-not-expected-for-extension"
    else:
        return SignatureScan(signature)
    if not direction:
        return SignatureScan({**signature, "status": "signature-matches-extension", "detected": detected}, checked=checked)
    risk_flags = ["extension-signature-mismatch", f"signature-mismatch:{direction}"]
    return SignatureScan(
        {
            **signature,
            "status": "extension-signature-mismatch",
            "detected": detected,
            "mismatch": True,
            "mismatch_direction": direction,
            "risk_flags": risk_flags,
        },
        checked=checked,
        mismatch_direction=direction,
        unrecognized=direction == "extension-expected-signature-missing",
    )


def signature_head_bytes(name: str, extension: str) -> int:
    """Header bytes the signature scan reads for this file (0 when it reads none).

    Mirrors the passes above: a skip reason reads nothing, an extension with no
    expected signature reads nothing when no sniffer is installed, and otherwise the
    sniffer's window (``SHARED_SIGNATURE_SCAN_BYTES``) is read.
    """
    if _signature_skip_reason(name, extension):
        return 0
    rules = _shared_signature_rules_full()
    if not rules["expected"].get(extension) and rules["sniff"] is None:
        return 0
    return SHARED_SIGNATURE_SCAN_BYTES if rules["sniff"] is not None else MAX_SIGNATURE_HEADER_BYTES


def scan_file_head(path: Path, name: str, extension: str) -> tuple[str | None, SignatureScan]:
    """Read one file head and settle both the category magic and the signature.

    The inventory needs a header for an ambiguous extension and the signature pass
    reads one for every file it does not skip; both are computed from one prefix
    read, so a file is opened once instead of twice. A 4 KiB head per corpus file
    would be 377 MB, so only the outcome is kept, never the bytes.
    """
    signature_bytes = signature_head_bytes(name, extension)
    magic_window = extension in MAGIC_PROBE_EXTENSIONS or extension not in _KNOWN_CATEGORY_EXTENSIONS
    read_bytes = signature_bytes or (CATEGORY_MAGIC_HEADER_BYTES if magic_window else 0)
    if read_bytes == 0:
        return None, signature_scan_from_head(name, extension, b"")
    opened = False
    try:
        # WHY: one open serves the category probe, its PE ``e_lfanew`` seek and the
        # signature head, so the seek never reopens the file for the same evidence bytes
        # (the review's P3-3: an ``e_lfanew`` past the read window must not add an open).
        with collection_index.open_content(path) as handle:
            opened = True
            header = handle.read(read_bytes)
            magic_id = None
            if magic_window and header:
                try:
                    magic_id = category_magic_from_head(header, extension, handle=handle)
                except OSError:
                    # WHY: the ``e_lfanew`` seek is the read step after the head bytes, so a
                    # media error there leaves those bytes valid; the signature outcome stays
                    # the one they give and only the magic is lost, exactly as base's probe
                    # lost its own magic on that seek (re-review P1-1 case B).
                    magic_id = None
    except OSError as exc:
        # WHY: base read the probe's 16 bytes and the signature head in separate opens, so a
        # media error in this merged read must not lose the probe's own magic (re-review P1-1
        # case A); after an open that did succeed the probe re-reads the bytes here exactly as
        # base's did, and the signature outcome is the read error base's signature open
        # produced, with the profile counters base kept. An open that failed outright needs no
        # probe re-read: base's probe would have failed the same way and returned its silent
        # ``None``, so one failed attempt stays base's count instead of two (review P2-2).
        magic_id = probe_category_magic(path, extension) if opened and magic_window else None
        if signature_bytes == 0:
            return magic_id, signature_scan_from_head(name, extension, b"")
        return magic_id, signature_scan_from_head(name, extension, b"", read_error=exc.__class__.__name__)
    return magic_id, signature_scan_from_head(name, extension, header if signature_bytes else b"")


def apply_file_signature_profile(
    candidates: Sequence[FileCandidate],
    candidate_payloads: Sequence[dict[str, object]],
    *,
    inventory: Sequence[dict[str, object]] = (),
    hash_targets: set[str] | None = None,
    hashes_out: dict[str, dict[str, str]] | None = None,
    hash_stats_out: dict[str, os.stat_result] | None = None,
    precomputed: Mapping[str, SignatureScan] | None = None,
) -> dict[str, object]:
    """Extension/header signature check shared with ``windows-filesystem``.

    Parser-quality r2: the rule set and the population match the
    ``file-signature-mismatch`` artifact (same sniffer, same skips, same
    mismatch directions: magic not expected for the extension, expected
    signature missing, strong magic behind an extension without a rule), and
    inventory rows (non-candidate files) are checked too, so both counts
    agree on the same scan root. ``population`` discloses what was checked.

    ``hash_targets`` names the paths a later :func:`build_duplicate_content_groups`
    hashes. A file this pass opens anyway is read once instead of twice, and its
    whole-file digests plus the stat of that same open are recorded in
    ``hashes_out``/``hash_stats_out``. A path this pass never opens (a signature
    skip, or an extension expected to have no signature) is left out of both, so
    the duplicate pass hashes it through the ordinary cached path: the counts,
    the cache events and the failure behaviour stay those of the base code.

    ``precomputed`` is what :func:`scan_file_head` already settled while the file
    inventory read the same head: those paths are not read again (only a hash
    target is, for its digests). The tallies below are the same for the same
    outcome, so the profile is the one the read-per-file code would have built.
    """
    checked_count = 0
    mismatch_candidates: list[dict[str, object]] = []
    unrecognized_known_extension_count = 0
    read_error_count = 0
    skip_counts: Counter[str] = Counter()
    direction_counts: Counter[str] = Counter()

    rules = _shared_signature_rules_full()
    expected_by_extension = rules["expected"]

    def tally(outcome: SignatureScan) -> dict[str, object]:
        nonlocal checked_count, unrecognized_known_extension_count, read_error_count
        if outcome.skipped:
            skip_counts[outcome.skipped] += 1
        if outcome.empty:
            skip_counts["empty"] += 1
        if outcome.checked:
            checked_count += 1
        if outcome.read_error:
            read_error_count += 1
        if outcome.unrecognized:
            unrecognized_known_extension_count += 1
        if outcome.mismatch_direction:
            direction_counts[outcome.mismatch_direction] += 1
        return outcome.signature

    def check(path_text: str, name: str, extension: str) -> dict[str, object] | None:
        if precomputed is not None and (hash_targets is None or path_text not in hash_targets):
            outcome = precomputed.get(path_text)
            if outcome is not None:
                return tally(outcome)
        expected = sorted(expected_by_extension.get(extension, set()))
        signature: dict[str, object] = {
            "status": "not-applicable",
            "detected": None,
            "expected": expected,
            "mismatch": False,
            "risk_flags": [],
        }
        skip = _signature_skip_reason(name, extension)
        if skip:
            return tally(SignatureScan(signature, skipped=skip))
        if not expected and rules["sniff"] is None:
            return tally(SignatureScan(signature))
        head_bytes = SHARED_SIGNATURE_SCAN_BYTES if rules["sniff"] is not None else MAX_SIGNATURE_HEADER_BYTES
        wants_hashes = hash_targets is not None and path_text in hash_targets
        try:
            if wants_hashes:
                header, file_hashes, read_stat = hash_cache.read_head_and_hashes(Path(path_text), head_bytes)
                if file_hashes is not None:
                    if hashes_out is not None:
                        hashes_out[path_text] = file_hashes
                    if hash_stats_out is not None:
                        hash_stats_out[path_text] = read_stat
            else:
                header = collection_index.read_current_head(Path(path_text), head_bytes)
        except OSError as exc:
            return tally(SignatureScan({**signature, "status": "read-error", "error": exc.__class__.__name__}, read_error=True))
        return tally(signature_scan_from_head(name, extension, header))

    def record_mismatch(path_text: str, name: str, extension: str, size: object, modified_at: object, signature: Mapping[str, object]) -> None:
        mismatch_candidates.append(
            {
                "path": path_text,
                "name": name,
                "extension": extension,
                "size": size,
                "modified_at": modified_at,
                "expected": signature.get("expected"),
                "detected": signature.get("detected"),
                "mismatch_direction": signature.get("mismatch_direction"),
                "risk_flags": signature.get("risk_flags"),
                "source_viewer_locator": {"source": "files", "path": path_text, "viewer": "file-header"},
                "forensic_review": {
                    "status": "needs-review",
                    "reason": "file extension does not match detected header signature",
                    "report_use_warning": "Confirm with a second parser or manual hex review before report-grade use.",
                },
            }
        )

    for candidate, payload in zip(candidates, candidate_payloads):
        signature = check(candidate.path, candidate.name, candidate.extension)
        payload["file_signature"] = signature
        if signature and signature.get("mismatch"):
            record_mismatch(candidate.path, candidate.name, candidate.extension, candidate.size, candidate.modified_at, signature)
    inventory_mismatches = 0
    for record in inventory:
        path_text = str(record.get("path") or "")
        name = str(record.get("name") or Path(path_text).name)
        extension = str(record.get("extension") or Path(path_text).suffix.lower())
        signature = check(path_text, name, extension)
        if signature and signature.get("status") not in ("not-applicable",):
            record["file_signature"] = signature
        if signature and signature.get("mismatch"):
            inventory_mismatches += 1
            record_mismatch(path_text, name, extension, record.get("size"), record.get("source_file_mtime") or record.get("fs_modified_at"), signature)

    mismatch_candidates_truncated = len(mismatch_candidates) > 200
    mismatch_head = mismatch_candidates[:200]
    profile_core = {
        "profile": "file-signature-mismatch-v1",
        "profile_version": "file-signature-mismatch-v2",
        "capability_id": "file-system-signature-mismatch",
        "commercial_gap_ids": [SIGNATURE_MISMATCH_GAP_ID],
        "checked_count": checked_count,
        "mismatch_count": len(mismatch_candidates),
        "mismatch_direction_counts": dict(sorted(direction_counts.items())),
        "unrecognized_known_extension_count": unrecognized_known_extension_count,
        "read_error_count": read_error_count,
        "mismatch_candidates_truncated": mismatch_candidates_truncated,
        "max_header_bytes": SHARED_SIGNATURE_SCAN_BYTES if rules["sniff"] is not None else MAX_SIGNATURE_HEADER_BYTES,
        "known_signature_count": len(SIGNATURE_RULES),
        "known_extensions": sorted(expected_by_extension),
        "signature_table": "rapidtriage.artifacts.windows.filesystem" if rules["sniff"] is not None else "core.files",
        "population": {
            "candidate_count": len(candidate_payloads),
            "inventory_count": len(inventory),
            "inventory_mismatch_count": inventory_mismatches,
            "skip_counts": dict(sorted(skip_counts.items())),
            "note": (
                "windows-filesystem 시그니처 아티팩트와 같은 규칙(sniff_content_kind·건너뛰기·불일치 방향)으로 "
                "후보와 inventory(비후보 파일)를 모두 검사합니다. 스캔 루트가 입력 루트와 다르면(프로필 scan_root) "
                "모집단이 달라 두 수치가 다를 수 있습니다."
                if inventory
                else "후보 파일만 검사했습니다(inventory 미기록): windows-filesystem 아티팩트는 입력 전체 파일을 검사하므로 수치가 더 클 수 있습니다."
            ),
        },
        "policy": {
            "scope": "bounded first-bytes magic signature check during file inventory",
            "default_behavior": "flag mismatch but keep the file visible",
            "legal_review_note": "Signature mismatch is an anti-forensic indicator, not standalone proof of malicious intent.",
        },
        "limitations": [
            "Container formats can share ZIP/OLE signatures, so deeper file-format validation still matters.",
            "Header-only checks do not validate full file integrity or embedded payloads.",
            "Known extension coverage is intentionally conservative to avoid noisy false positives.",
        ],
        "commercial_claim_allowed": False,
    }
    profile_hash = hashlib.sha256(json.dumps(profile_core, sort_keys=True).encode("utf-8")).hexdigest()
    return {
        "profile": {**profile_core, "profile_hash": profile_hash},
        "mismatch_candidates": mismatch_head,
    }


def _signature_skip_reason(name: str, extension: str) -> str:
    """Files the ``windows-filesystem`` signature scan skips (same population)."""
    if name.startswith(("$I", "$R")):
        return "recycle-bin-index-or-data"
    if not extension:
        return "extensionless"
    if name.startswith("~$"):
        return "office-owner-lock-file"
    if name.startswith("._"):
        return "appledouble-resource-fork"
    return ""


def _shared_signature_rules_full() -> dict[str, object]:
    try:
        from ..artifacts.windows.filesystem import (
            SIGNATURE_EXPECTED_KINDS_BY_EXTENSION,
            SIGNATURE_STRICT_MAGIC_KINDS,
            SIGNATURE_TOLERATED_EXTENSIONS,
            sniff_content_kind,
        )
    except ImportError:  # pragma: no cover - provider package always ships with core
        return {"expected": EXPECTED_SIGNATURES_BY_EXTENSION, "sniff": None, "strict": frozenset(), "tolerated": {}}
    return {
        "expected": SIGNATURE_EXPECTED_KINDS_BY_EXTENSION,
        "sniff": sniff_content_kind,
        "strict": SIGNATURE_STRICT_MAGIC_KINDS,
        "tolerated": SIGNATURE_TOLERATED_EXTENSIONS,
    }


def _sniff_signature_with_basis(header: bytes, sniff: object) -> tuple[str | None, str]:
    if sniff is None:
        detected = detect_file_signature(header)
        return detected, "magic" if detected else "unknown"
    result = sniff(header)  # type: ignore[operator]
    if not isinstance(result, Mapping):
        return None, "unknown"
    return str(result.get("kind") or "") or None, str(result.get("basis") or "")


SHARED_SIGNATURE_SCAN_BYTES = 4096


def detect_file_signature(header: bytes) -> str | None:
    for rule in SIGNATURE_RULES:
        for magic in rule["magics"]:  # type: ignore[union-attr]
            if header.startswith(magic):
                return str(rule["id"])
    return None


def file_time_origin_for_input_kind(input_kind: str | None) -> str:
    """``filesystem`` for live/mounted roots, else ``acquisition-copy``.

    A folder, extracted E01/disk/archive tree or VSC copy carries the host
    times of the copy, not of the original filesystem object.
    """
    return TIME_ORIGIN_FILESYSTEM if str(input_kind or "") in FILESYSTEM_TIME_INPUT_KINDS else TIME_ORIGIN_ACQUISITION_COPY


def _epoch_to_iso(epoch: float | None) -> str | None:
    """Host stat epoch -> ISO UTC (``+00:00``), pre-1970 safe on Windows."""
    if epoch is None:
        return None
    try:
        return dt.datetime.fromtimestamp(float(epoch), tz=dt.timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError, TypeError):
        pass
    try:
        return (_UNIX_EPOCH + dt.timedelta(seconds=float(epoch))).isoformat()
    except (OverflowError, ValueError, TypeError):
        return None


_UNIX_EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)


def _stat_time_iso(entry_stat: os.stat_result, field: str) -> str | None:
    """ISO text of a stat time from its integer ``<field>_ns`` (100 ns kept),
    falling back to the float only where the platform has no ``_ns`` form."""
    nanoseconds = getattr(entry_stat, f"{field}_ns", None)
    if isinstance(nanoseconds, int):
        return unix_ns_to_iso(nanoseconds)
    value = getattr(entry_stat, field, None)
    return _epoch_to_iso(value) if isinstance(value, (int, float)) else None


def _stat_birth_iso(entry_stat: os.stat_result) -> str | None:
    if isinstance(getattr(entry_stat, "st_birthtime", None), (int, float)):
        return _stat_time_iso(entry_stat, "st_birthtime")
    if os.name == "nt":
        # Before Python 3.12 st_ctime is the creation time on Windows.
        return _stat_time_iso(entry_stat, "st_ctime")
    return None


def file_attribute_names(entry_stat: os.stat_result) -> list[str]:
    raw = getattr(entry_stat, "st_file_attributes", None)
    if not isinstance(raw, int):
        return []
    return [name for bit, name in WINDOWS_FILE_ATTRIBUTE_NAMES if raw & bit]


def relative_path_segments(path: Path, root: Path | None) -> tuple[str, ...]:
    """Directory segments of ``path`` relative to ``root`` (casefolded NFC).

    Without a root (or outside it) no segment is reported, so the evidence
    root's own folder names never categorize files.
    """
    if root is None:
        return ()
    try:
        relative = path.relative_to(root)
    except ValueError:
        return ()
    return tuple(normalize_search_text(part) for part in relative.parts[:-1])


def detect_category_magic(header: bytes, extension: str) -> str | None:
    for magic_id, offset, magic in CATEGORY_MAGICS:
        if header[offset : offset + len(magic)] == magic:
            if magic_id == "zip-archive" and extension in ZIP_CONTAINER_EXTENSIONS:
                return None
            return magic_id
    return None


def category_magic_from_head(header: bytes, extension: str, *, handle: object | None = None) -> str | None:
    """Content magic of an already-read header, for category membership.

    ``MZ`` alone is two bytes (V8 code-cache and random blobs start with it), so a PE
    needs ``e_lfanew`` pointing at a ``PE`` signature header. When the header stops
    short of ``e_lfanew`` those four bytes are read again from the ``handle`` the probe
    still holds open; without one, a header too short for the check is not a PE.
    """
    magic_id = detect_category_magic(header[:CATEGORY_MAGIC_HEADER_BYTES], extension)
    if magic_id != "windows-pe":
        return magic_id
    if len(header) >= 64:
        offset = int.from_bytes(header[60:64], "little")
    elif handle is not None:
        handle.seek(0x3C)  # type: ignore[attr-defined]
        raw = handle.read(4)  # type: ignore[attr-defined]
        offset = int.from_bytes(raw, "little") if len(raw) == 4 else 0
    else:
        return None
    if not 0x40 <= offset <= 0x10000:
        return None
    if len(header) >= offset + 4:
        return magic_id if header[offset : offset + 4] == b"PE\x00\x00" else None
    if handle is None:
        return None
    handle.seek(offset)  # type: ignore[attr-defined]
    return magic_id if handle.read(4) == b"PE\x00\x00" else None  # type: ignore[attr-defined]


def probe_category_magic(path: Path, extension: str) -> str | None:
    """Content magic of ``path`` for category membership (``None`` when unknown)."""
    try:
        head = collection_index.magic_head(path)
        if head is not None:
            return category_magic_from_head(head, extension)
        with collection_index.open_content(path) as handle:
            header = handle.read(CATEGORY_MAGIC_HEADER_BYTES)
            return category_magic_from_head(header, extension, handle=handle) if header else None
    except OSError:
        return None


_KNOWN_CATEGORY_EXTENSIONS = frozenset(
    extension for rule in CATEGORY_RULES.values() for extension in rule["extensions"]
)


def classify_file_categories(
    path: Path,
    *,
    root: Path | None,
    magic_probe: Callable[[Path, str], str | None] | None = None,
) -> tuple[list[str], dict[str, list[str]], str | None]:
    """Categories a file belongs to across every table, with reasons.

    Returns ``(categories, reasons, magic_id)``; ``categories`` is
    ``["other"]`` when no table claims the file. The header is read only for
    extensions that are ambiguous or unknown (``MAGIC_PROBE_EXTENSIONS``).
    """
    extension = path.suffix.lower()
    name = normalize_search_text(path.name)
    segments = relative_path_segments(path, root)
    segment_set = set(segments)
    magic_id: str | None = None
    if extension in MAGIC_PROBE_EXTENSIONS or extension not in _KNOWN_CATEGORY_EXTENSIONS:
        magic_id = (magic_probe or probe_category_magic)(path, extension)
    matched: list[str] = []
    reasons: dict[str, list[str]] = {}
    for category, rule in CATEGORY_RULES.items():
        if category == OTHER_CATEGORY:
            continue
        qualifying: list[str] = []
        if extension and extension in rule["extensions"]:
            qualifying.append(f"extension:{extension}")
        if name in rule["names"]:
            qualifying.append(f"name:{name}")
        if magic_id and magic_id in rule["magics"]:
            qualifying.append(f"magic:{magic_id}")
        segment = next((item for item in rule["qualifying_path_segments"] if item in segment_set), None)
        if segment:
            qualifying.append(f"path-segment:{segment}")
        if not qualifying:
            continue
        supporting = [f"path-segment:{item}" for item in rule["path_segments"] if item in segment_set and item != segment]
        matched.append(category)
        reasons[category] = [*qualifying, *supporting[:2]]
    if not matched:
        matched = [OTHER_CATEGORY]
        reasons[OTHER_CATEGORY] = [f"extension:{extension}" if extension else "extension:none"]
        if magic_id:
            reasons[OTHER_CATEGORY].append(f"magic:{magic_id}")
    return matched, reasons, magic_id


def build_file_candidate(
    path: Path,
    entry_stat: os.stat_result,
    categories: Sequence[str],
    *,
    root: Path | None = None,
    time_origin: str = TIME_ORIGIN_ACQUISITION_COPY,
    classification: tuple[list[str], dict[str, list[str]], str | None] | None = None,
) -> FileCandidate | None:
    """FileCandidate for ``path`` when it belongs to a selected category.

    ``time_origin`` decides what the host stat times mean: ``filesystem``
    times become ``fs_*`` (and ``modified_at``); an ``acquisition-copy``
    keeps them as ``source_file_*`` only (``modified_at`` stays the host
    mtime for compatibility, flagged by ``modified_at_origin``).
    """
    all_categories, all_reasons, _magic = classification or classify_file_categories(path, root=root)
    selected = set(categories)
    matched_categories = [category for category in all_categories if category in selected]
    if not matched_categories:
        return None
    reasons = {category: all_reasons[category] for category in matched_categories}
    mtime_iso = _stat_time_iso(entry_stat, "st_mtime")
    candidate = FileCandidate(
        path=str(path),
        name=path.name,
        extension=path.suffix.lower(),
        size=entry_stat.st_size,
        modified_at=mtime_iso or "",
        modified_epoch=entry_stat.st_mtime,
        categories=matched_categories,
        reasons=reasons,
        recovery=build_recovery_record(
            CANDIDATE_KIND_EXISTING,
            confidence="high",
            # Corrected below from is_deleted: an acquisition copy does not
            # say whether the original was allocated (unknown).
            deletion_state=DELETION_STATE_UNKNOWN,
            source_id="filesystem-scan",
            source_path=str(path),
            limitation=(
                "Allocated filesystem object observed during scan; byte-level "
                "content integrity is not verified unless a hash profile ran."
            ),
        ),
    )
    if root is not None:
        try:
            candidate.relative_path = path.relative_to(root).as_posix()
        except ValueError:
            candidate.relative_path = ""
    candidate.attributes = file_attribute_names(entry_stat)
    candidate.time_origin = time_origin
    if time_origin == TIME_ORIGIN_FILESYSTEM:
        candidate.fs_modified_at = mtime_iso
        candidate.fs_accessed_at = _stat_time_iso(entry_stat, "st_atime")
        candidate.fs_created_at = _stat_birth_iso(entry_stat)
        if os.name != "nt":
            candidate.fs_changed_at = _stat_time_iso(entry_stat, "st_ctime")
        candidate.modified_at_origin = TIME_ORIGIN_FILESYSTEM
        candidate.attributes_origin = TIME_ORIGIN_FILESYSTEM if candidate.attributes else ""
        candidate.is_deleted = False
    else:
        candidate.source_file_mtime = mtime_iso
        candidate.source_file_atime = _stat_time_iso(entry_stat, "st_atime")
        candidate.source_file_ctime = _stat_birth_iso(entry_stat) or _stat_time_iso(entry_stat, "st_ctime")
        candidate.modified_at_origin = TIME_ORIGIN_ACQUISITION_COPY
        candidate.attributes_origin = "host-copy" if candidate.attributes else ""
    sync_deletion_state(candidate)
    return candidate


def apply_listing_times(candidate: FileCandidate, listing: Mapping[str, object]) -> None:
    """Fill ``fs_*`` / ``is_deleted`` / ``attributes`` from an image listing row (fls/MFT).

    ``listing`` keys: ``mtime``/``atime``/``ctime``/``crtime`` (fls), the
    ``$STANDARD_INFORMATION`` times ``si_modified_at``/``si_accessed_at``/
    ``si_mft_modified_at``/``si_created_at`` (an NTFS join entry), or merged
    ``modified_at``/``accessed_at``/``changed_at``/``mft_modified_at``/
    ``created_at``; ``$FILE_NAME`` times (``fn_*``) are the last fallback.
    Deletion comes from ``deleted``/``is_deleted`` (bool) or ``in_use``
    (``is_deleted = not in_use``); ``attributes`` (list of names) replaces
    the candidate's host attributes. ``modified_at`` then reflects the
    filesystem time.
    """
    def pick(*keys: str) -> str | None:
        for key in keys:
            value = listing.get(key)
            if isinstance(value, str) and value:
                return value
        return None

    modified = pick("mtime", "si_modified_at", "modified_at", "fn_modified_at")
    candidate.fs_modified_at = modified
    candidate.fs_accessed_at = pick("atime", "si_accessed_at", "accessed_at", "fn_accessed_at")
    candidate.fs_changed_at = pick("ctime", "si_mft_modified_at", "changed_at", "mft_modified_at", "fn_mft_modified_at")
    candidate.fs_created_at = pick("crtime", "si_created_at", "created_at", "fn_created_at")
    if modified:
        candidate.modified_at = modified
        candidate.modified_at_origin = TIME_ORIGIN_LISTING
    deleted = listing.get("deleted")
    if not isinstance(deleted, bool):
        deleted = listing.get("is_deleted")
    if not isinstance(deleted, bool) and isinstance(listing.get("in_use"), bool):
        deleted = not listing["in_use"]
    if isinstance(deleted, bool):
        candidate.is_deleted = deleted
    sync_deletion_state(candidate)
    attributes = listing.get("attributes")
    if isinstance(attributes, list) and all(isinstance(item, str) for item in attributes):
        candidate.attributes = list(attributes)
        candidate.attributes_origin = TIME_ORIGIN_LISTING


def load_listing_time_index(root: Path) -> dict[int, dict[str, object]]:
    """inode -> listing times/deleted from the E01 stage ``fls-rpl.txt`` (if any)."""
    stage = extraction_stage_for_root(root)
    if stage is None:
        return {}
    listing_path = stage / FLS_LISTING_NAME
    if not listing_path.is_file():
        return {}
    index: dict[int, dict[str, object]] = {}
    try:
        for entry in iter_fls_listing(listing_path):
            if not entry.is_regular or entry.is_ads:
                continue
            existing = index.get(entry.inode)
            if existing is not None and existing.get("deleted") is False:
                continue  # an allocated name wins over a deleted one for the same inode
            index[entry.inode] = {**entry.timestamps(), "deleted": bool(entry.deleted)}
    except OSError:
        return {}
    return index


def normalize_categories(categories: Sequence[str] | None) -> list[str]:
    selected = list(categories or DEFAULT_FILE_CATEGORIES)
    normalized: list[str] = []
    seen = set()
    for category in selected:
        key = category.lower()
        if key not in CATEGORY_RULES:
            raise FileScanError(f"unsupported category: {category}")
        if key in seen:
            continue
        seen.add(key)
        normalized.append(key)
    return normalized


def normalize_text_filters(values: Sequence[str] | None) -> list[str]:
    normalized: list[str] = []
    for value in values or []:
        key = normalize_search_text(value.strip())
        if key:
            normalized.append(key)
    return normalized


def normalize_extensions(values: Sequence[str] | None) -> list[str]:
    normalized: list[str] = []
    for value in values or []:
        key = value.strip().lower()
        if not key:
            continue
        if not key.startswith("."):
            key = f".{key}"
        normalized.append(key)
    return sorted(set(normalized))


def parse_modified_bound(value: str | None) -> dt.datetime | None:
    if value is None:
        return None
    try:
        parsed = dt.datetime.fromisoformat(value)
    except ValueError as exc:
        raise FileScanError(f"invalid ISO timestamp: {value}") from exc
    if parsed.tzinfo is not None:
        return parsed.astimezone().replace(tzinfo=None)
    return parsed


def normalized_name_mismatch(name: str, filters: Sequence[str]) -> bool:
    """``filters`` come from ``normalize_text_filters`` (NFC + casefold)."""
    lowered = normalize_search_text(name)
    return any(fragment not in lowered for fragment in filters)


def normalized_path_mismatch(path: str, filters: Sequence[str]) -> bool:
    lowered = normalize_search_text(path)
    return any(fragment not in lowered for fragment in filters)


def _duplicate_report_path(candidate: FileCandidate, report_root: Path | None) -> str:
    """Identify a delta-scope file by its path in the evidence for reporting and hashing group membership."""
    if report_root is None:
        return candidate.path
    return str(report_root / candidate.relative_path)


def duplicate_hash_targets(
    candidates: Sequence[FileCandidate],
    *,
    max_hash_bytes: int = collection_index.DUPLICATE_HASH_LIMIT,
) -> set[str]:
    """Candidate paths :func:`build_duplicate_content_groups` hashes, without the size cap.

    The same grouping rule as that function (same-size buckets of two or more
    non-empty files within ``max_hash_bytes``) lets a caller that already opens
    these files for another reason hash them from that stream. Only the
    uncapped call is covered: a ``max_files_to_hash`` prefix counts successful
    hashes, which is not known before reading.
    """
    size_buckets: dict[int, int] = {}
    for candidate in candidates:
        size = int(candidate.size)
        if size > 0:
            size_buckets[size] = size_buckets.get(size, 0) + 1
    return {
        candidate.path
        for candidate in candidates
        if int(candidate.size) > 0
        and size_buckets[int(candidate.size)] >= 2
        and int(candidate.size) <= max_hash_bytes
    }


def build_duplicate_content_groups(
    candidates: Sequence[FileCandidate],
    *,
    max_hash_bytes: int = collection_index.DUPLICATE_HASH_LIMIT,
    max_files_to_hash: int = 0,
    max_groups: int = 0,
    stats: dict[str, object] | None = None,
    hashes_by_path: dict[str, dict[str, str]] | None = None,
    report_root: Path | None = None,
    precomputed_hashes: Mapping[str, dict[str, str]] | None = None,
    precomputed_stats: Mapping[str, os.stat_result] | None = None,
) -> list[dict[str, object]]:
    """Hash-identical groups among same-size candidates.

    ``hashes_by_path`` receives the file scan's full digest set when requested.
    Grouping alone requires only SHA-256.

    ``max_files_to_hash``/``max_groups`` default to 0 (no cap); files larger
    than ``max_hash_bytes`` are not hashed. Every skip is disclosed through
    ``stats`` (``truncated``, ``skipped_large_file_count``, ...).

    ``precomputed_hashes`` holds digests a caller already read for these paths
    (:func:`apply_file_signature_profile` with ``hash_targets``), keyed to
    ``precomputed_stats``, the stat of the read that produced them. Each is
    stored through :func:`store_hashes`, which accounts the one cache lookup and
    drops the digest when the file changed since that read; a changed or absent
    pair falls back to :func:`compute_hashes_cached`. The counters, the cache
    events and the miss order therefore stay those of an ordinary hashing pass.
    """
    size_buckets: dict[int, list[FileCandidate]] = {}
    for candidate in candidates:
        if int(candidate.size) <= 0:
            continue  # empty files are all "identical"; not a useful group
        size_buckets.setdefault(int(candidate.size), []).append(candidate)
    algorithms = HASH_ALGORITHMS if hashes_by_path is not None else ("sha256",)
    hash_buckets: dict[str, list[FileCandidate]] = {}
    hashed_count = 0
    skipped_large = 0
    skipped_cap = 0
    hash_errors = 0
    for size, bucket in size_buckets.items():
        if len(bucket) < 2:
            continue
        if size > max_hash_bytes:
            skipped_large += len(bucket)
            continue
        for candidate in bucket:
            if max_files_to_hash and hashed_count >= max_files_to_hash:
                skipped_cap += 1
                continue
            precomputed = None if precomputed_hashes is None else precomputed_hashes.get(candidate.path)
            read_stat = None if precomputed_stats is None else precomputed_stats.get(candidate.path)
            if precomputed_hashes is not None:
                # WHY: one-shot handoff: the digest is stored just below, so dropping the
                # reader's copy here bounds peak memory instead of holding every file's.
                precomputed_hashes.pop(candidate.path, None)
            if precomputed_stats is not None:
                precomputed_stats.pop(candidate.path, None)
            try:
                computed = (
                    store_hashes(Path(candidate.path), precomputed, stat_result=read_stat)
                    if precomputed is not None and read_stat is not None
                    else None
                )
                if computed is None:
                    computed = compute_hashes_cached(Path(candidate.path), algorithms=algorithms)
            except OSError:
                hash_errors += 1
                continue
            sha256 = computed["sha256"]
            if hashes_by_path is not None:
                hashes_by_path[candidate.path] = {name: computed[name] for name in algorithms}
            hash_buckets.setdefault(sha256, []).append(candidate)
            hashed_count += 1
    groups = []
    for sha256, bucket in sorted(hash_buckets.items(), key=lambda item: (-len(item[1]), item[0])):
        if len(bucket) < 2:
            continue
        sorted_bucket = sorted(bucket, key=lambda candidate: (candidate.path.lower(), candidate.modified_epoch))
        paths = [_duplicate_report_path(candidate, report_root) for candidate in sorted_bucket[:20]]
        group_core = {
            "sha256": sha256,
            "size": sorted_bucket[0].size,
            "paths": paths,
        }
        group_fingerprint = hashlib.sha256(json.dumps(group_core, sort_keys=True).encode("utf-8")).hexdigest()
        groups.append(
            {
                "group_id": f"dup-{sha256[:16]}",
                "sha256": sha256,
                "group_fingerprint": group_fingerprint,
                "file_count": len(sorted_bucket),
                "size": sorted_bucket[0].size,
                "representative_path": paths[0],
                "representative_name": sorted_bucket[0].name,
                "paths": paths,
                "truncated_paths": len(sorted_bucket) > 20,
                "commercial_gap_ids": [DEDUPLICATE_CONTENT_GAP_ID],
                "duplicate_resolution_status": "hash-identical-candidate",
                "report_suppression_status": "not-suppressed",
                "analyst_review_required": True,
                "suppression_policy": {
                    "safe_to_auto_suppress": False,
                    "reason": "hash-identical candidates still require analyst source/path/context review before report suppression",
                },
            }
        )
    total_groups = len(groups)
    if max_groups and total_groups > max_groups:
        groups = groups[:max_groups]
    if stats is not None:
        stats.update(
            {
                "hashed_file_count": hashed_count,
                "skipped_large_file_count": skipped_large,
                "skipped_cap_file_count": skipped_cap,
                "hash_error_count": hash_errors,
                "max_hash_bytes": max_hash_bytes,
                "max_files_to_hash": max_files_to_hash,
                "group_count_before_cap": total_groups,
                "truncated": bool(skipped_cap or (max_groups and total_groups > max_groups)),
            }
        )
    return groups


def fuzzy_text_size_and_extension_match(extension: str, size: int, max_bytes: int = FUZZY_TEXT_MAX_BYTES) -> bool:
    return extension in FUZZY_TEXT_EXTENSIONS and 0 < size <= max_bytes


def build_fuzzy_text_duplicate_groups(
    candidates: Sequence[FileCandidate],
    *,
    max_files: int = 200,
    max_text_bytes: int = FUZZY_TEXT_MAX_BYTES,
    min_similarity: float = 0.82,
    ratio_char_budget: int = FUZZY_TEXT_RATIO_CHAR_BUDGET,
    ratio_pair_work_limit: int = FUZZY_TEXT_RATIO_PAIR_WORK_LIMIT,
    ratio_work_budget: int = FUZZY_TEXT_RATIO_WORK_BUDGET,
    report_root: Path | None = None,
    stats: dict[str, object] | None = None,
    text_status: dict[str, str] | None = None,
) -> list[dict[str, object]]:
    text_items = []
    eligible = 0
    read_errors = 0
    skipped_cap = 0
    # WHY: Copy timestamps can change between scans. Evidence-relative paths keep the same files
    # under the cap and the same left operand for difflib's asymmetric ratio.
    for candidate in sorted(candidates, key=lambda item: (item.relative_path or item.path, item.path)):
        if not fuzzy_text_size_and_extension_match(candidate.extension, int(candidate.size), max_text_bytes):
            continue
        eligible += 1
        if text_status is not None:
            text_status[candidate.path] = "unknown"
        if len(text_items) >= max_files:
            skipped_cap += 1
            continue
        try:
            normalized = normalized_text_for_duplicate_candidate(Path(candidate.path), max_text_bytes=max_text_bytes)
        except OSError:
            read_errors += 1
            continue
        tokens = set(normalized.split())
        qualifies = len(normalized) >= 16 and len(tokens) >= 3
        if text_status is not None:
            text_status[candidate.path] = "eligible" if qualifies else "ineligible"
        if not qualifies:
            continue
        text_items.append(
            {
                "candidate": candidate,
                "normalized": normalized,
                "tokens": tokens,
                "normalized_sha256": hashlib.sha256(normalized.encode("utf-8")).hexdigest(),
            }
        )
    comparison = near_duplicate_text_pairs(
        [item["normalized"] for item in text_items],
        [item["tokens"] for item in text_items],
        min_similarity=min_similarity,
        ratio_char_budget=ratio_char_budget,
        ratio_pair_work_limit=ratio_pair_work_limit,
        ratio_work_budget=ratio_work_budget,
        stats=stats,
    )
    adjacency: dict[int, set[int]] = {index: set() for index in range(len(text_items))}
    for left_index, right_index in comparison.pairs:
        adjacency[left_index].add(right_index)
        adjacency[right_index].add(left_index)
    groups: list[dict[str, object]] = []
    visited: set[int] = set()
    for start in range(len(text_items)):
        if start in visited or not adjacency[start]:
            continue
        stack = [start]
        component: set[int] = set()
        while stack:
            index = stack.pop()
            if index in component:
                continue
            component.add(index)
            stack.extend(adjacency[index] - component)
        visited.update(component)
        if len(component) < 2:
            continue
        members = sorted((text_items[index] for index in component), key=lambda item: item["candidate"].path.lower())
        paths = [_duplicate_report_path(item["candidate"], report_root) for item in members[:20]]
        group_core = {
            "paths": paths,
            "normalized_sha256_values": [item["normalized_sha256"] for item in members],
            "min_similarity": min_similarity,
        }
        group_fingerprint = hashlib.sha256(json.dumps(group_core, sort_keys=True).encode("utf-8")).hexdigest()
        representative = members[0]["candidate"]
        groups.append(
            {
                "group_id": f"textdup-{group_fingerprint[:16]}",
                "group_fingerprint": group_fingerprint,
                "file_count": len(members),
                "representative_path": paths[0],
                "representative_name": representative.name,
                "paths": paths,
                "truncated_paths": len(members) > 20,
                "min_similarity": min_similarity,
                "match_type": "normalized-text-near-duplicate-candidate",
                "normalized_sha256_values": [item["normalized_sha256"] for item in members[:20]],
                "commercial_gap_ids": [DEDUPLICATE_CONTENT_GAP_ID],
                "duplicate_resolution_status": "near-duplicate-text-candidate",
                "report_suppression_status": "not-suppressed",
                "analyst_review_required": True,
                "suppression_policy": {
                    "safe_to_auto_suppress": False,
                    "reason": "near-duplicate text candidates require analyst semantic review before report suppression",
                },
            }
        )
    if stats is not None:
        truncation_reasons = []
        if read_errors:
            truncation_reasons.append("read_error")
        if skipped_cap:
            truncation_reasons.append("max_files")
        if comparison.char_skipped_pairs:
            truncation_reasons.append("ratio_char_budget")
        if comparison.pair_work_skipped_pairs:
            truncation_reasons.append("ratio_pair_work_limit")
        if comparison.run_work_skipped_pairs:
            truncation_reasons.append("ratio_work_budget")
        stats.update(
            {
                "comparison_order": "relative-path-codepoint-ascending",
                "eligible_text_file_count": eligible,
                "read_error_file_count": read_errors,
                "skipped_cap_file_count": skipped_cap,
                "compared_text_file_count": len(text_items),
                "max_files": max_files,
                "ratio_char_budget": ratio_char_budget,
                "ratio_char_count": comparison.ratio_chars,
                "ratio_pair_work_limit": ratio_pair_work_limit,
                "ratio_work_budget": ratio_work_budget,
                "ratio_work_count": comparison.ratio_work,
                "char_budget_skipped_pair_count": comparison.char_skipped_pairs,
                "pair_work_skipped_pair_count": comparison.pair_work_skipped_pairs,
                "run_work_skipped_pair_count": comparison.run_work_skipped_pairs,
                "ratio_pair_count": comparison.ratio_pairs,
                "budget_skipped_pair_count": comparison.budget_skipped_pairs,
                "budget_exhausted": bool(comparison.budget_skipped_pairs),
                "truncated": bool(truncation_reasons),
                "truncation_reasons": truncation_reasons,
                "engine": comparison.engine,
                "engine_requested": comparison.engine_requested,
                "engine_fallback_reason": comparison.engine_fallback_reason,
            }
        )
    return groups


class NearDuplicatePairs(NamedTuple):
    """Linked ``(left, right)`` text pairs (sorted), the ``ratio()`` budget accounting, and the
    engine that compared them (``None`` when there was no pair to compare)."""

    pairs: list[tuple[int, int]]
    ratio_pairs: int
    ratio_chars: int
    budget_skipped_pairs: int
    engine: str | None = None
    engine_requested: str | None = None
    engine_fallback_reason: str = ""
    ratio_work: int = 0
    pair_work_skipped_pairs: int = 0
    run_work_skipped_pairs: int = 0

    @property
    def char_skipped_pairs(self) -> int:
        return self.budget_skipped_pairs - self.pair_work_skipped_pairs - self.run_work_skipped_pairs


def near_duplicate_text_pairs(
    texts: Sequence[str],
    token_sets: Sequence[set[str]],
    *,
    min_similarity: float,
    ratio_char_budget: int,
    ratio_pair_work_limit: int = FUZZY_TEXT_RATIO_PAIR_WORK_LIMIT,
    ratio_work_budget: int = FUZZY_TEXT_RATIO_WORK_BUDGET,
    stats: dict[str, object] | None = None,
) -> NearDuplicatePairs:
    """The linked pairs of ``build_fuzzy_text_duplicate_groups`` on the engine
    ``RAPIDTRIAGE_TEXTDUP_ENGINE`` selects (``rapid_textdup_native`` or
    :func:`python_near_duplicate_pairs`, the reference; same pairs and accounting).
    A failure of the Rust engine reruns the comparison in Python and records why."""
    if stats is not None:
        stats.pop("engine_sha256", None)
    if len(texts) < 2:
        return NearDuplicatePairs([], 0, 0, 0)
    engine = textdup_engine.resolve_textdup_engine()
    fallback_reason = ""
    if engine.module is not None:
        try:
            pairs, ratio_pairs, ratio_chars, skipped, work, pair_skips, run_skips = engine.module.near_duplicate_pairs(
                list(texts), float(min_similarity), int(ratio_char_budget), textdup_engine.textdup_threads(),
                ratio_pair_work_limit, ratio_work_budget,
            )
            result = NearDuplicatePairs(
                [(int(left), int(right)) for left, right in pairs],
                int(ratio_pairs), int(ratio_chars), int(skipped), RUST_ENGINE, engine.requested,
                ratio_work=work, pair_work_skipped_pairs=pair_skips, run_work_skipped_pairs=run_skips,
            )
        except BaseException as exc:
            if not (isinstance(exc, Exception) or type(exc).__name__ == "PanicException"):
                raise
            fallback_reason = f"rust-failed: {type(exc).__name__}: {exc}"
            textdup_engine.LOGGER.warning("Rust 근사 중복 텍스트 엔진이 실패해 Python 엔진으로 다시 비교합니다(%s).", fallback_reason)
        else:
            if stats is not None:
                stats["engine_sha256"] = loaded_build_sha256(engine.module)
            return result
    result = python_near_duplicate_pairs(
        texts, token_sets, min_similarity=min_similarity, ratio_char_budget=ratio_char_budget,
        ratio_pair_work_limit=ratio_pair_work_limit, ratio_work_budget=ratio_work_budget,
    )
    return result._replace(engine=PYTHON_ENGINE, engine_requested=engine.requested, engine_fallback_reason=fallback_reason)


class _RatioWorkLimitReached(Exception):
    """The next matching-block search would exceed its deterministic work allowance."""


class _WorkLimitedMatcher(difflib.SequenceMatcher):
    """Charge a conservative bound before each difflib matching-block search."""

    def compare(self, left: str, left_counts: Counter[str], limit: int) -> float | None:
        self.set_seq1(left)
        self.left_counts = left_counts
        self.limit = limit
        self.work = 0
        try:
            return self.ratio()
        except _RatioWorkLimitReached:
            return None
        finally:
            # WHY: SequenceMatcher caches matching blocks by input identity. A repeated evidence text
            # must incur its own search cost even when Python reuses the same string object.
            self.set_seq1("")

    def find_longest_match(self, alo=0, ahi=None, blo=0, bhi=None):
        ahi = len(self.a) if ahi is None else ahi
        # WHY: Both engines charge the full right-hand index list because difflib can visit it even
        # for a narrow subrange (docs/architecture/textdup-rust-engine.md, Comparison limits).
        cost = ahi - alo
        if cost > self.limit - self.work:
            raise _RatioWorkLimitReached
        if alo == 0 and ahi == len(self.a):
            cost += sum(count * len(self.b2j.get(c, ())) for c, count in self.left_counts.items())
        else:
            cost += sum(len(self.b2j.get(c, ())) for c in self.a[alo:ahi])
        if cost > self.limit - self.work:
            raise _RatioWorkLimitReached
        self.work += cost
        return super().find_longest_match(alo, ahi, blo, bhi)


def python_near_duplicate_pairs(
    texts: Sequence[str],
    token_sets: Sequence[set[str]],
    *,
    min_similarity: float,
    ratio_char_budget: int,
    ratio_pair_work_limit: int = FUZZY_TEXT_RATIO_PAIR_WORK_LIMIT,
    ratio_work_budget: int = FUZZY_TEXT_RATIO_WORK_BUDGET,
) -> NearDuplicatePairs:
    """Reference comparison. A pair links when its token Jaccard similarity, else its
    ``difflib.SequenceMatcher(None, left, right)`` ratio, reaches ``min_similarity``. ``ratio()``
    gets at most ``ratio_char_budget`` characters (``len(left) + len(right)`` per pair) in
    ``(left, right)`` order: the first pair that does not fit and every later pair that needs
    ``ratio()`` are not linked and are counted in ``budget_skipped_pairs``."""
    pairs: list[tuple[int, int]] = []
    ratio_pairs = ratio_chars = char_skips = 0
    work = pair_skips = run_skips = 0
    character_counts = cache(Counter)

    @lru_cache(maxsize=2)
    def matcher_for(right: str) -> _WorkLimitedMatcher:
        return _WorkLimitedMatcher(None, "", right)

    for left_index, left in enumerate(texts):
        for right_index in range(left_index + 1, len(texts)):
            right = texts[right_index]
            if jaccard_similarity(token_sets[left_index], token_sets[right_index]) < min_similarity:
                # WHY: Rejecting impossible matches before charging the budget keeps them out of the
                # duplicate manifest's count of unevaluated evidence pairs.
                cost = len(left) + len(right)
                if (2.0 * min(len(left), len(right)) / cost if cost else 1.0) < min_similarity:
                    continue
                left_counts = character_counts(left)
                if (2.0 * (left_counts & character_counts(right)).total() / cost if cost else 1.0) < min_similarity:
                    continue
                if char_skips or ratio_chars + cost > ratio_char_budget:
                    char_skips += 1
                    continue
                allowance = min(ratio_pair_work_limit, ratio_work_budget - work)
                ratio = None
                if len(left) <= allowance:
                    matcher = matcher_for(right)
                    ratio = matcher.compare(left, left_counts, allowance)
                    work += matcher.work
                if ratio is None:
                    if allowance == ratio_pair_work_limit:
                        pair_skips += 1
                    else:
                        run_skips += 1
                    continue
                ratio_chars += cost
                ratio_pairs += 1
                if ratio < min_similarity:
                    continue
            pairs.append((left_index, right_index))
    return NearDuplicatePairs(
        pairs, ratio_pairs, ratio_chars, char_skips + pair_skips + run_skips,
        ratio_work=work, pair_work_skipped_pairs=pair_skips, run_work_skipped_pairs=run_skips,
    )


def normalized_text_for_duplicate_candidate(path: Path, *, max_text_bytes: int) -> str:
    raw = collection_index.read_current_head(path, max_text_bytes)
    text = raw.decode("utf-8", errors="ignore").lower()
    normalized_chars = [char if char.isalnum() else " " for char in text]
    return " ".join("".join(normalized_chars).split())


def jaccard_similarity(left: set[str], right: set[str]) -> float:
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)


def build_duplicate_content_manifest(
    groups: Sequence[Mapping[str, object]],
    *,
    fuzzy_text_groups: Sequence[Mapping[str, object]] | None = None,
    fuzzy_profile: Mapping[str, object] | None = None,
) -> dict[str, object]:
    fuzzy_text_groups = fuzzy_text_groups or []
    compact_groups = []
    for group in groups:
        compact_groups.append(
            {
                "group_id": group.get("group_id", ""),
                "sha256": group.get("sha256", ""),
                "group_fingerprint": group.get("group_fingerprint", ""),
                "file_count": int(group.get("file_count") or 0),
                "size": int(group.get("size") or 0),
                "representative_path": group.get("representative_path", ""),
                "representative_name": group.get("representative_name", ""),
                "path_count": len(group.get("paths") or []),
                "truncated_paths": bool(group.get("truncated_paths")),
                "report_suppression_status": group.get("report_suppression_status", "not-suppressed"),
                "analyst_review_required": bool(group.get("analyst_review_required", True)),
            }
        )
    compact_fuzzy_text_groups = []
    for group in fuzzy_text_groups:
        compact_fuzzy_text_groups.append(
            {
                "group_id": group.get("group_id", ""),
                "group_fingerprint": group.get("group_fingerprint", ""),
                "file_count": int(group.get("file_count") or 0),
                "representative_path": group.get("representative_path", ""),
                "representative_name": group.get("representative_name", ""),
                "path_count": len(group.get("paths") or []),
                "truncated_paths": bool(group.get("truncated_paths")),
                "min_similarity": float(group.get("min_similarity") or 0.0),
                "match_type": group.get("match_type", ""),
                "report_suppression_status": group.get("report_suppression_status", "not-suppressed"),
                "analyst_review_required": bool(group.get("analyst_review_required", True)),
            }
        )
    manifest_core = {
        "profile": "duplicate-content-manifest-v1",
        "profile_version": "duplicate-content-manifest-v1",
        "item_number": 77,
        "method": "same-size-bucket-sha256-confirmation-and-normalized-text-near-duplicate-candidates",
        "group_count": len(compact_groups),
        "duplicate_file_count": sum(int(group.get("file_count") or 0) for group in compact_groups),
        "fuzzy_text_group_count": len(compact_fuzzy_text_groups),
        "fuzzy_text_file_count": sum(int(group.get("file_count") or 0) for group in compact_fuzzy_text_groups),
        "group_head_hash": hashlib.sha256(json.dumps(compact_groups, sort_keys=True).encode("utf-8")).hexdigest(),
        "fuzzy_text_group_head_hash": hashlib.sha256(
            json.dumps(compact_fuzzy_text_groups, sort_keys=True).encode("utf-8")
        ).hexdigest(),
        "exact_hash_grouping": True,
        "fuzzy_text_grouping": True,
        "perceptual_media_grouping": False,
        "fuzzy_text_policy": {
            "method": "normalized-token-jaccard-with-sequence-ratio-fallback",
            "auto_suppression_enabled": False,
            "analyst_review_required": True,
        },
        "suppression_policy": {
            "auto_suppression_enabled": False,
            "analyst_override_required": True,
            "report_suppression_default": "not-suppressed",
        },
        "groups": compact_groups,
        "fuzzy_text_groups": compact_fuzzy_text_groups,
        "commercial_gap_ids": [DEDUPLICATE_CONTENT_GAP_ID],
        "commercial_claim_allowed": False,
    }
    if fuzzy_profile is not None:
        # WHY: Equal comparison coverage must give the same manifest digest across engines.
        # The stage profile and run audit retain the engine provenance.
        coverage = {key: value for key, value in fuzzy_profile.items() if not key.startswith("engine")}
        selected = int(coverage["compared_text_file_count"])
        coverage["candidate_pair_count"] = selected * (selected - 1) // 2
        coverage["evaluated_pair_count"] = coverage["candidate_pair_count"] - int(coverage["budget_skipped_pair_count"])
        return bind_fuzzy_comparison_coverage(manifest_core, coverage)
    manifest_hash = hashlib.sha256(json.dumps(manifest_core, sort_keys=True).encode("utf-8")).hexdigest()
    return {**manifest_core, "manifest_hash": manifest_hash}


def bind_fuzzy_comparison_coverage(manifest: Mapping[str, object], coverage: Mapping[str, object]) -> dict[str, object]:
    core = dict(manifest)
    core.pop("manifest_hash", None)
    core["fuzzy_text_comparison_coverage"] = dict(coverage)
    core["fuzzy_text_comparison_coverage_hash"] = hashlib.sha256(json.dumps(coverage, sort_keys=True).encode()).hexdigest()
    return {**core, "manifest_hash": hashlib.sha256(json.dumps(core, sort_keys=True).encode()).hexdigest()}


def duplicate_detection_assessment(
    groups: Sequence[Mapping[str, object]],
    *,
    fuzzy_text_groups: Sequence[Mapping[str, object]] | None = None,
    duplicate_manifest: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    fuzzy_text_groups = fuzzy_text_groups or []
    manifest = (
        dict(duplicate_manifest)
        if duplicate_manifest
        else build_duplicate_content_manifest(groups, fuzzy_text_groups=fuzzy_text_groups)
    )
    suppression_manifest = build_duplicate_suppression_manifest(
        groups,
        duplicate_content_manifest=manifest,
        fuzzy_text_groups=fuzzy_text_groups,
    )
    validation_plan = duplicate_content_report_grade_validation_plan(
        groups,
        fuzzy_text_groups=fuzzy_text_groups,
        duplicate_manifest=manifest,
        suppression_manifest=suppression_manifest,
        trusted_diff=trusted_diff,
    )
    satisfied = [
        "same-size candidate bucketing",
        "bounded SHA256 confirmation",
        "duplicate group counts",
        "fuzzy text duplicate candidate grouping",
        "representative paths listed",
        "duplicate-content manifest hash emitted",
        "duplicate-suppression manifest hash emitted",
        "duplicate review matrix hash emitted",
        "not-suppressed policy emitted",
        "suppression verification warning",
        "duplicate content report-grade validation plan emitted",
        "duplicate content report-grade ready slots emitted",
    ]
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted duplicate file manifest diff pass")
    blockers = list(
        dict.fromkeys(
            [
                "near-duplicate-text-and-media-similarity-are-not-full-file-deduplication",
                "perceptual-media-similarity-not-implemented",
                "hashing-is-bounded-to-protect-large-case-responsiveness",
                "operator-must-verify-source-hashes-before-suppressing-duplicates-in-reports",
                *validation_plan["blockers"],
            ]
        )
    )
    if not trusted_diff or trusted_diff.get("status") != "pass":
        blockers = list(dict.fromkeys([*blockers, DUPLICATE_CONTENT_TRUSTED_DIFF_BLOCKER_77]))
    return {
        "component": "duplicate-file-content-detection",
        "status": "bounded-sha256-and-fuzzy-text-validation-plan-emitted",
        "commercial_gap_ids": [DEDUPLICATE_CONTENT_GAP_ID],
        "functional_priority_profile": duplicate_suppression_functional_profile(
            groups,
            suppression_manifest=suppression_manifest,
        ),
        "duplicate_content_manifest": manifest,
        "duplicate_suppression_manifest": suppression_manifest,
        "duplicate_suppression_manifest_hash": suppression_manifest["manifest_hash"],
        "duplicate_content_report_grade_validation_plan": validation_plan,
        "duplicate_content_report_grade_validation_plan_hash": validation_plan["validation_plan_hash"],
        "report_grade_ready_slot_count": validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
        "duplicate_group_count": len(groups),
        "duplicate_file_count": sum(int(group.get("file_count") or 0) for group in groups),
        "fuzzy_text_duplicate_group_count": len(fuzzy_text_groups),
        "fuzzy_text_duplicate_file_count": sum(int(group.get("file_count") or 0) for group in fuzzy_text_groups),
        "ready_for_court_report": False,
        "trusted_duplicate_content_diff": dict(trusted_diff) if trusted_diff else missing_duplicate_content_trusted_diff(),
        "core_accuracy_gates": duplicate_content_core_accuracy_gates(
            groups,
            fuzzy_text_groups=fuzzy_text_groups,
            satisfied_checks=satisfied,
            duplicate_manifest=manifest,
            suppression_manifest=suppression_manifest,
            validation_plan=validation_plan,
            trusted_diff=trusted_diff,
        ),
        "supports": [
            "same-size-candidate-bucketing",
            "bounded-content-sha256-confirmation",
            "representative-path-lists",
            "duplicate-content-manifest",
            "normalized-text-near-duplicate-candidates",
            "duplicate-review-matrix",
            "not-suppressed-until-analyst-review",
        ],
        "blockers": blockers,
    }


def duplicate_content_report_grade_validation_plan(
    groups: Sequence[Mapping[str, object]],
    *,
    fuzzy_text_groups: Sequence[Mapping[str, object]] | None = None,
    duplicate_manifest: Mapping[str, object],
    suppression_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    fuzzy_text_groups = fuzzy_text_groups or []
    duplicate_manifest_hash = str(duplicate_manifest.get("manifest_hash") or "")
    suppression_manifest_hash = str(suppression_manifest.get("manifest_hash") or "")
    review_matrix_hash = str(suppression_manifest.get("review_matrix_hash") or "")
    exact_group_count = int(duplicate_manifest.get("group_count") or len(groups))
    fuzzy_group_count = int(duplicate_manifest.get("fuzzy_text_group_count") or len(fuzzy_text_groups))
    representative_policy = {
        "representative_selection": str(suppression_manifest.get("representative_selection") or ""),
        "report_suppression_default": str(suppression_manifest.get("report_suppression_default") or ""),
        "auto_suppression_enabled": bool(suppression_manifest.get("auto_suppression_enabled")),
        "analyst_override_required": bool(suppression_manifest.get("analyst_override_required")),
        "collapse_by_default_in_ui": bool(suppression_manifest.get("collapse_by_default_in_ui")),
    }
    representative_policy_hash = hashlib.sha256(
        json.dumps(representative_policy, sort_keys=True).encode("utf-8")
    ).hexdigest()
    duplicate_counts = {
        "exact_group_count": exact_group_count,
        "duplicate_file_count": int(duplicate_manifest.get("duplicate_file_count") or 0),
        "fuzzy_group_count": fuzzy_group_count,
        "fuzzy_text_file_count": int(duplicate_manifest.get("fuzzy_text_file_count") or 0),
    }
    duplicate_counts_hash = hashlib.sha256(json.dumps(duplicate_counts, sort_keys=True).encode("utf-8")).hexdigest()
    coverage = duplicate_manifest.get("fuzzy_text_comparison_coverage")
    coverage_hash = duplicate_manifest.get("fuzzy_text_comparison_coverage_hash")
    scope = coverage.get("comparison_scope") if isinstance(coverage, Mapping) else None
    partial_scope = isinstance(scope, Mapping) and not scope.get("covers_current_candidates")
    partial_coverage = partial_scope or (isinstance(coverage, Mapping) and bool(coverage.get("truncated")))
    fuzzy_slot = {
        "slot_id": "fuzzy-text-candidate-grouping",
        "status": "ready",
        "evidence_ref": "fuzzy_text_group_head_hash",
        "evidence_hash": str(duplicate_manifest.get("fuzzy_text_group_head_hash") or ""),
        "description": "Normalized text near-duplicate candidates are grouped without automatic suppression.",
    }
    if coverage_hash:
        fuzzy_slot.update(evidence_ref="fuzzy_text_comparison_coverage_hash", evidence_hash=coverage_hash)
    if partial_coverage:
        fuzzy_slot.update(
            status="blocked",
            blocker="fuzzy-text-comparison-scope-limited" if partial_scope else "fuzzy-text-comparison-truncated",
            required_evidence="Complete the omitted text comparisons before reporting full candidate coverage.",
        )
    ready_slots: list[dict[str, object]] = [
        {
            "slot_id": "duplicate-content-manifest",
            "status": "ready",
            "evidence_ref": "duplicate_content_manifest_hash",
            "evidence_hash": duplicate_manifest_hash,
            "description": "Exact and fuzzy duplicate summaries are archived in duplicate-content-manifest-v1.",
        },
        {
            "slot_id": "exact-hash-grouping",
            "status": "ready",
            "evidence_ref": "group_head_hash",
            "evidence_hash": str(duplicate_manifest.get("group_head_hash") or ""),
            "description": "Same-size candidate files are confirmed by bounded SHA-256 exact grouping.",
        },
        *([] if partial_coverage else [fuzzy_slot]),
        {
            "slot_id": "duplicate-suppression-review-matrix",
            "status": "ready",
            "evidence_ref": "review_matrix_hash",
            "evidence_hash": review_matrix_hash,
            "description": "Review matrix rows define the analyst decision required before report suppression.",
        },
        {
            "slot_id": "representative-selection-policy",
            "status": "ready",
            "evidence_ref": "representative_policy_hash",
            "evidence_hash": representative_policy_hash,
            "description": "Representative-first review remains deterministic and suppression-disabled by default.",
        },
        {
            "slot_id": "duplicate-count-profile",
            "status": "ready",
            "evidence_ref": "duplicate_counts_hash",
            "evidence_hash": duplicate_counts_hash,
            "description": "Exact and fuzzy duplicate group/file counts are hashed for report review.",
        },
    ]
    blocking_slots: list[dict[str, object]] = [
        *([fuzzy_slot] if partial_coverage else []),
        {
            "slot_id": "trusted-duplicate-manifest",
            "status": "blocked",
            "blocker": DUPLICATE_CONTENT_TRUSTED_DIFF_BLOCKER_77,
            "required_evidence": "independent trusted duplicate manifest diff for exact and fuzzy duplicate groups",
        },
        {
            "slot_id": "perceptual-media-similarity",
            "status": "blocked",
            "blocker": "perceptual-media-similarity-required",
            "required_evidence": "image/video perceptual hash corpus with expected similar-media group IDs",
        },
        {
            "slot_id": "analyst-suppression-workflow",
            "status": "blocked",
            "blocker": "analyst-suppression-workflow-validation-required",
            "required_evidence": "persisted analyst include/suppress decisions with audit trail and report replay proof",
        },
        {
            "slot_id": "large-case-dedupe-performance",
            "status": "blocked",
            "blocker": "large-case-dedupe-performance-validation-required",
            "required_evidence": "large evidence replay proving bounded hashing, grouping latency, and memory usage",
        },
        {
            "slot_id": "near-duplicate-text-known-answer-corpus",
            "status": "blocked",
            "blocker": "near-duplicate-text-known-answer-corpus-required",
            "required_evidence": "known-answer corpus for fuzzy text true/false positive thresholds",
        },
        {
            "slot_id": "cross-run-suppression-version-history",
            "status": "blocked",
            "blocker": "cross-run-suppression-version-history-required",
            "required_evidence": "case-level version history proving suppression decisions survive reruns without drift",
        },
    ]
    trusted_status = str((trusted_diff or {}).get("status") or "missing")
    plan_core = {
        "profile_version": DUPLICATE_CONTENT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 77,
        "gap_id": DEDUPLICATE_CONTENT_GAP_ID,
        "commercial_gap_ids": [DEDUPLICATE_CONTENT_GAP_ID],
        "duplicate_content_manifest_hash": duplicate_manifest_hash,
        "duplicate_suppression_manifest_hash": suppression_manifest_hash,
        "review_matrix_hash": review_matrix_hash,
        "group_head_hash": str(duplicate_manifest.get("group_head_hash") or ""),
        "fuzzy_text_group_head_hash": str(duplicate_manifest.get("fuzzy_text_group_head_hash") or ""),
        "representative_policy_hash": representative_policy_hash,
        "duplicate_counts_hash": duplicate_counts_hash,
        "exact_group_count": exact_group_count,
        "fuzzy_text_group_count": fuzzy_group_count,
        "exact_hash_grouping": bool(duplicate_manifest.get("exact_hash_grouping")),
        "fuzzy_text_grouping": bool(duplicate_manifest.get("fuzzy_text_grouping")),
        "perceptual_media_grouping": bool(duplicate_manifest.get("perceptual_media_grouping")),
        "auto_suppression_enabled": bool(suppression_manifest.get("auto_suppression_enabled")),
        "analyst_override_required": bool(suppression_manifest.get("analyst_override_required")),
        "trusted_duplicate_manifest_diff_status": trusted_status,
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "blockers": [
            *DUPLICATE_CONTENT_REPORT_GRADE_BLOCKERS,
            *([fuzzy_slot["blocker"]] if partial_coverage else []),
        ],
        "commercial_claim_allowed": False,
        "ready_for_court_report": False,
        "report_use_warning": "Use as exact-hash and fuzzy-text duplicate review evidence only; do not auto-suppress or claim perceptual media coverage until blocker slots are satisfied.",
    }
    if coverage is not None:
        plan_core["fuzzy_text_comparison_coverage"] = coverage
        plan_core["fuzzy_text_comparison_coverage_hash"] = coverage_hash
    validation_plan_hash = hashlib.sha256(json.dumps(plan_core, sort_keys=True).encode("utf-8")).hexdigest()
    return {
        **plan_core,
        "validation_plan_hash": validation_plan_hash,
        "validation_plan_sha256": validation_plan_hash,
    }


def build_duplicate_suppression_manifest(
    groups: Sequence[Mapping[str, object]],
    *,
    duplicate_content_manifest: Mapping[str, object],
    fuzzy_text_groups: Sequence[Mapping[str, object]] | None = None,
) -> dict[str, object]:
    fuzzy_text_groups = fuzzy_text_groups or []
    review_matrix = [
        {
            "group_id": str(group.get("group_id") or ""),
            "group_kind": "exact-hash",
            "file_count": int(group.get("file_count") or 0),
            "representative_name": str(group.get("representative_name") or ""),
            "report_suppression_status": str(group.get("report_suppression_status") or "not-suppressed"),
            "analyst_review_required": bool(group.get("analyst_review_required", True)),
            "required_decision": "include-representative-or-keep-all-with-note",
        }
        for group in groups
    ]
    review_matrix.extend(
        {
            "group_id": str(group.get("group_id") or ""),
            "group_kind": "fuzzy-text",
            "file_count": int(group.get("file_count") or 0),
            "representative_name": str(group.get("representative_name") or ""),
            "report_suppression_status": str(group.get("report_suppression_status") or "not-suppressed"),
            "analyst_review_required": bool(group.get("analyst_review_required", True)),
            "required_decision": "review-near-duplicate-text-before-collapse-or-suppression",
        }
        for group in fuzzy_text_groups
    )
    review_matrix_hash = hashlib.sha256(json.dumps(review_matrix, sort_keys=True).encode("utf-8")).hexdigest()
    manifest_core = {
        "profile_version": "duplicate-suppression-manifest-v1",
        "item_number": 33,
        "gap_id": "#33",
        "commercial_gap_ids": [DEDUPLICATE_CONTENT_GAP_ID],
        "duplicate_content_manifest_hash": str(duplicate_content_manifest.get("manifest_hash") or ""),
        "duplicate_group_count": len(groups),
        "duplicate_file_count": sum(int(group.get("file_count") or 0) for group in groups),
        "fuzzy_text_duplicate_group_count": len(fuzzy_text_groups),
        "fuzzy_text_duplicate_file_count": sum(int(group.get("file_count") or 0) for group in fuzzy_text_groups),
        "representative_selection": "stable-path-order-first-candidate",
        "report_suppression_default": "not-suppressed",
        "auto_suppression_enabled": False,
        "analyst_override_required": True,
        "review_matrix": review_matrix,
        "review_matrix_hash": review_matrix_hash,
        "review_decision_required_for_each_group": True,
        "collapse_by_default_in_ui": False,
        "near_duplicate_text_supported": True,
        "perceptual_media_similarity_supported": False,
        "trusted_diff_blocker": DUPLICATE_CONTENT_TRUSTED_DIFF_BLOCKER_77,
        "commercial_claim_allowed": False,
    }
    return {
        **manifest_core,
        "manifest_hash": hashlib.sha256(json.dumps(manifest_core, sort_keys=True).encode("utf-8")).hexdigest(),
    }


def duplicate_suppression_functional_profile(
    groups: Sequence[Mapping[str, object]],
    *,
    suppression_manifest: Mapping[str, object],
) -> dict[str, object]:
    return {
        "batch_id": FUNCTIONAL_SCALE_BATCH_ID,
        "item_number": 33,
        "gap_id": "#33",
        "component": "duplicate-suppression",
        "status": "implemented-hash-identical-grouping-validation-required",
        "implemented": True,
        "usable": True,
        "validated": True,
        "ready_for_commercial_claim": False,
        "controls": {
            "duplicate_group_count": len(groups),
            "duplicate_file_count": sum(int(group.get("file_count") or 0) for group in groups),
            "fuzzy_text_duplicate_group_count": int(suppression_manifest.get("fuzzy_text_duplicate_group_count") or 0),
            "fuzzy_text_duplicate_file_count": int(suppression_manifest.get("fuzzy_text_duplicate_file_count") or 0),
            "same_size_candidate_bucketing": True,
            "bounded_sha256_confirmation": True,
            "normalized_text_near_duplicate_candidates": True,
            "representative_paths_listed": True,
            "suppression_manifest_hash": str(suppression_manifest.get("manifest_hash") or ""),
            "review_matrix_hash": str(suppression_manifest.get("review_matrix_hash") or ""),
            "duplicate_content_manifest_hash": str(suppression_manifest.get("duplicate_content_manifest_hash") or ""),
            "collapse_by_default_in_ui": False,
            "auto_suppression_enabled": False,
            "analyst_override_required_before_report_suppression": True,
        },
        "blockers": [
            DUPLICATE_CONTENT_TRUSTED_DIFF_BLOCKER_77,
            "ui-collapse-and-suppression-state-not-yet-persisted",
            "perceptual-media-similarity-not-complete",
        ],
        "validation_evidence": [
            "files-output-emits-functional-duplicate-suppression-profile",
            "unit-test-asserts-duplicate-profile-contract",
        ],
    }


def duplicate_content_core_accuracy_gates(
    groups: Sequence[Mapping[str, object]],
    *,
    fuzzy_text_groups: Sequence[Mapping[str, object]] | None = None,
    satisfied_checks: Sequence[str] | None = None,
    duplicate_manifest: Mapping[str, object] | None = None,
    suppression_manifest: Mapping[str, object] | None = None,
    validation_plan: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    fuzzy_text_groups = fuzzy_text_groups or []
    manifest = duplicate_manifest or build_duplicate_content_manifest(groups, fuzzy_text_groups=fuzzy_text_groups)
    suppression = suppression_manifest or build_duplicate_suppression_manifest(
        groups,
        duplicate_content_manifest=manifest,
        fuzzy_text_groups=fuzzy_text_groups,
    )
    satisfied = list(
        satisfied_checks
        or (
            "same-size candidate bucketing",
            "bounded SHA256 confirmation",
            "duplicate group counts",
            "fuzzy text duplicate candidate grouping",
            "representative paths listed",
            "duplicate-content manifest hash emitted",
            "duplicate review matrix hash emitted",
            "not-suppressed policy emitted",
            "suppression verification warning",
        )
    )
    if trusted_diff and trusted_diff.get("status") == "pass" and "trusted duplicate file manifest diff pass" not in satisfied:
        satisfied.append("trusted duplicate file manifest diff pass")
    validation_plan = validation_plan if isinstance(validation_plan, Mapping) else {}
    return [
        build_accuracy_gate(
            77,
            satisfied_checks=satisfied,
            evidence_refs=[
                f"duplicate_group_count:{len(groups)}",
                f"duplicate_file_count:{sum(int(group.get('file_count') or 0) for group in groups)}",
                f"fuzzy_text_duplicate_group_count:{len(fuzzy_text_groups)}",
                f"manifest_hash:{manifest.get('manifest_hash', '')}",
                f"suppression_manifest_hash:{suppression.get('manifest_hash', '')}",
                f"duplicate_content_report_grade_validation_plan_hash:{validation_plan.get('validation_plan_hash', '')}",
                f"duplicate_content_report_grade_ready_slots:{validation_plan.get('ready_slot_count', 0)}",
                f"duplicate_content_report_grade_blocking_slots:{validation_plan.get('blocking_slot_count', 0)}",
            ],
        )
    ]


def missing_duplicate_content_trusted_diff() -> dict[str, object]:
    return {
        "status": "missing",
        "trusted_tool": None,
        "commercial_gap_ids": [DEDUPLICATE_CONTENT_GAP_ID],
        "blocker": DUPLICATE_CONTENT_TRUSTED_DIFF_BLOCKER_77,
        "required_trusted_tools": sorted(DUPLICATE_CONTENT_TRUSTED_TOOLS),
    }


def build_duplicate_content_trusted_diff(
    rapid_groups: Sequence[Mapping[str, object]],
    trusted_groups: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str = "duplicate-file-manifest",
) -> dict[str, object]:
    rapid_index = index_duplicate_groups(rapid_groups)
    trusted_index = index_duplicate_groups(trusted_groups)
    mismatches: list[dict[str, object]] = []
    for sha256, trusted_group in trusted_index.items():
        rapid_group = rapid_index.get(sha256)
        if rapid_group is None:
            mismatches.append({"sha256": sha256, "field": "group", "rapid": None, "trusted": "present"})
            continue
        for field in ("file_count", "size", "paths", "group_fingerprint", "report_suppression_status"):
            rapid_value = rapid_group.get(field)
            trusted_value = trusted_group.get(field)
            if field == "paths":
                rapid_value = sorted(str(path) for path in rapid_value or [])
                trusted_value = sorted(str(path) for path in trusted_value or [])
            if rapid_value != trusted_value:
                mismatches.append({"sha256": sha256, "field": field, "rapid": rapid_value, "trusted": trusted_value})
    for sha256 in sorted(set(rapid_index) - set(trusted_index)):
        mismatches.append({"sha256": sha256, "field": "group", "rapid": "present", "trusted": None})
    status = "pass" if not mismatches and trusted_tool in DUPLICATE_CONTENT_TRUSTED_TOOLS else "fail"
    return {
        "status": status,
        "trusted_tool": trusted_tool,
        "commercial_gap_ids": [DEDUPLICATE_CONTENT_GAP_ID],
        "rapid_group_count": len(rapid_index),
        "trusted_group_count": len(trusted_index),
        "mismatches": mismatches,
        "blocker": None if status == "pass" else DUPLICATE_CONTENT_TRUSTED_DIFF_BLOCKER_77,
    }


def index_duplicate_groups(groups: Sequence[Mapping[str, object]]) -> dict[str, Mapping[str, object]]:
    indexed: dict[str, Mapping[str, object]] = {}
    for group in groups:
        sha256 = str(group.get("sha256") or "")
        if not sha256:
            continue
        indexed[sha256] = group
    return indexed
