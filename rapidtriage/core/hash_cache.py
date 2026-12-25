from __future__ import annotations

import hashlib
import os
from collections.abc import Iterable, Mapping
from concurrent.futures import Executor, Future
from pathlib import Path
from typing import Any

from . import collection_index
from .provider_progress import raise_if_stage_cancelled
from .stream_digest import update_digests

HASH_ALGORITHMS = ("md5", "sha1", "sha256")
_HASH_CACHE: dict[tuple[str, int, int, int, int], dict[str, str]] = {}
_HASH_CACHE_PATH_INDEX: dict[str, set[tuple[str, int, int, int, int]]] = {}
_HASH_CACHE_STATS = {
    "hits": 0,
    "misses": 0,
    "invalidations": 0,
}


def reset_hash_cache() -> None:
    _HASH_CACHE.clear()
    _HASH_CACHE_PATH_INDEX.clear()
    for key in _HASH_CACHE_STATS:
        _HASH_CACHE_STATS[key] = 0


def drain_hash_cache_records(sent: dict[tuple[str, int, int, int, int], dict[str, str]]) -> dict[str, object]:
    """The digests and counters this process added since the last call; ``sent`` remembers the digests.

    A collection worker process hands them to the run, whose files stage hashes many of the same files."""
    added = {key: hashes for key, hashes in _HASH_CACHE.items() if sent.get(key) != hashes}
    sent.update(added)
    records: dict[str, object] = {"digests": added, "stats": dict(_HASH_CACHE_STATS)}
    _HASH_CACHE_STATS.update(dict.fromkeys(_HASH_CACHE_STATS, 0))
    return records


def absorb_hash_cache_records(records: Mapping[str, Any]) -> None:
    """Add what :func:`drain_hash_cache_records` returned in another process."""
    for key, hashes in records["digests"].items():
        _HASH_CACHE[key] = {**_HASH_CACHE.get(key, {}), **hashes}
        _HASH_CACHE_PATH_INDEX.setdefault(key[0], set()).add(key)
    for name, count in records["stats"].items():
        _HASH_CACHE_STATS[name] += count


def read_hashed_bytes(path: Path, *, max_bytes: int | None = None) -> tuple[bytes, str]:
    """Read one immutable byte snapshot for both content hashes and an in-memory evidence parser."""
    if max_bytes is not None and max_bytes < 0:
        raise ValueError("negative evidence snapshot byte limit")
    with collection_index.open_content(path) as stream:
        data = stream.read() if max_bytes is None else stream.read(max_bytes + 1)
    if max_bytes is not None and len(data) > max_bytes:
        raise ValueError("evidence snapshot exceeds parser byte limit")
    return data, hashlib.sha256(data).hexdigest()


def compute_hashes_fresh(path: Path, *, algorithms: tuple[str, ...] = HASH_ALGORITHMS) -> dict[str, str]:
    """Hash file bytes directly, bypassing the metadata-keyed cache.

    Use this for explicit integrity/submission verification paths where a
    same-size metadata-preserving modification must still produce a fresh
    digest. Performance paths that do not claim fresh verification should keep
    using :func:`compute_hashes_cached`.
    """
    resolved = path.expanduser().resolve()
    with resolved.open("rb") as handle:
        return hash_stream(handle, algorithms)


def hash_stream(handle, algorithms: tuple[str, ...] = HASH_ALGORITHMS) -> dict[str, str]:
    """Hash bytes from the current position to EOF without a metadata cache lookup."""
    hashers = {name: hashlib.new(name, usedforsecurity=name == "sha256") for name in algorithms}
    update_digests(handle, *hashers.values(), before_update=raise_if_stage_cancelled)
    return {name: hasher.hexdigest() for name, hasher in hashers.items()}


HashCacheKey = tuple[str, int, int, int, int]
PrefetchedHashes = tuple[HashCacheKey, Future[dict[str, str]]]


def prefetch_hashes(path: Path, pool: Executor, algorithms: tuple[str, ...]) -> PrefetchedHashes | None:
    """Start a cold digest read. The consumer records cache accesses in evidence order."""
    # WHY: indexed evidence reads require the collection's checked descriptor, unavailable to the worker.
    if collection_index.index_for(path) is not None:
        return None
    resolved = path.expanduser().resolve()
    try:
        key = hash_cache_key(resolved, resolved.stat())
    except OSError:
        return None  # WHY: the ordered consumer reports missing evidence at its original position.
    if all(name in _HASH_CACHE.get(key, {}) for name in algorithms):
        return None
    return key, pool.submit(compute_hashes_fresh, resolved, algorithms=algorithms)


def _account_cache_lookup(
    resolved: Path,
    key: HashCacheKey,
    *,
    algorithms: tuple[str, ...] = HASH_ALGORITHMS,
    accept_cached_subset: bool = False,
) -> dict[str, str] | None:
    """Drop stale keys of ``resolved`` and account the lookup as a hit or a miss.

    Every cached read goes through here, so a caller that computed the bytes for
    another reason and stores them (:func:`store_hashes`) leaves behind exactly
    the counters a regular hashing call would. An entry missing one of
    ``algorithms`` is a miss unless ``accept_cached_subset``."""
    resolved_text = str(resolved)
    indexed_keys = tuple(_HASH_CACHE_PATH_INDEX.get(resolved_text) or ())
    stale_keys = [existing for existing in indexed_keys if existing != key and existing in _HASH_CACHE]
    for stale_key in stale_keys:
        _HASH_CACHE.pop(stale_key, None)
    if stale_keys:
        _HASH_CACHE_PATH_INDEX[resolved_text] = set(indexed_keys) - set(stale_keys)
        if not _HASH_CACHE_PATH_INDEX[resolved_text]:
            del _HASH_CACHE_PATH_INDEX[resolved_text]
        _HASH_CACHE_STATS["invalidations"] += len(stale_keys)
    cached = _HASH_CACHE.get(key)
    if cached and (accept_cached_subset or all(name in cached for name in algorithms)):
        _HASH_CACHE_STATS["hits"] += 1
        return dict(cached) if accept_cached_subset else {name: cached[name] for name in algorithms}
    _HASH_CACHE_STATS["misses"] += 1
    return None


def compute_hashes_cached(
    path: Path, *, algorithms: tuple[str, ...] = HASH_ALGORITHMS,
    prefetched: PrefetchedHashes | None = None, accept_cached_subset: bool = False,
) -> dict[str, str]:
    collection_index.validate_content(path)
    resolved = path.expanduser().resolve()
    # WHY: A prefetched digest describes the file only if the stat that keys it follows the read;
    # a stat taken before the worker opened the file would accept the digest of the file it replaced.
    prefetched_hashes: dict[str, str] = {}
    if prefetched:
        try:
            prefetched_hashes = prefetched[1].result()
        except OSError:
            pass  # WHY: the stat or the fresh read below reports the failure at its evidence position.
    stat_result = resolved.stat()
    key = hash_cache_key(resolved, stat_result)
    hit = _account_cache_lookup(resolved, key, algorithms=algorithms, accept_cached_subset=accept_cached_subset)
    if hit is not None:
        return hit
    cached = _HASH_CACHE.get(key)
    hashes = prefetched_hashes if prefetched and prefetched[0] == key else {}
    if not all(name in hashes for name in algorithms):
        hashes = collection_index.indexed_hashes(path, stat_result) or {}
    if not all(name in hashes for name in algorithms):
        if collection_index.index_for(path) is None:
            hashes = compute_hashes_fresh(resolved, algorithms=algorithms)
        else:
            with collection_index.open_content(path) as stream:
                hashes = hash_stream(stream, algorithms)
    _HASH_CACHE[key] = {**(cached or {}), **hashes}
    _HASH_CACHE_PATH_INDEX.setdefault(str(resolved), set()).add(key)
    return {name: hashes[name] for name in algorithms}


def _stat_identity(stat_result) -> tuple[int, int, int, int]:
    """The (size, mtime_ns, ino, dev) part of a cache key, for change checks."""
    return (
        int(stat_result.st_size),
        int(stat_result.st_mtime_ns),
        int(getattr(stat_result, "st_ino", 0) or 0),
        int(getattr(stat_result, "st_dev", 0) or 0),
    )


def store_hashes(
    path: Path,
    hashes: Mapping[str, str],
    *,
    stat_result,
) -> dict[str, str] | None:
    """Record hashes a caller computed from one stream it already had open.

    ``stat_result`` is the stat of that open descriptor, taken before the bytes
    were read. The bookkeeping (stale invalidation, hit/miss counters) is exactly what :func:`compute_hashes_cached` would produce for the
    same path, minus the second open. Returns ``None`` without storing or
    accounting when the file's current (size, mtime_ns, ino, dev) no longer
    matches ``stat_result``, so a digest of replaced bytes can never be cached
    under the new metadata; the caller must then re-hash. Use only outside a
    collection index, where :func:`compute_hashes_cached` prefers the index's
    verified snapshot over a caller-computed digest. ``hashes`` must hold every
    algorithm in :data:`HASH_ALGORITHMS`; a cached entry holding only a profile's
    subset is completed, not replaced.
    """
    collection_index.validate_content(path)
    resolved = path.expanduser().resolve()
    current_stat = resolved.stat()
    if _stat_identity(stat_result) != _stat_identity(current_stat):
        return None
    key = hash_cache_key(resolved, current_stat)
    hit = _account_cache_lookup(resolved, key)
    if hit is not None:
        return hit
    stored = {name: str(hashes[name]) for name in HASH_ALGORITHMS}
    _HASH_CACHE[key] = {**(_HASH_CACHE.get(key) or {}), **stored}
    _HASH_CACHE_PATH_INDEX.setdefault(str(resolved), set()).add(key)
    return dict(stored)


def read_head_and_hashes(path: Path, size: int) -> tuple[bytes, dict[str, str] | None, os.stat_result]:
    """One open for a file prefix and the whole-file md5/sha1/sha256.

    Returns the prefix, the digests (or ``None``), and the stat of the open
    descriptor taken before any byte was read, so that stat keys exactly these
    bytes. When that key already caches all three digests the body is not read:
    the cached digests come back with the same stat. No hit/miss is accounted
    here, so the single lookup of the later :func:`store_hashes` still matches
    the counters of :func:`compute_hashes_cached`. A read failure after the
    prefix returns it with ``None`` hashes, and the caller leaves the file to the
    ordinary hashing path, which records the failure itself.
    """
    resolved = path.expanduser().resolve()
    with collection_index.open_content(path) as stream:
        stat_result = os.fstat(stream.fileno())
        head = stream.read(size)
        cached = _HASH_CACHE.get(hash_cache_key(resolved, stat_result))
        if cached is not None and all(name in cached for name in HASH_ALGORITHMS):
            return head, {name: cached[name] for name in HASH_ALGORITHMS}, stat_result
        hashers = {
            "md5": hashlib.md5(usedforsecurity=False),
            "sha1": hashlib.sha1(usedforsecurity=False),
            "sha256": hashlib.sha256(),
        }
        for hasher in hashers.values():
            hasher.update(head)
        try:
            update_digests(stream, *hashers.values(), before_update=raise_if_stage_cancelled)
        except OSError:
            return head, None, stat_result
    return head, {name: hasher.hexdigest() for name, hasher in hashers.items()}, stat_result


def hash_cache_key(path: Path, stat_result) -> tuple[str, int, int, int, int]:
    return (
        str(path),
        int(stat_result.st_size),
        int(stat_result.st_mtime_ns),
        int(getattr(stat_result, "st_ino", 0) or 0),
        int(getattr(stat_result, "st_dev", 0) or 0),
    )


def invalidate_hash_cache_paths(paths: Iterable[Path]) -> int:
    """Drop every cached digest of ``paths`` so the next read hashes the current bytes.

    The cache key cannot see an in-place rewrite that keeps the size, mtime,
    inode and device; a caller whose fresh content fingerprint proved such a
    path changed must drop it here before re-reading the path.
    """
    dropped = 0
    for path in paths:
        resolved = path.expanduser().resolve()
        for key in tuple(_HASH_CACHE_PATH_INDEX.pop(str(resolved), ())):
            if _HASH_CACHE.pop(key, None) is not None:
                dropped += 1
    _HASH_CACHE_STATS["invalidations"] += dropped
    return dropped
