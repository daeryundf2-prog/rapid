from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from collections.abc import Iterable, Mapping
from concurrent.futures import Executor, Future
from pathlib import Path

from . import collection_index
from .forensic_accuracy import build_accuracy_gate
from .provider_progress import raise_if_stage_cancelled
from .validation_state import move_unrecorded_slots

HASH_ALGORITHMS = ("md5", "sha1", "sha256")
HASH_CACHE_GAP_ID = "#76"
HASH_CACHE_TRUSTED_DIFF_BLOCKER_76 = "trusted-hash-cache-manifest-diff-missing"
HASH_CACHE_TRUSTED_TOOLS = {"hash-cache-manifest", "content-addressed-cache-oracle", "known-answer-hash-cache-export"}
HASH_CACHE_REPORT_GRADE_VALIDATION_PLAN_VERSION = "hash-cache-report-grade-validation-plan-v1"
HASH_CACHE_REPORT_GRADE_BLOCKERS = [
    HASH_CACHE_TRUSTED_DIFF_BLOCKER_76,
    "automatic-on-disk-cache-wiring-required",
    "large-case-hit-ratio-validation-required",
    "cross-platform-cache-key-semantics-required",
    "content-addressed-lookup-mode-required",
    "multi-run-stale-cache-replay-required",
]
_HASH_CACHE: dict[tuple[str, int, int, int, int], dict[str, str]] = {}
_HASH_CACHE_PATH_INDEX: dict[str, set[tuple[str, int, int, int, int]]] = {}
_HASH_CACHE_STATS = {
    "hits": 0,
    "misses": 0,
    "invalidations": 0,
}
# WHY: one server process hashes several cases, so the counters written into one case's output cover its own evidence paths only.
_HASH_CACHE_PATH_STATS: dict[str, dict[str, int]] = {}
_HASH_CACHE_EVENTS: list[tuple[str, dict[str, object]]] = []  # WHY: (evidence path, event)
_HASH_CACHE_SESSION_SEQUENCE = 0
_HASH_CACHE_SESSION_ID = hashlib.sha256(b"rapidtriage-hash-cache-session-0").hexdigest()


def reset_hash_cache() -> None:
    global _HASH_CACHE_SESSION_ID, _HASH_CACHE_SESSION_SEQUENCE
    _HASH_CACHE.clear()
    _HASH_CACHE_PATH_INDEX.clear()
    _HASH_CACHE_EVENTS.clear()
    _HASH_CACHE_PATH_STATS.clear()
    for key in _HASH_CACHE_STATS:
        _HASH_CACHE_STATS[key] = 0
    _HASH_CACHE_SESSION_SEQUENCE += 1
    _HASH_CACHE_SESSION_ID = hashlib.sha256(
        f"rapidtriage-hash-cache-session-{_HASH_CACHE_SESSION_SEQUENCE}".encode("ascii")
    ).hexdigest()


def read_hashed_bytes(path: Path, *, max_bytes: int | None = None) -> tuple[bytes, str]:
    """Read one immutable byte snapshot for both content hashes and an in-memory evidence parser."""
    if max_bytes is not None and max_bytes < 0:
        raise ValueError("negative evidence snapshot byte limit")
    with collection_index.open_content(path) as stream:
        data = stream.read() if max_bytes is None else stream.read(max_bytes + 1)
    if max_bytes is not None and len(data) > max_bytes:
        raise ValueError("evidence snapshot exceeds parser byte limit")
    return data, hashlib.sha256(data).hexdigest()


def compute_hashes_fresh(
    path: Path, *, chunk_size: int = 8 * 1024 * 1024, algorithms: tuple[str, ...] = HASH_ALGORITHMS
) -> dict[str, str]:
    """Hash file bytes directly, bypassing the metadata-keyed cache.

    Use this for explicit integrity/submission verification paths where a
    same-size metadata-preserving modification must still produce a fresh
    digest. Performance paths that do not claim fresh verification should keep
    using :func:`compute_hashes_cached`.
    """
    resolved = path.expanduser().resolve()
    with resolved.open("rb") as handle:
        return hash_stream(handle, chunk_size, algorithms)


def hash_stream(handle, chunk_size: int = 8 * 1024 * 1024, algorithms: tuple[str, ...] = HASH_ALGORITHMS) -> dict[str, str]:
    """Hash bytes from the current position to EOF without a metadata cache lookup."""
    hashers = {name: hashlib.new(name, usedforsecurity=name == "sha256") for name in algorithms}
    for chunk in iter(lambda: handle.read(chunk_size), b""):
        raise_if_stage_cancelled()
        for hasher in hashers.values():
            hasher.update(chunk)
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
    return key, pool.submit(compute_hashes_fresh, resolved, algorithms=algorithms, chunk_size=1024 * 1024)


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
    the counters and events a regular hashing call would. An entry missing one of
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
        _count_access(resolved_text, "invalidations", len(stale_keys))
        append_hash_cache_event("invalidated", resolved, key, cache_hit=False)
    cached = _HASH_CACHE.get(key)
    if cached and (accept_cached_subset or all(name in cached for name in algorithms)):
        _count_access(resolved_text, "hits")
        append_hash_cache_event("hit", resolved, key, cache_hit=True)
        return dict(cached) if accept_cached_subset else {name: cached[name] for name in algorithms}
    _count_access(resolved_text, "misses")
    append_hash_cache_event("miss", resolved, key, cache_hit=False)
    return None


def compute_hashes_cached(
    path: Path, *, chunk_size: int = 8 * 1024 * 1024, algorithms: tuple[str, ...] = HASH_ALGORITHMS,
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
            hashes = compute_hashes_fresh(resolved, chunk_size=chunk_size, algorithms=algorithms)
        else:
            with collection_index.open_content(path) as stream:
                hashes = hash_stream(stream, chunk_size, algorithms)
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
    were read. The bookkeeping (stale invalidation, hit/miss counters, cache
    event) is exactly what :func:`compute_hashes_cached` would produce for the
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


def read_head_and_hashes(
    path: Path, size: int, *, chunk_size: int = 8 * 1024 * 1024
) -> tuple[bytes, dict[str, str] | None, os.stat_result]:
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
            for chunk in iter(lambda: stream.read(chunk_size), b""):
                raise_if_stage_cancelled()
                for hasher in hashers.values():
                    hasher.update(chunk)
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
                append_hash_cache_event("invalidated", resolved, key, cache_hit=False)
                _count_access(str(resolved), "invalidations")
    return dropped


def _count_access(path_text: str, counter: str, amount: int = 1) -> None:
    _HASH_CACHE_STATS[counter] += amount
    counts = _HASH_CACHE_PATH_STATS.get(path_text)
    if counts is None:
        counts = _HASH_CACHE_PATH_STATS.setdefault(path_text, dict.fromkeys(_HASH_CACHE_STATS, 0))
    counts[counter] += amount


def _scoped_stats(scope: Path) -> dict[str, int]:
    stats = dict.fromkeys(_HASH_CACHE_STATS, 0)
    for path_text, counts in list(_HASH_CACHE_PATH_STATS.items()):
        if _in_scope(path_text, scope):
            for counter, amount in counts.items():
                stats[counter] += amount
    return stats


def append_hash_cache_event(action: str, path: Path, key: tuple[str, int, int, int, int], *, cache_hit: bool) -> None:
    event = {
        "action": action,
        "path_hash": hashlib.sha256(str(path).encode("utf-8", "surrogatepass")).hexdigest(),
        "name": path.name,
        "size": key[1],
        "mtime_ns": key[2],
        "inode": key[3],
        "device": key[4],
        "cache_hit": cache_hit,
    }
    _HASH_CACHE_EVENTS.append((str(path), event))
    if len(_HASH_CACHE_EVENTS) > 500:
        del _HASH_CACHE_EVENTS[:-500]


def _in_scope(path_text: str, scope: Path | None) -> bool:
    return scope is None or path_text == str(scope) or path_text.startswith(os.path.join(str(scope), ""))


def _scoped_cache(scope: Path | None) -> dict[HashCacheKey, dict[str, str]]:
    return {key: hashes for key, hashes in list(_HASH_CACHE.items()) if _in_scope(key[0], scope)}


def build_hash_cache_manifest(*, scope: Path, max_entries: int = 100, max_events: int = 100) -> dict[str, object]:
    """The cache's entries, events and counters for files at or below the resolved path ``scope``.

    WHY: one server process hashes the evidence of many cases; an unscoped manifest put the file names and
    digests of one case into the outputs of the next, so the scope has no default.
    """
    cache = _scoped_cache(scope)
    stats = _scoped_stats(scope)
    events = [event for path_text, event in list(_HASH_CACHE_EVENTS) if _in_scope(path_text, scope)]
    entries = []
    for key, hashes in sorted(cache.items(), key=lambda item: (item[0][0], item[0][1], item[0][2]))[:max_entries]:
        path_text, size, mtime_ns, inode, device = key
        path = Path(path_text)
        entries.append(
            {
                "path_hash": hashlib.sha256(path_text.encode("utf-8", "surrogatepass")).hexdigest(),
                "name": path.name,
                "size": size,
                "mtime_ns": mtime_ns,
                "inode": inode,
                "device": device,
                "algorithms": sorted(hashes),
                "sha256": hashes.get("sha256", ""),
            }
        )
    recent_events = events[-max_events:]
    entries_head_hash = hashlib.sha256(json.dumps(entries, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()
    events_head_hash = hashlib.sha256(json.dumps(recent_events, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()
    persistence_manifest = build_hash_cache_persistence_manifest(scope=scope, max_entries=max_entries)
    manifest_core = {
        "profile": "hash-cache-manifest-v1",
        "profile_version": "hash-cache-manifest-v1",
        "item_number": 76,
        "cache_session_id": _HASH_CACHE_SESSION_ID,
        "entry_count": len(cache),
        "event_count": len(events),
        "entries_truncated": len(cache) > max_entries,
        "events_truncated": len(events) > max_events,
        "entries_head_hash": entries_head_hash,
        "events_head_hash": events_head_hash,
        "persistence_manifest": persistence_manifest,
        "persistence_manifest_hash": persistence_manifest["manifest_hash"],
        "stats": stats,
        "cache_key_fields": ["path", "size", "mtime_ns", "inode", "device"],
        "algorithms": list(HASH_ALGORITHMS),
        "policy": {
            "scope": "process-local-with-explicit-snapshot",
            "persistent_across_restarts": True,
            "persistence_mode": "explicit-export-import-snapshot",
            "export_import_contract_declared": True,
            "stale_entry_invalidation": "same-path size/mtime/inode/device mismatch invalidates previous entries",
            "path_disclosure": "full paths are hashed in manifest entries; basename is retained for analyst orientation",
            "persistent_cache_next_step": "Promote explicit snapshots to an automatic content-addressed on-disk cache only after large-case hit-ratio validation.",
        },
        "invalidation_proof": {
            "invalidations": stats["invalidations"],
            "same_path_invalidation_events": sum(1 for event in events if event.get("action") == "invalidated"),
            "latest_invalidation_event": next(
                (event for event in reversed(events) if event.get("action") == "invalidated"),
                None,
            ),
        },
        "entries": entries,
        "recent_events": recent_events,
        "commercial_gap_ids": [HASH_CACHE_GAP_ID],
        "commercial_claim_allowed": False,
    }
    cached_digests = list(cache.values())
    if any(len(hashes) < len(HASH_ALGORITHMS) for hashes in cached_digests):
        counts = Counter(name for hashes in cached_digests for name in hashes)
        manifest_core.update(algorithms=sorted(counts), algorithm_entry_counts=dict(counts))
    manifest_hash = hashlib.sha256(json.dumps(manifest_core, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()
    return {**manifest_core, "manifest_hash": manifest_hash}


def build_hash_cache_persistence_manifest(*, scope: Path | None, max_entries: int = 100) -> dict[str, object]:
    """Content-addressed rows of the files at or below ``scope``; ``None`` is the whole cache, for a snapshot of it."""
    rows = []
    for key, hashes in sorted(_scoped_cache(scope).items(), key=lambda item: (item[1].get("sha256", ""), item[0][0]))[:max_entries]:
        path_text, size, mtime_ns, inode, device = key
        row_core = {
            "content_address_key": hashes.get("sha256", ""),
            "path_hash": hashlib.sha256(path_text.encode("utf-8", "surrogatepass")).hexdigest(),
            "name": Path(path_text).name,
            "size": size,
            "mtime_ns": mtime_ns,
            "inode": inode,
            "device": device,
            "algorithms": sorted(hashes),
            "md5": hashes.get("md5", ""),
            "sha1": hashes.get("sha1", ""),
            "sha256": hashes.get("sha256", ""),
        }
        rows.append(
            {
                **row_core,
                "row_hash": hashlib.sha256(json.dumps(row_core, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest(),
            }
        )
    row_hashes = [str(row["row_hash"]) for row in rows]
    manifest_core = {
        "profile_version": "hash-cache-persistence-manifest-v1",
        "item_number": 76,
        "commercial_gap_ids": [HASH_CACHE_GAP_ID],
        "snapshot_format": "hash-cache-persistent-snapshot-v1",
        "persistence_mode": "explicit-export-import-snapshot",
        "content_address_key": "sha256",
        "cache_key_fields": ["path", "size", "mtime_ns", "inode", "device"],
        "row_count": len(rows),
        "row_head_hash": hashlib.sha256("\n".join(row_hashes).encode("utf-8", "surrogatepass")).hexdigest(),
        "rows": rows,
        "automatic_on_disk_cache": False,
        "large_case_hit_ratio_validated": False,
        "commercial_claim_allowed": False,
    }
    return {
        **manifest_core,
        "manifest_hash": hashlib.sha256(json.dumps(manifest_core, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest(),
    }


def export_hash_cache_snapshot(path: Path, *, max_entries: int = 1000) -> dict[str, object]:
    snapshot_path = path.expanduser().resolve()
    snapshot_path.parent.mkdir(parents=True, exist_ok=True)
    entries = []
    for key, hashes in sorted(_HASH_CACHE.items(), key=lambda item: (item[0][0], item[0][1], item[0][2]))[:max_entries]:
        entries.append(
            {
                "key": list(key),
                "hashes": dict(hashes),
            }
        )
    persistence_manifest = build_hash_cache_persistence_manifest(scope=None, max_entries=max_entries)
    snapshot_core = {
        "profile_version": "hash-cache-persistent-snapshot-v1",
        "item_number": 76,
        "cache_session_id": _HASH_CACHE_SESSION_ID,
        "entry_count": len(entries),
        "entries": entries,
        "persistence_manifest": persistence_manifest,
        "persistence_manifest_hash": persistence_manifest["manifest_hash"],
        "commercial_gap_ids": [HASH_CACHE_GAP_ID],
        "commercial_claim_allowed": False,
    }
    snapshot = {
        **snapshot_core,
        "snapshot_hash": hashlib.sha256(json.dumps(snapshot_core, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest(),
    }
    snapshot_path.write_text(json.dumps(snapshot, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8", errors="backslashreplace")
    return {
        "profile_version": "hash-cache-snapshot-export-report-v1",
        "path": str(snapshot_path),
        "entry_count": len(entries),
        "snapshot_hash": snapshot["snapshot_hash"],
        "persistence_manifest_hash": persistence_manifest["manifest_hash"],
    }


def import_hash_cache_snapshot(path: Path) -> dict[str, object]:
    snapshot_path = path.expanduser().resolve()
    payload = json.loads(snapshot_path.read_text(encoding="utf-8"))
    if payload.get("profile_version") != "hash-cache-persistent-snapshot-v1":
        raise ValueError("unsupported hash cache snapshot profile")
    imported = 0
    skipped = 0
    for entry in payload.get("entries", []):
        if not isinstance(entry, Mapping):
            skipped += 1
            continue
        key_values = entry.get("key")
        hashes = entry.get("hashes")
        if not isinstance(key_values, list) or len(key_values) != 5 or not isinstance(hashes, Mapping):
            skipped += 1
            continue
        key = (
            str(key_values[0]),
            int(key_values[1]),
            int(key_values[2]),
            int(key_values[3]),
            int(key_values[4]),
        )
        if not hashes.get("sha256") or not all(name in HASH_ALGORITHMS and value for name, value in hashes.items()):
            skipped += 1
            continue
        _HASH_CACHE[key] = {name: str(value) for name, value in hashes.items()}
        _HASH_CACHE_PATH_INDEX.setdefault(key[0], set()).add(key)
        imported += 1
    return {
        "profile_version": "hash-cache-snapshot-import-report-v1",
        "path": str(snapshot_path),
        "imported_count": imported,
        "skipped_count": skipped,
        "snapshot_hash": str(payload.get("snapshot_hash") or ""),
        "persistence_manifest_hash": str(payload.get("persistence_manifest_hash") or ""),
    }


def hash_cache_assessment(
    *,
    cache_manifest: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
    scope: Path | None = None,
) -> dict[str, object]:
    if not cache_manifest:
        if scope is None:
            raise ValueError("a hash cache assessment needs a cache manifest or the evidence path it covers")
        cache_manifest = build_hash_cache_manifest(scope=scope)
    manifest = dict(cache_manifest)
    recorded_stats = manifest.get("stats")
    stats = recorded_stats if isinstance(recorded_stats, Mapping) else {}
    hit_count, miss_count, invalidation_count = (int(stats.get(name) or 0) for name in ("hits", "misses", "invalidations"))
    validation_plan = hash_cache_report_grade_validation_plan(
        cache_manifest=manifest,
        trusted_diff=trusted_diff,
    )
    satisfied = [
        "digest algorithms recorded per entry" if "algorithm_entry_counts" in manifest else "MD5/SHA1/SHA256 captured",
        "path-size-mtime-inode cache key recorded",
        "hit/miss counters emitted",
        "hash cache assessment attached",
        "hash-cache manifest hash emitted",
        "stale same-path invalidation policy emitted",
        "persistent snapshot manifest emitted",
        "content-addressed cache rows emitted",
        "automatic persistent cache limitation warning",
        "hash cache report-grade validation plan emitted",
        "hash cache report-grade ready slots emitted",
    ]
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted hash-cache manifest diff pass")
    blockers = list(
        dict.fromkeys(
            [
                "automatic-on-disk-cache-not-enabled-without-explicit-snapshot-import",
                "cache-lookup-still-uses-path-size-mtime-key-with-content-addressed-export-evidence",
                "large-scale-hash-cache-hit-ratio-validation-remains-required",
                *validation_plan["blockers"],
            ]
        )
    )
    if not trusted_diff or trusted_diff.get("status") != "pass":
        blockers = list(dict.fromkeys([*blockers, HASH_CACHE_TRUSTED_DIFF_BLOCKER_76]))
    return {
        "component": "file-hash-cache",
        "status": "in-process-path-size-mtime-cache-validation-plan-emitted",
        "commercial_gap_ids": [HASH_CACHE_GAP_ID],
        "algorithm_count": len(manifest.get("algorithms", HASH_ALGORITHMS)),
        "algorithms": list(manifest.get("algorithms", HASH_ALGORITHMS)),
        "cache_session_id": str(manifest.get("cache_session_id") or ""),
        "entry_count": int(manifest.get("entry_count") or 0),
        "hit_count": hit_count,
        "miss_count": miss_count,
        "invalidation_count": invalidation_count,
        "entries_head_hash": str(manifest.get("entries_head_hash") or ""),
        "events_head_hash": str(manifest.get("events_head_hash") or ""),
        "persistence_manifest_hash": str(manifest.get("persistence_manifest_hash") or ""),
        "hash_cache_manifest": manifest,
        "hash_cache_report_grade_validation_plan": validation_plan,
        "hash_cache_report_grade_validation_plan_hash": validation_plan["validation_plan_hash"],
        "report_grade_ready_slot_count": validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
        "ready_for_court_report": False,
        "trusted_hash_cache_diff": dict(trusted_diff) if trusted_diff else missing_hash_cache_trusted_diff(),
        "core_accuracy_gates": [
            build_accuracy_gate(
                76,
                satisfied_checks=satisfied,
                evidence_refs=[
                    f"entry_count:{int(manifest.get('entry_count') or 0)}",
                    f"hit_count:{hit_count}",
                    f"miss_count:{miss_count}",
                    f"manifest_hash:{manifest.get('manifest_hash', '')}",
                    f"persistence_manifest_hash:{manifest.get('persistence_manifest_hash', '')}",
                    f"hash_cache_report_grade_validation_plan_hash:{validation_plan['validation_plan_hash']}",
                    f"hash_cache_report_grade_ready_slots:{validation_plan['ready_slot_count']}",
                    f"hash_cache_report_grade_blocking_slots:{validation_plan['blocking_slot_count']}",
                ],
            )
        ],
        "blockers": blockers,
    }


def hash_cache_report_grade_validation_plan(
    *,
    cache_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    manifest = dict(cache_manifest)
    policy = manifest.get("policy") if isinstance(manifest.get("policy"), Mapping) else {}
    persistence_manifest = (
        manifest.get("persistence_manifest") if isinstance(manifest.get("persistence_manifest"), Mapping) else {}
    )
    stats = manifest.get("stats") if isinstance(manifest.get("stats"), Mapping) else {}
    invalidation_proof = (
        manifest.get("invalidation_proof") if isinstance(manifest.get("invalidation_proof"), Mapping) else {}
    )
    key_policy = {
        "cache_key_fields": list(manifest.get("cache_key_fields") or []),
        "scope": str(policy.get("scope") or ""),
        "persistence_mode": str(policy.get("persistence_mode") or ""),
        "stale_entry_invalidation": str(policy.get("stale_entry_invalidation") or ""),
        "path_disclosure": str(policy.get("path_disclosure") or ""),
    }
    key_policy_hash = hashlib.sha256(json.dumps(key_policy, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()
    counter_profile = {
        "entries": int(manifest.get("entry_count") or 0),
        "events": int(manifest.get("event_count") or 0),
        "hits": int(stats.get("hits") or 0),
        "misses": int(stats.get("misses") or 0),
        "invalidations": int(stats.get("invalidations") or 0),
        "same_path_invalidation_events": int(invalidation_proof.get("same_path_invalidation_events") or 0),
    }
    counter_profile_hash = hashlib.sha256(json.dumps(counter_profile, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()
    snapshot_contract = {
        "snapshot_format": str(persistence_manifest.get("snapshot_format") or ""),
        "persistence_mode": str(persistence_manifest.get("persistence_mode") or ""),
        "content_address_key": str(persistence_manifest.get("content_address_key") or ""),
        "row_count": int(persistence_manifest.get("row_count") or 0),
        "export_import_contract_declared": bool(policy.get("export_import_contract_declared")),
    }
    snapshot_contract_hash = hashlib.sha256(
        json.dumps(snapshot_contract, sort_keys=True).encode("utf-8", "backslashreplace")
    ).hexdigest()
    ready_slots: list[dict[str, object]] = [
        {
            "slot_id": "hash-cache-run-manifest",
            "status": "ready",
            "evidence_ref": "hash_cache_manifest_hash",
            "evidence_hash": str(manifest.get("manifest_hash") or ""),
            "description": "File-scan outputs archive the hash cache manifest used for review.",
        },
        {
            "slot_id": "cache-key-policy",
            "status": "ready",
            "evidence_ref": "key_policy_hash",
            "evidence_hash": key_policy_hash,
            "description": "Path, size, mtime, inode, device, scope, and invalidation policy are fixed.",
        },
        {
            "slot_id": "hit-miss-invalidation-counters",
            "status": "ready",
            "evidence_ref": "counter_profile_hash",
            "evidence_hash": counter_profile_hash,
            "description": "Hit, miss, invalidation, entry, and event counts are preserved for cache review.",
        },
        {
            "slot_id": "content-addressed-persistence-rows",
            "status": "ready",
            "evidence_ref": "persistence_manifest_hash",
            "evidence_hash": str(manifest.get("persistence_manifest_hash") or ""),
            "description": "Explicit snapshots include SHA-256 content-addressed persistence rows.",
        },
        {
            "slot_id": "explicit-snapshot-export-import-contract",
            "status": "ready",
            "evidence_ref": "snapshot_contract_hash",
            "evidence_hash": snapshot_contract_hash,
            "description": "The manifest declares the snapshot profile and export/import persistence mode.",
        },
        {
            "slot_id": "same-path-invalidation-proof",
            "status": "ready",
            "evidence_ref": "invalidation_proof_hash",
            "evidence_hash": hashlib.sha256(json.dumps(invalidation_proof, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()
            if counter_profile["same_path_invalidation_events"]
            else "",
            "description": "Same-path stale entry invalidation evidence is hashed for regression review.",
        },
    ]
    blocking_slots: list[dict[str, object]] = [
        {
            "slot_id": "trusted-hash-cache-manifest",
            "status": "blocked",
            "blocker": HASH_CACHE_TRUSTED_DIFF_BLOCKER_76,
            "required_evidence": "independent trusted hash-cache manifest diff across hits, misses, and invalidations",
        },
        {
            "slot_id": "automatic-on-disk-cache",
            "status": "blocked",
            "blocker": "automatic-on-disk-cache-wiring-required",
            "required_evidence": "automatic startup/load/save cache store with safe invalidation and case-boundary controls",
        },
        {
            "slot_id": "large-case-hit-ratio",
            "status": "blocked",
            "blocker": "large-case-hit-ratio-validation-required",
            "required_evidence": "large-case replay proving hit ratio, saved wall time, and stale-cache safety",
        },
        {
            "slot_id": "cross-platform-cache-key-semantics",
            "status": "blocked",
            "blocker": "cross-platform-cache-key-semantics-required",
            "required_evidence": "Windows, macOS, and Linux path/mtime/inode/device semantics comparison",
        },
        {
            "slot_id": "content-addressed-lookup-mode",
            "status": "blocked",
            "blocker": "content-addressed-lookup-mode-required",
            "required_evidence": "lookup mode that can reuse hashes by trusted content address when path metadata changes safely",
        },
        {
            "slot_id": "multi-run-stale-cache-replay",
            "status": "blocked",
            "blocker": "multi-run-stale-cache-replay-required",
            "required_evidence": "multi-run corpus proving stale entries are invalidated without false cache hits",
        },
    ]
    move_unrecorded_slots(ready_slots, blocking_slots)
    trusted_status = str((trusted_diff or {}).get("status") or "missing")
    plan_core = {
        "profile_version": HASH_CACHE_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 76,
        "gap_id": HASH_CACHE_GAP_ID,
        "commercial_gap_ids": [HASH_CACHE_GAP_ID],
        "hash_cache_manifest_hash": str(manifest.get("manifest_hash") or ""),
        "cache_session_id": str(manifest.get("cache_session_id") or ""),
        "entry_count": counter_profile["entries"],
        "event_count": counter_profile["events"],
        "hit_count": counter_profile["hits"],
        "miss_count": counter_profile["misses"],
        "invalidation_count": counter_profile["invalidations"],
        "entries_head_hash": str(manifest.get("entries_head_hash") or ""),
        "events_head_hash": str(manifest.get("events_head_hash") or ""),
        "persistence_manifest_hash": str(manifest.get("persistence_manifest_hash") or ""),
        "persistence_row_head_hash": str(persistence_manifest.get("row_head_hash") or ""),
        "key_policy_hash": key_policy_hash,
        "counter_profile_hash": counter_profile_hash,
        "snapshot_contract_hash": snapshot_contract_hash,
        "explicit_snapshot_export_import": True,
        "automatic_on_disk_cache": False,
        "large_case_hit_ratio_validated": False,
        "trusted_hash_cache_diff_status": trusted_status,
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "blockers": list(HASH_CACHE_REPORT_GRADE_BLOCKERS),
        "commercial_claim_allowed": False,
        "ready_for_court_report": False,
        "report_use_warning": "Use as process-local hash-cache evidence with explicit snapshots only; do not claim automatic large-case cache acceleration until blocker slots are satisfied.",
    }
    validation_plan_hash = hashlib.sha256(json.dumps(plan_core, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()
    return {
        **plan_core,
        "validation_plan_hash": validation_plan_hash,
        "validation_plan_sha256": validation_plan_hash,
    }


def missing_hash_cache_trusted_diff() -> dict[str, object]:
    return {
        "status": "missing",
        "trusted_tool": None,
        "commercial_gap_ids": [HASH_CACHE_GAP_ID],
        "blocker": HASH_CACHE_TRUSTED_DIFF_BLOCKER_76,
        "required_trusted_tools": sorted(HASH_CACHE_TRUSTED_TOOLS),
    }


def build_hash_cache_trusted_diff(
    rapid_assessment: Mapping[str, object],
    trusted_assessment: Mapping[str, object],
    *,
    trusted_tool: str = "hash-cache-manifest",
) -> dict[str, object]:
    mismatches: list[dict[str, object]] = []
    for field in (
        "algorithms",
        "cache_session_id",
        "entry_count",
        "hit_count",
        "miss_count",
        "invalidation_count",
        "entries_head_hash",
        "events_head_hash",
        "persistence_manifest_hash",
    ):
        rapid_value = rapid_assessment.get(field)
        trusted_value = trusted_assessment.get(field)
        if rapid_value != trusted_value:
            mismatches.append({"field": field, "rapid": rapid_value, "trusted": trusted_value})
    rapid_manifest = rapid_assessment.get("hash_cache_manifest")
    trusted_manifest = trusted_assessment.get("hash_cache_manifest")
    if isinstance(rapid_manifest, Mapping) and isinstance(trusted_manifest, Mapping):
        for field in (
            "profile",
            "entry_count",
            "entries_head_hash",
            "events_head_hash",
            "persistence_manifest_hash",
            "manifest_hash",
        ):
            if rapid_manifest.get(field) != trusted_manifest.get(field):
                mismatches.append(
                    {
                        "field": f"hash_cache_manifest.{field}",
                        "rapid": rapid_manifest.get(field),
                        "trusted": trusted_manifest.get(field),
                    }
                )
    status = "pass" if trusted_assessment and not mismatches and trusted_tool in HASH_CACHE_TRUSTED_TOOLS else "fail"
    return {
        "status": status,
        "trusted_tool": trusted_tool,
        "commercial_gap_ids": [HASH_CACHE_GAP_ID],
        "compared_fields": [
            "algorithms",
            "cache_session_id",
            "entry_count",
            "hit_count",
            "miss_count",
            "invalidation_count",
            "hash_cache_manifest.profile",
            "hash_cache_manifest.entry_count",
            "hash_cache_manifest.entries_head_hash",
            "hash_cache_manifest.events_head_hash",
            "hash_cache_manifest.persistence_manifest_hash",
            "hash_cache_manifest.manifest_hash",
        ],
        "mismatches": mismatches,
        "blocker": None if status == "pass" else HASH_CACHE_TRUSTED_DIFF_BLOCKER_76,
    }
