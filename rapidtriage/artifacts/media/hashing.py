"""Digest queue that reads each media source once, in caller order."""

from __future__ import annotations

import contextlib
from collections.abc import Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from itertools import islice
from pathlib import Path

from ...core.hash_cache import (
    HASH_ALGORITHMS,
    PrefetchedHashes,
    compute_hashes_cached,
    prefetch_hashes,
)
from .constants import (
    AUDIO_EXTENSIONS,
    MEDIA_HASH_ALGORITHMS_BY_PROFILE,
    MEDIA_HASH_PROFILES,
    MEDIA_HASH_WORKERS,
)


def media_hash_algorithms(path: Path, profile: str) -> tuple[str, ...]:
    if path.suffix.lower() in AUDIO_EXTENSIONS:
        return HASH_ALGORITHMS
    return MEDIA_HASH_ALGORITHMS_BY_PROFILE[profile]


class _MediaHashQueue:
    def __init__(self, pool: ThreadPoolExecutor, profile: str) -> None:
        if profile not in MEDIA_HASH_PROFILES:
            raise ValueError(f"Unknown media hash profile: {profile}")
        self.pool = pool
        self.profile = profile
        # WHY: Windows Path equality folds case even where differently cased evidence files coexist.
        self.jobs: dict[str, PrefetchedHashes | None] = {}

    def hashes(self, path: Path, *, sidecar: bool = False) -> dict[str, str]:
        algorithms = HASH_ALGORITHMS if sidecar else media_hash_algorithms(path, self.profile)
        return compute_hashes_cached(path, algorithms=algorithms, prefetched=self.jobs.get(str(path)))

    def ordered(self, paths: Iterable[Path], posters: set[Path]) -> Iterator[tuple[Path, dict[str, str]]]:
        for path in self.ordered_paths(paths, {str(poster) for poster in posters}):
            yield path, self.hashes(path)

    def ordered_paths(self, paths: Iterable[Path], posters: set[str]) -> Iterator[Path]:
        sources = iter(paths)
        while batch := list(islice(sources, MEDIA_HASH_WORKERS * 8)):
            for path in batch:
                algorithms = HASH_ALGORITHMS if str(path) in posters else media_hash_algorithms(path, self.profile)
                self.jobs[str(path)] = prefetch_hashes(path, self.pool, algorithms)
            yield from batch
            self.jobs.clear()


@contextlib.contextmanager
def _media_hash_queue(profile: str) -> Iterator[_MediaHashQueue]:
    pool = ThreadPoolExecutor(max_workers=MEDIA_HASH_WORKERS)
    try:
        yield _MediaHashQueue(pool, profile)
    finally:
        # WHY: On early close, queued evidence reads would compute digests no caller will consume.
        pool.shutdown(cancel_futures=True)


def iter_media_hashes(
    paths: Iterable[Path], *, media_hash_profile: str = "evidence"
) -> Iterator[tuple[Path, dict[str, str]]]:
    """Read each source once for its digests, yielding in caller order."""
    with _media_hash_queue(media_hash_profile) as queue:
        yield from queue.ordered(paths, set())
