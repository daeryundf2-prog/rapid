"""Hash-identical file groups."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping, Sequence
from pathlib import Path

from .. import collection_index
from ..hash_cache import HASH_ALGORITHMS, compute_hashes_cached, store_hashes
from ..models import FileCandidate
from ..provider_progress import StageCancelled, stage_tick

DEDUPLICATE_CONTENT_GAP_ID = "#77"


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
    skipped_cancelled = 0
    hash_errors = 0
    to_hash = sum(len(bucket) for size, bucket in size_buckets.items() if len(bucket) > 1 and size <= max_hash_bytes)
    for size, bucket in size_buckets.items():
        if len(bucket) < 2:
            continue
        if size > max_hash_bytes:
            skipped_large += len(bucket)
            continue
        for candidate in bucket:
            if stage_tick("중복 파일 해시 계산 중 · 파일", hashed_count, to_hash):
                skipped_cancelled += 1
                continue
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
            except StageCancelled:
                skipped_cancelled += 1
                continue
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
        group_fingerprint = hashlib.sha256(json.dumps(group_core, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()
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
                "truncated": bool(skipped_cap or skipped_cancelled or (max_groups and total_groups > max_groups)),
            }
        )
        if skipped_cancelled:
            stats["skipped_cancelled_file_count"] = skipped_cancelled
    return groups
