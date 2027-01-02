"""Manifest and fingerprint of the files recovered from an image."""

from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from collections.abc import Iterator, Mapping
from itertools import islice
from pathlib import Path

from ..audit import compute_sha256
from ..e01_lazy import TreePlan
from ..on_demand_open import is_tree
from ..read_ahead import read_ahead
from .contract import DIRECT_IMAGE_HASH_LIMIT_BYTES


def recovered_inventory_fingerprint(manifest: Mapping[str, object]) -> dict[str, object]:
    """Fingerprint the current recovered-file inventory for checkpoint binding."""
    files = manifest.get("files") if isinstance(manifest.get("files"), list) else []
    rows = []
    for entry in files:
        if not isinstance(entry, Mapping):
            continue
        rows.append(
            {
                "relative_path": str(entry.get("relative_path") or ""),
                "size": int(entry.get("size") or 0),
                "sha256": str(entry.get("sha256") or ""),
                "hash_status": str(entry.get("hash_status") or ""),
            }
        )
    canonical = json.dumps(sorted(rows, key=lambda row: row["relative_path"]), sort_keys=True)
    unhashed = sum(1 for row in rows if not row["sha256"])
    return {
        "profile_version": "recovered-inventory-fingerprint-v1",
        "file_count": len(rows),
        "unhashed_file_count": unhashed,
        "covers_all_file_bytes": bool(rows) and unhashed == 0,
        "fingerprint_sha256": hashlib.sha256(canonical.encode("utf-8", "backslashreplace")).hexdigest(),
    }


def _files_in_fixed_order(root: Path) -> Iterator[Path]:
    """Files under ``root`` depth first with names sorted, not in the order the output file
    system lists them: where that is creation order (exFAT, tmpfs), the manifest's first
    ``max_files`` entries would otherwise depend on the extraction engine and its copy threads."""
    for top, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(files):
            yield Path(top) / name


def build_recovered_root_manifest(
    root: Path,
    *,
    max_files: int = 5000,
    max_hash_bytes: int = DIRECT_IMAGE_HASH_LIMIT_BYTES,
) -> dict[str, object]:
    entries: list[dict[str, object]] = []
    plan = TreePlan(root) if is_tree(root) else None
    total_size = 0
    counts: Counter[str] = Counter()

    def describe(path: Path) -> dict[str, object]:
        try:
            stat = path.stat()
        except OSError as exc:
            return {"relative_path": str(path.relative_to(root)), "hash_status": "stat-error", "error": str(exc)}
        row: dict[str, object] = {
            "relative_path": str(path.relative_to(root)),
            "size": stat.st_size,
            "mtime_ns": stat.st_mtime_ns,
        }
        if stat.st_size > max_hash_bytes:
            return {**row, "hash_status": "skipped-large-file", "hash_limit_bytes": max_hash_bytes}
        planned = None if plan is None else plan.content(path)
        if planned is not None and planned.hashes is not None and planned.size == stat.st_size:
            return {**row, "sha256": planned.hashes[2], "hash_status": "computed"}
        try:
            return {**row, "sha256": compute_sha256(path), "hash_status": "computed"}
        except OSError as exc:
            return {**row, "hash_status": "hash-error", "error": str(exc)}

    files = (path for path in _files_in_fixed_order(root) if path.is_file())
    for _path, row in read_ahead(islice(files, max_files), describe):
        counts[str(row["hash_status"])] += 1
        total_size += int(row.get("size") or 0)  # type: ignore[call-overload]
        entries.append(row)
    truncated = next(files, None) is not None
    if plan is not None:
        plan.close()
    return {
        "profile_version": "e01-recovered-root-manifest-v1",
        "root": str(root),
        "max_files": max_files,
        "max_hash_bytes": max_hash_bytes,
        "visited_file_count": len(entries),
        "hashed_file_count": counts["computed"],
        "skipped_large_file_count": counts["skipped-large-file"],
        "error_count": counts["stat-error"] + counts["hash-error"],
        "total_size_bytes": total_size,
        "truncated": truncated,
        "files": entries,
    }
