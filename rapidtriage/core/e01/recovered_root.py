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
from ..e01_extract_engine import E01_CATALOG_FILE_NAME
from ..e01_lazy import lazy_requested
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


def _catalog_digests(root: Path) -> dict[str, tuple[int, str]]:
    """``{relative path: (size, sha256)}`` from the catalog pass beside an on-demand tree: the
    digest of the bytes the tree serves, read once from the image, so the manifest need not read
    each file back through the Projected File System."""
    path = root.parent / E01_CATALOG_FILE_NAME
    digests: dict[str, tuple[int, str]] = {}
    try:
        with path.open("rb") as stream:
            for line in stream:
                row = json.loads(line)
                if row.get("error") is None and not row.get("hash_skipped") and row.get("sha256"):
                    digests[str(row["path"])] = (int(row["size"]), str(row["sha256"]))
    except (OSError, ValueError):
        return {}
    return digests


def build_recovered_root_manifest(
    root: Path,
    *,
    max_files: int = 5000,
    max_hash_bytes: int = DIRECT_IMAGE_HASH_LIMIT_BYTES,
) -> dict[str, object]:
    entries: list[dict[str, object]] = []
    cataloged = _catalog_digests(root) if lazy_requested() else {}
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
        cataloged_digest = cataloged.get(path.relative_to(root).as_posix())
        if cataloged_digest is not None and cataloged_digest[0] == stat.st_size:
            return {**row, "sha256": cataloged_digest[1], "hash_status": "computed"}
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
