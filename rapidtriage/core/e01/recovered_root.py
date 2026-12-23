"""Manifest and fingerprint of the files recovered from an image."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Iterator, Mapping
from pathlib import Path

from ..audit import compute_sha256
from ..e01_extract_engine import E01_CATALOG_FILE_NAME
from ..e01_lazy import lazy_requested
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
    visited_count = 0
    hashed_count = 0
    skipped_large_count = 0
    error_count = 0
    truncated = False
    for path in _files_in_fixed_order(root):
        if not path.is_file():
            continue
        if visited_count >= max_files:
            truncated = True
            break
        visited_count += 1
        try:
            stat = path.stat()
        except OSError as exc:
            error_count += 1
            entries.append(
                {
                    "relative_path": str(path.relative_to(root)),
                    "hash_status": "stat-error",
                    "error": str(exc),
                }
            )
            continue
        total_size += stat.st_size
        row: dict[str, object] = {
            "relative_path": str(path.relative_to(root)),
            "size": stat.st_size,
            "mtime_ns": stat.st_mtime_ns,
        }
        cataloged_digest = cataloged.get(path.relative_to(root).as_posix())
        if stat.st_size <= max_hash_bytes and cataloged_digest is not None and cataloged_digest[0] == stat.st_size:
            row["sha256"] = cataloged_digest[1]
            row["hash_status"] = "computed"
            hashed_count += 1
        elif stat.st_size <= max_hash_bytes:
            try:
                row["sha256"] = compute_sha256(path)
                row["hash_status"] = "computed"
                hashed_count += 1
            except OSError as exc:
                row["hash_status"] = "hash-error"
                row["error"] = str(exc)
                error_count += 1
        else:
            row["hash_status"] = "skipped-large-file"
            row["hash_limit_bytes"] = max_hash_bytes
            skipped_large_count += 1
        entries.append(row)
    return {
        "profile_version": "e01-recovered-root-manifest-v1",
        "root": str(root),
        "max_files": max_files,
        "max_hash_bytes": max_hash_bytes,
        "visited_file_count": visited_count,
        "hashed_file_count": hashed_count,
        "skipped_large_file_count": skipped_large_count,
        "error_count": error_count,
        "total_size_bytes": total_size,
        "truncated": truncated,
        "files": entries,
    }
