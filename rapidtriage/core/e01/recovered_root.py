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


def recovered_inventory_fingerprint(manifest: Mapping[str, object], *, whole_tree: bool = True) -> dict[str, object]:
    """Fingerprint the current recovered-file inventory for checkpoint binding.

    ``whole_tree``: read the files past the limits of ``manifest`` too. Only a Sleuth Kit result is ever reused, so the built-in
    readers do not read their copies once more for it."""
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
    if whole_tree and (manifest.get("truncated") or manifest.get("skipped_large_file_count")) and manifest.get("root"):
        return _whole_tree_fingerprint(Path(str(manifest["root"])), {str(row["relative_path"]): str(row["sha256"]) for row in rows if row["sha256"]})
    canonical = json.dumps(sorted(rows, key=lambda row: row["relative_path"]), sort_keys=True)
    unhashed = sum(1 for row in rows if not row["sha256"])
    return {
        "profile_version": "recovered-inventory-fingerprint-v1",
        "file_count": len(rows),
        "unhashed_file_count": unhashed,
        "covers_all_file_bytes": bool(rows) and unhashed == 0 and not manifest.get("truncated") and not manifest.get("error_count"),
        "fingerprint_sha256": hashlib.sha256(canonical.encode("utf-8", "backslashreplace")).hexdigest(),
    }


def _whole_tree_fingerprint(root: Path, known: Mapping[str, str]) -> dict[str, object]:
    """Digest of every file below ``root``, also those past the limits of the manifest; ``known`` are the digests it has."""

    def digest_of(path: Path) -> str:
        try:
            return known.get(str(path.relative_to(root))) or compute_sha256(path)
        except OSError:
            return ""

    digest = hashlib.sha256()
    count = unread = 0
    failures: list[OSError] = []
    for path, value in read_ahead(_files_in_fixed_order(root, failures), digest_of):
        digest.update(json.dumps([str(path.relative_to(root)), value]).encode())
        count += 1
        unread += not value
    return {
        "profile_version": "recovered-inventory-fingerprint-v2",
        "file_count": count,
        "unhashed_file_count": unread,
        "covers_all_file_bytes": bool(count) and not unread and not failures,
        "fingerprint_sha256": digest.hexdigest(),
    }


def recovered_tree_matches(checkpoint: Mapping[str, object], root: Path) -> bool:
    """Whether ``root`` still holds what the extraction recorded.

    WHY: evidence: a file that a virus scanner blocks cannot be read at either time; it says nothing against the other copies."""
    expected = checkpoint.get("recovered_inventory_fingerprint")
    saved = checkpoint.get("recovered_root_manifest")
    if not isinstance(expected, Mapping) or not isinstance(saved, Mapping) or not root.is_dir() or not any(root.iterdir()):
        return False
    if expected.get("profile_version") == "recovered-inventory-fingerprint-v1" and (
        saved.get("truncated") or saved.get("skipped_large_file_count")
    ):
        return False
    manifest = build_recovered_root_manifest(root)
    current = recovered_inventory_fingerprint(manifest)
    return all(current[key] == expected.get(key) for key in ("profile_version", "file_count", "fingerprint_sha256")) and int(
        str(manifest["error_count"])
    ) == int(str(saved.get("error_count") or 0))


def _files_in_fixed_order(root: Path, failures: list[OSError]) -> Iterator[Path]:
    """Files under ``root`` depth first with names sorted, not in the order the output file
    system lists them: where that is creation order (exFAT, tmpfs), the manifest's first
    ``max_files`` entries would otherwise depend on the extraction engine and its copy threads."""
    for top, dirs, files in os.walk(root, onerror=failures.append):
        dirs.sort()
        for name in dirs:
            directory = Path(top) / name
            if directory.is_symlink():
                failures.append(OSError(str(directory)))
        for name in sorted(files):
            path = Path(top) / name
            if path.is_symlink() or not path.is_file():
                failures.append(OSError(str(path)))
                continue
            yield path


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

    failures: list[OSError] = []
    files = _files_in_fixed_order(root, failures)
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
        "error_count": len(failures) + counts["stat-error"] + counts["hash-error"],
        "total_size_bytes": total_size,
        "truncated": truncated,
        "files": entries,
    }
