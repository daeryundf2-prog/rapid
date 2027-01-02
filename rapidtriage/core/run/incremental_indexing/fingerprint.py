"""Evidence identity and the bounded input fingerprint of a run."""

from __future__ import annotations

import datetime as dt
import hashlib
import os
from collections import Counter
from collections.abc import Iterator, Mapping
from itertools import islice
from pathlib import Path

from ... import collection_index
from ...disk_image import discover_split_image_parts, is_raw_image_path
from ...e01 import discover_e01_segments, is_e01_path
from ...link_safe_walk import info_is_link, unopened_below
from ...local_paths import one_spelling
from ...provider_progress import (
    StageCancelled,
    raise_if_stage_cancelled,
    stage_tick,
)
from ...read_ahead import read_ahead
from ...stream_digest import update_digests
from ..constants import (
    DEFAULT_INCREMENTAL_HASH_MAX_BYTES,
    INCREMENTAL_INDEXING_GAP_ID,
    INCREMENTAL_TRUSTED_DIFF_BLOCKER_68,
)
from ..fingerprint_listing import fingerprint_metadata
from ..output_claim import file_edges_sha256, volume_serial
from ..performance import performance_commercial_uplift_evidence
from .manifests import (
    build_incremental_indexing_manifest,
    build_incremental_indexing_validation_plan,
    build_incremental_reuse_decision_manifest,
    incremental_indexing_assessment,
    incremental_indexing_core_accuracy_gates,
)
from .stage_json import _canonical_digest

_ListedFile = tuple[Path, int, int, float, str]
RUN_EVIDENCE_IDENTITY_PROFILE_VERSION = "run-evidence-identity-v1"


def build_run_evidence_identity(source_path: str, *, input_kind: str, scan_root: Path, source_state: str = "") -> dict[str, object]:
    """Which evidence a run read: the analyst's input path, its kind and the scanned root.

    An image/archive input also records the container file's size and
    mtime (its extracted tree lives under the output directory, so the scan
    root alone would not tell two images apart); an E01 or raw image records
    those of every file of its set, and ``source_state`` (:mod:`...evidence_state`), which also tells an image
    that was written to at the same size and time.
    """
    source = Path(source_path).expanduser()
    try:
        resolved = source.resolve()
    except OSError:
        resolved = source.absolute()
    identity: dict[str, object] = {
        "profile_version": RUN_EVIDENCE_IDENTITY_PROFILE_VERSION,
        "source_path": str(one_spelling(resolved)),
        "input_kind": input_kind,
        "scan_root": str(one_spelling(scan_root)),
    }
    try:
        if resolved.is_file():
            stat = resolved.stat()
            identity["source_size_bytes"] = stat.st_size
            identity["source_mtime_ns"] = int(stat.st_mtime_ns)
            if source_state:
                identity["source_state"] = source_state
            if parts := _image_parts(resolved):
                identity["source_parts"] = [[path.name, info.st_size, int(info.st_mtime_ns)] for path in parts for info in (path.stat(),)]
    except OSError:
        identity["source_stat_error"] = True
    return identity


def _image_parts(source: Path) -> list[Path]:
    """The files of an E01 or raw image; empty for a source whose files are not all known here, like a disk with a parent."""
    if is_e01_path(source):
        return discover_e01_segments(source)
    return discover_split_image_parts(source) if is_raw_image_path(source) else []


def build_run_input_fingerprint(
    root: Path,
    *,
    evidence_identity: Mapping[str, object] | None = None,
    max_files: int = collection_index.FINGERPRINT_FILE_LIMIT,
    max_content_hash_bytes: int = DEFAULT_INCREMENTAL_HASH_MAX_BYTES,
    live_listing: bool = False,
) -> dict[str, object]:
    """Build the bounded input fingerprint used for ``--resume`` decisions.

    Every file record carries ``relative_path``/``size_bytes``/``mtime_ns``
    plus a ``sha256``/``hash_status`` pair; each file up to
    ``max_content_hash_bytes`` is SHA-256 hashed into the ``fingerprint``
    digest together with ``evidence_identity``. A later ``--resume`` reuses
    outputs only when this fingerprint proves the same evidence bytes
    (``fingerprint_reuse_blockers``): files above the hash cap, unreadable
    files, folders that cannot be opened and a truncated scan leave the source identity unproven. A cancelled
    stage ends as such a truncated scan of the files hashed so far.

    The input of an image run is this tool's own copy of the image. Its bytes follow from the image
    files (``source_parts``), so past ``max_files`` the digest takes the path, size and time of every other
    file, and ``summary.image_copy_listing_complete`` says that it covers the whole copy.
    """
    effective_max_content_hash_bytes = 0 if live_listing else max_content_hash_bytes
    hasher = hashlib.sha256()
    identity = dict(evidence_identity or {})
    if identity:
        hasher.update(_canonical_digest(identity).encode("ascii"))
    scanned_files = 0
    total_size = 0
    latest_mtime = 0.0
    truncated = False
    file_records: list[dict[str, object]] = []
    hash_counts: Counter[str] = Counter()
    listed_only = 0
    listing_complete = False
    listing: dict[str, str | int] = {
        "backend": "walk", "reason": "cancelled before the listing finished", "requested": "live" if live_listing else "walk",
    }
    try:
        iterator, listing = fingerprint_metadata(root, live_listing, max_files)
        # WHY: The evidence walk uses directory entries to identify files;
        # iter_evidence_paths plus is_file() adds a stat per path that can cost
        # minutes on mounted volumes before collection starts.
        root_is_dir = root.is_dir()
        real_root = os.path.realpath(root) if root_is_dir else ""
        entries = iter(iterator)
        listing_ended = False

        def listed_files() -> Iterator[_ListedFile]:
            # WHY: the files listed before a directory failed belong to the evidence fingerprint; an error
            # raised while files are read ahead would drop those not yet recorded.
            nonlocal listing_ended
            try:
                for entry in entries:
                    if (item := _listed_file(entry, real_root)) is not None:
                        yield item
            except (OSError, StageCancelled):
                listing_ended = True

        def read_content(item: _ListedFile) -> tuple[str | None, str, str | None] | None:
            """``(digest, status, collection error)``; ``None`` once the stage is cancelled."""
            path, size_bytes = item[:2]
            try:
                raise_if_stage_cancelled()
                content_sha256, hash_status = hash_incremental_file_content(
                    path, size_bytes=size_bytes, max_content_hash_bytes=effective_max_content_hash_bytes
                )
            except StageCancelled:
                return None
            reason = collection_index.collection_error_for(path)
            return (None, "error", reason) if reason else (content_sha256, hash_status, None)

        for item, content in read_ahead(islice(listed_files(), max_files or None), read_content):
            stage_tick("입력 지문 계산 중 · 파일", scanned_files)
            if content is None:
                truncated = True
                break
            content_sha256, hash_status, reason = content
            path, size_bytes, mtime_ns, mtime, link_target = item
            relative = path.relative_to(root).as_posix() if root_is_dir else path.name
            normalized_relative = relative.replace("\\", "/")
            hash_counts[hash_status if hash_status in ("hashed", "error") else "skipped"] += 1
            hasher.update(_listing_bytes(normalized_relative, size_bytes, mtime_ns))
            if content_sha256:
                hasher.update(content_sha256.encode("ascii"))
            record: dict[str, object] = {
                "relative_path": normalized_relative,
                "relative_path_exact": relative,
                "size_bytes": size_bytes,
                "mtime_ns": mtime_ns,
                "sha256": content_sha256,
                "hash_status": hash_status,
            }
            if hash_status == "size-excluded" and size_bytes > DEFAULT_INCREMENTAL_HASH_MAX_BYTES and not identity.get("source_parts"):
                if edges := file_edges_sha256(path, size_bytes):
                    record["edges_sha256"] = edges
            if link_target:
                hasher.update(b"\0link\0" + link_target.lower().encode("utf-8", errors="replace"))
                record["link_target"] = link_target
            if reason:
                record["collection_error"] = reason
            file_records.append(record)
            scanned_files += 1
            total_size += size_bytes
            latest_mtime = max(latest_mtime, mtime)
        else:
            # Truncated only when a file exists beyond the limit: exactly
            # max_files files is a complete scan.
            if "source_parts" in identity and not listing_ended:
                for path, size_bytes, mtime_ns, _mtime, _link in listed_files():
                    raise_if_stage_cancelled()
                    stage_tick("입력 지문 계산 중 · 파일", scanned_files + listed_only)
                    hasher.update(_listing_bytes(path.relative_to(root).as_posix(), size_bytes, mtime_ns))
                    listed_only += 1
                listing_complete = not listing_ended
                truncated = listing_ended or listed_only > 0
            else:
                truncated = listing_ended or next(entries, None) is not None
    except (OSError, StageCancelled):
        truncated = True
    fingerprint_value = hasher.hexdigest()
    payload: dict[str, object] = {
        "command": "run-fingerprint",
        "listing": listing,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "root": str(root),
        "volume_serial": volume_serial(root),
        "fingerprint": fingerprint_value,
        "summary": {
            "scanned_file_count": scanned_files,
            "total_size_bytes": total_size,
            "latest_mtime_epoch": latest_mtime,
            "max_files": max_files,
            "truncated": truncated,
            "listed_only_file_count": listed_only,
            "image_copy_listing_complete": listing_complete,
            "unopened_folder_count": unopened_below(root),
            "content_hash_max_bytes": effective_max_content_hash_bytes,
            "content_hashed_file_count": hash_counts["hashed"],
            "content_hash_skipped_file_count": hash_counts["skipped"],
            "content_hash_error_count": hash_counts["error"],
            "commercial_gap_ids": [INCREMENTAL_INDEXING_GAP_ID],
            "commercial_grade_ready": False,
        },
        "content_hash_policy": {
            "profile_version": "incremental-content-hash-policy-v1",
            "hash_contents": not live_listing,
            "max_content_hash_bytes": effective_max_content_hash_bytes,
            "hash_algorithm": "sha256",
            "hashed_files": hash_counts["hashed"],
            "skipped_files": hash_counts["skipped"],
            "error_files": hash_counts["error"],
            "large_file_behavior": "metadata-fingerprint-only-when-size-exceeds-policy-limit",
            "commercial_claim_allowed": False,
        },
        "files": file_records,
        "evidence_identity": identity,
        "incremental_indexing_assessment": incremental_indexing_assessment(
            scanned_files=scanned_files,
            max_files=max_files,
            truncated=truncated,
            content_hashed_files=hash_counts["hashed"],
            content_skipped_files=hash_counts["skipped"],
        ),
        "core_accuracy_gates": incremental_indexing_core_accuracy_gates(
            scanned_files=scanned_files,
            max_files=max_files,
            truncated=truncated,
            fingerprint=fingerprint_value,
            reuse_disabled=False,
            content_hashed_files=hash_counts["hashed"],
        ),
        "commercial_uplift_evidence": performance_commercial_uplift_evidence(
            item_number=68,
            validation_ids=[
                "input fingerprint emitted",
                "path/size/mtime metadata captured",
                *(["bounded per-file content hashes captured"] if hash_counts["hashed"] else []),
                "truncation disclosure",
                "per-file reindex limitation warning",
            ],
            large_data_controls=[
                "bounded fingerprint prevents unsafe reuse when source metadata changes",
                "per-file SHA-256 records support changed-file reuse planning for files inside the hash policy",
                "resume disables reuse when the input fingerprint changes",
                "scan count, total bytes, latest mtime, and truncation status are persisted",
                "the evidence explicitly warns that this is not full large-file content-hash delta indexing",
            ],
            external_validation=[
                "full large-file content-hash per-file incremental reindexing",
                "large-case validation on changed multi-million-file evidence roots",
                INCREMENTAL_TRUSTED_DIFF_BLOCKER_68,
            ],
        ),
    }
    refresh_incremental_fingerprint_manifest(payload, reuse_disabled=False)
    return payload


def _listing_bytes(relative_path: str, size_bytes: int, mtime_ns: int) -> bytes:
    return f"{relative_path.lower()}{size_bytes}{mtime_ns}".encode("utf-8", errors="replace")


def _listed_file(entry: object, real_root: str) -> _ListedFile | None:
    """``(path, size, mtime_ns, mtime, link target)`` of a listed entry, ``None`` when it cannot be read.

    ``real_root`` is the resolved fingerprint root, empty when the root is a single file."""
    if not isinstance(entry, Path):
        path, size_bytes, mtime_ns, mtime = entry
        return path, size_bytes, mtime_ns, mtime, ""
    link_target = ""
    try:
        if real_root:
            # One lstat for a regular file (as one stat before); an in-root file link
            # WHY: (kept by both listings) also records its target as evidence metadata, so adding,
            # removing or retargeting an alias changes the fingerprint.
            stat = entry.lstat()
            if info_is_link(stat):
                stat = entry.stat()
                link_target = os.path.relpath(os.path.realpath(entry), real_root).replace("\\", "/")
        else:
            stat = entry.stat()
    except OSError:
        return None
    return entry, stat.st_size, int(stat.st_mtime_ns), stat.st_mtime, link_target


def refresh_incremental_fingerprint_manifest(payload: dict[str, object], *, reuse_disabled: bool) -> None:
    summary = payload.get("summary") if isinstance(payload.get("summary"), Mapping) else {}
    manifest = build_incremental_indexing_manifest(payload)
    decision_manifest = build_incremental_reuse_decision_manifest(payload, reuse_disabled=reuse_disabled)
    validation_plan = build_incremental_indexing_validation_plan(
        payload,
        manifest=manifest,
        decision_manifest=decision_manifest,
        reuse_disabled=reuse_disabled,
    )
    payload["incremental_indexing_manifest"] = manifest
    payload["incremental_reuse_decision_manifest"] = decision_manifest
    payload["incremental_indexing_report_grade_validation_plan"] = validation_plan
    payload["incremental_indexing_report_grade_validation_plan_hash"] = str(
        validation_plan.get("validation_plan_hash") or ""
    )
    payload["report_grade_ready_slot_count"] = int(validation_plan.get("ready_slot_count") or 0)
    payload["report_grade_blocking_slot_count"] = int(validation_plan.get("blocking_slot_count") or 0)
    payload["incremental_indexing_assessment"] = incremental_indexing_assessment(
        scanned_files=int(summary.get("scanned_file_count") or 0),
        max_files=int(summary.get("max_files") or 0),
        truncated=bool(summary.get("truncated")),
        content_hashed_files=int(summary.get("content_hashed_file_count") or 0),
        content_skipped_files=int(summary.get("content_hash_skipped_file_count") or 0),
        manifest_hash=str(manifest.get("manifest_hash") or ""),
        decision_manifest_hash=str(decision_manifest.get("manifest_hash") or ""),
        validation_plan=validation_plan,
    )
    payload["core_accuracy_gates"] = incremental_indexing_core_accuracy_gates(
        scanned_files=int(summary.get("scanned_file_count") or 0),
        max_files=int(summary.get("max_files") or 0),
        truncated=bool(summary.get("truncated")),
        fingerprint=str(payload.get("fingerprint") or ""),
        reuse_disabled=reuse_disabled,
        content_hashed_files=int(summary.get("content_hashed_file_count") or 0),
        manifest_hash=str(manifest.get("manifest_hash") or ""),
        decision_manifest_hash=str(decision_manifest.get("manifest_hash") or ""),
        validation_plan=validation_plan,
    )


def hash_incremental_file_content(
    path: Path,
    *,
    size_bytes: int,
    max_content_hash_bytes: int,
) -> tuple[str | None, str]:
    if max_content_hash_bytes <= 0:
        return None, "disabled"
    if size_bytes > max_content_hash_bytes:
        return None, "size-excluded"
    digest = hashlib.sha256()
    try:
        if collection_index.index_for(path) is not None:
            cached = collection_index.indexed_hashes(path, path.stat())
            if cached is not None:
                return cached["sha256"], "hashed"
        with collection_index.open_content(path) as handle:
            update_digests(handle, digest, before_update=raise_if_stage_cancelled)
    except OSError:
        return None, "error"
    return digest.hexdigest(), "hashed"
