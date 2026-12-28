"""Evidence-level incremental ingest for run checkpoint/resume (R-7c).

The stage-level checkpoint contract reuses a whole JSON stage output only when
the persisted input fingerprint proves the same evidence and source bytes. This
module adds a bounded per-file delta layer on top of that contract: when the
fingerprint changes and ``--resume`` is requested, files whose content hash is
unchanged keep their prior artifact rows, and added/changed files (and files
whose identity cannot be proven by a content hash) are recollected inside a
materialized delta-scope directory. Removed files drop their prior rows.

Run profiles are unchanged; the delta layer only engages when a previous
fingerprint with per-file records exists for the same evidence identity and
resolved root.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
import os
import shutil
import unicodedata
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from .artifact_store import ArtifactIdAllocator, stable_artifact_id
from .collector_errors import parser_error_reason_summary
from .docs import write_result
from .eventlog_channels import CHANNEL_COUNTS_KEY, EVENTLOG_KIND, ChannelCounter
from .files import (
    DEDUPLICATE_CONTENT_GAP_ID,
    bind_fuzzy_comparison_coverage,
    duplicate_detection_assessment,
)
from .hash_cache import invalidate_hash_cache_paths
from .mediascan_engine import image_row_id
from .zip_members import ARCHIVED_SOURCE_SEPARATOR

__all__ = [
    "EVIDENCE_DELTA_MANIFEST_NAME",
    "EVIDENCE_DELTA_PROFILE_VERSION",
    "EVIDENCE_DELTA_SCOPE_DIR_NAME",
    "EVIDENCE_DELTA_SCOPE_MANIFEST_NAME",
    "EvidenceDeltaContext",
    "NeedsSourceTree",
    "artifact_record_relative_path",
    "build_evidence_delta",
    "build_evidence_delta_manifest",
    "fingerprint_file_index",
    "materialize_delta_scope",
    "media_delta_needs_source_tree",
    "merge_delta_artifact_payload",
    "merge_delta_files_payload",
    "qualify_legacy_delta_report",
    "remove_delta_scope",
    "rewrite_scoped_paths",
    "scope_holds_source",
]

EVIDENCE_DELTA_MANIFEST_NAME = "rapidtriage-run-evidence-delta.json"
EVIDENCE_DELTA_SCOPE_DIR_NAME = "incremental-delta-scope"
EVIDENCE_DELTA_SCOPE_MANIFEST_NAME = "rapidtriage-incremental-delta-scope.json"
EVIDENCE_DELTA_PROFILE_VERSION = "evidence-delta-ingest-v1"
EVIDENCE_DELTA_MAX_SCOPE_FILES = 5000
_EVIDENCE_DELTA_LIST_CAP = 1000


@dataclass(frozen=True)
class EvidenceDeltaContext:
    """Resolved per-file delta between the previous and current fingerprints."""

    scope_root: Path
    source_root: Path
    scope_file_count: int
    added: frozenset[str]
    removed: frozenset[str]
    changed: frozenset[str]
    unchanged: frozenset[str]
    files_delta_enabled: bool
    artifacts_delta_enabled: bool
    blockers: tuple[str, ...]
    scope_manifest: Mapping[str, object]
    previous_fingerprint: str = ""

    def previous_binding(self, current: Mapping[str, str]) -> dict[str, str]:
        """Only rows from the snapshot this delta was calculated against can be merged."""
        return {**current, "input_fingerprint": self.previous_fingerprint}


def media_delta_needs_source_tree(delta: EvidenceDeltaContext) -> bool:
    """Recollect media when the delta scope would separate a row from its sidecars."""
    from ..artifacts.media import (
        AV_EXTENSIONS,
        IMAGE_EXTENSIONS,
        MEDIA_EXTENSIONS,
        media_sidecar_candidates,
    )

    modified = delta.added | delta.changed
    if any(Path(name).suffix.lower() in AV_EXTENSIONS for name in modified):
        return True

    # WHY: A possible alias on a case- or normalization-insensitive volume only
    # invalidates evidence reuse; the collector links the actual files in the source tree.
    def lookup_key(path: Path) -> str:
        return unicodedata.normalize("NFC", path.as_posix()).casefold()

    changed_paths = [Path(name) for name in modified | delta.removed]
    changed_keys = {lookup_key(path) for path in changed_paths}
    changed_dirs = {lookup_key(path.parent) for path in changed_paths}
    # WHY: A changed still image can still depend on unchanged OCR or translation artifacts.
    required_sidecars = {
        lookup_key(candidate)
        for name in modified if (path := Path(name)).suffix.lower() in MEDIA_EXTENSIONS
        for candidate in media_sidecar_candidates(path)
    }
    # WHY: A stem-only OCR artifact belongs to an image only if no other image shares
    # the stem (media.load_ocr_sidecar); removing one image can reassign the artifact.
    removed_image_stems = {
        lookup_key(path.with_suffix(""))
        for name in delta.removed if (path := Path(name)).suffix.lower() in IMAGE_EXTENSIONS
    }
    for name in delta.unchanged:
        path = Path(name)
        if lookup_key(path) in required_sidecars:
            return True
        if path.suffix.lower() in IMAGE_EXTENSIONS and lookup_key(path.with_suffix("")) in removed_image_stems:
            return True
        if path.suffix.lower() in MEDIA_EXTENSIONS and lookup_key(path.parent) in changed_dirs:
            if any(lookup_key(candidate) in changed_keys for candidate in media_sidecar_candidates(path)):
                return True
    return False


def fingerprint_file_index(payload: Mapping[str, object]) -> dict[str, Mapping[str, object]]:
    records = payload.get("files")
    if not isinstance(records, list):
        return {}
    indexed: dict[str, Mapping[str, object]] = {}
    for record in records:
        if not isinstance(record, Mapping):
            continue
        relative_path = str(record.get("relative_path_exact") or record.get("relative_path") or "")
        if relative_path:
            indexed[relative_path] = record
    return indexed


def has_ambiguous_legacy_paths(payload: Mapping[str, object]) -> bool:
    return os.sep != "\\" and any(
        isinstance(row, Mapping) and "relative_path_exact" not in row and "/" in str(row.get("relative_path") or "")
        for row in payload.get("files") or ()
    )


def _fingerprint_summary(payload: Mapping[str, object]) -> Mapping[str, object]:
    summary = payload.get("summary")
    return summary if isinstance(summary, Mapping) else {}


def build_evidence_delta(
    previous_fingerprint: Mapping[str, object],
    current_fingerprint: Mapping[str, object],
) -> dict[str, object]:
    """Diff two run input fingerprints into per-file delta sets.

    Prior rows are only reusable for the same evidence (``evidence_identity``)
    and for files whose content hash matches on both sides; a file without a
    content hash on either side (above the hash cap, unreadable, or a
    metadata-only fingerprint) cannot prove it is unchanged and is collected
    again (listed in ``metadata_only``). So is a file whose content is the same
    but whose modification time is not: its rows show the time.
    """
    blockers: list[str] = []
    previous_files = fingerprint_file_index(previous_fingerprint)
    current_files = fingerprint_file_index(current_fingerprint)
    previous_root = str(previous_fingerprint.get("root") or "")
    current_root = str(current_fingerprint.get("root") or "")
    previous_truncated = bool(_fingerprint_summary(previous_fingerprint).get("truncated"))
    current_truncated = bool(_fingerprint_summary(current_fingerprint).get("truncated"))
    if not previous_files:
        blockers.append("previous fingerprint has no per-file records")
    if not current_files:
        blockers.append("current fingerprint has no per-file records")
    if not previous_root or previous_root != current_root:
        blockers.append("fingerprinted input root changed between runs")
    if has_ambiguous_legacy_paths(previous_fingerprint):
        blockers.append("previous fingerprint did not distinguish literal backslashes from directory separators")
    if previous_truncated or current_truncated:
        blockers.append("fingerprint scan truncated; per-file delta is unsafe")
    previous_identity = previous_fingerprint.get("evidence_identity")
    if not isinstance(previous_identity, Mapping) or not previous_identity:
        blockers.append("previous fingerprint records no evidence identity")
    elif dict(previous_identity) != dict(current_fingerprint.get("evidence_identity") or {}):
        blockers.append("evidence identity changed between runs")

    added = sorted(path for path in current_files if path not in previous_files)
    removed = sorted(path for path in previous_files if path not in current_files)
    # WHY: an evidence folder that could not be listed now hides its files; they are not known to be removed, and their rows can
    # neither be reused nor dropped, so the run collects everything again as a first run would.
    listing = current_fingerprint.get("listing")
    unlisted_dirs = sorted(str(path) for path in (listing.get("unreadable_directories") if isinstance(listing, Mapping) else None) or [])
    unlisted: list[str] = []
    if unlisted_dirs:
        hidden = tuple(f"{folder}/" for folder in unlisted_dirs)
        unlisted = [path for path in removed if "" in unlisted_dirs or path.startswith(hidden)]
        removed = [path for path in removed if not ("" in unlisted_dirs or path.startswith(hidden))]
        blockers.append(f"{len(unlisted_dirs)} folder(s) of the evidence could not be listed; full recollection")
    changed: list[str] = []
    unchanged: list[str] = []
    metadata_only: list[str] = []
    for path in sorted(set(previous_files).intersection(current_files)):
        previous = previous_files[path]
        current = current_files[path]
        previous_hash = str(previous.get("sha256") or "")
        current_hash = str(current.get("sha256") or "")
        if previous_hash and current_hash:
            if previous_hash == current_hash and previous.get("mtime_ns") == current.get("mtime_ns"):
                unchanged.append(path)
            else:
                changed.append(path)
            continue
        # No content hash on one side: identity unproven, collect the file again.
        changed.append(path)
        metadata_only.append(path)

    scope_paths = sorted(set(added) | set(changed))
    if len(scope_paths) > EVIDENCE_DELTA_MAX_SCOPE_FILES:
        blockers.append("changed-file scope exceeds the evidence delta cap")

    # WHY: SQLite visits can exist only in a WAL. Reusing the database's rows
    # after a sidecar change, or reading a changed database without its stable
    # sidecars, would describe a different snapshot from the source tree.
    sqlite_suffixes = ("-wal", "-shm", "-journal")
    stable = {unicodedata.normalize("NFC", path).casefold() for path in unchanged}
    for path in scope_paths + removed:
        key = unicodedata.normalize("NFC", path).casefold()
        if (key.endswith(sqlite_suffixes) and key.rpartition("-")[0] in stable) or any(
            key + suffix in stable for suffix in sqlite_suffixes
        ):
            blockers.append("per-file delta would split a SQLite database and its sidecars")
            break

    return {
        "profile_version": EVIDENCE_DELTA_PROFILE_VERSION,
        "usable": not blockers,
        "blockers": blockers,
        "previous_fingerprint": str(previous_fingerprint.get("fingerprint") or ""),
        "current_fingerprint": str(current_fingerprint.get("fingerprint") or ""),
        "fingerprinted_root": current_root,
        "counts": {
            "added": len(added),
            "removed": len(removed),
            "unlisted": len(unlisted),
            "changed": len(changed),
            "unchanged": len(unchanged),
            "metadata_only": len(metadata_only),
            "scope": len(scope_paths),
        },
        "added": added,
        "removed": removed,
        # WHY: whether evidence files of the earlier run below a folder this run could not list are present or removed is not known.
        "unlisted": unlisted,
        "unlisted_directories": unlisted_dirs,
        "changed": changed,
        "metadata_only": metadata_only[:_EVIDENCE_DELTA_LIST_CAP],
        "unchanged_sample": unchanged[:50],
        "scope_paths": scope_paths,
        "unchanged_paths": unchanged,
        "delta_model": "unchanged rows reused; added/changed files recollected inside a materialized scope directory",
        "commercial_claim_allowed": False,
    }


def materialize_delta_scope(
    source_root: Path,
    scope_dir: Path,
    scope_paths: Sequence[str],
    *,
    max_files: int = EVIDENCE_DELTA_MAX_SCOPE_FILES,
) -> dict[str, object]:
    """Copy changed/added files into a dedicated scope directory.

    The scope manifest is written next to the scope directory, never inside it,
    so artifact collectors scanning the scope root never ingest the manifest.
    """
    scope_dir = scope_dir.expanduser().resolve()
    source_root = source_root.expanduser().resolve()
    if scope_holds_source(scope_dir, source_root):
        # WHY: the rmtree below would delete the evidence itself when the input root lies in the scope folder.
        raise ValueError(f"the evidence root {source_root} lies inside the delta scope folder {scope_dir}")
    if scope_dir.exists():
        shutil.rmtree(scope_dir)
    scope_dir.mkdir(parents=True, exist_ok=True)
    try:
        entries, skipped, truncated = _copy_delta_scope_files(source_root, scope_dir, scope_paths, max_files=max_files)
        manifest = {
            "command": "evidence-delta-scope",
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "source_root": str(source_root),
            "scope_root": str(scope_dir),
            "file_count": len(entries),
            "truncated": truncated,
            "entries": entries,
            "skipped": skipped,
            "commercial_claim_allowed": False,
        }
        write_result(manifest, scope_dir.parent / EVIDENCE_DELTA_SCOPE_MANIFEST_NAME)
    except BaseException:
        # WHY: the run records the scope for removal only after this returns, so a second Ctrl+C during a long copy
        # or a full disk at the manifest would leave copies of changed evidence (and a half file) in the output.
        shutil.rmtree(scope_dir, ignore_errors=True)
        raise
    return manifest


def _copy_delta_scope_files(
    source_root: Path, scope_dir: Path, scope_paths: Sequence[str], *, max_files: int
) -> tuple[list[dict[str, object]], list[dict[str, str]], bool]:
    """``(entries, skipped, truncated)`` of copying ``scope_paths`` from ``source_root`` into ``scope_dir``."""
    entries: list[dict[str, object]] = []
    skipped: list[dict[str, str]] = []
    for relative_path in scope_paths:
        if len(entries) >= max_files:
            return entries, skipped, True
        rel = Path(str(relative_path))
        if rel.is_absolute() or ".." in rel.parts:
            skipped.append({"relative_path": str(relative_path), "reason": "unsafe-path"})
            continue
        source = source_root / rel
        destination = scope_dir / rel
        if not source.is_file():
            skipped.append({"relative_path": str(relative_path), "reason": "missing"})
            continue
        destination.parent.mkdir(parents=True, exist_ok=True)
        # WHY: a hard link bumps the evidence file's link count and ctime (read as a "metadata changed" event)
        # and leaves later writes to the scoped path landing in the evidence itself.
        try:
            shutil.copy2(source, destination)
        except OSError:
            # WHY: a copy that failed midway leaves a truncated file the collectors would read and report under
            # the real evidence path while the manifest says copy-failed.
            with contextlib.suppress(OSError):
                destination.unlink(missing_ok=True)
            skipped.append({"relative_path": str(relative_path), "reason": "copy-failed"})
            continue
        # WHY: The rebuilt scope path repeats the previous resume's path, size and mtime (copy2 of an mtime-preserving
        # rewrite) and can reuse its freed inode, so its cached digest may describe earlier bytes.
        invalidate_hash_cache_paths((destination,))
        try:
            size_bytes = destination.stat().st_size
        except OSError:
            size_bytes = 0
        entries.append(
            {
                "relative_path": str(relative_path),
                "size_bytes": size_bytes,
                "link_kind": "copy",
            }
        )
    return entries, skipped, False


def scope_holds_source(scope_dir: Path, source_root: Path) -> bool:
    """Whether the evidence root is the delta scope folder or lies below it."""
    scope = scope_dir.expanduser().resolve()
    source = source_root.expanduser().resolve()
    return source == scope or scope in source.parents


def remove_delta_scope(context: EvidenceDeltaContext) -> None:
    """Delete the copy of the changed evidence this run made; the merged rows already point back to the source root."""
    if scope_holds_source(context.scope_root, context.source_root):
        return
    # WHY: the scope held a full copy of every changed evidence file until the next resume replaced it; a busy file left
    # behind (Windows) is scratch the next delta run deletes before copying again.
    shutil.rmtree(context.scope_root, ignore_errors=True)


def _relative_to_root(path_value: object, source_root: Path) -> str | None:
    # A trailing space is part of a POSIX filename, just like a literal backslash.
    text = str(path_value or "")
    if not text:
        return None
    candidate = Path(text)
    if candidate.is_absolute():
        try:
            return candidate.resolve().relative_to(source_root).as_posix()
        except (OSError, ValueError):
            return None
    return candidate.as_posix()


def artifact_record_relative_path(row: object, source_root: Path) -> str | None:
    """Best-effort source path for an artifact record relative to its root."""
    if not isinstance(row, Mapping):
        return None
    record = row.get("artifact_record")
    record_source = record.get("source") if isinstance(record, Mapping) else None
    details = row.get("details")
    details_source = details.get("source_path") if isinstance(details, Mapping) else None
    for value in (
        row.get("path"),
        details_source,
        record_source.get("source_path") if isinstance(record_source, Mapping) else None,
    ):
        # Do not resolve member names (including "..") against the host filesystem.
        if value and ARCHIVED_SOURCE_SEPARATOR in str(value):
            path = Path(str(value))
            if not path.is_absolute():
                return path.as_posix()
            if path.is_relative_to(source_root):
                return path.relative_to(source_root).as_posix()
        relative = _relative_to_root(value, source_root)
        if relative:
            return relative
    return None


def file_candidate_relative_path(row: object, source_root: Path) -> str | None:
    if not isinstance(row, Mapping):
        return None
    return _relative_to_root(row.get("path"), source_root)


def rewrite_scoped_paths(
    value: object,
    *,
    scope_root: Path,
    source_root: Path,
) -> object:
    """Rewrite absolute paths collected under the scope dir back to the real root."""
    scope_text = str(scope_root)
    source_text = str(source_root)
    if isinstance(value, Mapping):
        return {
            str(key): rewrite_scoped_paths(item, scope_root=scope_root, source_root=source_root)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [
            rewrite_scoped_paths(item, scope_root=scope_root, source_root=source_root)
            for item in value
        ]
    if isinstance(value, str):
        if value == scope_text:
            return source_text
        if value.startswith(scope_text + os.sep):
            return source_text + value[len(scope_text):]
    return value


class NeedsSourceTree(Exception):
    """A row depends on more than one file or has no unique file in the fingerprint."""


def _artifact_owner(row: Mapping[str, object], delta: EvidenceDeltaContext, *, previous: bool) -> str | None:
    relative = artifact_record_relative_path(row, delta.source_root)
    if relative is None:
        return None
    # A literal "::" can also occur in a file name. Only a unique match in
    # the corresponding snapshot proves which file owns a nested item.
    exclusive = delta.removed if previous else delta.added
    owner = None
    candidate = relative
    while candidate:
        if candidate in delta.unchanged or candidate in delta.changed or candidate in exclusive:
            if owner is not None:
                raise NeedsSourceTree("안쪽 경로와 일치하는 원본 파일이 여러 개여서 전체 경로에서 다시 수집했습니다.")
            owner = candidate
        candidate = candidate.rpartition(ARCHIVED_SOURCE_SEPARATOR)[0]
    # Sessions, summaries and directory inventories cannot be reconstructed
    # by concatenating rows from two partial trees. A backup manifest also
    # describes its siblings, including files absent from the changed scope.
    if owner is None or row.get("artifact_type") == "ios-backup-source":
        raise NeedsSourceTree("한 파일에 귀속할 수 없는 행이 있어 원본 폴더에서 다시 수집했습니다.")
    return owner


def _reuse_decision(relative: str | None, delta: EvidenceDeltaContext) -> str:
    if relative is None:
        return "recollected-in-delta-scope"
    if relative in delta.changed:
        return "recollected-changed-evidence"
    if relative in delta.added:
        return "recollected-added-evidence"
    return "recollected-in-delta-scope"


def merge_delta_artifact_payload(
    previous: Mapping[str, object],
    delta_payload: Mapping[str, object] | None,
    *,
    delta: EvidenceDeltaContext,
) -> dict[str, object]:
    """Merge prior artifact rows for unchanged files with delta-scope rows."""
    source_root = delta.source_root
    scope_root = delta.scope_root
    kept: list[object] = []
    reused_count = 0
    dropped_count = 0
    unbound_previous: list[Mapping[str, object]] = []
    previous_rows = previous.get("artifacts") if isinstance(previous.get("artifacts"), list) else []
    for row in previous_rows:
        relative = _artifact_owner(row, delta, previous=True)
        if relative is None:
            if isinstance(row, Mapping):
                unbound_previous.append(row)
            continue
        if relative in delta.unchanged:
            merged_row = dict(row)
            merged_row["incremental_reuse"] = {"decision": "reused-unchanged-evidence"}
            kept.append(merged_row)
            reused_count += 1
        else:
            dropped_count += 1

    recollected_count = 0
    delta_unbound_types: set[str] = set()
    delta_rows = (
        delta_payload.get("artifacts")
        if isinstance(delta_payload, Mapping) and isinstance(delta_payload.get("artifacts"), list)
        else []
    )
    allocator = ArtifactIdAllocator()
    media_ids: dict[str, str] = {}
    for row in delta_rows:
        if not isinstance(row, Mapping):
            kept.append(row)
            continue
        merged_row = dict(
            rewrite_scoped_paths(dict(row), scope_root=scope_root, source_root=source_root)
        )
        relative = _artifact_owner(merged_row, delta, previous=False)
        # The source path is part of the content ID. A scope path must not
        # survive even as a digest (and image receipts are keyed by that ID).
        record = merged_row.get("artifact_record")
        if isinstance(record, dict):
            original = image_row_id(merged_row)
            record["artifact_id"] = stable_artifact_id(record, details=merged_row.get("details"), allocator=allocator)
            if original:
                media_ids[record["artifact_id"]] = original
        if relative is None:
            delta_unbound_types.add(str(merged_row.get("artifact_type") or ""))
        merged_row["incremental_reuse"] = {"decision": _reuse_decision(relative, delta)}
        kept.append(merged_row)
        recollected_count += 1

    reused_scope_independent = 0
    replaced_scope_independent = 0
    for row in unbound_previous:
        artifact_type = str(row.get("artifact_type") or "")
        if artifact_type and artifact_type in delta_unbound_types:
            replaced_scope_independent += 1
            continue
        merged_row = dict(row)
        merged_row["incremental_reuse"] = {"decision": "reused-scope-independent"}
        kept.append(merged_row)
        reused_scope_independent += 1

    merged = dict(delta_payload) if isinstance(delta_payload, Mapping) else dict(previous)
    if merged.get("kind") == "media-image":
        # Retain only producers of emitted rows, under the final IDs.
        references = {**previous.get("media_scan_builds", {}), **(delta_payload or {}).get("media_scan_builds", {})}
        merged["media_scan_builds"] = {
            row_id: references[media_ids.get(row_id, row_id)] for row in kept
            if isinstance(row, Mapping) and (row_id := image_row_id(row)) and media_ids.get(row_id, row_id) in references
        }
    merged["artifacts"] = kept
    merged["root"] = str(source_root)
    merged["generated_at"] = dt.datetime.now(dt.timezone.utc).isoformat()

    type_counts: Counter[str] = Counter()
    for row in kept:
        if isinstance(row, Mapping) and row.get("artifact_type"):
            type_counts[str(row["artifact_type"])] += 1
    previous_errors = (
        previous.get("parser_errors") if isinstance(previous.get("parser_errors"), list) else []
    )
    delta_errors = (
        delta_payload.get("parser_errors")
        if isinstance(delta_payload, Mapping) and isinstance(delta_payload.get("parser_errors"), list)
        else []
    )
    parser_errors = [*previous_errors, *delta_errors]
    merged["parser_errors"] = parser_errors
    summary = dict(merged.get("summary")) if isinstance(merged.get("summary"), Mapping) else {}
    summary["artifact_count"] = len(kept)
    summary["artifact_type_counts"] = dict(type_counts)
    summary["parser_error_count"] = len(parser_errors)
    # The copied delta summary carries the delta's reason counts; the merged
    # list is what the run reports on.
    summary.pop("parser_error_reasons", None)
    summary.pop("parser_error_next_actions", None)
    summary.update(parser_error_reason_summary(parser_errors))
    summary["collection_status"] = "delta-merged"
    if str(merged.get("kind") or "") == EVENTLOG_KIND or CHANNEL_COUNTS_KEY in summary:
        channels = ChannelCounter()
        for row in kept:
            channels.observe(row if isinstance(row, Mapping) else {})
        summary.update(channels.summary())
    merged["summary"] = summary

    contract = (
        dict(merged["artifact_record_contract"])
        if isinstance(merged.get("artifact_record_contract"), Mapping)
        else {"profile_version": "artifact-output-contract-v1"}
    )
    valid_count = sum(
        1 for row in kept if isinstance(row, Mapping) and isinstance(row.get("artifact_record"), Mapping)
    )
    contract["record_count"] = len(kept)
    contract["valid_count"] = valid_count
    contract["invalid_count"] = len(kept) - valid_count
    contract["errors"] = list(contract.get("errors") or [])[:100]
    contract["delta_merged"] = True
    merged["artifact_record_contract"] = contract

    merged["incremental_delta"] = {
        "profile_version": EVIDENCE_DELTA_PROFILE_VERSION,
        "mode": "delta-merged",
        "source_root": str(source_root),
        "scope_root": str(scope_root),
        "scope_file_count": delta.scope_file_count,
        "reused_record_count": reused_count,
        "recollected_record_count": recollected_count,
        "dropped_record_count": dropped_count,
        "reused_scope_independent_count": reused_scope_independent,
        "replaced_scope_independent_count": replaced_scope_independent,
        "note": "rows bound to unchanged evidence paths were reused; the delta scope was recollected",
        "commercial_claim_allowed": False,
    }
    return merged


def _scope_duplicate_report(
    payload: dict[str, object], *, current_fingerprint: str | None, delta_paths: list[str] | None = None,
    covers_current_candidates: bool = False,
) -> None:
    """Bind the result's original input and the current candidate population to each standalone report."""
    manifest = payload.get("duplicate_content_manifest") or {}
    coverage = manifest.get("fuzzy_text_comparison_coverage") or {}
    previous_scope = coverage.get("comparison_scope") or {}
    if delta_paths is not None:
        source = {"kind": "delta-scan", "input_fingerprint": current_fingerprint, "relative_paths": delta_paths}
    elif previous_scope:
        # WHY: A deletion-only resume reuses the prior comparisons, so their provenance still points to the original scan.
        source = previous_scope["source"]
    elif "incremental_delta" in payload:
        source = {"kind": "unknown", "input_fingerprint": None}
    else:
        source = {"kind": "full-scan", "input_fingerprint": (payload.get("stage_reuse") or {}).get("input_fingerprint")}
    scope = {
        "source": source,
        "reused_result": delta_paths is None,
        "current_input_fingerprint": current_fingerprint,
        "current_candidate_count": len(payload["candidates"]),
        "covers_current_candidates": covers_current_candidates,
    }
    manifest = bind_fuzzy_comparison_coverage(manifest, {**coverage, "comparison_scope": scope})
    prior_assessment = payload.get("duplicate_detection_assessment") or {}
    assessment = duplicate_detection_assessment(
        payload.get("duplicate_content_groups") or [],
        fuzzy_text_groups=payload.get("fuzzy_text_duplicate_groups") or [],
        duplicate_manifest=manifest,
        trusted_diff=prior_assessment.get("trusted_duplicate_content_diff"),
    )
    payload["duplicate_content_manifest"] = manifest
    payload["duplicate_detection_assessment"] = assessment
    payload["core_accuracy_gates"] = [
        *(gate for gate in payload.get("core_accuracy_gates") or [] if gate.get("gap_id") != DEDUPLICATE_CONTENT_GAP_ID),
        *assessment["core_accuracy_gates"],
    ]


def qualify_legacy_delta_report(payload: dict[str, object], current_fingerprint: str) -> None:
    """Older cached delta outputs disclosed scope only outside the standalone report."""
    if "incremental_delta" in payload:
        coverage = (payload.get("duplicate_content_manifest") or {}).get("fuzzy_text_comparison_coverage") or {}
        if "comparison_scope" not in coverage:
            _scope_duplicate_report(payload, current_fingerprint=current_fingerprint)


def merge_delta_files_payload(
    previous: Mapping[str, object],
    delta_payload: Mapping[str, object] | None,
    *,
    delta: EvidenceDeltaContext,
    current_fingerprint: str | None = None,
) -> dict[str, object]:
    """Merge prior file candidates for unchanged paths with delta-scope rows."""
    source_root = delta.source_root
    scope_root = delta.scope_root
    kept: list[object] = []
    reused_count = 0
    reused_text_candidate = False
    dropped_count = 0
    previous_rows = previous.get("candidates") if isinstance(previous.get("candidates"), list) else []
    for row in previous_rows:
        relative = file_candidate_relative_path(row, source_root)
        if relative is not None and relative in delta.unchanged:
            merged_row = dict(row)
            merged_row["incremental_reuse"] = {"decision": "reused-unchanged-evidence"}
            kept.append(merged_row)
            reused_count += 1
            if row.get("fuzzy_text_eligibility") != "ineligible":
                reused_text_candidate = True
        else:
            dropped_count += 1

    recollected_count = 0
    delta_rows = (
        delta_payload.get("candidates")
        if isinstance(delta_payload, Mapping) and isinstance(delta_payload.get("candidates"), list)
        else []
    )
    for row in delta_rows:
        if not isinstance(row, Mapping):
            kept.append(row)
            continue
        merged_row = dict(
            rewrite_scoped_paths(dict(row), scope_root=scope_root, source_root=source_root)
        )
        relative = file_candidate_relative_path(merged_row, source_root)
        merged_row["incremental_reuse"] = {"decision": _reuse_decision(relative, delta)}
        kept.append(merged_row)
        recollected_count += 1

    merged = dict(delta_payload) if isinstance(delta_payload, Mapping) else dict(previous)
    merged["candidates"] = kept
    merged["root"] = str(source_root)
    merged["generated_at"] = dt.datetime.now(dt.timezone.utc).isoformat()

    category_counts: Counter[str] = Counter()
    times: dict[str, list[str]] = {"fs_modified_at": [], "source_file_mtime": []}
    for row in kept:
        if not isinstance(row, Mapping):
            continue
        categories = row.get("categories")
        if isinstance(categories, list):
            for category in categories:
                category_counts[str(category)] += 1
        for field, values in times.items():
            if row.get(field):
                values.append(str(row[field]))
    summary = dict(merged.get("summary")) if isinstance(merged.get("summary"), Mapping) else {}
    delta_scanned = (
        int(summary.get("scanned_file_count") or 0)
        if isinstance(delta_payload, Mapping)
        else 0
    )
    if isinstance(previous.get("inventory"), list):
        inventory = [
            row for row in previous["inventory"] if file_candidate_relative_path(row, source_root) in delta.unchanged
        ]
        if delta_payload is not None:
            inventory.extend(rewrite_scoped_paths(row, scope_root=scope_root, source_root=source_root)
                             for row in delta_payload.get("inventory") or ())
        merged["inventory"] = inventory
        summary["inventory_count"] = len(inventory)
        summary["inventory_category_counts"] = dict(Counter(
            category for row in inventory for category in row.get("categories") or ["other"]
        ))
    summary["candidate_count"] = len(kept)
    summary["raw_candidate_count"] = reused_count + recollected_count
    summary["category_counts"] = dict(category_counts)
    summary["scanned_file_count"] = delta_scanned + len(delta.unchanged)
    # WHY: as in a full scan, only filesystem times are the evidence's; those of the copies have their own range.
    summary["newest_modified_at"] = max(times["fs_modified_at"], default=None)
    summary["oldest_modified_at"] = min(times["fs_modified_at"], default=None)
    summary["source_file_mtime_range"] = {
        "oldest": min(times["source_file_mtime"], default=None),
        "newest": max(times["source_file_mtime"], default=None),
    }
    merged["summary"] = summary

    entries = delta.scope_manifest.get("entries") or []
    _scope_duplicate_report(
        merged, current_fingerprint=current_fingerprint,
        delta_paths=sorted(entry["relative_path"] for entry in entries) if delta_payload is not None else None,
        covers_current_candidates=(
            delta_payload is not None and not reused_text_candidate
            and not delta.scope_manifest.get("skipped")
            and not delta.scope_manifest.get("truncated")
            and not (summary.get("fuzzy_text_duplicate_profile") or {}).get("truncated")
        ),
    )
    merged["incremental_delta"] = {
        "profile_version": EVIDENCE_DELTA_PROFILE_VERSION,
        "mode": "delta-merged",
        "source_root": str(source_root),
        "scope_root": str(scope_root),
        "scope_file_count": delta.scope_file_count,
        "reused_candidate_count": reused_count,
        "recollected_candidate_count": recollected_count,
        "dropped_candidate_count": dropped_count,
        "scope_limited_fields": [
            "duplicate_content_manifest",
            "duplicate_content_groups",
            "fuzzy_text_duplicate_groups",
            "file_signature_profile",
            "signature_mismatch_candidates",
            "known_good_suppression_profile",
            "known_good_suppressed_candidates",
            "duplicate_detection_assessment",
        ],
        "note": "duplicate/signature/known-good aggregates reflect the delta scope plus reused rows",
        "commercial_claim_allowed": False,
    }
    return merged


def build_evidence_delta_manifest(
    *,
    delta: Mapping[str, object],
    context: EvidenceDeltaContext | None,
    output_dir: Path,
    files_stage: Mapping[str, object] | None,
    artifact_stages: Mapping[str, object],
    resume_requested: bool,
) -> dict[str, object]:
    """Persist the evidence-delta decision manifest into the run output dir."""
    stage_entries: list[dict[str, object]] = []
    if files_stage is not None:
        files_delta = files_stage.get("incremental_delta")
        stage_entries.append(
            {
                "stage": "files",
                "delta_merged": isinstance(files_delta, Mapping),
                "stats": dict(files_delta) if isinstance(files_delta, Mapping) else {},
            }
        )
    for kind in sorted(artifact_stages):
        payload = artifact_stages[kind]
        stage_delta = payload.get("incremental_delta") if isinstance(payload, Mapping) else None
        stage_entries.append(
            {
                "stage": f"artifacts-{kind}",
                "delta_merged": isinstance(stage_delta, Mapping),
                "stats": dict(stage_delta) if isinstance(stage_delta, Mapping) else {},
            }
        )
    manifest = {
        "command": "evidence-delta",
        "profile_version": EVIDENCE_DELTA_PROFILE_VERSION,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "output_dir": str(output_dir),
        "resume_requested": resume_requested,
        "delta": dict(delta) if isinstance(delta, Mapping) else {},
        "usable": bool(delta.get("usable")) if isinstance(delta, Mapping) else False,
        "files_delta_enabled": bool(context and context.files_delta_enabled),
        "artifacts_delta_enabled": bool(context and context.artifacts_delta_enabled),
        "scope_manifest": dict(context.scope_manifest) if context else {},
        "stages": stage_entries,
        "commercial_claim_allowed": False,
    }
    manifest["manifest_hash"] = hashlib.sha256(
        json.dumps(manifest, sort_keys=True).encode("utf-8", "backslashreplace")
    ).hexdigest()
    write_result(manifest, output_dir / EVIDENCE_DELTA_MANIFEST_NAME)
    return manifest
