"""Bounded carving run over a source tree."""

from __future__ import annotations

import datetime as dt
import errno
import stat
import uuid
from collections.abc import Sequence
from pathlib import Path

from ..docs import write_result
from ..input_root import InputRoot, resolve_input_root
from ..recovery import count_candidate_kinds
from .checkpoint import (
    CARVE_CHECKPOINT_NAME,
    CARVE_RESUME_AUDIT,
    _append_progress,
    _audit_resume_refusal,
    _config_fingerprint,
    _load_checkpoint,
    _write_checkpoint,
)
from .publication import _atomic_output
from .scan import SCAN_OVERLAP_BYTES, _scan_source
from .signatures import (
    STATUS_REJECTED,
    CarvingError,
    _select_signatures,
    normalize_extensions,
)
from .sources import (
    SCAN_CHUNK_BYTES,
    _directory_entry_path,
    _directory_identity,
    _entry_identity,
    _hash_window,
    _iter_carving_entries,
    _nested_output_path,
    _open_source,
    _source_key,
    _source_stamp,
)

DEFAULT_MAX_SCAN_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_CARVE_BYTES = 50 * 1024 * 1024
DEFAULT_MAX_CANDIDATES = 250


def run_bounded_carving(
    root: InputRoot | Path,
    output_dir: Path,
    *,
    extract: bool = False,
    max_scan_bytes: int = DEFAULT_MAX_SCAN_BYTES,
    max_carve_bytes: int = DEFAULT_MAX_CARVE_BYTES,
    max_candidates: int = DEFAULT_MAX_CANDIDATES,
    extensions: Sequence[str] | None = None,
    kinds: Sequence[str] | None = None,
    resume: bool = False,
) -> dict[str, object]:
    input_root = resolve_input_root(root)
    source_root = input_root.root_path.resolve()
    if source_root.is_file():
        source_root = _directory_entry_path(source_root, allow_unlisted_parent=True)
    if max_scan_bytes < 1 or max_carve_bytes < 1 or max_candidates < 1:
        raise CarvingError("carving caps must be positive integers")

    output_dir = _nested_output_path(source_root, output_dir.expanduser().resolve())
    carved_dir = output_dir / "carved"

    allowed_extensions = normalize_extensions(extensions)
    signatures = _select_signatures(kinds)
    fingerprint = _config_fingerprint(
        extract=extract,
        max_scan_bytes=max_scan_bytes,
        max_carve_bytes=max_carve_bytes,
        max_candidates=max_candidates,
        extensions=allowed_extensions,
        signatures=signatures,
    )

    checkpoint_path = output_dir / CARVE_CHECKPOINT_NAME
    # Do not feed a nested destination's own reports or extracts back into its scan.
    generated = {
        checkpoint_path, checkpoint_path.with_suffix(".json.tmp"), checkpoint_path.with_suffix(".jsonl"),
        output_dir / "rapidtriage-carve.json", output_dir / "rapidtriage-carve.json.tmp",
        output_dir / "rapidtriage-carve.audit.json",
        output_dir / CARVE_RESUME_AUDIT,
    }
    sources = []
    source_stamps = {}
    pending_entry_ids = {}
    non_sources: set[str] = set()
    source_errors = {}
    nested_output = output_dir.is_relative_to(source_root)
    directory_errors: dict[str, dict[str, object]] = {}
    visited_directories: set[Path] = set()

    def enumeration_failed(exc: OSError) -> None:
        path = Path(exc.filename)
        visited_directories.add(path)
        directory_errors[str(path)] = {
            "reason": f"enumeration-error:{exc}",
            "identity": _directory_identity(path),
            "allow_discovery": True,
        }

    for path, entry in _iter_carving_entries(
        source_root, on_error=enumeration_failed, visited=visited_directories,
        exclude_dir=carved_dir if nested_output and extract else None, include_directory_links=True,
    ):
        if nested_output and (path in generated or (extract and path.is_relative_to(carved_dir))):
            continue
        if allowed_extensions and path.suffix.lower() not in allowed_extensions:
            continue
        key = _source_key(path, source_root)
        try:
            info = path.stat()
            if not stat.S_ISREG(info.st_mode):
                non_sources.add(key)
                continue
            source_stamps[key] = _source_stamp(info, path)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP) and path.is_symlink():
                non_sources.add(key)
                continue
            pending_entry_ids[key] = _entry_identity(path, entry)
            source_stamps[key] = None
            source_errors[key] = f"stat-error:{exc}"
        sources.append(path)
    sources.sort(key=lambda p: str(p).lower())
    scanned_hashes: dict[str, str] = {}
    completed_sources: set[str] = set()
    entries: list[dict[str, object]] = []
    failed: dict[str, dict[str, object]] = {}
    scanned_files = 0
    scanned_bytes = 0
    resumed = False
    existing_extracts = carved_dir.is_dir() and any(carved_dir.iterdir())
    if resume or existing_extracts:
        try:
            if checkpoint_path.is_file():
                state = _load_checkpoint(
                    checkpoint_path, fingerprint, source_root, source_stamps, max_scan_bytes, source_errors,
                    allowed_extensions, max_candidates, extract, visited_directories, directory_errors, pending_entry_ids,
                    non_sources,
                )
                scanned_hashes = state["scanned_sha256"]
                if resume:
                    completed_sources = set(state["completed_sources"])
                    entries = list(state["entries"])
                    failed = {row["path"]: row for row in state["skipped"]}
                    # WHY: Older v3 checkpoints used the same schema but included skipped I/O errors in completed_sources.
                    completed_sources.difference_update(
                        _source_key(Path(path), source_root) for path in failed
                    )
                    scanned_files = int(state["scanned_files"])
                    scanned_bytes = int(state["scanned_bytes"])
                    resumed = True
            elif existing_extracts or (output_dir / "rapidtriage-carve.json").exists():
                raise CarvingError("cannot resume: existing carving output has no input checkpoint")
        except CarvingError as exc:
            if resume:
                _audit_resume_refusal(output_dir, source_root, exc)
            raise

    if not source_root.exists():
        raise CarvingError(f"carving root does not exist: {source_root}")
    output_dir.mkdir(parents=True, exist_ok=True)

    journal = checkpoint_path.with_suffix(".jsonl")
    generation = uuid.uuid4().hex
    first_file = True
    start_journal = True

    def save_progress(*, complete: bool = False) -> None:
        _write_checkpoint(
            checkpoint_path, fingerprint, root=source_root, source_stamps=source_stamps,
            scanned_hashes=scanned_hashes, completed_sources=completed_sources, entries=entries,
            skipped=list(failed.values()), scanned_files=scanned_files, scanned_bytes=scanned_bytes,
            complete=complete, generation=generation, directory_errors=directory_errors,
            pending_entry_ids=pending_entry_ids,
        )

    def save_file(key: str, rows: list, scanned: int, failure=None) -> None:
        nonlocal first_file, start_journal
        if first_file:
            # WHY: JSONL records describe one file each, so replay needs a checkpoint containing the earlier progress.
            save_progress()
            first_file = False
        else:
            _append_progress(journal, generation, start_journal, key, rows, scanned, failure)
            start_journal = False

    # WHY: A source first read on resume needs a digest before any candidates can be attributed to its bytes.
    needs_pin = source_stamps.keys() - scanned_hashes.keys()
    for key in sorted(needs_pin):
        path = source_root / key
        stamp = source_stamps[key]
        if stamp is not None:
            try:
                with _open_source(path, stamp) as handle:
                    digest = _hash_window(handle, min(stamp["size"], max_scan_bytes))
                scanned_hashes[key] = digest
            except OSError as exc:
                source_errors[key] = f"read-error:{exc}"
    for key, reason in source_errors.items():
        path = str(source_root / key)
        failed[path] = {"path": path, "reason": reason}
    if not resumed or needs_pin:
        save_progress()
    if extract:
        carved_dir.mkdir(parents=True, exist_ok=True)
    cap_reached = len(entries) >= max_candidates
    for path in sources:
        if cap_reached:
            break
        source_key = _source_key(path, source_root)
        if source_key in completed_sources:
            continue
        stamp = source_stamps[source_key]
        if source_key in source_errors:
            continue
        if stamp["size"] <= 0:
            failed.pop(str(path), None)
            completed_sources.add(source_key)
            continue
        read_limit = min(stamp["size"], max_scan_bytes)
        try:
            file_entries, file_scanned = _scan_source(
                path,
                read_limit=read_limit,
                source_root=source_root,
                output_dir=carved_dir,
                extract=extract,
                max_carve_bytes=max_carve_bytes,
                remaining=max_candidates - len(entries),
                signatures=signatures,
                expected_stamp=stamp,
                expected_sha256=scanned_hashes[source_key],
            )
        except (CarvingError, OSError) as exc:
            if resumed and (isinstance(exc, CarvingError) or isinstance(exc, FileNotFoundError) and not path.exists()):
                refusal = CarvingError(f"cannot resume: cannot verify input source {path}: {exc}")
                _audit_resume_refusal(output_dir, source_root, refusal)
                raise refusal from exc
            if isinstance(exc, CarvingError):
                raise
            failed[str(path)] = {"path": str(path), "reason": f"scan-io-error:{exc}"}
            save_file(source_key, [], 0, failed[str(path)])
            continue
        failed.pop(str(path), None)
        scanned_files += 1
        scanned_bytes += file_scanned
        entries.extend(file_entries)
        completed_sources.add(source_key)
        cap_reached = len(entries) >= max_candidates
        save_file(source_key, file_entries, file_scanned)

    unprocessed = [
        {"path": str(path), "reason": "candidate-cap-reached"}
        for path in sources
        if cap_reached and _source_key(path, source_root) not in completed_sources and str(path) not in failed
    ]
    if cap_reached:
        for row in failed.values():
            row["retry_blocked"] = "candidate-cap-reached"
    if resumed and entries:
        source_order = {str(path): index for index, path in enumerate(sources)}
        entries.sort(key=lambda row: source_order[row["source_path"]])
    partial = bool(failed or directory_errors)
    unlisted = [{"path": path, "reason": error["reason"]} for path, error in sorted(directory_errors.items())]
    report_skipped = [*failed.values(), *unlisted, *unprocessed]

    payload = {
        "command": "carve",
        "status": "partial" if partial else "complete",
        "root": str(source_root),
        "input_kind": input_root.kind,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "output_dir": str(output_dir),
        "safety": {
            "extract": extract,
            "max_scan_bytes_per_file": max_scan_bytes,
            "max_carve_bytes": max_carve_bytes,
            "max_candidates": max_candidates,
            "extensions": sorted(allowed_extensions),
            "signature_kinds": [signature.kind for signature in signatures],
            "scan_chunk_bytes": SCAN_CHUNK_BYTES,
            "scan_overlap_bytes": SCAN_OVERLAP_BYTES,
        },
        "summary": {
            "scanned_file_count": scanned_files,
            "scanned_byte_count": scanned_bytes,
            "candidate_count": len(entries),
            "candidate_kind_counts": count_candidate_kinds(entries),
            "extracted_count": sum(1 for entry in entries if entry.get("extracted_path")),
            "rejected_count": sum(1 for entry in entries if entry.get("status") == STATUS_REJECTED),
            "skipped_count": len(report_skipped),
            "kind_counts": count_kinds(entries),
            "status_counts": count_statuses(entries),
        },
        "resume": {
            "checkpoint_path": str(checkpoint_path),
            "resumed_from_checkpoint": resumed,
            "completed_source_count": len(completed_sources),
        },
        "entries": entries,
        "skipped": report_skipped,
    }
    with _atomic_output(output_dir / "rapidtriage-carve.json") as tmp:
        write_result(payload, tmp)
    # WHY: If cleanup is interrupted, the new generation prevents replaying JSONL records already in the checkpoint.
    generation = uuid.uuid4().hex
    save_progress(complete=not partial)
    journal.unlink(missing_ok=True)
    return payload


def count_kinds(entries: Sequence[dict[str, object]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for entry in entries:
        kind = str(entry.get("kind") or "unknown")
        counts[kind] = counts.get(kind, 0) + 1
    return counts


def count_statuses(entries: Sequence[dict[str, object]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for entry in entries:
        status = str(entry.get("status") or "unknown")
        counts[status] = counts.get(status, 0) + 1
    return counts
