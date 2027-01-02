"""Bounded carving run over a source tree."""

from __future__ import annotations

import datetime as dt
import itertools
import json
import stat
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..docs import write_result
from ..input_root import InputRoot, resolve_input_root
from ..native_engines import running_build
from ..recovery import count_candidate_kinds
from .checkpoint import (
    CARVE_CHECKPOINT_NAME,
    CARVE_RESULT_REVISION,
    CARVE_RESUME_AUDIT,
    _append_progress,
    _audit_resume_refusal,
    _config_fingerprints,
    _load_checkpoint,
    _write_checkpoint,
    result_revision,
)
from .publication import _atomic_output
from .scan import SCAN_OVERLAP_BYTES, _scan_source
from .signatures import (
    STATUS_REJECTED,
    CarvingError,
    CarvingSignature,
    CarvingSourceChanged,
    _select_signatures,
    normalize_extensions,
)
from .sources import (
    SCAN_CHUNK_BYTES,
    SourceInventory,
    _directory_entry_path,
    _hash_window,
    _nested_output_path,
    _open_source,
    _source_key,
    enumerate_sources,
)

DEFAULT_MAX_SCAN_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_CARVE_BYTES = 50 * 1024 * 1024
DEFAULT_MAX_CANDIDATES = 250
CARVE_REPORT_NAME = "rapidtriage-carve.json"
PREVIOUS_EXTRACTS = "carved-previous"


@dataclass
class _Progress:
    """Results so far, as a checkpoint stores them."""

    scanned_hashes: dict[str, str] = field(default_factory=dict)
    completed_sources: set[str] = field(default_factory=set)
    entries: list[dict[str, object]] = field(default_factory=list)
    failed: dict[str, dict[str, object]] = field(default_factory=dict)
    scanned_files: int = 0
    scanned_bytes: int = 0
    resumed: bool = False
    # WHY: provenance of resumed entries: other builds that carved some of them (empty values: not recorded).
    other_builds: list[dict[str, str]] = field(default_factory=list)
    # WHY: provenance: why a resume started over, kept in the reports of the later resumes too.
    restarted: dict[str, object] | None = None
    # WHY: provenance: the candidates of an earlier version whose results were not continued, kept like ``restarted``.
    read_again: dict[str, object] | None = None


def _prior_output(path: Path, root: Path) -> bool:
    """A nested checkpoint does not identify other files added to the input since the scan."""
    if path.suffix == ".tmp":
        return False
    if path.name in (CARVE_CHECKPOINT_NAME, Path(CARVE_CHECKPOINT_NAME).with_suffix(".jsonl").name):
        return True  # WHY: _load_checkpoint verifies the checkpoint and JSONL together before writing.
    try:
        with path.open(encoding="utf-8") as handle:
            if path.name == CARVE_RESUME_AUDIT:
                event = json.loads(handle.readline())
                return isinstance(event, dict) and event.get("root") == str(root) and "event" in event
            report = json.load(handle)
        if not isinstance(report, dict) or report.get("command") != "carve":
            return False
        if path.name == CARVE_REPORT_NAME:
            return report.get("root") == str(root)
        return report["provenance"]["input_root"]["root_path"] == str(root)
    except (ValueError, KeyError, TypeError, RecursionError):
        return False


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
    restart_changed: bool = False,
) -> dict[str, object]:
    """Carve the files below ``root``. ``restart_changed`` lets a resume start over when the evidence is no longer the one
    of the checkpoint; the payload says so in ``resume.restarted``. Every other refusal still raises."""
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
    fingerprints = _config_fingerprints(
        extract=extract,
        max_scan_bytes=max_scan_bytes,
        max_carve_bytes=max_carve_bytes,
        max_candidates=max_candidates,
        extensions=allowed_extensions,
        signatures=signatures,
    )

    checkpoint_path = output_dir / CARVE_CHECKPOINT_NAME
    journal = checkpoint_path.with_suffix(".jsonl")
    report_path = output_dir / CARVE_REPORT_NAME
    nested_output = output_dir.is_relative_to(source_root)
    # Do not feed a nested destination's own reports or extracts back into its scan.
    generated = {
        checkpoint_path, checkpoint_path.with_suffix(".json.tmp"), journal,
        report_path, output_dir / f"{CARVE_REPORT_NAME}.tmp",
        output_dir / "rapidtriage-carve.audit.json",
        output_dir / CARVE_RESUME_AUDIT,
    }
    # WHY: an output name in the evidence may be an original file. A linked journal or temporary file can also change it in place.
    nested_resume = nested_output and resume and checkpoint_path.is_file()
    for path in generated:
        try:
            existing = path.lstat()
        except FileNotFoundError:
            continue
        if (not stat.S_ISREG(existing.st_mode) or existing.st_nlink > 1
                or source_root.is_file() and source_root.samefile(path)
                or nested_output and not (nested_resume and _prior_output(path, source_root))):
            raise CarvingError(f"carving output may overwrite input: {path}; use a new output directory")
    inventory = enumerate_sources(
        source_root,
        extensions=allowed_extensions,
        generated=generated if nested_output else set(),
        extract_dir=carved_dir if nested_output and extract else None,
    )
    progress = _prior_progress(
        output_dir,
        fingerprints,
        source_root,
        inventory,
        checks_containers=any(signature.group == "zip" and not signature.fallback for signature in signatures),
        max_scan_bytes=max_scan_bytes,
        extensions=allowed_extensions,
        max_candidates=max_candidates,
        extract=extract,
        resume=resume,
        restart_changed=restart_changed,
    )

    if not source_root.exists():
        raise CarvingError(f"carving root does not exist: {source_root}")
    output_dir.mkdir(parents=True, exist_ok=True)

    generation = uuid.uuid4().hex
    first_file = True
    start_journal = True

    def save_progress(*, complete: bool = False) -> None:
        _write_checkpoint(
            checkpoint_path, fingerprints[0], root=source_root, inventory=inventory,
            scanned_hashes=progress.scanned_hashes, completed_sources=progress.completed_sources,
            entries=progress.entries, skipped=list(progress.failed.values()), scanned_files=progress.scanned_files,
            scanned_bytes=progress.scanned_bytes, complete=complete, generation=generation,
            producers=[*progress.other_builds, running_build()], restarted=progress.restarted,
            read_again=progress.read_again,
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

    pinned = _pin_source_hashes(inventory, progress.scanned_hashes, source_root, max_scan_bytes)
    for key, reason in inventory.errors.items():
        path = str(source_root / key)
        progress.failed[path] = {"path": path, "reason": reason}
    if not progress.resumed or pinned:
        save_progress()
    if extract:
        carved_dir.mkdir(parents=True, exist_ok=True)
    _scan_sources(
        inventory,
        progress,
        source_root,
        output_dir,
        extract=extract,
        max_scan_bytes=max_scan_bytes,
        max_carve_bytes=max_carve_bytes,
        max_candidates=max_candidates,
        signatures=signatures,
        save_file=save_file,
    )

    partial = bool(progress.failed or inventory.directory_errors)
    report_skipped = _skipped_rows(inventory, progress, source_root, max_candidates)
    partly_searched = _partly_searched(inventory, progress, source_root, max_scan_bytes, max_candidates)
    if progress.resumed and progress.entries:
        source_order = {str(path): index for index, path in enumerate(inventory.paths)}
        progress.entries.sort(key=lambda row: source_order[row["source_path"]])

    payload = {
        "command": "carve",
        "status": "partial" if partial else "complete",
        "search_coverage": "partial" if partial or partly_searched or report_skipped else "complete",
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
            "signature_kinds": list(dict.fromkeys(signature.kind for signature in signatures)),
            "scan_chunk_bytes": SCAN_CHUNK_BYTES,
            "scan_overlap_bytes": SCAN_OVERLAP_BYTES,
        },
        "summary": {
            **_carve_summary(progress, report_skipped),
            "partly_searched_count": len(partly_searched),
            "skipped_link_count": len(inventory.outside_links) + len(inventory.outside_folders),
        },
        "resume": {
            "checkpoint_path": str(checkpoint_path),
            "resumed_from_checkpoint": progress.resumed,
            "completed_source_count": len(progress.completed_sources),
            **({"other_builds": progress.other_builds} if progress.other_builds else {}),
            **({"restarted": _restart_facts(progress, inventory, source_root)} if progress.restarted else {}),
            **({"read_again": _read_again_facts(progress, output_dir)} if progress.read_again else {}),
        },
        "entries": progress.entries,
        "skipped": report_skipped,
        "partly_searched": partly_searched,
        "skipped_links": sorted(str(source_root / key) for key in (*inventory.outside_links, *inventory.outside_folders)),
    }
    with _atomic_output(report_path) as tmp:
        write_result(payload, tmp)
    # WHY: If cleanup is interrupted, the new generation prevents replaying JSONL records already in the checkpoint.
    generation = uuid.uuid4().hex
    save_progress(complete=not partial)
    journal.unlink(missing_ok=True)
    return payload


def _restart_facts(progress: _Progress, inventory: SourceInventory, source_root: Path) -> dict[str, object]:
    """Why carving started over, which earlier candidates have no row of the same content now, and what was never searched."""
    kept: dict[str, Any] = dict(progress.restarted or {})
    # WHY: evidence: a file in a folder that could not be listed when carving started over is in no listing after it. It counts
    # as gone once it is neither searched nor listed as unread, and it is unread no longer once it was searched.
    before = set(kept.get("unread_before") or [])
    unlisted = inventory.directory_errors
    searched = {*(str(source_root / key) for key in progress.completed_sources), *map(str, inventory.visited_directories)} - unlisted.keys()
    unread = {*unlisted, *(str(source_root / key) for key in inventory.stamps)} - searched
    left = {name for name in before if name in unread or not unlisted.keys().isdisjoint(map(str, Path(name).parents))}
    kept["unread_and_replaced"] = sorted((before - left - searched).union(kept["unread_and_replaced"]))
    kept["unread_before"] = sorted(left)
    # WHY: evidence: the next resume starts from this record, and a file searched here that goes later was not unread.
    progress.restarted = kept
    facts = {name: value for name, value in kept.items() if name != "unread_before"}
    return {**facts, **_missing_candidates(facts.pop("earlier_candidates"), progress)}


def _missing_candidates(earlier: Any, progress: _Progress) -> dict[str, object]:
    here = {row.get("sha256") for row in progress.entries}
    missing = [f"{path}@{offset}" for path, offset, digest in earlier if digest not in here]
    return {"missing_candidate_count": len(missing), "missing_candidates": missing[:20]}


def _read_again_facts(progress: _Progress, output_dir: Path) -> dict[str, object]:
    """What an earlier version had found here, and the folders that hold its extracted files now."""
    earlier: Any = (progress.read_again or {})["earlier_candidates"]
    return {
        "earlier_candidate_count": len(earlier),
        "previous_extracts": sorted(str(path) for path in output_dir.glob(f"{PREVIOUS_EXTRACTS}-*") if path.is_dir()),
        **_missing_candidates(earlier, progress),
    }


def _read_from_start(
    state: Mapping[str, Any], output_dir: Path, source_root: Path, *, existing_extracts: bool
) -> _Progress:
    """A start with the verified input digests of a checkpoint whose version found other candidates in the same bytes."""
    carved_dir = output_dir / "carved"
    if existing_extracts:
        if output_dir.is_relative_to(source_root):
            raise CarvingError(
                "cannot resume: another version carved here and its extracts lie inside the input; start a fresh carve in a new output directory"
            )
        used = {path.name for path in output_dir.iterdir()}
        number = next(number for number in itertools.count(1) if f"{PREVIOUS_EXTRACTS}-{number}" not in used)
        carved_dir.rename(output_dir / f"{PREVIOUS_EXTRACTS}-{number}")
    _audit_resume_refusal(
        output_dir, source_root, CarvingError("the checkpoint is of a version that found other candidates"), event_name="read-again-new-version"
    )
    found = {(row["source_path"], row["offset"], row["sha256"]) for row in state["entries"] if row.get("sha256")}
    found |= {tuple(row) for row in (state.get("read_again") or {}).get("earlier_candidates") or []}
    return _Progress(
        scanned_hashes=state["scanned_sha256"], restarted=state.get("restarted"), read_again={"earlier_candidates": sorted(found)}
    )


def _prior_progress(
    output_dir: Path,
    fingerprints: tuple[str, ...],
    source_root: Path,
    inventory: SourceInventory,
    *,
    checks_containers: bool,
    max_scan_bytes: int,
    extensions: set[str],
    max_candidates: int,
    extract: bool,
    resume: bool,
    restart_changed: bool,
) -> _Progress:
    """The checkpointed progress of ``output_dir``, needed to resume or to keep existing extracts; else a fresh start."""
    checkpoint_path = output_dir / CARVE_CHECKPOINT_NAME
    carved_dir = output_dir / "carved"
    existing_extracts = carved_dir.is_dir() and any(carved_dir.iterdir())
    if not (resume or existing_extracts):
        return _Progress()
    try:
        if checkpoint_path.is_file():
            state = _load_checkpoint(
                checkpoint_path, fingerprints, source_root, inventory, max_scan_bytes=max_scan_bytes,
                extensions=extensions, max_candidates=max_candidates, extract=extract, checks_containers=checks_containers,
            )
            if result_revision(state) != CARVE_RESULT_REVISION:
                return _read_from_start(state, output_dir, source_root, existing_extracts=existing_extracts)
            return _progress_from_checkpoint(state, source_root, resume=resume)
        if existing_extracts or (output_dir / CARVE_REPORT_NAME).exists():
            raise CarvingError("cannot resume: existing carving output has no input checkpoint")
    except CarvingError as exc:
        # WHY: provenance: extracts of the earlier evidence would lie unlisted beside the new ones.
        if resume and restart_changed and isinstance(exc, CarvingSourceChanged) and not existing_extracts:
            _audit_resume_refusal(output_dir, source_root, exc, event_name="restarted-from-start")
            for error in inventory.directory_errors.values():
                error["allow_discovery"] = True
            return _Progress(restarted={"reason": str(exc), **exc.differences})
        if resume and not output_dir.is_relative_to(source_root):
            _audit_resume_refusal(output_dir, source_root, exc)
        raise
    return _Progress()


def _scan_sources(
    inventory: SourceInventory,
    progress: _Progress,
    source_root: Path,
    output_dir: Path,
    *,
    extract: bool,
    max_scan_bytes: int,
    max_carve_bytes: int,
    max_candidates: int,
    signatures: Sequence[CarvingSignature],
    save_file: Callable[..., None],
) -> None:
    """Carve the sources ``progress`` lacks up to the candidate cap, saving after each file."""
    for path in inventory.paths:
        if len(progress.entries) >= max_candidates:
            break
        source_key = _source_key(path, source_root)
        if source_key in progress.completed_sources or source_key in inventory.errors:
            continue
        stamp = inventory.stamps[source_key]
        if stamp["size"] <= 0:
            progress.failed.pop(str(path), None)
            progress.completed_sources.add(source_key)
            continue
        try:
            file_entries, file_scanned = _scan_source(
                path,
                read_limit=min(stamp["size"], max_scan_bytes),
                source_root=source_root,
                output_dir=output_dir / "carved",
                extract=extract,
                max_carve_bytes=max_carve_bytes,
                remaining=max_candidates - len(progress.entries),
                signatures=signatures,
                expected_stamp=stamp,
                expected_sha256=progress.scanned_hashes[source_key],
            )
        except (CarvingError, OSError) as exc:
            if progress.resumed and (isinstance(exc, CarvingError) or isinstance(exc, FileNotFoundError) and not path.exists()):
                refusal = CarvingError(f"cannot resume: cannot verify input source {path}: {exc}")
                _audit_resume_refusal(output_dir, source_root, refusal)
                raise refusal from exc
            if isinstance(exc, CarvingError):
                raise
            failure = {"path": str(path), "reason": f"scan-io-error:{exc}"}
            progress.failed[str(path)] = failure
            save_file(source_key, [], 0, failure)
            continue
        progress.failed.pop(str(path), None)
        progress.scanned_files += 1
        progress.scanned_bytes += file_scanned
        progress.entries.extend(file_entries)
        progress.completed_sources.add(source_key)
        save_file(source_key, file_entries, file_scanned)


def _progress_from_checkpoint(state: Mapping[str, Any], source_root: Path, *, resume: bool) -> _Progress:
    """The verified input digests, plus the earlier results when ``resume`` continues them."""
    progress = _Progress(scanned_hashes=state["scanned_sha256"])
    if not resume:
        return progress
    progress.failed = {row["path"]: row for row in state["skipped"]}
    # WHY: Older v3 checkpoints used the same schema but included skipped I/O errors in completed_sources.
    progress.completed_sources = set(state["completed_sources"]).difference(
        _source_key(Path(path), source_root) for path in progress.failed
    )
    progress.entries = list(state["entries"])
    progress.scanned_files = int(state["scanned_files"])
    progress.scanned_bytes = int(state["scanned_bytes"])
    progress.resumed = True
    progress.restarted = state.get("restarted")
    progress.read_again = state.get("read_again")
    if progress.completed_sources:
        current = running_build()
        recorded = state.get("producers") or [dict.fromkeys(current, "")]
        progress.other_builds = [producer for producer in recorded if producer != current]
    return progress


def _pin_source_hashes(
    inventory: SourceInventory, scanned_hashes: dict[str, str], source_root: Path, max_scan_bytes: int
) -> bool:
    """Digest every readable source not yet in ``scanned_hashes``; False when all were."""
    # WHY: A source first read on resume needs a digest before any candidates can be attributed to its bytes.
    needs_pin = inventory.stamps.keys() - scanned_hashes.keys()
    for key in sorted(needs_pin):
        stamp = inventory.stamps[key]
        if stamp is not None:
            try:
                with _open_source(source_root / key, stamp) as handle:
                    digest = _hash_window(handle, min(stamp["size"], max_scan_bytes))
                scanned_hashes[key] = digest
            except OSError as exc:
                inventory.errors[key] = f"read-error:{exc}"
    return bool(needs_pin)


def _skipped_rows(
    inventory: SourceInventory, progress: _Progress, source_root: Path, max_candidates: int
) -> list[dict[str, object]]:
    """Unread sources, unlisted directories, then the sources a reached candidate cap left unscanned."""
    unlisted = [{"path": path, "reason": error["reason"]} for path, error in sorted(inventory.directory_errors.items())]
    unprocessed: list[dict[str, object]] = []
    if len(progress.entries) >= max_candidates:
        unprocessed = [
            {"path": str(path), "reason": "candidate-cap-reached"}
            for path in inventory.paths
            if _source_key(path, source_root) not in progress.completed_sources and str(path) not in progress.failed
        ]
        for row in progress.failed.values():
            row["retry_blocked"] = "candidate-cap-reached"
    return [*progress.failed.values(), *unlisted, *unprocessed]


def _partly_searched(
    inventory: SourceInventory, progress: _Progress, source_root: Path, max_scan_bytes: int, max_candidates: int
) -> list[dict[str, object]]:
    """Scanned sources whose end was not searched: ``searched_bytes`` counts from the start of the file."""
    rows = []
    capped = str(progress.entries[-1]["source_path"]) if len(progress.entries) >= max_candidates else ""
    for path in inventory.paths:
        stamp = inventory.stamps.get(_source_key(path, source_root))
        if stamp is None or _source_key(path, source_root) not in progress.completed_sources:
            continue
        size, searched, reason = stamp["size"], min(stamp["size"], max_scan_bytes), "scan-size-cap"
        if str(path) == capped:
            searched, reason = int(progress.entries[-1]["offset"]) + 1, "candidate-cap-reached"  # type: ignore[call-overload]
        if searched < size:
            rows.append(partly_searched_row(path, size, searched, reason))
    return rows


def partly_searched_row(path: Path, size: int, searched: int, reason: str) -> dict[str, object]:
    """A source whose end was not searched; ``reason`` is ``scan-size-cap`` or ``candidate-cap-reached``."""
    return {
        "path": str(path),
        "size": size,
        "searched_bytes": searched,
        "reason": reason,
        "reason_ko": f"일부만 봄: {size:,}바이트 중 앞 {searched:,}바이트에서만 찾았습니다. 그 뒤는 확인하지 못했습니다.",
    }


def _carve_summary(progress: _Progress, skipped: Sequence[Mapping[str, object]]) -> dict[str, object]:
    entries = progress.entries
    return {
        "scanned_file_count": progress.scanned_files,
        "scanned_byte_count": progress.scanned_bytes,
        "candidate_count": len(entries),
        "candidate_kind_counts": count_candidate_kinds(entries),
        "extracted_count": sum(1 for entry in entries if entry.get("extracted_path")),
        "rejected_count": sum(1 for entry in entries if entry.get("status") == STATUS_REJECTED),
        "skipped_count": len(skipped),
        "kind_counts": count_kinds(entries),
        "status_counts": count_statuses(entries),
    }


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
