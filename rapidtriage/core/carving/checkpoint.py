"""Carve checkpoint, progress journal, and resume validation."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import unicodedata
from collections.abc import Sequence
from pathlib import Path

from .publication import _atomic_output, _sync_directory, _verify_extract
from .scan import SCAN_OVERLAP_BYTES
from .signatures import SIGNATURE_KINDS, STATUS_REJECTED, CarvingError, CarvingSignature
from .sources import (
    SCAN_CHUNK_BYTES,
    SourceInventory,
    _directory_identity,
    _entry_identity,
    _hash_window,
    _open_source,
    _SourceStamp,
)

CARVE_CHECKPOINT_SCHEMA = "carve-checkpoint-v3"
CARVE_CHECKPOINT_NAME = "rapidtriage-carve.checkpoint.json"
CARVE_RESUME_AUDIT = "rapidtriage-carve.resume-audit.jsonl"


def _config_fingerprint(
    *,
    extract: bool,
    max_scan_bytes: int,
    max_carve_bytes: int,
    max_candidates: int,
    extensions: set[str],
    signatures: Sequence[CarvingSignature],
) -> str:
    material = json.dumps(
        {
            "extract": bool(extract),
            "max_scan_bytes": max_scan_bytes,
            "max_carve_bytes": max_carve_bytes,
            "max_candidates": max_candidates,
            "extensions": sorted(extensions),
            "signature_kinds": [signature.kind for signature in signatures],
            "scan_chunk_bytes": SCAN_CHUNK_BYTES,
            "scan_overlap_bytes": SCAN_OVERLAP_BYTES,
        },
        sort_keys=True,
    )
    return hashlib.sha256(material.encode("utf-8", "backslashreplace")).hexdigest()


def _audit_resume_refusal(output_dir: Path, root: Path, error: CarvingError) -> None:
    event = {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "event": "resume-refused",
        "root": str(root),
        "reason": str(error),
    }
    with (output_dir / CARVE_RESUME_AUDIT).open("a", encoding="utf-8", errors="backslashreplace") as audit:
        audit.write(json.dumps(event) + "\n")


def _load_checkpoint(
    checkpoint_path: Path, fingerprint: str, root: Path, inventory: SourceInventory,
    *, max_scan_bytes: int, extensions: set[str], max_candidates: int, extract: bool,
) -> dict[str, object]:
    source_stamps, pending_entry_ids = inventory.stamps, inventory.pending_entry_ids
    try:
        state = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise CarvingError(
            f"cannot resume: carve checkpoint is unreadable ({exc}); "
            "start a fresh carve in a new output directory"
        ) from exc
    if not isinstance(state, dict) or state.get("schema") != CARVE_CHECKPOINT_SCHEMA:
        raise CarvingError(
            "cannot resume: carve checkpoint schema mismatch; "
            "start a fresh carve in a new output directory"
        )
    if state.get("config_fingerprint") != fingerprint:
        raise CarvingError(
            "cannot resume: carving options changed since the checkpoint was "
            "written; start a fresh carve in a new output directory"
        )
    saved_root = state.get("root")
    if saved_root != str(root) or not root.exists():
        if (root.is_file() and isinstance(saved_root, str)
                and unicodedata.normalize("NFC", saved_root).casefold() == unicodedata.normalize("NFC", str(root)).casefold()):
            raise CarvingError(
                "cannot resume: input root does not match the checkpoint: filename spelling differs. "
                "Restored directory listing can reveal a different stored spelling. "
                "Start a fresh carve in a new output directory."
            )
        raise CarvingError(f"cannot resume: input root does not match the checkpoint: {root}")
    recorded = state.get("source_stamps")
    if not isinstance(recorded, dict):
        raise CarvingError("cannot resume: missing checkpoint source identities")
    if state.get("outside_links", {}) != inventory.outside_links:
        raise CarvingError("cannot resume: input source changed: links that lead out of the input root differ")
    hashes = state.get("scanned_sha256")
    if not isinstance(hashes, dict) or not hashes.keys() <= recorded.keys():
        raise CarvingError("cannot resume: missing checkpoint source hashes")
    missing = recorded.keys() - hashes.keys()
    pending = state.get("directory_errors", {})
    if not isinstance(pending, dict) or (pending and state.get("complete")):
        raise CarvingError("cannot resume: invalid checkpoint directory errors")
    pending_dirs = set()
    for name, error in pending.items():
        path = Path(name)
        recorded_identity = error.get("identity") if isinstance(error, dict) else None
        if path not in inventory.visited_directories or not recorded_identity or recorded_identity != _directory_identity(path):
            raise CarvingError(f"cannot resume: cannot verify input directory: {path}")
        if error.get("allow_discovery") is True:
            pending_dirs.add(path)
    for name, current_error in inventory.directory_errors.items():
        path = Path(name)
        current_error["allow_discovery"] = path in pending_dirs or not pending_dirs.isdisjoint(path.parents)
    # WHY: Only a previously unenumerated subtree can reveal new source records on resume.
    for key in source_stamps.keys() - recorded.keys():
        if pending_dirs.isdisjoint((root / key).parents):
            raise CarvingError(f"cannot resume: input source changed: {root / key}")
    previous_ids = state.get("pending_entry_ids", {})
    if not isinstance(previous_ids, dict):
        raise CarvingError("cannot resume: invalid pending source identities")
    reclassified = set()
    for key in recorded:
        if recorded[key] is None and key in missing and (key in source_stamps or key in inventory.non_sources):
            current_id = pending_entry_ids[key] if key in pending_entry_ids else _entry_identity(root / key)
            if not current_id or previous_ids.get(key) != current_id:
                raise CarvingError(f"cannot resume: cannot verify pending input source: {root / key}")
            if key in inventory.non_sources:
                reclassified.add(key)
        elif key not in source_stamps or recorded[key] != source_stamps[key]:
            raise CarvingError(f"cannot resume: input source changed: {root / key}")
    _validate_progress(state, root, extensions, recorded, max_scan_bytes, max_candidates, extract)
    if _replay_progress(checkpoint_path.with_suffix(".jsonl"), state, root):
        _validate_progress(state, root, extensions, recorded, max_scan_bytes, max_candidates, extract)
    if missing:
        unreadable = {
            row["path"] for row in state.get("skipped", [])
            if isinstance(row, dict) and isinstance(row.get("path"), str)
            and str(row.get("reason")).startswith(("read-error:", "stat-error:"))
        }
        published = {
            row.get("source_path") for row in state.get("entries", []) if isinstance(row, dict)
        }
        if any(str(root / key) not in unreadable or str(root / key) in published for key in missing):
            raise CarvingError("cannot resume: missing checkpoint source hashes")
    if reclassified:
        excluded_paths = {str(root / key) for key in reclassified}
        state["skipped"] = [row for row in state["skipped"] if row["path"] not in excluded_paths]
        state["completed_sources"] = [key for key in state["completed_sources"] if key not in reclassified]
    completed = set(state["completed_sources"])
    for key, expected in hashes.items():
        stamp = source_stamps[key]
        path = root / key
        if stamp is None:
            raise CarvingError(f"cannot resume: missing input source identity: {path}")
        try:
            with _open_source(path, stamp) as handle:
                actual = _hash_window(handle, min(stamp["size"], max_scan_bytes))
        except OSError as exc:
            if key in completed or isinstance(exc, FileNotFoundError):
                raise CarvingError(f"cannot resume: cannot verify input source {path}: {exc}") from exc
            # WHY: A pending source keeps its checkpoint digest so a later retry can detect changed bytes.
            inventory.errors[key] = f"read-error:{exc}"
            continue
        except CarvingError as exc:
            raise CarvingError(f"cannot resume: cannot verify input source {path}: {exc}") from exc
        if actual != expected:
            raise CarvingError(f"cannot resume: input source changed: {path}")
    for entry in state.get("entries", []):
        if entry.get("extracted_path"):
            # WHY: Moving the output directory changes an extract's absolute path but preserves its filename and digest.
            target = checkpoint_path.parent / "carved" / Path(entry["extracted_path"]).name
            try:
                _verify_extract(target, entry)
            except OSError as exc:
                raise CarvingError(f"cannot resume: cannot verify carved extract {target}: {exc}") from exc
            entry["extracted_path"] = str(target)
    return state


def _validate_progress(
    state: dict, root: Path, extensions: set[str], stamps: dict[str, _SourceStamp | None],
    max_scan_bytes: int, max_candidates: int, extract: bool,
) -> None:
    """Cross-check counters and rows before reusing or publishing checkpoint data."""
    error = CarvingError("cannot resume: invalid carve checkpoint progress")
    done = state.get("completed_sources")
    entries = state.get("entries")
    skipped = state.get("skipped")
    if (not isinstance(done, list) or not all(isinstance(key, str) for key in done)
            or not isinstance(entries, list) or len(entries) > max_candidates
            or not isinstance(skipped, list) or type(state.get("complete")) is not bool):
        raise error
    paths = {str(root / key): key for key in stamps}
    completed = set(done)
    if len(completed) != len(done):
        raise error
    unknown = completed - stamps.keys()
    if unknown:
        # WHY: Older v3 checkpoints listed extension-filtered paths as completed despite recording no source bytes.
        if not extensions:
            raise error
        single_file = root.is_file()
        for key in unknown:
            path = Path(key)
            if (
                path.anchor or ".." in path.parts or "\x00" in key or str(path) != key
                or (key == ".") != single_file or (root / path).suffix.lower() in extensions
            ):
                raise error
        completed.difference_update(unknown)
        state["completed_sources"] = [key for key in done if key in completed]
    failed = set()
    for row in skipped:
        if (not isinstance(row, dict) or not isinstance(row.get("path"), str)
                or row["path"] not in paths or not isinstance(row.get("reason"), str)
                or not row["reason"]):
            raise error
        failed.add(paths[row["path"]])
    scanned = {key for key in completed - failed if stamps.get(key) and stamps[key]["size"] > 0}
    for field, expected in (
        ("scanned_files", len(scanned)),
        ("scanned_bytes", sum(min(stamps[key]["size"], max_scan_bytes) for key in scanned)),
    ):
        if type(state.get(field)) is not int or state[field] != expected:
            raise error
    for row in entries:
        if (not isinstance(row, dict) or not isinstance(row.get("source_path"), str)
                or paths.get(row["source_path"]) not in scanned
                or not isinstance(row.get("kind"), str) or row["kind"] not in SIGNATURE_KINDS
                or type(row.get("offset")) is not int or row["offset"] < 0
                or not isinstance(row.get("status"), str)):
            raise error
        size = row.get("size")
        if (type(size) is not int or size < 0 or row.get("end_offset") != row["offset"] + size
                or not isinstance(row.get("recovery"), dict)):
            raise error
        if row["status"] != STATUS_REJECTED:
            digest = row.get("sha256")
            if (not isinstance(digest, str) or len(digest) != 64
                    or any(c not in "0123456789abcdef" for c in digest)):
                raise error
        path = row.get("extracted_path")
        if extract and row["status"] != STATUS_REJECTED:
            if not isinstance(path, str) or not path:
                raise error
        elif path is not None:
            raise error
    if (state["complete"] and len(entries) < max_candidates
            and not set(stamps).issubset(completed | failed)):
        raise error


def _append_progress(
    journal: Path, generation: str, first: bool, key: str, entries: list,
    scanned: int, failure: dict | None,
) -> None:
    record = {"source": key, "entries": entries, "scanned": scanned, "failure": failure}
    data = (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8", "backslashreplace")
    with journal.open("wb" if first else "ab") as handle:
        if first:
            data = (generation + "\n").encode("ascii") + data
        if handle.write(data) != len(data):
            raise OSError("short write in carving progress journal")
        handle.flush()
        os.fsync(handle.fileno())
    if first:
        _sync_directory(journal.parent)


def _replay_progress(journal: Path, state: dict, root: Path) -> bool:
    generation = state.get("generation")
    if generation is None or not journal.exists():
        return False
    try:
        with journal.open("rb") as handle:
            if handle.readline() != (generation + "\n").encode("ascii"):
                return False
            failures = {row["path"]: row for row in state["skipped"]}
            completed = set(state["completed_sources"])
            for line in handle:
                if not line.endswith(b"\n"):
                    # WHY: A missing newline marks an incomplete JSONL append, so this source still needs a retry.
                    break
                record = json.loads(line)
                key = record["source"]
                path = str(root / key)
                if key not in state["source_stamps"] or key in completed:
                    raise ValueError("unexpected source in progress journal")
                failure = record["failure"]
                if failure is not None:
                    if failure["path"] != path or record["entries"] or record["scanned"] != 0:
                        raise ValueError("invalid failed source in progress journal")
                    failures[path] = failure
                    continue
                if any(row["source_path"] != path for row in record["entries"]):
                    raise ValueError("invalid entries in progress journal")
                completed.add(key)
                state["completed_sources"].append(key)
                state["entries"].extend(record["entries"])
                state["scanned_files"] += 1
                state["scanned_bytes"] += record["scanned"]
                failures.pop(path, None)
            state["skipped"] = list(failures.values())
            return True
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise CarvingError(f"cannot resume: invalid carve progress journal: {exc}") from exc


def _write_checkpoint(
    checkpoint_path: Path,
    fingerprint: str,
    *,
    root: Path,
    inventory: SourceInventory,
    scanned_hashes: dict[str, str],
    completed_sources: set[str],
    entries: Sequence[dict[str, object]],
    skipped: Sequence[dict[str, object]],
    scanned_files: int,
    scanned_bytes: int,
    complete: bool = False,
    generation: str,
    producers: Sequence[dict[str, str]],
) -> None:
    state = {
        "schema": CARVE_CHECKPOINT_SCHEMA,
        "generation": generation,
        "config_fingerprint": fingerprint,
        "producers": list(producers),
        "root": str(root),
        "source_stamps": inventory.stamps,
        "directory_errors": inventory.directory_errors,
        "pending_entry_ids": inventory.pending_entry_ids,
        "outside_links": inventory.outside_links,
        "scanned_sha256": scanned_hashes,
        "complete": complete,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "completed_sources": sorted(completed_sources),
        "entries": list(entries),
        "skipped": list(skipped),
        "scanned_files": scanned_files,
        "scanned_bytes": scanned_bytes,
    }
    with _atomic_output(checkpoint_path) as tmp:
        tmp.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8", errors="backslashreplace")
