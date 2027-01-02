"""Carve checkpoint, progress journal, and resume validation."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import stat
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .candidates import _sqlite_wal_frame
from .publication import _atomic_output, _sync_directory, _verify_extract
from .scan import SCAN_OVERLAP_BYTES
from .signatures import (
    SIGNATURE_KINDS,
    STATUS_REJECTED,
    CarvingError,
    CarvingSignature,
    CarvingSourceChanged,
)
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
CARVE_RESULT_REVISION = 4
"""What carving finds in the same bytes: raised when a format is read differently (2: EML header names in any letter case, MIME
boundaries, 3: Office parts beyond the ZIP probe, 4: SQLite WAL frames)."""
CARVE_CHECKPOINT_NAME = "rapidtriage-carve.checkpoint.json"
CARVE_RESUME_AUDIT = "rapidtriage-carve.resume-audit.jsonl"
_UNREAD_REASONS = ("read-error:", "stat-error:", "scan-io-error:")


def _config_fingerprints(
    *,
    extract: bool,
    max_scan_bytes: int,
    max_carve_bytes: int,
    max_candidates: int,
    extensions: set[str],
    signatures: Sequence[CarvingSignature],
) -> tuple[str, ...]:
    """Current options digest, then the equivalent per-pattern digests of older checkpoints."""
    options = {
        "extract": bool(extract),
        "max_scan_bytes": max_scan_bytes,
        "max_carve_bytes": max_carve_bytes,
        "max_candidates": max_candidates,
        "extensions": sorted(extensions),
        "scan_chunk_bytes": SCAN_CHUNK_BYTES,
        "scan_overlap_bytes": SCAN_OVERLAP_BYTES,
    }
    patterns = [signature.kind for signature in signatures]
    # WHY: provenance in the 0.2.1 checkpoint counted the three EML start patterns separately for one selected format.
    legacy = [kind for kind in patterns for _ in range(3 if kind == "eml" else 1)]
    variants = dict.fromkeys((tuple(dict.fromkeys(patterns)), tuple(patterns), tuple(legacy)))
    return tuple(
        hashlib.sha256(json.dumps({**options, "signature_kinds": kinds}, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()
        for kinds in variants
    )


def _audit_resume_refusal(output_dir: Path, root: Path, error: CarvingError, *, event_name: str = "resume-refused") -> None:
    event = {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "event": event_name,
        "root": str(root),
        "reason": str(error),
    }
    with (output_dir / CARVE_RESUME_AUDIT).open("a", encoding="utf-8", errors="backslashreplace") as audit:
        audit.write(json.dumps(event) + "\n")


def _is_no_directory(path: Path) -> bool:
    """Whether the folder was removed or replaced; False when that cannot be seen."""
    try:
        return not stat.S_ISDIR(path.lstat().st_mode)
    except (FileNotFoundError, NotADirectoryError):
        return True
    except OSError:
        return False


@dataclass
class _Differences:
    """Where the evidence is not the one of a checkpoint; ``unverified`` says why the rest cannot be told."""

    changed: list[Path] = field(default_factory=list)
    gone: list[Path] = field(default_factory=list)
    unverified: str = ""

    def leave_open(self, reason: str) -> None:
        self.unverified = self.unverified or reason

    def raise_changed(self, state: dict[str, Any], root: Path) -> None:
        """Raise when a difference is proven, whatever else could not be verified.

        WHY: evidence: the files that the earlier carving could not read and that are not the same any more are named; their
        content was never searched."""
        if self.changed or self.gone:
            first = (self.changed or self.gone)[0]
            unread = {*state.get("directory_errors", {}), *(row["path"] for row in state["skipped"] if row["reason"].startswith(_UNREAD_REASONS))}
            unread |= {str(root / key) for key in state["source_stamps"].keys() - set(state["completed_sources"])}
            replaced = unread & {str(path) for path in (*self.changed, *self.gone)}
            before = state.get("restarted") or {}
            # WHY: evidence: a run that was stopped had searched these files, so they and their folders are not unread any more.
            searched = {root / key for key in state["completed_sources"]}
            known = {str(path) for file in searched for path in (file, *file.parents)}
            found = {(row["source_path"], row["offset"], row["sha256"]) for row in state["entries"] if row.get("sha256")}
            found |= {tuple(row) for row in before.get("earlier_candidates") or []}
            raise CarvingSourceChanged(
                f"cannot resume: input source changed: {first}",
                {
                    "changed_count": len(self.changed),
                    "gone_count": len(self.gone),
                    "examples": [str(path) for path in (*self.changed, *self.gone)[:3]],
                    "earlier_candidates": sorted(found),
                    "unread_and_replaced": sorted(replaced.union(before.get("unread_and_replaced") or [])),
                    "unread_before": sorted((unread - replaced).union(set(before.get("unread_before") or []) - known)),
                },
            )


def _compare_sources(state: dict[str, Any], inventory: SourceInventory, root: Path) -> tuple[_Differences, set[str]]:
    """The differences between the listing of a checkpoint and the present one, and the unread entries that are no files.

    WHY: evidence: only a file that is listed and read as another one, or missing from a folder that was listed, has changed.
    What cannot be listed or read now is left open."""
    found = _Differences()
    recorded, current = state["source_stamps"], inventory.stamps
    unlisted = {Path(name) for name in inventory.directory_errors}
    pending_dirs = _pending_directories(state, inventory, found)

    def below(key: str, folders: set[Path]) -> bool:
        return not folders.isdisjoint((root / key).parents)

    reclassified = set()
    previous_ids = state.get("pending_entry_ids", {})
    for key, stamp in recorded.items():
        path = root / key
        if key not in current and key not in inventory.non_sources and key not in inventory.outside_links:
            if below(key, unlisted):
                found.leave_open(f"cannot verify input source in an unlisted folder: {path}")
            else:
                found.gone.append(path)
        elif stamp is None:
            here = inventory.pending_entry_ids[key] if key in inventory.pending_entry_ids else _entry_identity(path)
            if not here or not previous_ids.get(key):
                found.leave_open(f"cannot verify pending input source: {path}")
            elif here != previous_ids[key]:
                found.changed.append(path)
            elif key not in current:
                reclassified.add(key)
        elif key in current and current[key] is None:
            found.leave_open(f"cannot verify input source: {path}")
        elif current.get(key) != stamp:
            found.changed.append(path)
    # WHY: Only a previously unenumerated subtree can reveal new source records on resume.
    links = state.get("outside_links", {})
    for key in sorted((current.keys() | inventory.outside_links.keys()) - recorded.keys()):
        if links.get(key) != inventory.outside_links.get(key) or key not in links:
            if key in links and key in current and current[key] is None:
                found.leave_open(f"cannot verify a link: {root / key}")
            elif not below(key, pending_dirs):
                found.changed.append(root / key)
    for key in sorted(links.keys() - current.keys() - inventory.outside_links.keys()):
        if below(key, unlisted):
            found.leave_open(f"cannot verify a link in an unlisted folder: {root / key}")
        else:
            found.gone.append(root / key)
    return found, reclassified


def _pending_directories(state: dict[str, Any], inventory: SourceInventory, found: _Differences) -> set[Path]:
    """The folders that could not be listed before, whose content may be new now; replaced ones go to ``found``."""
    pending_dirs = set()
    for name, error in state.get("directory_errors", {}).items():
        path = Path(name)
        recorded_identity = error.get("identity") if isinstance(error, dict) else None
        identity = _directory_identity(path)
        if recorded_identity and not identity and _is_no_directory(path):
            found.gone.append(path)
        elif not recorded_identity or not identity:
            found.leave_open(f"cannot verify input directory: {path}")
        elif identity != recorded_identity:
            found.changed.append(path)
        elif path not in inventory.visited_directories:
            found.leave_open(f"cannot verify input directory: {path}")
        elif error.get("allow_discovery") is True:
            pending_dirs.add(path)
    for name, current_error in inventory.directory_errors.items():
        path = Path(name)
        current_error["allow_discovery"] = path in pending_dirs or not pending_dirs.isdisjoint(path.parents)
    return pending_dirs


def _load_checkpoint(
    checkpoint_path: Path, fingerprints: tuple[str, ...], root: Path, inventory: SourceInventory,
    *, max_scan_bytes: int, extensions: set[str], max_candidates: int, extract: bool, checks_containers: bool,
) -> dict[str, object]:
    source_stamps = inventory.stamps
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
    if state.get("config_fingerprint") not in fingerprints:
        raise CarvingError(
            "cannot resume: carving options changed since the checkpoint was "
            "written; start a fresh carve in a new output directory"
        )
    # WHY: revision 3 changed only Office/HWPX. Keep verifying and reusing extracts from other scans.
    if result_revision(state) == 2 and not checks_containers:
        state["result_revision"] = 3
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
    hashes = state.get("scanned_sha256")
    if not isinstance(hashes, dict) or not hashes.keys() <= recorded.keys():
        raise CarvingError("cannot resume: missing checkpoint source hashes")
    missing = recorded.keys() - hashes.keys()
    pending = state.get("directory_errors", {})
    if not isinstance(pending, dict) or (pending and state.get("complete")):
        raise CarvingError("cannot resume: invalid checkpoint directory errors")
    if not isinstance(state.get("pending_entry_ids", {}), dict) or not isinstance(state.get("outside_links", {}), dict):
        raise CarvingError("cannot resume: invalid pending source identities")
    _validate_progress(state, root, extensions, recorded, max_scan_bytes, max_candidates, extract)
    if _replay_progress(checkpoint_path.with_suffix(".jsonl"), state, root):
        _validate_progress(state, root, extensions, recorded, max_scan_bytes, max_candidates, extract)
    # Only page-one frames changed in revision 4. Check old hits while verifying
    # their sources, so ordinary databases keep their extracts and can resume in place.
    sqlite_offsets: dict[str, list[int]] = {}
    if result_revision(state) == 3:
        for row in state["entries"]:
            if row["kind"] == "sqlite" and row["status"] != STATUS_REJECTED:
                sqlite_offsets.setdefault(row["source_path"], []).append(row["offset"])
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
    found, reclassified = _compare_sources(state, inventory, root)
    found.raise_changed(state, root)
    if reclassified:
        excluded_paths = {str(root / key) for key in reclassified}
        state["skipped"] = [row for row in state["skipped"] if row["path"] not in excluded_paths]
        state["completed_sources"] = [key for key in state["completed_sources"] if key not in reclassified]
    completed = set(state["completed_sources"])
    for key, expected in hashes.items():
        stamp = source_stamps.get(key)
        path = root / key
        if stamp is None:
            found.leave_open(f"missing input source identity: {path}")
            continue
        try:
            with _open_source(path, stamp) as handle:
                limit = min(stamp["size"], max_scan_bytes)
                actual = _hash_window(handle, limit)
                if sqlite_offsets and actual == expected:
                    offsets = sqlite_offsets.get(str(path), ())
                    if not any(_sqlite_wal_frame(handle, offset, None, limit) for offset in offsets):
                        sqlite_offsets.pop(str(path), None)
        except FileNotFoundError:
            found.gone.append(path)
        except OSError as exc:
            if key in completed:
                found.leave_open(f"cannot verify input source {path}: {exc}")
            else:
                # WHY: A pending source keeps its checkpoint digest so a later retry can detect changed bytes.
                inventory.errors[key] = f"read-error:{exc}"
        except CarvingSourceChanged:
            found.changed.append(path)
        else:
            if actual != expected:
                found.changed.append(path)
    found.raise_changed(state, root)
    if found.unverified:
        raise CarvingError(f"cannot resume: {found.unverified}")
    if result_revision(state) == 3 and not sqlite_offsets:
        state["result_revision"] = 4
    # WHY: evidence extracts of another revision are moved aside, not reused; an interrupted start may have moved them already.
    for entry in state.get("entries", []) if result_revision(state) == CARVE_RESULT_REVISION else ():
        if entry.get("extracted_path"):
            # WHY: Moving the output directory changes an extract's absolute path but preserves its filename and digest.
            target = checkpoint_path.parent / "carved" / Path(entry["extracted_path"]).name
            try:
                _verify_extract(target, entry)
            except OSError as exc:
                raise CarvingError(f"cannot resume: cannot verify carved extract {target}: {exc}") from exc
            entry["extracted_path"] = str(target)
    return state


def result_revision(state: Mapping[str, Any]) -> object:
    return state.get("result_revision", 1)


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
    for counter, expected in (
        ("scanned_files", len(scanned)),
        ("scanned_bytes", sum(min(stamps[key]["size"], max_scan_bytes) for key in scanned)),
    ):
        if type(state.get(counter)) is not int or state[counter] != expected:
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
    if not journal.exists():
        return False
    try:
        with journal.open("rb") as handle:
            if not isinstance(generation, str) or handle.readline() != (generation + "\n").encode("ascii"):
                if journal.is_relative_to(root):
                    raise CarvingError("cannot resume: unrecognized journal in input; use a new output directory")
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
    restarted: dict[str, object] | None = None,
    read_again: dict[str, object] | None = None,
) -> None:
    state = {
        "schema": CARVE_CHECKPOINT_SCHEMA,
        "result_revision": CARVE_RESULT_REVISION,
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
        **({"restarted": restarted} if restarted else {}),
        **({"read_again": read_again} if read_again else {}),
    }
    with _atomic_output(checkpoint_path) as tmp:
        tmp.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8", errors="backslashreplace")
