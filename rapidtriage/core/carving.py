from __future__ import annotations

import datetime as dt
import errno
import hashlib
import io
import json
import os
import stat
import tempfile
import unicodedata
import uuid
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TypedDict

from . import carving_formats as formats
from .docs import write_result
from .input_root import InputRoot, resolve_input_root
from .recovery import (
    CANDIDATE_KIND_CARVED,
    CANDIDATE_KIND_PARTIAL_CORRUPT,
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    VALIDATION_PARTIAL,
    VALIDATION_REJECTED,
    VALIDATION_UNVERIFIED,
    VALIDATION_VALIDATED,
    build_recovery_record,
    count_candidate_kinds,
)

DEFAULT_MAX_SCAN_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_CARVE_BYTES = 50 * 1024 * 1024
DEFAULT_MAX_CANDIDATES = 250

# Source files are scanned in bounded windows so multi-GB inputs do not
# load into memory. The overlap carries incomplete headers across chunk
# boundaries; candidates found in the overlap are emitted once by the
# deferral rule in _scan_source.
SCAN_CHUNK_BYTES = 8 * 1024 * 1024
SCAN_OVERLAP_BYTES = 4096

# Bytes probed at a candidate offset for structural header validation.
HEADER_PROBE_BYTES = 512
# Walker-based signatures first walk this prefix of their carve window; the full window
# (up to max_carve_bytes) is read only when the prefix walk does not reject the candidate.
PREWALK_BYTES = 64 * 1024
# With ``count_rejected=False`` (API) a signature kind whose rejections in one source exceed
# this is not evaluated again in that source (disclosed in the scan ``stats``).
MAX_UNCOUNTED_REJECTIONS_PER_KIND = 2_000
# Rejections that mean "the bytes after this offset are the same unterminated header block":
# the rejected range is claimed so every following header line is not re-parsed (quadratic).
RANGE_CLAIMING_REJECTIONS = frozenset({"eml-header-unterminated"})
# Internal entry key: end of the range an entry claims (stripped before the entry is emitted).
_CLAIM_END = "_claim_end"

CARVE_CHECKPOINT_SCHEMA = "carve-checkpoint-v3"
CARVE_CHECKPOINT_NAME = "rapidtriage-carve.checkpoint.json"
CARVE_RESUME_AUDIT = "rapidtriage-carve.resume-audit.jsonl"
EXTRACT_STEM_MAX_BYTES = 160

STATUS_FOOTER_VALIDATED = "footer-validated"
STATUS_LENGTH_FIELD = "length-field"
STATUS_LENGTH_FIELD_TRUNCATED = "length-field-truncated"
STATUS_BOUNDED_NO_FOOTER = "bounded-no-footer"
STATUS_BOUNDED_HEADER = "bounded-header-candidate"
STATUS_REJECTED = "false-positive-rejected"
# Boundary found by a text heuristic (eml: first NUL byte / next message separator).
STATUS_TEXT_BOUNDARY = formats.STATUS_TEXT_BOUNDARY


class CarvingError(RuntimeError):
    """Raised when bounded carving cannot be completed safely."""


# Validators receive the first HEADER_PROBE_BYTES bytes at the candidate
# offset and return a rejection reason, or None when the structure is
# consistent enough to keep the candidate. Rejected candidates are still
# emitted as ``false-positive-rejected`` rows so the FP decision is
# auditable instead of silent.
def _validate_jpeg(probe: bytes) -> str | None:
    # FF D8 FF <marker>; marker must be a legal JPEG segment marker.
    if len(probe) < 4:
        return "truncated-jpeg-header"
    marker = probe[3]
    if marker in {0x00, 0x01, 0xD8, 0xD9} or 0xE0 <= marker <= 0xEF or 0xC0 <= marker <= 0xFE:
        return None
    return f"invalid-jpeg-marker:0x{marker:02x}"


def _validate_png(probe: bytes) -> str | None:
    # First chunk must be a 13-byte IHDR.
    if len(probe) < 16:
        return "truncated-png-header"
    if probe[8:16] != b"\x00\x00\x00\x0dIHDR":
        return "missing-png-ihdr-chunk"
    return None


def _validate_pdf(probe: bytes) -> str | None:
    if len(probe) < 8:
        return "truncated-pdf-header"
    tail = probe[5:8]
    if not (tail[0:1].isdigit() and tail[1:2] == b"." and tail[2:3].isdigit()):
        return "invalid-pdf-version-marker"
    return None


def _validate_zip(probe: bytes) -> str | None:
    if len(probe) < 10:
        return "truncated-zip-header"
    method = int.from_bytes(probe[8:10], "little")
    # Registered ZIP methods are small integers; arbitrary data matching
    # 'PK\x03\x04' rarely produces a plausible one.
    if method > 99:
        return f"implausible-zip-method:{method}"
    return None


def _sqlite_page_size(probe: bytes) -> int | None:
    if len(probe) < 32:
        return None
    raw = int.from_bytes(probe[16:18], "big")
    size = 65536 if raw == 1 else raw
    if size < 512 or size > 65536 or size & (size - 1):
        return None
    return size


def _validate_sqlite(probe: bytes) -> str | None:
    if len(probe) < 32:
        return "truncated-sqlite-header"
    if _sqlite_page_size(probe) is None:
        return "invalid-sqlite-page-size"
    # File-format write/read versions are 1 (legacy) or 2 (WAL).
    if probe[18] not in (1, 2) or probe[19] not in (1, 2):
        return "invalid-sqlite-format-version"
    # Byte 20 (reserved space) and 21-23 (payload fractions) have fixed ranges.
    if probe[21] != 64 or probe[22] != 32 or probe[23] != 32:
        return "invalid-sqlite-payload-fractions"
    if int.from_bytes(probe[28:32], "big") < 1:
        return "invalid-sqlite-page-count"
    return None


def _sqlite_size_hint(probe: bytes) -> int | None:
    page_size = _sqlite_page_size(probe)
    if page_size is None:
        return None
    page_count = int.from_bytes(probe[28:32], "big")
    if page_count < 1:
        return None
    declared = page_size * page_count
    # The in-header size is only trustworthy when it does not exceed a
    # plausible bound; keep it as a hint, callers still clamp to caps.
    if declared > 64 * 1024 * 1024 * 1024:
        return None
    return declared


def _validate_gif(probe: bytes) -> str | None:
    if len(probe) < 6:
        return "truncated-gif-header"
    if probe[4:6] not in (b"7a", b"9a"):
        return "invalid-gif-version"
    return None


def _validate_7z(probe: bytes) -> str | None:
    if len(probe) < 8:
        return "truncated-7z-header"
    if probe[6] != 0:
        return "invalid-7z-major-version"
    return None


def _validate_rar(probe: bytes) -> str | None:
    if len(probe) < 8:
        return "truncated-rar-header"
    if probe[6:8] not in (b"\x00\x07", b"\x00\x00", b"\x01\x00"):
        return "invalid-rar-version"
    return None


@dataclass(frozen=True)
class CarvingSignature:
    kind: str
    extension: str
    start: bytes
    end: bytes | None
    include_end: bool = True
    validator: Callable[[bytes], str | None] | None = None
    size_hint: Callable[[bytes], int | None] | None = None
    # R3 (plan r3-os-depth §3.3). ``anchor``: the pattern sits this many bytes after
    # the file start (``ftyp`` at +4). ``probe_bytes``: header bytes the validator
    # sees. ``max_bytes``: the format's own length bound (``max_carve_bytes`` still
    # caps it). ``walker``: carve window -> ``(length, status, boundary method)`` or
    # a rejection reason. ``group``: an accepted candidate claims ``[offset, end)``
    # so later matches of the same group inside it (ZIP members of a docx, MP3
    # frames after an ID3 tag, the ``Received:`` lines of one message) are not
    # separate candidates; ``claims_range=False`` (generic zip) is suppressed by a
    # claim but never claims. ``fallback`` signatures lose ties at the same offset
    # (a docx is not reported as a zip as well).
    anchor: int = 0
    probe_bytes: int = HEADER_PROBE_BYTES
    max_bytes: int | None = None
    walker: Callable[[bytes], tuple[int, str, str] | str] | None = None
    group: str | None = None
    claims_range: bool = True
    fallback: bool = False
    # WHY: a format whose end marker bytes also occur inside the file gives, for a carve window, the
    # offset its ``end`` pattern is searched from.
    footer_start: Callable[[bytes], int] | None = None


GIB = formats.GIB
MIB = formats.MIB
ZIP_CONTAINER_PROBE_BYTES = 256 * 1024

SIGNATURES: tuple[CarvingSignature, ...] = (
    CarvingSignature(
        "jpeg", ".jpg", b"\xff\xd8\xff", b"\xff\xd9", validator=_validate_jpeg, footer_start=formats.jpeg_footer_start
    ),
    CarvingSignature("png", ".png", b"\x89PNG\r\n\x1a\n", b"IEND\xaeB`\x82", validator=_validate_png),
    CarvingSignature(
        "pdf", ".pdf", b"%PDF-", b"%%EOF", validator=_validate_pdf, footer_start=formats.pdf_footer_start
    ),
    CarvingSignature(
        "zip", ".zip", b"PK\x03\x04", None, validator=_validate_zip, group="zip", claims_range=False, fallback=True
    ),
    CarvingSignature(
        "sqlite",
        ".sqlite",
        b"SQLite format 3\x00",
        None,
        validator=_validate_sqlite,
        size_hint=_sqlite_size_hint,
    ),
    CarvingSignature(
        "gif", ".gif", b"GIF8", b"\x3b", validator=_validate_gif, footer_start=formats.gif_footer_start
    ),
    CarvingSignature("7z", ".7z", b"7z\xbc\xaf\x27\x1c", None, validator=_validate_7z),
    CarvingSignature("rar", ".rar", b"Rar!\x1a\x07", None, validator=_validate_rar),
    # R3: audio/video, Office/HWP, e-mail, executables, event logs (validators: carving_formats).
    CarvingSignature(
        "wav", ".wav", b"RIFF", None, validator=formats.validate_wav, walker=formats.walk_wav,
        probe_bytes=1024, max_bytes=4 * GIB + 8,
    ),
    CarvingSignature(
        "mp3", ".mp3", b"ID3", None, validator=formats.validate_mp3_id3, walker=formats.walk_mp3_id3,
        max_bytes=512 * MIB, group="mp3",
    ),
    *(
        CarvingSignature(
            "mp3", ".mp3", sync, None, validator=formats.validate_mp3_sync, walker=formats.walk_mp3_sync,
            probe_bytes=4, max_bytes=512 * MIB, group="mp3",
        )
        for sync in (b"\xff\xfb", b"\xff\xfa", b"\xff\xf3", b"\xff\xf2")
    ),
    CarvingSignature(
        "m4a", ".m4a", b"ftyp", None, anchor=4, validator=formats.validate_m4a, walker=formats.walk_bmff,
        max_bytes=4 * GIB, group="bmff",
    ),
    CarvingSignature(
        "mp4", ".mp4", b"ftyp", None, anchor=4, validator=formats.validate_mp4, walker=formats.walk_bmff,
        max_bytes=16 * GIB, group="bmff",
    ),
    *(
        CarvingSignature(
            kind, f".{kind}", b"PK\x03\x04", None, validator=formats.zip_container_validator(kind),
            walker=formats.walk_zip_container(kind), probe_bytes=ZIP_CONTAINER_PROBE_BYTES, max_bytes=2 * GIB,
            group="zip",
        )
        for kind in ("docx", "xlsx", "pptx", "hwpx")
    ),
    CarvingSignature(
        "hwp", ".hwp", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", None, validator=formats.validate_cfb,
        walker=formats.walk_hwp, max_bytes=2 * GIB,
    ),
    *(
        CarvingSignature(
            "eml", ".eml", start, None, validator=formats.validate_eml, walker=formats.walk_eml,
            probe_bytes=formats.EML_HEADER_MAX, max_bytes=64 * MIB, group="eml",
        )
        for start in (b"Return-Path: ", b"Received: from ", b"Delivered-To: ")
    ),
    CarvingSignature(
        "pe", ".exe", b"MZ", None, validator=formats.validate_pe, walker=formats.walk_pe,
        probe_bytes=formats.PE_PROBE_BYTES, max_bytes=2 * GIB,
    ),
    CarvingSignature(
        "evtx", ".evtx", b"ElfFile\x00", None, validator=formats.validate_evtx, walker=formats.walk_evtx,
        probe_bytes=formats.EVTX_HEADER_BLOCK, max_bytes=4 * GIB,
    ),
)

# Several patterns may share a kind (mp3: ID3 + four frame syncs; eml: three header starts).
SIGNATURE_KINDS: tuple[str, ...] = tuple(dict.fromkeys(signature.kind for signature in SIGNATURES))

# Where a carved candidate of each signature kind belongs in the evidence tree (plan
# r3-os-depth §3.3 "복구됨(카빙)" family nodes): (artifact kind, artifact_type, Korean family).
CARVED_FAMILIES: dict[str, tuple[str, str, str]] = {
    "jpeg": ("media-image", "media-image", "이미지"),
    "png": ("media-image", "media-image", "이미지"),
    "gif": ("media-image", "media-image", "이미지"),
    "wav": ("media-image", "media-audio", "오디오"),
    "mp3": ("media-image", "media-audio", "오디오"),
    "m4a": ("media-image", "media-audio", "오디오"),
    "mp4": ("media-image", "media-video", "동영상"),
    "pdf": ("generic-documents", "document", "문서"),
    "docx": ("generic-documents", "document", "문서"),
    "xlsx": ("generic-documents", "document", "문서"),
    "pptx": ("generic-documents", "document", "문서"),
    "hwp": ("generic-documents", "document", "문서"),
    "hwpx": ("generic-documents", "document", "문서"),
    "zip": ("generic-documents", "archive-file-inventory", "압축"),
    "7z": ("generic-documents", "archive-file-inventory", "압축"),
    "rar": ("generic-documents", "archive-file-inventory", "압축"),
    "sqlite": ("windows-filesystem", "database-file", "데이터베이스"),
    "eml": ("email", "email-message", "이메일"),
    "pe": ("windows-execution", "executable-file", "실행 파일"),
    "evtx": ("eventlog", "eventlog-file", "이벤트 로그"),
}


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
    byte_capped = [
        {"path": str(path), "size": stamp["size"], "scanned_bytes": max_scan_bytes}
        for path in sources
        if (key := _source_key(path, source_root)) in completed_sources
        and (stamp := source_stamps[key]) is not None
        and stamp["size"] > max_scan_bytes
    ]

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
            "candidate_cap_reached": cap_reached,
            "byte_capped_source_count": len(byte_capped),
        },
        "resume": {
            "checkpoint_path": str(checkpoint_path),
            "resumed_from_checkpoint": resumed,
            "completed_source_count": len(completed_sources),
        },
        "entries": entries,
        "skipped": report_skipped,
        "byte_capped_sources": byte_capped,
    }
    with _atomic_output(output_dir / "rapidtriage-carve.json") as tmp:
        write_result(payload, tmp)
    # WHY: If cleanup is interrupted, the new generation prevents replaying JSONL records already in the checkpoint.
    generation = uuid.uuid4().hex
    save_progress(complete=not partial)
    journal.unlink(missing_ok=True)
    return payload


def _buffer_matches(buffer: bytes, base: int, signatures: Sequence[CarvingSignature]) -> list[tuple[int, int, int]]:
    """Every header match in ``buffer`` as ``(file offset, tie order, signature index)``, sorted.

    Candidates are processed in offset order (not signature by signature) so a
    range claimed by an accepted container suppresses the matches inside it;
    at one offset specific signatures go before ``fallback`` ones.
    """
    matches: list[tuple[int, int, int]] = []
    for index, signature in enumerate(signatures):
        start_at = 0
        while True:
            pos = buffer.find(signature.start, start_at)
            if pos < 0:
                break
            start_at = pos + 1
            offset = base + pos - signature.anchor
            if offset >= 0:
                matches.append((offset, 1 if signature.fallback else 0, index))
    matches.sort()
    return matches


class _Claims:
    """Accepted ``[start, end)`` ranges per signature group (pruned as the scan moves on)."""

    def __init__(self) -> None:
        self.ranges: dict[str, list[tuple[int, int]]] = {}

    def covers(self, group: str | None, offset: int) -> bool:
        return group is not None and any(start <= offset < end for start, end in self.ranges.get(group, ()))

    def claim(self, signature: CarvingSignature, entry: Mapping[str, object]) -> None:
        """Claim the candidate's verified range: a rejected unterminated header block claims what it
        parsed; a truncated/footerless candidate claims only up to its last verified structure."""
        if signature.group is None or not signature.claims_range:
            return
        explicit = entry.get(_CLAIM_END)
        if entry.get("status") == STATUS_REJECTED and explicit is None:
            return
        start = int(entry["offset"])  # type: ignore[arg-type]
        end = int(explicit) if explicit is not None else int(entry.get("end_offset") or 0)  # type: ignore[arg-type]
        if end > start:
            self.ranges.setdefault(signature.group, []).append((start, end))

    def prune(self, below: int) -> None:
        for group, ranges in self.ranges.items():
            self.ranges[group] = [item for item in ranges if item[1] > below]


@contextmanager
def _open_source(path: Path, stamp: _SourceStamp | None):
    with path.open("rb") as handle:
        if stamp is not None and _source_stamp(os.fstat(handle.fileno()), path) != stamp:
            raise CarvingError(f"input source changed before scan: {path}")
        yield handle
        if stamp is not None and (
            _source_stamp(os.fstat(handle.fileno()), path) != stamp or _source_stamp(path.stat(), path) != stamp
        ):
            raise CarvingError(f"input source changed during scan: {path}")


def _hash_window(handle, remaining: int, *, copy_to=None) -> str:
    digest = hashlib.sha256()
    while remaining:
        chunk = handle.read(min(SCAN_CHUNK_BYTES, remaining))
        if not chunk:
            raise OSError("short read in carving input window")
        digest.update(chunk)
        if copy_to is not None and copy_to.write(chunk) != len(chunk):
            raise OSError("short write in carving verification spool")
        remaining -= len(chunk)
    return digest.hexdigest()


def _sync_directory(path: Path) -> None:
    # WHY: Windows supports flushing the artifact file handle, but os.open cannot open its parent directory for fsync.
    if os.name != "nt":
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


@contextmanager
def _atomic_output(path: Path):
    tmp = path.with_suffix(path.suffix + ".tmp")
    try:
        yield tmp
        with tmp.open("r+b") as handle:
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        _sync_directory(path.parent)
    finally:
        tmp.unlink(missing_ok=True)


def _verify_extract(path: Path, entry: dict[str, object], *, sync: bool = False) -> None:
    if path.is_symlink() or not path.is_file():
        raise OSError(f"missing or invalid carved extract: {path}")
    with path.open("r+b" if sync else "rb") as handle:
        if sync:
            os.fsync(handle.fileno())
        size = os.fstat(handle.fileno()).st_size
        if size != entry.get("size") or _hash_window(handle, size) != entry.get("sha256"):
            raise OSError(f"carved extract failed verification: {path}")


@contextmanager
def _stage_extracts(output_dir: Path, entries: list[dict[str, object]], enabled: bool):
    if not enabled:
        yield output_dir
        return

    # WHY: Extracted bytes stay private until _open_source checks the source identity on exit.
    with tempfile.TemporaryDirectory(prefix=".stage-", dir=output_dir) as tmp:
        yield Path(tmp)
        pending = {}
        for entry in entries:
            if entry["extracted_path"]:
                staged = Path(str(entry["extracted_path"]))
                target = output_dir / staged.name
                if staged not in pending:
                    _verify_extract(staged, entry, sync=True)
                    pending[staged] = (target, entry)
                entry["extracted_path"] = str(target)

        with ExitStack() as rollback:
            for staged, (target, entry) in pending.items():
                if target.exists() or target.is_symlink():
                    # WHY: An earlier scan may have published this name before saving its checkpoint.
                    # Its size and digest must match before the extract can be reused.
                    _verify_extract(target, entry)
                    continue
                os.replace(staged, target)
                rollback.callback(target.unlink)
            if pending:
                _sync_directory(output_dir)
            rollback.pop_all()



def _scan_source(
    path: Path,
    *,
    read_limit: int,
    source_root: Path,
    output_dir: Path,
    extract: bool,
    max_carve_bytes: int,
    remaining: int,
    signatures: Sequence[CarvingSignature],
    expected_stamp: _SourceStamp | None = None,
    expected_sha256: str | None = None,
    check_cancel: Callable[[], None] | None = None,
    on_entry: Callable[[dict[str, object]], None] | None = None,
    count_rejected: bool = True,
    stats: dict[str, object] | None = None,
) -> tuple[list[dict[str, object]], int]:
    """Scan one source in overlapping chunks; returns (entries, bytes_scanned).

    Header matches in the final ``SCAN_OVERLAP_BYTES`` of a window are
    deferred to the next window so headers straddling chunk boundaries
    are not missed. Carving itself seeks to the candidate offset and
    reads a bounded window, so footers may live beyond the scan chunk.
    Matches are handled in offset order; a match inside a range an accepted
    candidate of the same ``group`` claimed is skipped, and a rejection
    whose reason is "not this format at all" (``carving_formats.SILENT_PREFIXES``)
    is dropped without an entry.

    Optional hooks (defaults keep the CLI behaviour): ``check_cancel`` is
    called before every chunk read and every candidate (it raises to stop);
    ``on_entry`` receives each entry as soon as it is built instead of the
    returned list collecting it (so a cancelled scan keeps what it emitted);
    ``count_rejected=False`` stops ``false-positive-rejected`` entries from
    counting toward ``remaining``; a signature kind with more than
    :data:`MAX_UNCOUNTED_REJECTIONS_PER_KIND` rejections in the source is then
    no longer evaluated there (``stats["rejection_capped_kinds"]``).
    """
    entries: list[dict[str, object]] = []
    rejections: dict[str, int] = {}
    capped_kinds: set[str] = set()
    counted = 0
    scanned = 0
    tail = b""
    base = 0  # file offset of buffer[0]
    claims = _Claims()
    staged = extract and expected_sha256 is not None
    with (
        _stage_extracts(output_dir, entries, staged) as destination,
        _open_source(path, expected_stamp) as source,
        ExitStack() as stack,
    ):
        handle = source
        if expected_sha256 is not None:
            # Candidate probes seek independently of the scanner. Serve every read from the
            # same verified bytes, even if the original changes after the resume preflight.
            handle = stack.enter_context(
                tempfile.SpooledTemporaryFile(max_size=SCAN_CHUNK_BYTES, dir=output_dir.parent)
            )
            if _hash_window(source, read_limit, copy_to=handle) != expected_sha256:
                raise CarvingError(f"input source changed before scan: {path}")
            handle.seek(0)
        while True:
            if check_cancel is not None:
                check_cancel()
            chunk = handle.read(min(SCAN_CHUNK_BYTES, read_limit - scanned))
            if not chunk:
                break
            scanned += len(chunk)
            eof = scanned >= read_limit
            buffer = tail + chunk
            # Matches starting in the last SCAN_OVERLAP_BYTES are deferred
            # to the next window; they reappear inside the next tail and
            # are emitted then. Matches already emitted sit below the
            # previous emit limit, which equals this window's base.
            emit_limit = base + len(buffer) - (0 if eof else SCAN_OVERLAP_BYTES)
            probes: dict[tuple[int, int], bytes] = {}
            for offset, _tie, index in _buffer_matches(buffer, base, signatures):
                signature = signatures[index]
                # An anchored pattern (``ftyp`` at +4) whose file start lies before
                # this window was handled by the previous one.
                if offset >= emit_limit or offset < base:
                    continue
                if counted >= remaining:
                    break
                if claims.covers(signature.group, offset) or signature.kind in capped_kinds:
                    continue
                if check_cancel is not None:
                    check_cancel()
                # The probe comes from the buffer when it fits (no extra read);
                # matches at one offset share the same probe object.
                key = (offset, signature.probe_bytes)
                probe = probes.get(key)
                if probe is None:
                    local = offset - base
                    if local >= 0 and local + signature.probe_bytes <= len(buffer):
                        probe = buffer[local : local + signature.probe_bytes]
                    else:
                        handle_position = handle.tell()
                        try:
                            handle.seek(offset)
                            probe = handle.read(min(signature.probe_bytes, max(0, read_limit - offset)))
                        finally:
                            handle.seek(handle_position)
                    probes = {key: probe}
                # Building a candidate seeks to its offset and reads its window;
                # the scan resumes from the chunk position afterwards (without
                # this, the next chunk read continued after the carve window).
                position = handle.tell()
                try:
                    entry = _build_candidate_entry(
                        handle,
                        path=path,
                        file_size=read_limit,
                        offset=offset,
                        signature=signature,
                        output_dir=destination,
                        extract=extract,
                        max_carve_bytes=max_carve_bytes,
                        probe=probe,
                    )
                finally:
                    handle.seek(position)
                if entry is None:
                    continue  # silently not this format
                claims.claim(signature, entry)
                entry.pop(_CLAIM_END, None)
                if count_rejected or entry.get("status") != STATUS_REJECTED:
                    counted += 1
                else:
                    rejections[signature.kind] = rejections.get(signature.kind, 0) + 1
                    if rejections[signature.kind] >= MAX_UNCOUNTED_REJECTIONS_PER_KIND:
                        capped_kinds.add(signature.kind)
                if on_entry is not None and not staged:
                    on_entry(entry)
                else:
                    entries.append(entry)
            tail = buffer[-SCAN_OVERLAP_BYTES:]
            base = base + len(buffer) - len(tail)
            claims.prune(base - SCAN_OVERLAP_BYTES)
            if eof:
                break
        if expected_stamp is not None and scanned != read_limit:
            raise CarvingError(f"carving input changed during scan: {path}")
    if staged and on_entry is not None:
        for entry in entries:
            on_entry(entry)
        entries.clear()
    if stats is not None and capped_kinds:
        stats.setdefault("rejection_capped_kinds", {})
        capped = stats["rejection_capped_kinds"]
        if isinstance(capped, dict):
            for kind in sorted(capped_kinds):
                capped[kind] = int(capped.get(kind, 0)) + 1
    return entries, scanned


def _rejected_entry(
    path: Path, offset: int, signature: CarvingSignature, rejection: str
) -> dict[str, object]:
    return {
        "source_path": str(path),
        "kind": signature.kind,
        "extension": signature.extension,
        "offset": offset,
        "extracted_path": None,
        "end_offset": offset,
        "size": 0,
        "status": STATUS_REJECTED,
        "rejected_reason": rejection,
        "recovery": carved_recovery_record(
            STATUS_REJECTED,
            signature=signature,
            source_path=path,
            offset=offset,
            rejection=rejection,
        ),
    }


def carved_family(kind: str) -> dict[str, object]:
    """``recovery_method`` + the evidence-tree family of a carved candidate (row fields)."""
    family = CARVED_FAMILIES.get(kind)
    fields: dict[str, object] = {"recovery_method": "carved"}
    if family is not None:
        fields.update({"family_kind": family[0], "family_artifact_type": family[1], "family_label": family[2]})
    return fields


def _build_candidate_entry(
    handle,
    *,
    path: Path,
    file_size: int,
    offset: int,
    signature: CarvingSignature,
    output_dir: Path,
    extract: bool,
    max_carve_bytes: int,
    probe: bytes | None = None,
) -> dict[str, object] | None:
    """One candidate entry, or ``None`` when the validator says "not this format" (silent)."""
    limit = max_carve_bytes if signature.max_bytes is None else min(max_carve_bytes, signature.max_bytes)
    window_size = min(limit, file_size - offset)
    # Validate on the header probe first: a rejected candidate never reads its
    # (up to max_carve_bytes) carve window.
    if probe is None:
        handle.seek(offset)
        probe = handle.read(min(signature.probe_bytes, file_size - offset))
    probe = probe[: max(0, min(len(probe), file_size - offset))]
    rejection = _safe_call(signature.validator, probe) if signature.validator else None
    if rejection is not None:
        if rejection.startswith("truncated-") and offset + len(probe) >= file_size:
            return None  # a header cut by the end of the file is not a false positive (silent)
        entry = None if formats.is_silent(rejection) else _rejected_entry(path, offset, signature, rejection)
        if entry is not None and rejection in RANGE_CLAIMING_REJECTIONS:
            entry[_CLAIM_END] = offset + len(probe)
        return entry
    if signature.walker is not None and window_size > PREWALK_BYTES:
        # Pre-walk a small prefix: an MP3 frame sync or a corrupt container is rejected
        # without reading its whole (up to max_carve_bytes) window.
        handle.seek(offset)
        early = _safe_call(signature.walker, handle.read(PREWALK_BYTES))
        if isinstance(early, str) and not formats.prefix_dependent(early):
            return None if formats.is_silent(early) else _rejected_entry(path, offset, signature, early)
    handle.seek(offset)
    window = handle.read(window_size)
    if len(window) != window_size:
        raise OSError(f"short read in candidate window: {path}")
    boundary = _safe_call(signature.walker, window) if signature.walker is not None else None
    if isinstance(boundary, str):
        return None if formats.is_silent(boundary) else _rejected_entry(path, offset, signature, boundary)
    claim_end: int | None = None
    if boundary is not None:
        length, status, boundary_method = boundary[:3]
        carved, end_offset = window[: max(0, length)], max(0, length)
        if len(boundary) > 3:
            claim_end = offset + int(boundary[3])  # type: ignore[misc]
        elif status == STATUS_LENGTH_FIELD_TRUNCATED and length >= len(window):
            claim_end = offset  # a declared length past the window verifies nothing: claim nothing
    else:
        carved, end_offset, status, boundary_method = carve_candidate(
            window, 0, signature, max_carve_bytes=window_size
        )
    digest = hashlib.sha256(carved).hexdigest()
    entry: dict[str, object] = {
        "source_path": str(path),
        "kind": signature.kind,
        "extension": signature.extension,
        "offset": offset,
        "extracted_path": None,
        "end_offset": offset + end_offset,
        "size": len(carved),
        "sha256": digest,
        "status": status,
        "confidence": _status_confidence(status),
        "boundary_method": boundary_method,
        "recovery": carved_recovery_record(
            status,
            signature=signature,
            source_path=path,
            offset=offset,
            boundary_method=boundary_method,
        ),
    }
    if claim_end is not None:
        entry[_CLAIM_END] = claim_end
    if extract:
        stem = path.stem
        encoded = os.fsencode(stem)
        if len(encoded) > EXTRACT_STEM_MAX_BYTES:
            stem = encoded[:EXTRACT_STEM_MAX_BYTES].decode("utf-8", "ignore")
        output_path = output_dir / f"{stem}-{offset:012x}-{digest[:12]}{signature.extension}"
        if output_path.write_bytes(carved) != len(carved):
            raise OSError(f"short write in carved extract: {output_path}")
        entry["extracted_path"] = str(output_path)
    return entry


def _safe_call(function: Callable[[bytes], object], data: bytes):
    """A validator/walker result; running out of memory on a hostile structure is a rejection."""
    try:
        return function(data)
    except MemoryError:
        return f"{getattr(function, '__name__', 'walker')}-memory-exhausted"


def _status_confidence(status: str) -> str:
    if status in (STATUS_FOOTER_VALIDATED, STATUS_LENGTH_FIELD):
        return CONFIDENCE_HIGH
    if status in (STATUS_LENGTH_FIELD_TRUNCATED, STATUS_TEXT_BOUNDARY):
        return CONFIDENCE_MEDIUM
    return CONFIDENCE_LOW


def carve_buffer(
    data: bytes,
    *,
    source_path: Path,
    output_dir: Path,
    extract: bool,
    max_carve_bytes: int,
    remaining: int,
    signatures: Sequence[CarvingSignature] | None = None,
) -> list[dict[str, object]]:
    """Carve candidates out of an in-memory buffer.

    Kept for callers that already hold bytes (tests, memory dumps). The
    file-scanning path uses ``_scan_source`` so chunk boundaries are
    handled by overlapping windows instead of whole-file reads. Same
    validators, walkers, range claims and silent drops as ``_scan_source``.
    """
    selected = list(signatures or SIGNATURES)
    entries: list[dict[str, object]] = []
    claims = _Claims()
    handle = io.BytesIO(data)
    # Same rules as ``_scan_source`` (range claims only; no per-signature resume point), so
    # the in-memory and the chunked file scan report the same candidates.
    for offset, _tie, index in _buffer_matches(data, 0, selected):
        if remaining <= 0:
            break
        signature = selected[index]
        if claims.covers(signature.group, offset):
            continue
        entry = _build_candidate_entry(
            handle,
            path=source_path,
            file_size=len(data),
            offset=offset,
            signature=signature,
            output_dir=output_dir,
            extract=extract,
            max_carve_bytes=max_carve_bytes,
        )
        if entry is None:
            continue
        claims.claim(signature, entry)
        entry.pop(_CLAIM_END, None)
        entries.append(entry)
        remaining -= 1
    return sorted(entries, key=lambda item: (str(item["source_path"]), int(item["offset"])))


def carved_recovery_record(
    status: str,
    *,
    signature: CarvingSignature,
    source_path: Path,
    offset: int,
    boundary_method: str | None = None,
    rejection: str | None = None,
) -> dict[str, object]:
    if status == STATUS_REJECTED:
        return build_recovery_record(
            CANDIDATE_KIND_CARVED,
            confidence=CONFIDENCE_LOW,
            validation_status=VALIDATION_REJECTED,
            deletion_state="unallocated-candidate",
            source_path=str(source_path),
            source_offset=offset,
            boundary_method="signature-header",
            signature_type=signature.kind,
            limitation=f"Header signature matched but structural validation rejected the candidate: {rejection}.",
        )
    if status == STATUS_FOOTER_VALIDATED:
        return build_recovery_record(
            CANDIDATE_KIND_CARVED,
            confidence=CONFIDENCE_HIGH,
            validation_status=VALIDATION_VALIDATED,
            deletion_state="unallocated-candidate",
            source_path=str(source_path),
            source_offset=offset,
            boundary_method=boundary_method or "signature-footer",
            signature_type=signature.kind,
            limitation=(
                "Validated at signature level only; internal structure and "
                "content integrity are not verified."
            ),
        )
    if status == STATUS_LENGTH_FIELD:
        return build_recovery_record(
            CANDIDATE_KIND_CARVED,
            confidence=CONFIDENCE_HIGH,
            validation_status=VALIDATION_VALIDATED,
            deletion_state="unallocated-candidate",
            source_path=str(source_path),
            source_offset=offset,
            boundary_method=boundary_method or "length-field",
            signature_type=signature.kind,
            limitation=(
                "Boundary derived from the format's declared length field; "
                "internal page structure is not verified."
            ),
        )
    if status == STATUS_TEXT_BOUNDARY:
        return build_recovery_record(
            CANDIDATE_KIND_CARVED,
            confidence=CONFIDENCE_MEDIUM,
            validation_status=VALIDATION_PARTIAL,
            deletion_state="unallocated-candidate",
            source_path=str(source_path),
            source_offset=offset,
            boundary_method=boundary_method or "text-boundary",
            signature_type=signature.kind,
            limitation=(
                "Header block validated; the end is the first NUL byte or the next "
                "message separator, so the body may be cut short or include trailing text."
            ),
        )
    if status in (STATUS_BOUNDED_NO_FOOTER, STATUS_LENGTH_FIELD_TRUNCATED):
        return build_recovery_record(
            CANDIDATE_KIND_PARTIAL_CORRUPT,
            confidence=CONFIDENCE_MEDIUM if status == STATUS_LENGTH_FIELD_TRUNCATED else CONFIDENCE_LOW,
            validation_status=VALIDATION_PARTIAL,
            deletion_state="unallocated-candidate",
            source_path=str(source_path),
            source_offset=offset,
            boundary_method=boundary_method or "signature-footer",
            signature_type=signature.kind,
            limitation=(
                "Declared length or footer extends beyond the bounded scan "
                "window; the candidate may be truncated or a false positive."
            ),
        )
    return build_recovery_record(
        CANDIDATE_KIND_CARVED,
        confidence=CONFIDENCE_LOW,
        validation_status=VALIDATION_UNVERIFIED,
        deletion_state="unallocated-candidate",
        source_path=str(source_path),
        source_offset=offset,
        boundary_method=boundary_method or "header-only-bounded",
        signature_type=signature.kind,
        limitation=(
            "No footer or length field bounds this format; the candidate "
            "is bounded only by max_carve_bytes and needs manual validation."
        ),
    )


def carve_candidate(
    data: bytes,
    offset: int,
    signature: CarvingSignature,
    *,
    max_carve_bytes: int,
) -> tuple[bytes, int, str, str]:
    """Return (bytes, end_offset, status, boundary_method)."""
    max_end = min(len(data), offset + max_carve_bytes)
    if signature.size_hint is not None:
        declared = signature.size_hint(data[offset : offset + HEADER_PROBE_BYTES])
        if declared is not None:
            hinted_end = offset + declared
            if hinted_end <= max_end:
                return data[offset:hinted_end], hinted_end, STATUS_LENGTH_FIELD, "length-field"
            return data[offset:max_end], max_end, STATUS_LENGTH_FIELD_TRUNCATED, "length-field"
    if signature.end is None:
        return data[offset:max_end], max_end, STATUS_BOUNDED_HEADER, "header-only-bounded"

    search_from = offset + len(signature.start)
    if signature.footer_start is not None:
        window = data if offset == 0 and max_end == len(data) else data[offset:max_end]
        search_from = max(search_from, offset + signature.footer_start(window))
    end_at = data.find(signature.end, search_from, max_end)
    if end_at < 0:
        return data[offset:max_end], max_end, STATUS_BOUNDED_NO_FOOTER, "signature-footer"
    end_offset = end_at + len(signature.end) if signature.include_end else end_at
    return data[offset:end_offset], end_offset, STATUS_FOOTER_VALIDATED, "signature-footer"


def iter_carving_sources(
    root: Path, *, on_error: Callable[[OSError], None] | None = None,
    visited: set[Path] | None = None, exclude_dir: Path | None = None,
) -> Iterable[Path]:
    for path, _ in _iter_carving_entries(root, on_error=on_error, visited=visited, exclude_dir=exclude_dir):
        yield path


def _iter_carving_entries(
    root: Path, *, on_error: Callable[[OSError], None] | None,
    visited: set[Path] | None, exclude_dir: Path | None, include_directory_links: bool = False,
) -> Iterable[tuple[Path, os.DirEntry | None]]:
    if root.is_file():
        yield root, None
        return
    directories = [root]
    while directories:
        parent = directories.pop()
        if os.path.islink(parent):
            continue
        try:
            with os.scandir(parent) as listing:
                entries = list(listing)
        except OSError as exc:
            if on_error:
                on_error(exc)
            continue
        if visited is not None:
            visited.add(parent)
        children = []
        for entry in entries:
            path = parent / entry.name
            try:
                is_dir = entry.is_dir(follow_symlinks=not include_directory_links)
            except OSError:
                is_dir = False
            if is_dir:
                if path != exclude_dir:
                    children.append(path)
            else:
                yield path, entry
        directories.extend(reversed(children))


def _entry_identity(path: Path, entry: os.DirEntry | None = None) -> dict[str, int] | None:
    try:
        if entry is None:
            info = path.lstat()
            device, inode = info.st_dev, info.st_ino
        else:
            device, inode = path.parent.stat().st_dev, entry.inode()
    except OSError:
        return None
    return {"device": device, "inode": inode} if inode else None


def normalize_extensions(extensions: Sequence[str] | None) -> set[str]:
    if not extensions:
        return set()
    return {item.lower() if item.startswith(".") else f".{item.lower()}" for item in extensions}


def _select_signatures(kinds: Sequence[str] | None) -> list[CarvingSignature]:
    if not kinds:
        return list(SIGNATURES)
    wanted = {str(kind).strip().lower() for kind in kinds if str(kind or "").strip()}
    unknown = wanted - set(SIGNATURE_KINDS)
    if unknown:
        raise CarvingError(
            f"unknown signature kinds: {', '.join(sorted(unknown))} "
            f"(supported: {', '.join(SIGNATURE_KINDS)})"
        )
    return [signature for signature in SIGNATURES if signature.kind in wanted]


def _directory_identity(path: Path) -> dict[str, int] | None:
    try:
        info = path.lstat()
    except OSError:
        return None
    if not stat.S_ISDIR(info.st_mode) or not info.st_ino:
        return None
    return {"device": info.st_dev, "inode": info.st_ino}


def _source_key(path: Path, source_root: Path) -> str:
    try:
        return str(path.relative_to(source_root))
    except ValueError:
        return str(path)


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
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _directory_entry_path(path: Path, *, allow_unlisted_parent: bool = False) -> Path:
    """Recover the stored spelling when the filesystem accepts a case alias."""
    folded = unicodedata.normalize("NFC", path.name).casefold()
    candidates = []
    try:
        siblings = os.scandir(path.parent)
    except PermissionError:
        if allow_unlisted_parent:
            return path
        raise
    with siblings:
        for sibling in siblings:
            if sibling.name == path.name:
                return path
            if unicodedata.normalize("NFC", sibling.name).casefold() == folded:
                candidates.append(Path(sibling.path))
    # WHY: Two case-sensitive hard links can share an inode, so only the exact name preserves path provenance.
    identity = path.lstat()
    return next((p for p in candidates if os.path.samestat(p.lstat(), identity)), path)


def _nested_output_path(root: Path, output: Path) -> Path:
    """Use the spelling source enumeration will see for a nested destination."""
    if root.is_dir():
        for parent in (output, *output.parents):
            if parent == root or (parent.is_dir() and parent.samefile(root)):
                nested = root
                for name in output.relative_to(parent).parts:
                    nested = nested / name
                    if nested.exists():
                        nested = _directory_entry_path(nested)
                return nested
    return output


class _LinkStamp(TypedDict, total=False):
    link_target: str


class _SourceStamp(_LinkStamp):
    size: int
    mtime_ns: int
    device: int
    inode: int


def _source_stamp(info: os.stat_result, path: Path) -> _SourceStamp:
    stamp: _SourceStamp = {
        "size": info.st_size, "mtime_ns": info.st_mtime_ns, "device": info.st_dev, "inode": info.st_ino,
    }
    if path.is_symlink():
        stamp["link_target"] = os.readlink(path)
    return stamp


def _audit_resume_refusal(output_dir: Path, root: Path, error: CarvingError) -> None:
    event = {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "event": "resume-refused",
        "root": str(root),
        "reason": str(error),
    }
    with (output_dir / CARVE_RESUME_AUDIT).open("a", encoding="utf-8") as audit:
        audit.write(json.dumps(event) + "\n")


def _load_checkpoint(
    checkpoint_path: Path, fingerprint: str, root: Path,
    source_stamps: dict[str, _SourceStamp | None], max_scan_bytes: int, source_errors: dict[str, str],
    extensions: set[str], max_candidates: int, extract: bool, visited_directories: set[Path],
    directory_errors: dict[str, dict[str, object]],
    pending_entry_ids: dict[str, dict[str, int] | None], non_sources: set[str],
) -> dict[str, object]:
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
        if path not in visited_directories or not recorded_identity or recorded_identity != _directory_identity(path):
            raise CarvingError(f"cannot resume: cannot verify input directory: {path}")
        if error.get("allow_discovery") is True:
            pending_dirs.add(path)
    for name, current_error in directory_errors.items():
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
        if recorded[key] is None and key in missing and (key in source_stamps or key in non_sources):
            current_id = pending_entry_ids[key] if key in pending_entry_ids else _entry_identity(root / key)
            if not current_id or previous_ids.get(key) != current_id:
                raise CarvingError(f"cannot resume: cannot verify pending input source: {root / key}")
            if key in non_sources:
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
            source_errors[key] = f"read-error:{exc}"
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
    data = (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8")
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
    source_stamps: dict[str, _SourceStamp | None],
    scanned_hashes: dict[str, str],
    completed_sources: set[str],
    entries: Sequence[dict[str, object]],
    skipped: Sequence[dict[str, object]],
    scanned_files: int,
    scanned_bytes: int,
    complete: bool = False,
    generation: str,
    directory_errors: dict[str, dict[str, object]],
    pending_entry_ids: dict[str, dict[str, int] | None],
) -> None:
    state = {
        "schema": CARVE_CHECKPOINT_SCHEMA,
        "generation": generation,
        "config_fingerprint": fingerprint,
        "root": str(root),
        "source_stamps": source_stamps,
        "directory_errors": directory_errors,
        "pending_entry_ids": pending_entry_ids,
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
        tmp.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")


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
