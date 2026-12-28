"""Header signature against extension checks of scanned files."""

from __future__ import annotations

import errno
import hashlib
import json
import os
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import NamedTuple

from .. import collection_index, hash_cache
from ..content_signatures import (
    RECYCLE_BIN_NAME,
    WINDOWS_MEMORY_FILE_NAMES,
    is_swept_recycle_index,
)
from ..deleted_storage import storage_reuse
from ..json_stream import RowSpool, update_rows
from ..models import FileCandidate
from ..provider_progress import StageCancelled, stage_tick
from ..read_ahead import read_ahead
from ..unread_evidence import note_unread
from .categories import (
    _KNOWN_CATEGORY_EXTENSIONS,
    CATEGORY_MAGIC_HEADER_BYTES,
    MAGIC_PROBE_EXTENSIONS,
    category_magic_from_head,
    probe_category_magic,
)

SIGNATURE_MISMATCH_GAP_ID = "visible-file-signature-mismatch"
MAX_SIGNATURE_HEADER_BYTES = 64
STORAGE_REUSED_FLAG = "signature-mismatch-class:storage-reused"
SIGNATURE_RULES: tuple[dict[str, object], ...] = (
    {"id": "windows-pe", "extensions": (".exe", ".dll", ".sys", ".scr", ".com"), "magics": (b"MZ",)},
    {"id": "pdf", "extensions": (".pdf",), "magics": (b"%PDF-",)},
    {"id": "zip-container", "extensions": (".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk"), "magics": (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")},
    {"id": "sqlite", "extensions": (".db", ".sqlite", ".sqlite3"), "magics": (b"SQLite format 3\x00",)},
    {"id": "png", "extensions": (".png",), "magics": (b"\x89PNG\r\n\x1a\n",)},
    {"id": "jpeg", "extensions": (".jpg", ".jpeg"), "magics": (b"\xff\xd8\xff",)},
    {"id": "gif", "extensions": (".gif",), "magics": (b"GIF87a", b"GIF89a")},
    {"id": "ole-cfb", "extensions": (".doc", ".xls", ".ppt", ".msg", ".oft"), "magics": (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",)},
    {"id": "7z", "extensions": (".7z",), "magics": (b"7z\xbc\xaf\x27\x1c",)},
    {"id": "rar", "extensions": (".rar",), "magics": (b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")},
    {"id": "gzip", "extensions": (".gz", ".gzip", ".tgz"), "magics": (b"\x1f\x8b",)},
)
EXPECTED_SIGNATURES_BY_EXTENSION: dict[str, set[str]] = {
    extension: {str(rule["id"])}
    for rule in SIGNATURE_RULES
    for extension in rule["extensions"]  # type: ignore[union-attr]
}


class SignatureScan(NamedTuple):
    """One file's signature check: its payload dict plus what the profile tallies."""

    signature: dict[str, object]
    checked: bool = False
    skipped: str = ""
    empty: bool = False
    read_error: bool = False
    mismatch_direction: str = ""
    unrecognized: bool = False
    unopened: bool = False


def signature_scan_from_head(name: str, extension: str, header: bytes, *, read_error: str = "") -> SignatureScan:
    """The signature outcome for one file from header bytes already read.

    :func:`apply_file_signature_profile` settles its own reads here too, so a scan
    taken while the file inventory reads its head is the scan that pass would have
    made for the same bytes.
    ``read_error`` names the error class when the header could not be read at all.
    """
    rules = _shared_signature_rules_full()
    expected = [] if name.lower() in WINDOWS_MEMORY_FILE_NAMES else sorted(rules["expected"].get(extension, set()))
    signature: dict[str, object] = {
        "status": "not-applicable",
        "detected": None,
        "expected": expected,
        "mismatch": False,
        "risk_flags": [],
    }
    skipped = _signature_skip_reason(name, extension)
    if skipped:
        return SignatureScan(signature, skipped=skipped)
    if not expected and rules["sniff"] is None:
        return SignatureScan(signature)
    if read_error:
        return SignatureScan({**signature, "status": "read-error", "error": read_error}, read_error=True)
    if not header:
        return SignatureScan(signature, empty=True)
    if is_swept_recycle_index(name, header):
        return SignatureScan(signature, skipped="recycle-bin-index-or-data")
    detected, basis = _sniff_signature_with_basis(header, rules["sniff"])
    direction = ""
    checked = False
    if expected:
        checked = True
        if detected not in expected:
            direction = "magic-not-expected-for-extension" if basis == "magic" else "extension-expected-signature-missing"
    else:
        contradicts = rules["contradicts"](detected, extension) if basis == "magic" else None
        if contradicts is None:
            return SignatureScan(signature)
        checked = True
        if contradicts:
            direction = "magic-not-expected-for-extension"
    if not direction:
        return SignatureScan({**signature, "status": "signature-matches-extension", "detected": detected}, checked=checked)
    risk_flags = ["extension-signature-mismatch", f"signature-mismatch:{direction}"]
    return SignatureScan(
        {
            **signature,
            "status": "extension-signature-mismatch",
            "detected": detected,
            "mismatch": True,
            "mismatch_direction": direction,
            "risk_flags": risk_flags,
        },
        checked=checked,
        mismatch_direction=direction,
        unrecognized=direction == "extension-expected-signature-missing",
    )


def signature_head_bytes(name: str, extension: str) -> int:
    """Header bytes the signature scan reads for this file (0 when it reads none).

    Mirrors the passes above: a skip reason reads nothing, an extension with no
    expected signature reads nothing when no sniffer is installed, and otherwise the
    sniffer's window (``SHARED_SIGNATURE_SCAN_BYTES``) is read.
    """
    if _signature_skip_reason(name, extension):
        return 0
    rules = _shared_signature_rules_full()
    if not rules["expected"].get(extension) and rules["sniff"] is None:
        return 0
    return SHARED_SIGNATURE_SCAN_BYTES if rules["sniff"] is not None else MAX_SIGNATURE_HEADER_BYTES


def _has_no_copy(error: OSError) -> bool:
    """Whether the listing alone names the file: a deleted file, or one whose path is too long to write out."""
    return isinstance(error, FileNotFoundError) or error.errno == errno.ENAMETOOLONG


def scan_file_head(path: Path, name: str, extension: str) -> tuple[str | None, SignatureScan]:
    """Read one file head and settle both the category magic and the signature.

    The inventory needs a header for an ambiguous extension and the signature pass
    reads one for every file it does not skip; both are computed from one prefix
    read, so a file is opened once instead of twice. A 4 KiB head per corpus file
    would be 377 MB, so only the outcome is kept, never the bytes.
    """
    signature_bytes = signature_head_bytes(name, extension)
    magic_window = extension in MAGIC_PROBE_EXTENSIONS or extension not in _KNOWN_CATEGORY_EXTENSIONS
    read_bytes = signature_bytes or (CATEGORY_MAGIC_HEADER_BYTES if magic_window else 0)
    if read_bytes == 0:
        return None, signature_scan_from_head(name, extension, b"")
    opened = False
    try:
        # WHY: one open serves the category probe, its PE ``e_lfanew`` seek and the
        # signature head, so the seek never reopens the file for the same evidence bytes
        # (the review's P3-3: an ``e_lfanew`` past the read window must not add an open).
        with collection_index.open_content(path) as handle:
            opened = True
            header = handle.read(read_bytes)
            magic_id = None
            if magic_window and header:
                try:
                    magic_id = category_magic_from_head(header, extension, handle=handle)
                except OSError:
                    # WHY: the ``e_lfanew`` seek is the read step after the head bytes, so a
                    # media error there leaves those bytes valid; the signature outcome stays
                    # the one they give and only the magic is lost, exactly as base's probe
                    # lost its own magic on that seek (re-review P1-1 case B).
                    magic_id = None
    except OSError as exc:
        # WHY: base read the probe's 16 bytes and the signature head in separate opens, so a
        # media error in this merged read must not lose the probe's own magic (re-review P1-1
        # case A); after an open that did succeed the probe re-reads the bytes here exactly as
        # base's did, and the signature outcome is the read error base's signature open
        # produced, with the profile counters base kept. An open that failed outright needs no
        # probe re-read: base's probe would have failed the same way and returned its silent
        # ``None``, so one failed attempt stays base's count instead of two (review P2-2).
        note_unread(path, exc)
        magic_id = probe_category_magic(path, extension) if opened and magic_window else None
        scan = signature_scan_from_head(name, extension, b"", read_error=exc.__class__.__name__ if signature_bytes else "")
        return magic_id, scan._replace(unopened=not _has_no_copy(exc))
    return magic_id, signature_scan_from_head(name, extension, header if signature_bytes else b"")


def apply_file_signature_profile(
    candidates: Sequence[FileCandidate],
    candidate_payloads: Sequence[dict[str, object]],
    *,
    inventory: list[dict[str, object]] | RowSpool | None = None,
    hash_targets: set[str] | None = None,
    hashes_out: dict[str, dict[str, str]] | None = None,
    hash_stats_out: dict[str, os.stat_result] | None = None,
    precomputed: Mapping[str, SignatureScan] | None = None,
) -> dict[str, object]:
    """Extension/header signature check shared with ``windows-filesystem``.

    Parser-quality r2: the rule set and the population match the
    ``file-signature-mismatch`` artifact (same sniffer, same skips, same
    mismatch directions: magic not expected for the extension, expected
    signature missing, strong magic behind an extension without a rule), and
    inventory rows (non-candidate files) are checked too, so both counts
    agree on the same scan root. ``population`` discloses what was checked.

    ``hash_targets`` names the paths a later :func:`build_duplicate_content_groups`
    hashes. A file this pass opens anyway is read once instead of twice, and its
    whole-file digests plus the stat of that same open are recorded in
    ``hashes_out``/``hash_stats_out``. A path this pass never opens (a signature
    skip, or an extension expected to have no signature) is left out of both, so
    the duplicate pass hashes it through the ordinary cached path: the counts,
    the cache events and the failure behaviour stay those of the base code.

    ``precomputed`` is what :func:`scan_file_head` already settled while the file
    inventory read the same head: those paths are not read again (only a hash
    target is, for its digests). The tallies below are the same for the same
    outcome, so the profile is the one the read-per-file code would have built.
    """
    rules = _shared_signature_rules_full()
    head_bytes = SHARED_SIGNATURE_SCAN_BYTES if rules["sniff"] is not None else MAX_SIGNATURE_HEADER_BYTES
    counts: Counter[str] = Counter()
    skip_counts: Counter[str] = Counter()
    direction_counts: Counter[str] = Counter()
    mismatch_candidates: list[dict[str, object]] = []
    unopened_paths: list[str] = []

    def scan(target: tuple[str, str, str]) -> SignatureScan | None:
        """The outcome of one ``(path, name, extension)``; ``None`` when the stage was cancelled."""
        path_text, name, extension = target
        hash_target = hash_targets is not None and path_text in hash_targets
        if precomputed is not None and not hash_target:
            outcome = precomputed.get(path_text)
            if outcome is not None:
                return outcome
        if _signature_skip_reason(name, extension) or (
            rules["sniff"] is None and not rules["expected"].get(extension)
        ):
            return signature_scan_from_head(name, extension, b"")
        try:
            if hash_target:
                header, file_hashes, read_stat = hash_cache.read_head_and_hashes(Path(path_text), head_bytes)
                if file_hashes is not None:
                    if hashes_out is not None:
                        hashes_out[path_text] = file_hashes
                    if hash_stats_out is not None:
                        hash_stats_out[path_text] = read_stat
            else:
                header = collection_index.read_current_head(Path(path_text), head_bytes)
        except OSError as exc:
            unread = signature_scan_from_head(name, extension, b"", read_error=exc.__class__.__name__)
            # WHY: evidence known from a listing alone (a deleted file, a name too long to write out) has no copy to open.
            if not _has_no_copy(exc):
                note_unread(path_text, exc)
            return unread._replace(unopened=not _has_no_copy(exc))
        except StageCancelled:
            return None
        return signature_scan_from_head(name, extension, header)

    inventory_count = 0 if inventory is None else len(inventory)
    population = len(candidate_payloads) + inventory_count

    def tally(outcome: SignatureScan | None, path_text: str, extension: str) -> dict[str, object]:
        if stage_tick("파일 서명 검사 중 · 파일", counts["visited"], population):
            return cancelled_signature(extension)
        counts["visited"] += 1
        if outcome is None:
            return cancelled_signature(extension)
        if outcome.skipped:
            skip_counts[outcome.skipped] += 1
        if outcome.empty:
            skip_counts["empty"] += 1
        if outcome.mismatch_direction:
            direction_counts[outcome.mismatch_direction] += 1
        if outcome.checked:
            counts["checked"] += 1
        if outcome.read_error:
            counts["read_error"] += 1
        if outcome.unopened:
            unopened_paths.append(path_text)
        if outcome.unrecognized:
            counts["unrecognized"] += 1
        if outcome.mismatch_direction and storage_reuse(Path(path_text)) == "start":
            return {**outcome.signature, "risk_flags": [*outcome.signature["risk_flags"], STORAGE_REUSED_FLAG]}  # type: ignore[misc]
        return outcome.signature

    def cancelled_signature(extension: str) -> dict[str, object]:
        skip_counts["stage-cancelled"] += 1
        return {**signature_scan_from_head("", "", b"").signature, "status": "not-checked-cancelled",
                "expected": sorted(rules["expected"].get(extension, set()))}

    def listed_time(row: Mapping[str, object]) -> dict[str, object]:
        """The modification time as the row of the file gives it: the one of the evidence, else that of the copy."""
        recorded = row.get("fs_modified_at")
        zone = {"modified_at_timezone": row["fs_timezone"]} if recorded and row.get("fs_timezone") else {}
        return {"modified_at": recorded or row.get("source_file_mtime"), "modified_at_origin": row.get("modified_at_origin"), **zone}

    def record_mismatch(path_text: str, name: str, extension: str, size: object, modified: Mapping[str, object], signature: Mapping[str, object]) -> None:
        mismatch_candidates.append(
            {
                "path": path_text,
                "name": name,
                "extension": extension,
                "size": size,
                **modified,
                "expected": signature.get("expected"),
                "detected": signature.get("detected"),
                "mismatch_direction": signature.get("mismatch_direction"),
                "risk_flags": signature.get("risk_flags"),
                "source_viewer_locator": {"source": "files", "path": path_text, "viewer": "file-header"},
                "forensic_review": {
                    "status": "needs-review",
                    "reason": "other files use the storage of this deleted file now; the header is theirs"
                    if STORAGE_REUSED_FLAG in signature["risk_flags"]  # type: ignore[operator]
                    else "file extension does not match detected header signature",
                    "report_use_warning": "Confirm with a second parser or manual hex review before report-grade use.",
                },
            }
        )

    targets = ((candidate.path, candidate.name, candidate.extension) for candidate in candidates)
    for candidate, payload, (_target, outcome) in zip(candidates, candidate_payloads, read_ahead(targets, scan)):
        signature = tally(outcome, candidate.path, candidate.extension)
        payload["file_signature"] = signature
        if signature and signature.get("mismatch"):
            record_mismatch(candidate.path, candidate.name, candidate.extension, candidate.size, listed_time(payload), signature)

    def inventory_target(record: Mapping[str, object]) -> tuple[str, str, str]:
        path_text = str(record.get("path") or "")
        name = str(record.get("name") or Path(path_text).name)
        return path_text, name, str(record.get("extension") or Path(path_text).suffix.lower())

    def check_inventory(records: Iterable[dict[str, object]]) -> Iterator[dict[str, object]]:
        for record, outcome in read_ahead(records, lambda record: scan(inventory_target(record))):
            path_text, name, extension = inventory_target(record)
            signature = tally(outcome, path_text, extension)
            if signature and signature.get("status") not in ("not-applicable",):
                record["file_signature"] = signature
            if signature and signature.get("mismatch"):
                counts["inventory_mismatch"] += 1
                record_mismatch(path_text, name, extension, record.get("size"), listed_time(record), signature)
            yield record

    if inventory is not None:
        update_rows(inventory, check_inventory)

    profile_core = {
        "profile": "file-signature-mismatch-v1",
        "profile_version": "file-signature-mismatch-v2",
        "capability_id": "file-system-signature-mismatch",
        "commercial_gap_ids": [SIGNATURE_MISMATCH_GAP_ID],
        "checked_count": counts["checked"],
        "mismatch_count": len(mismatch_candidates),
        "mismatch_direction_counts": dict(sorted(direction_counts.items())),
        "unrecognized_known_extension_count": counts["unrecognized"],
        "read_error_count": counts["read_error"],
        "mismatch_candidates_truncated": len(mismatch_candidates) > 200,
        "max_header_bytes": head_bytes,
        "known_signature_count": len(SIGNATURE_RULES),
        "known_extensions": sorted(rules["expected"]),
        "signature_table": "rapidtriage.artifacts.windows.filesystem" if rules["sniff"] is not None else "core.files",
        "population": {
            "candidate_count": len(candidate_payloads),
            "inventory_count": inventory_count,
            "inventory_mismatch_count": counts["inventory_mismatch"],
            "skip_counts": dict(sorted(skip_counts.items())),
            "note": (
                "windows-filesystem 시그니처 아티팩트와 같은 규칙(sniff_content_kind·건너뛰기·불일치 방향)으로 "
                "후보와 inventory(비후보 파일)를 모두 검사합니다. 스캔 루트가 입력 루트와 다르면(프로필 scan_root) "
                "모집단이 달라 두 수치가 다를 수 있습니다."
                if inventory_count
                else "후보 파일만 검사했습니다(inventory 미기록): windows-filesystem 아티팩트는 입력 전체 파일을 검사하므로 수치가 더 클 수 있습니다."
            ),
        },
        "policy": {
            "scope": "bounded first-bytes magic signature check during file inventory",
            "default_behavior": "flag mismatch but keep the file visible",
            "legal_review_note": "Signature mismatch is an anti-forensic indicator, not standalone proof of malicious intent.",
        },
        "limitations": [
            "Container formats can share ZIP/OLE signatures, so deeper file-format validation still matters.",
            "Header-only checks do not validate full file integrity or embedded payloads.",
            "Known extension coverage is intentionally conservative to avoid noisy false positives.",
        ],
        "commercial_claim_allowed": False,
    }
    profile_hash = hashlib.sha256(json.dumps(profile_core, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()
    return {
        "profile": {**profile_core, "profile_hash": profile_hash},
        "mismatch_candidates": mismatch_candidates[:200],
        "unopened_paths": unopened_paths,
    }


def _signature_skip_reason(name: str, extension: str) -> str:
    """Files the ``windows-filesystem`` signature scan skips (same population)."""
    if RECYCLE_BIN_NAME.match(name):
        return "recycle-bin-index-or-data"
    if not extension:
        return "extensionless"
    if name.startswith("~$"):
        return "office-owner-lock-file"
    if name.startswith("._"):
        return "appledouble-resource-fork"
    return ""


def _shared_signature_rules_full() -> dict[str, object]:
    try:
        from ...artifacts.windows.filesystem import (
            SIGNATURE_EXPECTED_KINDS_BY_EXTENSION,
            sniff_content_kind,
            strong_magic_contradicts,
        )
    except ImportError:  # pragma: no cover - provider package always ships with core
        return {"expected": EXPECTED_SIGNATURES_BY_EXTENSION, "sniff": None, "contradicts": lambda _kind, _extension: None}
    return {
        "expected": SIGNATURE_EXPECTED_KINDS_BY_EXTENSION,
        "sniff": sniff_content_kind,
        "contradicts": strong_magic_contradicts,
    }


def _sniff_signature_with_basis(header: bytes, sniff: object) -> tuple[str | None, str]:
    if sniff is None:
        detected = detect_file_signature(header)
        return detected, "magic" if detected else "unknown"
    result = sniff(header)  # type: ignore[operator]
    if not isinstance(result, Mapping):
        return None, "unknown"
    return str(result.get("kind") or "") or None, str(result.get("basis") or "")


SHARED_SIGNATURE_SCAN_BYTES = 4096


def detect_file_signature(header: bytes) -> str | None:
    for rule in SIGNATURE_RULES:
        for magic in rule["magics"]:  # type: ignore[union-attr]
            if header.startswith(magic):
                return str(rule["id"])
    return None
