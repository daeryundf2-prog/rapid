"""Header matches, range claims, and candidate entries."""

from __future__ import annotations

import hashlib
import struct
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from .. import carving_formats as formats
from ..recovery import (
    CANDIDATE_KIND_CARVED,
    CANDIDATE_KIND_PARTIAL_CORRUPT,
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    VALIDATION_PARTIAL,
    VALIDATION_REJECTED,
    VALIDATION_UNVERIFIED,
    build_recovery_record,
)
from ..sqlite_wal.constants import (
    SQLITE_WAL_FRAME_HEADER_SIZE,
    SQLITE_WAL_HEADER_SIZE,
    SQLITE_WAL_MAGIC_VALUES,
)
from ..sqlite_wal.wal_frames import wal_checksum
from .allocation import UNKNOWN
from .signatures import (
    CARVED_FAMILIES,
    HEADER_PROBE_BYTES,
    PREWALK_BYTES,
    STATUS_BOUNDED_HEADER,
    STATUS_BOUNDED_NO_FOOTER,
    STATUS_FOOTER_VALIDATED,
    STATUS_LENGTH_FIELD,
    STATUS_LENGTH_FIELD_TRUNCATED,
    STATUS_REJECTED,
    STATUS_TEXT_BOUNDARY,
    CarvingSignature,
    _sqlite_page_size,
)

# Rejections that mean "the bytes after this offset are the same unterminated header block":
# the rejected range is claimed so every following header line is not re-parsed (quadratic).
RANGE_CLAIMING_REJECTIONS = frozenset({"eml-header-unterminated"})
# Internal entry key: end of the range an entry claims (stripped before the entry is emitted).
_CLAIM_END = "_claim_end"


def _buffer_matches(buffer: bytes, base: int, signatures: Sequence[CarvingSignature]) -> list[tuple[int, int, int]]:
    """Every header match in ``buffer`` as ``(file offset, tie order, signature index)``, sorted.

    Candidates are processed in offset order (not signature by signature) so a
    range claimed by an accepted container suppresses the matches inside it;
    at one offset specific signatures go before ``fallback`` ones.
    """
    matches: list[tuple[int, int, int]] = []
    for index, signature in enumerate(signatures):
        if not isinstance(signature.start, bytes):
            # WHY: a search with a case-blind pattern takes 30 times as long, over every byte of the evidence.
            lowered = buffer.lower()
            for literal in signature.literals:
                pos = lowered.find(literal)
                while pos >= 0:
                    if signature.start.match(buffer, pos) and base + pos >= signature.anchor:
                        matches.append((base + pos - signature.anchor, int(signature.fallback), index))
                    pos = lowered.find(literal, pos + 1)
            continue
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
        self.add(signature.group, start, end)

    def add(self, group: str | None, start: int, end: int) -> None:
        """Claim ``[start, end)``; matches come in offset order, so a range that ends before ``start`` is over."""
        if group is not None and end > start:
            self.ranges[group] = [item for item in self.ranges.get(group, ()) if item[1] > start] + [(start, end)]

    def prune(self, below: int) -> None:
        for group, ranges in self.ranges.items():
            self.ranges[group] = [item for item in ranges if item[1] > below]


def _rejected_entry(
    path: Path, offset: int, signature: CarvingSignature, rejection: str, deletion_state: str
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
            deletion_state=deletion_state,
        ),
    }


def carved_family(kind: str) -> dict[str, object]:
    """``recovery_method`` + the evidence-tree family of a carved candidate (row fields)."""
    family = CARVED_FAMILIES.get(kind)
    fields: dict[str, object] = {"recovery_method": "carved"}
    if family is not None:
        fields.update({"family_kind": family[0], "family_artifact_type": family[1], "family_label": family[2]})
    return fields


def _sqlite_wal_frame(handle, offset: int, probe: bytes | None, file_size: int) -> bool:
    """Check page one's salt and rolling checksum against the WAL header or the immediately preceding frame."""
    start = offset - SQLITE_WAL_FRAME_HEADER_SIZE
    if start < SQLITE_WAL_HEADER_SIZE:
        return False
    if probe is None:
        if offset + 32 > file_size:
            raise OSError("SQLite header outside carving window")
        handle.seek(offset)
        probe = handle.read(32)
        if len(probe) != 32:
            raise OSError("short read in SQLite header")
    page_size = _sqlite_page_size(probe)
    if page_size is None or offset + page_size > file_size:
        return False
    handle.seek(start - SQLITE_WAL_HEADER_SIZE)
    header = handle.read(SQLITE_WAL_HEADER_SIZE)
    frame = handle.read(SQLITE_WAL_FRAME_HEADER_SIZE)
    if len(header) != SQLITE_WAL_HEADER_SIZE or len(frame) != SQLITE_WAL_FRAME_HEADER_SIZE:
        raise OSError("short read before SQLite page one")
    if frame[:4] != b"\0\0\0\1":
        return False
    if int.from_bytes(header[:4], "big") not in SQLITE_WAL_MAGIC_VALUES or int.from_bytes(header[8:12], "big") != page_size:
        previous = start - page_size - SQLITE_WAL_FRAME_HEADER_SIZE
        if previous < 0:
            return False
        handle.seek(previous)
        header = handle.read(SQLITE_WAL_FRAME_HEADER_SIZE)
        if len(header) != SQLITE_WAL_FRAME_HEADER_SIZE:
            raise OSError("short read in previous SQLite WAL frame")
    if header[-16:-8] != frame[8:16]:
        return False
    handle.seek(offset)
    page = handle.read(page_size)
    if len(page) != page_size:
        raise OSError("short read in SQLite WAL frame")
    seed = struct.unpack(">II", header[-8:])
    expected = struct.unpack(">II", frame[16:])
    return any(wal_checksum(frame[:8] + page, order, seed) == expected for order in ("<", ">"))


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
    deletion_state: str = UNKNOWN,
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
    if rejection is None and signature.kind == "sqlite" and _sqlite_wal_frame(handle, offset, probe, file_size):
        rejection = "sqlite-wal-frame"
    if rejection is not None:
        if rejection.startswith("truncated-") and offset + len(probe) >= file_size:
            return None  # a header cut by the end of the file is not a false positive (silent)
        entry = None if formats.is_silent(rejection) else _rejected_entry(path, offset, signature, rejection, deletion_state)
        if entry is not None and rejection in RANGE_CLAIMING_REJECTIONS:
            entry[_CLAIM_END] = offset + len(probe)
        return entry
    if signature.walker is not None and window_size > PREWALK_BYTES:
        # Pre-walk a small prefix: an MP3 frame sync or a corrupt container is rejected
        # without reading its whole (up to max_carve_bytes) window.
        handle.seek(offset)
        early = _safe_call(signature.walker, handle.read(PREWALK_BYTES))
        if isinstance(early, str) and not formats.prefix_dependent(early):
            return None if formats.is_silent(early) else _rejected_entry(path, offset, signature, early, deletion_state)
    handle.seek(offset)
    walk_size = min(max(window_size, signature.minimum_walk_bytes), file_size - offset)
    window = handle.read(walk_size)
    if len(window) != walk_size:
        raise OSError(f"short read in candidate window: {path}")
    boundary = _safe_call(signature.walker, window) if signature.walker is not None else None
    if isinstance(boundary, str):
        return None if formats.is_silent(boundary) else _rejected_entry(path, offset, signature, boundary, deletion_state)
    claim_end: int | None = None
    if boundary is not None:
        length, status, boundary_method = boundary[:3]
        if length > window_size:
            length, status = window_size, STATUS_LENGTH_FIELD_TRUNCATED
        carved, end_offset = window[: max(0, length)], max(0, length)
        if len(boundary) > 3:
            claim_end = offset + int(boundary[3])  # type: ignore[misc]
        elif status == STATUS_LENGTH_FIELD_TRUNCATED and length >= window_size:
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
            deletion_state=deletion_state,
        ),
    }
    if claim_end is not None:
        entry[_CLAIM_END] = claim_end
    if extract:
        output_path = output_dir / f"{path.stem}-{offset:012x}-{digest[:12]}{signature.extension}"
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


_RECOVERY_BY_STATUS: dict[str, tuple[str, str, str, str]] = {
    STATUS_FOOTER_VALIDATED: (
        CANDIDATE_KIND_CARVED,
        VALIDATION_PARTIAL,
        "signature-footer",
        "Header and footer signatures match; internal structure and "
        "content integrity are not verified.",
    ),
    STATUS_LENGTH_FIELD: (
        CANDIDATE_KIND_CARVED,
        VALIDATION_PARTIAL,
        "length-field",
        "Boundary derived from the format's declared length field; "
        "internal page structure is not verified.",
    ),
    STATUS_TEXT_BOUNDARY: (
        CANDIDATE_KIND_CARVED,
        VALIDATION_PARTIAL,
        "text-boundary",
        "Header block validated; the end is the first NUL byte or the next "
        "message separator, so the body may be cut short or include trailing text.",
    ),
    **dict.fromkeys(
        (STATUS_BOUNDED_NO_FOOTER, STATUS_LENGTH_FIELD_TRUNCATED),
        (
            CANDIDATE_KIND_PARTIAL_CORRUPT,
            VALIDATION_PARTIAL,
            "signature-footer",
            "Declared length or footer extends beyond the bounded scan "
            "window; the candidate may be truncated or a false positive.",
        ),
    ),
}
_UNVERIFIED_RECOVERY = (
    CANDIDATE_KIND_CARVED,
    VALIDATION_UNVERIFIED,
    "header-only-bounded",
    "No footer or length field bounds this format; the candidate "
    "is bounded only by max_carve_bytes and needs manual validation.",
)


def carved_recovery_record(
    status: str,
    *,
    signature: CarvingSignature,
    source_path: Path,
    offset: int,
    boundary_method: str | None = None,
    rejection: str | None = None,
    deletion_state: str = UNKNOWN,
) -> dict[str, object]:
    if status == STATUS_REJECTED:
        kind, validation, boundary = CANDIDATE_KIND_CARVED, VALIDATION_REJECTED, "signature-header"
        limitation = f"Header signature matched but structural validation rejected the candidate: {rejection}."
    else:
        kind, validation, default_boundary, limitation = _RECOVERY_BY_STATUS.get(status, _UNVERIFIED_RECOVERY)
        boundary = boundary_method or default_boundary
    return build_recovery_record(
        kind,
        confidence=_status_confidence(status),
        validation_status=validation,
        deletion_state=deletion_state,
        source_path=str(source_path),
        source_offset=offset,
        boundary_method=boundary,
        signature_type=signature.kind,
        limitation=limitation,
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

    assert isinstance(signature.start, bytes)
    end_at = data.find(signature.end, offset + len(signature.start), max_end)
    if end_at < 0:
        return data[offset:max_end], max_end, STATUS_BOUNDED_NO_FOOTER, "signature-footer"
    end_offset = end_at + len(signature.end) if signature.include_end else end_at
    return data[offset:end_offset], end_offset, STATUS_FOOTER_VALIDATED, "signature-footer"
