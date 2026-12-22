"""Header matches, range claims, and candidate entries."""

from __future__ import annotations

import hashlib
import io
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
    VALIDATION_VALIDATED,
    build_recovery_record,
)
from .signatures import (
    CARVED_FAMILIES,
    HEADER_PROBE_BYTES,
    PREWALK_BYTES,
    SIGNATURES,
    STATUS_BOUNDED_HEADER,
    STATUS_BOUNDED_NO_FOOTER,
    STATUS_FOOTER_VALIDATED,
    STATUS_LENGTH_FIELD,
    STATUS_LENGTH_FIELD_TRUNCATED,
    STATUS_REJECTED,
    STATUS_TEXT_BOUNDARY,
    CarvingSignature,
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

    end_at = data.find(signature.end, offset + len(signature.start), max_end)
    if end_at < 0:
        return data[offset:max_end], max_end, STATUS_BOUNDED_NO_FOOTER, "signature-footer"
    end_offset = end_at + len(signature.end) if signature.include_end else end_at
    return data[offset:end_offset], end_offset, STATUS_FOOTER_VALIDATED, "signature-footer"
