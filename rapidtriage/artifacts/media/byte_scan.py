"""Bounded prefix/tail scan behind the steganography and authenticity profiles."""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from types import ModuleType

from ...core import mediascan_engine
from ...core.collection_index import native_file_handle
from ...core.native_engines import warn_auto_fallback
from .constants import (
    EMBEDDED_PAYLOAD_SIGNATURES,
    MEDIA_AUTHENTICITY_TEXT_HINTS,
    MEDIA_SUSPICION_PREFIX_BYTES,
    MEDIA_SUSPICION_TAIL_BYTES,
)
from .structure import KNOWN_BENIGN_TRAILERS, scan_image_structure


def read_prefix_tail(
    path: Path, *, prefix_limit: int, tail_limit: int, raise_on_error: bool = False,
) -> tuple[int, bytes, bytes, int]:
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            prefix = handle.read(min(size, prefix_limit))
            tail_offset = 0
            tail = prefix
            if size > tail_limit:
                tail_offset = max(0, size - tail_limit)
                handle.seek(tail_offset)
                tail = handle.read(tail_limit)
            return size, prefix, tail, tail_offset
    except OSError:
        if raise_on_error:
            raise
        return 0, b"", b"", 0


def entropy_from_counts(counts: Sequence[int]) -> float:
    """Unrounded Shannon entropy, in byte order, using this interpreter's float sum."""
    length = sum(counts)
    if not length:
        return 0.0
    return -sum((n / length) * math.log2(n / length) for n in counts if n)


def shannon_entropy(blob: bytes) -> float:
    counts = Counter(blob)
    return round(entropy_from_counts([counts[byte] for byte in sorted(counts)]), 4)


def _signature_candidate(label: str, offset: int, window: str) -> dict[str, object]:
    return {"signature": label, "absolute_offset": offset, "scan_window": window, "after_image_end": True}


def embedded_payload_signature_candidates(
    *,
    prefix: bytes,
    tail: bytes,
    tail_offset: int,
    image_end_offset: int | None,
    limit: int = 20,
) -> list[dict[str, object]]:
    candidates: list[dict[str, object]] = []
    windows: list[tuple[bytes, int, str]] = [(prefix, 0, "prefix")]
    if tail_offset:
        windows.append((tail, tail_offset, "tail"))
    for blob, base_offset, scan_window in windows:
        for signature, label in EMBEDDED_PAYLOAD_SIGNATURES:
            start = 0
            while len(candidates) < limit:
                index = blob.find(signature, start)
                if index < 0:
                    break
                absolute_offset = base_offset + index
                if label == "portable-executable-header" and not looks_like_pe_header(blob, index):
                    start = index + 1
                    continue
                if image_end_offset is None:
                    after_image_end = absolute_offset >= 32
                else:
                    after_image_end = absolute_offset >= image_end_offset
                if after_image_end:
                    candidates.append(_signature_candidate(label, absolute_offset, scan_window))
                start = index + 1
            if len(candidates) >= limit:
                break
    return candidates


def looks_like_pe_header(blob: bytes, index: int) -> bool:
    """``MZ`` alone is two bytes and appears by chance; require the PE pointer."""
    pointer_offset = index + 0x3C
    if pointer_offset + 4 > len(blob):
        return False
    pe_offset = index + int.from_bytes(blob[pointer_offset : pointer_offset + 4], "little")
    return 0 < pe_offset - index < 4096 and blob[pe_offset : pe_offset + 4] == b"PE\x00\x00"


@dataclass
class _MediaScan:
    size: int
    scan_bytes: int
    prefix_entropy: float
    tail_entropy: float
    signatures: list[dict[str, object]]
    hints: list[tuple[int, int, str]]
    read_failed: bool = False


@cache
def _media_scanner(module: ModuleType):
    patterns = [pattern for pattern, _ in EMBEDDED_PAYLOAD_SIGNATURES]
    return module.MediaScanner(patterns, patterns.index(b"MZ"), [hint[0] for hint in MEDIA_AUTHENTICITY_TEXT_HINTS])


def _native_media_scan(path: Path, module: ModuleType, image_end_offset: int | None, stego: bool) -> _MediaScan:
    scanner = _media_scanner(module)
    size = path.stat().st_size
    min_offset = 32 if image_end_offset is None else max(0, image_end_offset)
    # WHY: The snapshot's open/close identity checks must cover every byte the native scan reads.
    # The scan shares the descriptor's byte offset, so nothing may read this stream after it.
    with path.open("rb") as stream:
        size, prefix, tail, signatures, hints = scanner.scan(
            native_file_handle(stream), size, min(size, min_offset),
            MEDIA_SUSPICION_PREFIX_BYTES, MEDIA_SUSPICION_TAIL_BYTES,
        )
    prefix_entropy = round(entropy_from_counts(prefix), 4) if stego else 0.0
    tail_entropy = round(entropy_from_counts(tail), 4) if stego and tail is not None else prefix_entropy
    scan_bytes = sum(prefix) + (sum(tail) if tail is not None else 0)
    candidates = [
        _signature_candidate(EMBEDDED_PAYLOAD_SIGNATURES[i][1], offset, window)
        for i, offset, window in signatures
    ]
    return _MediaScan(size, scan_bytes, prefix_entropy, tail_entropy, candidates, hints)


def _scan_media_windows(
    path: Path, image_end_offset: int | None, *, stego: bool = True, authenticity: bool = True,
    provenance: dict[str, object] | None = None,
) -> _MediaScan:
    module, reason = mediascan_engine.select_module()
    if module is not None:
        try:
            result = _native_media_scan(path, module, image_end_offset, stego)
        except BaseException as exc:
            # WHY: PyO3 reports a Rust panic as a BaseException; the Python retry keeps the evidence row,
            # while interrupts and exits still propagate.
            if not isinstance(exc, Exception) and type(exc).__name__ != "PanicException":
                raise
            if isinstance(exc, OSError):
                # WHY: An evidence file that cannot be stat'ed or read (locked, removed, changed) is not an
                # engine fault, so the run audit's provenance must not send the analyst to rebuild the engine.
                reason = f"read-error: {type(exc).__name__}"
            else:
                reason = f"engine-error: {type(exc).__name__}"
                warn_auto_fallback(mediascan_engine.LABEL, reason)
        else:
            mediascan_engine.record_execution("rust", provenance=provenance, module=module)
            return result

    result = _python_media_scan(path, image_end_offset, stego=stego, authenticity=authenticity)
    mediascan_engine.record_execution("python", reason, provenance=provenance, module=module)
    return result


def _python_media_scan(
    path: Path, image_end_offset: int | None, *, stego: bool, authenticity: bool,
) -> _MediaScan:
    try:
        size, prefix, tail, tail_offset = read_prefix_tail(
            path, prefix_limit=MEDIA_SUSPICION_PREFIX_BYTES, tail_limit=MEDIA_SUSPICION_TAIL_BYTES, raise_on_error=True,
        )
    except OSError:
        return _MediaScan(0, 0, 0.0, 0.0, [], [], read_failed=True)
    prefix_entropy = shannon_entropy(prefix) if stego else 0.0
    tail_entropy = shannon_entropy(tail) if stego and tail_offset else prefix_entropy
    signatures = embedded_payload_signature_candidates(
        prefix=prefix, tail=tail, tail_offset=tail_offset, image_end_offset=image_end_offset,
    ) if stego else []
    hints = []
    if authenticity:
        windows = [(prefix, 0, "prefix")]
        if tail_offset:
            windows.append((tail, tail_offset, "tail"))
        for blob, base, window in windows:
            lower = blob.lower()
            for i, (needle, _, _) in enumerate(MEDIA_AUTHENTICITY_TEXT_HINTS):
                index = lower.find(needle)
                if index >= 0:
                    hints.append((i, base + index, window))
    return _MediaScan(size, len(prefix) + (len(tail) if tail_offset else 0), prefix_entropy, tail_entropy, signatures, hints)


def _image_end_offset(structure: Mapping[str, object]) -> int | None:
    value = structure.get("image_end_offset")
    return value if isinstance(value, int) else None


def image_byte_profiles(
    path: Path, *, width: int | None, height: int | None, structure: Mapping[str, object],
    classification: Mapping[str, object], provenance: dict[str, object] | None = None,
) -> tuple[dict[str, object], dict[str, object]]:
    """Build both review profiles from the same bounded read."""
    scan = _scan_media_windows(path, _image_end_offset(structure), provenance=provenance)
    # WHY: After a failed shared read, the authenticity profile keeps its original independent byte read.
    authenticity_scan = _python_media_scan(path, None, stego=False, authenticity=True) if scan.read_failed else scan
    return _steganography_profile(path, width, height, structure, scan), _authenticity_profile(classification, authenticity_scan)


def steganography_suspicion_profile(
    path: Path,
    *,
    width: int | None,
    height: int | None,
    structure: Mapping[str, object] | None = None,
) -> dict[str, object]:
    if structure is None:
        structure = scan_image_structure(path)
    scan = _scan_media_windows(path, _image_end_offset(structure), authenticity=False)
    return _steganography_profile(path, width, height, structure, scan)


def _steganography_profile(
    path: Path, width: int | None, height: int | None, structure: Mapping[str, object], scan: _MediaScan,
) -> dict[str, object]:
    file_size = scan.size
    if not file_size:
        return {
            "profile_version": "steganography-suspicion-profile-v1",
            "status": "scan-failed-or-empty",
            "suspicion_level": "unknown",
            "validation_status": "not-run",
            "candidate_only": True,
        }
    image_end_offset = _image_end_offset(structure)
    trailing_data_bytes = max(0, file_size - image_end_offset) if image_end_offset is not None else 0
    trailer_signature = str(structure.get("trailer_signature") or "")
    signature_candidates = scan.signatures
    reasons: list[str] = []
    if trailing_data_bytes:
        reasons.append("trailing-data-after-image-end")
    if signature_candidates:
        reasons.append("embedded-signature-after-image-end")
    prefix_entropy, tail_entropy = scan.prefix_entropy, scan.tail_entropy
    if trailing_data_bytes and tail_entropy >= 7.85:
        reasons.append("high-entropy-trailing-window")
    if signature_candidates:
        suspicion_level = "high"
    elif trailing_data_bytes and trailer_signature in KNOWN_BENIGN_TRAILERS:
        suspicion_level = "low"
        reasons.append(f"known-trailer:{trailer_signature}")
    elif trailing_data_bytes:
        suspicion_level = "medium"
    else:
        suspicion_level = "none"
    return {
        "profile_version": "steganography-suspicion-profile-v1",
        "status": "completed",
        "scan_strategy": "bounded-prefix-tail-signature-scan",
        "source_format": str(structure.get("content_format") or path.suffix.lower().lstrip(".")),
        "file_size": file_size,
        "width": width,
        "height": height,
        "scan_bytes": scan.scan_bytes,
        "prefix_entropy": prefix_entropy,
        "tail_entropy": tail_entropy,
        "image_end_offset": image_end_offset,
        "trailing_data_present": trailing_data_bytes > 0,
        "trailing_data_bytes": trailing_data_bytes,
        "trailer_signature": trailer_signature,
        "embedded_signature_candidates": signature_candidates,
        "suspicion_level": suspicion_level,
        "suspicion_reasons": reasons,
        "candidate_only": True,
        "validation_status": "triage-suspicion-not-proof",
        "not_proof_of": [
            "hidden message",
            "malicious intent",
            "steganography tool usage",
        ],
        "report_blockers": [
            "validated-stego-tool-diff-required",
            "manual-review-of-trailing-bytes-required",
            "known-answer-stego-corpus-required",
        ],
    }


def media_authenticity_profile(path: Path, *, classification: Mapping[str, object]) -> dict[str, object]:
    return _authenticity_profile(classification, _scan_media_windows(path, None, stego=False))


def _authenticity_profile(classification: Mapping[str, object], scan: _MediaScan) -> dict[str, object]:
    ai_candidates: list[dict[str, object]] = []
    editing_candidates: list[dict[str, object]] = []
    for index, offset, window in scan.hints:
        _, label, category = MEDIA_AUTHENTICITY_TEXT_HINTS[index]
        row = {"hint": label, "absolute_offset": offset, "scan_window": window, "category": category}
        if category == "ai-generation":
            ai_candidates.append(row)
        else:
            editing_candidates.append(row)
    indicators: list[str] = []
    if ai_candidates:
        indicators.append("ai-generation-metadata-candidate")
    if editing_candidates:
        indicators.append("editing-tool-metadata-candidate")
    suspicion_level = "medium" if ai_candidates else ("low" if editing_candidates else "none")
    return {
        "profile_version": "media-authenticity-profile-v1",
        "status": "completed" if scan.size else "scan-failed-or-empty",
        "scan_strategy": "bounded-metadata-string-hint-scan",
        "classifier_status": "heuristic-metadata-only",
        "deepfake_detection_status": "not-run",
        "manipulation_detection_status": "metadata-hint-only",
        "classification_hint": dict(classification) if classification else {},
        "ai_generation_metadata_candidates": ai_candidates[:20],
        "editing_tool_metadata_candidates": editing_candidates[:20],
        "manipulation_indicators": indicators,
        "suspicion_level": suspicion_level,
        "candidate_only": True,
        "validation_status": "triage-suspicion-not-proof",
        "report_blockers": [
            "validated-media-authenticity-model-required",
            "model-version-and-threshold-not-available",
            "known-answer-deepfake-manipulation-corpus-required",
        ],
    }


def media_review_risk_flags(
    *,
    decoded: bool,
    steganography_profile: Mapping[str, object],
    authenticity_profile: Mapping[str, object],
    exif_gps_profile: Mapping[str, object],
) -> list[str]:
    flags: list[str] = []
    if not decoded:
        flags.append("media-decode-warning")
    if exif_gps_profile.get("has_gps"):
        flags.append("exif-gps-location-candidate")
    if exif_gps_profile.get("gps_datetime_utc_candidate") or exif_gps_profile.get("image_datetime_original"):
        flags.append("exif-datetime-candidate")
    if steganography_profile.get("suspicion_level") in {"medium", "high"}:
        flags.append("steganography-suspicion-candidate")
    if steganography_profile.get("trailing_data_present"):
        flags.append("trailing-data-after-image-end")
    if steganography_profile.get("embedded_signature_candidates"):
        flags.append("embedded-payload-signature-candidate")
    if authenticity_profile.get("ai_generation_metadata_candidates"):
        flags.append("ai-generation-metadata-candidate")
    if authenticity_profile.get("editing_tool_metadata_candidates"):
        flags.append("editing-tool-metadata-candidate")
    return sorted(set(flags))
