"""EWF segment discovery, source signature, and source integrity."""

from __future__ import annotations

import re
from pathlib import Path

from ..audit import compute_sha256
from ..e01_native.media import is_ewf_file
from ..ewf_chunks import acquisition_error_facts
from .contract import (
    DIRECT_IMAGE_HASH_LIMIT_BYTES,
    E01_SUFFIXES,
)

try:
    import pyewf  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - environment dependent
    pyewf = None

# WHY: an EWF file format 1 section list runs forward from the start: about 1 TB of evidence in one segment file.
_PROFILE_SECTIONS = 6000


def is_e01_path(path: Path) -> bool:
    return path.suffix.lower() in E01_SUFFIXES


def ewf_segment_number(path: Path) -> int | None:
    """1-based number in the EWF naming scheme, by extension alone: .E01 to .E99, then .EAA to .EZZ, .FAA to
    .ZZZ; .Ex01 to .Ex99, then .ExAA to .EzZZ. A number over 99 also fits other extensions (.EXE, .TXT)."""
    suffix = path.suffix
    if match := re.fullmatch(r"\.Ex?(\d{2})", suffix, flags=re.IGNORECASE | re.ASCII):
        return int(match.group(1))
    for pattern, first in ((r"\.([E-Z])([A-Z])([A-Z])", "E"), (r"\.E([X-Z])([A-Z])([A-Z])", "X")):
        if match := re.fullmatch(pattern, suffix.upper(), flags=re.ASCII):
            lead, high, low = (ord(letter) for letter in match.groups())
            return 100 + (lead - ord(first)) * 676 + (high - ord("A")) * 26 + low - ord("A")
    return None


def discover_e01_segments(source_path: Path) -> list[Path]:
    if ewf_segment_number(source_path) is None:
        return [source_path]
    # WHY: EWF: .E01 and .Ex01 sets can share a folder; the length of the extension tells the two schemes apart.
    suffix_length = len(source_path.suffix)
    candidates: dict[Path, int] = {}
    for candidate in source_path.parent.iterdir():
        if candidate.stem != source_path.stem or len(candidate.suffix) != suffix_length:
            continue
        number = ewf_segment_number(candidate)
        if number is None or (number > 99 and not is_ewf_file(candidate)):
            continue
        candidates[candidate.resolve()] = number
    return sorted(candidates or [source_path], key=lambda path: candidates.get(path, 0))


def _expects_next_segment(path: Path) -> bool:
    """Whether an EWF version 1 segment ends with the section descriptor (76 bytes) of a ``next`` section."""
    try:
        with path.open("rb") as handle:
            end = handle.seek(0, 2)
            handle.seek(max(end - 76, 0))
            return handle.read(5) == b"next\0"
    except OSError:
        return False


def build_e01_segment_set_profile(source_path: Path) -> dict[str, object]:
    segments = discover_e01_segments(source_path)
    numbers = [number for path in segments if (number := ewf_segment_number(path)) is not None]
    warnings: list[str] = []
    if numbers:
        expected = list(range(min(numbers), max(numbers) + 1))
        missing = sorted(set(expected) - set(numbers))
        if missing:
            warnings.append(f"EWF split sequence appears to have missing segment numbers: {missing}")
        if min(numbers) != 1:
            warnings.append(f"EWF split sequence starts at {min(numbers)}; select the first segment or confirm earlier segments are absent.")
    if _expects_next_segment(segments[-1]):
        warnings.append(f"EWF split sequence has a missing segment after {segments[-1].name}: its last section is 'next', not 'done'.")
    acquisition_errors = acquisition_error_facts(segments, max_sections=_PROFILE_SECTIONS)
    if source_path.resolve() != segments[0].resolve():
        warnings.append(f"Selected segment is not the first discovered EWF segment: first={segments[0].name}")
    return {
        "profile_version": "ewf-segment-set-v1",
        "selected_segment": str(source_path.resolve()),
        "segment_count": len(segments),
        "segment_numbers": numbers,
        "contiguous": not warnings or not any("missing segment" in warning for warning in warnings),
        "selected_is_first_segment": source_path.resolve() == segments[0].resolve(),
        "total_size_bytes": sum(path.stat().st_size for path in segments if path.is_file()),
        "segments": [
            {
                "path": str(path),
                "name": path.name,
                "segment_number": ewf_segment_number(path),
                "size": path.stat().st_size if path.is_file() else 0,
                "mtime_ns": path.stat().st_mtime_ns if path.is_file() else None,
            }
            for path in segments
        ],
        **acquisition_errors,
        "warnings": warnings,
        "validation_status": "review-required" if warnings else "sequence-contiguous",
        "commercial_note": "This is filename/segment-order provenance, not native EWF segment-table decoding.",
    }


def e01_source_signature(path: Path) -> dict[str, object]:
    """Bind a checkpoint to every discovered source segment, not just the selected file."""
    segments = discover_e01_segments(path)
    rows: list[dict[str, object]] = []
    for segment in segments:
        try:
            stat = segment.stat()
        except OSError:
            rows.append({"path": str(segment), "missing": True})
            continue
        rows.append({"path": str(segment), "size": stat.st_size, "mtime_ns": stat.st_mtime_ns})
    return {
        "profile_version": "e01-source-signature-v2",
        "selected_path": str(path),
        "segment_count": len(segments),
        "segments": rows,
    }


def stored_acquisition_hashes(source_path: Path) -> dict[str, str] | None:
    """The digests the acquisition tool stored in the image, by algorithm; ``None`` when they cannot be read.

    They cover the decoded media, never the bytes of the segment files."""
    if pyewf is None or not is_e01_path(source_path):
        return None
    segments = discover_e01_segments(source_path)
    if _expects_next_segment(segments[-1]):
        # WHY: EWF keeps the digests in the last segment file; libewf opens a set without it and reports no digests.
        return None
    handle = pyewf.handle()
    try:
        handle.open([str(path) for path in segments])
        try:
            return {str(name).lower(): str(value).lower() for name, value in dict(handle.get_hash_values() or {}).items() if value}
        finally:
            handle.close()
    except OSError:
        return None


def describe_source_integrity(path: Path, *, max_hash_bytes: int = DIRECT_IMAGE_HASH_LIMIT_BYTES) -> dict[str, object]:
    resolved = path.expanduser().resolve()
    try:
        stat_result = resolved.stat()
    except OSError as exc:
        return {"path": str(resolved), "hash_status": "unavailable", "error": str(exc)}
    payload: dict[str, object] = {
        "path": str(resolved),
        "size": stat_result.st_size,
        "modified_at": stat_result.st_mtime,
        "hash_algorithm": "sha256",
    }
    if (stored := stored_acquisition_hashes(resolved)) is not None:
        payload["stored_acquisition_hashes"] = stored
    if stat_result.st_size <= max_hash_bytes:
        payload["sha256"] = compute_sha256(resolved)
        payload["hash_status"] = "computed"
    else:
        payload["sha256"] = None
        payload["hash_status"] = "deferred-large-source"
        payload["hash_note"] = (
            "Source is larger than the preflight hash limit; acquire a full evidence hash in the acquisition workflow."
        )
    return payload
