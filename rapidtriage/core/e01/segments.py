"""EWF segment discovery, source signature, and source integrity."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ..audit import compute_sha256
from ..e01_native.media import is_ewf_file
from ..ewf_chunks import acquisition_error_facts
from ..image_parts import (
    QUICK_LOOK_SECTIONS,
    ewf_image_parts,
    ewf_segment_end,
    ewf_segment_number,
)
from .contract import (
    DIRECT_IMAGE_HASH_LIMIT_BYTES,
    E01_SUFFIXES,
    stable_manifest_sha256,
)

try:
    import pyewf  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - environment dependent
    pyewf = None


def is_e01_path(path: Path) -> bool:
    return path.suffix.lower() in E01_SUFFIXES


def discover_e01_segments(source_path: Path) -> list[Path]:
    """Every file of the E01 or Ex01 image; :func:`ewf_image_parts` says which of them can be read."""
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


def build_e01_segment_set_profile(source_path: Path, *, max_sections: int | None = QUICK_LOOK_SECTIONS) -> dict[str, object]:
    segments = discover_e01_segments(source_path)
    numbers = [number for path in segments if (number := ewf_segment_number(path)) is not None]
    checked = ewf_image_parts(segments, max_sections=max_sections)
    warnings = [note for note in (checked.problem, checked.doubt) if note]
    acquisition_errors = acquisition_error_facts(checked.acquisition, max_sections=max_sections)
    if source_path.resolve() != segments[0].resolve():
        warnings.append(f"Selected segment is not the first discovered EWF segment: first={segments[0].name}")
    return {
        "profile_version": "ewf-segment-set-v1",
        "selected_segment": str(source_path.resolve()),
        "segment_count": len(segments),
        "segment_numbers": numbers,
        "contiguous": not checked.problem,
        "trailing_segment_count": checked.trailing,
        "readable_segment_count": len(checked.readable),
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


def single_complete_segment(profile: Mapping[str, object]) -> bool:
    return int(profile.get("segment_count") or 0) <= 1 and profile.get("contiguous") is not False


def build_e01_intake_profile(
    source_path: Path,
    *,
    source_integrity: Mapping[str, object] | None = None,
    segment_set_profile: Mapping[str, object] | None = None,
    max_hash_bytes: int = DIRECT_IMAGE_HASH_LIMIT_BYTES,
) -> dict[str, object]:
    """Describe what the analyst selected before any E01 processing starts.

    This is the GUI/API contract for checklist item #1. It intentionally avoids
    claiming native EWF parsing; it records the selected source, split-set
    inventory, bounded hash feasibility, and read-only posture so a user can
    decide whether to proceed or switch to a trusted export workflow.
    """

    resolved = source_path.expanduser().resolve()
    exists = resolved.is_file()
    supported_extension = is_e01_path(resolved)
    stat_payload: dict[str, object] = {}
    if exists:
        stat_result = resolved.stat()
        stat_payload = {
            "size_bytes": stat_result.st_size,
            "mtime_ns": stat_result.st_mtime_ns,
        }
    integrity = dict(source_integrity or (describe_source_integrity(resolved) if exists else {}))
    segment_profile = dict(
        segment_set_profile
        or (
            build_e01_segment_set_profile(resolved)
            if exists and supported_extension
            else {
                "profile_version": "ewf-segment-set-v1",
                "selected_segment": str(resolved),
                "segment_count": 0,
                "segment_numbers": [],
                "segments": [],
                "warnings": ["source image is missing or is not a supported E01/Ex01 path"],
                "validation_status": "missing-or-unsupported",
            }
        )
    )
    if integrity.get("hash_status") == "computed" and not single_complete_segment(segment_profile):
        integrity["hash_status"] = "computed-selected-segment-only"
    source_size = int(stat_payload.get("size_bytes") or integrity.get("size") or 0)
    profile: dict[str, object] = {
        "profile_version": "e01-intake-profile-v1",
        "checklist_item": 1,
        "qc_gap_id": "#1",
        "source": {
            "path": str(resolved),
            "filename": resolved.name,
            "extension": resolved.suffix.lower(),
            "exists": exists,
            "supported_extension": supported_extension,
            **stat_payload,
        },
        "source_signature": {
            "path": str(resolved),
            "filename": resolved.name,
            "size_bytes": source_size,
            "mtime_ns": stat_payload.get("mtime_ns"),
            "segment_count": int(segment_profile.get("segment_count") or 0),
            "selected_segment": segment_profile.get("selected_segment") or str(resolved),
        },
        "segment_set_profile": segment_profile,
        "hash_feasibility": {
            "preflight_hash_algorithm": integrity.get("hash_algorithm", "sha256"),
            "preflight_hash_status": integrity.get("hash_status", "not-run"),
            "preflight_sha256": integrity.get("sha256"),
            "max_preflight_hash_bytes": max_hash_bytes,
            "source_size_bytes": source_size,
            # WHY: describe_source_integrity hashes the selected segment file only, so a split EWF set's full
            # evidence hash cannot come from preflight however small that one file is.
            "full_hash_feasible_in_preflight": bool(
                exists and source_size <= max_hash_bytes and single_complete_segment(segment_profile)
            ),
            "full_image_hash_required_before_report": True,
            "acquisition_hash_warning": (
                "Full source hash was computed in preflight."
                if integrity.get("hash_status") == "computed"
                else "Attach an acquisition/full-image hash before report-grade use."
            ),
        },
        "read_only_posture": {
            "source_open_mode": "read-only",
            "writes_to_source": False,
            "writes_to_source_folder": False,
            "writes_to_stage_or_output_only": True,
            "operator_warning": "Do not write outputs next to the original evidence image unless the location is a separate working copy.",
        },
        "processing_decision": {
            "can_continue_to_dependency_preflight": bool(exists and supported_extension),
            "blocked_reason": ""
            if exists and supported_extension
            else "Select a readable .E01/.Ex01 first segment before processing.",
            "next_stage": "dependency-preflight" if exists and supported_extension else "select-supported-e01",
        },
        "reportability_decision": {
            "decision": "intake-ready-for-triage" if exists and supported_extension else "intake-blocked",
            "allowed_use": "source-selection-and-preflight-context",
            "not_allowed_use": "native-EWF-parser-completeness-claim",
            "required_before_report": [
                "full source/acquisition hash",
                "segment set inventory",
                "dependency preflight",
                "partition selection",
                "trusted-tool or known-answer validation when making report-grade claims",
            ],
        },
    }
    profile["manifest_sha256"] = stable_manifest_sha256(profile)
    return profile


SIGNED_BYTES_MAX = 32 << 30
"""Hashed to tell a replaced image: about five minutes from a USB disk, and as much as :mod:`..evidence_state` reads."""


def image_part_signatures(paths: Sequence[Path], source_state: str) -> list[dict[str, object]]:
    """Bind extraction to the run's evidence state or, where there is none, to the bytes of every part.

    A larger image, or a part with an unreadable place, is bound to the time of its last change."""
    rows: list[dict[str, object]] = []
    stats = []
    for path in paths:
        try:
            stats.append(path.stat())
        except OSError:
            stats.append(None)
    hashed = not source_state and sum(stat.st_size for stat in stats if stat) <= SIGNED_BYTES_MAX
    for path, stat in zip(paths, stats, strict=True):
        if stat is None:
            rows.append({"path": str(path), "missing": True})
            continue
        row: dict[str, object] = {"path": str(path), "size": stat.st_size, "mtime_ns": stat.st_mtime_ns}
        digest = _part_sha256(path) if hashed else ""
        row |= {"evidence_state": source_state} if source_state else {"sha256": digest} if digest else {"ctime_ns": stat.st_ctime_ns}
        rows.append(row)
    return rows


def _part_sha256(path: Path) -> str:
    try:
        return compute_sha256(path)
    except OSError:
        # WHY: evidence: one bad sector of the drive that holds the image must not keep the rest of it from being extracted.
        return ""


def e01_source_signature(path: Path, source_state: str = "") -> dict[str, object]:
    """Bind a checkpoint to every discovered source segment, not just the selected file, and to the state of the evidence
    (:mod:`..evidence_state`) when a run names it."""
    segments = discover_e01_segments(path)
    rows = image_part_signatures(segments, source_state)
    if ewf_image_parts(segments, max_sections=QUICK_LOOK_SECTIONS).problem:
        # WHY: versions without this mark could put evidence bytes of an incomplete set in the wrong place; their copies are not reused.
        rows[0]["incomplete_set"] = True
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
    segments = ewf_image_parts(discover_e01_segments(source_path)).acquisition
    handle = pyewf.handle()
    try:
        if ewf_segment_end(segments[-1], max_sections=QUICK_LOOK_SECTIONS) == "next":
            # WHY: EWF keeps the digests in the last segment file; libewf opens a set without it and reports no digests.
            return None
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
        try:
            payload["sha256"] = compute_sha256(resolved)
        except OSError as exc:
            # WHY: evidence: a bad spot of the drive under the image costs its hash, not the files that were read from the rest.
            return {**payload, "sha256": None, "hash_status": "unreadable-source", "error": str(exc)}
        segment_profile = build_e01_segment_set_profile(resolved) if is_e01_path(resolved) else {}
        # WHY: this digest covers the bytes of one file; "computed" reads downstream (intake profile, validation
        # plan) as the full source hash, which a split EWF set only has once every segment file is hashed.
        if not single_complete_segment(segment_profile):
            payload["hash_status"] = "computed-selected-segment-only"
            payload["hash_note"] = (
                "Only the selected EWF segment file was hashed; the image is split or incomplete. "
                "Hash the full set (e01-hash) or attach the acquisition hash before report-grade use."
            )
        else:
            payload["hash_status"] = "computed"
    else:
        payload["sha256"] = None
        payload["hash_status"] = "deferred-large-source"
        payload["hash_note"] = (
            "Source is larger than the preflight hash limit; acquire a full evidence hash in the acquisition workflow."
        )
    return payload
