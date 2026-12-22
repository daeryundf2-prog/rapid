"""EWF segment discovery, source signature, and source integrity."""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path

from ..audit import compute_sha256
from .contract import (
    DIRECT_IMAGE_HASH_LIMIT_BYTES,
    E01_SUFFIXES,
    stable_manifest_sha256,
)


def is_e01_path(path: Path) -> bool:
    return path.suffix.lower() in E01_SUFFIXES


def ewf_segment_number(path: Path) -> int | None:
    suffix = path.suffix
    match = re.fullmatch(r"\.E(?P<number>\d{2})", suffix, flags=re.IGNORECASE)
    if match:
        return int(match.group("number"))
    match = re.fullmatch(r"\.Ex(?P<number>\d{2})", suffix, flags=re.IGNORECASE)
    if match:
        return int(match.group("number"))
    return None


def discover_e01_segments(source_path: Path) -> list[Path]:
    number = ewf_segment_number(source_path)
    if number is None:
        return [source_path]
    family_match = re.fullmatch(r"\.(?P<family>E|Ex)\d{2}", source_path.suffix, flags=re.IGNORECASE)
    if not family_match:
        return [source_path]
    family = family_match.group("family").lower()
    candidates: list[Path] = []
    for candidate in source_path.parent.iterdir():
        if candidate.stem != source_path.stem:
            continue
        candidate_number = ewf_segment_number(candidate)
        if candidate_number is None:
            continue
        candidate_family = "ex" if candidate.suffix.lower().startswith(".ex") else "e"
        if candidate_family != family:
            continue
        candidates.append(candidate.resolve())
    return sorted(candidates or [source_path], key=lambda path: ewf_segment_number(path) or 0)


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
        "warnings": warnings,
        "validation_status": "review-required" if warnings else "sequence-contiguous",
        "commercial_note": "This is filename/segment-order provenance, not native EWF segment-table decoding.",
    }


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
            "full_hash_feasible_in_preflight": bool(exists and source_size <= max_hash_bytes),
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
