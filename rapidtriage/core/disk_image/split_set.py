"""RAW image recognition and split-part discovery."""

from __future__ import annotations

import re
import shutil
from collections.abc import Sequence
from pathlib import Path

from ..e01.contract import ToolResolver
from .contract import RAW_IMAGE_REQUIRED_TOOLS, RAW_IMAGE_SUFFIXES


def is_raw_image_path(path: Path) -> bool:
    return path.suffix.lower() in RAW_IMAGE_SUFFIXES


def missing_raw_image_tools(tool_resolver: ToolResolver = shutil.which) -> list[str]:
    return [tool for tool in RAW_IMAGE_REQUIRED_TOOLS if tool_resolver(tool) is None]


def discover_split_image_parts(source_path: Path) -> list[Path]:
    suffix = source_path.suffix.lower()
    if not re.fullmatch(r"\.\d+", suffix):
        return [source_path]

    stem = source_path.stem
    candidates: list[Path] = []
    for candidate in source_path.parent.iterdir():
        if candidate.stem != stem:
            continue
        if not re.fullmatch(r"\.\d+", candidate.suffix.lower()):
            continue
        candidates.append(candidate.resolve())

    if not candidates:
        return [source_path]
    return sorted(candidates, key=lambda path: int(path.suffix.lstrip(".")))


def validate_split_image_parts(image_paths: Sequence[Path]) -> list[str]:
    if len(image_paths) <= 1:
        return []
    numbers: list[int] = []
    for path in image_paths:
        if not re.fullmatch(r"\.\d+", path.suffix.lower()):
            return []
        numbers.append(int(path.suffix.lstrip(".")))
    warnings: list[str] = []
    expected = list(range(min(numbers), max(numbers) + 1))
    missing = sorted(set(expected) - set(numbers))
    if missing:
        warnings.append(f"Split image sequence appears to have missing segment numbers: {missing}")
    if numbers and min(numbers) not in {0, 1}:
        warnings.append(f"Split image sequence starts at {min(numbers)}; confirm no earlier segment exists.")
    return warnings


def build_split_set_profile(
    image_paths: Sequence[Path],
    *,
    selected_path: Path | None = None,
) -> dict[str, object]:
    parts = list(image_paths)
    warnings = validate_split_image_parts(parts)
    numbers: list[int] = []
    for path in parts:
        if re.fullmatch(r"\.\d+", path.suffix.lower()):
            numbers.append(int(path.suffix.lstrip(".")))
    selected = selected_path.resolve() if selected_path else (parts[0].resolve() if parts else None)
    first = parts[0].resolve() if parts else None
    if selected and first and selected != first:
        warnings.append(f"Selected split image segment is not the first discovered segment: first={parts[0].name}")
    expected = list(range(min(numbers), max(numbers) + 1)) if numbers else []
    missing = sorted(set(expected) - set(numbers)) if expected else []
    return {
        "profile_version": "raw-split-set-v1",
        "selected_segment": str(selected) if selected else "",
        "selected_is_first_segment": bool(selected and first and selected == first),
        "part_count": len(parts),
        "segment_numbers": numbers,
        "missing_segment_numbers": missing,
        "contiguous": not missing,
        "starts_at_expected_segment": min(numbers) in {0, 1} if numbers else True,
        "total_size_bytes": sum(path.stat().st_size for path in parts if path.is_file()),
        "parts": [
            {
                "path": str(path),
                "name": path.name,
                "segment_number": int(path.suffix.lstrip(".")) if re.fullmatch(r"\.\d+", path.suffix.lower()) else None,
                "size": path.stat().st_size if path.is_file() else 0,
                "mtime_ns": path.stat().st_mtime_ns if path.is_file() else None,
            }
            for path in parts
        ],
        "warnings": warnings,
        "validation_status": "review-required" if warnings else "sequence-contiguous",
        "commercial_note": "This is filename/sequence provenance; partition/filesystem parsing is still delegated to Sleuth Kit.",
    }
