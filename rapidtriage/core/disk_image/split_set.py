"""RAW image recognition and split-part discovery."""

from __future__ import annotations

import re
import shutil
from collections.abc import Sequence
from pathlib import Path

from ..e01.contract import ToolResolver
from ..image_parts import is_numbered, raw_image_parts, same_segment, segment_siblings
from .contract import RAW_IMAGE_REQUIRED_TOOLS, RAW_IMAGE_SUFFIXES


def is_raw_image_path(path: Path) -> bool:
    return path.suffix.lower() in RAW_IMAGE_SUFFIXES


def missing_raw_image_tools(tool_resolver: ToolResolver = shutil.which) -> list[str]:
    return [tool for tool in RAW_IMAGE_REQUIRED_TOOLS if tool_resolver(tool) is None]


def discover_split_image_parts(source_path: Path) -> list[Path]:
    """Every file of the split RAW image; :func:`raw_image_parts` says which of them can be read."""
    if not is_numbered(source_path):
        return [source_path]
    # WHY: evidence of two sets can share a folder: disk.1 is no part of disk.001, but disk.1000 goes on after disk.999.
    width = len(source_path.suffix) - 1
    own_number = re.compile(rf"\.(\d{{{width}}}|[1-9]\d{{{width},}})", flags=re.ASCII)
    candidates = [
        candidate.resolve()
        for candidate in segment_siblings(source_path)
        if own_number.fullmatch(candidate.suffix)
    ]
    return sorted(candidates or [source_path], key=lambda path: int(path.suffix[1:]))


def build_split_set_profile(
    image_paths: Sequence[Path],
    *,
    selected_path: Path | None = None,
) -> dict[str, object]:
    parts = list(image_paths)
    checked = raw_image_parts(parts)
    warnings = [note for note in (checked.problem, checked.doubt) if note]
    numbers = [int(path.suffix[1:]) for path in parts if is_numbered(path)]
    selected = selected_path.resolve() if selected_path else (parts[0].resolve() if parts else None)
    first = parts[0].resolve() if parts else None
    selected_first = bool(selected and first and same_segment(selected, first))
    if selected and first and not selected_first:
        warnings.append(f"Selected split image segment is not the first discovered segment: first={parts[0].name}")
    expected = list(range(min(numbers), max(numbers) + 1)) if numbers else []
    missing = sorted(set(expected) - set(numbers)) if expected else []
    return {
        "profile_version": "raw-split-set-v1",
        "selected_segment": str(selected) if selected else "",
        "selected_is_first_segment": selected_first,
        "part_count": len(parts),
        "segment_numbers": numbers,
        "missing_segment_numbers": missing,
        "contiguous": not checked.problem,
        "readable_part_count": len(checked.readable),
        "starts_at_expected_segment": min(numbers) in {0, 1} if numbers else None,
        "total_size_bytes": sum(path.stat().st_size for path in parts if path.is_file()),
        "parts": [
            {
                "path": str(path),
                "name": path.name,
                "segment_number": int(path.suffix[1:]) if is_numbered(path) else None,
                "size": path.stat().st_size if path.is_file() else 0,
                "mtime_ns": path.stat().st_mtime_ns if path.is_file() else None,
            }
            for path in parts
        ],
        "warnings": warnings,
        "validation_status": "review-required" if warnings else "sequence-contiguous",
        "commercial_note": "This is filename/sequence provenance; partition/filesystem parsing is still delegated to Sleuth Kit.",
    }
