"""Line numbers and byte offsets at which a Windows system source file holds the values of its row."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..._shared import read_prefix, stable_json_sha256_lossy
from .constants import WMI_SCAN_LIMIT
from .values import read_bounded_text

# WHY: evidence: these are the values of a row that stand literally in its source file and can be looked up there.
REFERENCED_FIELDS = {
    "task-scheduler": ("task_uri", "command_line", "executable_name", "action_count", "trigger_count", "principal_count", "hidden"),
    "defender": ("entry_count", "interesting_entry_count", "interesting_entries"),
    "firewall": ("entry_count", "blocked_count", "sample_entries"),
    "wer": ("report_id", "report_store", "application_name", "fault_module_name", "exception_code", "event_time", "bucket_id"),
    "wmi": ("entry_name", "scan_bytes", "extracted_string_count", "interesting_strings", "path_candidates", "url_candidates"),
}


def with_source_references(artifact_family: str, details: dict[str, object]) -> dict[str, object]:
    """``details`` with the lines (and byte offsets, for a WMI repository) at which its source file holds its values."""
    source_path = Path(str(details["source_path"]))
    cited_values = referenced_values(artifact_family, details)
    located = {**details, "line_references": source_line_references(source_path, cited_values)}
    if artifact_family == "wmi":
        located["binary_offset_references"] = source_binary_offset_references(source_path, cited_values)
    return located


def referenced_values(artifact_family: str, details: Mapping[str, object]) -> list[tuple[str, str]]:
    list_limit = 12 if artifact_family == "wmi" else 10
    values: list[tuple[str, str]] = []
    for field in REFERENCED_FIELDS[artifact_family]:
        value = details.get(field)
        items = value[:list_limit] if isinstance(value, list) else [value]
        values.extend((field, referenced_text(item)) for item in items if item is not None)
    return values


def referenced_text(value: object) -> str:
    if isinstance(value, Mapping):
        for key in (
            "command",
            "command_line",
            "message",
            "entry",
            "action",
            "src-ip",
            "dst-ip",
            "app_name",
            "value",
            "name",
        ):
            candidate = value.get(key)
            if candidate not in (None, ""):
                return str(candidate)
        return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)[:300]
    return str(value)


def source_line_references(
    source_path: Path,
    cited_values: Sequence[tuple[str, str]],
) -> list[dict[str, object]]:
    if not source_path.is_file():
        return []
    try:
        text = read_bounded_text(source_path, limit=512 * 1024)
    except OSError:
        return []
    lines = text.splitlines()
    refs: list[dict[str, object]] = []
    seen: set[tuple[str, int]] = set()
    for field, text_value in cited_values:
        value = text_value.strip()
        if len(value) < 4:
            continue
        line_number, line_text = first_line_containing(lines, value)
        if not line_number:
            continue
        key = (field, line_number)
        if key in seen:
            continue
        seen.add(key)
        refs.append(
            {
                "field": field,
                "line_number": line_number,
                "line_preview": line_text[:240],
                "value_sha256": stable_json_sha256_lossy(value),
            }
        )
        if len(refs) >= 25:
            break
    return refs


def first_line_containing(lines: Sequence[str], value: str) -> tuple[int, str]:
    needle = value.strip().lower()
    if not needle:
        return 0, ""
    for index, line in enumerate(lines, start=1):
        if needle in line.lower():
            return index, line.strip()
    tokens = [token for token in re.split(r"[\s=,;|]+", needle) if len(token) >= 4][:4]
    if not tokens:
        return 0, ""
    for index, line in enumerate(lines, start=1):
        lowered = line.lower()
        if all(token in lowered for token in tokens):
            return index, line.strip()
    return 0, ""


def source_binary_offset_references(
    source_path: Path,
    cited_values: Sequence[tuple[str, str]],
) -> list[dict[str, object]]:
    if not source_path.is_file():
        return []
    lowered_blob = read_prefix(source_path, WMI_SCAN_LIMIT).lower()
    refs: list[dict[str, object]] = []
    seen: set[tuple[str, int, str]] = set()
    for field, value in cited_values:
        if len(value) < 4:
            continue
        for encoding in ("utf-8", "utf-16le"):
            needle = value.encode(encoding, errors="ignore")
            if not needle:
                continue
            offset = lowered_blob.find(needle.lower())
            if offset < 0:
                continue
            key = (field, offset, encoding)
            if key in seen:
                continue
            seen.add(key)
            refs.append(
                {
                    "field": field,
                    "offset": offset,
                    "encoding": encoding,
                    "length": len(needle),
                    "value_sha256": stable_json_sha256_lossy(value),
                }
            )
            break
        if len(refs) >= 25:
            break
    return refs
