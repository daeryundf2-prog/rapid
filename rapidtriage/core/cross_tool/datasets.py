"""Reads a tool export into keyed rows and rates its key quality."""

from __future__ import annotations

import csv
import json
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ..artifact_profiles import (
    PROFILE_REF_KEY,
    PROFILES_PAYLOAD_KEY,
    iter_artifact_output_rows,
)
from ..json_stream import JsonStreamError
from .browser import browser_storage_field_index, browser_timeline_field_index
from .ese import ese_field_index
from .event_logs import record_field_index
from .limits import MAX_REPORT_KEYS, MAX_ROWS_PER_TOOL, CrossToolValidationError
from .messaging import (
    ai_transcript_field_index,
    chat_app_field_index,
    cloud_api_field_index,
    cloud_export_field_index,
    email_field_index,
)
from .mobile import mobile_app_field_index, mobile_export_field_index
from .nested_rows import (
    flatten_mapping,
    nested_ai_transcript_rows,
    nested_browser_rows,
    nested_chat_app_rows,
    nested_cloud_api_rows,
    nested_cloud_export_rows,
    nested_email_rows,
    nested_jumplist_destlist_rows,
    nested_mobile_app_rows,
    nested_mobile_export_rows,
    nested_usn_state_replay_rows,
)
from .ntfs import mft_field_index, usn_field_index, usn_state_replay_field_index
from .registry import registry_field_index
from .row_keys import candidate_keys
from .trusted_manifest import file_integrity, infer_format
from .windows_activity import (
    execution_artifact_field_index,
    os_account_field_index,
    system_artifact_field_index,
    user_activity_field_index,
)


def load_tool_dataset(name: str, path: Path) -> dict[str, object]:
    path = path.expanduser().resolve()
    if not path.is_file():
        raise CrossToolValidationError(f"{name} output not found: {path}")
    sampled_rows = list(iter_rows(path, max_rows=MAX_ROWS_PER_TOOL + 1))
    truncated = len(sampled_rows) > MAX_ROWS_PER_TOOL
    rows = sampled_rows[:MAX_ROWS_PER_TOOL]
    row_keys = [candidate_keys(row) for row in rows]
    keys = sorted({key for candidates in row_keys for key in candidates})
    return {
        "name": name,
        "path": str(path),
        "format": infer_format(path),
        "file_integrity": file_integrity(path),
        "row_count": len(rows),
        "truncated": truncated,
        "row_cap": MAX_ROWS_PER_TOOL,
        "key_count": len(keys),
        "keys": keys,
        "key_quality": key_quality_profile(row_keys),
        "sample_rows": rows[:5],
        "record_field_index": record_field_index(rows),
        "registry_field_index": registry_field_index(rows),
        "mft_field_index": mft_field_index(rows),
        "usn_field_index": usn_field_index(rows),
        "usn_state_replay_field_index": usn_state_replay_field_index(rows),
        "ese_field_index": ese_field_index(rows),
        "os_account_field_index": os_account_field_index(rows),
        "execution_artifact_field_index": execution_artifact_field_index(rows),
        "user_activity_field_index": user_activity_field_index(rows),
        "system_artifact_field_index": system_artifact_field_index(rows),
        "browser_storage_field_index": browser_storage_field_index(rows),
        "browser_timeline_field_index": browser_timeline_field_index(rows),
        "ai_transcript_field_index": ai_transcript_field_index(rows),
        "mobile_export_field_index": mobile_export_field_index(rows),
        "mobile_app_field_index": mobile_app_field_index(rows),
        "chat_app_field_index": chat_app_field_index(rows),
        "email_field_index": email_field_index(rows),
        "cloud_export_field_index": cloud_export_field_index(rows),
        "cloud_api_field_index": cloud_api_field_index(rows),
    }


def dataset_report_view(dataset: Mapping[str, object]) -> dict[str, object]:
    """The dataset as the written report lists it: at most ``MAX_REPORT_KEYS`` keys, all counted in ``key_count``."""
    keys = dataset.get("keys")
    keys = keys if isinstance(keys, list) else []
    return {**dataset, "keys": keys[:MAX_REPORT_KEYS], "keys_truncated": len(keys) > MAX_REPORT_KEYS}


def key_quality_profile(row_keys: Sequence[Sequence[str]]) -> dict[str, object]:
    key_counts: dict[str, int] = {}
    keyed_row_count = 0
    for candidates in row_keys:
        identity_key = candidates[0] if candidates else ""
        if identity_key:
            keyed_row_count += 1
            key_counts[identity_key] = key_counts.get(identity_key, 0) + 1
    duplicate_items = sorted(
        (
            {"key": key, "row_count": count}
            for key, count in key_counts.items()
            if count > 1
        ),
        key=lambda item: (-int(item["row_count"]), str(item["key"])),
    )
    return {
        "profile_version": "cross-tool-key-quality-v1",
        "row_count": len(row_keys),
        "keyed_row_count": keyed_row_count,
        "unkeyed_row_count": max(len(row_keys) - keyed_row_count, 0),
        "unique_key_count": len(key_counts),
        "duplicate_key_count": len(duplicate_items),
        "duplicate_key_samples": duplicate_items[:50],
    }


def iter_rows(path: Path, *, max_rows: int) -> Iterable[dict[str, object]]:
    file_format = infer_format(path)
    if file_format == "json":
        raw = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        if isinstance(raw, Mapping) and any(raw.get(key) for key in ("records_path", "records_file", PROFILES_PAYLOAD_KEY)):
            # WHY: Output format: a run's artifacts_<kind>.json keeps only a preview inline and moves per-type
            # constant blocks to artifact_type_profiles; the complete rows are its JSONL records, expanded.
            yield from rows_from_items(artifact_output_rows(path), max_rows=max_rows)
            return
        yield from rows_from_json(raw, max_rows=max_rows)
        return
    if file_format == "jsonl":
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            yield from rows_from_items(jsonl_items(handle, path), max_rows=max_rows)
        return
    if file_format == "csv":
        with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
            reader = csv.DictReader(handle)
            for index, row in enumerate(reader):
                if index >= max_rows:
                    break
                yield {str(key): value for key, value in row.items() if key is not None}
        return
    raise CrossToolValidationError(f"unsupported output format for {path}: use JSON, JSONL, or CSV")


def artifact_output_rows(path: Path) -> Iterable[object]:
    try:
        yield from iter_artifact_output_rows(path)
    except (JsonStreamError, OSError) as exc:
        raise CrossToolValidationError(f"cannot read every record of {path}: {exc}") from exc


def jsonl_items(lines: Iterable[str], path: Path) -> Iterable[object]:
    for line in lines:
        if not line.strip():
            continue
        item = json.loads(line)
        if isinstance(item, Mapping) and item.get(PROFILE_REF_KEY):
            # WHY: Output format: these rows hold a profile_ref whose constant fields live in the per-kind JSON.
            raise CrossToolValidationError(
                f"{path} holds artifact rows whose shared fields live in their artifacts_<kind>.json; pass that JSON file"
            )
        yield item


def rows_from_json(raw: object, *, max_rows: int) -> Iterable[dict[str, object]]:
    candidates: list[object] = []
    if isinstance(raw, list):
        candidates = raw
    elif isinstance(raw, Mapping):
        members = [
            value
            for key in ("artifacts", "events", "results", "records", "rows", "indicators", "candidates")
            if isinstance(value := raw.get(key), list)
        ]
        candidates = next(filter(None, members), []) if members else [raw]
    yield from rows_from_items(candidates, max_rows=max_rows)


def rows_from_items(items: Iterable[object], *, max_rows: int) -> Iterable[dict[str, object]]:
    emitted = 0
    for item in items:
        if isinstance(item, Mapping):
            for row in rows_from_mapping(item):
                if emitted >= max_rows:
                    return
                yield row
                emitted += 1


def rows_from_mapping(item: Mapping[str, object]) -> Iterable[dict[str, object]]:
    flattened = flatten_mapping(item)
    yield flattened
    yield from nested_usn_state_replay_rows(item, flattened)
    yield from nested_browser_rows(item, flattened)
    yield from nested_ai_transcript_rows(item, flattened)
    yield from nested_mobile_export_rows(item, flattened)
    yield from nested_mobile_app_rows(item, flattened)
    yield from nested_chat_app_rows(item, flattened)
    yield from nested_email_rows(item, flattened)
    yield from nested_cloud_export_rows(item, flattened)
    yield from nested_cloud_api_rows(item, flattened)
    yield from nested_jumplist_destlist_rows(item, flattened)
