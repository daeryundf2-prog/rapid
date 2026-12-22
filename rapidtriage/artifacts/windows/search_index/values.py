"""Key, path, URL and timestamp normalizers for Windows Search rows."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from pathlib import PureWindowsPath


def mapping_field(row: Mapping[str, object], key: str) -> Mapping[str, object]:
    """``row[key]`` when it holds a mapping, else an empty dict."""
    value = row.get(key)
    return value if isinstance(value, Mapping) else {}


def stable_search_json_sha256(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":")).encode(
            "utf-8",
            errors="replace",
        )
    ).hexdigest()


def normalize_windows_search_path(path: str) -> str:
    text = str(path or "").strip()
    if not text:
        return ""
    try:
        return str(PureWindowsPath(text)).lower()
    except ValueError:
        return re.sub(r"[\\/]+", "\\\\", text).lower()


def normalize_key(value: object) -> str:
    return "".join(ch for ch in str(value).lower() if ch.isalnum())


def first_value(row: Mapping[str, object], *keys: str) -> object:
    for key in keys:
        value = row.get(normalize_key(key))
        if value not in (None, ""):
            return value
    return ""


def normalize_timestamp(value: object) -> str:
    return str(value or "").strip().replace("Z", "+00:00")


def filename_from_path(value: str) -> str:
    if not value:
        return ""
    return PureWindowsPath(value).name


def extension_from_name(value: str) -> str:
    suffix = PureWindowsPath(value).suffix.lower()
    return suffix if suffix else ""


def first_url(value: str) -> str:
    match = re.search(r"(?i)https?://[^\s\x00\"'<>]{4,300}", value)
    return match.group(0).rstrip(".,);]") if match else ""
