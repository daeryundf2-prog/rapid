"""Key, path, URL and timestamp normalizers for Windows Search rows."""

from __future__ import annotations

import re
from pathlib import PureWindowsPath


def normalize_windows_search_path(path: str) -> str:
    text = str(path or "").strip()
    if not text:
        return ""
    try:
        return str(PureWindowsPath(text)).lower()
    except ValueError:
        return re.sub(r"[\\/]+", "\\\\", text).lower()


def normalize_timestamp(value: object) -> str:
    return str(value or "").strip().replace("Z", "+00:00")


def filename_from_path(value: str) -> str:
    if not value:
        return ""
    return PureWindowsPath(value).name


def extension_from_name(value: str) -> str:
    suffix = PureWindowsPath(value).suffix.lower()
    return suffix if suffix else ""
