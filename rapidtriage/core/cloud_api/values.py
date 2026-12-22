"""Text and hash helpers of cloud API records."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping


def hash_token(value: str) -> str:
    if not value:
        return ""
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def stable_cloud_api_json_sha256(value: Mapping[str, object] | list[object] | str) -> str:
    if isinstance(value, str):
        payload = value
    else:
        payload = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8", errors="ignore")).hexdigest()


def text_value(value: object) -> str:
    if value in (None, ""):
        return ""
    return str(value)


def mapping_field(source: Mapping[str, object], key: str) -> Mapping[str, object]:
    """``source[key]`` when it is a mapping, else an empty mapping."""
    value = source.get(key)
    return value if isinstance(value, Mapping) else {}
