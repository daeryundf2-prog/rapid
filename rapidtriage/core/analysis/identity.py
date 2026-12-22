"""Stable ids, hashes and normalized comparison values for analysis rows."""

from __future__ import annotations

import hashlib
import json


def stable_diff_key(*parts: object) -> str:
    text = "|".join(diff_value(part) for part in parts if diff_value(part))
    if not text:
        return ""
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def stable_analysis_sha256(value: object) -> str:
    serialized = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(serialized.encode("utf-8", errors="replace")).hexdigest()


def diff_value(value: object) -> str:
    if isinstance(value, (list, tuple, set)):
        return ",".join(sorted(diff_value(item) for item in value if diff_value(item)))
    return " ".join(str(value or "").strip().lower().replace("\\", "/").split())


def stable_id(*parts: object) -> str:
    serialized = json.dumps([str(part) for part in parts], ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode("utf-8", "backslashreplace")).hexdigest()[:16]
