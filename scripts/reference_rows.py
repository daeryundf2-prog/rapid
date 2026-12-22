"""Timestamp and file-listing normalization shared by the reference-diff scripts."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path


def canon_utc_ms(value: object) -> str:
    """Render a datetime or ISO string as UTC with milliseconds and no offset."""
    if value is None:
        return ""
    if isinstance(value, datetime):
        stamp = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return stamp.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]
    text = str(value).strip()
    if not text:
        return ""
    try:
        stamp = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return text[:23]
    if stamp.tzinfo:
        stamp = stamp.astimezone(timezone.utc)
    return stamp.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]


def truncate_iso_ms(value: object) -> str:
    """Truncate an ISO timestamp to milliseconds and keep its offset."""
    text = str(value or "").replace(" ", "T", 1)
    if not text or text in ("None", "NoneType"):
        return ""
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return text
    truncated = parsed.replace(microsecond=(parsed.microsecond // 1000) * 1000)
    return truncated.isoformat()


def listing_hash(files: list[Path]) -> str:
    """Hash the name and size of every compared file in order."""
    digest = hashlib.sha256()
    for path in files:
        digest.update(path.name.encode("utf-8"))
        digest.update(str(path.stat().st_size).encode())
    return digest.hexdigest()
